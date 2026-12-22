//! GCP Secret Manager secrets.
//!
//! - Each load authenticates once, when its session opens, and never reuses
//!   a token from an earlier load.
//! - `*` lists every secret in the project, 100 to a page, following
//!   `nextPageToken` until it is empty, repeats, or 200 pages have been
//!   listed, then reads each one.
//! - Other keys are read one request each, in order.
//! - A read asks for the `latest` version. Its base64 `payload.data` is
//!   decoded as PHP's non-strict `base64_decode` decodes it, and goes through
//!   [`extract_value`](super::extract_value), so JSON values are flattened,
//!   under the name requested.
//!
//! Requests go to `{api_base}/projects/…`, `/v1` included. The metadata
//! probe and token are local to the host and are never requested through a
//! proxy.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::diag::{Action, ProviderFailure};
use super::extract::{NamedSecret, filled, is_null, is_object, json_string, object_get};
use super::http::{Http, MAX_PAGES, Response, bearer, encode_unreserved, http_status};
use super::listed::{ListedRow, NO_CURRENT_VERSION, ReadOk, basename, read_listed, read_one};
use super::manager::{LoadContext, ProviderSession, SecretProvider};

/// The provider's key in diagnostics.
const KEY: &str = "google";
const DEFAULT_API_BASE: &str = "https://secretmanager.googleapis.com/v1";
const DEFAULT_METADATA_BASE: &str = "http://metadata.google.internal";
/// Secrets asked for per listing page.
const PAGE_SIZE: usize = 100;

const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(5);

const NOT_CONFIGURED: &str = "authentication not configured";
const AUTH_FAILED: &str = "authentication failed";
const UNEXPECTED_RESPONSE: &str = "unexpected response";
const STOPPED: &str = "stopped following pages";

/// The standard alphabet, no padding, trailing bits allowed: what is left
/// once PHP's non-strict decoder has skipped what it skips.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Settings for [`Gcp`].
///
/// Authentication, first match wins:
///
/// 1. `access_token`, used as it is;
/// 2. the metadata server's default service account token, when the
///    metadata probe answers exactly 200 within a second.
///
/// An `access_token` that is empty or `"0"` counts as unset, as PHP's
/// `empty()` has it. Service account key files are not read.
#[derive(Clone)]
pub struct GcpConfig {
    /// The project whose secrets load, such as `my-project`.
    pub project_id: String,
    /// A bearer token for Secret Manager.
    pub access_token: Zeroizing<String>,
    /// The secrets to load: `*` anywhere (the default) loads all of them.
    pub keys: Vec<String>,
    /// The Secret Manager API, `https://secretmanager.googleapis.com/v1`.
    pub api_base: String,
    /// The metadata server, `http://metadata.google.internal`.
    pub metadata_base: String,
}

impl GcpConfig {
    /// From the environment: `GOOGLE_CLOUD_PROJECT` and
    /// `GOOGLE_SECRET_MANAGER_TOKEN`; the default API and metadata server;
    /// and the keys `["*"]`. A token that is unset, empty or `"0"` counts as
    /// unset, as PHP's `empty()` has it.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            project_id: lookup("GOOGLE_CLOUD_PROJECT").unwrap_or_default(),
            access_token: Zeroizing::new(
                lookup("GOOGLE_SECRET_MANAGER_TOKEN")
                    .filter(|t| filled(t))
                    .unwrap_or_default(),
            ),
            keys: vec!["*".to_owned()],
            api_base: DEFAULT_API_BASE.to_owned(),
            metadata_base: DEFAULT_METADATA_BASE.to_owned(),
        }
    }
}

impl fmt::Debug for GcpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpConfig")
            .field("project_id", &self.project_id)
            .field("access_token", &"<redacted>")
            .field("keys", &self.keys)
            .field("api_base", &self.api_base)
            .field("metadata_base", &self.metadata_base)
            .finish()
    }
}

/// Secrets from GCP Secret Manager. Its key in diagnostics is `google`.
///
/// - No token and no metadata server: `failed to load secrets`:
///   `authentication not configured`. A metadata token request that fails,
///   or whose answer holds no `access_token`: `authentication failed`.
///   Either is one warning for the provider, and none of its keys load.
/// - A failed listing page: `failed to list secrets`, and nothing loads. A
///   page token already followed, or a 201st page, is
///   `stopped following pages`; a page token that is not a string is
///   `unexpected response`. Either is one warning, and the secrets listed so
///   far still load.
/// - A listed row without a usable `name`: `failed to list entry {n}`:
///   `invalid secret metadata`.
/// - A listed secret with no version (404), or whose latest version is
///   disabled or destroyed (400, `FAILED_PRECONDITION`), has nothing to load
///   and is skipped without a warning. Named in `keys`, it is
///   `failed to retrieve secret '{name}'`: `no current version`.
/// - A failed read: `failed to retrieve secret '{name}'`. An answer that is
///   not an object, or whose `payload` is not an object or whose
///   `payload.data` is not a string, is `unexpected response`.
///
/// A secret is named as requested. A missing or empty payload, or one with
/// nothing decodable, loads nothing, without a warning. `dataCrc32c` is not
/// checked, and only the `latest` version is read.
///
/// ureq, the HTTP client, logs each request and response byte for byte at
/// `TRACE`, tokens and secret values included, as hex rows no scrubber can
/// match. `ScrubLogger` and `ScrubMakeWriter` drop those records; any other
/// log route must keep `ureq*` targets below `TRACE`.
#[derive(Debug)]
pub struct Gcp {
    config: GcpConfig,
}

impl Gcp {
    /// Configure the provider. Requests begin when [`crate::Scrubber::load_secrets`] runs.
    pub fn new(config: GcpConfig) -> Self {
        Self { config }
    }

    /// The access token for this load.
    fn token(
        &self,
        http: &Http,
        cx: &LoadContext<'_>,
    ) -> Result<Zeroizing<String>, ProviderFailure> {
        let c = &self.config;
        if filled(&c.access_token) {
            return Ok(c.access_token.clone());
        }
        let metadata = c.metadata_base.trim_end_matches('/');
        if !on_gcp(http, metadata, cx)? {
            return Err(ProviderFailure::new(NOT_CONFIGURED, Action::Load));
        }
        cx.check_deadline()?;
        let url = format!("{metadata}/computeMetadata/v1/instance/service-accounts/default/token");
        let response =
            http.get_no_proxy(&url, &[("Metadata-Flavor", "Google")], Some(TOKEN_TIMEOUT));
        let token = response
            .ok()
            .and_then(|r| r.str_at(&["access_token"]).ok().flatten());
        match token {
            Some(token) if !token.is_empty() => Ok(token),
            _ => Err(ProviderFailure::new(AUTH_FAILED, Action::Load)),
        }
    }
}

impl SecretProvider for Gcp {
    fn key(&self) -> &str {
        KEY
    }

    fn keys(&self) -> &[String] {
        &self.config.keys
    }

    fn begin(
        &self,
        cx: &mut LoadContext<'_>,
    ) -> Result<Box<dyn ProviderSession + '_>, ProviderFailure> {
        let http = Http::new();
        let token = self.token(&http, cx)?;
        Ok(Box::new(Session {
            http,
            auth: bearer(&token),
            secrets: format!(
                "{}/projects/{}/secrets",
                self.config.api_base.trim_end_matches('/'),
                encode_unreserved(&self.config.project_id)
            ),
        }))
    }
}

/// Whether the metadata probe answers exactly 200 within a second.
fn on_gcp(http: &Http, metadata: &str, cx: &LoadContext<'_>) -> Result<bool, ProviderFailure> {
    cx.check_deadline()?;
    let url = format!("{metadata}/computeMetadata/v1/");
    let probe = http.get_no_proxy(&url, &[("Metadata-Flavor", "Google")], Some(PROBE_TIMEOUT));
    Ok(matches!(probe, Ok(r) if r.status == 200))
}

struct Session {
    http: Http,
    /// `Bearer {token}`.
    auth: Zeroizing<String>,
    /// `{api_base}/projects/{project}/secrets`.
    secrets: String,
}

/// One listing page.
struct Page {
    rows: Vec<ListedRow>,
    /// The next page's token, if any; `Err` if `nextPageToken` is not a
    /// string.
    next: Result<Option<String>, &'static str>,
}

impl Session {
    fn get(&self, url: &str) -> Result<Response, &'static str> {
        let headers = [
            ("Authorization", self.auth.as_str()),
            ("Content-Type", "application/json"),
        ];
        self.http.get(url, &headers, None)
    }

    /// Read `url`: its 2xx answer, or the category of its failure.
    fn get_secret(&self, url: &str) -> Result<Response, &'static str> {
        let headers = [
            ("Authorization", self.auth.as_str()),
            ("Content-Type", "application/json"),
        ];
        let response = self.http.get_answer(url, &headers, None)?;
        match response.status {
            200..=299 => Ok(response),
            404 => Err(NO_CURRENT_VERSION),
            400 if says_failed_precondition(&response) => Err(NO_CURRENT_VERSION),
            status => Err(http_status(status)),
        }
    }

    /// Every listed row, in order, across pages.
    fn list(&self, cx: &mut LoadContext<'_>) -> Result<Vec<ListedRow>, ProviderFailure> {
        let first = format!("{}?pageSize={PAGE_SIZE}", self.secrets);
        let mut url = first.clone();
        let mut seen = HashSet::new();
        let mut pages = 1;
        let mut rows = Vec::new();
        loop {
            cx.check_deadline()?;
            // Any failed page fails the listing: nothing is read.
            let page = self
                .get(&url)
                .and_then(|r| page(&r))
                .map_err(|category| ProviderFailure::new(category, Action::List))?;
            rows.extend(page.rows);
            let next = match page.next {
                Ok(Some(next)) => next,
                Ok(None) => return Ok(rows),
                Err(category) => {
                    cx.warn(ProviderFailure::new(category, Action::List).provider(KEY))?;
                    return Ok(rows);
                }
            };
            // A repeated token, or one past the cap, stops the walk; what
            // was listed still loads.
            if pages >= MAX_PAGES || seen.contains(&next) {
                cx.warn(ProviderFailure::new(STOPPED, Action::List).provider(KEY))?;
                return Ok(rows);
            }
            url = format!("{first}&pageToken={}", encode_unreserved(&next));
            seen.insert(next);
            pages += 1;
        }
    }

    /// Read the latest version of one secret by name. A failure has no
    /// subject: the caller names the secret.
    fn read(&self, name: &str) -> Result<ReadOk, ProviderFailure> {
        let failed = |category| ProviderFailure::new(category, Action::Retrieve);
        let url = format!(
            "{}/{}/versions/latest:access",
            self.secrets,
            encode_unreserved(name)
        );
        let response = self.get_secret(&url).map_err(failed)?;
        let raw = response.raw().map_err(failed)?;
        if !is_object(raw) {
            return Err(failed(UNEXPECTED_RESPONSE));
        }
        let value = match object_get(raw, "payload").filter(|p| !is_null(p)) {
            None => Zeroizing::new(Vec::new()),
            Some(payload) => {
                if !is_object(payload) {
                    return Err(failed(UNEXPECTED_RESPONSE));
                }
                match object_get(payload, "data").filter(|d| !is_null(d)) {
                    None => Zeroizing::new(Vec::new()),
                    Some(_) => {
                        let data = response
                            .str_at(&["payload", "data"])
                            .map_err(failed)?
                            .ok_or_else(|| failed(UNEXPECTED_RESPONSE))?;
                        decode_lenient(data.as_bytes())
                    }
                }
            }
        };
        Ok(ReadOk {
            name: name.to_owned(),
            value,
        })
    }
}

impl ProviderSession for Session {
    fn load_all(&mut self, cx: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        let rows = self.list(cx)?;
        let this = &*self;
        read_listed(KEY, rows, &mut |name| this.read(name), cx)
    }

    fn load_key(
        &mut self,
        key: &str,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ProviderFailure> {
        let this = &*self;
        read_one(KEY, key, &mut |name| this.read(name), cx)
    }
}

/// A listing page: `unexpected response` unless the body is an object whose
/// `secrets`, if present and not null, is a list.
fn page(response: &Response) -> Result<Page, &'static str> {
    let raw = response.raw()?;
    if !is_object(raw) {
        return Err(UNEXPECTED_RESPONSE);
    }
    let rows = match object_get(raw, "secrets").filter(|v| !is_null(v)) {
        None => Vec::new(),
        Some(secrets) => {
            if !secrets.get().starts_with('[') {
                return Err(UNEXPECTED_RESPONSE);
            }
            let items: Vec<&RawValue> =
                serde_json::from_str(secrets.get()).map_err(|_| UNEXPECTED_RESPONSE)?;
            items
                .into_iter()
                .map(|item| ListedRow {
                    // `projects/{p}/secrets/{name}` gives `{name}`.
                    name: object_get(item, "name")
                        .and_then(json_string)
                        .map(|full| basename(&full).to_owned()),
                })
                .collect()
        }
    };
    let next = match object_get(raw, "nextPageToken").filter(|v| !is_null(v)) {
        None => Ok(None),
        // PHP's loop goes on while the token is truthy: "" and "0" end it.
        Some(token) => match json_string(token) {
            Some(token) => Ok(Some(token).filter(|t| filled(t))),
            None => Err(UNEXPECTED_RESPONSE),
        },
    };
    Ok(Page { rows, next })
}

/// Whether an error answer's `error.status` is `FAILED_PRECONDITION`, as
/// Google answers a read of a disabled or destroyed version.
fn says_failed_precondition(response: &Response) -> bool {
    matches!(
        response.str_at(&["error", "status"]),
        Ok(Some(status)) if status.as_str() == "FAILED_PRECONDITION"
    )
}

/// PHP's `base64_decode($data, false)`, into a zeroed buffer: bytes outside
/// the standard alphabet (whitespace, `=`, URL-safe `-` and `_`, anything
/// else) are skipped, a final group of one character is dropped, and
/// trailing bits are allowed. Nothing decodable gives an empty value.
fn decode_lenient(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut kept = Zeroizing::new(Vec::with_capacity(data.len()));
    kept.extend(
        data.iter()
            .copied()
            .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')),
    );
    if kept.len() % 4 == 1 {
        kept.pop();
    }
    // Cannot fail on what is left; an error loads nothing, as PHP's `false`
    // does.
    Zeroizing::new(LENIENT.decode(kept.as_slice()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> GcpConfig {
        GcpConfig::from_lookup(move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn from_env_reads_every_variable() {
        let c = env(&[
            ("GOOGLE_CLOUD_PROJECT", "my-project"),
            ("GOOGLE_SECRET_MANAGER_TOKEN", "tok-1"),
        ]);
        assert_eq!(c.project_id, "my-project");
        assert_eq!(c.access_token.as_str(), "tok-1");
        assert_eq!(c.keys, ["*"]);
        assert_eq!(c.api_base, "https://secretmanager.googleapis.com/v1");
        assert_eq!(c.metadata_base, "http://metadata.google.internal");
    }

    #[test]
    fn from_env_treats_empty_and_zero_as_unset() {
        for value in ["", "0"] {
            let c = env(&[("GOOGLE_SECRET_MANAGER_TOKEN", value)]);
            assert_eq!(c.access_token.as_str(), "", "{value:?}");
        }
        let c = env(&[]);
        assert_eq!(c.project_id, "");
        assert_eq!(c.access_token.as_str(), "");
    }

    #[test]
    fn decode_matches_php_non_strict() {
        // Each pair checked against `base64_decode($s)` on php:8.4-cli.
        for (data, expected) in [
            (&b"c3VwZXItc2VjcmV0LXZhbHVl"[..], &b"super-secret-value"[..]),
            (b"c3VwZXIt\nc2Vj cmV0LXZhbHVl", b"super-secret-value"),
            (b"QUJD", b"ABC"),
            (b"QUJ", b"AB"),
            (b"QU", b"A"),
            (b"Q", b""),
            (b"QUJDR", b"ABC"),
            (b"QQ==", b"A"),
            (b"Q=Q=", b"A"),
            (b"QR==", b"A"),
            (b"QUJDRA", b"ABCD"),
            (b"Q!U*J-D_", b"ABC"),
            (b"-_-_", b""),
            (b"", b""),
            (b"====", b""),
            (b"AAECA/8=", b"\x00\x01\x02\x03\xFF"),
            (b"AAECA//+", b"\x00\x01\x02\x03\xFF\xFE"),
            (b"Pz8/", b"???"),
            (b"Pz8_", b"??"),
            (b"QUJD\x00RA", b"ABCD"),
            (b"QU\xFFJD", b"ABC"),
        ] {
            assert_eq!(
                decode_lenient(data).as_slice(),
                expected,
                "{}",
                String::from_utf8_lossy(data)
            );
        }
    }
}
