//! Azure Key Vault secrets.
//!
//! - Each load authenticates once, when its session opens, and never reuses
//!   a token from an earlier load.
//! - `*` lists every secret (API version 7.4), following `nextLink` on the
//!   vault's origin only, for at most 200 pages, then reads each one.
//! - Other keys are read one request each, in order.
//! - Each value goes through [`extract_value`](super::extract_value), so JSON
//!   values are flattened, under the name the vault answered with.
//!
//! The IMDS probe and token, and the identity endpoint, are local to the
//! host and are never requested through a proxy.

use std::fmt;
use std::time::Duration;

use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::diag::{Action, ProviderFailure};
use super::extract::{NamedSecret, filled, is_null, is_object, json_string, object_get};
use super::http::{Http, PageGuard, Response, bearer, encode_unreserved, origin};
use super::listed::{ListedRow, ReadOk, basename, read_listed, read_one};
use super::manager::{LoadContext, ProviderSession, SecretProvider};

/// The provider's key in diagnostics.
const KEY: &str = "azure";
const API_VERSION: &str = "7.4";
const DEFAULT_IMDS_BASE: &str = "http://169.254.169.254";
const DEFAULT_LOGIN_BASE: &str = "https://login.microsoftonline.com";
/// `https://vault.azure.net`, query-encoded: the resource a managed
/// identity token is asked for.
const RESOURCE: &str = "https%3A%2F%2Fvault.azure.net";
/// The scope a client-credentials token is asked for.
const SCOPE: &str = "https://vault.azure.net/.default";

const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const IDENTITY_TIMEOUT: Duration = Duration::from_secs(10);
const IMDS_TIMEOUT: Duration = Duration::from_secs(5);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(10);

const NOT_CONFIGURED: &str = "authentication not configured";
const AUTH_FAILED: &str = "authentication failed";
const UNEXPECTED_RESPONSE: &str = "unexpected response";

/// Settings for [`Azure`].
///
/// Authentication, first match wins:
///
/// 1. `access_token`, used as it is;
/// 2. managed identity: the identity endpoint when `identity_endpoint` and
///    `identity_header` are both set; otherwise IMDS, when `msi_endpoint` is
///    set or the IMDS probe answers 2xx. A failure here does not fall back;
/// 3. client credentials, when `tenant_id`, `client_id` and `client_secret`
///    are all set.
///
/// A value that is empty or `"0"` counts as unset, as PHP's `empty()` has
/// it.
#[derive(Clone)]
pub struct AzureConfig {
    /// The vault's URL, such as `https://my-vault.vault.azure.net`.
    pub vault_url: String,
    /// The secrets to load: `*` anywhere (the default) loads all of them.
    pub keys: Vec<String>,
    /// A bearer token for the vault.
    pub access_token: Zeroizing<String>,
    /// The client secret, for client credentials.
    pub client_secret: Zeroizing<String>,
    /// The directory (tenant), for client credentials.
    pub tenant_id: String,
    /// The application (client) ID, for client credentials.
    pub client_id: String,
    /// The managed identity endpoint of App Service, Functions or Container
    /// Apps (`IDENTITY_ENDPOINT`).
    pub identity_endpoint: Option<String>,
    /// The header value the identity endpoint requires (`IDENTITY_HEADER`).
    pub identity_header: Option<Zeroizing<String>>,
    /// Whether `MSI_ENDPOINT` is set. Its value is not used: it only selects
    /// IMDS without a probe.
    pub msi_endpoint: bool,
    /// The Azure Instance Metadata Service, `http://169.254.169.254`.
    pub imds_base: String,
    /// The Microsoft identity platform, `https://login.microsoftonline.com`.
    pub login_base: String,
}

impl AzureConfig {
    /// From the environment: `AZURE_VAULT_URL`, `AZURE_VAULT_ACCESS_TOKEN`,
    /// `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
    /// `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` and `MSI_ENDPOINT`; the default
    /// IMDS and login endpoints; and the keys `["*"]`. A variable that is
    /// unset, empty or `"0"` counts as unset, as PHP's `empty()` has it.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let filled = |name: &str| lookup(name).filter(|v| filled(v));
        Self {
            vault_url: lookup("AZURE_VAULT_URL").unwrap_or_default(),
            keys: vec!["*".to_owned()],
            access_token: Zeroizing::new(filled("AZURE_VAULT_ACCESS_TOKEN").unwrap_or_default()),
            client_secret: Zeroizing::new(filled("AZURE_CLIENT_SECRET").unwrap_or_default()),
            tenant_id: filled("AZURE_TENANT_ID").unwrap_or_default(),
            client_id: filled("AZURE_CLIENT_ID").unwrap_or_default(),
            identity_endpoint: filled("IDENTITY_ENDPOINT"),
            identity_header: filled("IDENTITY_HEADER").map(Zeroizing::new),
            msi_endpoint: filled("MSI_ENDPOINT").is_some(),
            imds_base: DEFAULT_IMDS_BASE.to_owned(),
            login_base: DEFAULT_LOGIN_BASE.to_owned(),
        }
    }
}

impl fmt::Debug for AzureConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureConfig")
            .field("vault_url", &self.vault_url)
            .field("keys", &self.keys)
            .field("access_token", &"<redacted>")
            .field("client_secret", &"<redacted>")
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("identity_endpoint", &self.identity_endpoint)
            .field(
                "identity_header",
                &self.identity_header.as_ref().map(|_| "<redacted>"),
            )
            .field("msi_endpoint", &self.msi_endpoint)
            .field("imds_base", &self.imds_base)
            .field("login_base", &self.login_base)
            .finish()
    }
}

/// Secrets from an Azure Key Vault. Its key in diagnostics is `azure`.
///
/// - No usable credentials: `failed to load secrets`:
///   `authentication not configured`. A token request that fails, or whose
///   answer holds no `access_token`: `authentication failed`. Either is one
///   warning for the provider, and none of its keys load.
/// - A failed listing page: `failed to list secrets`, and nothing loads. A
///   next link to another origin, or back to a page already listed, is one
///   warning, and the secrets listed so far still load.
/// - A listed row without a usable `id`: `failed to list entry {n}`:
///   `invalid secret metadata`.
/// - A failed read: `failed to retrieve secret '{name}'`. An answer whose
///   `value` is not a string, or whose name is empty, is
///   `unexpected response`.
///
/// A secret is named by the vault's answer (the segment after `secrets/` in
/// its `id`), which may differ from the name listed or configured. A missing
/// or empty value loads nothing, without a warning. A listed secret whose
/// `attributes.enabled` is `false` is not read: Azure refuses to read a
/// disabled secret. Named in `keys`, it is read, and its 403 is a failure.
/// `exp` is not checked.
///
/// ureq, the HTTP client, logs each request and response byte for byte at
/// `TRACE`, tokens and secret values included, as hex rows no scrubber can
/// match. `ScrubLogger` and `ScrubMakeWriter` drop those records; any other
/// log route must keep `ureq*` targets below `TRACE`.
#[derive(Debug)]
pub struct Azure {
    config: AzureConfig,
}

impl Azure {
    /// Configure the provider. Requests begin when [`crate::Scrubber::load_secrets`] runs.
    pub fn new(config: AzureConfig) -> Self {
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
        let endpoint = c.identity_endpoint.as_deref().filter(|e| filled(e));
        let header = c.identity_header.as_deref().filter(|h| filled(h));
        if let (Some(endpoint), Some(header)) = (endpoint, header) {
            cx.check_deadline()?;
            // The endpoint's own query is replaced, as Guzzle's `query`
            // option replaces it.
            let base = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
            let url = format!("{base}?api-version=2019-08-01&resource={RESOURCE}");
            let headers = [("X-IDENTITY-HEADER", header.as_str())];
            return access_token(http.get_no_proxy(&url, &headers, Some(IDENTITY_TIMEOUT)));
        }
        let imds = c.imds_base.trim_end_matches('/');
        if c.msi_endpoint || on_azure_vm(http, imds, cx)? {
            cx.check_deadline()?;
            let url = format!(
                "{imds}/metadata/identity/oauth2/token?api-version=2018-02-01&resource={RESOURCE}"
            );
            let headers = [("Metadata", "true")];
            return access_token(http.get_no_proxy(&url, &headers, Some(IMDS_TIMEOUT)));
        }
        if filled(&c.tenant_id) && filled(&c.client_id) && filled(&c.client_secret) {
            cx.check_deadline()?;
            let url = format!(
                "{}/{}/oauth2/v2.0/token",
                c.login_base.trim_end_matches('/'),
                encode_unreserved(&c.tenant_id)
            );
            let form = [
                ("grant_type", "client_credentials"),
                ("client_id", c.client_id.as_str()),
                ("client_secret", c.client_secret.as_str()),
                ("scope", SCOPE),
            ];
            return access_token(http.post_form(&url, &form, Some(LOGIN_TIMEOUT)));
        }
        Err(ProviderFailure::new(NOT_CONFIGURED, Action::Load))
    }
}

impl SecretProvider for Azure {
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
        let base = self.config.vault_url.trim_end_matches('/').to_owned();
        Ok(Box::new(Session {
            http,
            auth: bearer(&token),
            // A vault URL with no origin matches no next link.
            base_origin: origin(&base).unwrap_or_default(),
            base,
        }))
    }
}

/// Whether the IMDS probe answers 2xx within a second.
fn on_azure_vm(http: &Http, imds: &str, cx: &LoadContext<'_>) -> Result<bool, ProviderFailure> {
    cx.check_deadline()?;
    let url = format!("{imds}/metadata/instance?api-version=2021-02-01");
    Ok(http
        .get_no_proxy(&url, &[("Metadata", "true")], Some(PROBE_TIMEOUT))
        .is_ok())
}

/// The non-empty `access_token` of a token response, or
/// `authentication failed`.
fn access_token(
    response: Result<Response, &'static str>,
) -> Result<Zeroizing<String>, ProviderFailure> {
    let token = response
        .ok()
        .and_then(|r| r.str_at(&["access_token"]).ok().flatten());
    match token {
        Some(token) if !token.is_empty() => Ok(token),
        _ => Err(ProviderFailure::new(AUTH_FAILED, Action::Load)),
    }
}

struct Session {
    http: Http,
    /// `Bearer {token}`.
    auth: Zeroizing<String>,
    /// The vault URL without a trailing slash.
    base: String,
    base_origin: String,
}

/// One listing page.
struct Page {
    rows: Vec<ListedRow>,
    /// The next page's URL, if any; `Err` if `nextLink` is not a string.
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

    /// Every listed row, in order, across pages.
    fn list(&self, cx: &mut LoadContext<'_>) -> Result<Vec<ListedRow>, ProviderFailure> {
        let first = format!("{}/secrets?api-version={API_VERSION}", self.base);
        let mut guard = PageGuard::new(&first);
        let mut url = first;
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
            // A refused link stops the walk; what was listed still loads.
            if let Err(refusal) = guard.admit(&next, &self.base_origin) {
                cx.warn(ProviderFailure::new(refusal, Action::List).provider(KEY))?;
                return Ok(rows);
            }
            url = next;
        }
    }

    /// Read one secret by name. A failure has no subject: the caller names
    /// the secret.
    fn read(&self, name: &str) -> Result<ReadOk, ProviderFailure> {
        let failed = |category| ProviderFailure::new(category, Action::Retrieve);
        let url = format!(
            "{}/secrets/{}?api-version={API_VERSION}",
            self.base,
            encode_unreserved(name)
        );
        let response = self.get(&url).map_err(failed)?;
        let raw = response.raw().map_err(failed)?;
        if !is_object(raw) {
            return Err(failed(UNEXPECTED_RESPONSE));
        }
        let answered = match object_get(raw, "id").filter(|id| !is_null(id)) {
            None => name.to_owned(),
            Some(id) => {
                let id = json_string(id).ok_or_else(|| failed(UNEXPECTED_RESPONSE))?;
                name_from_id(&id).unwrap_or(name).to_owned()
            }
        };
        let value = match object_get(raw, "value").filter(|v| !is_null(v)) {
            None => Zeroizing::new(Vec::new()),
            Some(_) => {
                let mut value = response
                    .str_at(&["value"])
                    .map_err(failed)?
                    .ok_or_else(|| failed(UNEXPECTED_RESPONSE))?;
                // Moved, not copied, into the zeroed byte buffer.
                Zeroizing::new(std::mem::take(&mut *value).into_bytes())
            }
        };
        Ok(ReadOk {
            name: answered,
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
/// `value`, if present and not null, is a list.
fn page(response: &Response) -> Result<Page, &'static str> {
    let raw = response.raw()?;
    if !is_object(raw) {
        return Err(UNEXPECTED_RESPONSE);
    }
    let rows = match object_get(raw, "value").filter(|v| !is_null(v)) {
        None => Vec::new(),
        Some(value) => {
            if !value.get().starts_with('[') {
                return Err(UNEXPECTED_RESPONSE);
            }
            let items: Vec<&RawValue> =
                serde_json::from_str(value.get()).map_err(|_| UNEXPECTED_RESPONSE)?;
            items
                .into_iter()
                .filter(|item| !disabled(item))
                .map(|item| ListedRow {
                    name: object_get(item, "id")
                        .and_then(json_string)
                        .map(|id| basename(&id).to_owned()),
                })
                .collect()
        }
    };
    let next = match object_get(raw, "nextLink").filter(|v| !is_null(v)) {
        None => Ok(None),
        Some(link) => match json_string(link) {
            Some(link) => Ok(Some(link).filter(|l| filled(l))),
            None => Err(UNEXPECTED_RESPONSE),
        },
    };
    Ok(Page { rows, next })
}

/// Whether a listed secret's `attributes.enabled` is `false`.
fn disabled(item: &RawValue) -> bool {
    object_get(item, "attributes")
        .and_then(|attributes| object_get(attributes, "enabled"))
        .is_some_and(|enabled| enabled.get() == "false")
}

/// The secret's name in an `id` such as
/// `https://v.vault.azure.net/secrets/{name}/{version}`: the second path
/// segment when the first is `secrets`.
fn name_from_id(id: &str) -> Option<&str> {
    let mut segments = url_path(id).trim_matches('/').split('/');
    match (segments.next(), segments.next()) {
        (Some("secrets"), Some(name)) => Some(name),
        _ => None,
    }
}

/// The path of `url`, as PHP's `parse_url(url, PHP_URL_PATH)` finds it:
/// after the authority when there is one, and before any query or fragment.
fn url_path(url: &str) -> &str {
    let url = url.split(['?', '#']).next().unwrap_or("");
    match url.find("://") {
        Some(i) => {
            let rest = &url[i + 3..];
            rest.find('/').map_or("", |j| &rest[j..])
        }
        None => url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> AzureConfig {
        AzureConfig::from_lookup(move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn from_env_reads_every_variable() {
        let c = env(&[
            ("AZURE_VAULT_URL", "https://v.vault.azure.net"),
            ("AZURE_VAULT_ACCESS_TOKEN", "tok-1"),
            ("AZURE_TENANT_ID", "tenant-1"),
            ("AZURE_CLIENT_ID", "client-1"),
            ("AZURE_CLIENT_SECRET", "secret-1"),
            ("IDENTITY_ENDPOINT", "http://localhost:41056/msi/token"),
            ("IDENTITY_HEADER", "header-1"),
            ("MSI_ENDPOINT", "http://ignored"),
        ]);
        assert_eq!(c.vault_url, "https://v.vault.azure.net");
        assert_eq!(c.keys, ["*"]);
        assert_eq!(c.access_token.as_str(), "tok-1");
        assert_eq!(c.tenant_id, "tenant-1");
        assert_eq!(c.client_id, "client-1");
        assert_eq!(c.client_secret.as_str(), "secret-1");
        assert_eq!(
            c.identity_endpoint.as_deref(),
            Some("http://localhost:41056/msi/token")
        );
        assert_eq!(
            c.identity_header.as_deref().map(String::as_str),
            Some("header-1")
        );
        assert!(c.msi_endpoint);
        assert_eq!(c.imds_base, "http://169.254.169.254");
        assert_eq!(c.login_base, "https://login.microsoftonline.com");
    }

    #[test]
    fn from_env_treats_empty_and_zero_as_unset() {
        for value in ["", "0"] {
            let vars = [
                "AZURE_VAULT_ACCESS_TOKEN",
                "AZURE_TENANT_ID",
                "AZURE_CLIENT_ID",
                "AZURE_CLIENT_SECRET",
                "IDENTITY_ENDPOINT",
                "IDENTITY_HEADER",
                "MSI_ENDPOINT",
            ]
            .map(|k| (k, value));
            let c = env(&vars);
            assert_eq!(c.access_token.as_str(), "", "{value:?}");
            assert_eq!(c.tenant_id, "");
            assert_eq!(c.client_id, "");
            assert_eq!(c.client_secret.as_str(), "");
            assert!(c.identity_endpoint.is_none());
            assert!(c.identity_header.is_none());
            assert!(!c.msi_endpoint);
        }
        let c = env(&[]);
        assert_eq!(c.vault_url, "");
        assert!(!c.msi_endpoint);
    }

    #[test]
    fn names_from_ids() {
        for (id, name) in [
            ("https://v/secrets/my-secret/version123", Some("my-secret")),
            (
                "https://v/secrets/extracted-name/abc123",
                Some("extracted-name"),
            ),
            ("https://v/secrets/only", Some("only")),
            ("https://v/secrets/a?x=/secrets/b", Some("a")),
            ("https://v/secrets//abc", Some("")),
            ("https://v/keys/k/1", None),
            ("https://v/secrets", None),
            ("https://v", None),
            ("secrets/rel/1", Some("rel")),
            ("", None),
        ] {
            assert_eq!(name_from_id(id), name, "{id}");
        }
    }
}
