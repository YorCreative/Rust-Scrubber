//! GitLab project CI/CD variables.
//!
//! - `*` lists every variable, 100 to a page, following `rel="next"` links
//!   for at most 200 pages. Only a link's query is used, on the configured
//!   host and path: GitLab names its `external_url` in the link, which
//!   behind a proxy is another host, and the token goes nowhere else.
//! - Other keys are read one request each, in order. What follows a `?` in
//!   a key is sent as the query, such as
//!   `DB_PASSWORD?filter[environment_scope]=production`.
//! - Each value goes through [`extract_value`], so JSON values are flattened.
//!
//! Requests send `Accept: application/json` and, when a token is set,
//! `Authorization: Bearer {token}`.

use std::fmt;

use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::diag::{Action, ProviderFailure, subject_row, subject_secret};
use super::extract::{NamedSecret, extract_value, json_string, object_get};
use super::http::{Http, PageGuard, Response, bearer, next_link, origin};
use super::manager::{LoadContext, ProviderSession, SecretProvider};

/// The provider's key in diagnostics.
const KEY: &str = "gitlab";
/// Rows asked for per page.
const PER_PAGE: usize = 100;
const DEFAULT_HOST: &str = "https://gitlab.com";

const UNEXPECTED_RESPONSE: &str = "unexpected response";
const NOT_CONFIGURED: &str = "project not configured";
const INVALID_NEXT_LINK: &str = "invalid next page link";

/// Settings for [`GitLab`].
#[derive(Clone)]
pub struct GitLabConfig {
    /// The project: its numeric ID, or its path such as `group/project`.
    /// It is percent-encoded once; an already encoded path stays as it is.
    /// Empty fails the provider with `project not configured`, before any
    /// request.
    pub project_id: String,
    /// A token that can read the project's variables. Empty sends no
    /// `Authorization` header.
    pub token: Zeroizing<String>,
    /// The GitLab base URL. A path prefix, such as
    /// `https://example.com/gitlab`, is kept.
    pub host: String,
    /// The variables to load: `*` anywhere (the default) loads all of them.
    pub keys: Vec<String>,
}

impl GitLabConfig {
    /// `GITLAB_PROJECT_ID` and `GITLAB_TOKEN` from the environment, the host
    /// `https://gitlab.com`, and the keys `["*"]`. A token that is unset,
    /// empty or `"0"` counts as unset, as PHP's `empty()` has it.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let token = lookup("GITLAB_TOKEN")
            .filter(|t| !t.is_empty() && t != "0")
            .unwrap_or_default();
        Self {
            project_id: lookup("GITLAB_PROJECT_ID").unwrap_or_default(),
            token: Zeroizing::new(token),
            host: DEFAULT_HOST.to_owned(),
            keys: vec!["*".to_owned()],
        }
    }
}

impl fmt::Debug for GitLabConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitLabConfig")
            .field("project_id", &self.project_id)
            .field("token", &"<redacted>")
            .field("host", &self.host)
            .field("keys", &self.keys)
            .finish()
    }
}

/// Secrets from a GitLab project's CI/CD variables. Its key in diagnostics
/// is `gitlab`.
///
/// A failure on the first page fails the provider. A failure on a later
/// page, a next link without a query (`invalid next page link`), a repeated
/// one, or a malformed row
/// (`failed to read row {n}`: `invalid variable`) is one warning, and what
/// was read so far is kept. A variable whose value is not a string, or is
/// empty, is skipped without a warning.
///
/// ureq, the HTTP client, logs each request and response byte for byte at
/// `TRACE`, tokens and secret values included, as hex rows no scrubber can
/// match. `ScrubLogger` and `ScrubMakeWriter` drop those records; any other
/// log route must keep `ureq*` targets below `TRACE`.
#[derive(Debug)]
pub struct GitLab {
    config: GitLabConfig,
}

impl GitLab {
    /// Configure the provider. Requests begin when [`crate::Scrubber::load_secrets`] runs.
    pub fn new(config: GitLabConfig) -> Self {
        Self { config }
    }
}

impl SecretProvider for GitLab {
    fn key(&self) -> &str {
        KEY
    }

    fn keys(&self) -> &[String] {
        &self.config.keys
    }

    fn begin(
        &self,
        _cx: &mut LoadContext<'_>,
    ) -> Result<Box<dyn ProviderSession + '_>, ProviderFailure> {
        // Otherwise the token goes to the host for nothing.
        if self.config.project_id.is_empty() {
            return Err(ProviderFailure::new(NOT_CONFIGURED, Action::Load));
        }
        let token = self.config.token.as_str();
        Ok(Box::new(Session {
            http: Http::new(),
            auth: (!token.is_empty()).then(|| bearer(token)),
            host: &self.config.host,
            variables: format!(
                "{}/api/v4/projects/{}/variables",
                self.config.host.trim_end_matches('/'),
                encode_segment(&self.config.project_id)
            ),
        }))
    }
}

struct Session<'a> {
    http: Http,
    /// `Bearer {token}`, if a token is set.
    auth: Option<Zeroizing<String>>,
    host: &'a str,
    /// The absolute URL of the project's variables.
    variables: String,
}

impl Session<'_> {
    fn get(&self, url: &str) -> Result<Response, &'static str> {
        let mut headers = vec![("Accept", "application/json")];
        if let Some(auth) = &self.auth {
            headers.push(("Authorization", auth.as_str()));
        }
        self.http.get(url, &headers, None)
    }
}

impl ProviderSession for Session<'_> {
    fn load_all(&mut self, cx: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        let first = format!("{}?per_page={PER_PAGE}", self.variables);
        let mut guard = PageGuard::new(&first);
        // A host with no origin matches no next link.
        let base_origin = origin(self.host).unwrap_or_default();
        let mut url = first;
        let mut out = Vec::new();
        for page in 1.. {
            cx.check_deadline()?;
            let response = self.get(&url);
            let rows = match response.as_ref().map_err(|c| *c).and_then(page_rows) {
                Ok(rows) => rows,
                Err(category) => {
                    let f = ProviderFailure::new(category, Action::Retrieve);
                    // The first page fails the provider; a later one stops
                    // the walk and keeps what was read.
                    if page == 1 {
                        return Err(f);
                    }
                    cx.warn(f.provider(KEY))?;
                    return Ok(out);
                }
            };
            for (index, row) in rows.into_iter().enumerate() {
                let Some((key, value)) = variable(row) else {
                    cx.warn(
                        ProviderFailure::new("invalid variable", Action::Read)
                            .provider(KEY)
                            .subject(subject_row((page - 1) * PER_PAGE + index + 1)),
                    )?;
                    continue;
                };
                if let Some(value) = value {
                    out.extend(extract_value(&key, value.as_bytes(), &mut |f| cx.warn(f))?);
                }
            }
            let Some(next) = response.ok().and_then(|r| next_link(&r.links)) else {
                return Ok(out);
            };
            let Some(query) = query_of(&next) else {
                cx.warn(ProviderFailure::new(INVALID_NEXT_LINK, Action::Retrieve).provider(KEY))?;
                return Ok(out);
            };
            let next = format!("{}?{query}", self.variables);
            if let Err(refusal) = guard.admit(&next, &base_origin) {
                cx.warn(ProviderFailure::new(refusal, Action::Retrieve).provider(KEY))?;
                return Ok(out);
            }
            url = next;
        }
        Ok(out)
    }

    fn load_key(
        &mut self,
        key: &str,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ProviderFailure> {
        // A failure without a subject is completed by the manager as
        // `failed to retrieve secret '{key}'`.
        let retrieve = |category| ProviderFailure::new(category, Action::Retrieve);
        cx.check_deadline()?;
        // A key holds letters, digits and `_` only: what follows a `?` is a
        // query.
        let (name, query) = match key.split_once('?') {
            Some((name, query)) => (name, Some(query)),
            None => (key, None),
        };
        let mut url = format!("{}/{}", self.variables, encode_segment(name));
        if let Some(query) = query {
            url.push('?');
            url.push_str(query);
        }
        let response = self.get(&url).map_err(retrieve)?;
        let answered = response.str_at(&["key"]).map_err(retrieve)?;
        if answered.as_ref().map(|k| k.as_str()) != Some(name) {
            return Err(retrieve(UNEXPECTED_RESPONSE).subject(subject_secret(key)));
        }
        match response.str_at(&["value"]).map_err(retrieve)? {
            Some(value) if !value.is_empty() => {
                extract_value(key, value.as_bytes(), &mut |f| cx.warn(f))
            }
            // An empty or withheld value has nothing to scrub.
            _ => Ok(Vec::new()),
        }
    }
}

/// A page's rows: `unexpected response` unless the body is a JSON array.
fn page_rows(response: &Response) -> Result<Vec<&RawValue>, &'static str> {
    let raw = response.raw()?;
    if !raw.get().starts_with('[') {
        return Err(UNEXPECTED_RESPONSE);
    }
    serde_json::from_str(raw.get()).map_err(|_| UNEXPECTED_RESPONSE)
}

/// A row's key and, when it is a non-empty string, its value. `None` for a
/// row that is not an object with a non-empty string `key`.
fn variable(row: &RawValue) -> Option<(String, Option<Zeroizing<String>>)> {
    let key = object_get(row, "key").and_then(json_string)?;
    if key.is_empty() {
        return None;
    }
    let value = object_get(row, "value")
        .and_then(json_string)
        .map(Zeroizing::new)
        .filter(|v| !v.is_empty());
    Some((key, value))
}

/// The query of `url`: what follows its first `?`, up to a `#`. `None`
/// when there is none, or it is empty.
fn query_of(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once('?')?;
    let query = rest.split('#').next().unwrap_or_default();
    (!query.is_empty()).then_some(query)
}

/// PHP's `rawurlencode(rawurldecode(segment))`: percent-encoded exactly once.
fn encode_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(segment.len());
    for b in raw_url_decode(segment) {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// PHP's `rawurldecode`: each `%` and two hex digits becomes that byte;
/// anything else, `+` included, stays as it is.
fn raw_url_decode(s: &str) -> Vec<u8> {
    fn hex(b: u8) -> Option<u8> {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let escaped = match (b, bytes.get(i + 1), bytes.get(i + 2)) {
            (b'%', Some(&h), Some(&l)) => hex(h).zip(hex(l)),
            _ => None,
        };
        match escaped {
            Some((h, l)) => {
                out.push((h << 4) | l);
                i += 3;
            }
            None => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_reads_project_and_token() {
        let env = |project: Option<&'static str>, token: Option<&'static str>| {
            GitLabConfig::from_lookup(move |name| match name {
                "GITLAB_PROJECT_ID" => project.map(str::to_owned),
                "GITLAB_TOKEN" => token.map(str::to_owned),
                _ => None,
            })
        };
        let c = env(Some("group/project"), Some("glpat-1"));
        assert_eq!(c.project_id, "group/project");
        assert_eq!(c.token.as_str(), "glpat-1");
        assert_eq!(c.host, "https://gitlab.com");
        assert_eq!(c.keys, ["*"]);

        // PHP `empty()`: unset, "" and "0" are all no token.
        for token in [None, Some(""), Some("0")] {
            assert_eq!(env(Some("42"), token).token.as_str(), "", "{token:?}");
        }
        assert_eq!(env(None, None).project_id, "");
    }

    #[test]
    fn segments_are_encoded_once() {
        for (input, expected) in [
            ("42", "42"),
            ("group/project", "group%2Fproject"),
            ("group%2Fproject", "group%2Fproject"),
            ("group%2fproject", "group%2Fproject"),
            ("a b+c", "a%20b%2Bc"),
            ("a%20b", "a%20b"),
            ("100%", "100%25"),
            ("%zz%4", "%25zz%254"),
            ("A-Z_a.z~0", "A-Z_a.z~0"),
            ("caf\u{e9}", "caf%C3%A9"),
            ("%FF", "%FF"),
        ] {
            assert_eq!(encode_segment(input), expected, "{input}");
        }
    }
}
