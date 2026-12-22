//! HashiCorp Vault KV secrets.
//!
//! - `*` discovers every secret below the configured path, one directory
//!   listing at a time, to a directory depth of 10. A listing is
//!   `GET …?list=true`.
//! - Other keys are read one request each, in order. A key that ends in
//!   `?version={n}` reads that KV v2 version.
//! - A secret's fields are flattened as already-decoded data: leaves only,
//!   with no secret holding the whole document. Number leaves keep their
//!   exact digits.
//!
//! Requests send `X-Vault-Token`, and `X-Vault-Namespace` when a namespace
//! is set. Path segments are percent-encoded.

use std::fmt;

use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::diag::{
    Action, DepthKind, ProviderFailure, subject_directory, subject_entry,
    subject_entry_of_directory,
};
use super::extract::{NamedSecret, flatten_value, is_null, is_object, json_string};
use super::http::{Http, Response, http_status};
use super::manager::{LoadContext, ProviderSession, SecretProvider, complete_read};

/// The provider's key in diagnostics.
const KEY: &str = "vault";
/// Directories this many levels below the root are not listed.
const MAX_DIRECTORY_DEPTH: usize = 10;
const DEFAULT_HOST: &str = "http://127.0.0.1:8200";
const DEFAULT_ENGINE: &str = "secret";
const DEFAULT_VERSION: u8 = 2;

const NOT_CONFIGURED: &str = "authentication not configured";
const INVALID_METADATA: &str = "invalid secret metadata";
const UNEXPECTED_RESPONSE: &str = "unexpected response";
/// A KV v2 secret whose current version is deleted or destroyed.
const NO_CURRENT_VERSION: &str = "no current version";

/// Settings for [`Vault`].
#[derive(Clone)]
pub struct VaultConfig {
    /// The Vault base URL, such as `https://vault.example.com:8200`.
    pub host: String,
    /// The token sent as `X-Vault-Token`. Empty fails the provider with
    /// `authentication not configured`, before any request.
    pub token: Zeroizing<String>,
    /// The Vault Enterprise namespace. `None`, empty or `"0"` sends no
    /// `X-Vault-Namespace` header.
    pub namespace: Option<String>,
    /// The KV engine's mount path, such as `secret`.
    pub engine: String,
    /// The directory below the mount that keys and discovery start from.
    /// Leading and trailing `/` are ignored. Loaded secrets are named
    /// relative to it.
    pub path: String,
    /// `2` for KV v2; any other value means KV v1.
    pub version: u8,
    /// The secrets to load: `*` anywhere (the default) discovers all of them.
    pub keys: Vec<String>,
}

impl VaultConfig {
    /// From the environment:
    ///
    /// - `VAULT_ADDR`, default `http://127.0.0.1:8200`;
    /// - `VAULT_TOKEN`;
    /// - `VAULT_NAMESPACE`;
    /// - `VAULT_ENGINE`, default `secret`;
    /// - `VAULT_PATH`, default `""`;
    /// - `VAULT_KV_VERSION`, default `2`: read as PHP's `(int)` cast does, and
    ///   any value other than 2 means KV v1;
    ///
    /// and the keys `["*"]`. A token or namespace that is unset, empty or
    /// `"0"` counts as unset, as PHP's `empty()` has it. An empty
    /// `VAULT_ADDR`, `VAULT_ENGINE` or `VAULT_KV_VERSION` takes the default.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let set = |name: &str| lookup(name).filter(|v| !v.is_empty());
        let filled = |name: &str| set(name).filter(|v| v != "0");
        let version = match set("VAULT_KV_VERSION") {
            None => DEFAULT_VERSION,
            Some(v) if php_int_is_2(&v) => 2,
            Some(_) => 1,
        };
        Self {
            host: set("VAULT_ADDR").unwrap_or_else(|| DEFAULT_HOST.to_owned()),
            token: Zeroizing::new(filled("VAULT_TOKEN").unwrap_or_default()),
            namespace: filled("VAULT_NAMESPACE"),
            engine: set("VAULT_ENGINE").unwrap_or_else(|| DEFAULT_ENGINE.to_owned()),
            path: lookup("VAULT_PATH").unwrap_or_default(),
            version,
            keys: vec!["*".to_owned()],
        }
    }
}

impl fmt::Debug for VaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultConfig")
            .field("host", &self.host)
            .field("token", &"<redacted>")
            .field("namespace", &self.namespace)
            .field("engine", &self.engine)
            .field("path", &self.path)
            .field("version", &self.version)
            .field("keys", &self.keys)
            .finish()
    }
}

/// Secrets from a HashiCorp Vault KV engine, v1 or v2. Its key in
/// diagnostics is `vault`.
///
/// In discovery, each failure is one warning and the rest still loads:
///
/// - an unlistable directory: `failed to list directory '{dir}/'` (or
///   `failed to list secrets` for the root), and nothing below it;
/// - an entry that is not a non-empty name: `failed to list entry {n}`
///   (or `entry {n} of directory '{dir}/'`): `invalid secret metadata`;
/// - an unreadable secret: `failed to retrieve secret '{path}'`;
///   a listed KV v2 secret whose current version is deleted or destroyed
///   has nothing to load and is skipped without a warning (named in
///   `keys`, it is `no current version`);
/// - a directory 10 levels down: `Vault path '{path}' exceeds the maximum
///   directory depth of 10`.
///
/// A listing must contain a `data.keys` array. Reads require `data` (v1)
/// or `data.data` (v2). An explicit null or empty object has no fields.
/// Missing paths and malformed envelopes count as provider failures.
///
/// A secret `app` and a directory `app/` are separate entries.
///
/// ureq, the HTTP client, logs each request and response byte for byte at
/// `TRACE`, tokens and secret values included, as hex rows no scrubber can
/// match. `ScrubLogger` and `ScrubMakeWriter` drop those records; any other
/// log route must keep `ureq*` targets below `TRACE`.
#[derive(Debug)]
pub struct Vault {
    config: VaultConfig,
}

impl Vault {
    /// Configure the provider. Requests begin when [`crate::Scrubber::load_secrets`] runs.
    pub fn new(config: VaultConfig) -> Self {
        Self { config }
    }
}

impl SecretProvider for Vault {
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
        let config = &self.config;
        if config.token.is_empty() {
            return Err(ProviderFailure::new(NOT_CONFIGURED, Action::Load));
        }
        Ok(Box::new(Session {
            http: Http::new(),
            token: config.token.as_str(),
            namespace: config
                .namespace
                .as_deref()
                .filter(|ns| !ns.is_empty() && *ns != "0"),
            kv2: config.version == 2,
            mount: format!(
                "{}/v1/{}/",
                config.host.trim_end_matches('/'),
                encode_path(&config.engine)
            ),
            root: &config.path,
        }))
    }
}

struct Session<'a> {
    http: Http,
    /// Borrowed from the config's zeroed string, so no copy is made here.
    token: &'a str,
    namespace: Option<&'a str>,
    kv2: bool,
    /// `{host}/v1/{engine}/`.
    mount: String,
    /// The configured base path.
    root: &'a str,
}

/// Why a secret could not be read.
enum ReadError {
    /// The read itself failed; the caller names the secret.
    Failed(ProviderFailure),
    /// A strict-mode warning: return it as it is.
    Stopped(ProviderFailure),
}

impl Session<'_> {
    /// The URL of `path` below the base path: its listing or its read. A
    /// read of a configured `key` that ends in `?version={n}` asks for that
    /// version; any other `?`, and any in a listed name, is part of the
    /// name.
    fn url(&self, path: &str, list: bool, key: bool) -> String {
        let (path, version) = match split_version(path) {
            Some((path, version)) if key && !list => (path, Some(version)),
            _ => (path, None),
        };
        let full = format!("{}/{path}", self.root.trim_matches('/'));
        let full = full.trim_matches('/');
        let kind = match (self.kv2, list) {
            (true, true) => "metadata/",
            (true, false) => "data/",
            (false, _) => "",
        };
        let query = match (list, version) {
            (true, _) => "?list=true".to_owned(),
            (false, Some(version)) => format!("?version={version}"),
            (false, None) => String::new(),
        };
        format!("{}{kind}{}{query}", self.mount, encode_path(full))
    }

    fn headers(&self) -> Vec<(&str, &str)> {
        let mut headers = vec![("X-Vault-Token", self.token)];
        if let Some(namespace) = self.namespace {
            headers.push(("X-Vault-Namespace", namespace));
        }
        headers
    }

    fn get(&self, url: &str) -> Result<Response, &'static str> {
        self.http.get(url, &self.headers(), None)
    }

    /// Read `url`: its 2xx answer, or the category of its failure. KV v2
    /// answers a deleted or destroyed current version with 404, the
    /// version's metadata and no data; a path never written has no
    /// metadata.
    fn get_secret(&self, url: &str) -> Result<Response, &'static str> {
        let response = self.http.get_answer(url, &self.headers(), None)?;
        if (200..300).contains(&response.status) {
            return Ok(response);
        }
        if response.status == 404 && self.kv2 && says_deleted(&response) {
            return Err(NO_CURRENT_VERSION);
        }
        Err(http_status(response.status))
    }

    /// The entries of the directory, preserving invalid rows for diagnostics.
    fn list(&self, dir: &str) -> Result<Vec<Option<String>>, &'static str> {
        let response = self.get(&self.url(dir, true, false))?;
        let keys = response
            .raw_at(&["data", "keys"])?
            .ok_or(UNEXPECTED_RESPONSE)?;
        let items: Vec<&RawValue> =
            serde_json::from_str(keys.get()).map_err(|_| UNEXPECTED_RESPONSE)?;
        Ok(items.into_iter().map(json_string).collect())
    }

    /// Read the secret at `path`, a configured `key` or a listed name, and
    /// flatten its fields under that name.
    fn read(
        &self,
        path: &str,
        key: bool,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ReadError> {
        cx.check_deadline().map_err(ReadError::Stopped)?;
        let failed = |category: &'static str| {
            ReadError::Failed(ProviderFailure::new(category, Action::Retrieve))
        };
        let response = self
            .get_secret(&self.url(path, false, key))
            .map_err(failed)?;
        let fields: &[&str] = if self.kv2 {
            &["data", "data"]
        } else {
            &["data"]
        };
        let data = response
            .raw_at(fields)
            .map_err(failed)?
            .filter(|v| v.get().starts_with('{') || v.get() == "null")
            .ok_or_else(|| failed(UNEXPECTED_RESPONSE))?;
        let mut stopped = false;
        let mut warn = |f: ProviderFailure| {
            let result = cx.warn(f);
            stopped |= result.is_err();
            result
        };
        let result = flatten_value(path, data, &mut warn);
        result.map_err(|f| {
            if stopped {
                ReadError::Stopped(f)
            } else {
                ReadError::Failed(f)
            }
        })
    }

    /// Load every secret below `dir` (no trailing slash; `""` for the root),
    /// `depth` directories below the root.
    fn discover(
        &self,
        dir: &str,
        depth: usize,
        out: &mut Vec<NamedSecret>,
        cx: &mut LoadContext<'_>,
    ) -> Result<(), ProviderFailure> {
        if depth >= MAX_DIRECTORY_DEPTH {
            // Named without a provider, as PHP warns it; the manager adds
            // it to a strict-mode failure.
            cx.warn(ProviderFailure::depth(
                DepthKind::Directory,
                dir,
                MAX_DIRECTORY_DEPTH,
            ))?;
            return Ok(());
        }
        cx.check_deadline()?;
        let entries = match self.list(dir) {
            Ok(entries) => entries,
            Err(category) => {
                let f = ProviderFailure::new(category, Action::List).provider(KEY);
                let f = if dir.is_empty() {
                    f
                } else {
                    f.subject(subject_directory(&format!("{dir}/")))
                };
                cx.warn(f)?;
                return Ok(());
            }
        };
        for (index, entry) in entries.into_iter().enumerate() {
            let Some(entry) = entry.filter(|e| !e.trim_end_matches('/').is_empty()) else {
                let subject = if dir.is_empty() {
                    subject_entry(index + 1)
                } else {
                    subject_entry_of_directory(index + 1, dir)
                };
                cx.warn(
                    ProviderFailure::new(INVALID_METADATA, Action::List)
                        .provider(KEY)
                        .subject(subject),
                )?;
                continue;
            };
            let name = entry.trim_end_matches('/');
            let full = if dir.is_empty() {
                name.to_owned()
            } else {
                format!("{dir}/{name}")
            };
            if entry.ends_with('/') {
                self.discover(&full, depth + 1, out, cx)?;
                continue;
            }
            match self.read(&full, false, cx) {
                Ok(secrets) => out.extend(secrets),
                Err(ReadError::Stopped(f)) => return Err(f),
                // Listed, but nothing to load: not a failure.
                Err(ReadError::Failed(f)) if f.category() == NO_CURRENT_VERSION => {}
                Err(ReadError::Failed(f)) => cx.warn(complete_read(f, KEY, &full))?,
            }
        }
        Ok(())
    }
}

impl ProviderSession for Session<'_> {
    fn load_all(&mut self, cx: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        let mut out = Vec::new();
        self.discover("", 0, &mut out, cx)?;
        Ok(out)
    }

    fn load_key(
        &mut self,
        key: &str,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ProviderFailure> {
        // A failure without a subject is completed by the manager as
        // `failed to retrieve secret '{key}'`.
        self.read(key, true, cx).map_err(|e| match e {
            ReadError::Failed(f) | ReadError::Stopped(f) => f,
        })
    }
}

/// `path` without a trailing `?version={n}` (one or more ASCII digits),
/// and `n`; `None` when it does not end in one.
fn split_version(path: &str) -> Option<(&str, &str)> {
    let (path, version) = path.rsplit_once("?version=")?;
    (!version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())).then_some((path, version))
}

/// Whether a 404 says the secret's current version is deleted or
/// destroyed: `data.metadata` is an object and `data.data` is missing or
/// null.
fn says_deleted(response: &Response) -> bool {
    let has_metadata =
        matches!(response.raw_at(&["data", "metadata"]), Ok(Some(m)) if is_object(m));
    let has_data = match response.raw_at(&["data", "data"]) {
        Ok(Some(d)) => !is_null(d),
        Ok(None) => false,
        Err(_) => return false,
    };
    has_metadata && !has_data
}

/// Percent-encode every byte of `path` that is not a pchar (RFC 3986:
/// unreserved, sub-delims, `:` or `@`) or `/`. A `%` is always encoded:
/// Vault names are raw, never already encoded.
fn encode_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            );
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// Whether PHP's `(int)` cast of `s` is 2. PHP reads the longest numeric
/// prefix after leading whitespace (`2`, `2.9`, `0.2e1`, `2abc` are all 2)
/// and truncates it toward zero.
fn php_int_is_2(s: &str) -> bool {
    let s = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C']);
    let bytes = s.as_bytes();
    let digits = |from: usize| {
        bytes.get(from..).map_or(0, |rest| {
            rest.iter().take_while(|b| b.is_ascii_digit()).count()
        })
    };
    let mut end = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let whole = digits(end);
    end += whole;
    let mut fraction = 0;
    if bytes.get(end) == Some(&b'.') {
        fraction = digits(end + 1);
        if whole + fraction > 0 {
            end += 1 + fraction;
        }
    }
    if whole + fraction == 0 {
        return false;
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
        let exponent = digits(end + 1 + sign);
        if exponent > 0 {
            end += 1 + sign + exponent;
        }
    }
    s.get(..end)
        .and_then(|prefix| prefix.parse::<f64>().ok())
        .is_some_and(|v| v.trunc() == 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &'static [(&'static str, &'static str)]) -> VaultConfig {
        VaultConfig::from_lookup(move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn from_env_defaults() {
        let c = env(&[]);
        assert_eq!(c.host, "http://127.0.0.1:8200");
        assert_eq!(c.token.as_str(), "");
        assert_eq!(c.namespace, None);
        assert_eq!(c.engine, "secret");
        assert_eq!(c.path, "");
        assert_eq!(c.version, 2);
        assert_eq!(c.keys, ["*"]);

        let c = env(&[
            ("VAULT_ADDR", "https://vault.example.com"),
            ("VAULT_TOKEN", "hvs.1"),
            ("VAULT_NAMESPACE", "team-a"),
            ("VAULT_ENGINE", "kv"),
            ("VAULT_PATH", "myapp/production"),
            ("VAULT_KV_VERSION", "1"),
        ]);
        assert_eq!(c.host, "https://vault.example.com");
        assert_eq!(c.token.as_str(), "hvs.1");
        assert_eq!(c.namespace.as_deref(), Some("team-a"));
        assert_eq!(c.engine, "kv");
        assert_eq!(c.path, "myapp/production");
        assert_eq!(c.version, 1);

        // Empty values take the defaults.
        let c = env(&[
            ("VAULT_ADDR", ""),
            ("VAULT_ENGINE", ""),
            ("VAULT_KV_VERSION", ""),
        ]);
        assert_eq!(c.host, "http://127.0.0.1:8200");
        assert_eq!(c.engine, "secret");
        assert_eq!(c.version, 2);
    }

    #[test]
    fn from_env_empty_token_and_namespace_are_unset() {
        for value in ["", "0"] {
            let vars: &'static [(&str, &str)] = if value.is_empty() {
                &[("VAULT_TOKEN", ""), ("VAULT_NAMESPACE", "")]
            } else {
                &[("VAULT_TOKEN", "0"), ("VAULT_NAMESPACE", "0")]
            };
            let c = env(vars);
            assert_eq!(c.token.as_str(), "", "{value:?}");
            assert_eq!(c.namespace, None, "{value:?}");
        }
    }

    #[test]
    fn kv_version_follows_php_int_cast() {
        for (input, v2) in [
            ("2", true),
            (" 2", true),
            ("\t2 ", true),
            ("+2", true),
            ("02", true),
            ("2.9", true),
            ("2.", true),
            ("0.2e1", true),
            ("2abc", true),
            ("2e", true),
            ("1", false),
            ("0", false),
            ("3", false),
            ("2e1", false),
            ("-2", false),
            (".2", false),
            ("v2", false),
            ("two", false),
            (".", false),
            ("+", false),
        ] {
            assert_eq!(php_int_is_2(input), v2, "{input:?}");
        }
    }

    #[test]
    fn paths_are_encoded_as_pchar() {
        for (input, expected) in [
            ("secret", "secret"),
            ("a b/c", "a%20b/c"),
            ("x?y#z%", "x%3Fy%23z%25"),
            ("ok:@+!$&'()*,;=-._~", "ok:@+!$&'()*,;=-._~"),
            ("caf\u{e9}", "caf%C3%A9"),
            ("\u{1b}\n\"<>\\^`{|}", "%1B%0A%22%3C%3E%5C%5E%60%7B%7C%7D"),
        ] {
            assert_eq!(encode_path(input), expected, "{input}");
        }
    }

    #[test]
    fn config_debug_hides_the_token() {
        let mut c = env(&[("VAULT_TOKEN", "hvs.token-sentinel-3d9a")]);
        c.namespace = Some("ns".into());
        let shown = format!("{c:?}");
        assert!(!shown.contains("hvs.token-sentinel-3d9a"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
}
