//! The blocking HTTP layer the secret providers share.
//!
//! - rustls with the OS trust store (`rustls-platform-verifier`); the crypto
//!   provider is aws-lc-rs, preferring post-quantum key exchange.
//! - Each request has a 10 s connect timeout and a 30 s total timeout unless
//!   the caller gives its own.
//! - Redirects are never followed: a 3xx is `unexpected redirect`.
//! - Bodies are capped at 16 MiB (`response too large`).
//! - Ordinary requests use the proxy named by the environment, as ureq reads
//!   it; [`Http::get_no_proxy`] never uses one.
//!
//! Every failure is a fixed category. The caller builds the
//! `ProviderFailure`, with its own action and subject. Nothing here logs or
//! prints a URL, header, token or body.

use std::fmt;
use std::io::{self, Read};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde_json::value::RawValue;
use ureq::Agent;
use ureq::http::Response as HttpResponse;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Body, Proxy};
use zeroize::Zeroizing;

use super::extract::{object_get, within_decoder_limits};

/// The largest body read: 16 MiB.
const MAX_BODY: usize = 16_777_216;

/// The most pages a paginated walk requests.
#[cfg(any(feature = "gitlab", feature = "azure", feature = "gcp"))]
pub(crate) const MAX_PAGES: usize = 200;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

const TIMED_OUT: &str = "request timed out";
const CONNECTION_FAILED: &str = "connection failed";
const INVALID_JSON: &str = "invalid JSON response";
const UNEXPECTED_REDIRECT: &str = "unexpected redirect";
const TOO_LARGE: &str = "response too large";

/// A blocking HTTP client for one provider load.
pub(crate) struct Http {
    agent: Agent,
    /// The same configuration with no proxy, for metadata endpoints.
    #[cfg(any(feature = "azure", feature = "gcp"))]
    direct: Agent,
}

impl fmt::Debug for Http {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Http")
    }
}

impl Http {
    /// A client whose ordinary requests use the proxy the environment names
    /// (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, lower case too, and
    /// `NO_PROXY`).
    pub(crate) fn new() -> Self {
        Self::with_proxy(Proxy::try_from_env())
    }

    fn with_proxy(proxy: Option<Proxy>) -> Self {
        Self {
            agent: agent(proxy),
            #[cfg(any(feature = "azure", feature = "gcp"))]
            direct: agent(None),
        }
    }

    /// `GET url` with `headers`. `timeout` replaces the 30 s total.
    pub(crate) fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> Result<Response, &'static str> {
        get(&self.agent, url, headers, timeout, false)
    }

    /// As [`Http::get`], but a 4xx or 5xx status is answered too, with its
    /// body, for a caller that tells failures apart by what they say. Check
    /// [`Response::status`], and use [`http_status`] for its category.
    #[cfg(any(feature = "vault", feature = "gcp"))]
    pub(crate) fn get_answer(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> Result<Response, &'static str> {
        get(&self.agent, url, headers, timeout, true)
    }

    /// As [`Http::get`], never through a proxy: for endpoints local to the
    /// host, which a proxy cannot reach or must not see. These are the Azure
    /// IMDS and the GCP metadata server, which are link-local, and Azure's
    /// node-local managed identity endpoint (`IDENTITY_ENDPOINT`).
    #[cfg(any(feature = "azure", feature = "gcp"))]
    pub(crate) fn get_no_proxy(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> Result<Response, &'static str> {
        get(&self.direct, url, headers, timeout, false)
    }

    /// `POST url` with `form` as `application/x-www-form-urlencoded`. The
    /// encoded body, which may hold a client secret, is zeroed after use.
    #[cfg(feature = "azure")]
    pub(crate) fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> Result<Response, &'static str> {
        let body = encode_form(form);
        let request = self
            .agent
            .post(url)
            .content_type("application/x-www-form-urlencoded")
            .config()
            .timeout_global(Some(timeout.unwrap_or(DEFAULT_TIMEOUT)))
            .build();
        finish(request.send(body.as_bytes()), false)
    }
}

fn agent(proxy: Option<Proxy>) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    Agent::config_builder()
        .proxy(proxy)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(DEFAULT_TIMEOUT))
        .tls_config(tls)
        .build()
        .new_agent()
}

fn get(
    agent: &Agent,
    url: &str,
    headers: &[(&str, &str)],
    timeout: Option<Duration>,
    errors: bool,
) -> Result<Response, &'static str> {
    let mut request = agent.get(url);
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    let request = request
        .config()
        .timeout_global(Some(timeout.unwrap_or(DEFAULT_TIMEOUT)))
        .build();
    finish(request.call(), errors)
}

/// Map a completed exchange to a [`Response`] or a category. A status that
/// is not 2xx is its `HTTP {status}` category, unless `errors` asks for the
/// response itself; a redirect never is.
fn finish(
    result: Result<HttpResponse<Body>, ureq::Error>,
    errors: bool,
) -> Result<Response, &'static str> {
    let mut response = result.map_err(category)?;
    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        return Err(UNEXPECTED_REDIRECT);
    }
    if !(200..300).contains(&status) && !errors {
        return Err(http_status(status));
    }
    let links = response
        .headers()
        .get_all("link")
        .iter()
        .filter_map(|value| std::str::from_utf8(value.as_bytes()).ok())
        .map(str::to_owned)
        .collect();
    let body = read_capped(&mut response.body_mut().as_reader())?;
    Ok(Response {
        status,
        body,
        links,
    })
}

fn category(error: ureq::Error) -> &'static str {
    match error {
        ureq::Error::Timeout(_) => TIMED_OUT,
        ureq::Error::Io(e) if e.kind() == io::ErrorKind::TimedOut => TIMED_OUT,
        _ => CONNECTION_FAILED,
    }
}

/// `HTTP {status}`, for any status code ureq accepts (100 to 999).
pub(crate) fn http_status(status: u16) -> &'static str {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| (100..1000).map(|code| format!("HTTP {code}")).collect());
    usize::from(status)
        .checked_sub(100)
        .and_then(|i| names.get(i))
        .map_or(CONNECTION_FAILED, String::as_str)
}

/// Read at most [`MAX_BODY`] bytes into a zeroed buffer. The buffer grows by
/// copying into a new zeroed buffer, so no reallocation leaves a copy of the
/// body behind.
fn read_capped(reader: &mut impl Read) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut body = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let mut limited = reader.take(MAX_BODY as u64 + 1);
    loop {
        let n = match limited.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(category(ureq::Error::from(e))),
        };
        if body.len() + n > MAX_BODY {
            return Err(TOO_LARGE);
        }
        if body.capacity() - body.len() < n {
            let wanted = (body.len() + n).max(body.capacity() * 2).min(MAX_BODY);
            let mut bigger = Zeroizing::new(Vec::with_capacity(wanted));
            bigger.extend_from_slice(&body);
            body = bigger;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

/// `application/x-www-form-urlencoded`, built in place in a zeroed string.
#[cfg(feature = "azure")]
fn encode_form(form: &[(&str, &str)]) -> Zeroizing<String> {
    fn keep(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_')
    }
    fn encoded_len(s: &str) -> usize {
        s.bytes()
            .map(|b| if keep(b) || b == b' ' { 1 } else { 3 })
            .sum()
    }
    fn push(out: &mut String, s: &str) {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for b in s.bytes() {
            if keep(b) {
                out.push(char::from(b));
            } else if b == b' ' {
                out.push('+');
            } else {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0x0F)]));
            }
        }
    }
    let len = form
        .iter()
        .map(|(k, v)| encoded_len(k) + 1 + encoded_len(v))
        .sum::<usize>()
        + form.len().saturating_sub(1);
    let mut out = Zeroizing::new(String::with_capacity(len));
    for (i, (key, value)) in form.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        push(&mut out, key);
        out.push('=');
        push(&mut out, value);
    }
    out
}

/// `Bearer {token}`, built in place in a zeroed string.
#[cfg(any(feature = "gitlab", feature = "azure", feature = "gcp"))]
pub(crate) fn bearer(token: &str) -> Zeroizing<String> {
    let mut header = Zeroizing::new(String::with_capacity("Bearer ".len() + token.len()));
    header.push_str("Bearer ");
    header.push_str(token);
    header
}

/// Percent-encode every byte that is not unreserved (RFC 3986), so the text
/// is always exactly one path segment or one query value.
#[cfg(any(feature = "azure", feature = "gcp"))]
pub(crate) fn encode_unreserved(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// A response: 2xx, unless it came from [`Http::get_answer`].
///
/// `Debug` shows the status and the body's length only.
pub(crate) struct Response {
    pub(crate) status: u16,
    /// The body, at most 16 MiB, zeroed on drop.
    pub(crate) body: Zeroizing<Vec<u8>>,
    /// Every `Link` header value that is valid UTF-8, in order.
    // Read by the GitLab provider only: a build without it never reads this.
    #[cfg_attr(not(any(test, feature = "gitlab")), allow(dead_code))]
    pub(crate) links: Vec<String>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl Response {
    /// The body as JSON, without decoding it. `invalid JSON response` if it
    /// is not UTF-8, not JSON, nested more than 512 levels, or holds an
    /// unpaired surrogate escape: whatever PHP's `json_decode` refuses.
    pub(crate) fn raw(&self) -> Result<&RawValue, &'static str> {
        let text = std::str::from_utf8(&self.body).map_err(|_| INVALID_JSON)?;
        if !within_decoder_limits(text) {
            return Err(INVALID_JSON);
        }
        serde_json::from_str(text).map_err(|_| INVALID_JSON)
    }

    /// A present JSON null is distinct from a missing field.
    pub(crate) fn raw_at(&self, path: &[&str]) -> Result<Option<&RawValue>, &'static str> {
        let root = self.raw()?;
        Ok(path.iter().try_fold(root, |v, key| object_get(v, key)))
    }

    /// The string at `path`, a list of object keys from the top (the last
    /// value wins where a key repeats), decoded into a zeroed string.
    ///
    /// `Err` is the category of a body that is not JSON (as for
    /// [`Response::raw`]). `Ok(None)` means the path is missing or does not
    /// end at a string; the caller chooses the category.
    // Not used by the Vault provider: a Vault-only build never calls this.
    #[cfg_attr(
        not(any(test, feature = "gitlab", feature = "azure", feature = "gcp")),
        allow(dead_code)
    )]
    pub(crate) fn str_at(&self, path: &[&str]) -> Result<Option<Zeroizing<String>>, &'static str> {
        let Some(value) = self.raw_at(path)? else {
            return Ok(None);
        };
        if !value.get().starts_with('"') {
            return Ok(None);
        }
        // An escaped string passes through serde_json's scratch buffer,
        // which is not zeroed; the result is moved, not copied.
        let text: String = serde_json::from_str(value.get()).map_err(|_| INVALID_JSON)?;
        Ok(Some(Zeroizing::new(text)))
    }
}

/// `scheme://host:port`, lower-cased, with the scheme's default port filled
/// in (443 for https, 80 for http; none for other schemes), as PHP's
/// GitLab provider computes it. `None` for a relative URL, a URL with no
/// host, one with userinfo, or one whose port is not a number from 0 to
/// 65535 (PHP's `parse_url` refuses those); `None` never matches anything.
/// An empty port (`https://h:/`) is the default port, as in PHP.
#[cfg(any(feature = "gitlab", feature = "azure"))]
pub(crate) fn origin(url: &str) -> Option<String> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    // `port_u16` gives `None` for a port that does not parse, which would
    // fall back to the default port: read the port segment instead. It
    // follows the host, which keeps its brackets when it is IPv6.
    let explicit = match authority.as_str().get(host.len()..)? {
        "" | ":" => None,
        rest => Some(rest.strip_prefix(':')?.parse::<u16>().ok()?),
    };
    let port = explicit.or(match scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    });
    let port = port.map(|p| p.to_string()).unwrap_or_default();
    Some(format!("{scheme}://{}:{port}", host.to_ascii_lowercase()))
}

/// The URL of the first `rel="next"` link across `headers` (each a `Link`
/// header value), as PHP's GitLab client finds it.
///
/// Links are split at a comma followed by optional whitespace and `<`, so a
/// comma inside a URL is kept. Each link is `<url>` then parameters; the
/// first `rel` parameter, quoted or not and matched case-insensitively,
/// names the relations, and `next` must be one of its whitespace-separated
/// tokens. The URL is returned as given, relative or not.
#[cfg(feature = "gitlab")]
pub(crate) fn next_link(headers: &[String]) -> Option<String> {
    headers
        .iter()
        .flat_map(|header| split_links(header))
        .find_map(|link| {
            let (url, params) = parse_link(link)?;
            let rel = rel_param(params)?;
            rel.to_ascii_lowercase()
                .split(is_pcre_space)
                .any(|token| token == "next")
                .then(|| url.to_owned())
        })
}

/// PCRE's `\s` without the `u` flag.
#[cfg(feature = "gitlab")]
fn is_pcre_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// `preg_split('/,\s*(?=<)/', header)`.
#[cfg(feature = "gitlab")]
fn split_links(header: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in header.char_indices() {
        if c != ',' || i < start {
            continue;
        }
        let rest = &header[i + 1..];
        let after = rest.trim_start_matches(is_pcre_space);
        if after.starts_with('<') {
            parts.push(&header[start..i]);
            start = header.len() - after.len();
        }
    }
    parts.push(&header[start..]);
    parts
}

/// `/^\s*<([^>]*)>(.*)$/s`: the URL and the text after it.
#[cfg(feature = "gitlab")]
fn parse_link(link: &str) -> Option<(&str, &str)> {
    let link = link.trim_start_matches(is_pcre_space).strip_prefix('<')?;
    let end = link.find('>')?;
    Some((&link[..end], &link[end + 1..]))
}

/// The capture of `/;\s*rel\s*=\s*"?([^";]*)"?/i` in `params`.
#[cfg(feature = "gitlab")]
fn rel_param(params: &str) -> Option<&str> {
    params.match_indices(';').find_map(|(i, _)| {
        let rest = params[i + 1..].trim_start_matches(is_pcre_space);
        let name = rest.get(..3)?;
        if !name.eq_ignore_ascii_case("rel") {
            return None;
        }
        let rest = rest[3..]
            .trim_start_matches(is_pcre_space)
            .strip_prefix('=')?;
        let rest = rest.trim_start_matches(is_pcre_space);
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        let end = rest.find(['"', ';']).unwrap_or(rest.len());
        Some(&rest[..end])
    })
}

/// The loop and cap guard of a paginated walk.
///
/// A next page is admitted only if its origin is the configured one, it was
/// not requested before, and fewer than 200 pages have been requested.
#[cfg(any(feature = "gitlab", feature = "azure"))]
pub(crate) struct PageGuard {
    seen: std::collections::HashSet<String>,
    pages: usize,
}

#[cfg(any(feature = "gitlab", feature = "azure"))]
impl PageGuard {
    /// A walk whose first page, already requested, is the absolute URL
    /// `first`.
    pub(crate) fn new(first: &str) -> Self {
        Self {
            seen: std::iter::once(first.to_owned()).collect(),
            pages: 1,
        }
    }

    /// Admit `next` as the next page to request, or refuse it:
    /// `refused a next page on another origin` when its [`origin`] is not
    /// `base_origin`, else `stopped following pages` when it was requested
    /// before or 200 pages have been. A refused URL is not counted.
    pub(crate) fn admit(&mut self, next: &str, base_origin: &str) -> Result<(), &'static str> {
        if origin(next).as_deref() != Some(base_origin) {
            return Err("refused a next page on another origin");
        }
        if self.seen.contains(next) || self.pages >= MAX_PAGES {
            return Err("stopped following pages");
        }
        self.seen.insert(next.to_owned());
        self.pages += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    /// Run blocking client code off the async runtime.
    async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    fn response(body: &[u8]) -> Response {
        Response {
            status: 200,
            body: Zeroizing::new(body.to_vec()),
            links: Vec::new(),
        }
    }

    /// A local port nothing listens on.
    fn dead_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn status_codes_map_to_categories() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ok"))
            .and(header("accept", "application/json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"a":"b"}"#)
                    .append_header("link", "<https://h/p2>; rel=\"next\"")
                    .append_header("link", "<https://h/p9>; rel=\"last\""),
            )
            .mount(&server)
            .await;
        for (p, status) in [
            ("/empty", 204),
            ("/missing", 404),
            ("/teapot", 418),
            ("/broken", 500),
            ("/moved", 301),
            ("/found", 302),
            ("/not-modified", 304),
        ] {
            Mock::given(path(p))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
        }
        let base = server.uri();
        let dead = dead_port();
        blocking(move || {
            let http = Http::new();
            let ok = http
                .get(
                    &format!("{base}/ok"),
                    &[("Accept", "application/json")],
                    None,
                )
                .unwrap();
            assert_eq!(ok.status, 200);
            assert_eq!(ok.body.as_slice(), br#"{"a":"b"}"#);
            assert_eq!(
                ok.links,
                [
                    "<https://h/p2>; rel=\"next\"",
                    "<https://h/p9>; rel=\"last\""
                ]
            );

            let empty = http.get(&format!("{base}/empty"), &[], None).unwrap();
            assert_eq!(empty.status, 204);
            assert!(empty.body.is_empty());

            let category = |p: &str| http.get(&format!("{base}{p}"), &[], None).unwrap_err();
            assert_eq!(category("/missing"), "HTTP 404");
            assert_eq!(category("/teapot"), "HTTP 418");
            assert_eq!(category("/broken"), "HTTP 500");
            assert_eq!(category("/moved"), "unexpected redirect");
            assert_eq!(category("/found"), "unexpected redirect");
            assert_eq!(category("/not-modified"), "unexpected redirect");
            assert_eq!(
                http.get(&format!("http://127.0.0.1:{dead}/x"), &[], None)
                    .unwrap_err(),
                "connection failed"
            );
            assert_eq!(
                http.get("not a url", &[], None).unwrap_err(),
                "connection failed"
            );
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stalled_server_times_out() {
        // No response at all within the timeout.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
            .mount(&server)
            .await;
        let base = server.uri();
        blocking(move || {
            let started = Instant::now();
            let got = Http::new().get(&format!("{base}/slow"), &[], Some(Duration::from_secs(1)));
            assert_eq!(got.unwrap_err(), "request timed out");
            assert!(started.elapsed() < Duration::from_secs(3));
        })
        .await;

        // Headers arrive, then the body stalls.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
            std::thread::sleep(Duration::from_secs(5));
        });
        blocking(move || {
            let started = Instant::now();
            let got = Http::new().get(
                &format!("http://127.0.0.1:{port}/body"),
                &[],
                Some(Duration::from_secs(1)),
            );
            assert_eq!(got.unwrap_err(), "request timed out");
            assert!(started.elapsed() < Duration::from_secs(3));
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn redirects_are_not_followed() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&b)
            .await;
        Mock::given(path("/temporary"))
            .respond_with(
                ResponseTemplate::new(307).insert_header("location", format!("{}/x", b.uri())),
            )
            .mount(&a)
            .await;
        Mock::given(path("/found"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("location", format!("{}/x", b.uri())),
            )
            .mount(&a)
            .await;
        let base = a.uri();
        blocking(move || {
            let http = Http::new();
            for p in ["/temporary", "/found"] {
                let got = http.get(&format!("{base}{p}"), &[("X-Vault-Token", "t")], None);
                assert_eq!(got.unwrap_err(), "unexpected redirect");
            }
        })
        .await;
        b.verify().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_oversized_body_is_refused() {
        let server = MockServer::start().await;
        Mock::given(path("/cap"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; MAX_BODY]))
            .mount(&server)
            .await;
        Mock::given(path("/over"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; MAX_BODY + 1]))
            .mount(&server)
            .await;
        let base = server.uri();
        blocking(move || {
            let http = Http::new();
            let cap = http.get(&format!("{base}/cap"), &[], None).unwrap();
            assert_eq!(cap.body.len(), 16_777_216);
            assert_eq!(
                http.get(&format!("{base}/over"), &[], None).unwrap_err(),
                "response too large"
            );
        })
        .await;
    }

    #[test]
    fn invalid_json_is_categorised() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        for bad in [
            &b"not json"[..],
            b"",
            b"{\"a\":",
            b"{\"a\":\"\xff\"}",
            br#"{"a":"\ud83d"}"#,
            br#"{"a":"\ude00"}"#,
            deep(513).as_bytes(),
        ] {
            let r = response(bad);
            assert_eq!(r.raw().unwrap_err(), "invalid JSON response");
            assert_eq!(r.str_at(&["a"]).unwrap_err(), "invalid JSON response");
        }
        assert!(response(deep(512).as_bytes()).raw().is_ok());
        assert_eq!(response(b" null ").raw().unwrap().get(), "null");

        let r = response(
            br#"{"auth":{"client_token":"s.tok"},"value":"a\"b\nc\u00e9","n":5,"x":"1","x":"2"}"#,
        );
        assert_eq!(
            r.str_at(&["auth", "client_token"])
                .unwrap()
                .unwrap()
                .as_str(),
            "s.tok"
        );
        assert_eq!(
            r.str_at(&["value"]).unwrap().unwrap().as_str(),
            "a\"b\nc\u{e9}"
        );
        assert_eq!(r.str_at(&["x"]).unwrap().unwrap().as_str(), "2");
        assert!(r.str_at(&["n"]).unwrap().is_none());
        assert!(r.str_at(&["auth"]).unwrap().is_none());
        assert!(r.str_at(&["missing"]).unwrap().is_none());
        assert!(r.str_at(&["auth", "missing"]).unwrap().is_none());
        assert!(response(br#""top""#).str_at(&[]).unwrap().is_some());
        assert!(response(br#"["a"]"#).str_at(&["0"]).unwrap().is_none());
    }

    #[test]
    fn response_debug_hides_the_body() {
        let r = Response {
            status: 200,
            body: Zeroizing::new(b"hunter2-secret-body".to_vec()),
            links: vec!["<https://h/secret-link>; rel=\"next\"".to_owned()],
        };
        let shown = format!("{r:?}");
        assert!(shown.contains("200"), "{shown}");
        assert!(shown.contains("19"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("secret-link"), "{shown}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn https_uses_the_platform_verifier() {
        // A TLS handshake against a plain-HTTP server fails cleanly: the
        // rustls configuration (provider and platform verifier) builds
        // without panicking.
        let server = MockServer::start().await;
        let https = server.uri().replacen("http://", "https://", 1);
        blocking(move || {
            let got = Http::new().get(&format!("{https}/x"), &[], Some(Duration::from_secs(5)));
            assert_eq!(got.unwrap_err(), "connection failed");
        })
        .await;
    }

    #[cfg(any(feature = "gitlab", feature = "azure", feature = "gcp"))]
    #[test]
    fn bearer_is_built_in_place() {
        let b = bearer("tok-123");
        assert_eq!(b.as_str(), "Bearer tok-123");
        assert_eq!(b.capacity(), b.len());
    }

    #[cfg(any(feature = "azure", feature = "gcp"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn get_no_proxy_never_uses_a_proxy() {
        let server = MockServer::start().await;
        Mock::given(path("/metadata"))
            .and(header("metadata", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let base = server.uri();
        let dead = dead_port();
        blocking(move || {
            // Ordinary requests go through the (dead) proxy; get_no_proxy
            // never does.
            let proxy = ureq::Proxy::new(&format!("http://127.0.0.1:{dead}")).unwrap();
            let http = Http::with_proxy(Some(proxy));
            let url = format!("{base}/metadata");
            assert_eq!(
                http.get(&url, &[("Metadata", "true")], None).unwrap_err(),
                "connection failed"
            );
            let direct = http
                .get_no_proxy(&url, &[("Metadata", "true")], Some(Duration::from_secs(1)))
                .unwrap();
            assert_eq!(direct.status, 200);
        })
        .await;
    }

    #[cfg(any(feature = "azure", feature = "gcp"))]
    #[test]
    fn unreserved_encoding() {
        assert_eq!(encode_unreserved("api-key_1.x~"), "api-key_1.x~");
        assert_eq!(encode_unreserved("a b?c/d#%"), "a%20b%3Fc%2Fd%23%25");
        assert_eq!(encode_unreserved("a+b/=:"), "a%2Bb%2F%3D%3A");
        assert_eq!(encode_unreserved("caf\u{e9}"), "caf%C3%A9");
    }

    #[cfg(feature = "azure")]
    #[tokio::test(flavor = "multi_thread")]
    async fn post_form_sends_an_encoded_form() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(wiremock::matchers::body_string(
                "grant_type=client_credentials&client_secret=a%2Bb+c%26d%3D%C3%A9%7E&scope=https%3A%2F%2Fvault.azure.net%2F.default",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"access_token":"t"}"#))
            .mount(&server)
            .await;
        Mock::given(path("/denied"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let base = server.uri();
        blocking(move || {
            let http = Http::new();
            let form = [
                ("grant_type", "client_credentials"),
                ("client_secret", "a+b c&d=\u{e9}~"),
                ("scope", "https://vault.azure.net/.default"),
            ];
            let got = http
                .post_form(&format!("{base}/token"), &form, None)
                .unwrap();
            assert_eq!(
                got.str_at(&["access_token"]).unwrap().unwrap().as_str(),
                "t"
            );
            assert_eq!(
                http.post_form(&format!("{base}/denied"), &form, None)
                    .unwrap_err(),
                "HTTP 401"
            );
        })
        .await;
    }

    #[cfg(any(feature = "gitlab", feature = "azure"))]
    #[test]
    fn origin_rules() {
        let base = origin("https://gitlab.example.com").unwrap();
        assert_eq!(base, "https://gitlab.example.com:443");
        assert_eq!(origin("https://gitlab.example.com:443"), Some(base.clone()));
        assert_eq!(origin("https://h"), origin("https://h:443"));
        assert_eq!(origin("http://h"), origin("http://h:80"));
        assert_eq!(origin("HTTPS://GitLab.Example.COM/x"), Some(base.clone()));
        assert_eq!(
            origin("https://gitlab.example.com/prefix/api/v4?x=1#f"),
            Some(base.clone())
        );
        assert_eq!(origin("http://h").as_deref(), Some("http://h:80"));
        assert_eq!(origin("https://h:8443").as_deref(), Some("https://h:8443"));
        assert_eq!(origin("https://h:0/x").as_deref(), Some("https://h:0"));
        assert_eq!(
            origin("https://h:65535").as_deref(),
            Some("https://h:65535")
        );
        assert_eq!(origin("https://h:/x").as_deref(), Some("https://h:443"));
        assert_eq!(
            origin("https://[::1]:8443/x").as_deref(),
            Some("https://[::1]:8443")
        );
        assert_eq!(
            origin("https://[::1]/x").as_deref(),
            Some("https://[::1]:443")
        );
        assert_eq!(
            origin("http://[FE80::1]:80").as_deref(),
            Some("http://[fe80::1]:80")
        );

        // Every refused example of digest §2.1 step 8.
        for refused in [
            "https://evil.example.net/api/v4/projects/42/variables?page=2",
            "https://gitlab.example.com.evil.net/api/v4/projects/42/variables?page=2",
            "https://gitlab.example.com@evil.example.net/x",
            "http://gitlab.example.com/api/v4/projects/42/variables?page=2",
            "https://gitlab.example.com:8443/api/v4/projects/42/variables?page=2",
            "/api/v4/projects/42/variables?page=2",
        ] {
            assert_ne!(origin(refused).as_deref(), Some(base.as_str()), "{refused}");
        }

        // No origin: relative, no host, or userinfo.
        for none in [
            "/api/v4/projects/42/variables?page=2",
            "api/v4/projects",
            "gitlab.example.com:443",
            "https://gitlab.example.com@evil.example.net/x",
            "https://user:pass@gitlab.example.com/x",
            "https://@gitlab.example.com/x",
            "https:///x",
            "",
            // A port that is not a u16 is refused, not defaulted.
            "https://gitlab.example.com:99999/x",
            "https://gitlab.example.com:abc/x",
            "https://gitlab.example.com:65536/x",
            "https://gitlab.example.com:-1/x",
            "https://[::1]:99999/x",
            "https://[::1]:abc/x",
        ] {
            assert_eq!(origin(none), None, "{none}");
        }
    }

    #[cfg(feature = "gitlab")]
    #[test]
    fn link_header_parsing() {
        let next = |headers: &[&str]| {
            let owned: Vec<String> = headers.iter().map(|h| (*h).to_owned()).collect();
            next_link(&owned)
        };
        // GitLab's own shape.
        assert_eq!(
            next(&[
                "<https://g/api?page=1>; rel=\"prev\", <https://g/api?page=3>; rel=\"next\", <https://g/api?page=9>; rel=\"last\""
            ])
            .as_deref(),
            Some("https://g/api?page=3")
        );
        // A comma inside a URL does not split links.
        assert_eq!(
            next(&["<https://g/a?x=1,2>; rel=\"next\""]).as_deref(),
            Some("https://g/a?x=1,2")
        );
        // Unquoted, upper case, and one of several relation tokens.
        assert_eq!(
            next(&["<https://g/n>; REL=NEXT"]).as_deref(),
            Some("https://g/n")
        );
        assert_eq!(
            next(&["<https://g/n>; rel = \"prefetch  Next\""]).as_deref(),
            Some("https://g/n")
        );
        assert_eq!(
            next(&["<https://g/n>; title=\"x\"; rel=\"next\""]).as_deref(),
            Some("https://g/n")
        );
        // Not next.
        assert_eq!(next(&["<https://g/n>; rel=\"nextpage\""]), None);
        assert_eq!(next(&["<https://g/n>; rel=\"last\""]), None);
        assert_eq!(next(&["<https://g/n>"]), None);
        assert_eq!(next(&["https://g/n; rel=\"next\""]), None);
        assert_eq!(next(&[]), None);
        // The first next across all headers wins.
        assert_eq!(
            next(&[
                "<https://g/a>; rel=\"last\"",
                "<https://g/b>; rel=\"next\"",
                "<https://g/c>; rel=\"next\""
            ])
            .as_deref(),
            Some("https://g/b")
        );
        // A relative URL is returned as given; the origin check refuses it.
        assert_eq!(
            next(&["</api/v4/projects/42/variables?page=2>; rel=\"next\""]).as_deref(),
            Some("/api/v4/projects/42/variables?page=2")
        );
    }

    #[cfg(any(feature = "gitlab", feature = "azure"))]
    #[test]
    fn page_guard_caps_and_loops() {
        let base = "https://g:443";
        let page =
            |n: usize| format!("https://g/api/v4/projects/42/variables?per_page=100&page={n}");
        let first = "https://g/api/v4/projects/42/variables?per_page=100";

        // 199 next links are admitted: 200 pages in all.
        let mut guard = PageGuard::new(first);
        for n in 2..=200 {
            assert_eq!(guard.admit(&page(n), base), Ok(()), "page {n}");
        }
        assert_eq!(
            guard.admit(&page(201), base),
            Err("stopped following pages")
        );

        // A URL already requested, the first one included, is a loop.
        let mut guard = PageGuard::new(first);
        assert_eq!(guard.admit(first, base), Err("stopped following pages"));
        assert_eq!(guard.admit(&page(2), base), Ok(()));
        assert_eq!(guard.admit(&page(2), base), Err("stopped following pages"));

        // Another origin is refused before the loop and cap checks.
        let mut guard = PageGuard::new(first);
        for refused in [
            "https://evil.example.net/x",
            "http://g/api/v4/projects/42/variables?per_page=100",
            "https://g:8443/x",
            "https://g@evil/x",
            "/api/v4/projects/42/variables?page=2",
        ] {
            assert_eq!(
                guard.admit(refused, base),
                Err("refused a next page on another origin"),
                "{refused}"
            );
        }
        // Refusals do not count as pages.
        assert_eq!(guard.admit(&page(2), base), Ok(()));
        assert_eq!(MAX_PAGES, 200);
    }
}
