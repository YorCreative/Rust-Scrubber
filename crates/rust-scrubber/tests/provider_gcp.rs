#![cfg(feature = "gcp")]

//! The GCP Secret Manager provider against a mock API and metadata server
//! (digest §2.4 and §3: GoogleSecretManagerTest,
//! GoogleSecretManagerClientTest, and the Google rows of
//! ProviderContractTest and ProviderFailureBoundaryTest). No test reaches
//! metadata.google.internal or Google: every config points its API and
//! metadata bases at a mock server.

use std::time::{Duration, Instant};

use scrubber::Scrubber;
use scrubber::secrets::{Gcp, GcpConfig, LoadPolicy, LoadSummary, SecretLoadError, SecretManager};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const TOKEN: &str = "direct-token-sentinel-1f2e";
const META_TOKEN: &str = "meta-token-sentinel-6a7b";

const LIST: &str = "/v1/projects/test-project/secrets";
const PROBE: &str = "/computeMetadata/v1/";
const META_TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";

const NOT_CONFIGURED: &str =
    "Scrubber: failed to load secrets from provider google: authentication not configured";
const AUTH_FAILED: &str =
    "Scrubber: failed to load secrets from provider google: authentication failed";
const STOPPED: &str =
    "Scrubber: failed to list secrets from provider google: stopped following pages";

/// A config with no token, project `test-project`, whose API is
/// `{server}/v1` and whose metadata server is `metadata`.
fn bare(server: &str, metadata: &str, keys: &[&str]) -> GcpConfig {
    GcpConfig {
        project_id: "test-project".to_owned(),
        access_token: Zeroizing::new(String::new()),
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        api_base: format!("{server}/v1"),
        metadata_base: metadata.to_owned(),
    }
}

/// [`bare`] on one server, with the direct access token [`TOKEN`].
fn config(server: &str, keys: &[&str]) -> GcpConfig {
    let mut c = bare(server, server, keys);
    c.access_token = Zeroizing::new(TOKEN.to_owned());
    c
}

fn strict() -> LoadPolicy {
    LoadPolicy {
        continue_on_failure: false,
        ..LoadPolicy::default()
    }
}

fn scrubber(config: GcpConfig, policy: LoadPolicy) -> Scrubber {
    Scrubber::builder()
        .secret_manager(SecretManager::new(policy).provider(Gcp::new(config)))
        .build()
        .unwrap()
}

/// Load `sc` off the async runtime.
async fn reload(sc: Scrubber) -> (Scrubber, Result<LoadSummary, SecretLoadError>) {
    tokio::task::spawn_blocking(move || {
        let result = sc.load_secrets();
        (sc, result)
    })
    .await
    .unwrap()
}

async fn load(
    config: GcpConfig,
    policy: LoadPolicy,
) -> (Scrubber, Result<LoadSummary, SecretLoadError>) {
    reload(scrubber(config, policy)).await
}

async fn load_ok(config: GcpConfig) -> (Scrubber, LoadSummary) {
    let (sc, result) = load(config, LoadPolicy::default()).await;
    (sc, result.unwrap())
}

async fn load_strict_err(config: GcpConfig) -> String {
    match load(config, strict()).await.1 {
        Err(SecretLoadError::Failed(message)) => message,
        other => panic!("expected a failed load, got {other:?}"),
    }
}

fn json_body(body: &Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body.to_string().into_bytes(), "application/json")
}

fn raw_body(status: u16, body: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_raw(body.as_bytes().to_vec(), "application/json")
}

/// Standard base64 with padding.
fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A listing row for `name`, as GCP lists it.
fn row(name: &str) -> Value {
    json!({
        "name": format!("projects/test-project/secrets/{name}"),
        "replication": {"automatic": {}},
        "createTime": "2026-01-01T00:00:00Z",
    })
}

/// A listing page body.
fn page_body(rows: Value, next: Option<&str>) -> ResponseTemplate {
    let mut body = json!({"secrets": rows, "totalSize": 3});
    if let Some(next) = next {
        body["nextPageToken"] = json!(next);
    }
    json_body(&body)
}

/// Answer the first listing page, sent with `token`.
async fn listing(server: &MockServer, token: &str, rows: Value, next: Option<&str>) {
    Mock::given(method("GET"))
        .and(path(LIST))
        .and(query_param("pageSize", "100"))
        .and(query_param_is_missing("pageToken"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(page_body(rows, next))
        .mount(server)
        .await;
}

/// Answer the listing page asked for with `page_token`.
async fn later_page(server: &MockServer, page_token: &str, body: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(LIST))
        .and(query_param("pageSize", "100"))
        .and(query_param("pageToken", page_token))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(body)
        .mount(server)
        .await;
}

/// Answer the read of `name`'s latest version, sent with `token`.
async fn read(server: &MockServer, token: &str, name: &str, body: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(format!("{LIST}/{name}/versions/latest:access")))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(body)
        .mount(server)
        .await;
}

/// An access response whose payload is `data`, as given.
fn access(data: &str) -> ResponseTemplate {
    json_body(&json!({
        "name": "projects/123456/secrets/answered-elsewhere/versions/7",
        "payload": {"data": data, "dataCrc32c": "1234567"},
    }))
}

/// Answer the read of `name` with `value`, base64-encoded.
async fn secret(server: &MockServer, token: &str, name: &str, value: &[u8]) {
    read(server, token, name, access(&b64(value))).await;
}

/// Answer the metadata probe with `status`.
async fn probe(server: &MockServer, status: u16) {
    Mock::given(method("GET"))
        .and(path(PROBE))
        .and(header("metadata-flavor", "Google"))
        .respond_with(ResponseTemplate::new(status).set_body_string("computeMetadata/"))
        .mount(server)
        .await;
}

/// Answer the metadata token request with `body`.
async fn meta_token(server: &MockServer, body: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(META_TOKEN_PATH))
        .and(header("metadata-flavor", "Google"))
        .respond_with(body)
        .mount(server)
        .await;
}

fn token_body(token: &str) -> ResponseTemplate {
    json_body(&json!({"access_token": token, "expires_in": 3599, "token_type": "Bearer"}))
}

/// The path and query of each request `server` received, in order.
async fn urls(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| match r.url.query() {
            Some(q) => format!("{}?{q}", r.url.path()),
            None => r.url.path().to_owned(),
        })
        .collect()
}

/// How many requests `server` received for `api_path`.
async fn hits(server: &MockServer, api_path: &str) -> usize {
    urls(server)
        .await
        .iter()
        .filter(|u| u.split('?').next() == Some(api_path))
        .count()
}

fn access_path(name: &str) -> String {
    format!("{LIST}/{name}/versions/latest:access")
}

/// A local port nothing listens on.
fn dead_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Mount a listing of `api-key`, `db-password` and `db-creds` and their
/// reads, all sent with [`TOKEN`].
async fn three_secrets(server: &MockServer) {
    listing(
        server,
        TOKEN,
        json!([row("api-key"), row("db-password"), row("db-creds")]),
        None,
    )
    .await;
    secret(server, TOKEN, "api-key", b"sk_live_abc123").await;
    secret(server, TOKEN, "db-password", b"super_secret_password").await;
    secret(
        server,
        TOKEN,
        "db-creds",
        br#"{"username":"admin","password":"secret123"}"#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn token_auth_lists_and_reads_under_v1() {
    let server = MockServer::start().await;
    let uri = server.uri();

    // A trailing slash on the API base is trimmed.
    for api_base in [format!("{uri}/v1"), format!("{uri}/v1/")] {
        server.reset().await;
        three_secrets(&server).await;
        let mut c = config(&uri, &["*"]);
        c.api_base = api_base;
        let (sc, summary) = load_ok(c).await;
        assert_eq!(
            summary.names,
            [
                "api-key",
                "db-password",
                "db-creds.username",
                "db-creds.password",
                "db-creds"
            ]
        );
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!(
            sc.scrub("sk_live_abc123 super_secret_password secret123"),
            "**redacted** **redacted** **redacted**"
        );
        // Every request is under /v1 (P4); a configured token needs no
        // metadata server.
        assert_eq!(
            urls(&server).await,
            [
                "/v1/projects/test-project/secrets?pageSize=100",
                "/v1/projects/test-project/secrets/api-key/versions/latest:access",
                "/v1/projects/test-project/secrets/db-password/versions/latest:access",
                "/v1/projects/test-project/secrets/db-creds/versions/latest:access",
            ]
        );
        for request in server.received_requests().await.unwrap() {
            assert_eq!(
                request.headers.get("content-type").unwrap(),
                "application/json"
            );
        }
    }

    // Configured keys are read one request each, with no listing. The
    // secret is named as requested, whatever the answer's own `name`.
    server.reset().await;
    secret(&server, TOKEN, "api-key", b"sk_live_abc123").await;
    let (sc, summary) = load_ok(config(&uri, &["api-key"])).await;
    assert_eq!(summary.names, ["api-key"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("key=sk_live_abc123"), "key=**redacted**");
    assert_eq!(urls(&server).await, [access_path("api-key")]);

    // GoogleSecretManagerTest: numeric, bool and null, and nested JSON.
    server.reset().await;
    for (name, value) in [
        (
            "db-config",
            r#"{"host":"localhost","port":5432,"timeout":30.5}"#,
        ),
        (
            "feature-flags",
            r#"{"enabled":true,"disabled":false,"empty":null,"api_key":"keep_this"}"#,
        ),
        (
            "nested-config",
            r#"{"database":{"host":"localhost","credentials":{"username":"admin","password":"secret123"}}}"#,
        ),
    ] {
        secret(&server, TOKEN, name, value.as_bytes()).await;
    }
    let (_, summary) = load_ok(config(
        &uri,
        &["db-config", "feature-flags", "nested-config"],
    ))
    .await;
    assert_eq!(
        summary.names,
        [
            "db-config.host",
            "db-config.port",
            "db-config.timeout",
            "db-config",
            "feature-flags.api_key",
            "feature-flags",
            "nested-config.database.host",
            "nested-config.database.credentials.username",
            "nested-config.database.credentials.password",
            "nested-config",
        ]
    );

    // A name, and the project, are one path segment each: what is not
    // unreserved is encoded.
    server.reset().await;
    let mut c = config(&uri, &["a b?c/d"]);
    c.project_id = "my project".into();
    let (_, summary) = load_ok(c).await;
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'a b?c/d' from provider google: no current version"]
    );
    assert_eq!(
        urls(&server).await,
        ["/v1/projects/my%20project/secrets/a%20b%3Fc%2Fd/versions/latest:access"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_flow_after_a_200_probe() {
    let server = MockServer::start().await;
    let uri = server.uri();
    probe(&server, 200).await;
    meta_token(&server, token_body(META_TOKEN)).await;
    listing(&server, META_TOKEN, json!([row("api-key")]), None).await;
    secret(&server, META_TOKEN, "api-key", b"sk_live_abc123").await;

    let sc = scrubber(bare(&uri, &uri, &["*"]), LoadPolicy::default());
    let (sc, result) = reload(sc).await;
    let summary = result.unwrap();
    assert_eq!(summary.names, ["api-key"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("sk_live_abc123"), "**redacted**");
    assert_eq!(
        urls(&server).await,
        [
            PROBE,
            META_TOKEN_PATH,
            "/v1/projects/test-project/secrets?pageSize=100",
            "/v1/projects/test-project/secrets/api-key/versions/latest:access",
        ]
    );

    // A token is fetched once per load, never reused across loads.
    let (_, result) = reload(sc).await;
    result.unwrap();
    assert_eq!(hits(&server, PROBE).await, 2);
    assert_eq!(hits(&server, META_TOKEN_PATH).await, 2);
    assert_eq!(hits(&server, LIST).await, 2);

    // A trailing slash on the metadata base is trimmed.
    server.reset().await;
    probe(&server, 200).await;
    meta_token(&server, token_body(META_TOKEN)).await;
    listing(&server, META_TOKEN, json!([]), None).await;
    let (_, summary) = load_ok(bare(&uri, &format!("{uri}/"), &["*"])).await;
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(hits(&server, META_TOKEN_PATH).await, 1);

    // A failed token request is `authentication failed`, once, whatever
    // the keys.
    for body in [
        raw_body(500, "upstream-body-sentinel-5b6a"),
        raw_body(200, "upstream-body-sentinel-5b6a"),
        json_body(&json!({"token_type": "Bearer"})),
        json_body(&json!({"access_token": null})),
        json_body(&json!({"access_token": ""})),
        json_body(&json!({"access_token": 12345})),
        raw_body(302, "{}").insert_header("location", "https://evil.example.net/x"),
    ] {
        let server = MockServer::start().await;
        let uri = server.uri();
        probe(&server, 200).await;
        meta_token(&server, body).await;
        for keys in [&["*"][..], &["a", "b"][..]] {
            let c = bare(&uri, &uri, keys);
            let (_, summary) = load_ok(c.clone()).await;
            assert_eq!(summary.warnings, [AUTH_FAILED]);
            assert!(summary.names.is_empty());
            assert_eq!(load_strict_err(c).await, AUTH_FAILED);
        }
        assert_eq!(hits(&server, LIST).await, 0);
        assert_eq!(hits(&server, &access_path("a")).await, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_non_200_means_not_configured() {
    // Only an exact 200 counts: any other status, 2xx included.
    for status in [201, 204, 302, 400, 404, 500] {
        let server = MockServer::start().await;
        let uri = server.uri();
        probe(&server, status).await;
        meta_token(&server, token_body(META_TOKEN)).await;
        for keys in [&["*"][..], &["a", "b"][..]] {
            let c = bare(&uri, &uri, keys);
            let (_, summary) = load_ok(c.clone()).await;
            assert_eq!(summary.warnings, [NOT_CONFIGURED], "{status}");
            assert!(summary.names.is_empty());
            assert_eq!(load_strict_err(c).await, NOT_CONFIGURED);
        }
        // Only probes were sent.
        let sent = urls(&server).await;
        assert_eq!(sent.len(), 4, "{status}: {sent:?}");
        assert!(sent.iter().all(|u| u == PROBE), "{status}: {sent:?}");
    }

    // No metadata server at all.
    let api = MockServer::start().await;
    let dead = format!("http://127.0.0.1:{}", dead_port());
    let (_, summary) = load_ok(bare(&api.uri(), &dead, &["*"])).await;
    assert_eq!(summary.warnings, [NOT_CONFIGURED]);
    assert!(api.received_requests().await.unwrap().is_empty());

    // PHP `empty()`: a token of "" or "0" is no token.
    for token in ["", "0"] {
        let server = MockServer::start().await;
        let uri = server.uri();
        let mut c = bare(&uri, &uri, &["*"]);
        c.access_token = Zeroizing::new(token.to_owned());
        let (_, summary) = load_ok(c).await;
        assert_eq!(summary.warnings, [NOT_CONFIGURED]);
        assert_eq!(urls(&server).await, [PROBE]);
    }

    // The probe gives up after a second.
    let server = MockServer::start().await;
    let uri = server.uri();
    Mock::given(path(PROBE))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&server)
        .await;
    meta_token(&server, token_body(META_TOKEN)).await;
    let started = Instant::now();
    let (_, summary) = load_ok(bare(&uri, &uri, &["*"])).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(summary.warnings, [NOT_CONFIGURED]);
    assert_eq!(hits(&server, META_TOKEN_PATH).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn page_tokens_followed_repeats_refused() {
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(&server, TOKEN, json!([row("one")]), Some("page2token")).await;
    later_page(
        &server,
        "page2token",
        page_body(json!([row("two")]), Some("a+b/=c")),
    )
    .await;
    // The third token repeats the second.
    later_page(
        &server,
        "a+b/=c",
        page_body(json!([row("three")]), Some("page2token")),
    )
    .await;
    secret(&server, TOKEN, "one", b"first-page-value-11").await;
    secret(&server, TOKEN, "two", b"second-page-value-22").await;
    secret(&server, TOKEN, "three", b"third-page-value-33").await;

    let (sc, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, ["one", "two", "three"]);
    assert_eq!(summary.warnings, [STOPPED]);
    assert_eq!(
        sc.scrub("first-page-value-11 second-page-value-22 third-page-value-33"),
        "**redacted** **redacted** **redacted**"
    );
    assert_eq!(
        urls(&server).await,
        [
            "/v1/projects/test-project/secrets?pageSize=100",
            "/v1/projects/test-project/secrets?pageSize=100&pageToken=page2token",
            "/v1/projects/test-project/secrets?pageSize=100&pageToken=a%2Bb%2F%3Dc",
            "/v1/projects/test-project/secrets/one/versions/latest:access",
            "/v1/projects/test-project/secrets/two/versions/latest:access",
            "/v1/projects/test-project/secrets/three/versions/latest:access",
        ]
    );

    // Strict: the refusal fails the load before any read.
    server.reset().await;
    listing(&server, TOKEN, json!([row("one")]), Some("page2token")).await;
    later_page(
        &server,
        "page2token",
        page_body(json!([row("two")]), Some("page2token")),
    )
    .await;
    assert_eq!(load_strict_err(config(&uri, &["*"])).await, STOPPED);
    assert_eq!(hits(&server, LIST).await, 2);
    assert_eq!(hits(&server, &access_path("one")).await, 0);

    // A later page that fails fails the listing: nothing is read.
    server.reset().await;
    listing(&server, TOKEN, json!([row("one")]), Some("page2token")).await;
    later_page(
        &server,
        "page2token",
        raw_body(500, "upstream-body-sentinel-5b6a"),
    )
    .await;
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert!(summary.names.is_empty());
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list secrets from provider google: HTTP 500"]
    );
    assert_eq!(hits(&server, &access_path("one")).await, 0);

    // An empty, "0" or null token ends the listing, as PHP's truthiness
    // has it; a token that is not a string is unexpected.
    for (next, warning) in [
        (json!(""), None),
        (json!("0"), None),
        (json!(null), None),
        (
            json!(7),
            Some("Scrubber: failed to list secrets from provider google: unexpected response"),
        ),
    ] {
        server.reset().await;
        Mock::given(path(LIST))
            .respond_with(json_body(
                &json!({"secrets": [row("one")], "nextPageToken": next}),
            ))
            .mount(&server)
            .await;
        secret(&server, TOKEN, "one", b"first-page-value-11").await;
        let (_, summary) = load_ok(config(&uri, &["*"])).await;
        assert_eq!(summary.names, ["one"], "{next}");
        assert_eq!(summary.warnings, warning.into_iter().collect::<Vec<_>>());
        assert_eq!(hits(&server, LIST).await, 1, "{next}");
    }

    // A server that always has another page is stopped after 200 pages.
    server.reset().await;
    Mock::given(method("GET"))
        .and(path(LIST))
        .respond_with(|r: &Request| {
            let n: usize = r
                .url
                .query_pairs()
                .find(|(k, _)| k == "pageToken")
                .map_or(1, |(_, v)| v.trim_start_matches('t').parse().unwrap());
            page_body(json!([]), Some(&format!("t{}", n + 1)))
        })
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.warnings, [STOPPED]);
    assert_eq!(hits(&server, LIST).await, 200);

    // The deadline is checked before each page: before page 2 it has not
    // passed; page 2 answers after 2 s, so before page 3 it has.
    server.reset().await;
    listing(&server, TOKEN, json!([row("one")]), Some("page2token")).await;
    later_page(
        &server,
        "page2token",
        page_body(json!([row("two")]), Some("page3token")).set_delay(Duration::from_secs(2)),
    )
    .await;
    let policy = LoadPolicy {
        deadline: Duration::from_secs(1),
        ..LoadPolicy::default()
    };
    let (_, result) = load(config(&uri, &["*"]), policy).await;
    assert_eq!(
        result.unwrap().warnings,
        ["Scrubber: failed to load secrets from provider google: load deadline exceeded"]
    );
    assert_eq!(hits(&server, LIST).await, 2);
    assert_eq!(hits(&server, &access_path("one")).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn non_strict_base64() {
    // Each answer, and the bytes PHP's `base64_decode($s, false)` gives for
    // it (checked against php:8.4-cli).
    let cases: [(&str, &[u8]); 12] = [
        ("c3VwZXItc2VjcmV0LXZhbHVl", b"super-secret-value"),
        // Whitespace and line breaks are skipped.
        ("c3VwZXIt\nc2Vj cmV0LXZhbHVl\r\n", b"super-secret-value"),
        // No padding.
        ("QUJDRA", b"ABCD"),
        ("QUJ", b"AB"),
        // A dangling single character is dropped.
        ("QUJDR", b"ABC"),
        // Padding anywhere is skipped.
        ("Q=Q=", b"A"),
        ("QQ==", b"A"),
        // Trailing bits are allowed.
        ("QR==", b"A"),
        // Characters outside the standard alphabet, URL-safe ones
        // included, are skipped.
        ("Q!U*J-D_", b"ABC"),
        ("QUJD\u{0}RA", b"ABCD"),
        ("Pz8_", b"??"),
        ("Pz8/", b"???"),
    ];
    let server = MockServer::start().await;
    let uri = server.uri();
    for (data, expected) in cases {
        server.reset().await;
        read(&server, TOKEN, "k", access(data)).await;
        let (sc, summary) = load_ok(config(&uri, &["k"])).await;
        assert_eq!(summary.names, ["k"], "{data:?}");
        assert!(
            summary.warnings.is_empty(),
            "{data:?}: {:?}",
            summary.warnings
        );
        assert_eq!(sc.scrub_bytes(expected), b"**redacted**", "{data:?}");
    }

    // Nothing decodable: nothing loads, without a warning.
    for data in ["Q", "-_-_", "====", "", "!!!!"] {
        server.reset().await;
        read(&server, TOKEN, "k", access(data)).await;
        for policy in [LoadPolicy::default(), strict()] {
            let (_, result) = load(config(&uri, &["k"]), policy).await;
            let summary = result.unwrap();
            assert!(summary.names.is_empty(), "{data:?}");
            assert!(
                summary.warnings.is_empty(),
                "{data:?}: {:?}",
                summary.warnings
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_payload_round_trips() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let binary: &[u8] = b"\x00\x01\x02\x03\xFF\xFE";
    let special = "This is a secret with special chars: @#$%^&*()";
    let whitespace = "line1\nline2\ttab";
    let json_value = r#"{"username":"admin","password":"secret123"}"#;
    secret(&server, TOKEN, "binary", binary).await;
    secret(&server, TOKEN, "special", special.as_bytes()).await;
    secret(&server, TOKEN, "whitespace", whitespace.as_bytes()).await;
    secret(&server, TOKEN, "json", json_value.as_bytes()).await;

    let keys = ["binary", "special", "whitespace", "json"];
    let (sc, summary) = load_ok(config(&uri, &keys)).await;
    assert_eq!(
        summary.names,
        [
            "binary",
            "special",
            "whitespace",
            "json.username",
            "json.password",
            "json"
        ]
    );
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(
        sc.scrub_bytes(b"<\x00\x01\x02\x03\xFF\xFE>"),
        b"<**redacted**>"
    );
    assert_eq!(sc.scrub(&format!("<{special}>")), "<**redacted**>");
    assert_eq!(sc.scrub(&format!("<{whitespace}>")), "<**redacted**>");
    // The original JSON text is kept as a secret too.
    assert_eq!(sc.scrub(&format!("<{json_value}>")), "<**redacted**>");
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_payload_loads_nothing() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let bodies = [
        (
            "no-payload",
            json!({"name": "projects/p/secrets/no-payload/versions/1"}),
        ),
        ("null-payload", json!({"payload": null})),
        ("empty-payload", json!({"payload": {}})),
        ("crc-only", json!({"payload": {"dataCrc32c": "1"}})),
        ("null-data", json!({"payload": {"data": null}})),
        ("empty-data", json!({"payload": {"data": ""}})),
    ];
    let mut rows = Vec::new();
    for (name, body) in &bodies {
        read(&server, TOKEN, name, json_body(body)).await;
        rows.push(row(name));
    }
    rows.push(row("kept"));
    secret(&server, TOKEN, "kept", b"kept-value-9c").await;
    listing(&server, TOKEN, Value::Array(rows), None).await;

    let keys: Vec<&str> = bodies.iter().map(|(n, _)| *n).chain(["kept"]).collect();
    for keys in [&["*"][..], &keys[..]] {
        let (sc, summary) = load_ok(config(&uri, keys)).await;
        assert_eq!(summary.names, ["kept"]);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!(sc.scrub("kept-value-9c"), "**redacted**");
        let (_, result) = load(config(&uri, keys), strict()).await;
        assert_eq!(result.unwrap().names, ["kept"]);
    }

    // An empty or missing `secrets` lists nothing.
    for body in [json!({"secrets": []}), json!({}), json!({"secrets": null})] {
        let server = MockServer::start().await;
        Mock::given(path(LIST))
            .respond_with(json_body(&body))
            .mount(&server)
            .await;
        let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
        assert!(summary.names.is_empty(), "{body}");
        assert!(
            summary.warnings.is_empty(),
            "{body}: {:?}",
            summary.warnings
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnostics_name_provider_google() {
    // A failed listing.
    let server = MockServer::start().await;
    let uri = server.uri();
    Mock::given(path(LIST))
        .respond_with(raw_body(403, "upstream-body-sentinel-5b6a"))
        .mount(&server)
        .await;
    let message = "Scrubber: failed to list secrets from provider google: HTTP 403";
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.warnings, [message]);
    assert_eq!(load_strict_err(config(&uri, &["*"])).await, message);

    // A listing that is not an object, or whose `secrets` is not a list.
    for body in [
        r#"{"secrets":"raw-row-sentinel-8e2f"}"#,
        "[]",
        r#""x""#,
        "nope",
    ] {
        let server = MockServer::start().await;
        Mock::given(path(LIST))
            .respond_with(raw_body(200, body))
            .mount(&server)
            .await;
        let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
        let category = if body == "nope" {
            "invalid JSON response"
        } else {
            "unexpected response"
        };
        assert_eq!(
            summary.warnings,
            [format!(
                "Scrubber: failed to list secrets from provider google: {category}"
            )],
            "{body}"
        );
    }

    // Listed rows without a usable name (ProviderFailureBoundaryTest:162,
    // GoogleSecretManagerClientTest:139).
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(
        &server,
        TOKEN,
        json!([
            row("first"),
            {"labels": {"note": "raw-row-sentinel-8e2f"}},
            "raw-row-sentinel-8e2f\n\u{1b}",
            {"name": ["raw-row-sentinel-8e2f"]},
            {"name": ""},
            {"name": null},
            {"name": "projects/test-project/secrets/"},
            row("last"),
        ]),
        None,
    )
    .await;
    secret(&server, TOKEN, "first", b"good-secret-1a2b").await;
    secret(&server, TOKEN, "last", b"good-secret-3c4d").await;
    let (sc, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, ["first", "last"]);
    let expected: Vec<String> = (2..=6)
        .map(|n| {
            format!(
                "Scrubber: failed to list entry {n} from provider google: invalid secret metadata"
            )
        })
        .collect();
    // `projects/test-project/secrets/` has the basename `secrets`, as PHP
    // finds it: a read of `secrets`, which 404s, so it has no version to
    // load and is skipped quietly.
    assert_eq!(summary.warnings, expected);
    assert_eq!(
        sc.scrub("good-secret-1a2b good-secret-3c4d"),
        "**redacted** **redacted**"
    );
    assert_eq!(load_strict_err(config(&uri, &["*"])).await, expected[0]);

    // Failed and unusable reads (ProviderFailureBoundaryTest:198, :248;
    // ProviderContractTest:255).
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(
        &server,
        TOKEN,
        json!([
            row("good-one"),
            row("bad-secret"),
            row("bad\nsecret"),
            row("notjson"),
            row("moved"),
            row("not-object"),
            row("payload-string"),
            row("payload-list"),
            row("data-number"),
            row("data-list"),
            row("good-two"),
        ]),
        None,
    )
    .await;
    secret(&server, TOKEN, "good-one", b"good-secret-1a2b").await;
    secret(&server, TOKEN, "good-two", b"good-secret-3c4d").await;
    read(
        &server,
        TOKEN,
        "bad-secret",
        raw_body(403, "upstream-body-sentinel-5b6a"),
    )
    .await;
    read(
        &server,
        TOKEN,
        "bad%0Asecret",
        raw_body(500, "upstream-body-sentinel-5b6a"),
    )
    .await;
    read(
        &server,
        TOKEN,
        "notjson",
        raw_body(200, "upstream-body-sentinel-5b6a"),
    )
    .await;
    read(
        &server,
        TOKEN,
        "moved",
        raw_body(302, "{}").insert_header("location", "https://evil.example.net/x"),
    )
    .await;
    for (name, body) in [
        ("not-object", json!(["unloaded-secret-47c9"])),
        ("payload-string", json!({"payload": "unloaded-secret-47c9"})),
        ("payload-list", json!({"payload": ["unloaded-secret-47c9"]})),
        ("data-number", json!({"payload": {"data": 12345}})),
        (
            "data-list",
            json!({"payload": {"data": ["field-sentinel-0d1e"]}}),
        ),
    ] {
        read(&server, TOKEN, name, json_body(&body)).await;
    }
    let retrieve = |name: &str, category: &str| {
        format!("Scrubber: failed to retrieve secret '{name}' from provider google: {category}")
    };
    let expected = [
        retrieve("bad-secret", "HTTP 403"),
        retrieve("bad?secret", "HTTP 500"),
        retrieve("notjson", "invalid JSON response"),
        retrieve("moved", "unexpected redirect"),
        retrieve("not-object", "unexpected response"),
        retrieve("payload-string", "unexpected response"),
        retrieve("payload-list", "unexpected response"),
        retrieve("data-number", "unexpected response"),
        retrieve("data-list", "unexpected response"),
    ];
    let (sc, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, ["good-one", "good-two"]);
    assert_eq!(summary.warnings, expected);
    assert_eq!(
        sc.scrub("good-secret-1a2b good-secret-3c4d"),
        "**redacted** **redacted**"
    );
    assert_eq!(
        load_strict_err(config(&uri, &["*"])).await,
        expected[0],
        "strict stops at the first failure"
    );

    // The same through configured keys.
    let keys = [
        "good-one",
        "bad-secret",
        "bad\nsecret",
        "notjson",
        "moved",
        "not-object",
        "payload-string",
        "payload-list",
        "data-number",
        "data-list",
        "missing",
    ];
    let (_, summary) = load_ok(config(&uri, &keys)).await;
    assert_eq!(summary.names, ["good-one"]);
    let mut with_missing = expected.to_vec();
    with_missing.push(retrieve("missing", "no current version"));
    assert_eq!(summary.warnings, with_missing);
    for (key, message) in [
        ("bad-secret", &expected[0]),
        ("bad\nsecret", &expected[1]),
        ("data-list", &expected[8]),
    ] {
        assert_eq!(&load_strict_err(config(&uri, &[key])).await, message);
    }

    // Unconfigured auth names the provider too.
    let server = MockServer::start().await;
    let (_, summary) = load_ok(bare(&server.uri(), &server.uri(), &["*"])).await;
    assert_eq!(summary.warnings, [NOT_CONFIGURED]);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_or_token_in_any_diagnostic() {
    let sentinels = [
        TOKEN,
        META_TOKEN,
        "page-token-sentinel-3f4a",
        "upstream-body-sentinel-5b6a",
        "raw-row-sentinel-8e2f",
        "unloaded-secret-47c9",
        "field-sentinel-0d1e",
        "good-secret-1a2b",
        "evil",
        "http",
        "127.0.0.1",
        "/v1",
        "projects",
        "test-project",
        "pageToken",
        "latest:access",
        "computeMetadata",
    ];
    let server = MockServer::start().await;
    let uri = server.uri();
    let upstream = "upstream-body-sentinel-5b6a password=unloaded-secret-47c9";
    listing(
        &server,
        TOKEN,
        json!([
            row("good"),
            {"raw-row-sentinel-8e2f": "raw-row-sentinel-8e2f"},
            row("deep"),
            row("K401"),
            row("K500"),
            row("K200"),
            row("K302"),
            row("PAYLOAD"),
            row("DATA"),
        ]),
        Some("page-token-sentinel-3f4a"),
    )
    .await;
    later_page(
        &server,
        "page-token-sentinel-3f4a",
        page_body(json!([]), Some("page-token-sentinel-3f4a")),
    )
    .await;
    secret(&server, TOKEN, "good", b"good-secret-1a2b").await;
    let deep = format!(
        r#"{{"field-sentinel-0d1e":{}"unloaded-secret-47c9"{}}}"#,
        r#"{"a":"#.repeat(10),
        "}".repeat(10)
    );
    secret(&server, TOKEN, "deep", deep.as_bytes()).await;
    read(
        &server,
        TOKEN,
        "PAYLOAD",
        json_body(&json!({"payload": ["unloaded-secret-47c9"]})),
    )
    .await;
    read(
        &server,
        TOKEN,
        "DATA",
        json_body(&json!({"payload": {"data": {"field-sentinel-0d1e": "unloaded-secret-47c9"}}})),
    )
    .await;
    for (k, status, body) in [
        ("K401", 401, upstream),
        ("K500", 500, upstream),
        ("K200", 200, "not json upstream-body-sentinel-5b6a"),
        ("K302", 302, upstream),
    ] {
        read(
            &server,
            TOKEN,
            k,
            raw_body(status, body).insert_header("location", "https://evil.example.net/x"),
        )
        .await;
    }

    let mut seen = Vec::new();
    let keys = ["deep", "K401", "K500", "K200", "K302", "PAYLOAD", "DATA"];
    for keys in [&["*"][..], &keys[..]] {
        let (_, result) = load(config(&uri, keys), LoadPolicy::default()).await;
        seen.extend(result.unwrap().warnings);
        for key in keys {
            let message = match load(config(&uri, &[*key]), strict()).await.1 {
                Err(e) => e.to_string(),
                Ok(summary) => format!("{summary:?}"),
            };
            seen.push(message);
        }
    }

    // Every auth path's failures.
    let auth = MockServer::start().await;
    let auth_uri = auth.uri();
    probe(&auth, 200).await;
    meta_token(&auth, raw_body(200, upstream)).await;
    let refused = MockServer::start().await;
    probe(&refused, 500).await;
    let token_500 = MockServer::start().await;
    probe(&token_500, 200).await;
    meta_token(&token_500, raw_body(500, upstream)).await;
    for c in [
        bare(&uri, &auth_uri, &["*"]),
        bare(&uri, &refused.uri(), &["a", "b"]),
        bare(&uri, &token_500.uri(), &["*"]),
    ] {
        seen.push(format!("{c:?}"));
        seen.push(format!("{:?}", Gcp::new(c.clone())));
        seen.extend(
            load(c.clone(), LoadPolicy::default())
                .await
                .1
                .unwrap()
                .warnings,
        );
        seen.push(load_strict_err(c).await);
    }
    let full = config(&uri, &["*"]);
    seen.push(format!("{full:?}"));
    seen.push(format!("{:?}", Gcp::new(full)));

    assert!(seen.len() > 25, "{seen:?}");
    for message in &seen {
        for s in sentinels {
            // Debug output shows the project and endpoints, which are
            // configuration.
            if message.starts_with("Gcp")
                && matches!(s, "http" | "127.0.0.1" | "/v1" | "test-project")
            {
                continue;
            }
            assert!(!message.contains(s), "{s} in {message}");
        }
    }
}

#[test]
fn config_debug_is_redacting() {
    let c = config("https://secretmanager.example", &["*"]);
    for shown in [format!("{c:?}"), format!("{:?}", Gcp::new(c.clone()))] {
        assert!(!shown.contains(TOKEN), "{shown}");
        assert!(shown.contains("test-project"), "{shown}");
        assert!(shown.contains("secretmanager.example"), "{shown}");
    }
}

/// Google's answer to reading a version that is disabled or destroyed.
fn failed_precondition() -> ResponseTemplate {
    raw_body(
        400,
        r#"{"error":{"code":400,"message":"Secret Version [projects/123/secrets/off/versions/1] is in DISABLED state.","status":"FAILED_PRECONDITION"}}"#,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn listed_secrets_without_a_current_version_are_skipped_quietly() {
    // A listed secret whose latest version is disabled or destroyed (400,
    // FAILED_PRECONDITION), or that has no version (404), has nothing to
    // load, in either mode.
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(
        &server,
        TOKEN,
        json!([row("off"), row("live"), row("empty")]),
        None,
    )
    .await;
    read(&server, TOKEN, "off", failed_precondition()).await;
    read(
        &server,
        TOKEN,
        "empty",
        raw_body(404, r#"{"error":{"code":404,"status":"NOT_FOUND"}}"#),
    )
    .await;
    secret(&server, TOKEN, "live", b"live-secret-2b7c").await;
    for policy in [LoadPolicy::default(), strict()] {
        let (sc, result) = load(config(&uri, &["*"]), policy).await;
        let summary = result.unwrap();
        assert_eq!(summary.names, ["live"]);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!(sc.scrub("live-secret-2b7c"), "**redacted**");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_named_secret_without_a_current_version_is_a_failure() {
    let server = MockServer::start().await;
    let uri = server.uri();
    read(&server, TOKEN, "off", failed_precondition()).await;
    let message =
        "Scrubber: failed to retrieve secret 'off' from provider google: no current version";
    let (_, summary) = load_ok(config(&uri, &["off"])).await;
    assert_eq!(summary.warnings, [message]);
    assert_eq!(load_strict_err(config(&uri, &["off"])).await, message);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_400s_are_still_failures() {
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(&server, TOKEN, json!([row("bad"), row("plain")]), None).await;
    read(
        &server,
        TOKEN,
        "bad",
        raw_body(400, r#"{"error":{"code":400,"status":"INVALID_ARGUMENT"}}"#),
    )
    .await;
    read(
        &server,
        TOKEN,
        "plain",
        raw_body(400, "upstream-body-sentinel-5b6a"),
    )
    .await;
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(
        summary.warnings,
        [
            "Scrubber: failed to retrieve secret 'bad' from provider google: HTTP 400",
            "Scrubber: failed to retrieve secret 'plain' from provider google: HTTP 400",
        ]
    );
}
