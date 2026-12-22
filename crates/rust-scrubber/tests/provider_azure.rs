#![cfg(feature = "azure")]

//! The Azure Key Vault provider against a mock vault, identity endpoint,
//! IMDS and login endpoint (digest §2.3 and §3: AzureKeyVaultTest,
//! AzureKeyVaultClientTest, and the Azure rows of ProviderContractTest and
//! ProviderFailureBoundaryTest). No test reaches 169.254.169.254: every
//! config points its IMDS and login endpoints at a mock server.

use scrubber::Scrubber;
use scrubber::secrets::{
    Azure, AzureConfig, LoadPolicy, LoadSummary, SecretLoadError, SecretManager,
};
use serde_json::{Value, json};
use wiremock::matchers::{body_string, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

const TOKEN: &str = "direct-token-sentinel-1f2e";
const MI_TOKEN: &str = "mi-token-sentinel-6a7b";
const IMDS_TOKEN: &str = "imds-token-sentinel-2c3d";
const CC_TOKEN: &str = "cc-token-sentinel-4e5f";
const CLIENT_SECRET: &str = "client-secret-sentinel-8a9b+/=&";
const IDENTITY_HEADER: &str = "identity-header-sentinel-0c1d";

const NOT_CONFIGURED: &str =
    "Scrubber: failed to load secrets from provider azure: authentication not configured";
const AUTH_FAILED: &str =
    "Scrubber: failed to load secrets from provider azure: authentication failed";

/// A config with no credentials, whose vault is `vault` and whose IMDS and
/// login endpoints are `aux`.
fn bare(vault: &str, aux: &str, keys: &[&str]) -> AzureConfig {
    AzureConfig {
        vault_url: vault.to_owned(),
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        access_token: Zeroizing::new(String::new()),
        tenant_id: String::new(),
        client_id: String::new(),
        client_secret: Zeroizing::new(String::new()),
        identity_endpoint: None,
        identity_header: None,
        msi_endpoint: false,
        imds_base: aux.to_owned(),
        login_base: aux.to_owned(),
    }
}

/// [`bare`] on one server, with the direct access token [`TOKEN`].
fn config(server: &str, keys: &[&str]) -> AzureConfig {
    let mut c = bare(server, server, keys);
    c.access_token = Zeroizing::new(TOKEN.to_owned());
    c
}

/// Add client credentials for tenant `tenant-1`.
fn with_client_credentials(mut c: AzureConfig) -> AzureConfig {
    c.tenant_id = "tenant-1".into();
    c.client_id = "client-1".into();
    c.client_secret = Zeroizing::new(CLIENT_SECRET.to_owned());
    c
}

fn strict() -> LoadPolicy {
    LoadPolicy {
        continue_on_failure: false,
        ..LoadPolicy::default()
    }
}

fn scrubber(config: AzureConfig, policy: LoadPolicy) -> Scrubber {
    Scrubber::builder()
        .secret_manager(SecretManager::new(policy).provider(Azure::new(config)))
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
    config: AzureConfig,
    policy: LoadPolicy,
) -> (Scrubber, Result<LoadSummary, SecretLoadError>) {
    reload(scrubber(config, policy)).await
}

async fn load_ok(config: AzureConfig) -> (Scrubber, LoadSummary) {
    let (sc, result) = load(config, LoadPolicy::default()).await;
    (sc, result.unwrap())
}

async fn load_strict_err(config: AzureConfig) -> String {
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

/// A listing row for `name` on `server`.
fn row(server: &str, name: &str) -> Value {
    json!({"id": format!("{server}/secrets/{name}"), "attributes": {"enabled": true}})
}

/// Answer the first listing page, sent with `token`, with `rows` and
/// `next_link`.
async fn listing(server: &MockServer, token: &str, rows: Value, next_link: Option<&str>) {
    let mut body = json!({"value": rows});
    if let Some(next) = next_link {
        body["nextLink"] = json!(next);
    }
    Mock::given(method("GET"))
        .and(path("/secrets"))
        .and(query_param("api-version", "7.4"))
        .and(query_param_is_missing("$skiptoken"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(json_body(&body))
        .mount(server)
        .await;
}

/// Answer the read of `name`, sent with `token`, with `body`.
async fn read(server: &MockServer, token: &str, name: &str, body: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(format!("/secrets/{name}")))
        .and(query_param("api-version", "7.4"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(body)
        .mount(server)
        .await;
}

/// Answer the read of `name` with `value`, as Azure answers it: with the
/// secret's versioned id.
async fn secret(server: &MockServer, token: &str, name: &str, value: &str) {
    let body = json!({
        "value": value,
        "id": format!("{}/secrets/{name}/0123456789abcdef", server.uri()),
        "attributes": {"enabled": true},
    });
    read(server, token, name, json_body(&body)).await;
}

/// Answer the identity endpoint `/msi/token` with `body`.
async fn identity(server: &MockServer, body: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path("/msi/token"))
        .and(query_param("api-version", "2019-08-01"))
        .and(query_param("resource", "https://vault.azure.net"))
        .and(header("x-identity-header", IDENTITY_HEADER))
        .respond_with(body)
        .mount(server)
        .await;
}

/// Answer the IMDS probe with `status`.
async fn probe(server: &MockServer, status: u16) {
    Mock::given(method("GET"))
        .and(path("/metadata/instance"))
        .and(query_param("api-version", "2021-02-01"))
        .and(header("metadata", "true"))
        .respond_with(ResponseTemplate::new(status).set_body_string("{}"))
        .mount(server)
        .await;
}

/// Answer the IMDS token request with `body`.
async fn imds_token(server: &MockServer, body: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path("/metadata/identity/oauth2/token"))
        .and(query_param("api-version", "2018-02-01"))
        .and(query_param("resource", "https://vault.azure.net"))
        .and(header("metadata", "true"))
        .respond_with(body)
        .mount(server)
        .await;
}

/// Answer the client-credentials token request for `tenant-1` with `body`.
async fn login(server: &MockServer, body: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/tenant-1/oauth2/v2.0/token"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .respond_with(body)
        .mount(server)
        .await;
}

fn token_body(token: &str) -> ResponseTemplate {
    json_body(&json!({"access_token": token, "expires_in": "3599", "token_type": "Bearer"}))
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

/// Mount a listing of `api-key`, `db-password` and `db-creds` and their
/// reads, all sent with [`TOKEN`].
async fn three_secrets(server: &MockServer) {
    let uri = server.uri();
    listing(
        server,
        TOKEN,
        json!([
            row(&uri, "api-key"),
            row(&uri, "db-password"),
            row(&uri, "db-creds")
        ]),
        None,
    )
    .await;
    secret(server, TOKEN, "api-key", "sk_live_abc123").await;
    secret(server, TOKEN, "db-password", "super_secret_password").await;
    secret(
        server,
        TOKEN,
        "db-creds",
        r#"{"username":"admin","password":"secret123"}"#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn token_auth_lists_and_reads() {
    let server = MockServer::start().await;
    let uri = server.uri();

    // A trailing slash on the vault URL is trimmed.
    for vault in [uri.clone(), format!("{uri}/")] {
        server.reset().await;
        three_secrets(&server).await;
        let mut c = config(&uri, &["*"]);
        c.vault_url = vault;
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
        assert_eq!(
            urls(&server).await,
            [
                "/secrets?api-version=7.4",
                "/secrets/api-key?api-version=7.4",
                "/secrets/db-password?api-version=7.4",
                "/secrets/db-creds?api-version=7.4",
            ]
        );
        for request in server.received_requests().await.unwrap() {
            assert_eq!(
                request.headers.get("content-type").unwrap(),
                "application/json"
            );
        }
    }

    // Configured keys are read one request each, with no listing.
    server.reset().await;
    secret(&server, TOKEN, "api-key", "sk_live_abc123").await;
    let (sc, summary) = load_ok(config(&uri, &["api-key"])).await;
    assert_eq!(summary.names, ["api-key"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("key=sk_live_abc123"), "key=**redacted**");
    assert_eq!(urls(&server).await, ["/secrets/api-key?api-version=7.4"]);

    // A name is one path segment: what is not unreserved is encoded.
    server.reset().await;
    let (_, summary) = load_ok(config(&uri, &["a b?c/d"])).await;
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'a b?c/d' from provider azure: HTTP 404"]
    );
    assert_eq!(
        urls(&server).await,
        ["/secrets/a%20b%3Fc%2Fd?api-version=7.4"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn list_and_read_failures_are_categorised() {
    let server = MockServer::start().await;
    let uri = server.uri();
    Mock::given(path("/secrets"))
        .respond_with(raw_body(403, "upstream-body-sentinel-5b6a"))
        .mount(&server)
        .await;
    let message = "Scrubber: failed to list secrets from provider azure: HTTP 403";
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.warnings, [message]);
    assert_eq!(load_strict_err(config(&uri, &["*"])).await, message);

    let server = MockServer::start().await;
    let uri = server.uri();
    listing(
        &server,
        TOKEN,
        json!([
            row(&uri, "good-one"),
            row(&uri, "bad-secret"),
            row(&uri, "notjson"),
            row(&uri, "moved"),
            row(&uri, "good-two")
        ]),
        None,
    )
    .await;
    secret(&server, TOKEN, "good-one", "good-secret-1a2b").await;
    secret(&server, TOKEN, "good-two", "good-secret-3c4d").await;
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
    let expected = [
        "Scrubber: failed to retrieve secret 'bad-secret' from provider azure: HTTP 403",
        "Scrubber: failed to retrieve secret 'notjson' from provider azure: invalid JSON response",
        "Scrubber: failed to retrieve secret 'moved' from provider azure: unexpected redirect",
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
    let keys = ["good-one", "bad-secret", "notjson", "moved", "missing"];
    let (_, summary) = load_ok(config(&uri, &keys)).await;
    assert_eq!(summary.names, ["good-one"]);
    let mut with_missing = expected.to_vec();
    with_missing
        .push("Scrubber: failed to retrieve secret 'missing' from provider azure: HTTP 404");
    assert_eq!(summary.warnings, with_missing);
    assert_eq!(
        load_strict_err(config(&uri, &["bad-secret"])).await,
        expected[0]
    );

    // A listing that is not an object, or whose `value` is not a list.
    for body in [r#"{"value":"raw-row-sentinel-8e2f"}"#, "[]", r#""x""#] {
        let server = MockServer::start().await;
        Mock::given(path("/secrets"))
            .respond_with(raw_body(200, body))
            .mount(&server)
            .await;
        let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
        assert_eq!(
            summary.warnings,
            ["Scrubber: failed to list secrets from provider azure: unexpected response"],
            "{body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_endpoint_flow() {
    let server = MockServer::start().await;
    let uri = server.uri();
    identity(&server, token_body(MI_TOKEN)).await;
    listing(&server, MI_TOKEN, json!([row(&uri, "api-key")]), None).await;
    secret(&server, MI_TOKEN, "api-key", "sk_live_abc123").await;
    login(&server, token_body(CC_TOKEN)).await;

    // The identity endpoint wins over MSI_ENDPOINT and client credentials.
    let mut c = with_client_credentials(bare(&uri, &uri, &["*"]));
    c.identity_endpoint = Some(format!("{uri}/msi/token"));
    c.identity_header = Some(Zeroizing::new(IDENTITY_HEADER.to_owned()));
    c.msi_endpoint = true;
    let sc = scrubber(c, LoadPolicy::default());
    let (sc, result) = reload(sc).await;
    let summary = result.unwrap();
    assert_eq!(summary.names, ["api-key"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("sk_live_abc123"), "**redacted**");
    assert_eq!(
        urls(&server).await,
        [
            "/msi/token?api-version=2019-08-01&resource=https%3A%2F%2Fvault.azure.net",
            "/secrets?api-version=7.4",
            "/secrets/api-key?api-version=7.4",
        ]
    );

    // A token is fetched once per load, never reused across loads.
    let (_, result) = reload(sc).await;
    result.unwrap();
    assert_eq!(hits(&server, "/msi/token").await, 2);
    assert_eq!(hits(&server, "/secrets").await, 2);
    assert_eq!(hits(&server, "/tenant-1/oauth2/v2.0/token").await, 0);
    assert_eq!(hits(&server, "/metadata/instance").await, 0);

    // A query on the endpoint is replaced, as Guzzle's `query` option does.
    server.reset().await;
    identity(&server, token_body(MI_TOKEN)).await;
    listing(&server, MI_TOKEN, json!([]), None).await;
    let mut c = bare(&uri, &uri, &["*"]);
    c.identity_endpoint = Some(format!("{uri}/msi/token?api-version=1&x=y"));
    c.identity_header = Some(Zeroizing::new(IDENTITY_HEADER.to_owned()));
    let (_, summary) = load_ok(c).await;
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(
        urls(&server).await,
        [
            "/msi/token?api-version=2019-08-01&resource=https%3A%2F%2Fvault.azure.net",
            "/secrets?api-version=7.4",
        ]
    );

    // Either half alone is not the identity endpoint.
    for (endpoint, identity_header) in [
        (Some(format!("{uri}/msi/token")), None),
        (None, Some(IDENTITY_HEADER)),
        (Some(format!("{uri}/msi/token")), Some("")),
        (Some(String::new()), Some(IDENTITY_HEADER)),
        (Some("0".to_owned()), Some(IDENTITY_HEADER)),
    ] {
        server.reset().await;
        let mut c = bare(&uri, &uri, &["*"]);
        c.identity_endpoint = endpoint;
        c.identity_header = identity_header.map(|h| Zeroizing::new(h.to_owned()));
        let (_, summary) = load_ok(c).await;
        assert_eq!(summary.warnings, [NOT_CONFIGURED]);
        assert_eq!(hits(&server, "/msi/token").await, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn imds_flow_after_a_2xx_probe() {
    let server = MockServer::start().await;
    let uri = server.uri();
    probe(&server, 200).await;
    imds_token(&server, token_body(IMDS_TOKEN)).await;
    listing(&server, IMDS_TOKEN, json!([row(&uri, "api-key")]), None).await;
    secret(&server, IMDS_TOKEN, "api-key", "sk_live_abc123").await;
    login(&server, token_body(CC_TOKEN)).await;

    // The probe answers 2xx: IMDS, not client credentials.
    let (sc, summary) = load_ok(with_client_credentials(bare(&uri, &uri, &["*"]))).await;
    assert_eq!(summary.names, ["api-key"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("sk_live_abc123"), "**redacted**");
    assert_eq!(
        urls(&server).await,
        [
            "/metadata/instance?api-version=2021-02-01",
            "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net",
            "/secrets?api-version=7.4",
            "/secrets/api-key?api-version=7.4",
        ]
    );

    // MSI_ENDPOINT routes to IMDS without a probe.
    server.reset().await;
    imds_token(&server, token_body(IMDS_TOKEN)).await;
    listing(&server, IMDS_TOKEN, json!([]), None).await;
    let mut c = bare(&uri, &uri, &["*"]);
    c.msi_endpoint = true;
    let (_, summary) = load_ok(c).await;
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(hits(&server, "/metadata/instance").await, 0);
    assert_eq!(hits(&server, "/metadata/identity/oauth2/token").await, 1);

    // Only a 2xx probe counts: anything else falls through to client
    // credentials.
    for status in [204, 302, 400, 404, 500] {
        let server = MockServer::start().await;
        let uri = server.uri();
        probe(&server, status).await;
        imds_token(&server, token_body(IMDS_TOKEN)).await;
        login(&server, token_body(CC_TOKEN)).await;
        listing(&server, CC_TOKEN, json!([]), None).await;
        let (_, summary) = load_ok(with_client_credentials(bare(&uri, &uri, &["*"]))).await;
        let imds = hits(&server, "/metadata/identity/oauth2/token").await;
        if status == 204 {
            assert_eq!(imds, 1, "{status}");
            assert_eq!(hits(&server, "/tenant-1/oauth2/v2.0/token").await, 0);
        } else {
            assert!(
                summary.warnings.is_empty(),
                "{status}: {:?}",
                summary.warnings
            );
            assert_eq!(imds, 0, "{status}");
            assert_eq!(hits(&server, "/tenant-1/oauth2/v2.0/token").await, 1);
            assert_eq!(hits(&server, "/secrets").await, 1);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn client_credentials_form() {
    let server = MockServer::start().await;
    let uri = server.uri();
    Mock::given(method("POST"))
        .and(path("/tenant-1/oauth2/v2.0/token"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .and(body_string(
            "grant_type=client_credentials&client_id=client-1\
             &client_secret=client-secret-sentinel-8a9b%2B%2F%3D%26\
             &scope=https%3A%2F%2Fvault.azure.net%2F.default",
        ))
        .respond_with(token_body(CC_TOKEN))
        .mount(&server)
        .await;
    listing(&server, CC_TOKEN, json!([row(&uri, "api-key")]), None).await;
    secret(&server, CC_TOKEN, "api-key", "sk_live_abc123").await;

    let (sc, summary) = load_ok(with_client_credentials(bare(&uri, &uri, &["*"]))).await;
    assert_eq!(summary.names, ["api-key"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("sk_live_abc123"), "**redacted**");
    assert_eq!(
        urls(&server).await,
        [
            // The probe finds no IMDS here (404).
            "/metadata/instance?api-version=2021-02-01",
            "/tenant-1/oauth2/v2.0/token",
            "/secrets?api-version=7.4",
            "/secrets/api-key?api-version=7.4",
        ]
    );

    // A failed token request is `authentication failed`, once, whatever
    // the keys.
    for body in [
        raw_body(401, "upstream-body-sentinel-5b6a"),
        raw_body(200, "upstream-body-sentinel-5b6a"),
        json_body(&json!({"token_type": "Bearer"})),
        json_body(&json!({"access_token": ""})),
        json_body(&json!({"access_token": 12345})),
        raw_body(302, "{}").insert_header("location", "https://evil.example.net/x"),
    ] {
        let server = MockServer::start().await;
        let uri = server.uri();
        login(&server, body).await;
        for keys in [&["*"][..], &["a", "b"][..]] {
            let c = with_client_credentials(bare(&uri, &uri, keys));
            let (_, summary) = load_ok(c.clone()).await;
            assert_eq!(summary.warnings, [AUTH_FAILED]);
            assert!(summary.names.is_empty());
            assert_eq!(load_strict_err(c).await, AUTH_FAILED);
        }
        assert_eq!(hits(&server, "/secrets").await, 0);
        assert_eq!(hits(&server, "/secrets/a").await, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn managed_identity_failure_does_not_fall_back() {
    let failures = || {
        [
            raw_body(500, "upstream-body-sentinel-5b6a"),
            raw_body(200, "upstream-body-sentinel-5b6a"),
            json_body(&json!({"expires_in": "3599"})),
            json_body(&json!({"access_token": null})),
            json_body(&json!({"access_token": ""})),
        ]
    };

    // The identity endpoint fails.
    for body in failures() {
        let server = MockServer::start().await;
        let uri = server.uri();
        identity(&server, body).await;
        login(&server, token_body(CC_TOKEN)).await;
        listing(&server, CC_TOKEN, json!([]), None).await;
        let mut c = with_client_credentials(bare(&uri, &uri, &["*"]));
        c.identity_endpoint = Some(format!("{uri}/msi/token"));
        c.identity_header = Some(Zeroizing::new(IDENTITY_HEADER.to_owned()));
        let (_, summary) = load_ok(c.clone()).await;
        assert_eq!(summary.warnings, [AUTH_FAILED]);
        assert_eq!(load_strict_err(c).await, AUTH_FAILED);
        assert_eq!(hits(&server, "/tenant-1/oauth2/v2.0/token").await, 0);
        assert_eq!(hits(&server, "/secrets").await, 0);
    }

    // IMDS fails after a 2xx probe, or with MSI_ENDPOINT set.
    for msi_endpoint in [false, true] {
        for body in failures() {
            let server = MockServer::start().await;
            let uri = server.uri();
            probe(&server, 200).await;
            imds_token(&server, body).await;
            login(&server, token_body(CC_TOKEN)).await;
            listing(&server, CC_TOKEN, json!([]), None).await;
            let mut c = with_client_credentials(bare(&uri, &uri, &["*"]));
            c.msi_endpoint = msi_endpoint;
            let (_, summary) = load_ok(c.clone()).await;
            assert_eq!(summary.warnings, [AUTH_FAILED]);
            assert_eq!(load_strict_err(c).await, AUTH_FAILED);
            assert_eq!(hits(&server, "/tenant-1/oauth2/v2.0/token").await, 0);
            assert_eq!(hits(&server, "/secrets").await, 0);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unconfigured_auth_warns_once() {
    let server = MockServer::start().await;
    let uri = server.uri();
    login(&server, token_body(CC_TOKEN)).await;
    listing(&server, CC_TOKEN, json!([row(&uri, "a")]), None).await;

    let partial = |f: fn(&mut AzureConfig)| {
        let mut c = with_client_credentials(bare(&uri, &uri, &["*"]));
        f(&mut c);
        c
    };
    let configs = [
        bare(&uri, &uri, &["*"]),
        bare(&uri, &uri, &["a", "b"]),
        // PHP `empty()`: "0" is no token.
        {
            let mut c = bare(&uri, &uri, &["*"]);
            c.access_token = Zeroizing::new("0".into());
            c
        },
        partial(|c| c.client_secret = Zeroizing::new(String::new())),
        partial(|c| c.client_secret = Zeroizing::new("0".into())),
        partial(|c| c.tenant_id = String::new()),
        partial(|c| c.client_id = "0".into()),
    ];
    for c in configs {
        let (_, summary) = load_ok(c.clone()).await;
        assert_eq!(summary.warnings, [NOT_CONFIGURED]);
        assert!(summary.names.is_empty());
        assert_eq!(load_strict_err(c).await, NOT_CONFIGURED);
    }
    // Only probes were sent.
    let sent = urls(&server).await;
    assert!(!sent.is_empty());
    assert!(
        sent.iter()
            .all(|u| u == "/metadata/instance?api-version=2021-02-01"),
        "{sent:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn next_link_same_origin_followed_cross_origin_refused() {
    let refusal = "Scrubber: failed to list secrets from provider azure: refused a next page on another origin";
    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(json_body(&json!({"value": []})))
        .mount(&other)
        .await;
    let server = MockServer::start().await;
    let uri = server.uri();
    let page2 = format!("{uri}/secrets?api-version=7.4&$skiptoken=page2");
    listing(&server, TOKEN, json!([row(&uri, "one")]), Some(&page2)).await;
    Mock::given(method("GET"))
        .and(path("/secrets"))
        .and(query_param("$skiptoken", "page2"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(json_body(&json!({
            "value": [row(&uri, "two")],
            "nextLink": format!("{}/secrets?api-version=7.4&$skiptoken=page3", other.uri()),
        })))
        .mount(&server)
        .await;
    secret(&server, TOKEN, "one", "first-page-value-11").await;
    secret(&server, TOKEN, "two", "second-page-value-22").await;

    let (sc, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, ["one", "two"]);
    assert_eq!(summary.warnings, [refusal]);
    assert_eq!(
        sc.scrub("first-page-value-11 second-page-value-22"),
        "**redacted** **redacted**"
    );
    assert_eq!(
        urls(&server).await,
        [
            "/secrets?api-version=7.4",
            "/secrets?api-version=7.4&$skiptoken=page2",
            "/secrets/one?api-version=7.4",
            "/secrets/two?api-version=7.4",
        ]
    );

    // Strict: the refusal fails the load before any read.
    server.reset().await;
    listing(
        &server,
        TOKEN,
        json!([row(&uri, "one")]),
        Some(&format!("{}/secrets", other.uri())),
    )
    .await;
    assert_eq!(load_strict_err(config(&uri, &["*"])).await, refusal);
    assert_eq!(urls(&server).await, ["/secrets?api-version=7.4"]);
    assert!(other.received_requests().await.unwrap().is_empty());

    // A link back to a page already requested stops the walk.
    server.reset().await;
    let first = format!("{uri}/secrets?api-version=7.4");
    listing(&server, TOKEN, json!([row(&uri, "one")]), Some(&first)).await;
    secret(&server, TOKEN, "one", "first-page-value-11").await;
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, ["one"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list secrets from provider azure: stopped following pages"]
    );

    // A later page that fails fails the listing: nothing is read.
    server.reset().await;
    listing(&server, TOKEN, json!([row(&uri, "one")]), Some(&page2)).await;
    Mock::given(method("GET"))
        .and(path("/secrets"))
        .and(query_param("$skiptoken", "page2"))
        .respond_with(raw_body(500, "upstream-body-sentinel-5b6a"))
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&uri, &["*"])).await;
    assert!(summary.names.is_empty());
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list secrets from provider azure: HTTP 500"]
    );
    assert_eq!(hits(&server, "/secrets/one").await, 0);

    // An empty or null nextLink ends the listing; a non-string one is
    // unexpected.
    for (next, warning) in [
        (json!(""), None),
        (json!(null), None),
        (
            json!(7),
            Some("Scrubber: failed to list secrets from provider azure: unexpected response"),
        ),
    ] {
        server.reset().await;
        Mock::given(path("/secrets"))
            .respond_with(json_body(
                &json!({"value": [row(&uri, "one")], "nextLink": next}),
            ))
            .mount(&server)
            .await;
        secret(&server, TOKEN, "one", "first-page-value-11").await;
        let (_, summary) = load_ok(config(&uri, &["*"])).await;
        assert_eq!(summary.names, ["one"], "{next}");
        assert_eq!(summary.warnings, warning.into_iter().collect::<Vec<_>>());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_without_ids_warn_with_entry_numbers() {
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(
        &server,
        TOKEN,
        json!([
            row(&uri, "first"),
            {"attributes": {"note": "raw-row-sentinel-8e2f"}},
            "raw-row-sentinel-8e2f\n\u{1b}",
            {"id": ["raw-row-sentinel-8e2f"]},
            {"id": ""},
            {"id": null},
            row(&uri, "last"),
        ]),
        None,
    )
    .await;
    secret(&server, TOKEN, "first", "good-secret-1a2b").await;
    secret(&server, TOKEN, "last", "good-secret-3c4d").await;

    let (sc, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, ["first", "last"]);
    let expected: Vec<String> = (2..=6)
        .map(|n| {
            format!(
                "Scrubber: failed to list entry {n} from provider azure: invalid secret metadata"
            )
        })
        .collect();
    assert_eq!(summary.warnings, expected);
    assert_eq!(
        sc.scrub("good-secret-1a2b good-secret-3c4d"),
        "**redacted** **redacted**"
    );
    assert_eq!(load_strict_err(config(&uri, &["*"])).await, expected[0]);

    // An empty or missing `value` lists nothing.
    for body in [json!({"value": []}), json!({}), json!({"value": null})] {
        let server = MockServer::start().await;
        Mock::given(path("/secrets"))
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
async fn response_name_is_the_pattern_key() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let unexpected = |name: &str| {
        format!(
            "Scrubber: failed to retrieve secret '{name}' from provider azure: unexpected response"
        )
    };
    listing(
        &server,
        TOKEN,
        json!([
            row(&uri, "any-name"),
            row(&uri, "fallback-name"),
            row(&uri, "elsewhere"),
            row(&uri, "value-array"),
            row(&uri, "value-number"),
            row(&uri, "empty-name"),
            row(&uri, "id-array"),
            row(&uri, "good-two"),
        ]),
        None,
    )
    .await;
    let reads = [
        (
            "any-name",
            json!({"id": format!("{uri}/secrets/extracted-name/abc123"), "value": "extracted-value-1"}),
        ),
        ("fallback-name", json!({"value": "fallback-value-2"})),
        (
            "elsewhere",
            json!({"id": format!("{uri}/keys/other/abc"), "value": "elsewhere-value-3"}),
        ),
        ("value-array", json!({"value": ["field-sentinel-0d1e"]})),
        ("value-number", json!({"value": 12345})),
        (
            "empty-name",
            json!({"id": format!("{uri}/secrets//abc"), "value": "unloaded-secret-47c9"}),
        ),
        (
            "id-array",
            json!({"id": ["secrets", "x"], "value": "unloaded-secret-47c9"}),
        ),
    ];
    for (name, body) in &reads {
        read(&server, TOKEN, name, json_body(body)).await;
    }
    secret(&server, TOKEN, "good-two", "good-secret-3c4d").await;

    let expected_names = ["extracted-name", "fallback-name", "elsewhere", "good-two"];
    let expected_warnings = [
        unexpected("value-array"),
        unexpected("value-number"),
        unexpected("empty-name"),
        unexpected("id-array"),
    ];
    let (sc, summary) = load_ok(config(&uri, &["*"])).await;
    assert_eq!(summary.names, expected_names);
    assert_eq!(summary.warnings, expected_warnings);
    assert_eq!(
        sc.scrub("extracted-value-1 fallback-value-2 elsewhere-value-3 unloaded-secret-47c9"),
        "**redacted** **redacted** **redacted** unloaded-secret-47c9"
    );

    // The same through configured keys.
    let keys: Vec<&str> = reads.iter().map(|(n, _)| *n).chain(["good-two"]).collect();
    let (_, summary) = load_ok(config(&uri, &keys)).await;
    assert_eq!(summary.names, expected_names);
    assert_eq!(summary.warnings, expected_warnings);

    for name in ["value-array", "empty-name"] {
        assert_eq!(
            load_strict_err(config(&uri, &[name])).await,
            unexpected(name)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_value_loads_nothing() {
    let server = MockServer::start().await;
    let uri = server.uri();
    listing(
        &server,
        TOKEN,
        json!([
            row(&uri, "empty"),
            row(&uri, "missing"),
            row(&uri, "null"),
            row(&uri, "kept")
        ]),
        None,
    )
    .await;
    secret(&server, TOKEN, "empty", "").await;
    read(
        &server,
        TOKEN,
        "missing",
        json_body(&json!({"id": format!("{uri}/secrets/missing/v1")})),
    )
    .await;
    read(&server, TOKEN, "null", json_body(&json!({"value": null}))).await;
    secret(&server, TOKEN, "kept", "kept-value-9c").await;

    for keys in [&["*"][..], &["empty", "missing", "null", "kept"][..]] {
        let (_, summary) = load_ok(config(&uri, keys)).await;
        assert_eq!(summary.names, ["kept"]);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        let (_, result) = load(config(&uri, keys), strict()).await;
        assert_eq!(result.unwrap().names, ["kept"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_or_token_in_any_diagnostic() {
    let sentinels = [
        TOKEN,
        MI_TOKEN,
        IMDS_TOKEN,
        CC_TOKEN,
        "client-secret-sentinel-8a9b",
        IDENTITY_HEADER,
        "upstream-body-sentinel-5b6a",
        "raw-row-sentinel-8e2f",
        "unloaded-secret-47c9",
        "field-sentinel-0d1e",
        "evil",
        "http",
        "127.0.0.1",
        "api-version",
        "/secrets",
    ];
    let server = MockServer::start().await;
    let uri = server.uri();
    let upstream = "upstream-body-sentinel-5b6a password=unloaded-secret-47c9";
    let other = MockServer::start().await;
    listing(
        &server,
        TOKEN,
        json!([
            row(&uri, "good"),
            {"raw-row-sentinel-8e2f": "raw-row-sentinel-8e2f"},
            row(&uri, "deep"),
            row(&uri, "K401"),
            row(&uri, "K500"),
            row(&uri, "K200"),
            row(&uri, "K302"),
            row(&uri, "ARRAY"),
            row(&uri, "EMPTYNAME"),
        ]),
        Some(&format!("{}/secrets?evil=1", other.uri())),
    )
    .await;
    secret(&server, TOKEN, "good", "good-secret-1a2b").await;
    read(
        &server,
        TOKEN,
        "deep",
        json_body(&json!({"value": format!(
            r#"{{"field-sentinel-0d1e":{}"unloaded-secret-47c9"{}}}"#,
            r#"{"a":"#.repeat(10),
            "}".repeat(10)
        )})),
    )
    .await;
    read(
        &server,
        TOKEN,
        "ARRAY",
        json_body(&json!({"value": ["unloaded-secret-47c9"]})),
    )
    .await;
    read(
        &server,
        TOKEN,
        "EMPTYNAME",
        json_body(&json!({"id": format!("{uri}/secrets//x"), "value": "unloaded-secret-47c9"})),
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
    let keys = ["deep", "K401", "K500", "K200", "K302", "ARRAY", "EMPTYNAME"];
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
    identity(&auth, raw_body(500, upstream)).await;
    probe(&auth, 200).await;
    imds_token(&auth, raw_body(200, upstream)).await;
    login(&auth, raw_body(400, upstream)).await;
    let mut mi = bare(&uri, &auth_uri, &["*"]);
    mi.identity_endpoint = Some(format!("{auth_uri}/msi/token"));
    mi.identity_header = Some(Zeroizing::new(IDENTITY_HEADER.to_owned()));
    let imds = bare(&uri, &auth_uri, &["*"]);
    let unprobed = MockServer::start().await;
    login(&unprobed, raw_body(400, upstream)).await;
    let cc = with_client_credentials(bare(&uri, &unprobed.uri(), &["a", "b"]));
    let none = bare(&uri, &unprobed.uri(), &["*"]);
    for c in [mi, imds, cc, none] {
        seen.push(format!("{c:?}"));
        seen.push(format!("{:?}", Azure::new(c.clone())));
        seen.extend(
            load(c.clone(), LoadPolicy::default())
                .await
                .1
                .unwrap()
                .warnings,
        );
        seen.push(load_strict_err(c).await);
    }
    let mut full = with_client_credentials(config(&uri, &["*"]));
    full.identity_header = Some(Zeroizing::new(IDENTITY_HEADER.to_owned()));
    seen.push(format!("{full:?}"));
    seen.push(format!("{:?}", Azure::new(full)));

    assert!(seen.len() > 25, "{seen:?}");
    for message in &seen {
        for s in sentinels {
            // Debug output shows the endpoints, which are configuration.
            if message.starts_with("Azure") && matches!(s, "http" | "127.0.0.1") {
                continue;
            }
            assert!(!message.contains(s), "{s} in {message}");
        }
        assert!(!message.contains("good-secret-1a2b"), "{message}");
    }
    // The refused next link was never followed.
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[test]
fn config_debug_is_redacting() {
    let mut c = with_client_credentials(config("https://test-vault.vault.azure.net", &["*"]));
    c.identity_endpoint = Some("http://localhost:41056/msi/token".into());
    c.identity_header = Some(Zeroizing::new(IDENTITY_HEADER.to_owned()));
    for shown in [format!("{c:?}"), format!("{:?}", Azure::new(c.clone()))] {
        for s in [TOKEN, "client-secret-sentinel-8a9b", IDENTITY_HEADER] {
            assert!(!shown.contains(s), "{s} in {shown}");
        }
        assert!(shown.contains("test-vault.vault.azure.net"), "{shown}");
        assert!(shown.contains("tenant-1"), "{shown}");
        assert!(shown.contains("client-1"), "{shown}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_listed_secrets_are_skipped_quietly() {
    // Azure refuses to read a disabled secret (403). The listing says it is
    // disabled, so it is not read, in either mode.
    let server = MockServer::start().await;
    let uri = server.uri();
    let disabled = json!({"id": format!("{uri}/secrets/off"), "attributes": {"enabled": false}});
    // Only `false` means disabled.
    let unknown =
        json!({"id": format!("{uri}/secrets/unknown"), "attributes": {"enabled": "false"}});
    let bare = json!({"id": format!("{uri}/secrets/bare")});
    listing(
        &server,
        TOKEN,
        json!([disabled, row(&uri, "live"), unknown, bare]),
        None,
    )
    .await;
    read(
        &server,
        TOKEN,
        "off",
        raw_body(403, r#"{"error":{"code":"Forbidden"}}"#),
    )
    .await;
    secret(&server, TOKEN, "live", "live-secret-4d8e").await;
    secret(&server, TOKEN, "unknown", "unknown-secret-7a1f").await;
    secret(&server, TOKEN, "bare", "bare-secret-9c3b").await;
    for policy in [LoadPolicy::default(), strict()] {
        let (sc, result) = load(config(&uri, &["*"]), policy).await;
        let summary = result.unwrap();
        assert_eq!(summary.names, ["live", "unknown", "bare"]);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!(sc.scrub("live-secret-4d8e"), "**redacted**");
    }
    assert_eq!(hits(&server, "/secrets/off").await, 0);

    // Named, it is still read, and its 403 is a failure.
    let (_, summary) = load_ok(config(&uri, &["off"])).await;
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'off' from provider azure: HTTP 403"]
    );
}
