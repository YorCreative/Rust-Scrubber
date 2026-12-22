#![cfg(feature = "vault")]

//! The Vault provider against a mock Vault (digest §2.2 and §3: VaultTest,
//! VaultClientTest, and the Vault rows of ProviderFailureBoundaryTest and
//! SecretDepthLimitTest).

use scrubber::Scrubber;
use scrubber::secrets::{
    LoadPolicy, LoadSummary, SecretLoadError, SecretManager, Vault, VaultConfig,
};
use serde_json::{Value, json};
use wiremock::matchers::{method, path, path_regex, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

const TOKEN: &str = "hvs.token-sentinel-3d9a";

fn config(host: &str, keys: &[&str]) -> VaultConfig {
    VaultConfig {
        host: host.to_owned(),
        token: Zeroizing::new(TOKEN.to_owned()),
        namespace: None,
        engine: "secret".into(),
        path: String::new(),
        version: 2,
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
    }
}

fn v1(mut c: VaultConfig) -> VaultConfig {
    c.version = 1;
    c
}

fn strict() -> LoadPolicy {
    LoadPolicy {
        continue_on_failure: false,
        ..LoadPolicy::default()
    }
}

/// Build a scrubber over `config`, load it off the async runtime, and return
/// both.
async fn load(
    config: VaultConfig,
    policy: LoadPolicy,
) -> (Scrubber, Result<LoadSummary, SecretLoadError>) {
    let sc = Scrubber::builder()
        .secret_manager(SecretManager::new(policy).provider(Vault::new(config)))
        .build()
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let result = sc.load_secrets();
        (sc, result)
    })
    .await
    .unwrap()
}

async fn load_ok(config: VaultConfig) -> (Scrubber, LoadSummary) {
    let (sc, result) = load(config, LoadPolicy::default()).await;
    (sc, result.unwrap())
}

async fn load_strict_err(config: VaultConfig) -> String {
    match load(config, strict()).await.1 {
        Err(SecretLoadError::Failed(message)) => message,
        other => panic!("expected a failed load, got {other:?}"),
    }
}

fn json_body(body: &Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body.to_string().into_bytes(), "application/json")
}

/// Answer the KV v2 listing of `dir` (an encoded API path below
/// `/v1/secret/metadata/`; `""` for the root) with `keys`.
async fn list(server: &MockServer, dir: &str, keys: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/v1/secret/metadata/{dir}")))
        .and(query_param("list", "true"))
        .respond_with(json_body(&json!({"data": {"keys": keys}})))
        .mount(server)
        .await;
}

/// Fail the KV v2 listing of `dir` with `status`.
async fn list_fails(server: &MockServer, dir: &str, status: u16) {
    Mock::given(method("GET"))
        .and(path(format!("/v1/secret/metadata/{dir}")))
        .and(query_param("list", "true"))
        .respond_with(ResponseTemplate::new(status).set_body_string("upstream-body-sentinel-5b6a"))
        .mount(server)
        .await;
}

/// Answer the KV v2 read of `secret` with `data` as its fields.
async fn secret(server: &MockServer, secret: &str, data: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/v1/secret/data/{secret}")))
        .and(query_param_is_missing("list"))
        .respond_with(json_body(
            &json!({"data": {"data": data, "metadata": {"version": 1}}}),
        ))
        .mount(server)
        .await;
}

/// Answer `GET {api_path}` (no `list`) with a raw `body`.
async fn raw_read(server: &MockServer, api_path: &str, status: u16, body: &str) {
    Mock::given(method("GET"))
        .and(path(api_path))
        .and(query_param_is_missing("list"))
        .respond_with(
            ResponseTemplate::new(status)
                .set_body_raw(body.as_bytes().to_vec(), "application/json"),
        )
        .mount(server)
        .await;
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

#[tokio::test(flavor = "multi_thread")]
async fn kv2_discovery_reads_every_secret() {
    let server = MockServer::start().await;
    list(
        &server,
        "",
        json!(["api-key", "db-password", "nested/", "config"]),
    )
    .await;
    list(&server, "nested", json!(["inner-secret"])).await;
    secret(&server, "api-key", json!({"value": "sk_live_abc123"})).await;
    secret(&server, "db-password", json!({"password": "super_secret"})).await;
    secret(
        &server,
        "nested/inner-secret",
        json!({"value": "inner-value-77"}),
    )
    .await;
    secret(
        &server,
        "config",
        json!({"port": 5432, "timeout": 30.5, "enabled": true, "disabled": false,
               "empty": null, "blank": "", "valid": "keep_this"}),
    )
    .await;

    let (sc, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(
        summary.names,
        [
            "api-key.value",
            "db-password.password",
            "nested/inner-secret.value",
            "config.port",
            "config.timeout",
            "config.valid",
        ]
    );
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(
        sc.scrub("sk_live_abc123 super_secret inner-value-77 keep_this 5432"),
        "**redacted** **redacted** **redacted** **redacted** **redacted**"
    );
    assert_eq!(
        urls(&server).await,
        [
            "/v1/secret/metadata/?list=true",
            "/v1/secret/data/api-key",
            "/v1/secret/data/db-password",
            "/v1/secret/metadata/nested?list=true",
            "/v1/secret/data/nested/inner-secret",
            "/v1/secret/data/config",
        ]
    );

    let empty = MockServer::start().await;
    list(&empty, "", json!([])).await;
    let (_, summary) = load(config(&empty.uri(), &["*"]), strict()).await;
    assert!(summary.unwrap().names.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn kv1_paths() {
    let server = MockServer::start().await;
    // KV v1: no `metadata` or `data` segment; a base path is trimmed of `/`.
    Mock::given(path("/v1/kv/myapp/production"))
        .and(query_param("list", "true"))
        .respond_with(json_body(&json!({"data": {"keys": ["config"]}})))
        .mount(&server)
        .await;
    raw_read(
        &server,
        "/v1/kv/myapp/production/config",
        200,
        // v1 reads `data`: a `data` field inside it is an ordinary field.
        r#"{"data":{"key":"value-1a","data":{"x":"inner-2b"}}}"#,
    )
    .await;
    let mut c = v1(config(&server.uri(), &["*"]));
    c.engine = "kv".into();
    c.path = "/myapp/production/".into();
    let (sc, summary) = load_ok(c).await;
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(summary.names, ["config.key", "config.data.x"]);
    assert_eq!(sc.scrub("value-1a inner-2b"), "**redacted** **redacted**");

    // Any version but 2 is KV v1; explicit keys read the same paths.
    raw_read(
        &server,
        "/v1/secret/myapp/config",
        200,
        r#"{"data":{"key":"value-3c"}}"#,
    )
    .await;
    for version in [0, 1, 3] {
        let mut c = config(&server.uri(), &["myapp/config"]);
        c.version = version;
        let (_, summary) = load_ok(c).await;
        assert_eq!(summary.names, ["myapp/config.key"], "version {version}");
    }

    // KV v2 with a custom engine and a base path.
    Mock::given(path("/v1/kv/metadata/myapp/production/config"))
        .and(query_param("list", "true"))
        .respond_with(json_body(&json!({"data": {"keys": []}})))
        .mount(&server)
        .await;
    let mut c = config(&server.uri(), &["*"]);
    c.engine = "kv".into();
    c.path = "myapp/production/config".into();
    load_ok(c).await;

    assert_eq!(
        urls(&server).await,
        [
            "/v1/kv/myapp/production?list=true",
            "/v1/kv/myapp/production/config",
            "/v1/secret/myapp/config",
            "/v1/secret/myapp/config",
            "/v1/secret/myapp/config",
            "/v1/kv/metadata/myapp/production/config?list=true",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn namespace_header_rules() {
    for (namespace, sent) in [
        (None, None),
        (Some(""), None),
        (Some("0"), None),
        (Some("team-a"), Some("team-a")),
    ] {
        let server = MockServer::start().await;
        list(&server, "", json!(["app"])).await;
        secret(&server, "app", json!({"token": "app-value-3e1f"})).await;
        let mut c = config(&server.uri(), &["*"]);
        c.namespace = namespace.map(str::to_owned);
        let (_, summary) = load_ok(c).await;
        assert_eq!(summary.names, ["app.token"]);

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for r in &requests {
            let token = r.headers.get("x-vault-token").map(|v| v.to_str().unwrap());
            assert_eq!(token, Some(TOKEN));
            let ns = r
                .headers
                .get("x-vault-namespace")
                .map(|v| v.to_str().unwrap());
            assert_eq!(ns, sent, "{namespace:?}");
            assert!(r.headers.get("authorization").is_none());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn list_uses_get_list_true() {
    let server = MockServer::start().await;
    list(&server, "", json!(["dir/", "top"])).await;
    list(&server, "dir", json!(["inner"])).await;
    secret(&server, "top", json!({"v": "top-value-1"})).await;
    secret(&server, "dir/inner", json!({"v": "inner-value-2"})).await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["dir/inner.v", "top.v"]);

    let requests = server.received_requests().await.unwrap();
    let seen: Vec<(String, String, Option<String>)> = requests
        .iter()
        .map(|r| {
            (
                r.method.to_string(),
                r.url.path().to_owned(),
                r.url.query().map(str::to_owned),
            )
        })
        .collect();
    let row =
        |m: &str, p: &str, q: Option<&str>| (m.to_owned(), p.to_owned(), q.map(str::to_owned));
    assert_eq!(
        seen,
        [
            row("GET", "/v1/secret/metadata/", Some("list=true")),
            row("GET", "/v1/secret/metadata/dir", Some("list=true")),
            row("GET", "/v1/secret/data/dir/inner", None),
            row("GET", "/v1/secret/data/top", None),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn path_segments_are_encoded() {
    let server = MockServer::start().await;
    list(&server, "base%20path", json!(["a b", "x?y/"])).await;
    list(&server, "base%20path/x%3Fy", json!(["c#d%"])).await;
    secret(&server, "base%20path/a%20b", json!({"v": "space-value-1"})).await;
    secret(
        &server,
        "base%20path/x%3Fy/c%23d%25",
        json!({"v": "hash-value-2"}),
    )
    .await;
    // pchar is kept: unreserved, sub-delims, `:` and `@`.
    secret(
        &server,
        "base%20path/%C3%BCn%C3%AF/ok:@+!$&'()*,;=-._~",
        json!({"v": "unicode-value-3"}),
    )
    .await;

    let mut c = config(&server.uri(), &["*"]);
    c.path = "base path/".into();
    let (_, summary) = load_ok(c.clone()).await;
    assert_eq!(summary.names, ["a b.v", "x?y/c#d%.v"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);

    c.keys = vec!["ünï/ok:@+!$&'()*,;=-._~".into()];
    let (_, summary) = load_ok(c).await;
    assert_eq!(summary.names, ["ünï/ok:@+!$&'()*,;=-._~.v"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);

    assert_eq!(
        urls(&server).await,
        [
            "/v1/secret/metadata/base%20path?list=true",
            "/v1/secret/data/base%20path/a%20b",
            "/v1/secret/metadata/base%20path/x%3Fy?list=true",
            "/v1/secret/data/base%20path/x%3Fy/c%23d%25",
            "/v1/secret/data/base%20path/%C3%BCn%C3%AF/ok:@+!$&'()*,;=-._~",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn directory_depth_10_warns() {
    let server = MockServer::start().await;
    list(&server, "", json!(["top", "level/"])).await;
    Mock::given(path_regex(r"^/v1/secret/metadata/level(/level)*$"))
        .and(query_param("list", "true"))
        .respond_with(json_body(&json!({"data": {"keys": ["level/"]}})))
        .mount(&server)
        .await;
    secret(&server, "top", json!({"value": "top_value"})).await;

    let deepest = ["level"; 10].join("/");
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["top.value"]);
    // Continue-mode depth warnings name no provider (digest §1.9).
    assert_eq!(
        summary.warnings,
        [format!(
            "Scrubber: Vault path '{deepest}' exceeds the maximum directory depth of 10; secrets below it were not loaded"
        )]
    );
    // The root and nine nested levels are listed; the tenth is not.
    let lists = urls(&server)
        .await
        .into_iter()
        .filter(|u| u.ends_with("?list=true"))
        .count();
    assert_eq!(lists, 10);

    // Strict-mode depth failures do name it.
    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        format!(
            "Scrubber: Vault path '{deepest}' from provider vault exceeds the maximum directory depth of 10; secrets below it were not loaded"
        )
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nested_list_failure_subject() {
    // Strict: an unlistable directory fails the load, and nothing below it
    // is read.
    let server = MockServer::start().await;
    list(&server, "", json!(["app/"])).await;
    list_fails(&server, "app", 403).await;
    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        "Scrubber: failed to list directory 'app/' from provider vault: HTTP 403"
    );
    assert_eq!(
        urls(&server).await,
        [
            "/v1/secret/metadata/?list=true",
            "/v1/secret/metadata/app?list=true"
        ]
    );

    // Continue: its siblings still load.
    let server = MockServer::start().await;
    list(&server, "", json!(["alpha", "app/", "zeta"])).await;
    list_fails(&server, "app", 403).await;
    secret(&server, "alpha", json!({"token": "alpha-value-1c2d"})).await;
    secret(&server, "zeta", json!({"token": "zeta-value-5e6f"})).await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["alpha.token", "zeta.token"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list directory 'app/' from provider vault: HTTP 403"]
    );

    // Nested: the subject is the full directory path.
    let server = MockServer::start().await;
    list(&server, "", json!(["outer/"])).await;
    list(&server, "outer", json!(["inner/", "kept"])).await;
    list_fails(&server, "outer/inner", 500).await;
    secret(&server, "outer/kept", json!({"token": "kept-value-7a8b"})).await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["outer/kept.token"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list directory 'outer/inner/' from provider vault: HTTP 500"]
    );

    // Control characters in a directory name are cleaned.
    let server = MockServer::start().await;
    list(&server, "", json!(["ap\u{1b}p\n/"])).await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert!(summary.names.is_empty());
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list directory 'ap?p?/' from provider vault: HTTP 404"]
    );

    // The root's listing has no subject.
    let server = MockServer::start().await;
    list_fails(&server, "", 403).await;
    let root = "Scrubber: failed to list secrets from provider vault: HTTP 403";
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.warnings, [root]);
    assert_eq!(load_strict_err(config(&server.uri(), &["*"])).await, root);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_entries_warn() {
    let server = MockServer::start().await;
    list(
        &server,
        "",
        json!([
            "alpha",
            ["raw-row-sentinel-8e2f"],
            "",
            "dir/",
            7,
            null,
            "//"
        ]),
    )
    .await;
    list(&server, "dir", json!(["/", "zeta"])).await;
    secret(&server, "alpha", json!({"token": "alpha-value-1c2d"})).await;
    secret(&server, "dir/zeta", json!({"token": "zeta-value-5e6f"})).await;

    let (sc, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["alpha.token", "dir/zeta.token"]);
    assert_eq!(
        summary.warnings,
        [
            "Scrubber: failed to list entry 2 from provider vault: invalid secret metadata",
            "Scrubber: failed to list entry 3 from provider vault: invalid secret metadata",
            "Scrubber: failed to list entry 1 of directory 'dir/' from provider vault: invalid secret metadata",
            "Scrubber: failed to list entry 5 from provider vault: invalid secret metadata",
            "Scrubber: failed to list entry 6 from provider vault: invalid secret metadata",
            "Scrubber: failed to list entry 7 from provider vault: invalid secret metadata",
        ]
    );
    assert_eq!(
        sc.scrub("alpha-value-1c2d zeta-value-5e6f"),
        "**redacted** **redacted**"
    );

    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        "Scrubber: failed to list entry 2 from provider vault: invalid secret metadata"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_and_directory_with_same_name_are_independent() {
    // The secret `app` loads though the directory `app/` cannot be listed.
    let server = MockServer::start().await;
    list(&server, "", json!(["app", "app/", "zeta"])).await;
    list_fails(&server, "app", 403).await;
    secret(&server, "app", json!({"token": "app-value-3e1f"})).await;
    secret(&server, "zeta", json!({"token": "zeta-value-5e6f"})).await;
    let (sc, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["app.token", "zeta.token"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list directory 'app/' from provider vault: HTTP 403"]
    );
    assert_eq!(sc.scrub("app-value-3e1f"), "**redacted**");
    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        "Scrubber: failed to list directory 'app/' from provider vault: HTTP 403"
    );

    // Strict: a read failing below the listing propagates as itself.
    let server = MockServer::start().await;
    list(&server, "", json!(["app", "app/"])).await;
    list(&server, "app", json!(["db"])).await;
    secret(&server, "app", json!({"token": "app-value-3e1f"})).await;
    raw_read(
        &server,
        "/v1/secret/data/app/db",
        500,
        "upstream-body-sentinel-5b6a",
    )
    .await;
    let read_failed = "Scrubber: failed to retrieve secret 'app/db' from provider vault: HTTP 500";
    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        read_failed
    );
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["app.token"]);
    assert_eq!(summary.warnings, [read_failed]);
}

#[tokio::test(flavor = "multi_thread")]
async fn big_integers_keep_digits() {
    let server = MockServer::start().await;
    raw_read(
        &server,
        "/v1/secret/data/app",
        200,
        r#"{"data":{"data":{"id":12345678901234567890123,"port":5432,"password":"päss\/word"},"metadata":{"version":1}}}"#,
    )
    .await;
    raw_read(
        &server,
        "/v1/secret/app",
        200,
        r#"{"data":{"id":12345678901234567890123,"port":5432,"password":"päss\/word"}}"#,
    )
    .await;
    for c in [
        config(&server.uri(), &["app"]),
        v1(config(&server.uri(), &["app"])),
    ] {
        let (sc, summary) = load_ok(c).await;
        assert_eq!(summary.names, ["app.id", "app.port", "app.password"]);
        assert_eq!(
            sc.scrub("id=12345678901234567890123 port=5432"),
            "id=**redacted** port=**redacted**"
        );
        // Escapes are decoded; a partial value is left alone.
        assert_eq!(
            sc.scrub("login päss/word and raw päss"),
            "login **redacted** and raw päss"
        );
        // The digits are exact: a rounded float would not match.
        assert_eq!(
            sc.scrub("id=12345678901234567000000"),
            "id=12345678901234567000000"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_leaves_loads_nothing() {
    let server = MockServer::start().await;
    for (name, v2, v1_body) in [
        (
            "flags",
            r#"{"data":{"data":{"enabled":true},"metadata":{"version":1}}}"#,
            r#"{"data":{"enabled":true}}"#,
        ),
        (
            "nulls",
            r#"{"data":{"data":{"a":null,"b":"","c":{},"d":[]}}}"#,
            r#"{"data":{"a":null,"b":"","c":{},"d":[]}}"#,
        ),
        ("deleted", r#"{"data":{"data":null}}"#, r#"{"data":null}"#),
        ("empty", r#"{"data":{"data":{}}}"#, r#"{"data":{}}"#),
    ] {
        raw_read(&server, &format!("/v1/secret/data/{name}"), 200, v2).await;
        raw_read(&server, &format!("/v1/secret/{name}"), 200, v1_body).await;
    }
    let keys = ["flags", "nulls", "deleted", "empty"];
    for c in [
        config(&server.uri(), &keys),
        v1(config(&server.uri(), &keys)),
    ] {
        let (sc, summary) = load_ok(c).await;
        assert!(summary.names.is_empty(), "{:?}", summary.names);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!(
            sc.scrub(r#"enabled true {"enabled":true}"#),
            r#"enabled true {"enabled":true}"#
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_keys_flatten_without_original() {
    let server = MockServer::start().await;
    raw_read(
        &server,
        "/v1/secret/data/app",
        200,
        r#"{"data":{"data":{"user":"app-user-1","password":"app-pass-2","json":"{\"inner\":\"not-parsed-3\"}"}}}"#,
    )
    .await;
    secret(&server, "svc/api", json!({"token": "svc-token-4"})).await;

    let (sc, summary) = load_ok(config(&server.uri(), &["app", "missing", "svc/api"])).await;
    // No secret holds the whole document; a string holding JSON is one leaf.
    assert_eq!(
        summary.names,
        ["app.user", "app.password", "app.json", "svc/api.token"]
    );
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'missing' from provider vault: HTTP 404"]
    );
    assert_eq!(
        sc.scrub(r#"{"inner":"not-parsed-3"} not-parsed-3"#),
        "**redacted** not-parsed-3"
    );
    assert_eq!(
        urls(&server).await,
        [
            "/v1/secret/data/app",
            "/v1/secret/data/missing",
            "/v1/secret/data/svc/api"
        ]
    );
    assert_eq!(
        load_strict_err(config(&server.uri(), &["missing"])).await,
        "Scrubber: failed to retrieve secret 'missing' from provider vault: HTTP 404"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unset_token_is_not_configured() {
    let server = MockServer::start().await;
    list(&server, "", json!(["app"])).await;
    let message =
        "Scrubber: failed to load secrets from provider vault: authentication not configured";
    for keys in [&["*"][..], &["app", "other"][..]] {
        let mut c = config(&server.uri(), keys);
        c.token = Zeroizing::new(String::new());
        let (_, summary) = load_ok(c.clone()).await;
        assert_eq!(summary.warnings, [message]);
        assert!(summary.names.is_empty());
        assert_eq!(load_strict_err(c).await, message);
    }
    assert!(urls(&server).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_vault_rejects_are_categorised() {
    let server = MockServer::start().await;
    for (name, status, body) in [
        // A lone surrogate is invalid JSON, as PHP's `json_decode` has it.
        ("lone", 200, r#"{"data":{"data":{"password":"\ud800"}}}"#),
        ("notjson", 200, "upstream-body-sentinel-5b6a"),
        ("scalar", 200, r#"{"data":{"data":"field-sentinel-0d1e"}}"#),
        ("moved", 302, "{}"),
    ] {
        Mock::given(path(format!("/v1/secret/data/{name}")))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_raw(body.as_bytes().to_vec(), "application/json")
                    .insert_header("location", "https://evil.example.net/x"),
            )
            .mount(&server)
            .await;
    }
    Mock::given(path("/v1/secret/metadata/"))
        .respond_with(json_body(&json!({"data": {"keys": "field-sentinel-0d1e"}})))
        .mount(&server)
        .await;

    let (_, summary) = load_ok(config(
        &server.uri(),
        &["lone", "notjson", "scalar", "moved"],
    ))
    .await;
    assert_eq!(
        summary.warnings,
        [
            "Scrubber: failed to retrieve secret 'lone' from provider vault: invalid JSON response",
            "Scrubber: failed to retrieve secret 'notjson' from provider vault: invalid JSON response",
            "Scrubber: failed to retrieve secret 'scalar' from provider vault: unexpected response",
            "Scrubber: failed to retrieve secret 'moved' from provider vault: unexpected redirect",
        ]
    );

    // A listing whose `keys` is not a list.
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to list secrets from provider vault: unexpected response"]
    );

    // The same in discovery.
    let server = MockServer::start().await;
    list(&server, "", json!(["lone", "kept"])).await;
    raw_read(
        &server,
        "/v1/secret/data/lone",
        200,
        r#"{"data":{"data":{"a":"\udc00"}}}"#,
    )
    .await;
    secret(&server, "kept", json!({"v": "kept-value-9c"})).await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["kept.v"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'lone' from provider vault: invalid JSON response"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nested_values_follow_the_extractor() {
    let deep = format!(
        r#"{{"shallow":"loaded-secret-58d0","nested":{}"unloaded-secret-47c9"{}}}"#,
        r#"{"n":"#.repeat(10),
        "}".repeat(10)
    );
    let body = format!(r#"{{"data":{{"data":{deep}}}}}"#);
    let server = MockServer::start().await;
    list(&server, "", json!(["bundle"])).await;
    raw_read(&server, "/v1/secret/data/bundle", 200, &body).await;

    for keys in [&["*"][..], &["bundle"][..]] {
        let (sc, summary) = load_ok(config(&server.uri(), keys)).await;
        assert_eq!(summary.names, ["bundle.shallow"]);
        assert_eq!(
            summary.warnings,
            [
                "Scrubber: secret 'bundle' exceeds the maximum nesting depth of 10; deeper values were not loaded"
            ]
        );
        assert_eq!(sc.scrub("loaded-secret-58d0"), "**redacted**");
        assert_eq!(
            load_strict_err(config(&server.uri(), keys)).await,
            "Scrubber: secret 'bundle' from provider vault exceeds the maximum nesting depth of 10; deeper values were not loaded"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_or_token_in_any_diagnostic() {
    let sentinels = [
        TOKEN,
        "upstream-body-sentinel-5b6a",
        "raw-row-sentinel-8e2f",
        "unloaded-secret-47c9",
        "bad-entry-sentinel-9f3e",
        "field-sentinel-0d1e",
        "evil",
    ];
    let upstream = "upstream-body-sentinel-5b6a password=unloaded-secret-47c9";
    let server = MockServer::start().await;
    list(
        &server,
        "",
        json!([
            "good",
            {"bad-entry-sentinel-9f3e": "raw-row-sentinel-8e2f"},
            "deep",
            "lone",
            "dir/",
            "K401", "K500", "K200", "K302", "SCALAR",
        ]),
    )
    .await;
    list_fails(&server, "dir", 403).await;
    secret(&server, "good", json!({"v": "good-secret-1a2b"})).await;
    raw_read(
        &server,
        "/v1/secret/data/deep",
        200,
        &format!(
            r#"{{"data":{{"data":{{"field-sentinel-0d1e":{}"unloaded-secret-47c9"{}}}}}}}"#,
            r#"{"a":"#.repeat(10),
            "}".repeat(10)
        ),
    )
    .await;
    raw_read(
        &server,
        "/v1/secret/data/lone",
        200,
        r#"{"data":{"data":{"field-sentinel-0d1e":"unloaded-secret-47c9\ud800"}}}"#,
    )
    .await;
    raw_read(
        &server,
        "/v1/secret/data/SCALAR",
        200,
        r#"{"data":{"data":"unloaded-secret-47c9"}}"#,
    )
    .await;
    for (k, status, body) in [
        ("K401", 401, upstream),
        ("K500", 500, upstream),
        ("K200", 200, "not json upstream-body-sentinel-5b6a"),
        ("K302", 302, upstream),
    ] {
        Mock::given(path(format!("/v1/secret/data/{k}")))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_string(body)
                    .insert_header("location", "https://evil.example.net/x"),
            )
            .mount(&server)
            .await;
    }

    let mut seen = Vec::new();
    let base = server.uri();
    let keys = ["deep", "lone", "K401", "K500", "K200", "K302", "SCALAR"];
    for keys in [&["*"][..], &keys[..]] {
        let (_, result) = load(config(&base, keys), LoadPolicy::default()).await;
        seen.extend(result.unwrap().warnings);
        for key in keys {
            let message = match load(config(&base, &[*key]), strict()).await.1 {
                Err(e) => e.to_string(),
                Ok(summary) => format!("{summary:?}"),
            };
            seen.push(message);
        }
    }
    let mut unset = config(&base, &["*"]);
    unset.token = Zeroizing::new(String::new());
    seen.extend(load(unset, LoadPolicy::default()).await.1.unwrap().warnings);
    let mut c = config(&base, &["*"]);
    c.namespace = Some("ns-1".into());
    seen.push(format!("{c:?}"));
    seen.push(format!("{:?}", Vault::new(c)));

    assert!(seen.len() > 15, "{seen:?}");
    for message in &seen {
        for s in sentinels {
            assert!(!message.contains(s), "{s} in {message}");
        }
        assert!(!message.contains("good-secret-1a2b"), "{message}");
    }
}

#[test]
fn config_debug_is_redacting() {
    let mut c = config("https://vault.example.com", &["*"]);
    c.namespace = Some("team-a".into());
    let shown = format!("{c:?}");
    assert!(!shown.contains(TOKEN), "{shown}");
    assert!(shown.contains("vault.example.com"), "{shown}");
    assert!(shown.contains("team-a"), "{shown}");
    let shown = format!("{:?}", Vault::new(c));
    assert!(!shown.contains(TOKEN), "{shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_vault_envelopes_warn_or_fail_according_to_policy() {
    for (version, key, endpoint, body) in [
        (1, "app", "/v1/secret/app", json!({})),
        (1, "app", "/v1/secret/app", json!(null)),
        (2, "app", "/v1/secret/data/app", json!({"data":{}})),
        (2, "app", "/v1/secret/data/app", json!({"data":{"data":[]}})),
        (2, "*", "/v1/secret/metadata/", json!({"data":[]})),
        (2, "*", "/v1/secret/metadata/", json!({"data":{}})),
        (
            2,
            "*",
            "/v1/secret/metadata/",
            json!({"data":{"keys":null}}),
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(path(endpoint))
            .respond_with(json_body(&body))
            .mount(&server)
            .await;
        let mut cfg = config(&server.uri(), &[key]);
        cfg.version = version;
        let (_, summary) = load_ok(cfg.clone()).await;
        assert!(summary.names.is_empty());
        let failure = load_strict_err(cfg).await;
        assert!(failure.ends_with("unexpected response"), "{body}");
        assert_eq!(summary.warnings, [failure]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_strict_reload_fails_closed_until_recovery() {
    let server = MockServer::start().await;
    let policy = LoadPolicy {
        retry_after_secs: 0,
        ..strict()
    };
    secret(&server, "app", json!({"password":"sample-secret"})).await;
    let (sc, first) = load(config(&server.uri(), &["app"]), policy).await;
    assert_eq!(first.unwrap().names, ["app.password"]);
    assert_eq!(sc.scrub("value=sample-secret"), "value=**redacted**");

    server.reset().await;
    raw_read(&server, "/v1/secret/data/app", 200, "[]").await;
    let reload = |sc: Scrubber| tokio::task::spawn_blocking(move || sc.load_secrets());
    assert!(matches!(
        reload(sc.clone()).await.unwrap(),
        Err(SecretLoadError::Failed(_))
    ));
    assert_eq!(sc.scrub("value=sample-secret"), "**redacted**");

    server.reset().await;
    secret(&server, "app", json!({"password":"rotated-secret"})).await;
    reload(sc.clone()).await.unwrap().unwrap();
    assert_eq!(sc.scrub("value=rotated-secret"), "value=**redacted**");
}

/// A KV v2 read of a deleted (or destroyed) current version, as Vault
/// answers it: 404, with the version's metadata and no data.
fn deleted(destroyed: bool) -> String {
    let deletion_time = if destroyed {
        ""
    } else {
        "2026-01-01T00:00:00Z"
    };
    json!({"data": {"data": null, "metadata": {
        "version": 2, "deletion_time": deletion_time, "destroyed": destroyed,
    }}})
    .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn listed_secrets_without_a_current_version_are_skipped_quietly() {
    // Vault keeps listing a secret whose current version was deleted or
    // destroyed. It has nothing to load, in either mode.
    let server = MockServer::start().await;
    list(&server, "", json!(["gone", "live", "destroyed"])).await;
    raw_read(&server, "/v1/secret/data/gone", 404, &deleted(false)).await;
    raw_read(&server, "/v1/secret/data/destroyed", 404, &deleted(true)).await;
    secret(&server, "live", json!({"password": "live-pass-6f2a"})).await;
    for policy in [LoadPolicy::default(), strict()] {
        let (sc, result) = load(config(&server.uri(), &["*"]), policy).await;
        let summary = result.unwrap();
        assert_eq!(summary.names, ["live.password"]);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!(sc.scrub("live-pass-6f2a"), "**redacted**");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_named_secret_without_a_current_version_is_a_failure() {
    let server = MockServer::start().await;
    raw_read(&server, "/v1/secret/data/gone", 404, &deleted(false)).await;
    let message =
        "Scrubber: failed to retrieve secret 'gone' from provider vault: no current version";
    let (_, summary) = load_ok(config(&server.uri(), &["gone"])).await;
    assert_eq!(summary.warnings, [message]);
    assert_eq!(
        load_strict_err(config(&server.uri(), &["gone"])).await,
        message
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_404_without_version_metadata_is_still_a_failure() {
    let server = MockServer::start().await;
    list(&server, "", json!(["never", "half"])).await;
    // A path never written: no metadata.
    raw_read(&server, "/v1/secret/data/never", 404, r#"{"errors":[]}"#).await;
    // Metadata, but data too.
    raw_read(
        &server,
        "/v1/secret/data/half",
        404,
        r#"{"data":{"data":{"k":"v"},"metadata":{"version":1}}}"#,
    )
    .await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(
        summary.warnings,
        [
            "Scrubber: failed to retrieve secret 'never' from provider vault: HTTP 404",
            "Scrubber: failed to retrieve secret 'half' from provider vault: HTTP 404",
        ]
    );

    // KV v1 has no versions: a 404 is a failure, whatever it holds.
    let server = MockServer::start().await;
    raw_read(&server, "/v1/secret/gone", 404, &deleted(false)).await;
    let (_, summary) = load_ok(v1(config(&server.uri(), &["gone"]))).await;
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'gone' from provider vault: HTTP 404"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_at_the_end_of_a_key_is_requested() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/app/pinned"))
        .and(query_param("version", "1"))
        .respond_with(json_body(&json!({"data": {
            "data": {"password": "old-version-pass-1c4d"},
            "metadata": {"version": 1},
        }})))
        .mount(&server)
        .await;
    let key = "app/pinned?version=1";
    let (sc, summary) = load_ok(config(&server.uri(), &[key])).await;
    assert_eq!(summary.names, ["app/pinned?version=1.password"]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("old-version-pass-1c4d"), "**redacted**");
    assert_eq!(
        urls(&server).await,
        ["/v1/secret/data/app/pinned?version=1"]
    );

    // Below a base path too.
    let mut c = config(&server.uri(), &["pinned?version=1"]);
    c.path = "/app/".into();
    let (_, summary) = load_ok(c).await;
    assert_eq!(summary.names, ["pinned?version=1.password"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn any_other_question_mark_is_part_of_the_name() {
    let server = MockServer::start().await;
    let keys = ["a?b", "x?version=1a", "y?version=", "z?version=2?version=3"];
    load_ok(config(&server.uri(), &keys)).await;
    assert_eq!(
        urls(&server).await,
        [
            "/v1/secret/data/a%3Fb",
            "/v1/secret/data/x%3Fversion=1a",
            "/v1/secret/data/y%3Fversion=",
            "/v1/secret/data/z%3Fversion=2?version=3",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_name_is_never_read_as_a_version() {
    let server = MockServer::start().await;
    list(&server, "", json!(["x?version=1"])).await;
    load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(
        urls(&server).await,
        [
            "/v1/secret/metadata/?list=true",
            "/v1/secret/data/x%3Fversion=1"
        ]
    );
}
