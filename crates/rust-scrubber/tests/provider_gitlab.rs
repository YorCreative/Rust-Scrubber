#![cfg(feature = "gitlab")]

//! The GitLab provider against a mock GitLab (digest §2.1 and §3, GitlabTest).

use scrubber::Scrubber;
use scrubber::secrets::{
    GitLab, GitLabConfig, LoadPolicy, LoadSummary, SecretLoadError, SecretManager,
};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const TOKEN: &str = "glpat-token-sentinel-6a1f";
const VARIABLES: &str = "/api/v4/projects/42/variables";

const UPSTREAM: &str = "upstream said password=unloaded-secret-47c9";
const BAD_ROW: &str = "bad-row-secret-1";

fn config(host: &str, keys: &[&str]) -> GitLabConfig {
    GitLabConfig {
        project_id: "42".into(),
        token: Zeroizing::new(TOKEN.to_owned()),
        host: host.to_owned(),
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
    }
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
    config: GitLabConfig,
    policy: LoadPolicy,
) -> (Scrubber, Result<LoadSummary, SecretLoadError>) {
    let sc = Scrubber::builder()
        .secret_manager(SecretManager::new(policy).provider(GitLab::new(config)))
        .build()
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let result = sc.load_secrets();
        (sc, result)
    })
    .await
    .unwrap()
}

async fn load_ok(config: GitLabConfig) -> (Scrubber, LoadSummary) {
    let (sc, result) = load(config, LoadPolicy::default()).await;
    (sc, result.unwrap())
}

async fn load_strict_err(config: GitLabConfig) -> String {
    match load(config, strict()).await.1 {
        Err(SecretLoadError::Failed(message)) => message,
        other => panic!("expected a failed load, got {other:?}"),
    }
}

/// A JSON array of `{"key": k, "value": v}` rows.
fn rows(vars: &[(&str, &str)]) -> String {
    let rows: Vec<serde_json::Value> = vars
        .iter()
        .map(|(k, v)| serde_json::json!({"key": k, "value": v, "environment_scope": "*"}))
        .collect();
    serde_json::Value::Array(rows).to_string()
}

fn page(body: impl Into<String>, next: Option<&str>) -> ResponseTemplate {
    let t = ResponseTemplate::new(200).set_body_raw(body.into().into_bytes(), "application/json");
    match next {
        Some(next) => t.insert_header("link", format!("<{next}>; rel=\"next\"").as_str()),
        None => t,
    }
}

/// The path and query of each request `server` received, in order. (wiremock
/// rebuilds a request's URL on `localhost`, so the host is not compared.)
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

/// The path and query of an absolute URL.
fn rel(url: &str) -> String {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    after_scheme
        .find('/')
        .map_or_else(String::new, |i| after_scheme[i..].to_owned())
}

fn first_url(base: &str) -> String {
    format!("{base}{VARIABLES}?per_page=100")
}

fn next_url(base: &str) -> String {
    format!("{base}{VARIABLES}?page=2&per_page=100")
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_all_pages_and_flattens_json_values() {
    let server = MockServer::start().await;
    let base = server.uri();
    let next = next_url(&base);
    Mock::given(path(VARIABLES))
        .and(query_param("page", "2"))
        .respond_with(page(
            rows(&[
                ("LAST", "last-page-value"),
                ("DB_PASSWORD", "staging-pass-2"),
            ]),
            None,
        ))
        .mount(&server)
        .await;
    Mock::given(path(VARIABLES))
        .respond_with(page(
            rows(&[
                ("FIRST", "first-page-value"),
                (
                    "db",
                    r#"{"user":"db-user-1","pass":"db-pass-2","port":5432}"#,
                ),
                ("DB_PASSWORD", "production-pass-1"),
            ]),
            Some(&next),
        ))
        .mount(&server)
        .await;

    let (sc, summary) = load_ok(config(&base, &["*"])).await;
    assert_eq!(
        summary.names,
        [
            "FIRST",
            "db.user",
            "db.pass",
            "db.port",
            "db",
            "DB_PASSWORD",
            "LAST",
            "DB_PASSWORD#2"
        ]
    );
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(urls(&server).await, [rel(&first_url(&base)), rel(&next)]);
    assert_eq!(
        sc.scrub("x first-page-value y last-page-value"),
        "x **redacted** y **redacted**"
    );
    assert_eq!(
        sc.scrub("production-pass-1 staging-pass-2 db-pass-2"),
        "**redacted** **redacted** **redacted**"
    );

    // An empty project: one request, nothing loaded.
    let empty = MockServer::start().await;
    Mock::given(path(VARIABLES))
        .respond_with(page("[]", None))
        .mount(&empty)
        .await;
    let (_, summary) = load_ok(config(&empty.uri(), &["*"])).await;
    assert!(summary.names.is_empty());
    assert!(summary.warnings.is_empty());
    assert_eq!(urls(&empty).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn next_link_among_several_rels_and_with_commas() {
    for comma in [false, true] {
        let server = MockServer::start().await;
        let base = server.uri();
        let suffix = if comma { "&scopes=a,b" } else { "" };
        let next = format!("{}{suffix}", next_url(&base));
        let link = format!(
            "<{base}/x?page=1{suffix}>; rel=\"first\", <{next}>; rel=\"next\",<{base}/x?page=2>; rel=\"last\""
        );
        Mock::given(path(VARIABLES))
            .and(query_param("page", "2"))
            .respond_with(page(rows(&[("LAST", "last-value-2b")]), None))
            .mount(&server)
            .await;
        Mock::given(path(VARIABLES))
            .respond_with(
                page(rows(&[("FIRST", "first-value-1a")]), None)
                    .insert_header("link", link.as_str()),
            )
            .mount(&server)
            .await;
        let (_, summary) = load_ok(config(&base, &["*"])).await;
        assert_eq!(summary.names, ["FIRST", "LAST"]);
        assert_eq!(urls(&server).await, [rel(&first_url(&base)), rel(&next)]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn project_id_encoding_cases() {
    for (project, expected) in [
        ("42", "42"),
        ("group/project", "group%2Fproject"),
        ("group/sub/project", "group%2Fsub%2Fproject"),
        ("group%2Fproject", "group%2Fproject"),
        ("group%2fproject", "group%2Fproject"),
        ("a b+c~d", "a%20b%2Bc~d"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(page("[]", None))
            .mount(&server)
            .await;
        let base = server.uri();
        let mut c = config(&base, &["*"]);
        c.project_id = project.into();
        load_ok(c).await;
        assert_eq!(
            urls(&server).await,
            [format!(
                "/api/v4/projects/{expected}/variables?per_page=100"
            )],
            "{project}"
        );
    }

    // A key is encoded the same way.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let base = server.uri();
    let mut c = config(&base, &["a/b c", "x%2Fy"]);
    c.project_id = "group/project".into();
    load_ok(c).await;
    assert_eq!(
        urls(&server).await,
        [
            "/api/v4/projects/group%2Fproject/variables/a%2Fb%20c",
            "/api/v4/projects/group%2Fproject/variables/x%2Fy",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn first_page_failure_warns_and_loads_nothing() {
    let expected = "Scrubber: failed to retrieve secrets from provider gitlab: HTTP 500";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_body_string(UPSTREAM))
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert!(summary.names.is_empty());
    assert_eq!(summary.warnings, [expected]);
    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        expected
    );

    // A body that is not JSON, and one that is not a JSON list.
    for (body, category) in [
        (UPSTREAM, "invalid JSON response"),
        (r#"{"message":"bad-row-secret-1"}"#, "unexpected response"),
        (r#""bad-row-secret-1""#, "unexpected response"),
        // An empty object is not an empty list: PHP accepts it only by
        // accident of its decoder, and accepting it would load nothing.
        ("{}", "unexpected response"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(page(body, None))
            .mount(&server)
            .await;
        let message =
            format!("Scrubber: failed to retrieve secrets from provider gitlab: {category}");
        let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
        assert!(summary.names.is_empty());
        assert_eq!(summary.warnings, [message.as_str()]);
        assert_eq!(
            load_strict_err(config(&server.uri(), &["*"])).await,
            message
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn later_page_failure_keeps_earlier_rows() {
    let server = MockServer::start().await;
    let base = server.uri();
    let next = next_url(&base);
    Mock::given(path(VARIABLES))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(500).set_body_string(UPSTREAM))
        .mount(&server)
        .await;
    Mock::given(path(VARIABLES))
        .respond_with(page(rows(&[("FIRST", "first-page-value")]), Some(&next)))
        .mount(&server)
        .await;

    let (sc, summary) = load_ok(config(&base, &["*"])).await;
    assert_eq!(summary.names, ["FIRST"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secrets from provider gitlab: HTTP 500"]
    );
    assert_eq!(sc.scrub("first-page-value"), "**redacted**");

    let message = load_strict_err(config(&base, &["*"])).await;
    assert_eq!(
        message,
        "Scrubber: failed to retrieve secrets from provider gitlab: HTTP 500"
    );
    assert!(!message.contains("unloaded-secret-47c9"));
}

#[tokio::test(flavor = "multi_thread")]
async fn later_page_not_a_list_keeps_earlier_rows() {
    let server = MockServer::start().await;
    let base = server.uri();
    let next = next_url(&base);
    Mock::given(path(VARIABLES))
        .and(query_param("page", "2"))
        .respond_with(page(r#"{"message":"bad-row-secret-1"}"#, None))
        .mount(&server)
        .await;
    Mock::given(path(VARIABLES))
        .respond_with(page(rows(&[("FIRST", "first-page-value")]), Some(&next)))
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&base, &["*"])).await;
    assert_eq!(summary.names, ["FIRST"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secrets from provider gitlab: unexpected response"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn next_links_are_followed_on_the_configured_host() {
    // GitLab builds the link from its `external_url`, which behind a proxy
    // names another host, scheme or port. Only the link's query is used, on
    // the configured host and path, so the token never goes anywhere else.
    let cases: [fn(&str, u32) -> String; 7] = [
        |_, _| {
            "https://evil.example.net/api/v4/projects/42/variables?page=2&per_page=100".to_owned()
        },
        |host, port| format!("http://{host}.evil.net:{port}/elsewhere?page=2&per_page=100"),
        |host, port| format!("https://{host}:{port}{VARIABLES}?page=2&per_page=100"),
        |host, port| format!("http://{host}:{}{VARIABLES}?page=2&per_page=100", port ^ 1),
        |_, _| format!("{VARIABLES}?page=2&per_page=100"),
        |host, port| {
            format!(
                "http://{host}:{}{VARIABLES}?page=2&per_page=100",
                port + 65536
            )
        },
        |host, _| format!("http://{host}:abc{VARIABLES}?page=2&per_page=100#fragment"),
    ];
    for case in cases {
        let server = MockServer::start().await;
        let base = server.uri();
        let host = server.address().ip().to_string();
        let next = case(&host, server.address().port().into());
        Mock::given(path(VARIABLES))
            .and(query_param("page", "2"))
            .respond_with(page(rows(&[("LAST", "last-page-value")]), None))
            .mount(&server)
            .await;
        Mock::given(path(VARIABLES))
            .respond_with(page(rows(&[("FIRST", "first-page-value")]), Some(&next)))
            .mount(&server)
            .await;
        for policy in [LoadPolicy::default(), strict()] {
            let (sc, result) = load(config(&base, &["*"]), policy).await;
            let summary = result.unwrap();
            assert_eq!(summary.names, ["FIRST", "LAST"], "{next}");
            assert!(
                summary.warnings.is_empty(),
                "{next}: {:?}",
                summary.warnings
            );
            assert_eq!(sc.scrub("last-page-value"), "**redacted**");
        }
        assert_eq!(
            urls(&server).await[..2],
            [
                rel(&first_url(&base)),
                format!("{VARIABLES}?page=2&per_page=100")
            ],
            "{next}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn next_links_without_a_query_are_refused() {
    let refusal =
        "Scrubber: failed to retrieve secrets from provider gitlab: invalid next page link";
    for next in [
        "https://evil.example.net/steal",
        "https://evil.example.net/steal?",
        "https://evil.example.net/steal#page=2",
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(page(rows(&[("FIRST", "first-page-value")]), Some(next)))
            .mount(&server)
            .await;
        let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
        assert_eq!(summary.names, ["FIRST"], "{next}");
        assert_eq!(summary.warnings, [refusal], "{next}");
        assert_eq!(
            load_strict_err(config(&server.uri(), &["*"])).await,
            refusal
        );
        assert_eq!(urls(&server).await.len(), 2, "{next}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_query_in_a_key_is_sent_as_the_query() {
    // A variable's key holds letters, digits and `_` only, so what follows
    // a `?` is a query, such as the environment scope filter.
    let server = MockServer::start().await;
    let key = "DB_PASSWORD?filter[environment_scope]=production";
    Mock::given(path(format!("{VARIABLES}/DB_PASSWORD")))
        .and(query_param("filter[environment_scope]", "production"))
        .respond_with(page(
            r#"{"key":"DB_PASSWORD","value":"production-pass-5e1b","environment_scope":"production"}"#,
            None,
        ))
        .mount(&server)
        .await;
    let (sc, summary) = load_ok(config(&server.uri(), &[key])).await;
    assert_eq!(summary.names, [key]);
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(sc.scrub("production-pass-5e1b"), "**redacted**");
    assert_eq!(urls(&server).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_project_fails_before_any_request() {
    let server = MockServer::start().await;
    let message = "Scrubber: failed to load secrets from provider gitlab: project not configured";
    for keys in [&["*"][..], &["DB_PASSWORD"][..]] {
        let mut c = config(&server.uri(), keys);
        c.project_id = String::new();
        let (_, summary) = load_ok(c.clone()).await;
        assert_eq!(summary.warnings, [message]);
        assert_eq!(load_strict_err(c).await, message);
    }
    assert!(urls(&server).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_next_links_stop_the_walk() {
    // A page that links to itself.
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .respond_with(page(
            rows(&[("FIRST", "first-page-value")]),
            Some(&first_url(&base)),
        ))
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&base, &["*"])).await;
    assert_eq!(summary.names, ["FIRST"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secrets from provider gitlab: stopped following pages"]
    );
    assert_eq!(urls(&server).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn page_cap_200() {
    let server = MockServer::start().await;
    let base = server.uri();
    let link_base = base.clone();
    Mock::given(path(VARIABLES))
        .respond_with(move |request: &Request| {
            let n: usize = request
                .url
                .query_pairs()
                .find(|(k, _)| k == "page")
                .map_or(1, |(_, v)| v.parse().unwrap());
            let next = format!("{link_base}{VARIABLES}?page={}&per_page=100", n + 1);
            page(
                rows(&[(&format!("K{n}"), &format!("value-{n}-cap-9e1d"))]),
                Some(&next),
            )
        })
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&base, &["*"])).await;
    assert_eq!(summary.names.len(), 200);
    assert_eq!(summary.names[0], "K1");
    assert_eq!(summary.names[199], "K200");
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secrets from provider gitlab: stopped following pages"]
    );
    assert_eq!(urls(&server).await.len(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_rows_warn_with_row_numbers() {
    let bad_rows = [
        r#"{"value":"bad-row-secret-1"}"#,
        r#"{"key":null,"value":"bad-row-secret-1"}"#,
        r#"{"key":12,"value":"bad-row-secret-1"}"#,
        r#"{"key":"","value":"bad-row-secret-1"}"#,
        r#"{"key":["a"],"value":"bad-row-secret-1"}"#,
        r#""bad-row-secret-1""#,
        "null",
    ];
    for bad in bad_rows {
        let body = format!(
            r#"[{{"key":"BEFORE","value":"before-value-1"}},{bad},{{"key":"AFTER","value":"after-value-2"}}]"#
        );
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(page(body.as_str(), None))
            .mount(&server)
            .await;
        let expected = "Scrubber: failed to read row 2 from provider gitlab: invalid variable";
        let (_, summary) = load_ok(config(&server.uri(), &["*"])).await;
        assert_eq!(summary.names, ["BEFORE", "AFTER"], "{bad}");
        assert_eq!(summary.warnings, [expected], "{bad}");
        assert!(!summary.warnings[0].contains(BAD_ROW));

        let message = load_strict_err(config(&server.uri(), &["*"])).await;
        assert_eq!(message, expected, "{bad}");
    }

    // Rows are numbered across pages, 100 to a page.
    let server = MockServer::start().await;
    let base = server.uri();
    let next = next_url(&base);
    Mock::given(path(VARIABLES))
        .and(query_param("page", "2"))
        .respond_with(page(r#"[{"key":"LAST","value":"last-value"},null]"#, None))
        .mount(&server)
        .await;
    Mock::given(path(VARIABLES))
        .respond_with(page(rows(&[("FIRST", "first-page-value")]), Some(&next)))
        .mount(&server)
        .await;
    let (_, summary) = load_ok(config(&base, &["*"])).await;
    assert_eq!(summary.names, ["FIRST", "LAST"]);
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to read row 102 from provider gitlab: invalid variable"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_or_non_string_values_are_skipped_silently() {
    let body = r#"[
        {"key":"MISSING"},
        {"key":"NULL","value":null},
        {"key":"NUMBER","value":123},
        {"key":"BOOL","value":true},
        {"key":"EMPTY","value":""},
        {"key":"OBJECT","value":{"a":"object-value-1"}},
        {"key":"ARRAY","value":["array-value-1"]},
        {"key":"KEPT","value":"kept-value-1"}
    ]"#;
    let server = MockServer::start().await;
    Mock::given(path(VARIABLES))
        .respond_with(page(body, None))
        .mount(&server)
        .await;
    for policy in [LoadPolicy::default(), strict()] {
        let (_, result) = load(config(&server.uri(), &["*"]), policy).await;
        let summary = result.unwrap();
        assert_eq!(summary.names, ["KEPT"]);
        assert!(summary.warnings.is_empty());
    }

    // An explicit key with no usable value loads nothing, even strictly.
    let server = MockServer::start().await;
    for (key, value) in [
        ("NULL", "null"),
        ("EMPTY", r#""""#),
        ("NUMBER", "5"),
        ("OBJECT", r#"{"a":"b"}"#),
    ] {
        Mock::given(path(format!("{VARIABLES}/{key}")))
            .respond_with(page(format!(r#"{{"key":"{key}","value":{value}}}"#), None))
            .mount(&server)
            .await;
    }
    Mock::given(path(format!("{VARIABLES}/MISSING")))
        .respond_with(page(r#"{"key":"MISSING"}"#, None))
        .mount(&server)
        .await;
    let keys = ["NULL", "EMPTY", "NUMBER", "OBJECT", "MISSING"];
    for policy in [LoadPolicy::default(), strict()] {
        let (_, result) = load(config(&server.uri(), &keys), policy).await;
        let summary = result.unwrap();
        assert!(summary.names.is_empty());
        assert!(summary.warnings.is_empty());
    }

    // Values that are blank or shorter than min_length are left out too.
    let server = MockServer::start().await;
    Mock::given(path(VARIABLES))
        .respond_with(page(
            r#"[{"key":"three","value":"abc"},{"key":"zero","value":"0"},
                {"key":"blank","value":" \t\r\n"},{"key":"nul","value":"\u0000\u0000\u0000\u0000\u0000"},
                {"key":"four","value":"abcd"},{"key":"umlauts","value":"äöü"}]"#,
            None,
        ))
        .mount(&server)
        .await;
    for (min_length, expected) in [
        (0, &["three", "zero", "four", "umlauts"][..]),
        (4, &["four"][..]),
    ] {
        let policy = LoadPolicy {
            min_length,
            ..LoadPolicy::default()
        };
        let (_, result) = load(config(&server.uri(), &["*"]), policy).await;
        let summary = result.unwrap();
        assert_eq!(summary.names, expected, "min_length {min_length}");
        assert!(summary.warnings.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_key_404() {
    let expected =
        "Scrubber: failed to retrieve secret 'DB_PASSWORD' from provider gitlab: HTTP 404";
    let server = MockServer::start().await;
    Mock::given(path(format!("{VARIABLES}/DB_PASSWORD")))
        .respond_with(ResponseTemplate::new(404).set_body_string(UPSTREAM))
        .mount(&server)
        .await;
    Mock::given(path(format!("{VARIABLES}/API_TOKEN")))
        .respond_with(page(
            r#"{"key":"API_TOKEN","value":"api-token-value-1"}"#,
            None,
        ))
        .mount(&server)
        .await;
    Mock::given(path(format!("{VARIABLES}/BROKEN")))
        .respond_with(ResponseTemplate::new(500).set_body_string(UPSTREAM))
        .mount(&server)
        .await;
    let base = server.uri();

    let (sc, summary) = load_ok(config(&base, &["DB_PASSWORD", "API_TOKEN"])).await;
    assert_eq!(summary.names, ["API_TOKEN"]);
    assert_eq!(summary.warnings, [expected]);
    assert_eq!(sc.scrub("api-token-value-1"), "**redacted**");
    // One request per key, in order.
    assert_eq!(
        urls(&server).await,
        [
            format!("{VARIABLES}/DB_PASSWORD"),
            format!("{VARIABLES}/API_TOKEN"),
        ]
    );

    assert_eq!(
        load_strict_err(config(&base, &["DB_PASSWORD"])).await,
        expected
    );

    let (_, summary) = load_ok(config(&base, &["BROKEN"])).await;
    assert!(summary.names.is_empty());
    assert_eq!(
        summary.warnings,
        ["Scrubber: failed to retrieve secret 'BROKEN' from provider gitlab: HTTP 500"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_key_mismatch_is_unexpected_response() {
    let server = MockServer::start().await;
    for (key, body) in [
        ("DB_PASSWORD", r#"{"key":"OTHER","value":"other-value-1"}"#),
        ("NO_KEY", r#"{"value":"other-value-1"}"#),
        ("LIST", r#"[{"key":"LIST","value":"other-value-1"}]"#),
        ("NUMERIC", r#"{"key":12,"value":"other-value-1"}"#),
    ] {
        Mock::given(path(format!("{VARIABLES}/{key}")))
            .respond_with(page(body, None))
            .mount(&server)
            .await;
    }
    Mock::given(path(format!("{VARIABLES}/NOT_JSON")))
        .respond_with(page(UPSTREAM, None))
        .mount(&server)
        .await;
    let base = server.uri();
    let (sc, summary) = load_ok(config(
        &base,
        &["DB_PASSWORD", "NO_KEY", "LIST", "NUMERIC", "NOT_JSON"],
    ))
    .await;
    assert!(summary.names.is_empty());
    assert_eq!(
        summary.warnings,
        [
            "Scrubber: failed to retrieve secret 'DB_PASSWORD' from provider gitlab: unexpected response",
            "Scrubber: failed to retrieve secret 'NO_KEY' from provider gitlab: unexpected response",
            "Scrubber: failed to retrieve secret 'LIST' from provider gitlab: unexpected response",
            "Scrubber: failed to retrieve secret 'NUMERIC' from provider gitlab: unexpected response",
            "Scrubber: failed to retrieve secret 'NOT_JSON' from provider gitlab: invalid JSON response",
        ]
    );
    assert_eq!(sc.scrub("other-value-1"), "other-value-1");

    assert_eq!(
        load_strict_err(config(&base, &["DB_PASSWORD"])).await,
        "Scrubber: failed to retrieve secret 'DB_PASSWORD' from provider gitlab: unexpected response"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_bearer_and_accept_headers() {
    let server = MockServer::start().await;
    Mock::given(path(VARIABLES))
        .respond_with(page(rows(&[("FIRST", "first-page-value")]), None))
        .mount(&server)
        .await;
    Mock::given(path(format!("{VARIABLES}/KEY")))
        .respond_with(page(r#"{"key":"KEY","value":"key-value-1"}"#, None))
        .mount(&server)
        .await;
    let base = server.uri();
    load_ok(config(&base, &["*"])).await;
    load_ok(config(&base, &["KEY"])).await;
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for r in &requests {
        let header = |name: &str| {
            r.headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(header("authorization"), [format!("Bearer {TOKEN}")]);
        assert_eq!(header("accept"), ["application/json"]);
    }

    // No token: no Authorization header at all.
    let server = MockServer::start().await;
    Mock::given(path(VARIABLES))
        .respond_with(page("[]", None))
        .mount(&server)
        .await;
    let mut c = config(&server.uri(), &["*"]);
    c.token = Zeroizing::new(String::new());
    load_ok(c).await;
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].headers.get("authorization").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn host_path_prefix_is_kept() {
    let server = MockServer::start().await;
    let host = format!("{}/gitlab/", server.uri());
    let prefixed = format!("/gitlab{VARIABLES}");
    let next = format!("{}/gitlab{VARIABLES}?page=2&per_page=100", server.uri());
    Mock::given(path(prefixed.as_str()))
        .and(query_param("page", "2"))
        .respond_with(page(rows(&[("LAST", "last-page-value")]), None))
        .mount(&server)
        .await;
    Mock::given(path(prefixed.as_str()))
        .respond_with(page(rows(&[("FIRST", "first-page-value")]), Some(&next)))
        .mount(&server)
        .await;
    Mock::given(path(format!("{prefixed}/KEY")))
        .respond_with(page(r#"{"key":"KEY","value":"key-value-1"}"#, None))
        .mount(&server)
        .await;

    let (_, summary) = load_ok(config(&host, &["*"])).await;
    assert_eq!(summary.names, ["FIRST", "LAST"]);
    assert!(summary.warnings.is_empty());
    let (_, summary) = load_ok(config(&host, &["KEY"])).await;
    assert_eq!(summary.names, ["KEY"]);
    assert_eq!(
        urls(&server).await,
        [
            format!("/gitlab{VARIABLES}?per_page=100"),
            rel(&next),
            format!("/gitlab{VARIABLES}/KEY"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn json_values_follow_the_extractor() {
    let deep = format!(
        r#"{{"shallow":"loaded-secret-58d0","nested":{}"unloaded-secret-47c9"{}}}"#,
        r#"{"n":"#.repeat(10),
        "}".repeat(10)
    );
    let server = MockServer::start().await;
    let body = serde_json::json!([
        {"key": "EMPTY_OBJECT", "value": " {} \n"},
        {"key": "EMPTY_ARRAY", "value": "\t[ ] "},
        {"key": "FLAGS", "value": r#"{"enabled":true}"#},
        {"key": "bundle", "value": deep},
    ])
    .to_string();
    Mock::given(path(VARIABLES))
        .respond_with(page(body, None))
        .mount(&server)
        .await;
    let (sc, summary) = load_ok(config(&server.uri(), &["*"])).await;
    assert_eq!(summary.names, ["FLAGS", "bundle.shallow", "bundle"]);
    // Continue-mode depth warnings name no provider (digest §1.9).
    assert_eq!(
        summary.warnings,
        [
            "Scrubber: secret 'bundle' exceeds the maximum nesting depth of 10; deeper values were not loaded"
        ]
    );
    assert_eq!(sc.scrub("flags: {\"enabled\":true}"), "flags: **redacted**");
    assert_eq!(sc.scrub("{} []"), "{} []");

    // Strict-mode depth failures do.
    assert_eq!(
        load_strict_err(config(&server.uri(), &["*"])).await,
        "Scrubber: secret 'bundle' from provider gitlab exceeds the maximum nesting depth of 10; deeper values were not loaded"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_or_token_in_any_diagnostic() {
    let sentinels = [
        TOKEN,
        "upstream-body-sentinel-5b6a",
        "raw-row-sentinel-8e2f",
        "unloaded-secret-47c9",
        BAD_ROW,
        "field-sentinel-0d1e",
        "evil",
    ];
    let upstream = "upstream-body-sentinel-5b6a password=unloaded-secret-47c9";
    let server = MockServer::start().await;
    let base = server.uri();
    let next = next_url(&base);
    Mock::given(path(VARIABLES))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(503).set_body_string(upstream))
        .mount(&server)
        .await;
    Mock::given(path(VARIABLES))
        .respond_with(page(
            format!(
                r#"[{{"key":"GOOD","value":"good-secret-1a2b"}},{{"key":["raw-row-sentinel-8e2f"],"value":"bad-row-secret-1"}},{{"key":"deep","value":"{{\"field-sentinel-0d1e\":{}\"unloaded-secret-47c9\"{}}}"}}]"#,
                r#"{\"a\":"#.repeat(10),
                "}".repeat(10)
            ),
            Some(&next),
        ))
        .mount(&server)
        .await;
    for (k, status, body) in [
        ("K401", 401, upstream),
        ("K500", 500, upstream),
        ("K200", 200, "not json upstream-body-sentinel-5b6a"),
        ("K302", 302, upstream),
    ] {
        Mock::given(path(format!("{VARIABLES}/{k}")))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_string(body)
                    .insert_header("location", "https://evil.example.net/x"),
            )
            .mount(&server)
            .await;
    }
    Mock::given(path(format!("{VARIABLES}/MISMATCH")))
        .respond_with(page(
            r#"{"key":"raw-row-sentinel-8e2f","value":"unloaded-secret-47c9"}"#,
            None,
        ))
        .mount(&server)
        .await;
    let foreign = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(page(
            rows(&[("FIRST", "good-secret-3c4d")]),
            Some("https://evil.example.net/steal?token=glpat-token-sentinel-6a1f"),
        ))
        .mount(&foreign)
        .await;

    let mut seen = Vec::new();
    let keys = ["K401", "K500", "K200", "K302", "MISMATCH"];
    for (host, keys) in [
        (base.as_str(), &["*"][..]),
        (base.as_str(), &keys[..]),
        (&foreign.uri(), &["*"][..]),
    ] {
        let (_, result) = load(config(host, keys), LoadPolicy::default()).await;
        seen.extend(result.unwrap().warnings);
        for key in keys {
            let message = match load(config(host, &[*key]), strict()).await.1 {
                Err(e) => e.to_string(),
                Ok(summary) => format!("{summary:?}"),
            };
            seen.push(message);
        }
    }
    let c = config(&base, &["*"]);
    seen.push(format!("{c:?}"));
    seen.push(format!("{:?}", GitLab::new(c)));

    assert!(seen.len() > 10);
    for message in &seen {
        for s in sentinels {
            assert!(!message.contains(s), "{s} in {message}");
        }
        assert!(!message.contains("good-secret-1a2b"), "{message}");
        assert!(!message.contains("good-secret-3c4d"), "{message}");
    }
}

#[test]
fn config_debug_is_redacting() {
    let c = config("https://gitlab.example.com", &["*"]);
    let shown = format!("{c:?}");
    assert!(!shown.contains(TOKEN), "{shown}");
    assert!(shown.contains("gitlab.example.com"), "{shown}");
    assert!(shown.contains("42"), "{shown}");
}
