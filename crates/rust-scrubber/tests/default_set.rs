//! What the full default set redacts and what it leaves alone.
//!
//! Every row runs against `with_defaults()`, so a new or changed pattern
//! cannot break a neighbour unseen. All names, numbers and tokens are made up.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use scrubber::Scrubber;

const R: &str = "**redacted**";
const PHONE: &str = "(***) ***-****";
const IBAN: &str = "********************";

fn defaults() -> Scrubber {
    Scrubber::builder().with_defaults().build().unwrap()
}

/// Scrub each input and collect the rows that differ from what is expected.
fn check(cases: &[(&str, String, String)]) {
    let sc = defaults();
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(name, input, want)| {
            let got = sc.scrub(input);
            (got != *want).then(|| format!("{name}: {input:?}\n   got {got:?}\n  want {want:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

/// Each secret must become exactly one mask, alone and inside a sentence.
fn check_whole(mask: &str, secrets: &[(&str, String)]) {
    let cases: Vec<_> = secrets
        .iter()
        .flat_map(|(name, secret)| {
            [
                (*name, secret.clone(), mask.to_owned()),
                (
                    *name,
                    format!("seen {secret}, then more"),
                    format!("seen {mask}, then more"),
                ),
            ]
        })
        .collect();
    check(&cases);
}

/// Table rows, with `<R>`, `<PHONE>` and `<IBAN>` standing for the masks.
fn rows(cases: &[(&'static str, &str, &str)]) -> Vec<(&'static str, String, String)> {
    cases
        .iter()
        .map(|&(name, input, want)| {
            let want = want
                .replace("<R>", R)
                .replace("<PHONE>", PHONE)
                .replace("<IBAN>", IBAN);
            (name, input.to_owned(), want)
        })
        .collect()
}

/// `n` characters that look random but spell out that they are not real.
fn filler(n: usize) -> String {
    "EXAMPLEnotArealTOKEN0123456789"
        .chars()
        .cycle()
        .take(n)
        .collect()
}

#[test]
fn vendor_tokens_are_redacted_whole() {
    let t = |prefix: &str, n: usize| format!("{prefix}{}", filler(n));
    let hex = |n: usize| "0fFe1Ca9".chars().cycle().take(n).collect::<String>();
    check_whole(
        R,
        &[
            ("Anthropic access", t("sk-ant-oat01-", 80)),
            ("Anthropic refresh", t("sk-ant-ort01-", 80)),
            ("Anthropic api", t("sk-ant-api03-", 80)),
            ("Anthropic admin", t("sk-ant-admin01-", 80)),
            ("Anthropic future kind", t("sk-ant-sid02-", 80)),
            ("GitLab personal", t("glpat-", 20)),
            (
                "GitLab routable",
                format!("{}.01.0a1b2c3d4", t("glpat-", 40)),
            ),
            ("GitLab oauth secret", t("gloas-", 64)),
            ("GitLab deploy", t("gldt-", 20)),
            ("GitLab runner", t("glrt-", 20)),
            ("GitLab runner with a type", t("glrt-t1_", 20)),
            ("GitLab runner registration", t("glrtr-", 20)),
            ("GitLab CI job", t("glcbt-64_", 20)),
            ("GitLab trigger", t("glptt-", 40)),
            ("GitLab feed", t("glft-", 20)),
            ("GitLab incoming mail", t("glimt-", 25)),
            ("GitLab agent", t("glagent-", 50)),
            ("GitLab workspace", t("glwt-", 20)),
            ("GitLab SCIM", t("glsoat-", 20)),
            ("GitLab feature flags", t("glffct-", 20)),
            ("Vault service", t("hvs.", 91)),
            ("Vault batch", t("hvb.", 120)),
            ("Vault recovery", t("hvr.", 24)),
            ("AWS access key", format!("AKIA{}", "EXAMPLE0".repeat(2))),
            ("AWS temporary key", format!("ASIA{}", "EXAMPLE0".repeat(2))),
            ("npm", t("npm_", 36)),
            ("Hugging Face", t("hf_", 34)),
            ("PyPI", t("pypi-AgEIcHlwaS5vcmc", 70)),
            (
                "Slack app",
                format!("xapp-1-A0EXAMPLE00-1234567890123-{}", hex(64)),
            ),
            ("Slack bot", t("xoxb-123456789012-", 24)),
            ("Slack rotated", t("xoxe.xoxp-1-", 60)),
            ("Heroku", t("HRKU-AA", 58)),
            ("Twilio account", format!("AC{}", hex(32))),
            ("Twilio app", format!("AP{}", hex(32))),
            ("Twilio key", format!("SK{}", hex(32))),
            ("JWT", format!("eyJ{0}.eyJ{0}.{0}", filler(30))),
            ("JWE", format!("eyJ{0}.{0}.{0}.{0}.{0}", filler(30))),
            (
                "JWE with a direct key",
                format!("eyJ{0}..{0}.{0}.{0}", filler(30)),
            ),
        ],
    );
}

#[test]
fn tokens_are_found_after_the_marks_that_text_and_loggers_put_before_them() {
    let token = format!("glpat-{}", filler(20));
    let jwt = format!("eyJ{0}.eyJ{0}.{0}", filler(30));
    let anthropic = format!("sk-ant-oat01-{}", filler(60));
    let marks = [
        "(", "\"", "\\\"", "line\\n", "col\\t", "a\\r\\n", "x=", "/", "%3D", "\\u0022",
    ];
    let cases: Vec<_> = marks
        .iter()
        .flat_map(|mark| {
            [&token, &jwt, &anthropic].map(|t| ("mark", format!("{mark}{t}"), format!("{mark}{R}")))
        })
        .collect();
    check(&cases);
}

#[rustfmt::skip]
#[test]
fn url_credentials_lose_only_the_password() {
    check(&rows(&[
        ("host without a dot", "postgres://app:s3cr3t-pw@postgres/jobs", "postgres://app:<R>@postgres/jobs"),
        ("localhost and a port", "postgresql://app:s3cr3t@localhost:5432/jobs?sslmode=off", "postgresql://app:<R>@localhost:5432/jobs?sslmode=off"),
        ("IPv6 host", "redis://app:s3cr3t@[::1]:6379/0", "redis://app:<R>@[****:****:****:****:****:****:****:****]:6379/0"),
        ("empty user", "redis://:pw@valkey:6379", "redis://:<R>@valkey:6379"),
        ("exclamation mark", "amqp://app:pa!ss!@rabbit:5672", "amqp://app:<R>@rabbit:5672"),
        ("colon", "amqp://app:pa:ss@rabbit:5672", "amqp://app:<R>@rabbit:5672"),
        ("encoded at sign", "mysql://app:pa%40ss@db/jobs", "mysql://app:<R>@db/jobs"),
        ("raw at sign", "mysql://app:pa@ss@db/jobs", "mysql://app:<R>@db/jobs"),
        ("raw at sign last", "mysql://app:pass@@db/jobs", "mysql://app:<R>@db/jobs"),
        ("raw slash", "mysql://app:pa/ss+w0rd=@db/jobs", "mysql://app:<R>@db/jobs"),
        ("dotted host", "https://app:s3cr3t@api.example.com/v1", "https://app:<R>@api.example.com/v1"),
        ("part of the password looks like an email", "https://app:p!ss@api.example.com/v1", "https://app:<R>@api.example.com/v1"),
        ("github.com", "https://octo:s3cr3t_T0ken@github.com/acme/app.git", "https://octo:<R>@github.com/acme/app.git"),
        ("github.com with the token as user", "https://0123456789abcdefEXAMPLE0:x-oauth-basic@github.com/acme/app", "https://<R>@github.com/acme/app"),
        ("compound scheme", "mongodb+srv://app:s3cr3t@cluster0.example.net/jobs", "mongodb+srv://app:<R>@cluster0.example.net/jobs"),
        ("list without spaces", "redis://:one1@a:1,redis://:two2@b:2", "redis://:<R>@a:1,redis://:<R>@b:2"),
        ("JSON", r#"{"url":"redis://:pw@valkey:6379","to":"help@example.com"}"#, r#"{"url":"redis://:<R>@valkey:6379","to":"<R>"}"#),
        ("escaped JSON", r#"{\"url\":\"redis://:pw@valkey\",\"n\":1}"#, r#"{\"url\":\"redis://:<R>@valkey\",\"n\":1}"#),
        ("single quotes", "{'url': 'redis://:pw@valkey','to':'x@y'}", "{'url': 'redis://:<R>@valkey','to':'x@y'}"),
        ("apostrophe", "redis://app:it's-me@valkey", "redis://app:<R>@valkey"),
        ("trailing apostrophe", "redis://app:demo-pass'@valkey:6379/0", "redis://app:<R>@valkey:6379/0"),
        ("quoted punctuation", "redis://app:demo')pass@valkey", "redis://app:<R>@valkey"),
        ("two apostrophes", "redis://app:demo-pass''@valkey", "redis://app:<R>@valkey"),
        ("apostrophe only", "redis://app:'@valkey", "redis://app:<R>@valkey"),
        ("single-quoted fields", "{'url':'redis://app:demo-pass\'@valkey','to':'x@y'}", "{'url':'redis://app:<R>@valkey','to':'x@y'}"),
        ("single-quoted port followed by email", "{'url':'redis://localhost:6379','to':'help@example.com'}", "{'url':'redis://localhost:6379','to':'<R>'}"),
        ("URL in a tuple", "('http://a:80'),('jo@example.com')", "('http://a:80'),('<R>')"),
        ("URL as a map key", "{'https://example.org':'ops@example.com'}", "{'https://example.org':'<R>'}"),
        ("URL as a list item", "['https://db:443'],['ops@example.com']", "['https://db:443'],['<R>']"),
        ("numeric password with punctuation", "'redis://app:1234',demo@valkey'", "'redis://app:<R>@valkey'"),
        ("email as user", "smtp://jo@example.com:pw@mail:587", "smtp://<R>:<R>@mail:587"),
    ]));
}

#[rustfmt::skip]
#[test]
fn values_of_named_fields_are_redacted() {
    check(&rows(&[
        ("equals", "password=hunter2", "password=<R>"),
        ("colon", "password: hunter2", "password: <R>"),
        ("plain word", "password: letmein", "password: <R>"),
        ("in a sentence", "login password=hunter2 for job 7", "login password=<R> for job 7"),
        ("full stop after", "the password=hunter2.", "the password=<R>."),
        ("list", "user=bob, passwd=hunter2, n=1", "user=bob, passwd=<R>, n=1"),
        ("list without spaces", "user=bob,passwd=hunter2,n=1", "user=bob,passwd=<R>,n=1"),
        ("punctuation inside", "password=hu,nt;er&2! next", "password=<R> next"),
        ("parentheses", "(secret=abc123def)", "(secret=<R>)"),
        ("semicolons", "Server=db;User Id=app;Password=hunter2;Pooling=1", "Server=db;User Id=app;Password=<R>;Pooling=1"),
        ("JSON", r#"{"password":"hunter2","n":1}"#, r#"{"password":"<R>","n":1}"#),
        ("JSON with spaces", r#"{"password": "my dog has 3 legs", "n": 1}"#, r#"{"password": "<R>", "n": 1}"#),
        ("JSON with an escaped quote", r#"{"password":"a\"b\\","n":1}"#, r#"{"password":"<R>","n":1}"#),
        ("JSON number", r#"{"password":12345678}"#, r#"{"password":<R>}"#),
        ("JSON in JSON", r#"{\"client_secret\":\"a\\\"b1\",\"n\":1}"#, r#"{\"client_secret\":\"<R>\",\"n\":1}"#),
        ("Rust debug", r#"Login { user: "bob", password: Some("hunter2") }"#, r#"Login { user: "bob", password: Some("<R>") }"#),
        ("PHP array", "['api_key' => 'abc-def', 'n' => 1]", "['api_key' => '<R>', 'n' => 1]"),
        ("print_r", "[password] => hunter2", "[password] => <R>"),
        ("query", "GET /cb?token=abc&state=1&access_token=x.y-z HTTP/1.1", "GET /cb?token=<R>&state=1&access_token=<R> HTTP/1.1"),
        ("fragment", "https://app.example/#refresh_token=abc123&x=1", "https://app.example/#refresh_token=<R>&x=1"),
        ("encoded query", "next=%2Fcb%3Ftoken%3Dabc123%26x%3D1", "next=%2Fcb%3Ftoken%3D<R>%26x%3D1"),
        ("form array", "user[password]=hunter2&user[name]=bob", "user[password]=<R>&user[name]=bob"),
        ("header", "X-Api-Key: abc-def-1", "X-Api-Key: <R>"),
        ("header in a log", r#"headers={"x-api-key": "abc-def-1", "host": "a"}"#, r#"headers={"x-api-key": "<R>", "host": "a"}"#),
        ("header map with lists", r#"{"x-api-key":["abc-def-1"],"host":["a"]}"#, r#"{"x-api-key":["<R>"],"host":["a"]}"#),
        ("header map with two values", r#"headers={"x-api-key":["first-key-987","second-key-654"],"host":["a","b"]}"#, r#"headers={"x-api-key":["<R>","<R>"],"host":["a","b"]}"#),
        ("camel case", r#"{"accessToken":"abc","clientSecret":"def"}"#, r#"{"accessToken":"<R>","clientSecret":"<R>"}"#),
        ("environment", "DB_PASSWORD=hunter2", "DB_PASSWORD=<R>"),
        ("app key", "APP_KEY=base64:c2FtcGxlIG9ubHk=", "APP_KEY=<R>"),
        ("export", "export API_KEY=\"abc def\"", "export API_KEY=\"<R>\""),
        ("cookie", "Cookie: theme=dark; access_token=abc.def; lang=en", "Cookie: theme=dark; access_token=<R>; lang=en"),
        ("set-cookie", "Set-Cookie: refresh_token=abc; Path=/; HttpOnly", "Set-Cookie: refresh_token=<R>; Path=/; HttpOnly"),
        ("session cookie", "Cookie: laravel_session=abcdef0123456789abcdef; a=b", "Cookie: laravel_session=<R>; a=b"),
        ("scheme inside the value", "access_token=Bearer abc123", "access_token=Bearer <R>"),
        ("AWS secret by name", "aws_secret_access_key = abcdEFGH0123/+abcdEFGH0123/+abcdEFGH0123", "aws_secret_access_key = <R>"),
        ("AWS secret in XML", "<SecretAccessKey>abcdEFGH0123/+abcdEFGH0123/+abcdEFGH0123</SecretAccessKey>", "<SecretAccessKey><R></SecretAccessKey>"),
        ("AWS secret in words", "AWS Secret Access Key: abcdEFGH0123/+abcdEFGH0123/+abcdEFGH0123", "AWS Secret Access Key: <R>"),
        ("escaped line break after", r"password=hunter2\nnext line", r"password=<R>\nnext line"),
        ("doubled quote", "password='it''s me', n=1", "password='<R>', n=1"),
        ("email inside", "password=me@example.com!1 x", "password=<R> x"),
        ("escaped quotes that end a string", r#"{"m":"password=\"zq9w\"","n":"x"}"#, r#"{"m":"password=\"<R>\"","n":"x"}"#),
        ("short form", "user=jo pass=zq9w n=1", "user=jo pass=<R> n=1"),
        ("short form in JSON", r#"{"user":"jo","pass":"zq9w"}"#, r#"{"user":"jo","pass":"<R>"}"#),
        ("short form after an underscore", "EMAIL_HOST_PASS=zq9w", "EMAIL_HOST_PASS=<R>"),
        ("Rails", "secret_key_base: zq9w12", "secret_key_base: <R>"),
        ("number after the name", "password1=zq9w password_2=zq9w", "password1=<R> password_2=<R>"),
        ("environment after the name", "DB_PASSWORD_PROD=zq9w", "DB_PASSWORD_PROD=<R>"),
    ]));
}

/// The characters of a value do not decide whether it is a secret.
#[test]
fn a_password_is_redacted_whatever_its_characters() {
    let passwords = [
        ")zq9w",
        ",zq9w",
        ";zq9w",
        "]zq9w",
        ":zq9w",
        "(zq9w",
        "[zq9w",
        "{zq9w",
        "=zq9w",
        "~zq9w",
        "zq>9w",
        "&zq9w",
        "@zq9w",
        "$zq9w",
        "$ZQ9W",
        "${zq9w",
        "{zq9w}x",
        "<zq9w>",
        "/a/zq9w",
        "zq9w(abc",
        "Tr0ub4dor(3",
        "zq)9w",
        "zq]}9w",
        "zq;9w",
        "zq,9w",
    ];
    let cases: Vec<_> = passwords
        .iter()
        .flat_map(|password| {
            [
                (
                    "=",
                    format!("password={password} next"),
                    format!("password={R} next"),
                ),
                (
                    "= and quotes",
                    format!("password=\"{password}\" next"),
                    format!("password=\"{R}\" next"),
                ),
                (
                    "SQL",
                    format!("password = '{password}', n"),
                    format!("password = '{R}', n"),
                ),
                (
                    "JSON",
                    format!("{{\"password\":\"{password}\"}}"),
                    format!("{{\"password\":\"{R}\"}}"),
                ),
                (
                    "Debug",
                    format!("Db {{ password: \"{password}\", n: 1 }}"),
                    format!("Db {{ password: \"{R}\", n: 1 }}"),
                ),
                (
                    "colon",
                    format!("password: {password} next"),
                    format!("password: {R} next"),
                ),
            ]
        })
        .collect();
    check(&cases);
}

#[rustfmt::skip]
#[test]
fn a_quoted_password_can_start_like_joined_strings() {
    check(&rows(&[
        ("plus", r#"password="+ zq9w" next"#, r#"password="<R>" next"#),
        ("dot", r#"password=". zq9w" next"#, r#"password="<R>" next"#),
        ("plus in JSON", r#"{"password":"+ zq9w"}"#, r#"{"password":"<R>"}"#),
        ("dot in JSON", r#"{"password":". zq9w"}"#, r#"{"password":"<R>"}"#),
    ]));
}

#[rustfmt::skip]
#[test]
fn an_open_template_brace_is_no_placeholder() {
    check(&rows(&[
        ("quoted, never closed", r#"password="{{AaAaAA" next"#, r#"password="<R>" next"#),
        ("unquoted, closed without spaces: the accepted cost", "token={{name}} next", "token=<R>}} next"),
    ]));
}

#[test]
fn a_token_after_a_colour_code_is_redacted() {
    let cases: Vec<_> = [
        "\x1b[32m",
        "\x1b[1;32m",
        "\\x1b[32m",
        "\\u001b[32m",
        "\\u{1b}[32m",
    ]
    .iter()
    .flat_map(|colour| {
        [
            format!("AKIA{}", "EXAMPLE0".repeat(2)),
            format!("AIza{}", filler(35)),
            format!("glpat-{}", filler(20)),
            format!("ghp_{}", filler(36)),
            format!("sk-ant-api03-{}", filler(60)),
        ]
        .map(|token| {
            (
                "colour",
                format!("{colour}{token}\x1b[0m"),
                format!("{colour}{R}\x1b[0m"),
            )
        })
    })
    .collect();
    check(&cases);
}

#[rustfmt::skip]
#[test]
fn authorization_credentials_are_redacted() {
    check(&rows(&[
        ("header", "Authorization: Bearer demo-token", "Authorization: Bearer <R>"),
        ("basic header", "Authorization: Basic ZGVtbzpkZW1v", "Authorization: Basic <R>"),
        ("proxy header", "proxy-authorization: basic abc", "proxy-authorization: basic <R>"),
        ("JSON", r#"{"authorization":"Bearer demo-token"}"#, r#"{"authorization":"Bearer <R>"}"#),
        ("escaped JSON", r#"{\"Authorization\":\"Bearer demo-token\"}"#, r#"{\"Authorization\":\"Bearer <R>\"}"#),
        ("list value", r#""Authorization": ["Bearer demo-token"]"#, r#""Authorization": ["Bearer <R>"]"#),
        ("pair", r#"("authorization", "Bearer demo-token")"#, r#"("authorization", "Bearer <R>")"#),
        ("PHP", "'Authorization' => 'Bearer demo-token'", "'Authorization' => 'Bearer <R>'"),
        ("CGI", "HTTP_AUTHORIZATION=Bearer demo-token", "HTTP_AUTHORIZATION=Bearer <R>"),
        ("field", r#"auth="Bearer\tdemo-token""#, r#"auth="Bearer\t<R>""#),
        ("encoded", "authorization=Bearer%20demo-token", "authorization=Bearer%20<R>"),
        ("other scheme", "Authorization: Token demo-token", "Authorization: Token <R>"),
        ("digest", r#"Authorization: Digest username="jo", response="zq9w34ef" next"#, "Authorization: Digest <R> next"),
        ("digest in a string", r#"{"h":"Authorization: Digest username=\"jo\", response=\"zq9w34ef\"","n":1}"#, r#"{"h":"Authorization: Digest <R>","n":1}"#),
        ("digest in JSON", r#"{"authorization":"Digest username=\"jo\", response=\"zq9w34ef\""}"#, r#"{"authorization":"Digest <R>"}"#),
        ("AWS signature", "Authorization: AWS4-HMAC-SHA256 Credential=jo/20261215/eu/s3/aws4_request, SignedHeaders=host;range, Signature=zq9w34ef56 next", "Authorization: AWS4-HMAC-SHA256 <R> next"),
        ("AWS signature in JSON", r#"{"authorization":"AWS4-HMAC-SHA256 Credential=jo/s3, Signature=zq9w34ef56"}"#, r#"{"authorization":"AWS4-HMAC-SHA256 <R>"}"#),
        ("digest, spaces around the equals sign", r#"Authorization: Digest username="jo", realm="test", response = "zq9w34ef" next"#, "Authorization: Digest <R> next"),
        ("digest, space before a comma", r#"Authorization: Digest username="jo" , realm="test", response="zq9w34ef" next"#, "Authorization: Digest <R> next"),
        ("digest, quotes and commas in a value", r#"Authorization: Digest username="jo", realm="quoted \"label\", 2", response="zq9w34ef" next"#, "Authorization: Digest <R> next"),
        ("digest in a string, quotes in a value", r#"{"h":"Authorization: Digest realm=\"quoted \\\"label\\\"\" , response = \"zq9w34ef\"","n":1}"#, r#"{"h":"Authorization: Digest <R>","n":1}"#),
        ("digest in JSON, quotes in a value", r#"{"authorization":"Digest realm=\"quoted \\\"label\\\"\", response=\"zq9w34ef\"","n":1}"#, r#"{"authorization":"Digest <R>","n":1}"#),
        ("digest, spaces from the first parameter", r#"Authorization: Digest username = "jo" , response= "zq9w34ef" id=42"#, "Authorization: Digest <R> id=42"),
        ("digest, extended user name", r#"Authorization: Digest username*=UTF-8''J%C3%B6, response="zq9w34ef" id=42"#, "Authorization: Digest <R> id=42"),
        ("digest, empty values", r#"Authorization: Digest opaque="", nc=, response="zq9w34ef" id=42"#, "Authorization: Digest <R> id=42"),
        ("digest, single quotes", "Authorization: Digest username='jo', response='zq9w34ef' id=42", "Authorization: Digest <R> id=42"),
        ("digest, folded", "Authorization: Digest username=\"jo\",\r\n response=\"zq9w34ef\"\r\nHost: a", "Authorization: Digest <R>\r\nHost: a"),
        ("digest, then another record", "Authorization: Digest response=\"zq9w34ef\",\nuser=bob", "Authorization: Digest <R>,\nuser=bob"),
        ("AWS signature with spaces", "Authorization: AWS4-HMAC-SHA256 Credential=DEMO/20261216/region/service/aws4_request, SignedHeaders=host, Signature = zq9w34ef56 id=42", "Authorization: AWS4-HMAC-SHA256 <R> id=42"),
        ("AWS signature, spaces after the equals signs", "Authorization: AWS4-HMAC-SHA256 Credential= DEMO/s3 , Signature= zq9w34ef56 id=42", "Authorization: AWS4-HMAC-SHA256 <R> id=42"),
        ("padded credential, then a field", "Authorization: Basic ZGVtbzpkZW1vMTI= id=42", "Authorization: Basic <R> id=42"),
        ("padded credential, then a list", "Authorization: Basic ZGVtbzpkZW1vMQ==, user=bob", "Authorization: Basic <R>, user=bob"),
        ("padded credential at the end of a string", r#"{"h":"Authorization: Basic ZGVtbzpkZW1vMTI=","id":42,"msg":"hello"}"#, r#"{"h":"Authorization: Basic <R>","id":42,"msg":"hello"}"#),
        ("padded credential at the end of a string in JSON in JSON", r#"{\"h\":\"Authorization: Basic ZGVtbzpkZW1vMTI=\",\"id\":42,\"msg\":\"hello\"}"#, r#"{\"h\":\"Authorization: Basic <R>\",\"id\":42,\"msg\":\"hello\"}"#),
        ("padded credential in a command", "curl -H 'Authorization: Basic ZGVtbzpkZW1vMTI=' -d '{\"a\":1}'", "curl -H 'Authorization: Basic <R>' -d '{\"a\":1}'"),
        ("padded credential in code", "eq(h, \"Authorization: Basic ZGVtbzpkZW1vMTI=\");\nlet n = \"a\";", "eq(h, \"Authorization: Basic <R>\");\nlet n = \"a\";"),
        ("parameters of another scheme", r#"Authorization: Token token="", version="zq9w, 1", nonce="zq9w" id=42"#, "Authorization: Token <R> id=42"),
        ("token with one padding mark in a command", "{\"cmd\":\"curl -H 'Authorization: Bearer glpat-c2VjcmV0dmFsdWU=' https://a.example/v1\",\"exit\":0}", "{\"cmd\":\"curl -H 'Authorization: Bearer <R>' https://a.example/v1\",\"exit\":0}"),
        ("token with one padding mark in a string", r#"{"h":"Authorization: Bearer glpat-c2VjcmV0dmFsdWU=","id":42,"msg":"hello"}"#, r#"{"h":"Authorization: Bearer <R>","id":42,"msg":"hello"}"#),
        ("short credential in a command", "curl -H \"Authorization: Basic YTo=\" https://a.example/ -o \"out.json\"", "curl -H \"Authorization: Basic <R>\" https://a.example/ -o \"out.json\""),
        ("parameter that starts like the end of a string", r#"Authorization: Token token="+zq9w, 1", nonce="zq9w" id=42"#, "Authorization: Token <R> id=42"),
        ("parameters of a known scheme with spaces", r#"Authorization: Token token="zq9w" , nonce = "zq9w" id=42"#, "Authorization: Token <R> id=42"),
        ("signature of another vendor", "Authorization: ACS3-HMAC-SHA256 Credential=jo,SignedHeaders=host;range, Signature = zq9w34ef56 next", "Authorization: ACS3-HMAC-SHA256 <R> next"),
        ("parameters of an unknown scheme", r#"Authorization: Custom key="zq9w 1", id="zq9w" n=1"#, "Authorization: Custom <R> n=1"),
        ("no scheme, then a field in quotes", "authorization=a1b2c3d4e5f6a7b8c9d0 method='GET' path='/x'", "authorization=<R> method='GET' path='/x'"),
        ("no scheme, then a field with spaces", "authorization: a1b2c3d4e5f6a7b8c9d0 status = 200", "authorization: <R> status = 200"),
        ("no scheme, then a field", "authorization=a1b2c3d4e5f6a7b8c9d0 user=jo host=\"a\"", "authorization=<R> user=jo host=\"a\""),
        ("UUID, then a field", "authorization=f1b2c3d4-e5f6-47b8-89d0-a1b2c3d4e5f6 method='GET'", "authorization=<R> method='GET'"),
        ("a word and fields", "authorization: denied user = jo, role = admin", "authorization: denied user = jo, role = admin"),
        ("a word and fields, short name", "auth: checking x = 5, y = 6", "auth: checking x = 5, y = 6"),
        ("padded credential, then a key in quotes", r#"authorization: Basic ZGVtbzpkZW1vMTI= "x-api-key":"zq9w34ef" n=1"#, r#"authorization: Basic <R> "x-api-key":"<R>" n=1"#),
        ("padded credentials, then a semicolon", "auth: Basic ZGVtbzpkZW1vMQ==;path='/x'; auth: Basic ZGVtbzpkZW1vMTI=;path='/x'", "auth: Basic <R>;path='/x'; auth: Basic <R>;path='/x'"),
        ("parameters, then another header", r#"proxy-authorization: Digest response="zq9w1", authorization=Token token="zq9w2",nonce="zq9w3" n=1"#, "proxy-authorization: Digest <R>, authorization=Token <R> n=1"),
        ("parameters, then a token with its scheme", r#"authorization: Digest response="zq9w1", token=Bearer zq9w2 n=1"#, "authorization: Digest <R>, token=Bearer <R> n=1"),
        ("parameters, then a PHP field", r#"authorization: Digest response = "zq9w1", api_key=>"zq9w2", n=>1"#, r#"authorization: Digest <R>, api_key=>"<R>", n=>1"#),
        ("space after the equals sign of another scheme", r#"Authorization: Token token= "zq9w 1", nonce= "zq9w" id=42"#, "Authorization: Token <R> id=42"),
        ("plus as the gap", "authorization=Bearer+demo-token", "authorization=Bearer+<R>"),
        ("plus as the gap in JSON", r#"{"password":"Bearer+zq9w"}"#, r#"{"password":"Bearer+<R>"}"#),
        ("plus of the credential", "Authorization: Bearer +demo-token", "Authorization: Bearer <R>"),
        ("encoded gap before parameters", "Authorization: Digest%20response=zq9w next", "Authorization: Digest%20<R> next"),
        ("folded, then encoded", "Authorization: Bearer\n%20demo-token", "Authorization: Bearer\n%20<R>"),
        ("wide gap", r#"{"password":"Bearer          zq9w"}"#, r#"{"password":"Bearer          <R>"}"#),
        ("space before the scheme", r#"{"token":" Bearer zq9w"}"#, r#"{"token":" Bearer <R>"}"#),
        ("other scheme, short name", "auth: Token demo-token", "auth: Token <R>"),
        ("pair, short name", r#"("auth", "Bearer demo-token")"#, r#"("auth", "Bearer <R>")"#),
        ("opaque value, short name", "x-auth=abcdef0123456789", "x-auth=<R>"),
        ("bare bearer, long", "used Bearer abcDEF0123456789abcDEF", "used Bearer <R>"),
        ("bare basic, user and password", "sent Basic ZGVtbzpkZW1v", "sent Basic <R>"),
    ]));
}

/// Any scheme after the name of the header, also one that is not known.
#[rustfmt::skip]
#[test]
fn the_credential_of_an_unknown_scheme_is_redacted() {
    check(&rows(&[
        ("Okta", "Authorization: SSWS 00zq9w34ef56ab78-cd90 next", "Authorization: SSWS <R> next"),
        ("OAuth", "Authorization: OAuth zq9w34ef56ab78cd90", "Authorization: OAuth <R>"),
        ("OAuth parameters", r#"Authorization: OAuth oauth_consumer_key = "demo1", oauth_signature = "demo2" id=42"#, "Authorization: OAuth <R> id=42"),
        ("OAuth mixed spacing", r#"Authorization: OAuth oauth_consumer_key="demo1", oauth_signature = "demo2", oauth_nonce="demo3" id=42"#, "Authorization: OAuth <R> id=42"),
        ("OAuth parameters in JSON", r#"{"authorization":"OAuth oauth_consumer_key = \"demo1\", oauth_signature = \"demo2\"","n":1}"#, r#"{"authorization":"OAuth <R>","n":1}"#),
        ("SSWS with trailing space", r#"authorization="SSWS zq9w34ef56ab78cd90 " id=42"#, r#"authorization="SSWS <R>" id=42"#),
        ("Discord", "Authorization: Bot zq9w34ef56ab78cd90.Gh1.abc", "Authorization: Bot <R>"),
        ("Azure", "Authorization: SharedKey acct:zq9w34ef56ab78cd90=", "Authorization: SharedKey <R>"),
        ("Opsgenie", "authorization=GenieKey zq9w34ef56ab78cd90 id=42", "authorization=GenieKey <R> id=42"),
        ("encoded", "authorization=OAuth%20zq9w34ef56ab78cd90", "authorization=OAuth%20<R>"),
        ("JSON", r#"{"authorization":"OAuth zq9w34ef56ab78cd90","n":1}"#, r#"{"authorization":"OAuth <R>","n":1}"#),
        ("escaped JSON", r#"{\"Authorization\":\"SSWS zq9w34ef56ab78cd90\",\"n\":1}"#, r#"{\"Authorization\":\"SSWS <R>\",\"n\":1}"#),
        ("parameters in JSON", r#"{"authorization":"Custom key=\"zq9w 1\", id=\"zq9w\"","n":1}"#, r#"{"authorization":"Custom <R>","n":1}"#),
        ("header map", r#"{"authorization":["OAuth zq9w34ef56ab78cd90"],"host":["a"]}"#, r#"{"authorization":["OAuth <R>"],"host":["a"]}"#),
    ]));
    check(&rows(&[
        "authorization: denied user = jo, role = admin",
        "authorization: granted 2026-12-15T10:00:00Z",
        "auth: see https://docs.example/oauth2/guide",
        "auth: calling /api/v1/users/42/profile",
        r#"{"authorization":"granted to the team","n":1}"#,
    ].map(|text| ("ordinary", text, text))));
    #[cfg(feature = "json")]
    assert_eq!(
        defaults().scrub_json(&serde_json::json!({
            "authorization": "SSWS zq9w34ef56ab78cd90 \t", "auth": "granted to the team",
            "proxy-authorization": "OAuth oauth_consumer_key = \"demo1\", oauth_signature = \"demo2\""
        })),
        serde_json::json!({ "authorization": format!("SSWS {R}"), "auth": "granted to the team", "proxy-authorization": format!("OAuth {R}") })
    );
}

/// `x-auth` only ever holds a credential. The other names are also used for
/// the method or the outcome of a login.
#[rustfmt::skip]
#[test]
fn a_short_credential_in_an_auth_field_is_redacted() {
    check(&rows(&[
        ("header", "X-Auth: hunter2x", "X-Auth: <R>"),
        ("header, letters only", "X-Auth: letmein", "X-Auth: <R>"),
        ("equals", "x-auth=hunter2x id=42", "x-auth=<R> id=42"),
        ("CGI", "HTTP_X_AUTH=zq9w", "HTTP_X_AUTH=<R>"),
        ("JSON", r#"{"x-auth":"letmein","n":1}"#, r#"{"x-auth":"<R>","n":1}"#),
        ("scheme", "X-Auth: Token zq9w", "X-Auth: Token <R>"),
        ("parameters", r#"X-Auth: Digest username="jo", response="zq9w" next"#, "X-Auth: Digest <R> next"),
        ("short name", "auth: hunter2x", "auth: <R>"),
        ("short name in JSON", r#"{"auth":"hunter2x"}"#, r#"{"auth":"<R>"}"#),
        ("without a scheme", "Authorization: zq9w34ef", "Authorization: <R>"),
    ]));
    check(&rows(&[
        "auth: ok, auth: oauth2, auth=sha256, auth: required",
        "auth: scram-sha-256, auth=cram-md5, auth: mschapv2, auth: oauth2.0",
        "auth: src/auth.rs:42 loaded",
        "max_auth=letmein",
        "X-Auth: null",
    ].map(|text| ("ordinary", text, text))));
}

/// `PWD` is the working directory of a shell. With a prefix it is a password.
#[rustfmt::skip]
#[test]
fn a_password_named_pwd_can_start_with_a_slash() {
    check(&rows(&[
        ("MySQL", "MYSQL_PWD=/S3cretPass99 id=42", "MYSQL_PWD=<R> id=42"),
        ("database", "DB_PWD=/S3cretPass99", "DB_PWD=<R>"),
        ("quotes", "DB_PWD=\"/S3cret Pass99\"", "DB_PWD=\"<R>\""),
        ("JSON", r#"{"MYSQL_PWD":"/S3cretPass99","n":1}"#, r#"{"MYSQL_PWD":"<R>","n":1}"#),
    ]));
    check(&rows(&[
        "PWD=/home/jo",
        "OLDPWD=/home/jo",
        r#"{"PWD":"/home/jo","OLDPWD":"/home/jo/work"}"#,
        r"HOME=/home/jo\nPWD=/home/jo\nOLDPWD=/home",
    ].map(|text| ("working directory", text, text))));
    #[cfg(feature = "json")]
    assert_eq!(
        defaults().scrub_json(&serde_json::json!({ "DB_PWD": "/zq9w", "PWD": "/home/jo" })),
        serde_json::json!({ "DB_PWD": R, "PWD": "/home/jo" })
    );
}

/// `\t` in a value can be a tab that a formatter wrote out, or two characters
/// of a password. Only the first has a new record, field or sentence after it.
#[rustfmt::skip]
#[test]
fn a_backslash_and_a_letter_do_not_end_a_password() {
    check(&rows(&[
        ("t", r"password=hunter\tiger99x next", "password=<R> next"),
        ("n", r"password=hunter\nancy99x", "password=<R>"),
        ("r", r"password: hunter\rabbit7 next", "password: <R> next"),
        ("word at the end", r"password=hunter\nancy", "password=<R>"),
        ("two of them", r"password=C:\temp\new9x id=42", "password=<R> id=42"),
        ("mark after it", r"password=hunter\t$ecret9 next", "password=<R> next"),
        ("escaped twice", r"password=Xk7\\nQ9zTrailing next", "password=<R> next"),
        ("Base64 in two lines", r"secret=YWxwaGE\nYnJhdm8= next", "secret=<R> next"),
        ("end of a string", r#"{"m":"password=hunter\\tiger99x","n":1}"#, r#"{"m":"password=<R>","n":1}"#),
    ]));
    check(&rows(&[
        ("sentence", r"password=hunter2\nnext line", r"password=<R>\nnext line"),
        ("sentence after a tab", r"password=hunter2\tlogged in", r"password=<R>\tlogged in"),
        ("field", r"password=hunter2\nuser=bob", r"password=<R>\nuser=bob"),
        ("field with a colon", r"x-api-key: zq9w\r\nHost: a.example", r"x-api-key: <R>\r\nHost: a.example"),
        ("secret field", r"password=hunter2\ntoken=zq9w", r"password=<R>\ntoken=<R>"),
        ("date", r"password=hunter2\n2026-12-15 INFO up", r"password=<R>\n2026-12-15 INFO up"),
        ("time", r"password=hunter2\n10:00:00 INFO up", r"password=<R>\n10:00:00 INFO up"),
        ("level", r"password=hunter2\n[INFO] up", r"password=<R>\n[INFO] up"),
        ("blank line", r"password=hunter2\n\nbye", r"password=<R>\n\nbye"),
        ("list", r"password=hunter2\n- item", r"password=<R>\n- item"),
        ("end", r"password=hunter2\n", r"password=<R>\n"),
        ("object", r"{\n  password: hunter2\n}", r"{\n  password: <R>\n}"),
        ("quoted name", r#"password=hunter2\n"user": "bob""#, r#"password=<R>\n"user": "bob""#),
    ]));
}

/// These are more likely passwords than source code.
#[rustfmt::skip]
#[test]
fn a_password_that_looks_like_a_type_or_a_variable_is_redacted() {
    for password in ["SummerTime", "CorrectHorse", "$ecret", "abc<x9!"] {
        check(&rows(&[
            ("colon", &format!("password: {password}"), "password: <R>"),
            ("in a sentence", &format!("db password: {password} id=42"), "db password: <R> id=42"),
            ("spaces", &format!("passphrase = {password}"), "passphrase = <R>"),
        ]));
    }
    check(&rows(&[
        "password: String, passphrase: SecretString, password: Text",
        "pub password: Option<String>,",
        "password: Box<str>, password: Vec<u8>",
        "password_hash: PasswordHash, password: HashedPassword",
        "password: $password, password: $DB_PASSWORD, password: $newPassword",
        "'password' => $plain,",
        "$password = $input;",
        "password: getPassword(), password: Hash::make($value)",
        "token: RefreshToken,",
    ].map(|text| ("source code", text, text))));
}

/// Derived `Debug` writes the name of a type around its value.
#[rustfmt::skip]
#[test]
fn a_secret_in_the_debug_form_of_a_type_is_redacted() {
    check(&rows(&[
        ("password", r#"Config { password: Password("hunter2"), n: 1 }"#, r#"Config { password: Password("<R>"), n: 1 }"#),
        ("token", r#"Config { token: ApiToken("zq9w34ef") }"#, r#"Config { token: ApiToken("<R>") }"#),
        ("zeroize", r#"password: Zeroizing("hunter2")"#, r#"password: Zeroizing("<R>")"#),
        ("in an option", r#"Config { token: Some(ApiToken("zq9w")) }"#, r#"Config { token: Some(ApiToken("<R>")) }"#),
        ("in a string", r#"msg="Config { password: Password(\"hunter2\") }" n=1"#, r#"msg="Config { password: Password(\"<R>\") }" n=1"#),
        ("list", r#"Config { token: Tokens(["zq9w1", "zq9w2"]) }"#, r#"Config { token: Tokens(["<R>", "<R>"]) }"#),
        ("pretty", "Config {\n    password: Some(\n        \"hunter2\",\n    ),\n    n: 1,\n}", "Config {\n    password: Some(\n        \"<R>\",\n    ),\n    n: 1,\n}"),
        ("pretty, nested", "Config {\n    password: Some(\n        Password(\n            \"hunter2\",\n        ),\n    ),\n}", "Config {\n    password: Some(\n        Password(\n            \"<R>\",\n        ),\n    ),\n}"),
        ("pretty in a string", r#"Config {\n    password: Some(\n        \"hunter2\",\n    ),\n}"#, r#"Config {\n    password: Some(\n        \"<R>\",\n    ),\n}"#),
    ]));
    check(&rows(&[
        "'password' => Hash::make($data['password']),",
        "password: env(\"DB_PASSWORD\")",
        "password: Field(\"Enter your password\")",
        "Config { password: None, token: None }",
    ].map(|text| ("ordinary", text, text))));
}

/// An address in a range that is in use is no path, whatever stands around it.
#[rustfmt::skip]
#[test]
fn short_ipv6_addresses_are_redacted_next_to_brackets() {
    const IP: &str = "****:****:****:****:****:****:****:****";
    let cases: Vec<_> = [
        ("connect from unknown[fd00::25]", "fd00::25"),
        ("client[fe80::1]: hi", "fe80::1"),
        ("addr fe80::1(eth0)", "fe80::1"),
        ("relay[2001:db8::]: hi", "2001:db8::"),
        ("peer[2a00::7]:25", "2a00::7"),
        ("tcp[::1]:8080", "::1"),
    ]
    .iter()
    .map(|(text, ip)| ("address", (*text).to_owned(), text.replace(ip, IP)))
    .collect();
    check(&cases);
    // Both detectors find the IPv4 part, so the mask is the scrubber's own.
    check(&rows(&[("mapped", "unknown[::ffff:10.0.0.5]", "unknown[<R>]")]));
    check(&rows(&[
        "a[::2], b[::-1], c[:], x[1::2], x[2048::2], double[::1] view",
        "dead::beef(1); cafe::add(x); f64::abs(y); fd::add(a)",
    ].map(|text| ("source code", text, text))));
}

#[rustfmt::skip]
#[test]
fn an_email_at_a_domain_that_starts_with_numbers_is_redacted() {
    check_whole(
        R,
        &["admin@10.20.30.example.com", "root@10.0.0.5.nip.io", "jo@10.20.30-abc.example.com"]
            .map(|e| ("email", e.to_owned())),
    );
    check(&rows(&[
        "eslint@9.1.0-beta.two and lodash@4.17.21",
        "spring-core@5.3.1.RELEASE, app@1.2.3.dev, next@15.0.0-canary.abc",
    ].map(|text| ("version", text, text))));
}

#[rustfmt::skip]
#[test]
fn every_item_of_a_list_under_a_secret_name_is_redacted() {
    check(&rows(&[
        ("text log", r#"received headers x-api-key=["first-key-987","second-key-654"] id=42"#, r#"received headers x-api-key=["<R>","<R>"] id=42"#),
        ("Rust debug", r#"{"x-api-key": ["zq9w1", "zq9w2", "zq9w3"], "host": ["a", "b"]}"#, r#"{"x-api-key": ["<R>", "<R>", "<R>"], "host": ["a", "b"]}"#),
        ("quotes, commas and brackets in a value", r#"{"x-api-key":["a\"b,]c","d, [e\\"],"host":["a"]}"#, r#"{"x-api-key":["<R>","<R>"],"host":["a"]}"#),
        ("JSON in JSON", r#"{\"x-api-key\":[\"a\\\"b\",\"c,d\"],\"host\":[\"a\"]}"#, r#"{\"x-api-key\":[\"<R>\",\"<R>\"],\"host\":[\"a\"]}"#),
        ("values of every kind", r#"{"x-api-key":["abc123",")zq9w",12345678,null,["zq9wz"]],"n":[1]}"#, r#"{"x-api-key":["<R>","<R>",<R>,null,["<R>"]],"n":[1]}"#),
        ("numbers", r#"{"api_key":[12345678, 87654321],"n":[1, 2]}"#, r#"{"api_key":[<R>, <R>],"n":[1, 2]}"#),
        ("words without quotes", "x-api-key=[first-key-987, second-key-654] id=42", "x-api-key=[<R>, <R>] id=42"),
        ("in an option", r#"Login { token: Some(["zq9w1", "zq9w2"]), n: 1 }"#, r#"Login { token: Some(["<R>", "<R>"]), n: 1 }"#),
        ("PHP", "['api_key' => ['zq9w1', 'zq9w2'], 'n' => ['a']]", "['api_key' => ['<R>', '<R>'], 'n' => ['a']]"),
        ("schemes", r#"{"authorization":["Token zq9w1","Digest response=\"zq9w2\""]}"#, r#"{"authorization":["Token <R>","Digest <R>"]}"#),
        ("over several lines", "{\n  \"token\": [\n    \"zq9w1\",\n    \"zq9w2\"\n  ],\n  \"n\": 1\n}", "{\n  \"token\": [\n    \"<R>\",\n    \"<R>\"\n  ],\n  \"n\": 1\n}"),
        ("cut off", r#"x-api-key=["first-key-987","second-k"#, r#"x-api-key=["<R>","<R>"#),
        ("an ordinary value before a secret", r#"token=["null","zq9w1"]"#, r#"token=["null","<R>"]"#),
        ("a secret in an ordinary value", r#"session=["password=zq9w","abcdef0123456789abcdef"]"#, r#"session=["password=<R>","<R>"]"#),
        ("a password like a list", "password=[zq9w,x9]y next", "password=<R> next"),
        ("validation rules", "'password' => ['required', 'string', 'min:8'],", "'password' => ['required', 'string', 'min:8'],"),
        ("more validation rules", r#"{"password":["bail","required","max:72","regex:/[A-Z]/","different:email","required_if:a,b"]}"#, r#"{"password":["bail","required","max:72","regex:/[A-Z]/","different:email","required_if:a,b"]}"#),
        ("a secret beside a rule", r#"{"password":["hunter2-secret","required"],"host":"a"}"#, r#"{"password":["<R>","required"],"host":"a"}"#),
        ("a secret after a rule", r#"password=["nullable", "abc123", "max"] id=42"#, r#"password=["nullable", "<R>", "<R>"] id=42"#),
        ("a key beside a type", r#"{"x-api-key":["first-key-987","string"]}"#, r#"{"x-api-key":["<R>","string"]}"#),
        ("messages", r#"{"password":["The password field is required.","The password is too short."]}"#, r#"{"password":["The password field is required.","The password is too short."]}"#),
        ("nothing", r#"{"token":[],"secret":[null, true],"api_key":[[]]}"#, r#"{"token":[],"secret":[null, true],"api_key":[[]]}"#),
    ]));
}

#[test]
fn each_redacted_item_of_a_list_is_one_hit() {
    let sc = Scrubber::builder().only(["SecretField"]).build().unwrap();
    let result = sc.test(r#"{"x-api-key":["first-key-987","second-key-654"],"host":["a"]}"#);
    assert_eq!(result.patterns["SecretField"], 2);
}

#[test]
fn excluding_the_field_pattern_keeps_lists() {
    let sc = Scrubber::builder()
        .with_defaults()
        .exclude("SecretField")
        .build()
        .unwrap();
    let text = r#"{"x-api-key":["first-key-987","second-key-654"]}"#;
    assert_eq!(sc.scrub(text), text);
}

/// A word that ends in `key`, or that a passphrase shares with a label.
#[rustfmt::skip]
#[test]
fn a_passphrase_is_not_taken_for_a_label() {
    for phrase in ["violet monkey comet", "violet turkey yellow", "violet mango comet", "violet key comet", "my secret token garden"] {
        check(&rows(&[
            ("equals", &format!("password=\"{phrase}\" id=42"), "password=\"<R>\" id=42"),
            ("JSON", &format!(r#"{{"password":"{phrase}","n":1}}"#), r#"{"password":"<R>","n":1}"#),
        ]));
    }
    for phrase in ["violet monkey comet", "violet turkey yellow", "violet mango comet"] {
        check(&rows(&[
            ("another name", &format!(r#"{{"api_key":"{phrase}","n":1}}"#), r#"{"api_key":"<R>","n":1}"#),
        ]));
    }
    check(&rows(&[
        r#"{"password":"Enter your password"}"#,
        r#"{"password":"Repeat the password, please."}"#,
        r#"{"passphrase":"Enter your passphrase"}"#,
        r#"{"password":"Forgot your passwords?"}"#,
        r#"{"api_key":"Enter your API key"}"#,
        r#"{"private_key":"Paste your key here"}"#,
        r#"{"token":"Ask for a new token"}"#,
        r#"{"password":["The password field must be at least 10 characters."]}"#,
        r#"{"members.0.password":["The members.0.password field confirmation does not match."]}"#,
        r#"{"db_password":"The db_password field must not be greater than 72 characters."}"#,
        r#"{"members.1.secret":["The members.1.secret field is prohibited when members.1.mode is guest."]}"#,
    ].map(|text| ("label", text, text))));
    check(&rows(&[
        ("a field of another name", r#"{"password":"the green 2 field is wide"}"#, r#"{"password":"<R>"}"#),
        ("no message", r#"{"password":"my password 10 field"}"#, r#"{"password":"<R>"}"#),
    ]));
}

/// What stands before `token` belongs to it only in the same name.
#[rustfmt::skip]
#[test]
fn a_neighbour_does_not_decide_what_a_token_is() {
    check(&rows(&[
        ("path that ends in page", "path=/account/homepage token=demo-123", "path=/account/homepage token=<R>"),
        ("path", "path=/account/home token=demo-123", "path=/account/home token=<R>"),
        ("path that ends in a whole word", "path=/jobs/next token=demo-123 id=42", "path=/jobs/next token=<R> id=42"),
        ("path with colons", "path: /account/page token: demo-123", "path: /account/page token: <R>"),
        ("message", "INFO app: unexpected token=demo-123", "INFO app: unexpected token=<R>"),
        ("message, value in quotes", "INFO app: unexpected token=\"demo 123\"", "INFO app: unexpected token=\"<R>\""),
        ("value", "status=expected token=demo-123", "status=expected token=<R>"),
        ("longer word in the name", "launchpad_token=demo-123 homepage_token=demo-123", "launchpad_token=<R> homepage_token=<R>"),
    ]));
    check(&rows(&[
        "next_page_token=abc123 prev_page_token=abc123 page-token=abc123",
        r#"{"nextPageToken":"abc123","NextToken":"abc123","listNextPageToken":"abc123"}"#,
        "X-Next-Page-Token: abc123",
        "NEXT_PAGE_TOKEN=abc123",
        "eos_token=abc123, pad_token=abc123, cancellationToken: abc123",
        r#"{"next page token":"abc123"}"#,
        "Unexpected token: '<' at line 3",
        "unexpected token: 'abc123' at line 3",
        "error: expected token: `abc123`",
        r"parse failed:\nunexpected token: 'abc123'",
        "\x1b[31munexpected token: 'abc123'\x1b[0m",
    ].map(|text| ("ordinary", text, text))));
}

#[rustfmt::skip]
#[test]
fn a_quoted_value_goes_on_to_its_closing_quote_in_a_later_line() {
    check(&rows(&[
        ("LF", "password=\"alpha\nbravo\" id=42\nnext", "password=\"<R>\" id=42\nnext"),
        ("CRLF", "password=\"alpha\r\nbravo\" id=42\r\nnext", "password=\"<R>\" id=42\r\nnext"),
        ("three lines", "password=\"alpha\n\ncharlie\"\nid=42", "password=\"<R>\"\nid=42"),
        ("break first", "password=\"\nalpha\nbravo\n\" id=42", "password=\"<R>\" id=42"),
        ("single quotes and an apostrophe", "password='alpha\nit's bravo' id='42'", "password='<R>' id='42'"),
        ("escaped quote", "password=\"alpha\nbr\\\"avo\" id=42", "password=\"<R>\" id=42"),
        ("padding before the quote", "secret=\"YWxwaGE\nYnJhdm8=\" id=\"42\"", "secret=\"<R>\" id=\"42\""),
        ("another such value after it", "password=\"alpha\nbravo\" token=\"charlie\ndelta\" id=42", "password=\"<R>\" token=\"<R>\" id=42"),
        ("XML attribute", "<db password=\"alpha\nbravo!\"/>\n<a b=\"c\"/>", "<db password=\"<R>\"/>\n<a b=\"c\"/>"),
        ("list", "token=[\"alpha\nbravo\", \"charlie\"] id=42", "token=[\"<R>\", \"<R>\"] id=42"),
        ("session", "session=\"a1b2c3d4e5f6a7b8c9d0\nnext line\" id=42", "session=\"<R>\" id=42"),
        ("authorization", "authorization=\"a1b2c3d4e5f6a7b8c9d0\r\nnext line\" id=42", "authorization=\"<R>\" id=42"),
        ("ordinary session", "session=\"closed\nnext line\" id=42", "session=\"closed\nnext line\" id=42"),
        ("break first, after a key in quotes", "\"password\": \"\nalpha\nbravo\", \"n\": 1", "\"password\": \"<R>\", \"n\": 1"),
    ]));
}

/// No later quote closes the value, so it ends with its line.
#[test]
fn an_unterminated_quote_keeps_the_records_after_it() {
    for end in ["\n", "\r\n"] {
        for rest in [
            "user=bob id=42",
            "user=bob msg=\"hello world\" id=42",
            "{\"level\":\"info\",\"msg\":\"hello\"}",
            "INFO \"GET / HTTP/1.1\" 200",
            "msg=\"\" id=42",
            "msg=\" hello\" path=\".env\"",
            "msg='hello world' it's done",
            "msg=b'hello world' id=42",
            "\"<b>hello</b>\" id=42",
            "html: \"<b>hello</b>\" id=42",
        ] {
            for quote in ['"', '\''] {
                let rest = format!("{rest}{end}id=43{end}");
                let input = format!("a=1 password={quote}alpha{end}{rest}");
                assert_eq!(
                    defaults().scrub(&input),
                    format!("a=1 password={quote}{R}{end}{rest}"),
                    "{input:?}"
                );
            }
        }
        // Each of two such values is redacted.
        let input = format!("password=\"alpha{end}password=\"bravo{end}id=42{end}");
        assert_eq!(
            defaults().scrub(&input),
            format!("password=\"{R}{end}password=\"{R}{end}id=42{end}")
        );
    }
}

/// The quote after these names closes the text that names the field.
#[test]
fn a_prompt_at_the_end_of_a_line_is_left_alone() {
    let cases: Vec<_> = [
        "print(\"Enter password:\")\nname = input(\" x\")",
        "help: \"Enter password:\"\nnote: \" optional\"",
        "\"Enter password: \",\n\" next\",",
    ]
    .iter()
    .map(|&text| ("prompt", text.to_owned(), text.to_owned()))
    .collect();
    check(&cases);
}

#[rustfmt::skip]
#[test]
fn a_prompt_cannot_consume_the_next_secret_field() {
    check(&rows(&[
        ("quoted prompt", r#"prompt="Enter password:" password="demo-92 lavender" id=42"#, r#"prompt="Enter password:" password="<R>" id=42"#),
        ("prompt with escaped quotes", r#"prompt="Enter \"your\" password:" password="demo-92 lavender""#, r#"prompt="Enter \"your\" password:" password="<R>""#),
        ("bare message", r#"retry password: password="demo-92 lavender" id=42"#, r#"retry password: password="<R>" id=42"#),
        ("single-quoted prompt", "prompt='Enter password:' password='demo-92 lavender'", "prompt='Enter password:' password='<R>'"),
        ("span", r#"login{prompt="Enter password:"}: app: signed in password="demo-92 lavender""#, r#"login{prompt="Enter password:"}: app: signed in password="<R>""#),
        ("real quoted value", r#"prompt="ready" password: "demo-92 lavender" id=42"#, r#"prompt="ready" password: "<R>" id=42"#),
        ("assignment inside a password", r#"password: "username=demo-92""#, r#"password: "<R>""#),
        ("assignment with a placeholder", r#"password: token="null""#, r#"password: <R>"#),
        ("unquoted assignment inside a password", "password: token=null", "password: <R>"),
    ]));
}

#[test]
fn lengthy_or_ambiguous_quoting_keeps_credentials_protected() {
    let sc = defaults();
    let password = format!(" {}", "demo-92 lavender ".repeat(100));
    let input = format!(r#"prompt="ends in =" password: "{password}" id=42"#);
    assert_eq!(
        sc.scrub(&input),
        r#"prompt="ends in =" password: "**redacted**" id=42"#
    );

    let input = format!(
        r#"{} prompt="Enter password:" password="demo-92 lavender" id=42"#,
        r#"note="ok" "#.repeat(150)
    );
    let out = sc.scrub(&input);
    assert!(!out.contains("demo-92") && !out.contains("lavender"));
    assert!(out.ends_with(" id=42"));
}

#[test]
fn emails_are_redacted_whole() {
    check_whole(
        R,
        &[
            "help@example.com",
            "jörg.müller@example.com",
            "jo@münchen.example",
            "用户@例子.测试",
            "jo@xn--mnchen-3ya.example",
            "jo@example.xn--p1ai",
            "sam.o'neil@example.com",
            "sam.o\u{2019}neil@example.com",
            "jo%40example.com",
            "jo%2Bjobs%40example.com",
            "jo@163.com",
        ]
        .map(|e| ("email", e.to_owned())),
    );
    check(&rows(&[
        (
            "quotes around",
            "{'to': 'sam.o'neil@example.com'}",
            "{'to': '<R>'}",
        ),
        ("query", "?email=jo%40example.com&x=1", "?email=<R>&x=1"),
        ("angle brackets", "Jo Doe <jo@example.com>", "Jo Doe <<R>>"),
    ]));
}

#[test]
fn phone_numbers_are_redacted_whole() {
    check_whole(
        PHONE,
        &[
            "555-010-1234",
            "(555) 010-1234",
            "(555)010-1234",
            "555.010.1234",
            "555 010 1234",
            "1-555-010-1234",
            "+1 (555) 010-1234",
            "+15550101234",
            "555-010-1234x123",
            "555-010-1234 x123",
            "555-010-1234ext5",
            "(555) 010-1234 ext. 55",
            "+1-555-010-1234;ext=12",
            "555\u{a0}010\u{a0}1234",
            "(555)\u{a0}010\u{2013}1234",
            "555\u{2013}010\u{2013}1234",
            "555\u{2011}010\u{2011}1234",
            r"555\u{a0}010\u{a0}1234",
            "+44 20 7946 0958",
            "+44 (0)20 7946 0958",
            "+442079460958",
            "+49 30/5550-1234",
            "+33 1 99 00 12 34",
            "+353\u{a0}20\u{a0}915\u{a0}1234",
        ]
        .map(|p| ("phone", p.to_owned())),
    );
    check(&rows(&[
        ("link", "tel:+1-555-010-1234", "tel:<PHONE>"),
        (
            "after an escaped line break",
            r"Jo\n555-010-1234\nOslo",
            r"Jo\n<PHONE>\nOslo",
        ),
    ]));
}

#[test]
fn ibans_are_redacted_compact_and_grouped() {
    check_whole(
        IBAN,
        &[
            "GB21TEST00000012345678",
            "GB21 TEST 0000 0012 3456 78",
            "gb21 test 0000 0012 3456 78",
            "DE79 0000 0000 1234 5678 90",
            "NO75 0000 1234 567",
            "AT33 0000 0123 4567 8901",
            "ES28\u{a0}0000\u{a0}0000\u{a0}0012\u{a0}3456\u{a0}7890",
        ]
        .map(|i| ("iban", i.to_owned())),
    );
    check(&rows(&[
        (
            "a word of four letters after",
            "AT33 0000 0123 4567 8901 paid",
            "<IBAN> paid",
        ),
        (
            "wrong checksum",
            "ref GB22TEST00000012345678",
            "ref GB22TEST00000012345678",
        ),
    ]));
}

/// `digits` cut into groups of these lengths and joined by `sep`.
fn grouped(digits: &str, groups: &[usize], sep: &str) -> String {
    let mut rest = digits;
    let mut parts = Vec::new();
    for &len in groups {
        let (head, tail) = rest.split_at(len);
        parts.push(head);
        rest = tail;
    }
    assert!(rest.is_empty());
    parts.join(sep)
}

#[rustfmt::skip]
#[test]
fn cards_are_redacted_whole_in_every_grouping() {
    let cards: [(&str, &str, &[usize]); 16] = [
        ("Visa", "4000000000001232", &[4, 4, 4, 4]),
        ("Visa, 19 digits", "4000000000001234562", &[4, 4, 4, 4, 3]),
        ("Mastercard", "5100000000001238", &[4, 4, 4, 4]),
        ("Mastercard, 2 series", "2223000000001237", &[4, 4, 4, 4]),
        ("American Express", "340000000001239", &[4, 6, 5]),
        ("Discover 65", "6500000000001232", &[4, 4, 4, 4]),
        ("Discover 644", "6445000000001230", &[4, 4, 4, 4]),
        ("Discover 6011", "6011000000001234", &[4, 4, 4, 4]),
        ("JCB", "3528000000001237", &[4, 4, 4, 4]),
        ("JCB 3589", "3589000000001233", &[4, 4, 4, 4]),
        ("UnionPay", "6200000000001235", &[4, 4, 4, 4]),
        ("UnionPay, 19 digits", "6200000000001234566", &[4, 4, 4, 4, 3]),
        ("Diners 300", "30000000001234", &[4, 6, 4]),
        ("Diners 36", "36000000001238", &[4, 6, 4]),
        ("Diners 38", "38000000001236", &[4, 4, 4, 2]),
        ("Troy", "9792000000001233", &[4, 4, 4, 4]),
    ];
    let secrets: Vec<_> = cards
        .iter()
        .flat_map(|&(name, digits, groups)| {
            ["", " ", "-", ".", "\u{a0}", "\u{2013}"]
                .map(|sep| (name, grouped(digits, groups, sep)))
        })
        .collect();
    check_whole(R, &secrets);
    check(&rows(&[
        ("security code after", "4000 0000 0000 1232 123", "<R> 123"),
        ("glued to a word", "card4000000000001232 ok", "card<R> ok"),
    ]));
}

#[test]
fn a_uuid_is_redacted_only_next_to_heroku() {
    let uuid = "82d1fb27-cb69-4b42-8daf-b6ebff0f7bef";
    let router = format!("heroku[router]: at=info request_id={uuid}");
    check(&rows(&[
        ("variable", &format!("HEROKU_KEY={uuid}"), "HEROKU_KEY=<R>"),
        (
            "JSON",
            &format!(r#"{{"heroku": "{uuid}"}}"#),
            r#"{"heroku": "<R>"}"#,
        ),
        ("router log", &router, &router),
    ]));
}

/// Ordinary text. Nothing here is a secret or personal data.
const UNCHANGED: &[&str] = &[
    // From the review: these were damaged before.
    "Acme, 2019-2023",
    "Acme, 2019 2023",
    "Basic knowledge of Rust",
    "Basic understanding of SQL; bearer of news",
    "https://jobs.example/practice-management-software-engineer-remote-us",
    "https://jobs.example/application-security-engineer-united-states",
    "https://boards.example/acme/jobs/4012345678",
    "commit ab12cdef99",
    "timestamp 1765845600",
    "saved 1500000 users",
    "San Francisco, CA 94105-1234",
    "f :: Int -> Int",
    "std::fmt::Display",
    // Resumes and job posts.
    "New York, NY 10001-1234",
    "Acme GmbH, 2019 \u{2013} 2023, 2015\u{2013}2019",
    "Basic HTML5/CSS3, JavaScript/TypeScript and Python3",
    "Basic K8s/EKS/Docker experience",
    "Authentication, authorization, basic networking",
    "Bearer token-based authentication/authorization (OAuth2)",
    "Salary: $120,000 - $150,000 plus 401(k)",
    "Grew revenue from 1,200,000 to 3,400,000 in 2021",
    "The secret: hard work and patience",
    "Our secret = great people who care",
    "password reset",
    "Passwords: 1Password for every employee",
    "Forgot your password? Ask the token holder",
    "IT24 team lead, GB10 region, ES24 hours support desk",
    "https://jobs.example/sk-admin-office-manager-bratislava-slovakia",
    "https://jobs.example/pypi-maintainer-and-packaging-engineer-python-software-foundation",
    "https://jobs.example/jobs/82d1fb27-cb69-4b42-8daf-b6ebff0f7bef",
    "ISBN 978-0-306-40615-7",
    "Patent US 10,123,456 and case 21-1234",
    // Source code.
    "let token = self.lexer.next_token();",
    "const token = await getToken();",
    "$password = $request->input('password');",
    "'password' => 'required|string|min:8',",
    "'password' => Hash::make($data['password']),",
    "password: String,",
    "pub token: Option<String>,",
    "password: SecretString,",
    "password: string; token?: string;",
    "this.token = token;",
    "if token == expected || token != null {",
    "token === null ? secret : password",
    "api_key=os.environ[\"API_KEY\"], password=settings.DB_PASSWORD)",
    "password: ${{ secrets.DB_PASSWORD }}",
    "DB_PASSWORD=${DB_PASSWORD}",
    "error: unexpected token: `}`",
    "Unexpected token: '<' at line 3",
    "token_count: 12",
    "max_tokens: 4096, tokens=12",
    "next_page_token=abc123",
    "password=",
    "password: null, secret: true, token: false",
    "{\"password\":null,\"token\":true,\"secret\":\"\"}",
    "{\"message\":\"Enter password:\",\"target\":\"probe\"}",
    "{\"fields\":{\"message\":\"missing token: \"},\"target\":\"probe\"}",
    "{\"password\":{\"min_length\":8},\"token\":[]}",
    "--- PASS: TestLogin (0.00s)",
    "pass=12 fail=0, bypass=on",
    "PWD=/home/jo/work OLDPWD=/home/jo",
    "password=${DB_PASSWORD} token=<token> secret=<your-secret>",
    "password: ********",
    "password=[FILTERED]",
    "{\"password\":[\"The password field is required.\"]}",
    "jwt: \"jwt\", passphrase: \"passphrase\", passcode=<passcode>, pwd: \"my pwd\"",
    "{\"passphrase\":\"Enter your passphrase\"}",
    "oauth: abcdef0123456789, author=jo, auth: ok",
    "{\"password\":\"Password\",\"forgot_password\":\"Forgot your password?\"}",
    "a[::2], b[::-1], c[:]",
    "db::add(1, 2); abc::de::run(); f32::add(a, b); Cache::add(k)",
    "use db::*;",
    "keyboard.layout.us, monkey.bar.baz and they.have.been",
    "config.key_name.value",
    "eslint@9.1.0-beta.two and lodash@4.17.21",
    "SELECT created_at::date, 'x'::text FROM jobs",
    "0x1F4A9 1e10 3.14159 2.718281828",
    // Git output.
    "git clone git@github.com:acme/app.git",
    "commit 6f1c2b3a4d5e6f708192a3b4c5d6e7f809102132",
    "index 1234567..89abcde 100644",
    "@@ -1200345,7 +1200345,9 @@",
    "Date:   Tue Dec 15 10:00:00 2026 +1100",
    "+2019-2023",
    "+1765845600",
    " 3 files changed, 1200 insertions(+), 340 deletions(-)",
    // Web server logs.
    "[10/Dec/2026:08:00:04 +0000] \"GET /a HTTP/1.1\" 200 1234567",
    "\"GET /assets/app-4f3c2b1a.js HTTP/1.1\" 304 0 0.004",
    "status=200 bytes=5123456 ms=1200",
    "request_id=82d1fb27-cb69-4b42-8daf-b6ebff0f7bef",
    "{\"ts\":1765845600123,\"bytes\":1500000}",
    "https://shop.example:8443/@acme/chair?size=2",
    "http://localhost:3000/user/@jo",
    "etag: W/\"5f3c-18c6f0a1b2c\"",
    "2026-12-15T10:00:00.123456Z",
    "SKU SK0123, ACCOUNT, APPLICATION and key-value pairs",
];

#[test]
fn ordinary_text_is_left_alone() {
    let cases: Vec<_> = UNCHANGED
        .iter()
        .map(|&text| ("ordinary", text.to_owned(), text.to_owned()))
        .collect();
    check(&cases);
}

#[test]
fn a_second_pass_changes_nothing() {
    let inputs = [
        "password=hunter2 and Authorization: Bearer demo-token",
        r#"{"password":"hunter2","url":"redis://:pw@valkey"}"#,
        "call 555-010-1234, token: abc123",
    ];
    for marker in ["**redacted**", "[hidden value]", "REDACTED"] {
        let sc = Scrubber::builder()
            .with_defaults()
            .redaction(marker)
            .build()
            .unwrap();
        for input in inputs {
            let once = sc.scrub(input);
            assert_eq!(sc.scrub(&once), once, "{marker}");
        }
    }
}

/// Text that comes close to a match again and again.
const HOSTILE: &[&str] = &[
    "a",
    "1",
    "1 ",
    "1-",
    "+1 ",
    "+44 ",
    "(555) ",
    "555-010-",
    "@",
    "a@",
    "a@a.",
    "a%40",
    "a'",
    "o'neil@",
    "\u{4f60}",
    "\u{4f60}a@b.c1 ",
    "git@a.example:",
    "://",
    "://a:",
    "://a:b/",
    "://:'",
    "x://a:1/@",
    "password",
    "password=",
    "password='",
    "password='a",
    "password=\\\"",
    "password: a b ",
    "password=a,",
    "password=a,a",
    "password=,;)",
    "password=Bearer ",
    "password=$a.",
    "token: [",
    "token=[\"a\",",
    "token=[\"null\",",
    "session=['session=[\"a",
    "token=[a,",
    "token=[[",
    "password=\"a\n",
    "password='a\n",
    "password=\"\n",
    "password=\"a\r\n\"\" ",
    "authorization: digest a=\"",
    "authorization: digest a=b , ",
    "a=b , ",
    "page token=",
    "Cookie: token=a.b;",
    "authorization",
    "authorization: basic ",
    "authorization: bearer ",
    "auth=",
    "auth: token+",
    "basic ",
    "bearer a ",
    "auth\\\\",
    "\\",
    "\\u{a0}",
    "4000 ",
    "4000000000001233",
    "34-",
    "62",
    "GB21 ",
    "GB21",
    "DE79A",
    "eyJ",
    "eyJabcdefghijkl.",
    "eyJabcdefghijkl..",
    "sk-",
    "sk-ant-a1-",
    "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ",
    "xoxb-",
    "pypi-",
    "npm_",
    "hvs.",
    "glpat-",
    "heroku",
    "heroku ",
    "secret key ",
    "secret_access_key=",
    "a::",
    "a:",
    "::",
    "-----BEGIN ",
];

#[test]
fn hostile_input_takes_linear_time() {
    let sc = defaults();
    for piece in HOSTILE {
        let input = piece.repeat(100_000 / piece.len());
        let start = std::time::Instant::now();
        let _ = sc.scrub(&input);
        let took = start.elapsed();
        // Quadratic time on this length is minutes in a debug build.
        assert!(took.as_secs() < 10, "{piece:?} took {took:?}");
    }
}

/// Each field without an end looks for it in the lines below.
#[test]
fn a_long_line_is_not_read_again_for_each_field() {
    let sc = Scrubber::builder().only(["SecretField"]).build().unwrap();
    let input = "session=b'a\n".repeat(1_000) + "a ' " + &"x".repeat(2_000_000) + " '";
    let start = std::time::Instant::now();
    let _ = sc.scrub(&input);
    let took = start.elapsed();
    assert!(took.as_secs() < 10, "{took:?}");
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig { failure_persistence: None, ..Default::default() })]
    #[test]
    fn a_random_password_never_survives_in_quotes(password in "[ -~]{8,32}") {
        static SCRUBBER: LazyLock<Scrubber> = LazyLock::new(defaults);
        let text = SCRUBBER.scrub(&format!("login password={password:?} n=1"));
        proptest::prop_assert_eq!(text, format!("login password=\"{R}\" n=1"));
        #[cfg(feature = "json")]
        proptest::prop_assert_eq!(
            SCRUBBER.scrub_json(&serde_json::json!({ "password": password })),
            serde_json::json!({ "password": R })
        );
    }

    #[test]
    fn no_mix_of_near_matches_makes_a_pattern_fail(
        pieces in proptest::collection::vec(proptest::sample::select(HOSTILE), 0..12),
        end in proptest::sample::select(&["", ",", "\"", "'", "\\", "\n", "x9", " b c"][..]),
    ) {
        // Compiling the set for each case would take most of the time.
        static FAILED: AtomicBool = AtomicBool::new(false);
        static SCRUBBER: LazyLock<Scrubber> = LazyLock::new(|| {
            Scrubber::builder()
                .with_defaults()
                .on_failure(|_| FAILED.store(true, SeqCst))
                .build()
                .unwrap()
        });
        let _ = SCRUBBER.scrub(&(pieces.concat() + end));
        proptest::prop_assert!(!FAILED.load(SeqCst));
    }
}

#[test]
fn aligned_fields_keep_padding_and_do_not_swallow_neighbors() {
    let sc = scrubber::Scrubber::builder()
        .with_defaults()
        .build()
        .unwrap();
    for width in [8, 9, 80, 512] {
        let pad = " ".repeat(width);
        for (key, value, expected) in [
            ("password", "demo-123", "**redacted**"),
            ("api_key", "\"alpha beta\"", "\"**redacted**\""),
            ("Authorization", "Bearer demo-123", "Bearer **redacted**"),
            ("password", "null", "null"),
            ("token_count", "123456", "123456"),
            ("password", "settings.password", "settings.password"),
        ] {
            let prefix = format!("{key}{pad}:{pad}");
            assert_eq!(
                sc.scrub(&format!("{prefix}{value} id=42")),
                format!("{prefix}{expected} id=42")
            );
        }
        for (pattern, scheme) in [
            ("AuthorizationBasic", "Basic"),
            ("AuthorizationBearer", "Bearer"),
        ] {
            let single = scrubber::Scrubber::builder()
                .only([pattern])
                .build()
                .unwrap();
            let header = format!("Authorization{pad}:{pad}{scheme} ");
            assert_eq!(
                single.scrub(&format!("{header}abc")),
                format!("{header}**redacted**")
            );
            let ordinary = format!("description{pad}:{pad}{scheme} knowledge");
            assert_eq!(single.scrub(&ordinary), ordinary);
        }
        let prose = format!("password:{pad}\nnext item");
        assert_eq!(sc.scrub(&prose), prose);
    }
}

#[test]
fn apostrophes_in_usernames_keep_the_url_password_protected() {
    for sc in [
        defaults(),
        Scrubber::builder()
            .only(["UrlCredentials"])
            .build()
            .unwrap(),
    ] {
        for user in [
            "o'neil",
            "o%27neil",
            "demo'",
            "o''neil",
            "o'+dev",
            "o'%20neil",
            "a'!b",
        ] {
            for host in ["db", "db.example.com"] {
                let input = format!("postgres://{user}:demo-pass@{host}:5432/app");
                let want = format!("postgres://{user}:{R}@{host}:5432/app");
                assert_eq!(sc.scrub(&input), want);
                assert_eq!(sc.test(&input).patterns["UrlCredentials"], 1);
                assert_eq!(sc.scrub_bytes(input.as_bytes()), want.as_bytes());
                #[cfg(feature = "json")]
                assert_eq!(
                    sc.scrub_json(&serde_json::json!({"url":input}))["url"],
                    want
                );
            }
        }
    }
}

#[test]
fn secret_lists_continue_after_padded_scalars_and_objects() {
    for (input, want, count) in [
        (
            "x-api-key=[dGVzdDE=, dGVzdDI=] id=42",
            "x-api-key=[<R>, <R>] id=42",
            2,
        ),
        (
            r#"{"x-api-key":["first-key-987",{},"second-key-654"],"n":1}"#,
            r#"{"x-api-key":["<R>",{},"<R>"],"n":1}"#,
            2,
        ),
        (
            r#"{"x-api-key":[{},"second-key-654"]}"#,
            r#"{"x-api-key":[{},"<R>"]}"#,
            1,
        ),
        (
            r#"token=[{"note":"}","password":"demo-pass"},"demo-123"]"#,
            r#"token=[{"note":"}","password":"<R>"},"<R>"]"#,
            2,
        ),
    ] {
        let result = defaults().test(input);
        assert_eq!(result.scrubbed, want.replace("<R>", R));
        assert_eq!(result.patterns["SecretField"], count);
    }
}

#[test]
fn mixed_script_addresses_are_redacted_whole() {
    let sc = defaults();
    for email in ["张三123@example.com", "customer.张三+news@example.com"] {
        assert_eq!(sc.scrub(email), R);
        assert_eq!(sc.scrub_bytes(email.as_bytes()), R.as_bytes());
        assert_eq!(sc.scrub(&format!("<{email}>")), format!("<{R}>"));
        #[cfg(feature = "json")]
        assert_eq!(
            sc.scrub_json(&serde_json::json!({"email":email}))["email"],
            R
        );
    }
}
