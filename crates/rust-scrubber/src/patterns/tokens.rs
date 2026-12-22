//! API keys and tokens of cloud and SaaS providers.

use std::ops::Range;

use super::text::{BEFORE_TOKEN, BEFORE_WORD, StaticRegex, compiled, has_any, has_digit_or_upper};
use crate::pattern::{Refined, RegexPattern, UrlRole};

/// A token with a fixed, case-sensitive prefix. `before` is one of the
/// boundaries in [`super::text`], and `body` must not contain a capture group.
fn token(name: &'static str, before: &str, body: &str) -> RegexPattern {
    RegexPattern::new(name, format!("(?-i){before}({body})"))
        .redact_group(1)
        .refine(|_, _, token| Refined::Redact(token))
}

/// Like [`token`], for one of a fixed length. `alphabet` must not follow it.
fn fixed_token(name: &'static str, body: &str, alphabet: &str) -> RegexPattern {
    RegexPattern::new(
        name,
        format!("(?-i){BEFORE_TOKEN}({body})(?:[^{alphabet}]|$)"),
    )
    .redact_group(1)
    .refine(|_, _, token| Refined::Redact(token))
}

/// Drop candidates made only of lower-case words, as in a URL slug.
fn unless_slug(hay: &[u8], token: Range<usize>) -> Refined {
    if has_digit_or_upper(&hay[token.clone()]) {
        Refined::Redact(token)
    } else {
        Refined::Skip(token.end)
    }
}

/// Match AWS access key IDs, long-term (`AKIA`) and temporary (`ASIA`).
pub fn aws_access_key() -> RegexPattern {
    fixed_token("AwsAccessKey", "(?:AKIA|ASIA)[0-9A-Z]{16}", "0-9A-Za-z")
        .requires(|hay| has_any(hay, &["AKIA", "ASIA"]))
        .testable(r#"AKIAB1VCNS1Q2EDZD6QZ"#)
}

/// Match 40-character AWS secret access keys that follow their name.
pub fn aws_secret_access_key() -> RegexPattern {
    const NAME: &str = "secret[ _.-]?(?:access[ _.-]?)?key";
    const KEY: &str = "[a-z0-9/+]{40}";
    RegexPattern::new(
        "AwsSecretAccessKey",
        format!(r#"{NAME}[\s"'`\\:=>,\]]{{1,12}}({KEY})(?:[^a-z0-9/+=]|$)"#),
    )
    .redact_group(1)
    .refine(|_, _, key| Refined::Redact(key))
    .keyed(|name, value| {
        static IS_NAME: StaticRegex = StaticRegex::new(|| compiled(&format!("{NAME}$")));
        static IS_KEY: StaticRegex = StaticRegex::new(|| compiled(&format!("^{KEY}$")));
        (IS_KEY.is_match(value) && IS_NAME.is_match(name)).then_some(0..value.len())
    })
    .testable("aws_secret_access_key=EXAMPLEnotArealKEY0123456789/EXAMPLE+000")
}

/// Match legacy Firebase server keys with an `AAAA` prefix.
pub fn firebase() -> RegexPattern {
    token("Firebase", BEFORE_TOKEN, "AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}")
        .requires(|hay| has_any(hay, &["AAAA"]))
        .testable(r#"AAAAF6Xc3h_:qZ-O6KwdYHmyBII1b7Z0PJ2fhqFnLyOFSXvKUX6c1YnkoubNl8r4cX0WomlWL_3qcGu6zac_B0FjS_GicJepjBs4_zwJ4-R5m3Z7dQKbrjEV-Mqt14jMSpd7pwxJbHyL5ayaLoQmxC9O"#)
}

/// Match `user:token` before `@github.com`.
///
/// Next to [`url_credentials`](super::url_credentials) it covers only the
/// form without a scheme, so that the user name in a URL stays.
pub fn github_access_token() -> RegexPattern {
    RegexPattern::new("GithubAccessToken", r#"[a-zA-Z0-9_-]*:[a-zA-Z0-9_\-]+@github\.com"#)
        .requires(|hay| memchr::memchr(b'@', hay).is_some())
        .url_role(UrlRole::Yields)
        .testable(r#"IfYjoQdbgSjndNfSYPRgaoHW9xfciBFVKKEW0F0Ng3PlqnwbB7T5CPv0ZoGqvZiujNqAIFgDAPRv22mQT_1CtHzrGQw:3YrJjzavd8GzK5LV1vqB-0hIXFP6fbCz4CK5WXrD3upteA6v3UEqryvAOO_Mn3_cY6drhYAHQxRZM0WT6A476dTIJ7tb_uWkyFr@github.com"#)
}

/// Match classic, fine-grained and application tokens with supported GitHub prefixes.
pub fn github_personal_access_token() -> RegexPattern {
    token(
        "GithubPersonalAccessToken",
        BEFORE_WORD,
        "gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}",
    )
    .requires(|hay| {
        has_any(
            hay,
            &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        )
    })
    .testable(r#"ghp_EXAMPLENOTAREALTOKEN0000000000000000"#)
}

/// Match Google API keys beginning with `AIza`.
pub fn google_api() -> RegexPattern {
    token("GoogleApi", BEFORE_TOKEN, "AIza[0-9A-Za-z_-]{35,}")
        .requires(|hay| has_any(hay, &["AIza"]))
        .testable(r#"AIzaCgSRDNaBj-GJEs7dUJm-5Hro7hhicAkVTya"#)
}

/// Match Google reCAPTCHA keys: 40 characters beginning with `6L`.
pub fn google_captcha() -> RegexPattern {
    fixed_token("GoogleCaptcha", "6L[0-9A-Za-z_-]{38}", "0-9A-Za-z_-")
        .requires(|hay| has_any(hay, &["6L"]))
        .testable(r#"6L-7sFQU_mgT_Rall6yDGpO5jzzg1oc9usCvScU6"#)
}

/// Match Google OAuth tokens with the `ya29.` prefix.
pub fn google_oauth() -> RegexPattern {
    token("GoogleOauth", BEFORE_TOKEN, r"ya29\.[0-9A-Za-z_-]+")
        .requires(|hay| has_any(hay, &["ya29."]))
        .testable(r#"ya29.EZfHX1INB-Z1gYMig_e7jG5n1p3a8aodX"#)
}

/// Match Heroku API keys beginning with `HRKU-`, and the older UUID form when
/// it follows the word heroku. Other UUIDs stay.
pub fn heroku_api_key() -> RegexPattern {
    const UUID: &str = "[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}";
    // A structured name may contain arbitrary separators. Keep the legacy
    // UUID in group two, just as in a text match.
    static DECODED: StaticRegex =
        StaticRegex::new(|| compiled(&format!(r"(?s:heroku.*)=(?:(HRKU-[0-9a-z_-]+)|({UUID}))\z")));
    RegexPattern::new(
        "HerokuApiKey",
        format!(
            concat!(
                r#"(?-i:{before}(HRKU-[0-9A-Za-z_-]{{36,}}))"#,
                r#"|heroku[0-9a-z_ .:=>"'`\\-]{{0,32}}?({uuid})"#,
            ),
            before = BEFORE_TOKEN,
            uuid = UUID
        ),
    )
    .refine(|_, caps, _| match caps.get(1).or_else(|| caps.get(2)) {
        Some(key) => Refined::Redact(key.range()),
        None => Refined::Retry,
    })
    .keyed(|name, value| {
        static KEY: StaticRegex = StaticRegex::new(|| compiled(&format!("^{UUID}$")));
        static NAME: StaticRegex = StaticRegex::new(|| compiled("heroku"));
        (KEY.is_match(value) && NAME.is_match(name)).then_some(0..value.len())
    })
    .field_captures(&DECODED)
    .testable("HRKU-AA-EXAMPLE-NOT-A-REAL-KEY-0123456789abcdef")
}

/// Match signed (three-part) and encrypted (five-part) JSON Web Tokens.
pub fn json_web_token() -> RegexPattern {
    // The header is the Base64 of a JSON object: `{"`, `{ ` or `{` and a line
    // break. An encrypted token can have an empty second part, and an
    // unsigned one ends in a dot or has lost it.
    token(
        "JsonWebToken",
        BEFORE_TOKEN,
        concat!(
            r"e(?:yJ|yA|wo|w0)[A-Za-z0-9_=-]{10,}\.(?:",
            r"[A-Za-z0-9_=-]*\.[A-Za-z0-9_=-]+(?:\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+)?",
            r"|eyJ[A-Za-z0-9_=-]+\.?)",
        ),
    )
    .requires(|hay| has_any(hay, &["eyJ", "eyA", "ewo", "ew0"]))
    .testable(r#"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"#)
}

/// Match Mailgun keys beginning with `key-`.
pub fn mailgun_api_key() -> RegexPattern {
    fixed_token("MailgunApiKey", "key-[0-9a-zA-Z]{32}", "0-9A-Za-z")
        .requires(|hay| has_any(hay, &["key-"]))
        .testable(r#"key-XIvJaxdKlIynScWweyN5f2bqhwkixHQR"#)
}

/// Match Slack tokens with an `xox` prefix and app tokens with `xapp-`.
pub fn slack_token() -> RegexPattern {
    token(
        "SlackToken",
        BEFORE_TOKEN,
        r"(?:xoxe\.)?xox[a-z]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}",
    )
    .requires(|hay| has_any(hay, &["xox", "xapp-"]))
    .refine(|hay, _, token| unless_slug(hay, token))
    .testable(r#"xoxs-EO1ri9VFw3a0Ok4Bf769hR92zyVSef0JEZ5PDoEbCs7"#)
}

/// A Twilio identifier: two capitals and 32 hex digits.
fn twilio(name: &'static str, prefix: &str) -> RegexPattern {
    fixed_token(name, &format!("{prefix}[0-9a-fA-F]{{32}}"), "0-9A-Za-z")
}

/// Match Twilio account identifiers beginning with `AC`.
pub fn twilio_account_sid() -> RegexPattern {
    twilio("TwilioAccountSid", "AC")
        .requires(|hay| has_any(hay, &["AC"]))
        .testable("ACd7fFD6A5CBdde85eCf76B69EE9de6cCa")
}

/// Match Twilio API key identifiers beginning with `SK`.
pub fn twilio_api_key() -> RegexPattern {
    twilio("TwilioApiKey", "SK")
        .requires(|hay| has_any(hay, &["SK"]))
        .testable("SKd7fFD6A5CBdde85eCf76B69EE9de6cCa")
}

/// Match Twilio application identifiers beginning with `AP`.
pub fn twilio_app_sid() -> RegexPattern {
    twilio("TwilioAppSid", "AP")
        .requires(|hay| has_any(hay, &["AP"]))
        .testable("APd7fFD6A5CBdde85eCf76B69EE9de6cCa")
}

/// Match Facebook access tokens with the `EAACEdEose0cBA` prefix.
pub fn facebook_access_token() -> RegexPattern {
    token(
        "FacebookAccessToken",
        BEFORE_TOKEN,
        "EAACEdEose0cBA[0-9A-Za-z]+",
    )
    .requires(|hay| has_any(hay, &["EAACEdEose0cBA"]))
    .testable(r#"EAACEdEose0cBAdSAIzs2npcdqDa3vThXNiQx5JVD15rGwW"#)
}

/// Match OpenAI project, service account, admin and legacy API keys.
pub fn open_ai_api_key() -> RegexPattern {
    token(
        "OpenAiApiKey",
        BEFORE_WORD,
        "sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}",
    )
    .requires(|hay| has_any(hay, &["sk-"]))
    .refine(|hay, _, token| unless_slug(hay, token))
    .testable(r#"sk-proj-9TjLmQ0aXbR2vN6wYcE4dPfGhK1sZuA7oI3rB5tW8yUqMxVnCgJlDeSh"#)
}

/// Match Anthropic keys and OAuth tokens: `sk-ant-`, a kind with a version
/// such as `api03`, `admin01`, `oat01` or `ort01`, and the secret.
pub fn anthropic_api_key() -> RegexPattern {
    token(
        "AnthropicApiKey",
        BEFORE_WORD,
        "sk-ant-[a-z]+[0-9]+-[A-Za-z0-9_-]{20,}",
    )
    .requires(|hay| has_any(hay, &["sk-ant-"]))
    .testable(r#"sk-ant-api03-Kq7ZmR4tV2wXbN9yLcE6dPfGhJ1sAuI3oB5rT8yUqMxVnCgKlDeShFa-QwErTyU"#)
}

/// Match Stripe secret, restricted and webhook signing keys.
pub fn stripe_secret_key() -> RegexPattern {
    token(
        "StripeSecretKey",
        BEFORE_WORD,
        "(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{16,}",
    )
    .requires(|hay| has_any(hay, &["k_live_", "k_test_", "whsec_"]))
    .testable(r#"sk_live_EXAMPLENOTAREAL01"#)
}

/// Match GitLab tokens by their documented prefixes, such as `glpat-`.
pub fn gitlab_token() -> RegexPattern {
    token(
        "GitlabToken",
        BEFORE_TOKEN,
        concat!(
            "gl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|wt|soat|ffct)-",
            // Routable tokens end in a version and a checksum.
            r"[0-9A-Za-z_-]{20,}(?:(?:\.[0-9a-z]{2})?\.[0-9a-z]{9})?",
            "|GR1348941[0-9A-Za-z_-]{20,}",
        ),
    )
    .requires(|hay| has_any(hay, &["gl", "GR1348941"]))
    .testable(concat!("glpat-", "EXAMPLE-NOT-A-REAL-TOKEN"))
}

/// Match HashiCorp Vault service, batch and recovery tokens.
pub fn vault_token() -> RegexPattern {
    token(
        "VaultToken",
        BEFORE_TOKEN,
        // A namespace identifier of five characters can follow.
        r"hv[sbr]\.[0-9A-Za-z_-]{20,}(?:\.[0-9A-Za-z]{5})?",
    )
    .requires(|hay| has_any(hay, &["hvs.", "hvb.", "hvr."]))
    .testable(concat!("hvs.", "EXAMPLE-NOT-A-REAL-TOKEN"))
}

/// Match npm access tokens.
pub fn npm_token() -> RegexPattern {
    token("NpmToken", BEFORE_TOKEN, "npm_[0-9A-Za-z]{36,}")
        .requires(|hay| has_any(hay, &["npm_"]))
        .testable(concat!("npm_", "EXAMPLENOTAREALTOKEN0000000000000000"))
}

/// Match Hugging Face user and organization tokens.
pub fn hugging_face_token() -> RegexPattern {
    token(
        "HuggingFaceToken",
        BEFORE_TOKEN,
        "(?:hf_|api_org_)[0-9A-Za-z]{34,}",
    )
    .requires(|hay| has_any(hay, &["hf_", "api_org_"]))
    .testable(concat!("hf_", "EXAMPLENOTAREALTOKEN00000000000000"))
}

/// Match PyPI upload tokens.
pub fn pypi_token() -> RegexPattern {
    token("PypiToken", BEFORE_TOKEN, "pypi-[0-9A-Za-z_-]{50,}")
        .requires(|hay| has_any(hay, &["pypi-"]))
        .refine(|hay, _, token| unless_slug(hay, token))
        .testable(concat!(
            "pypi-",
            "EXAMPLE-NOT-A-REAL-TOKEN-0000000000000000000000000000000000"
        ))
}
