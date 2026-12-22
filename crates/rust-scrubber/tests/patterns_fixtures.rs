//! Parity of the built-in patterns with Laravel-Scrubber, via fixtures generated from PHP.

use scrubber::{BuildError, Scrubber};

#[derive(serde::Deserialize)]
struct Fixtures {
    cases: Vec<Case>,
}

#[derive(serde::Deserialize)]
struct Case {
    pattern: String,
    input: String,
    expected: String,
}

/// Where the built-ins differ from PHP on purpose, with the output of this
/// crate. The README explains each. The fixtures stay as PHP produced them.
#[rustfmt::skip]
const DIFFERENCES: &[(&str, &str, &str)] = &[
    // PHP's card patterns all take any 17 characters that start with 34 or 37.
    ("AmericanExpressCreditCard", "card 34123456789012345\n", "card 34123456789012345\n"),
    ("DiscoverCreditCard", "card 34123456789012345\n", "card 34123456789012345\n"),
    ("MasterCardCreditCard", "card 34123456789012345\n", "card 34123456789012345\n"),
    ("VisaCreditCard", "34123456789012345\n", "34123456789012345\n"),
    ("VisaCreditCard", "34123456789012345\nmore", "34123456789012345\nmore"),
    // The Luhn check fails.
    ("TroyCreditCard", "9792020000300001", "9792020000300001"),
    // The checksum fails.
    ("Iban", "GB00TEST00000000000000", "GB00TEST00000000000000"),
    // No authorization header, and nothing like a credential.
    ("AuthorizationBasic", "basic basic x", "basic basic x"),
    ("AuthorizationBearer", "bearer bearer abc", "bearer bearer abc"),
    // PHP takes any 40 characters that start with a 6, also of a Git commit.
    ("GoogleCaptcha", "6abcdefghijklmnopqrstuvwxyz0123456789ABC\n", "6abcdefghijklmnopqrstuvwxyz0123456789ABC\n"),
    // A UUID without the word heroku.
    ("HerokuApiKey", "82D1FB27-CB69-BB42-daDf-B6EbFf0f7Bef", "82D1FB27-CB69-BB42-daDf-B6EbFf0f7Bef"),
    // Twilio identifiers are 32 hex digits.
    ("TwilioAccountSid", "ACTdJJSNGdZ5aqJL4V6KGlfYQe7w-9TV5O", "ACTdJJSNGdZ5aqJL4V6KGlfYQe7w-9TV5O"),
    ("TwilioAppSid", "APrNR8EQ0O8QYoWu2RuIS0X1S1ngjNI7s9", "APrNR8EQ0O8QYoWu2RuIS0X1S1ngjNI7s9"),
];

#[test]
fn every_builtin_matches_laravel_scrubber_apart_from_listed_differences() {
    let f: Fixtures = serde_json::from_str(include_str!("fixtures/patterns.json")).unwrap();
    let mut failures = vec![];
    let mut differences = 0;
    for c in &f.cases {
        let sc = Scrubber::builder()
            .only([c.pattern.as_str()])
            .build()
            .unwrap();
        let got = sc.scrub(&c.input);
        let difference = DIFFERENCES
            .iter()
            .find(|(pattern, input, _)| *pattern == c.pattern && *input == c.input);
        differences += usize::from(difference.is_some());
        let want = difference.map_or(c.expected.as_str(), |(.., want)| want);
        if got != want {
            failures.push(format!(
                "{}: {:?} -> {:?}, want {:?}",
                c.pattern, c.input, got, want
            ));
        }
    }
    assert_eq!(differences, DIFFERENCES.len(), "a listed input is gone");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn there_are_49_builtins_with_unique_names() {
    let all = scrubber::patterns::all();
    assert_eq!(all.len(), 49);
    assert_eq!(
        all.iter().map(|p| p.name()).collect::<Vec<_>>(),
        scrubber::patterns::NAMES
    );
    assert_eq!(
        &scrubber::patterns::NAMES[35..],
        [
            "OpensshPrivateKey",
            "EncryptedPrivateKey",
            "DsaPrivateKey",
            "AwsSecretAccessKey",
            "DinersCreditCard",
            "GitlabToken",
            "HuggingFaceToken",
            "JcbCreditCard",
            "NpmToken",
            "PypiToken",
            "SecretField",
            "UnionPayCreditCard",
            "UrlCredentials",
            "VaultToken",
        ]
    );
}

#[test]
fn every_builtin_redacts_its_own_testable_string() {
    for p in scrubber::patterns::all() {
        let t = p.testable_string().unwrap().to_string();
        assert!(
            Scrubber::builder()
                .pattern(p.clone())
                .build()
                .unwrap()
                .test(&t)
                .matched,
            "{}",
            p.name()
        );
    }
}

#[test]
fn unknown_only_name_is_rejected() {
    match Scrubber::builder().only(["NoSuchPattern"]).build() {
        Err(BuildError::UnknownPattern(n)) => assert_eq!(n, "NoSuchPattern"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn only_still_honors_exclude() {
    let sc = Scrubber::builder()
        .only(["AwsAccessKey", "TroyCreditCard"])
        .exclude("TroyCreditCard")
        .build()
        .unwrap();
    assert_eq!(sc.scrub("9792000000001233"), "9792000000001233");
    assert_eq!(sc.scrub("AKIAB1VCNS1Q2EDZD6QZ"), "**redacted**");
}

#[test]
fn with_defaults_adds_every_builtin() {
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    assert_eq!(sc.scrub("AKIAB1VCNS1Q2EDZD6QZ"), "**redacted**");
}
