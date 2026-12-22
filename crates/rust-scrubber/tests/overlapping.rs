use scrubber::{RegexPattern, Scrubber, ScrubberBuilder};

fn s(b: ScrubberBuilder, input: &str) -> String {
    b.build().unwrap().scrub(input)
}
fn pat(name: &'static str, src: &'static str) -> RegexPattern {
    RegexPattern::new(name, src)
}

#[test]
fn a_shorter_secret_inside_a_longer_one_does_not_expose_the_rest() {
    assert_eq!(
        s(
            Scrubber::builder()
                .secret("svc_app")
                .secret("svc_app_S3cretTail"),
            "login svc_app_S3cretTail"
        ),
        "login **redacted**"
    );
}
#[test]
fn a_regex_match_inside_a_secret_does_not_expose_the_rest() {
    let b = Scrubber::builder()
        .pattern(pat(
            "EmailAddress",
            "[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,63}",
        ))
        .secret("ops@example.com:Hunter2Pass-9");
    assert_eq!(
        s(b, "cred ops@example.com:Hunter2Pass-9"),
        "cred **redacted**"
    );
}
#[test]
fn a_short_secret_inside_a_regex_match_does_not_expose_the_rest() {
    let b = Scrubber::builder().secret("2").pattern(pat(
        "VisaCreditCard",
        r"((4\d{3}))-?\s?\d{4}-?\s?\d{4}-?\s?\d{4}|3[4,7][\d\s-]{15}$",
    ));
    assert_eq!(s(b, "card 4242424242424242"), "card **redacted**");
}
#[test]
fn a_secret_and_a_masked_pattern_keep_separate_replacements() {
    let b = Scrubber::builder()
        .pattern(pat("masked", r"mask-me-\d+").replacement("[MASKED]"))
        .secret("token-1234");
    assert_eq!(
        s(b, "mask-me-42 and token-1234"),
        "[MASKED] and **redacted**"
    );
}
#[test]
fn adjacent_literal_occurrences_keep_their_own_markers() {
    assert_eq!(
        s(Scrubber::builder().secret("abcd"), "abcdabcd"),
        "**redacted****redacted**"
    );
}
#[test]
fn a_custom_redaction_marker_is_used() {
    assert_eq!(
        s(
            Scrubber::builder().redaction("[X]").secret("abcd"),
            "1 abcd 2"
        ),
        "1 [X] 2"
    );
}
#[test]
fn the_same_secret_added_twice_is_one_hit() {
    let sc = Scrubber::builder()
        .secret("abcd")
        .secret("abcd")
        .secret("ABCD")
        .build()
        .unwrap();
    let r = sc.test("x abcd y");
    assert_eq!(r.scrubbed, "x **redacted** y");
    assert_eq!(r.patterns["Secret"], 1);
    assert_eq!(sc.validate().len(), 1);
}
#[test]
fn a_secret_equal_to_an_env_value_keeps_the_first_hit_name() {
    let sc = Scrubber::builder()
        .secret("Hunter2!")
        .env_values(
            &scrubber::EnvLoader::default(),
            [("DB_PASSWORD".to_owned(), "Hunter2!".to_owned())],
        )
        .build()
        .unwrap();
    let r = sc.test("pw=Hunter2!");
    assert_eq!(r.patterns.len(), 1);
    assert_eq!(r.patterns["Secret"], 1);
}
#[test]
fn overlapping_different_secrets_merge_into_one_redaction_with_a_hit_each() {
    let r = Scrubber::builder()
        .secret("abcd")
        .secret("cdef")
        .build()
        .unwrap()
        .test("x abcdef y");
    assert_eq!(r.scrubbed, "x **redacted** y");
    assert_eq!(r.patterns["Secret"], 2);
}
