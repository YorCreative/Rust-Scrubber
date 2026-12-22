use scrubber::Scrubber;

fn sc(secret: &str) -> Scrubber {
    Scrubber::builder().secret(secret).build().unwrap()
}

#[test]
fn the_debug_escaped_form_is_redacted() {
    assert_eq!(
        sc("pa\"ss\\x").scrub(r#"pw="pa\"ss\\x""#),
        r#"pw="**redacted**""#
    );
}

#[test]
fn the_json_escaped_form_is_redacted() {
    assert_eq!(
        sc("a\"b\nc").scrub(r#"{"pw":"a\"b\nc"}"#),
        r#"{"pw":"**redacted**"}"#
    );
}

#[test]
fn a_formatter_can_escape_a_debug_value_again() {
    for secret in [
        "demo\"literal-42",
        "demo\\literal-42",
        "a\n\u{1}b\u{8}c",
        "\nalpha",
        "\"alpha",
        "\\alpha",
    ] {
        let scrubber = sc(secret);
        for inner in [
            format!("{secret:?}"),
            serde_json::to_string(secret).unwrap(),
        ] {
            let value = format!("Details {{ note: {inner} }}");
            let expected = r#"Details { note: "**redacted**" }"#;
            for (logged, want) in [
                (format!("detail={value:?}"), format!("detail={expected:?}")),
                (
                    serde_json::to_string(&value).unwrap(),
                    serde_json::to_string(expected).unwrap(),
                ),
            ] {
                let result = scrubber.test(&logged);
                assert_eq!(result.scrubbed, want);
                assert_eq!(result.patterns.get("Secret"), Some(&1));
            }
        }
    }
}

#[test]
fn escaped_variants_count_once_each_without_joining_neighbors() {
    let scrubber = sc("\nalpha");
    let result = scrubber.test(concat!("\nalpha", r"\nalpha", r"\\nalpha"));
    assert_eq!(result.scrubbed, "**redacted**".repeat(3));
    assert_eq!(result.patterns["Secret"], 3);

    // Overlapping shorter forms must not exhaust the match budget.
    let result = scrubber.test(&r"\\nalpha ".repeat(5_001));
    assert_eq!(result.scrubbed, "**redacted** ".repeat(5_001));
    assert_eq!(result.patterns["Secret"], 5_001);
}

#[test]
fn the_original_form_still_counts_once() {
    let r = sc("pa\"ss").test("pa\"ss and pa\\\"ss");
    assert_eq!(r.scrubbed, "**redacted** and **redacted**");
    assert_eq!(r.patterns.get("Secret"), Some(&2));
}

#[test]
fn a_secret_without_escapable_characters_adds_no_variant() {
    let s = sc("plainsecret");
    assert_eq!(s.validate().len(), 1);
    let r = s.test("plainsecret x plainsecret");
    assert_eq!(r.patterns.get("Secret"), Some(&2));
}

#[test]
fn validation_still_lists_one_row_per_secret() {
    assert_eq!(
        Scrubber::builder()
            .secret("pa\"ss")
            .build()
            .unwrap()
            .validate()
            .len(),
        1
    );
}

#[test]
fn control_characters_use_the_json_forms() {
    let s = sc("a\u{8}b\u{c}c\u{1}d\te\rf");
    assert_eq!(s.scrub(r#"x a\bb\fc\u0001d\te\rf y"#), "x **redacted** y");
}

#[test]
fn non_utf8_secrets_get_no_variants() {
    let s = Scrubber::builder().secret(b"a\xff\"b").build().unwrap();
    assert_eq!(s.validate().len(), 1);
    assert_eq!(s.scrub("a\u{fffd}\"b"), "a\u{fffd}\"b");
}
