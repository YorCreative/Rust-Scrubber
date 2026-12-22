use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use scrubber::{BuildError, RegexPattern, Scrubber, ScrubberBuilder};

fn email() -> RegexPattern {
    RegexPattern::new("EmailAddress", "[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,63}")
}
fn emails(n: usize) -> String {
    (0..n)
        .map(|i| format!("u{i}@x.io"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Scrub `input` and return the one failure report it produced. The value must
/// come back as the redaction marker.
fn capture_report(builder: ScrubberBuilder, input: &str) -> String {
    let reports = Arc::new(Mutex::new(Vec::<String>::new()));
    let r = reports.clone();
    let sc = builder
        .on_failure(move |f| r.lock().unwrap().push(f.to_string()))
        .build()
        .unwrap();
    assert_eq!(sc.scrub(input), sc.redaction());
    let reports = reports.lock().unwrap();
    assert_eq!(reports.len(), 1, "expected exactly one report: {reports:?}");
    reports[0].clone()
}

fn safe_name_for_test(s: &str) -> String {
    Scrubber::builder()
        .pattern(RegexPattern::new(s.to_owned(), "abc"))
        .build()
        .unwrap()
        .validate()[0]
        .label
        .clone()
}

#[test]
fn exactly_the_budget_is_redacted_match_by_match() {
    let out = Scrubber::builder()
        .pattern(email())
        .build()
        .unwrap()
        .scrub(&emails(10_000));
    assert_eq!(out, vec!["**redacted**"; 10_000].join(" "));
}
#[test]
fn one_match_over_the_budget_fails_closed_and_is_reported() {
    let reports = Arc::new(Mutex::new(vec![]));
    let r = reports.clone();
    let sc = Scrubber::builder()
        .pattern(email())
        .on_failure(move |f| r.lock().unwrap().push(f.to_string()))
        .build()
        .unwrap();
    assert_eq!(sc.scrub(&emails(10_001)), "**redacted**");
    assert_eq!(
        *reports.lock().unwrap(),
        vec![
            r#"Pattern "EmailAddress" failed (more than 10000 matches in one value); the affected value was replaced with the redaction marker."#
        ]
    );
}
#[test]
fn literal_matches_share_the_budget_and_the_largest_contributor_is_named() {
    // 6,000 email hits + 5,000 secret runs: the secret pushes the total over, the email is named
    let input = format!("{} {}", emails(6_000), vec!["zz9"; 5_000].join(" "));
    let label = capture_report(Scrubber::builder().pattern(email()).secret("zz9"), &input);
    assert!(label.starts_with(r#"Pattern "EmailAddress""#));
}
#[test]
fn the_budget_report_names_a_secret_by_position() {
    let label = capture_report(
        Scrubber::builder().secret("a1").secret("b2"),
        &vec!["b2"; 10_001].join(" "),
    );
    assert!(label.starts_with(r#"Pattern "secret #2""#));
}
#[test]
fn a_budget_tie_names_the_first_pattern_in_scan_order() {
    // 5,001 email hits, then 5,001 runs of the secret: equal counts, the email comes first
    let input = format!("{} {}", emails(5_001), vec!["zz9"; 5_001].join(" "));
    let label = capture_report(Scrubber::builder().secret("zz9").pattern(email()), &input);
    assert!(label.starts_with(r#"Pattern "EmailAddress""#));
}
#[test]
fn secrets_after_the_one_that_crosses_the_budget_are_not_counted() {
    // secret #1 crosses the budget with 10,001 runs; secret #2 would have more, but
    // scanning stops at the pattern that crossed, so #1 is named
    let input = format!(
        "{} {}",
        vec!["a1"; 10_001].join(" "),
        vec!["b2"; 20_000].join(" ")
    );
    let label = capture_report(Scrubber::builder().secret("a1").secret("b2"), &input);
    assert!(label.starts_with(r#"Pattern "secret #1""#));
}
#[test]
fn a_self_overlapping_literal_run_counts_once_against_the_budget() {
    let out = Scrubber::builder()
        .secret("aa")
        .build()
        .unwrap()
        .scrub(&vec!["aaaaaaa"; 10_000].join(" "));
    assert_eq!(out, vec!["**redacted**"; 10_000].join(" "));
}
#[test]
fn empty_matches_do_not_count_against_the_budget() {
    let out = Scrubber::builder()
        .pattern(RegexPattern::new("opt", "x*"))
        .build()
        .unwrap()
        .scrub(&"a".repeat(20_000));
    assert_eq!(out, "a".repeat(20_000));
}
#[test]
fn a_panicking_guard_fails_closed_and_does_not_unwind() {
    let p = RegexPattern::new("Boom", "abc").guard(Arc::new(|_, _| panic!("guard bug")));
    let label = capture_report(Scrubber::builder().pattern(p), "x abc y");
    assert_eq!(
        label,
        r#"Pattern "Boom" failed (guard panicked); the affected value was replaced with the redaction marker."#
    );
}
#[test]
fn an_invalid_pattern_is_rejected_at_build() {
    assert!(matches!(
        Scrubber::builder()
            .pattern(RegexPattern::new("Bad", "("))
            .build(),
        Err(BuildError::InvalidPattern { .. })
    ));
}
#[test]
fn a_redact_group_that_does_not_exist_is_rejected_at_build() {
    let err = Scrubber::builder()
        .pattern(RegexPattern::new("NoGroup", "ab(c)").redact_group(2))
        .build()
        .unwrap_err();
    match err {
        BuildError::InvalidPattern { label, message } => {
            assert_eq!(label, "NoGroup");
            assert_eq!(message, "redact group 2 does not exist");
        }
        other => panic!("unexpected error: {other}"),
    }
    assert!(
        Scrubber::builder()
            .pattern(RegexPattern::new("LastGroup", "ab(c)").redact_group(1))
            .build()
            .is_ok()
    );
}
#[test]
fn a_duplicate_pattern_name_is_rejected_at_build() {
    assert!(
        matches!(Scrubber::builder().pattern(email()).pattern(email()).build(), Err(BuildError::DuplicateName(n)) if n == "EmailAddress")
    );
}
#[test]
fn excluded_patterns_are_not_loaded() {
    assert_eq!(
        Scrubber::builder()
            .pattern(email())
            .exclude("EmailAddress")
            .build()
            .unwrap()
            .scrub("a@b.io"),
        "a@b.io"
    );
}
#[test]
fn a_control_character_in_a_name_is_reported_as_a_question_mark() {
    let label = capture_report(
        Scrubber::builder().pattern(
            RegexPattern::new("Ev\u{1b}il\u{202e}", "abc").guard(Arc::new(|_, _| panic!())),
        ),
        "abc",
    );
    assert!(label.starts_with(r#"Pattern "Ev?il?""#));
}
#[test]
fn format_and_private_use_characters_are_replaced() {
    assert_eq!(
        safe_name_for_test("a\u{200b}b\u{feff}c\u{e000}d\u{e0041}e\u{10fffd}"),
        "a?b?c?d?e?"
    );
    assert_eq!(safe_name_for_test("Émail_名前"), "Émail_名前");
}
#[test]
fn a_long_name_is_cut_at_100_characters() {
    assert_eq!(
        safe_name_for_test(&"n".repeat(150)),
        format!("{}...", "n".repeat(97))
    );
    assert_eq!(safe_name_for_test(&"n".repeat(100)), "n".repeat(100));
}
#[test]
fn debug_output_never_contains_a_secret() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("N", "hunter2-source"))
        .secret("hunter2-secret")
        .build()
        .unwrap();
    let out = format!(
        "{sc:?} {:?} {:?}",
        Scrubber::builder()
            .pattern(RegexPattern::new("N", "hunter2-source"))
            .secret("hunter2-secret"),
        RegexPattern::new("N", "hunter2-source")
    );
    assert!(!out.contains("hunter2"), "{out}");
    assert!(out.contains("\"N\""), "{out}");
}
#[test]
fn a_report_label_never_contains_the_failing_value() {
    let p = RegexPattern::new("Boom", "abc").guard(Arc::new(|_, _| panic!("guard bug")));
    let label = capture_report(Scrubber::builder().pattern(p), "abc hunter2");
    assert!(!label.contains("hunter2") && !label.contains("guard bug"));
}
#[test]
fn a_repeated_failure_is_reported_once() {
    let reports = Arc::new(Mutex::new(0));
    let r = reports.clone();
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Boom", "abc").guard(Arc::new(|_, _| panic!())))
        .on_failure(move |_| *r.lock().unwrap() += 1)
        .build()
        .unwrap();
    let _ = sc.scrub("abc");
    let _ = sc.scrub_bytes(b"abc");
    assert_eq!(*reports.lock().unwrap(), 1);
}
#[test]
fn a_scrubber_is_clone_send_and_sync() {
    fn assert_traits<T: Clone + Send + Sync>() {}
    assert_traits::<Scrubber>();
}
fn half_euro() -> Scrubber {
    // matches the first two of the three bytes of "€" (E2 82 AC): ends mid-character
    Scrubber::builder()
        .pattern(RegexPattern::new("Byte", "\\xE2\\x82"))
        .build()
        .unwrap()
}
#[test]
fn a_match_ending_mid_character_is_widened_to_the_whole_character() {
    assert_eq!(half_euro().scrub("a€b"), "a**redacted**b");
    assert_eq!(
        half_euro().scrub_bytes("a€b".as_bytes()),
        b"a**redacted**\xACb".to_vec()
    );
}
#[test]
fn a_match_starting_mid_character_is_widened_to_the_whole_character() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Tail", "\\x82\\xAC"))
        .build()
        .unwrap();
    assert_eq!(sc.scrub("a€b€"), "a**redacted**b**redacted**");
}
proptest! {
    #[test] fn scrub_always_returns_valid_utf8(s in "[a€é ]{0,32}") {
        let out = half_euro().scrub(&s);
        prop_assert_eq!(out, s.replace('€', "**redacted**"));
    }
}
