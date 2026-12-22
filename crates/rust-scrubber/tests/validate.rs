use std::sync::Arc;

use scrubber::{RegexPattern, Scrubber, Status, ValidationRow, all_passed};

fn row(sc: &Scrubber, i: usize) -> (Status, String) {
    let r = &sc.validate()[i];
    (r.status, r.message.clone())
}
fn r(status: Status) -> ValidationRow {
    ValidationRow {
        label: "x".into(),
        status,
        message: String::new(),
    }
}

#[test]
fn defaults_all_pass() {
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    assert!(sc.validate().iter().all(|r| r.status == Status::Pass));
}
#[test]
fn no_match_in_the_testable_string_fails() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("T", "zzz").testable("abc"))
        .build()
        .unwrap();
    assert_eq!(row(&sc, 0).0, Status::Fail);
}
#[test]
fn an_empty_only_pattern_fails() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("T", "x*").testable("abc"))
        .build()
        .unwrap();
    assert_eq!(row(&sc, 0).0, Status::Fail);
}
#[test]
fn a_backreference_in_the_replacement_warns() {
    for rep in ["$1", "\\1", "${1}"] {
        let sc = Scrubber::builder()
            .pattern(
                RegexPattern::new("T", "abc")
                    .testable("abc")
                    .replacement(rep),
            )
            .build()
            .unwrap();
        assert_eq!(row(&sc, 0).0, Status::Warn, "{rep}");
    }
}
#[test]
fn a_failing_backreference_pattern_is_fail() {
    let sc = Scrubber::builder()
        .pattern(
            RegexPattern::new("T", "zzz")
                .testable("abc")
                .replacement("$1"),
        )
        .build()
        .unwrap();
    assert_eq!(row(&sc, 0).0, Status::Fail);
}
#[test]
fn a_missing_testable_string_fails() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("T", "abc"))
        .build()
        .unwrap();
    assert_eq!(
        row(&sc, 0),
        (Status::Fail, "No testable string".to_string())
    );
}
#[test]
fn a_panicking_guard_is_an_error() {
    let sc = Scrubber::builder()
        .pattern(
            RegexPattern::new("T", "abc")
                .testable("abc")
                .guard(Arc::new(|_, _| panic!())),
        )
        .build()
        .unwrap();
    assert_eq!(
        row(&sc, 0),
        (
            Status::Error,
            "Pattern could not be checked (guard panicked)".to_string()
        )
    );
}
#[test]
fn a_guard_rejecting_every_candidate_fails() {
    let sc = Scrubber::builder()
        .pattern(
            RegexPattern::new("T", "abc")
                .testable("abc")
                .guard(Arc::new(|_, _| false)),
        )
        .build()
        .unwrap();
    assert_eq!(row(&sc, 0).0, Status::Fail);
}
#[test]
fn secrets_are_labelled_by_position_and_pass() {
    let rows = Scrubber::builder()
        .secret("abc")
        .build()
        .unwrap()
        .validate();
    assert_eq!(
        (rows[0].label.as_str(), rows[0].status),
        ("secret #1", Status::Pass)
    );
}
#[test]
fn secrets_follow_patterns_skip_empty_and_never_reveal_the_value() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("T", "abc").testable("abc"))
        .secret("")
        .secret("hunter2")
        .secret("other")
        .build()
        .unwrap();
    let rows = sc.validate();
    let labels: Vec<&str> = rows.iter().map(|r| r.label.as_str()).collect();
    assert_eq!(labels, ["T", "secret #1", "secret #2"]);
    assert!(rows.iter().all(|r| !r.message.contains("hunter2")));
}
#[test]
fn exit_rule() {
    assert!(all_passed(&[]));
}
#[test]
fn all_passed_is_false_for_fail_or_error_and_true_for_pass_and_warn() {
    assert!(all_passed(&[r(Status::Pass), r(Status::Warn)]));
    assert!(!all_passed(&[r(Status::Pass), r(Status::Fail)]));
    assert!(!all_passed(&[r(Status::Warn), r(Status::Error)]));
}
