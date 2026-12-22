//! Pattern validation: check each pattern against its own testable string.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use regex::Regex;

use crate::report::safe_name;
use crate::scrubber::{Scrubber, Snap, discard};

/// Outcome of checking one pattern or secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The sample matched or a literal was registered.
    Pass,
    /// The sample matched and the literal replacement contains a backreference.
    Warn,
    /// The sample is missing or has no nonempty match.
    Fail,
    /// The check could not run, for example because a guard panicked.
    Error,
}

/// One line of a validation report. Never contains matched text, secret bytes
/// or regex source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationRow {
    /// The pattern label or a numbered literal.
    pub label: String,
    /// The outcome of this check.
    pub status: Status,
    /// A diagnostic suitable for displaying alongside the status.
    pub message: String,
}

/// True when every row is `Pass` or `Warn`, or there are no rows.
pub fn all_passed(rows: &[ValidationRow]) -> bool {
    rows.iter()
        .all(|r| matches!(r.status, Status::Pass | Status::Warn))
}

fn backreference() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$\d|\\\d|\$\{\d+\}").expect("static regex is valid"))
}

fn row(label: String, status: Status, message: &str) -> ValidationRow {
    ValidationRow {
        label,
        status,
        message: message.to_owned(),
    }
}

impl Scrubber {
    /// Check every pattern against its testable string, then list the secrets.
    /// Rows follow builder order; secrets are labelled `secret #N`. A panicking
    /// guard yields an `Error` row instead of unwinding. While secrets are
    /// loading, or after they failed to load, the secrets listed are the
    /// builder and environment ones, and a last `Error` row labelled `secrets`
    /// says `not loaded`.
    #[must_use]
    pub fn validate(&self) -> Vec<ValidationRow> {
        let snap = self.snapshot();
        let inner = self.inner();
        let secrets = match &snap {
            Snap::Ready(compiled) => compiled.literals.len(),
            Snap::Loading | Snap::Failed(_) => inner.static_secrets,
        };
        let mut rows = Vec::with_capacity(inner.patterns.len() + secrets + 1);
        for p in inner.patterns.iter() {
            let label = safe_name(p.pattern.name());
            let Some(testable) = p.pattern.testable_string() else {
                rows.push(row(label, Status::Fail, "No testable string"));
                continue;
            };
            let mut matched = false;
            let ran = catch_unwind(AssertUnwindSafe(|| {
                p.for_each_match(testable.as_bytes(), &mut |_| matched = true)
            }));
            if let Err(payload) = ran {
                discard(payload);
                rows.push(row(
                    label,
                    Status::Error,
                    "Pattern could not be checked (guard panicked)",
                ));
                continue;
            }
            let has_backref = p
                .pattern
                .replacement_value()
                .is_some_and(|r| backreference().is_match(r));
            rows.push(if !matched {
                row(label, Status::Fail, "No match in the testable string")
            } else if has_backref {
                row(
                    label,
                    Status::Warn,
                    "Replacement contains a backreference; it is inserted literally",
                )
            } else {
                row(label, Status::Pass, "Matched its testable string")
            });
        }
        for n in 1..=secrets {
            rows.push(row(format!("secret #{n}"), Status::Pass, "Literal secret"));
        }
        if !matches!(snap, Snap::Ready(_)) {
            rows.push(row("secrets".into(), Status::Error, "not loaded"));
        }
        rows
    }
}
