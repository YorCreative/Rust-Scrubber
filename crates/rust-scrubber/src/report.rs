//! Scrub contexts, failure reports and safe pattern labels.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Where a value being scrubbed came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Context {
    /// A log record.
    Log,
    /// A direct call to the scrubber.
    Manual,
    /// Any other source, named by the caller.
    Custom(String),
}

impl Context {
    /// `"log"`, `"manual"`, or the custom name.
    pub fn as_str(&self) -> &str {
        match self {
            Context::Log => "log",
            Context::Manual => "manual",
            Context::Custom(name) => name,
        }
    }
}

/// A pattern failed while scrubbing a value, so the whole value was replaced
/// with the redaction marker. Never carries any part of the value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FailureReport {
    /// The failing pattern's name (made safe to print), or `secret #N`.
    pub label: String,
    /// What went wrong.
    pub reason: String,
}

impl fmt::Display for FailureReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Pattern \"{}\" failed ({}); the affected value was replaced with the redaction marker.",
            self.label, self.reason
        )
    }
}

/// One pattern's matches in one value, handed to hit observers.
#[derive(Debug, Clone, Copy)]
pub struct Hit<'a> {
    /// The pattern's name, or `Secret` / `EnvValue` for literal secrets.
    pub pattern_name: &'a str,
    /// How many matches the pattern had in the value. Never zero.
    pub hit_count: usize,
    /// Where the value came from.
    pub context: &'a Context,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lets each failure key through at most once per interval.
pub(crate) struct FailureLimiter {
    interval: Duration,
    last: Mutex<HashMap<String, Instant>>,
}

impl FailureLimiter {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: Mutex::new(HashMap::new()),
        }
    }

    /// True (and the key is stamped) unless `key` was let through less than one
    /// interval before `now`.
    pub(crate) fn should_report(&self, key: &str, now: Instant) -> bool {
        let mut last = lock(&self.last);
        match last.get(key) {
            Some(&at) if now.saturating_duration_since(at) < self.interval => false,
            _ => {
                last.insert(key.to_owned(), now);
                true
            }
        }
    }
}

/// Collects hit counts. Clones share their counts, so one `Stats` can be fed
/// from an [`on_hit`](crate::ScrubberBuilder::on_hit) observer and read elsewhere.
#[derive(Clone, Default)]
pub struct Stats {
    inner: Arc<Mutex<StatsSnapshot>>,
}

impl fmt::Debug for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Stats").field(&self.snapshot()).finish()
    }
}

impl Stats {
    /// Start a collector with no recorded matches.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the hit's count to the total and to its pattern.
    pub fn record(&self, hit: &Hit<'_>) {
        let mut s = lock(&self.inner);
        s.total_scrubs += hit.hit_count;
        *s.patterns_matched
            .entry(hit.pattern_name.to_owned())
            .or_insert(0) += hit.hit_count;
    }

    /// Copy the current totals without clearing them.
    pub fn snapshot(&self) -> StatsSnapshot {
        lock(&self.inner).clone()
    }

    /// Clear the counts for this collector and all its clones.
    pub fn reset(&self) {
        *lock(&self.inner) = StatsSnapshot::default();
    }
}

/// A copy of the counts in a [`Stats`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// Matches recorded, over all patterns.
    pub total_scrubs: usize,
    /// Matches recorded per pattern name.
    pub patterns_matched: BTreeMap<String, usize>,
}

/// The outcome of [`Scrubber::test`](crate::Scrubber::test).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestResult {
    /// Whether anything was redacted (also true when a failure replaced the value).
    pub matched: bool,
    /// Matches per pattern name. Empty when a failure replaced the value.
    pub patterns: BTreeMap<String, usize>,
    /// The scrubbed value.
    pub scrubbed: String,
}

const MAX_NAME_CHARS: usize = 100;

/// Make a pattern name safe to print: control, format and private-use
/// characters become `?`, and a name over 100 characters is cut to 97 plus `...`.
pub(crate) fn safe_name(s: &str) -> String {
    let cleaned: Vec<char> = s
        .chars()
        .map(|c| if is_unsafe(c) { '?' } else { c })
        .collect();
    if cleaned.len() > MAX_NAME_CHARS {
        let mut out: String = cleaned[..MAX_NAME_CHARS - 3].iter().collect();
        out.push_str("...");
        out
    } else {
        cleaned.into_iter().collect()
    }
}

/// PHP's `\p{C}` minus unassigned code points: controls, format characters
/// and private use.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0x00AD
                | 0x0600..=0x0605
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x08E2
                | 0x180E
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0001
                | 0xE0020..=0xE007F
                | 0xE000..=0xF8FF
                | 0xF0000..=0xFFFFD
                | 0x100000..=0x10FFFD
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_reported_once_per_interval_per_key() {
        let l = FailureLimiter::new(Duration::from_secs(3600));
        let t0 = Instant::now();
        assert!(l.should_report("pattern:A", t0));
        assert!(!l.should_report("pattern:A", t0 + Duration::from_secs(3599)));
        assert!(l.should_report("pattern:B", t0));
        assert!(l.should_report("pattern:A", t0 + Duration::from_secs(3600)));
    }

    #[test]
    fn context_names() {
        assert_eq!(Context::Log.as_str(), "log");
        assert_eq!(Context::Manual.as_str(), "manual");
        assert_eq!(Context::Custom("queue".into()).as_str(), "queue");
    }

    #[test]
    fn report_display() {
        let r = FailureReport {
            label: "X".into(),
            reason: "guard panicked".into(),
        };
        assert_eq!(
            r.to_string(),
            r#"Pattern "X" failed (guard panicked); the affected value was replaced with the redaction marker."#
        );
    }

    #[test]
    fn length_is_counted_in_characters() {
        let name = "é".repeat(101);
        assert_eq!(safe_name(&name), format!("{}...", "é".repeat(97)));
    }

    #[test]
    fn controls_are_replaced() {
        assert_eq!(safe_name("a\nb\u{7f}c\u{85}"), "a?b?c?");
    }
}
