use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use scrubber::{Context, RegexPattern, Scrubber, Stats, StatsSnapshot};

#[test]
fn stats_count_hits_per_pattern_and_a_self_overlapping_run_once() {
    let stats = Stats::new();
    let st = stats.clone();
    let sc = Scrubber::builder()
        .secret("abcabc")
        .on_hit(move |h| st.record(h))
        .build()
        .unwrap();
    let _ = sc.scrub("abcabcabc and abcabc");
    assert_eq!(
        stats.snapshot(),
        StatsSnapshot {
            total_scrubs: 2,
            patterns_matched: [("Secret".into(), 2)].into()
        }
    );
    stats.reset();
    assert_eq!(stats.snapshot(), StatsSnapshot::default());
}
#[test]
fn test_reports_without_calling_observers() {
    let called = Arc::new(AtomicBool::new(false));
    let c = called.clone();
    let sc = Scrubber::builder()
        .secret("abcabc")
        .on_hit(move |_| c.store(true, SeqCst))
        .build()
        .unwrap();
    let r = sc.test("abcabcabc and abcabc");
    assert_eq!(
        (r.matched, r.patterns, r.scrubbed.as_str()),
        (
            true,
            [("Secret".to_string(), 2)].into(),
            "**redacted** and **redacted**"
        )
    );
    assert!(!called.load(SeqCst));
}
#[test]
fn test_fails_closed_as_matched() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Boom", "a").guard(Arc::new(|_, _| panic!())))
        .on_failure(|_| {})
        .build()
        .unwrap();
    let r = sc.test("a");
    assert_eq!(
        (r.matched, r.patterns.is_empty(), r.scrubbed.as_str()),
        (true, true, "**redacted**")
    );
}
#[test]
fn a_panicking_observer_does_not_undo_redaction() {
    let sc = Scrubber::builder()
        .secret("abcd")
        .on_hit(|_| panic!("listener bug"))
        .build()
        .unwrap();
    assert_eq!(sc.scrub("x abcd"), "x **redacted**");
}
#[test]
fn hits_carry_the_context() {
    let seen = Arc::new(Mutex::new(vec![]));
    let s2 = seen.clone();
    let sc = Scrubber::builder()
        .secret("abcd")
        .on_hit(move |h| s2.lock().unwrap().push(h.context.as_str().to_string()))
        .build()
        .unwrap();
    let _ = sc.scrub("abcd");
    let _ = sc.scrub_in("abcd", &Context::Log);
    let _ = sc.scrub_in("abcd", &Context::Custom("queue".into()));
    assert_eq!(*seen.lock().unwrap(), ["manual", "log", "queue"]);
}
#[test]
fn a_failing_value_records_no_stats() {
    let stats = Stats::new();
    let st = stats.clone();
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Boom", "a").guard(Arc::new(|_, _| panic!())))
        .secret("zz")
        .on_hit(move |h| st.record(h))
        .on_failure(|_| {})
        .build()
        .unwrap();
    let _ = sc.scrub("zz a");
    assert_eq!(stats.snapshot(), StatsSnapshot::default());
}
#[test]
fn every_observer_runs_once_per_hit_name() {
    let log = Arc::new(Mutex::new(vec![]));
    let (a, b) = (log.clone(), log.clone());
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Digits", r"\d+"))
        .secret("abc")
        .on_hit(move |h| {
            a.lock()
                .unwrap()
                .push(format!("a:{}:{}", h.pattern_name, h.hit_count))
        })
        .on_hit(move |h| {
            b.lock()
                .unwrap()
                .push(format!("b:{}:{}", h.pattern_name, h.hit_count))
        })
        .build()
        .unwrap();
    let _ = sc.scrub("1 22 abc nothing");
    assert_eq!(
        *log.lock().unwrap(),
        ["a:Digits:2", "b:Digits:2", "a:Secret:1", "b:Secret:1"]
    );
}
#[test]
fn repeated_failures_are_reported_once_per_interval() {
    let n = Arc::new(Mutex::new(0));
    let n2 = n.clone();
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Boom", "a").guard(Arc::new(|_, _| panic!())))
        .on_failure(move |_| *n2.lock().unwrap() += 1)
        .build()
        .unwrap();
    for _ in 0..3 {
        assert_eq!(sc.scrub("a"), "**redacted**");
        let _ = sc.test("a");
    }
    assert_eq!(*n.lock().unwrap(), 1);
}

/// A panic payload that counts how often it is dropped.
struct Counted(Arc<AtomicUsize>);
impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_add(1, SeqCst);
    }
}

#[test]
fn caught_panic_payloads_are_dropped_not_leaked() {
    let drops = Arc::new(AtomicUsize::new(0));
    let (d1, d2, d3) = (drops.clone(), drops.clone(), drops.clone());
    let boom = RegexPattern::new("Boom", "a")
        .testable("a")
        .guard(Arc::new(move |_, _| {
            std::panic::panic_any(Counted(d1.clone()))
        }));
    let failing = Scrubber::builder()
        .pattern(boom)
        .on_failure(move |_| std::panic::panic_any(Counted(d2.clone())))
        .build()
        .unwrap();
    // The guard's payload, then the reporter's.
    assert_eq!(failing.scrub("a"), "**redacted**");
    assert_eq!(drops.load(SeqCst), 2);
    let _ = failing.validate();
    assert_eq!(drops.load(SeqCst), 3);

    let observed = Scrubber::builder()
        .secret("abcd")
        .on_hit(move |_| std::panic::panic_any(Counted(d3.clone())))
        .build()
        .unwrap();
    assert_eq!(observed.scrub("abcd"), "**redacted**");
    assert_eq!(drops.load(SeqCst), 4);
}

#[test]
fn scrub_bytes_in_reports_the_given_context() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |h| s.lock().unwrap().push(h.context.clone()))
        .build()
        .unwrap();
    assert_eq!(
        sc.scrub_bytes_in(b"pw hunter2 \xff", &Context::Log),
        b"pw **redacted** \xff".to_vec()
    );
    assert_eq!(*seen.lock().unwrap(), [Context::Log]);
}
