use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::secrets::{
    Action, LoadContext, LoadPolicy, LoadSummary, NamedSecret, ProviderFailure, ProviderSession,
    SecretLoadError, SecretManager, SecretProvider, subject_entry, subject_secret,
};
use crate::{Scrubber, ScrubberBuilder};

const MARKER: &str = "**redacted**";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn named(name: &str, value: impl AsRef<[u8]>) -> NamedSecret {
    NamedSecret {
        name: name.into(),
        value: value.as_ref().to_vec().into(),
    }
}

fn strict() -> LoadPolicy {
    LoadPolicy {
        continue_on_failure: false,
        ..LoadPolicy::default()
    }
}

/// What the manager asked a stub for.
#[derive(Debug, Clone, Copy)]
enum Call<'a> {
    Begin,
    All,
    Key(&'a str),
}

type Script = dyn Fn(Call<'_>, &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure>
    + Send
    + Sync;
type Calls = Arc<Mutex<Vec<String>>>;

/// A provider whose every call runs `script`, and which logs each call.
struct Stub {
    key: String,
    keys: Vec<String>,
    script: Box<Script>,
    calls: Calls,
}

impl SecretProvider for Stub {
    fn key(&self) -> &str {
        &self.key
    }

    fn keys(&self) -> &[String] {
        &self.keys
    }

    fn begin(
        &self,
        cx: &mut LoadContext<'_>,
    ) -> Result<Box<dyn ProviderSession + '_>, ProviderFailure> {
        lock(&self.calls).push("begin".into());
        (self.script)(Call::Begin, cx)?;
        Ok(Box::new(Session(self)))
    }
}

struct Session<'a>(&'a Stub);

impl ProviderSession for Session<'_> {
    fn load_all(&mut self, cx: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        lock(&self.0.calls).push("all".into());
        (self.0.script)(Call::All, cx)
    }

    fn load_key(
        &mut self,
        key: &str,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ProviderFailure> {
        lock(&self.0.calls).push(format!("key:{key}"));
        (self.0.script)(Call::Key(key), cx)
    }
}

fn stub(
    key: &str,
    keys: &[&str],
    script: impl Fn(Call<'_>, &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure>
    + Send
    + Sync
    + 'static,
) -> (Stub, Calls) {
    let calls: Calls = Arc::default();
    let s = Stub {
        key: key.into(),
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        script: Box::new(script),
        calls: calls.clone(),
    };
    (s, calls)
}

/// A wildcard stub that loads `secrets` and fails nothing.
fn serving(key: &str, secrets: &[(&str, &str)]) -> Stub {
    let secrets: Vec<(String, String)> = secrets
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect();
    stub(key, &["*"], move |call, _| match call {
        Call::All => Ok(secrets.iter().map(|(n, v)| named(n, v)).collect()),
        _ => Ok(Vec::new()),
    })
    .0
}

fn manager(policy: LoadPolicy, providers: Vec<Stub>) -> SecretManager {
    providers
        .into_iter()
        .fold(SecretManager::new(policy), |m, p| m.provider(p))
}

fn build(policy: LoadPolicy, providers: Vec<Stub>) -> Scrubber {
    Scrubber::builder()
        .secret_manager(manager(policy, providers))
        .build()
        .unwrap()
}

type Reports = Arc<Mutex<Vec<(String, String)>>>;

fn build_with_reports(builder: ScrubberBuilder) -> (Scrubber, Reports) {
    let reports: Reports = Arc::default();
    let r = reports.clone();
    let sc = builder
        .on_failure(move |f| lock(&r).push((f.label.clone(), f.reason.clone())))
        .build()
        .unwrap();
    (sc, reports)
}

fn state(sc: &Scrubber) -> &'static str {
    sc.snapshot().name()
}

/// Run `f` on another thread and fail the test if it does not finish in time,
/// so a deadlock fails instead of hanging.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(value) => value,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("did not finish in time"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("panicked; see its message above"),
    }
}

#[test]
fn the_policy_defaults() {
    let p = LoadPolicy::default();
    assert!(p.continue_on_failure);
    assert_eq!(p.retry_after_secs, 30);
    assert_eq!(p.min_length, 0);
    assert_eq!(p.deadline, Duration::from_secs(300));
}

#[test]
fn without_a_manager_loading_is_refused() {
    let sc = Scrubber::builder().secret("plain-secret").build().unwrap();
    assert_eq!(sc.load_secrets(), Err(SecretLoadError::NoManager));
    assert_eq!(state(&sc), "ready");
    assert_eq!(sc.scrub("a plain-secret b"), "a **redacted** b");
}

#[test]
fn first_load_swaps_in_and_names_hits_secret() {
    let sc = build(
        LoadPolicy::default(),
        vec![serving("stub", &[("db", "s3cr3t-value-1")])],
    );
    // A manager-backed scrubber fails closed until its first load.
    assert_eq!(state(&sc), "loading");
    assert_eq!(sc.scrub("hello"), MARKER);

    let summary = sc.load_secrets().unwrap();
    assert_eq!(
        summary,
        LoadSummary {
            names: vec!["db".into()],
            warnings: vec![],
        }
    );
    assert_eq!(state(&sc), "ready");
    assert_eq!(sc.scrub("x s3cr3t-value-1 y"), "x **redacted** y");
    let t = sc.test("x s3cr3t-value-1 y");
    assert_eq!(t.patterns.get("Secret"), Some(&1));
    assert_eq!(t.patterns.len(), 1);
}

#[test]
fn wildcard_anywhere_selects_load_all() {
    for keys in [&["*"][..], &["a", "*"], &["*", "b"], &["a", "*", "b"]] {
        let (p, calls) = stub("stub", keys, |call, _| match call {
            Call::All => Ok(vec![named("all", "wildcard-value-1")]),
            _ => Ok(Vec::new()),
        });
        let sc = build(LoadPolicy::default(), vec![p]);
        let summary = sc.load_secrets().unwrap();
        assert_eq!(summary.names, vec!["all".to_owned()], "{keys:?}");
        assert_eq!(*lock(&calls), vec!["begin", "all"], "{keys:?}");
    }
}

#[test]
fn explicit_keys_in_order() {
    let (p, calls) = stub("stub", &["b", "a", "c"], |call, _| match call {
        Call::Key(k) => Ok(vec![named(k, format!("value-of-key-{k}"))]),
        _ => Ok(Vec::new()),
    });
    let sc = build(LoadPolicy::default(), vec![p]);
    let summary = sc.load_secrets().unwrap();
    assert_eq!(summary.names, vec!["b", "a", "c"]);
    assert_eq!(*lock(&calls), vec!["begin", "key:b", "key:a", "key:c"]);
    assert_eq!(
        sc.scrub("value-of-key-a value-of-key-c"),
        "**redacted** **redacted**"
    );
}

#[test]
fn duplicate_names_get_suffixes_across_providers() {
    let sc = build(
        LoadPolicy::default(),
        vec![
            serving("azure", &[("app.token", "azure-token-1a2b")]),
            serving("vault", &[("app.token", "vault-token-3c4d")]),
        ],
    );
    let summary = sc.load_secrets().unwrap();
    assert_eq!(summary.names, vec!["app.token", "app.token#2"]);
    assert_eq!(
        sc.scrub("azure-token-1a2b vault-token-3c4d"),
        "**redacted** **redacted**"
    );
}

#[test]
fn continue_mode_keeps_partial_results_and_warns() {
    let (failing, _) = stub("stub", &["*"], |call, _| match call {
        Call::All => Err(ProviderFailure::new("boom", Action::Load)),
        _ => Ok(Vec::new()),
    });
    // One key fails, its neighbours load.
    let (keyed, calls) = stub("kv", &["k1", "k2", "k3"], |call, _| match call {
        Call::Key("k2") => Err(ProviderFailure::new("HTTP 404", Action::Retrieve)),
        Call::Key(k) => Ok(vec![named(k, format!("kv-secret-{k}"))]),
        _ => Ok(Vec::new()),
    });
    let sc = build(
        LoadPolicy::default(),
        vec![
            failing,
            serving("good", &[("g", "good-secret-1a2b")]),
            keyed,
        ],
    );
    let summary = sc.load_secrets().unwrap();
    assert_eq!(summary.names, vec!["g", "k1", "k3"]);
    assert_eq!(
        summary.warnings,
        vec![
            "Scrubber: failed to load secrets from provider stub: boom",
            "Scrubber: failed to retrieve secret 'k2' from provider kv: HTTP 404",
        ]
    );
    assert_eq!(*lock(&calls), vec!["begin", "key:k1", "key:k2", "key:k3"]);
    assert_eq!(state(&sc), "ready");
    assert_eq!(
        sc.scrub("good-secret-1a2b kv-secret-k3"),
        "**redacted** **redacted**"
    );
}

#[test]
fn strict_mode_fails_closed_and_backs_off() {
    let fail = Arc::new(AtomicBool::new(true));
    let f = fail.clone();
    let (p, calls) = stub("stub", &["*"], move |call, _| match call {
        Call::All if f.load(SeqCst) => Err(ProviderFailure::new("boom", Action::Load)),
        Call::All => Ok(vec![named("db", "strict-secret-9999")]),
        _ => Ok(Vec::new()),
    });
    let (sc, reports) = build_with_reports(Scrubber::builder().secret_manager(manager(
        LoadPolicy {
            retry_after_secs: 1,
            ..strict()
        },
        vec![p],
    )));

    let diagnostic = "Scrubber: failed to load secrets from provider stub: boom";
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(diagnostic.into()))
    );
    assert_eq!(
        sc.load_secrets().unwrap_err().to_string(),
        "Scrubber: secrets failed to load 0s ago (failed to load secrets from provider stub: boom); the provider is retried after 1s"
    );
    assert!(matches!(
        sc.load_secrets(),
        Err(SecretLoadError::Backoff(_))
    ));
    // The provider is not called again inside the window.
    assert_eq!(lock(&calls).len(), 2);
    assert_eq!(state(&sc), "failed");
    assert_eq!(sc.scrub("hello"), MARKER);
    assert_eq!(
        lock(&reports).first(),
        Some(&("secrets".to_owned(), diagnostic.to_owned()))
    );

    // After the window it retries, and a success serves the set.
    thread::sleep(Duration::from_millis(1100));
    fail.store(false, SeqCst);
    sc.load_secrets().unwrap();
    assert_eq!(state(&sc), "ready");
    assert_eq!(sc.scrub("a strict-secret-9999"), "a **redacted**");

    // retry_after 0 never backs off.
    let calls2 = Arc::new(AtomicUsize::new(0));
    let c = calls2.clone();
    let (p, _) = stub("stub", &["*"], move |call, _| match call {
        Call::All => {
            c.fetch_add(1, SeqCst);
            Err(ProviderFailure::new("boom", Action::Load))
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(
        LoadPolicy {
            retry_after_secs: 0,
            ..strict()
        },
        vec![p],
    );
    for _ in 0..3 {
        assert_eq!(
            sc.load_secrets(),
            Err(SecretLoadError::Failed(diagnostic.into()))
        );
    }
    assert_eq!(calls2.load(SeqCst), 3);
}

#[test]
fn continue_mode_ignores_a_strict_backoff() {
    // The policy is fixed per manager, so continue mode simply never checks.
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let (p, _) = stub("stub", &["*"], move |call, _| match call {
        Call::All => {
            c.fetch_add(1, SeqCst);
            Err(ProviderFailure::new("boom", Action::Load))
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(LoadPolicy::default(), vec![p]);
    for _ in 0..3 {
        let s = sc.load_secrets().unwrap();
        assert_eq!(s.warnings.len(), 1);
    }
    assert_eq!(calls.load(SeqCst), 3);
}

#[test]
fn a_provider_ignoring_warn_errors_still_fails_strict() {
    let (p, _) = stub("stub", &["*"], |call, cx| match call {
        Call::All => {
            let failure = ProviderFailure::new("invalid secret metadata", Action::List)
                .subject(subject_entry(2));
            // A misbehaving provider drops the strict-mode error and goes on.
            let _ = cx.warn(failure);
            Ok(vec![named("kept", "would-be-kept-5b6a")])
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(strict(), vec![p]);
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(
            "Scrubber: failed to list entry 2 from provider stub: invalid secret metadata".into()
        ))
    );
    assert_eq!(state(&sc), "failed");
    assert_eq!(sc.scrub("would-be-kept-5b6a"), MARKER);
}

/// A strict-mode warning whose error the provider drops, as
/// `a_provider_ignoring_warn_errors_still_fails_strict` has it.
fn dropped_warning() -> ProviderFailure {
    ProviderFailure::new("invalid secret metadata", Action::List).subject(subject_entry(2))
}

const DROPPED_WARNING: &str =
    "Scrubber: failed to list entry 2 from provider stub: invalid secret metadata";

#[test]
fn the_first_strict_failure_wins_over_a_later_error() {
    let (p, _) = stub("stub", &["*"], |call, cx| match call {
        Call::All => {
            let _ = cx.warn(dropped_warning());
            Err(ProviderFailure::new("unexpected response", Action::Load))
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(strict(), vec![p]);
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(DROPPED_WARNING.into()))
    );
    assert_eq!(state(&sc), "failed");
}

#[test]
fn the_first_strict_failure_wins_over_the_deadline() {
    let (p, _) = stub("stub", &["*"], |call, cx| match call {
        Call::All => {
            let _ = cx.warn(dropped_warning());
            thread::sleep(Duration::from_millis(1_500));
            cx.check_deadline()?;
            Ok(vec![named("kept", "would-be-kept-7c1d")])
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(
        LoadPolicy {
            deadline: Duration::from_secs(1),
            ..strict()
        },
        vec![p],
    );
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(DROPPED_WARNING.into()))
    );
    assert_eq!(sc.scrub("would-be-kept-7c1d"), MARKER);
}

#[test]
fn strict_depth_failures_name_the_provider() {
    let (p, _) = stub("gitlab", &["*"], |call, cx| match call {
        Call::All => {
            let nested = format!("{}1{}", "[".repeat(11), "]".repeat(11));
            crate::secrets::extract_value("bundle", nested.as_bytes(), &mut |f| cx.warn(f))
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(strict(), vec![p]);
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(
            "Scrubber: secret 'bundle' from provider gitlab exceeds the maximum nesting depth of 10; deeper values were not loaded".into()
        ))
    );
}

#[test]
fn auth_failure_is_one_warning() {
    let (p, calls) = stub("vault", &["a", "b", "c"], |call, _| match call {
        Call::Begin => Err(ProviderFailure::new("authentication failed", Action::Load)),
        _ => Ok(vec![named("never", "never-loaded-47c9")]),
    });
    let sc = build(
        LoadPolicy::default(),
        vec![p, serving("good", &[("g", "good-secret-3c4d")])],
    );
    let summary = sc.load_secrets().unwrap();
    assert_eq!(
        summary.warnings,
        vec!["Scrubber: failed to load secrets from provider vault: authentication failed"]
    );
    assert_eq!(summary.names, vec!["g"]);
    assert_eq!(*lock(&calls), vec!["begin"]);
}

#[test]
fn trailing_newlines_are_not_part_of_a_loaded_value() {
    // A value written with `echo` or read from a file often ends in a
    // newline that the application strips before using it. The value is
    // matched, and measured, without it, so both forms are redacted.
    let (p, _) = stub("stub", &["*"], |call, _| match call {
        Call::All => Ok(vec![
            named("lf", b"newline-value-2a6d\n"),
            named("crlf", b"windows-value-8b1e\r\n"),
            named("many", b"many-value-3c9f\n\n\r\n"),
            named("inner", b"inner\nvalue-5d2a"),
            named("space", b"space-value-7e4b \n"),
            named("short", b"abc\n"),
            named("newlines", b"\n\r\n"),
        ]),
        _ => Ok(Vec::new()),
    });
    let sc = build(
        LoadPolicy {
            min_length: 4,
            ..LoadPolicy::default()
        },
        vec![p],
    );
    let summary = sc.load_secrets().unwrap();
    assert!(summary.warnings.is_empty());
    assert_eq!(summary.names, ["lf", "crlf", "many", "inner", "space"]);
    assert_eq!(
        sc.scrub("a newline-value-2a6d b windows-value-8b1e c many-value-3c9f d"),
        "a **redacted** b **redacted** c **redacted** d"
    );
    assert_eq!(
        sc.scrub("newline-value-2a6d\nnext line"),
        "**redacted**\nnext line"
    );
    // A newline inside the value is part of it.
    assert_eq!(sc.scrub("inner\nvalue-5d2a"), "**redacted**");
    assert_eq!(sc.scrub("inner value-5d2a"), "inner value-5d2a");
    // Only `\r` and `\n` are stripped: a trailing space stays in the value.
    assert_eq!(sc.scrub("space-value-7e4b."), "space-value-7e4b.");
    assert_eq!(sc.scrub("space-value-7e4b x"), "**redacted**x");
}

#[test]
fn min_length_and_blank_values_are_skipped_silently() {
    let values: Vec<(&str, Vec<u8>)> = vec![
        ("three", b"abc".to_vec()),
        ("zero", b"0".to_vec()),
        ("empty", b"".to_vec()),
        ("blank", b" \t\r\n".to_vec()),
        ("nul", vec![0; 5]),
        ("four", b"abcd".to_vec()),
        ("umlauts", "äöü".as_bytes().to_vec()),
        ("binary3", b"\xff\xfe\xfd".to_vec()),
        ("binary4", b"\xff\xfe\xfd\xfc".to_vec()),
        ("truncated", b"\xe4\xb8".repeat(3)),
    ];
    let load = |min_length: usize| {
        let values = values.clone();
        let (p, _) = stub("stub", &["*"], move |call, _| match call {
            Call::All => Ok(values.iter().map(|(n, v)| named(n, v)).collect()),
            _ => Ok(Vec::new()),
        });
        let sc = build(
            LoadPolicy {
                min_length,
                ..LoadPolicy::default()
            },
            vec![p],
        );
        let summary = sc.load_secrets().unwrap();
        assert!(summary.warnings.is_empty());
        (sc, summary.names)
    };

    let (sc, names) = load(0);
    assert_eq!(
        names,
        vec![
            "three",
            "zero",
            "four",
            "umlauts",
            "binary3",
            "binary4",
            "truncated"
        ]
    );
    assert_eq!(
        sc.scrub("abc 0 abcd"),
        "**redacted** **redacted** **redacted**"
    );

    let (sc, names) = load(4);
    assert_eq!(names, vec!["four", "binary4"]);
    assert_eq!(sc.scrub("abc 0 abcd"), "abc 0 **redacted**");

    let (_, names) = load(3);
    assert!(names.contains(&"truncated".to_owned()));
}

#[test]
fn held_warnings_are_scrubbed_with_the_loaded_set() {
    // A name in one provider's warning is a value another provider loads.
    let (warns, _) = stub("warns", &["*"], |call, cx| match call {
        Call::All => {
            cx.warn(
                ProviderFailure::new("unexpected response", Action::Retrieve)
                    .provider("warns")
                    .subject(subject_secret("leaky-name-value-7c8d")),
            )?;
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    });
    let sc = build(
        LoadPolicy::default(),
        vec![warns, serving("good", &[("n", "leaky-name-value-7c8d")])],
    );
    let summary = sc.load_secrets().unwrap();
    assert_eq!(
        summary.warnings,
        vec![
            "Scrubber: failed to retrieve secret '**redacted**' from provider warns: unexpected response"
        ]
    );
}

#[test]
fn held_warnings_of_a_failed_load_are_dropped() {
    // A strict failure returns only the diagnostic.
    let (p, _) = stub("stub", &["a", "b"], |call, _| match call {
        Call::Key("b") => Err(ProviderFailure::new("HTTP 500", Action::Retrieve)),
        _ => Ok(Vec::new()),
    });
    let sc = build(strict(), vec![p]);
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(
            "Scrubber: failed to retrieve secret 'b' from provider stub: HTTP 500".into()
        ))
    );
}

#[test]
fn scrubs_during_the_first_load_fail_closed() {
    // A regression that deadlocks on the barrier fails instead of hanging.
    within(30, || {
        let barrier = Arc::new(Barrier::new(2));
        let b = barrier.clone();
        let (p, _) = stub("stub", &["*"], move |call, _| match call {
            Call::All => {
                b.wait(); // loading has begun
                b.wait(); // the other thread has scrubbed
                Ok(vec![named("db", "first-load-secret-0d1e")])
            }
            _ => Ok(Vec::new()),
        });
        let (sc, reports) = build_with_reports(
            Scrubber::builder()
                .secret("builder-secret-8e2f")
                .secret_manager(manager(LoadPolicy::default(), vec![p])),
        );
        let loader = {
            let sc = sc.clone();
            thread::spawn(move || sc.load_secrets())
        };
        barrier.wait();
        assert_eq!(state(&sc), "loading");
        assert_eq!(sc.scrub("hello first-load-secret-0d1e"), MARKER);
        assert_eq!(sc.scrub("builder-secret-8e2f"), MARKER);
        assert_eq!(sc.scrub_bytes(b"anything"), MARKER.as_bytes());
        assert!(sc.test("x").matched);
        barrier.wait();
        loader.join().unwrap().unwrap();
        assert!(lock(&reports).is_empty(), "Loading reports nothing");
        assert_eq!(
            sc.scrub("hello first-load-secret-0d1e builder-secret-8e2f"),
            "hello **redacted** **redacted**"
        );
    });
}

#[test]
fn a_reload_keeps_serving_the_old_set() {
    // A regression that deadlocks on the barrier fails instead of hanging.
    within(30, || {
        let round = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(2));
        let (r, b) = (round.clone(), barrier.clone());
        let (p, _) = stub("stub", &["*"], move |call, _| match call {
            Call::All => {
                let n = r.fetch_add(1, SeqCst);
                if n > 0 {
                    b.wait();
                    b.wait();
                }
                Ok(vec![named("db", format!("round-{n}-secret-value"))])
            }
            _ => Ok(Vec::new()),
        });
        let sc = build(LoadPolicy::default(), vec![p]);
        sc.load_secrets().unwrap();
        assert_eq!(sc.scrub("a round-0-secret-value b"), "a **redacted** b");

        let loader = {
            let sc = sc.clone();
            thread::spawn(move || sc.load_secrets())
        };
        barrier.wait();
        // Mid-reload: the old, complete set, never the marker.
        for _ in 0..100 {
            assert_eq!(state(&sc), "ready");
            assert_eq!(sc.scrub("a round-0-secret-value b"), "a **redacted** b");
            assert_eq!(
                sc.scrub("a round-1-secret-value b"),
                "a round-1-secret-value b"
            );
        }
        barrier.wait();
        loader.join().unwrap().unwrap();
        assert_eq!(sc.scrub("a round-1-secret-value b"), "a **redacted** b");
        assert_eq!(
            sc.scrub("a round-0-secret-value b"),
            "a round-0-secret-value b"
        );
    });
}

#[test]
fn a_provider_that_scrubs_during_load_does_not_deadlock() {
    let handle: Arc<OnceLock<Scrubber>> = Arc::new(OnceLock::new());
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (h, s) = (handle.clone(), seen.clone());
    let (p, _) = stub("stub", &["*"], move |call, _| {
        if let Some(sc) = h.get() {
            // As an HTTP client logging through the scrubber would.
            lock(&s).push(sc.scrub(&format!("{call:?} reentrant-secret-1a2b")));
            let _ = sc.scrub_bytes(b"bytes");
            let _ = sc.test("test");
            let _ = sc.validate();
        }
        match call {
            Call::All => Ok(vec![named("db", "reentrant-secret-1a2b")]),
            _ => Ok(Vec::new()),
        }
    });
    let sc = build(LoadPolicy::default(), vec![p]);
    handle.set(sc.clone()).unwrap();

    let first = {
        let sc = sc.clone();
        within(10, move || sc.load_secrets())
    };
    first.unwrap();
    // During the first load everything is the marker.
    assert_eq!(*lock(&seen), vec![MARKER, MARKER]);

    let again = {
        let sc = sc.clone();
        within(10, move || sc.load_secrets())
    };
    again.unwrap();
    // During a reload, the loaded set.
    assert_eq!(lock(&seen)[2..], ["Begin **redacted**", "All **redacted**"]);
}

#[test]
fn the_load_deadline_stops_a_slow_provider() {
    let slow = |policy: LoadPolicy| {
        let (p, _) = stub("slow", &["a", "b", "c", "d"], |call, cx| match call {
            Call::Key(k) => {
                thread::sleep(Duration::from_millis(600));
                cx.check_deadline()?;
                Ok(vec![named(k, format!("slow-secret-{k}"))])
            }
            _ => Ok(Vec::new()),
        });
        let (after, calls) = stub("after", &["*"], |_, _| Ok(Vec::new()));
        let sc = build(policy, vec![p, after]);
        let started = Instant::now();
        let result = sc.load_secrets();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            lock(&calls).is_empty(),
            "no provider runs past the deadline"
        );
        (sc, result)
    };
    // Key `a` ends at 600 ms, inside the deadline; key `b` at 1200 ms, past it.
    let policy = LoadPolicy {
        deadline: Duration::from_secs(1),
        ..LoadPolicy::default()
    };
    let diagnostic = "Scrubber: failed to load secrets from provider slow: load deadline exceeded";

    let (sc, result) = slow(policy.clone());
    let summary = result.unwrap();
    assert_eq!(summary.names, vec!["a"]);
    assert_eq!(summary.warnings, vec![diagnostic]);
    assert_eq!(sc.scrub("slow-secret-a"), MARKER);

    let (sc, result) = slow(LoadPolicy {
        continue_on_failure: false,
        ..policy
    });
    assert_eq!(result, Err(SecretLoadError::Failed(diagnostic.into())));
    assert_eq!(state(&sc), "failed");
}

#[test]
fn the_manager_checks_the_deadline_before_each_key() {
    // A provider that never checks the deadline itself is still stopped.
    let (p, calls) = stub("slow", &["a", "b", "c"], |call, _| match call {
        Call::Key(k) => {
            thread::sleep(Duration::from_millis(600));
            Ok(vec![named(k, format!("slow-secret-{k}"))])
        }
        _ => Ok(Vec::new()),
    });
    // Checked at 600 ms before `b` (inside) and at 1200 ms before `c` (past).
    let sc = build(
        LoadPolicy {
            deadline: Duration::from_secs(1),
            ..LoadPolicy::default()
        },
        vec![p],
    );
    let summary = sc.load_secrets().unwrap();
    assert_eq!(summary.names, vec!["a", "b"]);
    assert_eq!(
        summary.warnings,
        vec!["Scrubber: failed to load secrets from provider slow: load deadline exceeded"]
    );
    assert_eq!(*lock(&calls), vec!["begin", "key:a", "key:b"]);
}

#[test]
fn many_secrets_load() {
    let (p, _) = stub("stub", &["*"], |call, _| match call {
        Call::All => Ok((0..5_000)
            .map(|i| named(&format!("k{i}"), format!("many-secret-value-{i:05}")))
            .collect()),
        _ => Ok(Vec::new()),
    });
    let sc = build(LoadPolicy::default(), vec![p]);
    let summary = sc.load_secrets().unwrap();
    assert_eq!(summary.names.len(), 5_000);
    assert_eq!(summary.names[4_999], "k4999");
    assert_eq!(
        sc.scrub("many-secret-value-00000 many-secret-value-02500 many-secret-value-04999"),
        "**redacted** **redacted** **redacted**"
    );
}

#[test]
fn an_unbuildable_set_fails_closed() {
    let (p, _) = stub("stub", &["*"], |call, _| match call {
        Call::All => Ok(vec![named("db", "unbuildable-old-secret")]),
        _ => Ok(Vec::new()),
    });
    let (sc, reports) = build_with_reports(
        Scrubber::builder().secret_manager(manager(LoadPolicy::default(), vec![p])),
    );
    sc.load_secrets().unwrap();
    assert_eq!(sc.scrub("a unbuildable-old-secret"), "a **redacted**");

    sc.inner.force_build_error.store(true, SeqCst);
    let diagnostic = "Scrubber: failed to load secrets: secret set could not be built";
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed(diagnostic.into()))
    );
    assert_eq!(state(&sc), "failed");
    // The old set is not kept.
    assert_eq!(sc.scrub("a unbuildable-old-secret"), MARKER);
    let reports = lock(&reports);
    assert_eq!(reports.len(), 1);
    assert!(reports[0].1.contains("secret set could not be built"));
}

#[test]
fn a_reentrant_load_is_refused() {
    let handle: Arc<OnceLock<Scrubber>> = Arc::new(OnceLock::new());
    let inner: Arc<Mutex<Vec<Result<LoadSummary, SecretLoadError>>>> = Arc::default();
    let (h, i) = (handle.clone(), inner.clone());
    let (p, _) = stub("stub", &["*"], move |call, _| {
        if let (Call::All, Some(sc)) = (call, h.get()) {
            lock(&i).push(sc.load_secrets());
        }
        Ok(Vec::new())
    });
    let sc = build(LoadPolicy::default(), vec![p]);
    handle.set(sc.clone()).unwrap();
    let outer = {
        let sc = sc.clone();
        within(10, move || sc.load_secrets())
    };
    outer.unwrap();
    assert_eq!(*lock(&inner), vec![Err(SecretLoadError::AlreadyLoading)]);
    assert_eq!(
        SecretLoadError::AlreadyLoading.to_string(),
        "Scrubber: secrets are already loading"
    );
    // The guard was released: a later load runs (and is refused inside again).
    sc.load_secrets().unwrap();
    assert_eq!(lock(&inner).len(), 2);
}

#[test]
fn a_panicking_provider_fails_closed() {
    let panic_now = Arc::new(AtomicBool::new(true));
    let pn = panic_now.clone();
    let (p, _) = stub("stub", &["*"], move |call, _| match call {
        Call::All if pn.load(SeqCst) => std::panic::resume_unwind(Box::new("provider bug")),
        Call::All => Ok(vec![named("db", "after-panic-secret")]),
        _ => Ok(Vec::new()),
    });
    let sc = build(LoadPolicy::default(), vec![p]);
    assert_eq!(
        sc.load_secrets(),
        Err(SecretLoadError::Failed("loader panicked".into()))
    );
    assert_eq!(state(&sc), "failed");
    assert_eq!(sc.scrub("hello"), MARKER);

    // The loading guard was released.
    panic_now.store(false, SeqCst);
    sc.load_secrets().unwrap();
    assert_eq!(sc.scrub("a after-panic-secret"), "a **redacted**");
}

#[test]
fn errors_display_their_diagnostic() {
    assert_eq!(
        SecretLoadError::Failed("Scrubber: x".into()).to_string(),
        "Scrubber: x"
    );
    assert_eq!(
        SecretLoadError::Backoff("Scrubber: y".into()).to_string(),
        "Scrubber: y"
    );
    assert_eq!(
        SecretLoadError::NoManager.to_string(),
        "Scrubber: no secret manager is configured"
    );
}

#[test]
fn equivalent_spellings_survive_provider_reloads() {
    let canonical = "demo7q\u{0323}\u{0307}";
    let reordered = "demo7q\u{0307}\u{0323}";
    let sc = Scrubber::builder()
        .secret(canonical)
        .env_values(
            &crate::EnvLoader::default(),
            [("APP_TOKEN".into(), reordered.into())],
        )
        .secret_manager(manager(
            strict(),
            vec![serving("test", &[("entry", canonical)])],
        ))
        .build()
        .unwrap();
    for _ in 0..2 {
        sc.load_secrets().unwrap();
        let result = sc.test(&format!("{reordered:?}"));
        assert_eq!(result.scrubbed, format!("\"{MARKER}\""));
        assert_eq!(result.patterns["Secret"], 1);
        assert_eq!(result.patterns.len(), 1);
    }
}
