use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use crate::secrets::NamedSecret;
use crate::{Context, EnvLoader, RegexPattern, Scrubber, ScrubberBuilder, Status, ValidationRow};
use serde_json::{Value, json};

const MARKER: &str = "**redacted**";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn named(name: &str, value: &str) -> NamedSecret {
    NamedSecret {
        name: name.into(),
        value: value.as_bytes().to_vec().into(),
    }
}

type Reports = Arc<Mutex<Vec<(String, String)>>>;

/// Build with a reporter that records `(label, reason)` pairs.
fn with_reports(builder: ScrubberBuilder) -> (Scrubber, Reports) {
    let reports: Reports = Arc::default();
    let r = reports.clone();
    let sc = builder
        .on_failure(move |f| lock(&r).push((f.label.clone(), f.reason.clone())))
        .build()
        .unwrap();
    (sc, reports)
}

/// Put a freshly built (ready) scrubber into `Loading`.
fn into_loading(sc: &Scrubber) {
    sc.fail("first".into());
    sc.begin_loading();
    assert_eq!(sc.snapshot().name(), "loading");
}

#[cfg(feature = "tracing")]
mod writer {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use crate::{ScrubMakeWriter, Scrubber};
    use tracing_subscriber::fmt::MakeWriter;

    use super::lock;

    #[derive(Clone, Default)]
    pub struct Capture(pub Arc<Mutex<Vec<u8>>>);

    pub struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> CaptureWriter {
            CaptureWriter(self.0.clone())
        }
    }

    /// Write `chunks` through one writer, flushing after each, and return
    /// everything the inner writer received.
    pub fn written(sc: &Scrubber, chunks: &[&[u8]]) -> Vec<u8> {
        let cap = Capture::default();
        let mw = ScrubMakeWriter::new(cap.clone(), sc.clone());
        {
            let mut w = mw.make_writer();
            for c in chunks {
                w.write_all(c).unwrap();
                w.flush().unwrap();
            }
        }
        lock(&cap.0).clone()
    }
}

#[cfg(feature = "log")]
mod logger {
    use std::sync::{Arc, Mutex};

    use crate::{ScrubLogger, Scrubber};
    use log::{Log, Metadata, Record};

    use super::lock;

    struct Capture(Arc<Mutex<Vec<String>>>);

    impl Log for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn log(&self, r: &Record<'_>) {
            lock(&self.0).push(r.args().to_string());
        }
        fn flush(&self) {}
    }

    /// The message the inner logger receives for `message`.
    pub fn forwarded(sc: &Scrubber, message: &str) -> String {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let logger = ScrubLogger::new(Capture(seen.clone()), sc.clone());
        logger.log(
            &Record::builder()
                .args(format_args!("{message}"))
                .level(log::Level::Info)
                .build(),
        );
        lock(&seen).pop().unwrap()
    }
}

#[test]
fn loading_fails_every_surface_closed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    let (sc, reports) = with_reports(Scrubber::builder().secret("hunter2").on_hit(move |_| {
        h2.fetch_add(1, SeqCst);
    }));
    into_loading(&sc);

    assert_eq!(sc.scrub("plain text"), MARKER);
    assert_eq!(sc.scrub("hunter2"), MARKER);
    assert_eq!(sc.scrub_in("plain", &Context::Custom("q".into())), MARKER);
    assert_eq!(sc.scrub_bytes(b"plain \xff bytes"), MARKER.as_bytes());
    assert_eq!(
        sc.scrub_bytes_in(b"plain", &Context::Log),
        MARKER.as_bytes()
    );

    let t = sc.test("plain");
    assert!(t.matched);
    assert!(t.patterns.is_empty());
    assert_eq!(t.scrubbed, MARKER);

    let doc = json!({"a": "plain", "b": [1, true, null], "c": {"d": 2}});
    assert_eq!(sc.scrub_json(&doc), Value::String(MARKER.into()));
    assert_eq!(
        sc.scrub_json_in(&json!(5), &Context::Log),
        Value::String(MARKER.into())
    );

    #[cfg(feature = "tracing")]
    {
        let out = writer::written(&sc, &[b"plain line\r\n", b"two\nlines\n", b"tail"]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{MARKER}\r\n{MARKER}\n{MARKER}")
        );
        let json_lines = writer::written(&sc, &[b"{\"a\":1}\n{\"b\":2}\n"]);
        assert_eq!(json_lines, format!("{MARKER}\n").as_bytes());
    }

    #[cfg(feature = "log")]
    {
        assert_eq!(logger::forwarded(&sc, "plain message"), MARKER);
        assert_eq!(
            logger::forwarded(&sc, "plain message\n"),
            format!("{MARKER}\n")
        );
    }

    assert_eq!(hits.load(SeqCst), 0, "observers must not run while loading");
    assert!(lock(&reports).is_empty());
}

#[test]
fn a_swap_serves_the_new_set() {
    let sc = Scrubber::builder().secret("static-one").build().unwrap();
    assert_eq!(sc.snapshot().name(), "ready");

    sc.swap_in(vec![named("db", "loaded-two")]).unwrap();
    assert_eq!(sc.snapshot().name(), "ready");
    assert_eq!(
        sc.scrub("static-one loaded-two LOADED-TWO"),
        format!("{MARKER} {MARKER} {MARKER}")
    );
    let t = sc.test("loaded-two static-one");
    assert_eq!(t.patterns.get("Secret"), Some(&2));
    assert_eq!(t.patterns.len(), 1);
    assert_eq!(
        sc.scrub_json(&json!({"loaded-two": "x"})),
        json!({ MARKER: "x" })
    );

    sc.swap_in(vec![named("db", "loaded-three")]).unwrap();
    assert_eq!(
        sc.scrub("static-one loaded-two loaded-three"),
        format!("{MARKER} loaded-two {MARKER}")
    );

    // A clone shares the state.
    let clone = sc.clone();
    sc.swap_in(Vec::new()).unwrap();
    assert_eq!(
        clone.scrub("loaded-three static-one"),
        format!("loaded-three {MARKER}")
    );

    // The escaped forms of a loaded secret are matched too.
    sc.swap_in(vec![named("q", "a\"quoted")]).unwrap();
    assert_eq!(sc.scrub(r#"x a\"quoted"#), format!("x {MARKER}"));
}

#[test]
fn begin_loading_on_ready_keeps_serving() {
    let (sc, reports) = with_reports(Scrubber::builder().secret("hunter2"));
    sc.begin_loading();
    assert_eq!(sc.snapshot().name(), "ready");
    assert_eq!(sc.scrub("x hunter2"), format!("x {MARKER}"));

    sc.swap_in(vec![named("k", "loaded-v")]).unwrap();
    sc.begin_loading();
    assert_eq!(sc.snapshot().name(), "ready");
    assert_eq!(sc.scrub("loaded-v plain"), format!("{MARKER} plain"));

    // From `Failed`, a new load does fail closed.
    sc.fail("boom".into());
    sc.begin_loading();
    assert_eq!(sc.snapshot().name(), "loading");
    assert_eq!(sc.scrub("plain"), MARKER);
    assert_eq!(lock(&reports).len(), 0);
}

#[test]
fn failed_state_reports_once_per_interval() {
    let (sc, reports) = with_reports(Scrubber::builder().secret("hunter2"));
    sc.fail("upstream unavailable".into());
    assert_eq!(sc.snapshot().name(), "failed");

    for _ in 0..3 {
        assert_eq!(sc.scrub("plain"), MARKER);
    }
    assert_eq!(sc.scrub_bytes(b"plain"), MARKER.as_bytes());
    assert!(sc.test("plain").matched);
    assert_eq!(
        sc.scrub_json(&json!(["plain"])),
        Value::String(MARKER.into())
    );
    assert_eq!(
        *lock(&reports),
        vec![("secrets".to_owned(), "upstream unavailable".to_owned())]
    );

    // The key is `secrets:failed`, whatever the reason.
    sc.fail("another reason".into());
    assert_eq!(sc.scrub("plain"), MARKER);
    assert_eq!(lock(&reports).len(), 1);
}

#[test]
fn loading_does_not_report() {
    let (sc, reports) = with_reports(Scrubber::builder().secret("hunter2"));
    into_loading(&sc);
    for _ in 0..3 {
        let _ = sc.scrub("plain");
        let _ = sc.scrub_bytes(b"plain");
        let _ = sc.test("plain");
        let _ = sc.scrub_json(&json!({"a": 1}));
    }
    #[cfg(feature = "tracing")]
    let _ = writer::written(&sc, &[b"line\n"]);
    assert!(lock(&reports).is_empty());

    // Leaving `Loading` through `Failed` reports.
    sc.fail("strict".into());
    let _ = sc.scrub("plain");
    assert_eq!(lock(&reports).len(), 1);
}

#[test]
fn validate_has_a_not_loaded_row() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("Digits", r"\d+").testable("123"))
        .secret("hunter2")
        .build()
        .unwrap();
    let ready = sc.validate();
    assert_eq!(ready.len(), 2);
    assert!(!ready.iter().any(|r| r.label == "secrets"));

    let not_loaded = ValidationRow {
        label: "secrets".into(),
        status: Status::Error,
        message: "not loaded".into(),
    };

    sc.fail("boom".into());
    let mut want = ready.clone();
    want.push(not_loaded.clone());
    assert_eq!(sc.validate(), want);
    assert!(!crate::all_passed(&sc.validate()));

    sc.begin_loading();
    assert_eq!(sc.validate(), want);

    sc.swap_in(vec![named("k", "loaded-v")]).unwrap();
    let rows = sc.validate();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].label, "secret #2");
    assert!(crate::all_passed(&rows));
}

#[test]
fn a_poisoned_lock_fails_closed() {
    let (sc, reports) = with_reports(Scrubber::builder().secret("hunter2"));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = sc.inner.state.write().unwrap();
        std::panic::resume_unwind(Box::new(()));
    }));
    assert_eq!(sc.scrub("plain"), MARKER);
    assert_eq!(sc.scrub_bytes(b"plain"), MARKER.as_bytes());
    assert_eq!(sc.snapshot().name(), "failed");
    assert_eq!(lock(&reports).len(), 1);
    assert_eq!(lock(&reports)[0].0, "secrets");

    // A writer clears the poison and overwrites.
    sc.begin_loading();
    assert_eq!(sc.snapshot().name(), "loading");
    sc.swap_in(vec![named("k", "loaded-v")]).unwrap();
    assert_eq!(sc.snapshot().name(), "ready");
    assert_eq!(
        sc.scrub("loaded-v hunter2 plain"),
        format!("{MARKER} {MARKER} plain")
    );
}

#[test]
fn the_limiter_survives_a_swap() {
    let p = RegexPattern::new("Boom", "boom").guard(Arc::new(|_, _| panic!("guard bug")));
    let (sc, reports) = with_reports(Scrubber::builder().pattern(p).secret("hunter2"));

    assert_eq!(sc.scrub("boom"), MARKER);
    assert_eq!(lock(&reports).len(), 1);
    sc.swap_in(vec![named("k", "loaded-v")]).unwrap();
    assert_eq!(sc.scrub("boom"), MARKER);
    assert_eq!(lock(&reports).len(), 1, "pattern key survives a swap");

    sc.fail("one".into());
    let _ = sc.scrub("plain");
    assert_eq!(lock(&reports).len(), 2);
    sc.swap_in(Vec::new()).unwrap();
    sc.fail("two".into());
    let _ = sc.scrub("plain");
    assert_eq!(lock(&reports).len(), 2, "secrets:failed survives a swap");
}

#[test]
fn debug_shows_no_loaded_secret() {
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("N", "x"))
        .secret("builder-s3cret")
        .build()
        .unwrap();
    sc.swap_in(vec![named("db_password_name", "loaded-s3cret")])
        .unwrap();
    let out = format!("{sc:?}");
    assert!(!out.contains("s3cret"), "{out}");
    assert!(!out.contains("db_password_name"), "{out}");
    assert!(out.contains("\"N\""), "{out}");
    assert!(out.contains("secrets: 2"), "{out}");

    sc.fail("reason-text".into());
    let out = format!("{sc:?}");
    assert!(!out.contains("s3cret") && out.contains("failed"), "{out}");
}

#[test]
fn swap_with_suffixes_and_order() {
    let h_names = |sc: &Scrubber, loaded: Vec<NamedSecret>| {
        sc.swap_in(loaded).unwrap();
        sc.ready().unwrap().loaded_names().to_vec()
    };
    let sc = Scrubber::builder()
        .pattern(RegexPattern::new("k", "never-matches-zzz"))
        .build()
        .unwrap();

    // Suffixes count loaded names only (a pattern named `k` does not count),
    // and `#N` keeps trying until the name is unused.
    let names = h_names(
        &sc,
        vec![
            named("k", "v1"),
            named("k", "v2"),
            named("k#2", "v3"),
            named("k", "v4"),
            named("other", "v5"),
        ],
    );
    assert_eq!(names, ["k", "k#2", "k#2#2", "k#3", "other"]);
    // A new swap starts the count again.
    assert_eq!(h_names(&sc, vec![named("k", "v1")]), ["k"]);

    // Order: builder `.secret()`, then loaded, then `EnvValue`, whatever the
    // builder order. Duplicates keep the first, so a loaded secret beats an
    // equal environment value and a builder secret beats an equal loaded one.
    let env = EnvLoader {
        key_globs: vec!["*".into()],
        min_length: 1,
        exclusions: vec![],
    };
    let (sc, reports) = with_reports(
        Scrubber::builder()
            .env_values(
                &env,
                [
                    ("A".to_owned(), "env-c3".to_owned()),
                    ("B".to_owned(), "shared-env".to_owned()),
                ],
            )
            .secret("builder-a1")
            .secret("shared-builder"),
    );
    let over = |s: &str| vec![s; 10_001].join(" ");

    // Before any swap the builder order is kept: env values come first.
    assert_eq!(sc.scrub(&over("env-c3")), MARKER);
    assert_eq!(lock(&reports).pop().unwrap().0, "secret #1");

    sc.swap_in(vec![
        named("x", "loaded-b2"),
        named("y", "SHARED-ENV"),
        named("z", "Shared-Builder"),
    ])
    .unwrap();
    // builder-a1, shared-builder, loaded-b2, SHARED-ENV, env-c3.
    assert_eq!(sc.validate().len(), 5);
    let t = sc.test("builder-a1 shared-builder loaded-b2 shared-env env-c3");
    assert_eq!(t.patterns.get("Secret"), Some(&4));
    assert_eq!(t.patterns.get("EnvValue"), Some(&1));
    assert_eq!(sc.scrub(&over("env-c3")), MARKER);
    assert_eq!(lock(&reports).pop().unwrap().0, "secret #5");
    assert_eq!(sc.scrub(&over("loaded-b2")), MARKER);
    assert_eq!(lock(&reports).pop().unwrap().0, "secret #3");
    // `secret #1` was reported before the swap and is still rate-limited.
    assert_eq!(sc.scrub(&over("shared-builder")), MARKER);
    assert_eq!(lock(&reports).pop().unwrap().0, "secret #2");
}

#[test]
fn a_forced_build_error_fails_closed() {
    let (sc, reports) = with_reports(Scrubber::builder().secret("hunter2"));
    sc.inner.force_build_error.store(true, SeqCst);
    let err = sc.swap_in(vec![named("k", "loaded-v")]).unwrap_err();
    assert_eq!(err.category(), "secret set could not be built");
    assert_eq!(sc.snapshot().name(), "failed");
    assert_eq!(sc.scrub("hunter2 plain"), MARKER);
    assert_eq!(
        *lock(&reports),
        vec![(
            "secrets".to_owned(),
            "secret set could not be built".to_owned()
        )]
    );

    // The switch applies to one swap only.
    sc.swap_in(vec![named("k", "loaded-v")]).unwrap();
    assert_eq!(sc.scrub("loaded-v plain"), format!("{MARKER} plain"));
}

#[test]
fn callbacks_run_without_the_state_lock() {
    // An observer or reporter that swaps or scrubs must not deadlock.
    let cell: Arc<OnceLock<Scrubber>> = Arc::default();
    let c1 = cell.clone();
    let c2 = cell.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |_| {
            let sc = c1.get().unwrap();
            sc.swap_in(vec![named("k", "loaded-v")]).unwrap();
            let _ = sc.scrub("nested");
        })
        .on_failure(move |_| {
            let sc = c2.get().unwrap();
            sc.begin_loading();
            let _ = sc.scrub("nested");
        })
        .build()
        .unwrap();
    cell.set(sc.clone()).unwrap();

    assert_eq!(sc.scrub("hunter2 x"), format!("{MARKER} x"));
    assert_eq!(sc.scrub("loaded-v x"), format!("{MARKER} x"));
    sc.fail("boom".into());
    assert_eq!(sc.scrub("x"), MARKER);
    assert_eq!(sc.snapshot().name(), "loading");
}
