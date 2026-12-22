#![cfg(feature = "log")]

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use log::{Level, Log, Metadata, Record};
use scrubber::{Context, ScrubLogger, Scrubber};

type Captured = (
    Level,
    String,
    Option<String>,
    Option<String>,
    Option<u32>,
    String,
);

struct Capture {
    min: Level,
    seen: Arc<Mutex<Vec<Captured>>>,
}

impl Log for Capture {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.level() <= self.min
    }
    fn log(&self, r: &Record<'_>) {
        self.seen.lock().unwrap().push((
            r.level(),
            r.target().to_string(),
            r.module_path().map(String::from),
            r.file().map(String::from),
            r.line(),
            r.args().to_string(),
        ));
    }
    fn flush(&self) {}
}

fn scrubber() -> Scrubber {
    Scrubber::builder().secret("hunter2").build().unwrap()
}

fn setup(min: Level, sc: Scrubber) -> (ScrubLogger<Capture>, Arc<Mutex<Vec<Captured>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let inner = Capture {
        min,
        seen: seen.clone(),
    };
    (ScrubLogger::new(inner, sc), seen)
}

fn emit(l: &impl Log, level: Level, args: std::fmt::Arguments<'_>) {
    l.log(
        &Record::builder()
            .level(level)
            .target("app::auth")
            .module_path(Some("app::auth"))
            .file(Some("src/auth.rs"))
            .line(Some(42))
            .args(args)
            .build(),
    );
}

#[test]
fn message_is_scrubbed_and_metadata_kept() {
    let (l, seen) = setup(Level::Trace, scrubber());
    emit(&l, Level::Warn, format_args!("login hunter2"));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            Level::Warn,
            "app::auth".to_string(),
            Some("app::auth".to_string()),
            Some("src/auth.rs".to_string()),
            Some(42),
            "login **redacted**".to_string()
        )]
    );
}

#[test]
fn disabled_records_are_not_formatted_or_forwarded() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |_| {
            h.fetch_add(1, SeqCst);
        })
        .build()
        .unwrap();
    let (l, seen) = setup(Level::Info, sc);
    emit(&l, Level::Debug, format_args!("login hunter2"));
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(hits.load(SeqCst), 0);
}

#[test]
fn hits_use_the_log_context() {
    let ctxs = Arc::new(Mutex::new(Vec::new()));
    let c = ctxs.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |h| c.lock().unwrap().push(h.context.clone()))
        .build()
        .unwrap();
    let (l, _) = setup(Level::Trace, sc);
    emit(&l, Level::Error, format_args!("login hunter2"));
    assert_eq!(*ctxs.lock().unwrap(), vec![Context::Log]);
}

#[test]
fn trailing_terminator_is_preserved() {
    let (l, seen) = setup(Level::Trace, scrubber());
    emit(&l, Level::Info, format_args!("login hunter2\n"));
    emit(&l, Level::Info, format_args!("login hunter2\r\n"));
    let msgs: Vec<String> = seen.lock().unwrap().iter().map(|c| c.5.clone()).collect();
    assert_eq!(msgs, ["login **redacted**\n", "login **redacted**\r\n"]);
}

#[test]
fn enabled_and_flush_forward() {
    let (l, _) = setup(Level::Info, scrubber());
    let m = |lv| Metadata::builder().level(lv).target("t").build();
    assert!(l.enabled(&m(Level::Info)));
    assert!(!l.enabled(&m(Level::Debug)));
    l.flush();
}

fn emit_to(l: &impl Log, level: Level, target: &str, args: std::fmt::Arguments<'_>) {
    l.log(
        &Record::builder()
            .level(level)
            .target(target)
            .args(args)
            .build(),
    );
}

#[test]
fn ureq_wire_traces_are_dropped() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |_| {
            h.fetch_add(1, SeqCst);
        })
        .build()
        .unwrap();
    let (l, seen) = setup(Level::Trace, sc);
    let m = |target| {
        Metadata::builder()
            .level(Level::Trace)
            .target(target)
            .build()
    };
    assert!(!l.enabled(&m("ureq")));
    assert!(!l.enabled(&m("ureq_proto::util")));
    // Shaped like a wire dump row: hex, then the same bytes as text.
    emit_to(
        &l,
        Level::Trace,
        "ureq_proto::util",
        format_args!("68 75 6e 74 65 72 32 hunter2"),
    );
    emit_to(
        &l,
        Level::Trace,
        "ureq::unversioned",
        format_args!("hunter2"),
    );
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(hits.load(SeqCst), 0);
}

#[test]
fn ureq_debug_records_pass_scrubbed() {
    let (l, seen) = setup(Level::Trace, scrubber());
    let m = Metadata::builder()
        .level(Level::Debug)
        .target("ureq_proto::util")
        .build();
    assert!(l.enabled(&m));
    emit_to(
        &l,
        Level::Debug,
        "ureq_proto::util",
        format_args!("token hunter2"),
    );
    let got: Vec<(Level, String, String)> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|c| (c.0, c.1.clone(), c.5.clone()))
        .collect();
    assert_eq!(
        got,
        [(
            Level::Debug,
            "ureq_proto::util".to_string(),
            "token **redacted**".to_string()
        )]
    );
}

#[test]
fn trace_records_of_other_targets_pass_scrubbed() {
    let (l, seen) = setup(Level::Trace, scrubber());
    let m = Metadata::builder()
        .level(Level::Trace)
        .target("app::http")
        .build();
    assert!(l.enabled(&m));
    emit_to(&l, Level::Trace, "app::http", format_args!("token hunter2"));
    let got: Vec<(Level, String, String)> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|c| (c.0, c.1.clone(), c.5.clone()))
        .collect();
    assert_eq!(
        got,
        [(
            Level::Trace,
            "app::http".to_string(),
            "token **redacted**".to_string()
        )]
    );
}

#[test]
fn is_send_and_sync() {
    fn ok<T: Send + Sync>() {}
    ok::<ScrubLogger<Capture>>();
}

#[test]
fn static_metadata_is_forwarded_as_static() {
    type Pair = (Option<&'static str>, Option<&'static str>);
    struct Statics(Arc<Mutex<Vec<Pair>>>);
    impl Log for Statics {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn log(&self, r: &Record<'_>) {
            self.0
                .lock()
                .unwrap()
                .push((r.module_path_static(), r.file_static()));
        }
        fn flush(&self) {}
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let l = ScrubLogger::new(Statics(seen.clone()), scrubber());
    l.log(
        &Record::builder()
            .module_path_static(Some("app::m"))
            .file_static(Some("src/m.rs"))
            .args(format_args!("x"))
            .build(),
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(Some("app::m"), Some("src/m.rs"))]
    );
}

#[test]
fn a_panicking_display_forwards_the_marker() {
    struct Boom;
    impl std::fmt::Display for Boom {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("display bug");
        }
    }
    let (l, seen) = setup(Level::Trace, scrubber());
    emit(&l, Level::Error, format_args!("{}", Boom));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, Level::Error);
    assert_eq!(seen[0].1, "app::auth");
    assert_eq!(seen[0].5, "**redacted**");
}

#[test]
fn a_display_error_discards_the_partial_message() {
    struct FailsAfterWriting;
    impl std::fmt::Display for FailsAfterWriting {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("hunter2-")?;
            Err(std::fmt::Error)
        }
    }
    let (logger, seen) = setup(Level::Trace, scrubber());
    emit(&logger, Level::Error, format_args!("{FailsAfterWriting}"));
    assert_eq!(seen.lock().unwrap()[0].5, "**redacted**");
}

#[test]
fn ansi_colours_cannot_split_a_log_secret() {
    let sc = Scrubber::builder().secret("hunter2").build().unwrap();
    let (logger, seen) = setup(Level::Trace, sc);
    emit(
        &logger,
        Level::Info,
        format_args!("token hunt\x1b[31mer2\x1b[0m\r\n"),
    );
    assert_eq!(seen.lock().unwrap()[0].5, "token **redacted**\r\n");
}

#[test]
fn an_observer_cannot_reenter_the_logger() {
    let slot = Arc::new(std::sync::OnceLock::<Arc<dyn Log>>::new());
    let from_observer = Arc::downgrade(&slot);
    let scrubber = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |_| {
            let slot = from_observer.upgrade().unwrap();
            let logger = slot.get().unwrap();
            logger.log(
                &Record::builder()
                    .args(format_args!("nested message"))
                    .build(),
            );
        })
        .build()
        .unwrap();
    let (logger, seen) = setup(Level::Trace, scrubber);
    let logger = Arc::new(logger);
    assert!(slot.set(logger.clone()).is_ok());
    emit(&logger, Level::Error, format_args!("outer hunter2"));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].5, "outer **redacted**");
}

/// Panics in `log`, and in `enabled` too when `in_enabled` is set.
struct Panicky {
    in_enabled: bool,
}

impl Log for Panicky {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        if self.in_enabled {
            panic!("enabled panicked");
        }
        true
    }
    fn log(&self, _: &Record<'_>) {
        panic!("log panicked");
    }
    fn flush(&self) {}
}

#[test]
fn a_panicking_inner_logger_does_not_unwind() {
    let l = ScrubLogger::new(Panicky { in_enabled: false }, scrubber());
    emit(&l, Level::Info, format_args!("login hunter2"));

    let l = ScrubLogger::new(Panicky { in_enabled: true }, scrubber());
    let meta = Metadata::builder().level(Level::Info).target("t").build();
    assert!(!l.enabled(&meta));
    emit(&l, Level::Info, format_args!("login hunter2"));
}

#[test]
fn ansi_in_debug_formatted_log_fields_cannot_split_a_secret() {
    let (logger, seen) = setup(Level::Trace, scrubber());
    emit(
        &logger,
        Level::Info,
        format_args!("{:?}", "hunt\x1b[31mer2\x1b[0m"),
    );
    assert_eq!(seen.lock().unwrap()[0].5, "\"**redacted**\"");
}

#[test]
fn a_literal_ending_in_the_log_terminator_is_scrubbed() {
    let sc = Scrubber::builder()
        .secret("sample-token\n")
        .build()
        .unwrap();
    let (logger, seen) = setup(Level::Trace, sc);
    emit(&logger, Level::Info, format_args!("sample-token\n"));
    assert_eq!(seen.lock().unwrap()[0].5, "**redacted**\n");
}

#[test]
fn colour_preserves_log_context_and_counts_each_visible_match_once() {
    let stats = scrubber::Stats::new();
    let collector = stats.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |hit| collector.record(hit))
        .build()
        .unwrap();
    let (logger, seen) = setup(Level::Trace, sc);
    emit(
        &logger,
        Level::Info,
        format_args!("\x1b[32mINFO\x1b[0m hunter2 hunt\x1b[0mer2\r\n"),
    );
    assert_eq!(
        seen.lock().unwrap()[0].5,
        "INFO **redacted** **redacted**\r\n"
    );
    assert_eq!(stats.snapshot().total_scrubs, 2);
}

#[test]
fn the_default_set_redacts_secrets_in_formatted_records() {
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIBugIBAAKBgQDfakeFAKEfakeFAKE";
    let cases = [
        (
            format!(
                "{:?}",
                std::collections::BTreeMap::from([("password", "a\"b")])
            ),
            r#"{"password": "**redacted**"}"#,
        ),
        (
            format!("url={:?}", "redis://:pa\tss!@valkey:6379"),
            r#"url="redis://:**redacted**@valkey:6379""#,
        ),
        (
            format!("{:?}", "http://localhost:8080\tteam@jobs"),
            r#""http://localhost:8080\tteam@jobs""#,
        ),
        (
            format!("url={:?}", "redis://:pa!ss@valkey:6379"),
            r#"url="redis://:**redacted**@valkey:6379""#,
        ),
        (format!("key {key}"), "key **redacted**"),
        (format!("key {key:?}"), r#"key "**redacted**"#),
        (
            format!("{:?}", "555\u{a0}010\u{a0}1234"),
            r#""(***) ***-****""#,
        ),
    ];
    for (message, want) in cases {
        let (logger, seen) = setup(Level::Trace, sc.clone());
        emit(&logger, Level::Info, format_args!("{message}"));
        assert_eq!(seen.lock().unwrap()[0].5, want, "{message}");
    }
}
