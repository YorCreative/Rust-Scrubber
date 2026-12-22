#![cfg(feature = "tracing")]

use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use scrubber::{Context, FailureReport, ScrubMakeWriter, Scrubber, patterns};
use tracing::{info, info_span, warn};
use tracing_subscriber::fmt::MakeWriter;

const SECRET: &str = "hunter2-s3cret";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn scrubber() -> Scrubber {
    Scrubber::builder().secret(SECRET).build().unwrap()
}

/// Collects output. Each write takes the lock on its own, so a test can read
/// the output while a writer is still alive.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn bytes(&self) -> Vec<u8> {
        lock(&self.0).clone()
    }
    fn text(&self) -> String {
        String::from_utf8(self.bytes()).unwrap()
    }
}

struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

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

/// Like `Mutex<Vec<u8>>` as a `MakeWriter`: the writer holds the lock until it
/// is dropped. Counts the writers it makes.
#[derive(Clone, Default)]
struct Held {
    out: Arc<Mutex<Vec<u8>>>,
    made: Arc<AtomicUsize>,
}

struct HeldWriter<'a>(MutexGuard<'a, Vec<u8>>);

impl Write for HeldWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Held {
    type Writer = HeldWriter<'a>;
    fn make_writer(&'a self) -> HeldWriter<'a> {
        self.made.fetch_add(1, SeqCst);
        HeldWriter(lock(&self.out))
    }
}

fn text_subscriber<W>(w: W, ansi: bool) -> impl tracing::Subscriber
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .without_time()
        .with_ansi(ansi)
        .with_writer(w)
        .finish()
}

fn json_subscriber<W>(w: W) -> impl tracing::Subscriber
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_writer(w)
        .finish()
}

fn login_event() {
    let span = info_span!("req", api_key = "hunter2-s3cret");
    let _entered = span.enter();
    info!(token = "hunter2-s3cret", "login hunter2-s3cret");
}

#[test]
fn fmt_text_redacts_message_event_field_and_span_field() {
    let cap = Capture::default();
    let sub = text_subscriber(ScrubMakeWriter::new(cap.clone(), scrubber()), false);
    tracing::subscriber::with_default(sub, login_event);
    let out = cap.text();
    assert!(!out.contains(SECRET), "{out}");
    assert_eq!(out.matches("**redacted**").count(), 3, "{out}");
    assert!(out.contains(r#"req{api_key="**redacted**"}:"#), "{out}");
    assert!(
        out.contains(r#"login **redacted** token="**redacted**""#),
        "{out}"
    );
    assert!(out.ends_with('\n'), "{out}");
}

#[test]
fn escaped_secrets_in_text_fields_are_redacted() {
    let secret = "pa\"ss\\x";
    let sc = Scrubber::builder().secret(secret).build().unwrap();
    let cap = Capture::default();
    let sub = text_subscriber(ScrubMakeWriter::new(cap.clone(), sc), false);
    tracing::subscriber::with_default(sub, || {
        let span = info_span!("req", password = secret);
        let _entered = span.enter();
        info!(password = secret, "x");
    });
    let out = cap.text();
    assert!(!out.contains(r#"pa\"ss"#), "{out}");
    assert!(!out.contains(r#"pa"ss"#), "{out}");
    assert_eq!(out.matches("**redacted**").count(), 2, "{out}");
}

#[test]
fn fmt_json_redacts_and_stays_valid_json() {
    let cap = Capture::default();
    let sub = json_subscriber(ScrubMakeWriter::new(cap.clone(), scrubber()));
    tracing::subscriber::with_default(sub, login_event);
    let out = cap.text();
    assert!(!out.contains(SECRET), "{out}");
    assert!(out.contains("**redacted**"), "{out}");
    assert!(out.ends_with('\n'), "{out}");
    for line in out.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(v.is_object(), "{line}");
    }
}

#[test]
fn clean_json_lines_pass_through_unchanged() {
    let event = || {
        info!(
            ratio = 1.0715660391465826e-75f64,
            big = 123456789012345678901234u128,
            user = "alice",
            "clean"
        );
    };
    let plain = Capture::default();
    tracing::subscriber::with_default(json_subscriber(plain.clone()), event);
    let scrubbed = Capture::default();
    let sc = Scrubber::builder().secret("absent-secret").build().unwrap();
    tracing::subscriber::with_default(
        json_subscriber(ScrubMakeWriter::new(scrubbed.clone(), sc)),
        event,
    );
    assert!(!plain.bytes().is_empty());
    assert_eq!(plain.text(), scrubbed.text());
}

#[test]
fn ansi_coloured_text_with_defaults_is_redacted() {
    let event = || info!(ip = %"192.168.0.1", ssn = %"123-45-6789", "x");
    let plain = Capture::default();
    tracing::subscriber::with_default(text_subscriber(plain.clone(), true), event);
    let control = plain.text();
    assert!(control.contains("\x1b["), "{control:?}");
    assert!(control.contains("192.168.0.1"), "{control:?}");
    assert!(control.contains("123-45-6789"), "{control:?}");

    let cap = Capture::default();
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(cap.clone(), sc), true),
        event,
    );
    let out = cap.text();
    assert!(
        out.contains("ip=***.***.***.***") && out.contains("ssn=***-**-****"),
        "{out:?}"
    );
    assert!(!out.contains("\x1b["), "{out:?}");
    assert!(!out.contains("192.168.0.1"), "{out:?}");
    assert!(!out.contains("123-45-6789"), "{out:?}");
}

#[test]
fn a_multi_line_private_key_in_one_event_is_redacted() {
    let pem = patterns::rsa_private_key()
        .testable_string()
        .unwrap()
        .to_string();
    let interior: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    assert!(interior.len() >= 10);

    let plain = Capture::default();
    tracing::subscriber::with_default(text_subscriber(plain.clone(), false), || info!("{}", pem));
    let control = plain.text();
    // The whole key is one event, written in one piece.
    assert!(
        control.matches('\n').count() >= pem.lines().count(),
        "{control}"
    );
    assert!(interior.iter().all(|l| control.contains(l)));

    let cap = Capture::default();
    let sc = Scrubber::builder()
        .pattern(patterns::rsa_private_key())
        .build()
        .unwrap();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(cap.clone(), sc), false),
        || info!("{}", pem),
    );
    let out = cap.text();
    for line in &interior {
        assert!(!out.contains(line), "{out}");
    }
    assert!(out.contains("**redacted**"), "{out}");
}

#[test]
fn hits_use_the_log_context() {
    let seen: Arc<Mutex<Vec<Context>>> = Arc::default();
    let s = seen.clone();
    let sc = Scrubber::builder()
        .secret(SECRET)
        .on_hit(move |h| lock(&s).push(h.context.clone()))
        .build()
        .unwrap();
    let cap = Capture::default();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(cap.clone(), sc), false),
        login_event,
    );
    let seen = lock(&seen).clone();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|c| *c == Context::Log), "{seen:?}");
}

#[test]
fn an_observer_that_logs_does_not_deadlock() {
    let held = Held::default();
    let sc = Scrubber::builder()
        .secret(SECRET)
        .on_hit(|_| tracing::info!("nested"))
        .build()
        .unwrap();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(held.clone(), sc), false),
        || info!("outer hunter2-s3cret"),
    );
    let out = String::from_utf8(lock(&held.out).clone()).unwrap();
    assert!(out.contains("outer **redacted**"), "{out}");
    assert!(!out.contains(SECRET), "{out}");
    assert!(!out.contains("nested"), "{out}");
}

#[test]
fn a_writer_made_while_scrubbing_discards_without_calling_the_inner_make_writer() {
    static SMW: OnceLock<ScrubMakeWriter<Held>> = OnceLock::new();
    let held = Held::default();
    let sc = Scrubber::builder()
        .secret(SECRET)
        .on_hit(|_| {
            // Without the guard this would take the lock the outer writer holds.
            let mut w = SMW.get().unwrap().make_writer();
            w.write_all(b"nested hunter2-s3cret\n").unwrap();
            w.flush().unwrap();
        })
        .build()
        .unwrap();
    assert!(SMW.set(ScrubMakeWriter::new(held.clone(), sc)).is_ok());
    {
        let mut w = SMW.get().unwrap().make_writer();
        w.write_all(b"outer hunter2-s3cret\n").unwrap();
    }
    assert_eq!(held.made.load(SeqCst), 1);
    assert_eq!(lock(&held.out).as_slice(), b"outer **redacted**\n");
    // The guard is cleared afterwards: a new writer reaches the inner one.
    drop(SMW.get().unwrap().make_writer());
    assert_eq!(held.made.load(SeqCst), 2);
}

struct PanicWriter;

impl Write for PanicWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("inner writer failed");
    }
    fn flush(&mut self) -> io::Result<()> {
        panic!("inner flush failed");
    }
}

#[test]
fn a_panicking_inner_writer_does_not_unwind() {
    let sub = text_subscriber(ScrubMakeWriter::new(|| PanicWriter, scrubber()), false);
    tracing::subscriber::with_default(sub, || info!("token hunter2-s3cret"));
    // Direct use, including flush and drop.
    let smw = ScrubMakeWriter::new(|| PanicWriter, scrubber());
    let mut w = smw.make_writer();
    w.write_all(b"a hunter2-s3cret\nb").unwrap();
    assert!(w.flush().is_err());
    drop(w);
}

#[test]
fn a_dropped_writer_emits_its_partial_line_scrubbed() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(b"token hunter2-s3cret").unwrap();
    assert!(cap.bytes().is_empty());
    drop(w);
    assert_eq!(cap.text(), "token **redacted**");
}

#[test]
fn flush_keeps_a_partial_line() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(b"a\nb hunter2-").unwrap();
    w.flush().unwrap();
    assert_eq!(cap.text(), "a\n");
    w.write_all(b"s3cret\n").unwrap();
    drop(w);
    assert_eq!(cap.text(), "a\nb **redacted**\n");
}

#[test]
fn crlf_terminators_are_kept() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(b"a hunter2-s3cret\r\n").unwrap();
    drop(w);
    assert_eq!(cap.text(), "a **redacted**\r\n");
}

#[test]
fn large_output_is_processed_in_bounded_chunks() {
    const MIB: usize = 1024 * 1024;
    // A full buffer is scrubbed as one value, so keep its matches under the
    // 10,000 budget: one secret per 220 bytes.
    let filler = format!("b {}\n", "x".repeat(200));
    let pair = format!("a hunter2-s3cret\n{filler}");
    let n = (2 * MIB).div_ceil(pair.len());
    let input = pair.repeat(n);
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    for chunk in input.as_bytes().chunks(4096) {
        w.write_all(chunk).unwrap();
    }
    assert!(cap.bytes().len() >= MIB, "{}", cap.bytes().len());
    drop(w);
    assert!(cap.text() == format!("a **redacted**\n{filler}").repeat(n));
}

#[test]
fn a_multiline_event_over_the_cap_is_replaced_whole() {
    let cap = Capture::default();
    let sc = Scrubber::builder()
        .only(["SshDsaPrivateKey"])
        .on_failure(|_| {})
        .build()
        .unwrap();
    let sub = text_subscriber(ScrubMakeWriter::new(cap.clone(), sc), false);
    let prefix = "x".repeat(1024 * 1024 - 100);
    tracing::subscriber::with_default(sub, || {
        info!(
            "{prefix}\n-----BEGIN PRIVATE KEY-----\n{}\nsynthetic key body\n-----END PRIVATE KEY-----",
            "x".repeat(64)
        );
        info!("after");
    });
    let out = cap.text();
    assert_eq!(out.lines().next(), Some("**redacted**"));
    assert_eq!(out.lines().count(), 2);
    assert!(out.ends_with("after\n"));
}

#[test]
fn an_over_long_line_fails_closed() {
    const MIB: usize = 1024 * 1024;
    let reports: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let r = reports.clone();
    let sc = Scrubber::builder()
        .secret(SECRET)
        .on_failure(move |f: &FailureReport| lock(&r).push((f.label.clone(), f.reason.clone())))
        .build()
        .unwrap();
    let mut input = vec![b'x'; MIB + MIB / 2];
    let at = MIB + MIB / 5;
    input[at..at + SECRET.len()].copy_from_slice(SECRET.as_bytes());
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), sc);
    let mut w = smw.make_writer();
    w.write_all(&input).unwrap();
    drop(w);
    assert!(cap.bytes() == b"**redacted**\n");
    assert_eq!(
        *lock(&reports),
        vec![("writer".to_string(), "line over 1 MiB".to_string())]
    );
}

#[test]
fn input_after_an_over_long_line_resumes_at_the_next_line() {
    const MIB: usize = 1024 * 1024;
    let mut input = vec![b'x'; MIB + 10];
    input.extend_from_slice(b"tail of the long line\nnext hunter2-s3cret\n");
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(&input).unwrap();
    drop(w);
    assert_eq!(cap.text(), "**redacted**\nnext **redacted**\n");
}

#[test]
fn several_json_lines_in_one_write_are_scrubbed_one_by_one() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(b"{\"a\":\"hunter2-s3cret\"}\n{\"b\":1}\n")
        .unwrap();
    drop(w);
    assert_eq!(cap.text(), "{\"a\":\"**redacted**\"}\n{\"b\":1}\n");
}

#[test]
fn an_event_starting_with_a_json_object_still_scrubs_a_multiline_key() {
    let cap = Capture::default();
    let sc = Scrubber::builder()
        .only(["SshDsaPrivateKey"])
        .build()
        .unwrap();
    let sub = tracing_subscriber::fmt()
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_ansi(false)
        .with_writer(ScrubMakeWriter::new(cap.clone(), sc))
        .finish();
    tracing::subscriber::with_default(sub, || {
        info!("{{}}\n-----BEGIN PRIVATE KEY-----\nsynthetic key body\n-----END PRIVATE KEY-----");
    });
    let out = cap.text();
    assert!(out.starts_with("{}\n"));
    assert!(!out.contains("synthetic key body"));
    assert!(out.contains("**redacted**"));
}

#[test]
fn text_and_json_formatters_scrub_a_secret_split_by_colour() {
    let cap = Capture::default();
    let colored = "hunter2-\x1b[31ms3cret\x1b[0m";
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(cap.clone(), scrubber()), false),
        || info!(value = colored, "{colored}"),
    );
    let json = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_writer(ScrubMakeWriter::new(cap.clone(), scrubber()))
        .finish();
    tracing::subscriber::with_default(json, || info!(value = colored, "{colored}"));
    let out = cap.text();
    assert!(!out.contains("hunter2-"));
    assert!(!out.contains("s3cret"));
    assert_eq!(out.matches("**redacted**").count(), 4);
}

#[test]
fn a_duplicate_json_key_cannot_hide_a_secret() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    // The parsed object keeps only the last "level", which is clean.
    w.write_all(b"{\"level\":\"hunter2-s3cret\",\"level\":\"INFO\"}\n")
        .unwrap();
    drop(w);
    let out = cap.text();
    assert!(!out.contains(SECRET), "{out}");
    assert!(out.contains("**redacted**"), "{out}");
}

#[test]
fn an_integer_beyond_u64_cannot_hide_a_secret() {
    let sc = Scrubber::builder().secret("00000777").build().unwrap();
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), sc);
    let mut w = smw.make_writer();
    // Parsed as the float 1e23, whose text no longer holds the digits.
    w.write_all(b"{\"big\":100000000000000000000777}\n")
        .unwrap();
    drop(w);
    let out = cap.text();
    assert!(!out.contains("00000777"), "{out}");
}

#[derive(Clone, Default)]
struct Levels(Arc<Mutex<Vec<tracing::Level>>>);

impl<'a> MakeWriter<'a> for Levels {
    type Writer = io::Sink;
    fn make_writer(&'a self) -> io::Sink {
        io::sink()
    }
    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> io::Sink {
        lock(&self.0).push(*meta.level());
        io::sink()
    }
}

#[test]
fn make_writer_for_forwards_metadata() {
    let levels = Levels::default();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(levels.clone(), scrubber()), false),
        || warn!("careful"),
    );
    assert_eq!(*lock(&levels.0), vec![tracing::Level::WARN]);
}

#[test]
fn a_flattened_field_hidden_by_a_repeated_key_is_redacted() {
    let cap = Capture::default();
    let sub = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .without_time()
        .with_writer(ScrubMakeWriter::new(cap.clone(), scrubber()))
        .finish();
    // fmt writes this field before its own "target" key, which then wins
    // when the line is parsed.
    tracing::subscriber::with_default(sub, || info!(target = "hunter2-s3cret", "m"));
    let out = cap.text();
    assert!(!out.contains(SECRET), "{out}");
    assert!(out.contains("**redacted**"), "{out}");
}

/// Records how the `fmt` layer uses its writers.
#[derive(Clone, Default)]
struct Calls(Arc<Mutex<Vec<String>>>);

struct CallsWriter(Arc<Mutex<Vec<String>>>);

impl Write for CallsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        lock(&self.0).push(format!("write {} lines", text.lines().count()));
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        lock(&self.0).push("flush".into());
        Ok(())
    }
}

impl Drop for CallsWriter {
    fn drop(&mut self) {
        lock(&self.0).push("drop".into());
    }
}

impl<'a> MakeWriter<'a> for Calls {
    type Writer = CallsWriter;
    fn make_writer(&'a self) -> CallsWriter {
        lock(&self.0).push("make".into());
        CallsWriter(self.0.clone())
    }
}

/// The writer relies on this: one fresh writer per event, one write of the
/// whole event, then a drop.
#[test]
fn fmt_writes_each_event_whole_to_a_fresh_writer() {
    let calls = Calls::default();
    tracing::subscriber::with_default(text_subscriber(calls.clone(), false), || {
        info!("one\ntwo\nthree");
        info!("four");
    });
    assert_eq!(
        *lock(&calls.0),
        [
            "make",
            "write 3 lines",
            "drop",
            "make",
            "write 1 lines",
            "drop"
        ]
    );
}

#[test]
fn a_shadowed_key_with_a_unicode_escaped_secret_is_dropped() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    // The first "x" spells the secret with \u escapes; the parsed object keeps
    // only the clean second "x", and the raw text has no literal match.
    let escaped = r"\u0068\u0075nter2-s3cret";
    let line = format!("{{\"x\":\"{escaped}\",\"x\":\"ok\"}}\n");
    w.write_all(line.as_bytes()).unwrap();
    drop(w);
    let out = cap.text();
    assert!(!out.contains(SECRET), "{out}");
    assert!(!out.contains(escaped), "{out}");
    assert!(!out.contains(r"\u0068"), "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
    assert_eq!(v, serde_json::json!({"x": "ok"}));
    assert!(out.ends_with('\n'), "{out}");
}

#[test]
fn an_unchanged_canonical_json_line_passes_through_byte_identical() {
    // Spacing, key order and an escaped backslash before `u` would all change
    // if the line were serialized again.
    let line: &[u8] = b"{\"z\": \"q\\\\u0068 \\\"x\\\"\", \"a\": [1, 2.5, null]}\n";
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(line).unwrap();
    drop(w);
    assert!(cap.bytes() == line, "{}", cap.text());
}

#[test]
fn a_key_in_a_large_event_below_the_cap_is_redacted() {
    const MIB: usize = 1024 * 1024;
    let pem = patterns::rsa_private_key()
        .testable_string()
        .unwrap()
        .to_string();
    let interior: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let filler = "filler line\n".repeat(MIB / 16);
    let cap = Capture::default();
    let sc = Scrubber::builder()
        .pattern(patterns::rsa_private_key())
        .build()
        .unwrap();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(cap.clone(), sc), false),
        || info!("{}\n{}", pem, filler),
    );
    let out = cap.text();
    assert!(out.len() > MIB / 2, "{}", out.len());
    for line in &interior {
        assert!(!out.contains(line), "interior line leaked: {line}");
    }
    assert!(out.contains("**redacted**"));
    assert!(out.trim_end().ends_with("filler line"));
}

#[test]
fn a_changed_json_line_with_an_integer_beyond_u64_fails_closed() {
    let sc = Scrubber::builder()
        .secret(SECRET)
        .secret("12345678901234567890123")
        .build()
        .unwrap();
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), sc);
    let mut w = smw.make_writer();
    w.write_all(b"{\"a\":\"hunter2-s3cret\",\"n\":12345678901234567890123}\n")
        .unwrap();
    drop(w);
    let out = cap.text();
    assert!(!out.contains(SECRET), "{out}");
    // Neither the leading digits nor the float form (`1.2345678901234568e+22`).
    assert!(!out.contains("12345678"), "{out}");
    assert!(!out.contains("1.2345678"), "{out}");
    assert!(out.ends_with('\n'), "{out}");
}

#[test]
fn a_lossy_number_cannot_force_an_escaped_secret_into_raw_output() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(br#"{"a":"\u0068unter2-s3cret","n":12345678901234567890123}"#)
        .unwrap();
    drop(w);
    assert_eq!(cap.text(), r#"{"message":"**redacted**"}"#);
}

#[test]
fn changed_json_does_not_keep_a_secret_spanning_raw_tokens() {
    let sc = Scrubber::builder()
        .secret(SECRET)
        .secret(r#""n":123"#)
        .build()
        .unwrap();
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), sc);
    let mut w = smw.make_writer();
    w.write_all(b"{\"a\":\"hunter2-s3cret\",\"n\":123}\n")
        .unwrap();
    drop(w);
    assert_eq!(cap.text(), "{\"message\":\"**redacted**\"}\n");
}

#[test]
fn a_changed_json_line_with_an_exact_float_is_scrubbed_structurally() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let mut w = smw.make_writer();
    w.write_all(b"{\"a\":\"hunter2-s3cret\",\"n\":-7,\"r\":1.5}\n")
        .unwrap();
    drop(w);
    assert_eq!(cap.text(), "{\"a\":\"**redacted**\",\"n\":-7,\"r\":1.5}\n");
}

/// Each writer's target and what was written to it.
type Written = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Records each writer's target and what was written to it.
#[derive(Clone, Default)]
struct ByTarget(Written);

struct ByTargetWriter(Written, usize);

impl Write for ByTargetWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        lock(&self.0)[self.1].1.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for ByTarget {
    type Writer = ByTargetWriter;
    fn make_writer(&'a self) -> ByTargetWriter {
        unreachable!("the fmt layer calls make_writer_for")
    }
    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> ByTargetWriter {
        let mut seen = lock(&self.0);
        seen.push((meta.target().to_owned(), Vec::new()));
        ByTargetWriter(self.0.clone(), seen.len() - 1)
    }
}

impl ByTarget {
    fn seen(&self) -> Vec<(String, String)> {
        lock(&self.0)
            .iter()
            .map(|(t, b)| (t.clone(), String::from_utf8(b.clone()).unwrap()))
            .collect()
    }
}

fn trace_subscriber(w: ByTarget) -> impl tracing::Subscriber {
    tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(ScrubMakeWriter::new(w, scrubber()))
        .finish()
}

#[test]
fn ureq_wire_traces_are_dropped() {
    let out = ByTarget::default();
    tracing::subscriber::with_default(trace_subscriber(out.clone()), || {
        tracing::trace!(target: "ureq_proto::util", "68 75 6e 74 {SECRET}");
        tracing::trace!(target: "ureq", "{SECRET}");
    });
    assert_eq!(out.seen(), [], "the inner MakeWriter is never asked");
}

#[test]
fn ureq_debug_events_pass_scrubbed() {
    let out = ByTarget::default();
    tracing::subscriber::with_default(trace_subscriber(out.clone()), || {
        tracing::debug!(target: "ureq_proto::util", "token {SECRET}");
    });
    assert_eq!(
        out.seen(),
        [(
            "ureq_proto::util".to_owned(),
            "DEBUG ureq_proto::util: token **redacted**\n".to_owned()
        )]
    );
}

#[test]
fn trace_events_of_other_targets_pass_scrubbed() {
    let out = ByTarget::default();
    tracing::subscriber::with_default(trace_subscriber(out.clone()), || {
        tracing::trace!(target: "app::http", "token {SECRET}");
    });
    assert_eq!(
        out.seen(),
        [(
            "app::http".to_owned(),
            "TRACE app::http: token **redacted**\n".to_owned()
        )]
    );
}

/// ureq logs through `log`. A record bridged by `tracing-log` reaches the
/// writer with the target `log`, so `ScrubMakeWriter` cannot tell it from any
/// other; wrapped in `ScrubLogger`, the bridge drops it first.
#[cfg(feature = "log")]
#[test]
fn bridged_ureq_wire_traces_are_dropped_by_a_wrapped_bridge() {
    use log::Log as _;
    use scrubber::ScrubLogger;

    let record = |level, args: std::fmt::Arguments<'_>| {
        ScrubLogger::new(tracing_log::LogTracer::new(), scrubber()).log(
            &log::Record::builder()
                .level(level)
                .target("ureq_proto::util")
                .args(args)
                .build(),
        );
    };
    let out = ByTarget::default();
    tracing::subscriber::with_default(trace_subscriber(out.clone()), || {
        record(log::Level::Trace, format_args!("68 75 6e 74 {SECRET}"));
        record(log::Level::Debug, format_args!("token {SECRET}"));
    });
    assert_eq!(
        out.seen(),
        [(
            "log".to_owned(),
            "DEBUG ureq_proto::util: token **redacted**\n".to_owned()
        )]
    );
}

#[test]
fn a_literal_ending_in_the_event_terminator_is_scrubbed() {
    let cap = Capture::default();
    let sc = Scrubber::builder()
        .secret("sample-token\r\n")
        .build()
        .unwrap();
    let smw = ScrubMakeWriter::new(cap.clone(), sc);
    smw.make_writer().write_all(b"sample-token\r\n").unwrap();
    smw.make_writer()
        .write_all(b"sample-\x1b[31mtoken\r\n")
        .unwrap();
    assert_eq!(cap.text(), "**redacted**\r\n**redacted**\r\n");
}

#[test]
fn escaped_json_is_protected_in_a_mixed_stream() {
    for prefix in ["plain text\n", "{}\n\n"] {
        let cap = Capture::default();
        let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
        let mut w = smw.make_writer();
        writeln!(
            w,
            "{prefix}{{\"token\":\"\\u0068unter2-s3cret\"}}\npath=C:\\logs"
        )
        .unwrap();
        drop(w);
        let out = cap.text();
        assert!(out.starts_with(prefix), "{out}");
        assert!(out.ends_with("path=C:\\logs\n"), "{out}");
        assert!(out.contains(r#"{"token":"**redacted**"}"#), "{out}");
    }
}

#[test]
fn clean_objects_in_a_mixed_batch_preserve_plain_text_with_backslashes() {
    let cap = Capture::default();
    let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
    let input = b"{}\npath=C:\\logs\n";
    smw.make_writer().write_all(input).unwrap();
    assert_eq!(cap.bytes(), input);
}

#[test]
fn a_mixed_batch_is_redacted_if_a_match_spans_a_json_record_boundary() {
    for pattern in [r"prefix\n\{", r"prefix\n"] {
        let cap = Capture::default();
        let sc = Scrubber::builder()
            .pattern(scrubber::RegexPattern::new("AcrossLines", pattern))
            .secret(SECRET)
            .build()
            .unwrap();
        let smw = ScrubMakeWriter::new(cap.clone(), sc);
        smw.make_writer()
            .write_all(b"prefix\n{\"token\":\"\\u0068unter2-s3cret\"}\n")
            .unwrap();
        assert_eq!(cap.text(), "**redacted**\n");
    }
}

#[test]
fn normalizing_mixed_json_cannot_create_a_secret_across_records() {
    let cap = Capture::default();
    let sc = Scrubber::builder()
        .secret("prefix\n{\"value\":\"clean\"}")
        .build()
        .unwrap();
    let smw = ScrubMakeWriter::new(cap.clone(), sc);
    smw.make_writer()
        .write_all(b"prefix\n{\"value\":\"\\u0063lean\"}\n")
        .unwrap();
    assert_eq!(cap.text(), "**redacted**\n");
}

#[test]
fn deep_json_cannot_expose_escaped_secrets() {
    for depth in [65, 140] {
        let cap = Capture::default();
        let smw = ScrubMakeWriter::new(cap.clone(), scrubber());
        let mut w = smw.make_writer();
        writeln!(
            w,
            "{{\n\"token\":{}\"\\u0068unter2-s3cret\"{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        )
        .unwrap();
        drop(w);
        assert!(!cap.text().contains("unter2-s3cret"), "{:?}", cap.text());
    }
}

#[test]
fn authorization_tabs_in_event_fields_are_redacted_in_both_formats() {
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    let event = || {
        info!(
            auth = "Bearer\tdemo-token",
            basic = "Basic\tdGVzdDpkZW1v",
            "request"
        )
    };
    let text = Capture::default();
    let json = Capture::default();
    tracing::subscriber::with_default(
        text_subscriber(ScrubMakeWriter::new(text.clone(), sc.clone()), false),
        event,
    );
    tracing::subscriber::with_default(
        json_subscriber(ScrubMakeWriter::new(json.clone(), sc)),
        event,
    );
    for out in [text.text(), json.text()] {
        assert!(
            !out.contains("demo-token") && !out.contains("dGVzdDpkZW1v"),
            "{out}"
        );
        assert!(out.contains("request"));
        assert_eq!(out.matches("**redacted**").count(), 2);
    }
}

fn defaults() -> Scrubber {
    Scrubber::builder().with_defaults().build().unwrap()
}

fn secret_fields_event() {
    let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIBugIBAAKBgQDfakeFAKEfakeFAKE";
    info!(
        password = "letmein",
        key,
        url = "redis://:pa!ss@valkey:6379",
        rows = 12,
        "sent Authorization: Bearer demo-token"
    );
}

#[test]
fn the_default_set_redacts_by_name_in_json_events() {
    let cap = Capture::default();
    let sub = json_subscriber(ScrubMakeWriter::new(cap.clone(), defaults()));
    tracing::subscriber::with_default(sub, secret_fields_event);
    let event: serde_json::Value = serde_json::from_str(&cap.text()).expect("still a JSON record");
    assert_eq!(
        event["fields"],
        serde_json::json!({
            "message": "sent Authorization: Bearer **redacted**",
            "password": "**redacted**",
            "key": "**redacted**",
            "url": "redis://:**redacted**@valkey:6379",
            "rows": 12,
        })
    );
}

#[test]
fn the_default_set_redacts_by_name_in_text_events() {
    let cap = Capture::default();
    let sub = text_subscriber(ScrubMakeWriter::new(cap.clone(), defaults()), false);
    tracing::subscriber::with_default(sub, secret_fields_event);
    let out = cap.text();
    assert!(
        out.contains(
            r#"Authorization: Bearer **redacted** password="**redacted**" key="**redacted**"#
        ),
        "{out}"
    );
    assert!(!out.contains("MIIB") && !out.contains("pa!ss"), "{out}");
}

/// The header ends its string. The next field is not the body of a key.
#[test]
fn a_json_event_that_names_a_key_header_is_kept() {
    let cap = Capture::default();
    let sub = json_subscriber(ScrubMakeWriter::new(cap.clone(), defaults()));
    tracing::subscriber::with_default(sub, || {
        info!(
            requestIdentifier = "a",
            "file lacks -----BEGIN RSA PRIVATE KEY-----"
        );
    });
    let event: serde_json::Value = serde_json::from_str(&cap.text()).expect("a JSON record");
    assert_eq!(
        event["fields"],
        serde_json::json!({
            "message": "file lacks -----BEGIN RSA PRIVATE KEY-----",
            "requestIdentifier": "a",
        })
    );
    assert_eq!(event["level"], "INFO");
}

/// The writer scans the JSON it has written once more, and gives up the whole
/// line when something is left. Masks and harmless fields must not count.
#[test]
fn a_json_event_survives_every_marker_and_ordinary_fields() {
    let line = serde_json::json!({
        "password": "letmein", "token": 12, "secret": null, "api_key": ["a-1", "b-2"],
        "client_secret": {"id": 7}, "tokens": [1, 2], "token_count": 3,
        "Authorization": "Basic ZGVtbzpkZW1v", "ip": "203.0.113.9", "token2": "x",
        "session_token": "2001:db8::1", "auth": ["Bearer demo-token"],
        "pair": ["authorization", "Bearer of news"], "password_hash": [[12345]],
    });
    for marker in ["**redacted**", "[hidden value]", "REDACTED", "<gone>", "x"] {
        let sc = Scrubber::builder()
            .with_defaults()
            .redaction(marker)
            .build()
            .unwrap();
        let cap = Capture::default();
        let writer = ScrubMakeWriter::new(cap.clone(), sc);
        writeln!(writer.make_writer(), "{line}").unwrap();
        let out: serde_json::Value = serde_json::from_str(&cap.text())
            .unwrap_or_else(|_| panic!("{marker}: {}", cap.text()));
        assert_eq!(out["password"], marker);
        assert_eq!(out["token"], 12);
        assert_eq!(out["api_key"], serde_json::json!([marker, marker]));
    }
}

#[test]
fn a_json_event_stays_json_when_its_message_ends_at_a_field() {
    for (message, want) in [
        ("Enter password:", "Enter password:"),
        ("missing token: ", "missing token: "),
        ("GET /cb?token=", "GET /cb?token="),
        ("password=", "password="),
        ("password=\"zq9w\"", "password=\"**redacted**\""),
        (
            "key \"api_key\": \"zq9w\"",
            "key \"api_key\": \"**redacted**\"",
        ),
        (
            "token: \"a\", secret: \"b1c2\"",
            "token: \"**redacted**\", secret: \"**redacted**\"",
        ),
        ("password=zq\"9w", "password=**redacted**"),
    ] {
        let cap = Capture::default();
        let sub = json_subscriber(ScrubMakeWriter::new(cap.clone(), defaults()));
        tracing::subscriber::with_default(sub, || info!(rows = 1, "{message}"));
        let event: serde_json::Value = serde_json::from_str(&cap.text())
            .unwrap_or_else(|_| panic!("{message}: {}", cap.text()));
        assert_eq!(event["fields"]["message"], want);
        assert_eq!(event["fields"]["rows"], 1, "{message}");
    }
}
