use std::cell::Cell;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

use log::{Log, Metadata, Record};

use crate::ansi::split_terminator;
use crate::scrubber::is_wire_dump;
use crate::{Context, Scrubber};

thread_local! {
    static IN_LOGGER: Cell<bool> = const { Cell::new(false) };
}

fn without_recursion<T>(fallback: T, run: impl FnOnce() -> T) -> T {
    if IN_LOGGER
        .try_with(|state| state.replace(true))
        .unwrap_or(true)
    {
        return fallback;
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            let _ = IN_LOGGER.try_with(|state| state.set(false));
        }
    }
    let _reset = Reset;
    run()
}

/// A [`log::Log`] wrapper that scrubs every message before the inner logger
/// sees it.
///
/// The message is scrubbed in the [`Context::Log`] context after removing
/// ANSI CSI sequences and their common escaped forms. One trailing `\n` or
/// `\r\n` is preserved. If a literal extends into it, the message becomes the
/// redaction marker. Level, target, module path, file and line are forwarded
/// as they are. Records the inner logger disables are skipped.
///
/// If formatting the arguments returns an error or panics, the record is still
/// forwarded with its metadata and the scrubber's redaction marker as the
/// message. Re-entrant records on the same thread are dropped.
///
/// A panic in the inner logger's `enabled` or `log` does not unwind into the
/// caller; a panicking `enabled` counts as disabled.
///
/// If any crate in the build enables the `log/kv` feature, the record's
/// key-values are dropped rather than forwarded unscrubbed.
///
/// `TRACE` records whose target starts with `ureq` (the HTTP client of the
/// secret providers, and its `ureq_proto`) are dropped: they dump request and
/// response bytes, tokens included, as hex rows that no literal match can
/// find. Its `DEBUG` and higher records are scrubbed like any other.
///
/// ```no_run
/// use scrubber::{ScrubLogger, Scrubber};
///
/// struct Stderr;
/// impl log::Log for Stderr {
///     fn enabled(&self, _: &log::Metadata<'_>) -> bool { true }
///     fn log(&self, r: &log::Record<'_>) { eprintln!("{}: {}", r.level(), r.args()); }
///     fn flush(&self) {}
/// }
///
/// let scrubber = Scrubber::builder().secret("hunter2").build().unwrap();
/// log::set_boxed_logger(Box::new(ScrubLogger::new(Stderr, scrubber))).unwrap();
/// log::set_max_level(log::LevelFilter::Info);
/// ```
pub struct ScrubLogger<L> {
    inner: L,
    scrubber: Scrubber,
}

impl<L> ScrubLogger<L> {
    /// Wrap `inner` so that its messages are scrubbed with `scrubber`.
    pub fn new(inner: L, scrubber: Scrubber) -> Self {
        Self { inner, scrubber }
    }
}

impl<L: Log> ScrubLogger<L> {
    /// The inner logger's `enabled`, false if it panics or if `metadata` is
    /// a ureq wire dump.
    fn inner_enabled(&self, metadata: &Metadata<'_>) -> bool {
        if is_wire_dump(metadata.level() == log::Level::Trace, metadata.target()) {
            return false;
        }
        catch_unwind(AssertUnwindSafe(|| self.inner.enabled(metadata))).unwrap_or_else(|payload| {
            crate::scrubber::discard(payload);
            false
        })
    }

    /// Pass `record` to the inner logger with `message` as its arguments.
    fn forward(&self, record: &Record<'_>, message: &str) {
        // The `_static` setters overwrite the borrowed ones, so call only the
        // one that applies. `format_args!` must be built inside the final
        // expression, or its temporaries do not live long enough (E0716).
        let mut builder = Record::builder();
        builder.metadata(record.metadata().clone());
        builder.line(record.line());
        match record.module_path_static() {
            Some(m) => builder.module_path_static(Some(m)),
            None => builder.module_path(record.module_path()),
        };
        match record.file_static() {
            Some(f) => builder.file_static(Some(f)),
            None => builder.file(record.file()),
        };
        self.inner
            .log(&builder.args(format_args!("{message}")).build());
    }
    fn log_record(&self, record: &Record<'_>) {
        if !self.inner_enabled(record.metadata()) {
            return;
        }
        let formatted = catch_unwind(AssertUnwindSafe(|| {
            let mut text = String::new();
            write!(text, "{}", record.args()).map(|()| text)
        }));
        let scrubbed = match formatted {
            Ok(Ok(text)) => {
                let out = match self.scrubber.ready() {
                    Some(c) => self
                        .scrubber
                        .render_log_record(&c, text.as_bytes(), |body| {
                            self.scrubber.scrub_formatted(&c, body, None, &Context::Log)
                        }),
                    None => {
                        let (_, terminator) = split_terminator(text.as_bytes());
                        [self.scrubber.redaction().as_bytes(), terminator].concat()
                    }
                };
                String::from_utf8(out).unwrap_or_else(|_| self.scrubber.redaction().to_owned())
            }
            Err(payload) => {
                crate::scrubber::discard(payload);
                self.scrubber.redaction().to_string()
            }
            Ok(Err(_)) => self.scrubber.redaction().to_string(),
        };
        let forwarded = catch_unwind(AssertUnwindSafe(|| self.forward(record, &scrubbed)));
        if let Err(payload) = forwarded {
            crate::scrubber::discard(payload);
        }
    }
}

impl<L: Log> Log for ScrubLogger<L> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        without_recursion(false, || self.inner_enabled(metadata))
    }

    fn log(&self, record: &Record<'_>) {
        without_recursion((), || self.log_record(record));
    }

    fn flush(&self) {
        without_recursion((), || self.inner.flush());
    }
}
