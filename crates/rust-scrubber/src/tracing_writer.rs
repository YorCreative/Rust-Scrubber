use crate::ansi::split_terminator;
use std::cell::Cell;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};

use serde_json::Value;
use tracing_core::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

use crate::scrubber::{Compiled, discard, is_wire_dump};
use crate::{__strip_formatted_ansi, Context, FailureReport, Scrubber};

/// Most bytes a [`ScrubWriter`] buffers before it processes what it holds.
const CAP: usize = 1_048_576;

thread_local! {
    /// Set while a `ScrubWriter` on this thread scrubs or writes.
    static IN_SCRUB: Cell<bool> = const { Cell::new(false) };
}

fn in_scrub() -> bool {
    IN_SCRUB.try_with(Cell::get).unwrap_or(false)
}

fn set_in_scrub(on: bool) -> bool {
    IN_SCRUB.try_with(|c| c.replace(on)).unwrap_or(false)
}

/// A [`MakeWriter`] for `tracing-subscriber`'s `fmt` layer that scrubs every
/// formatted event before the inner writer sees it.
///
/// Hits are reported in the [`Context::Log`] context.
///
/// - **One event is one value.** The `fmt` layer formats a whole event, makes
///   one writer, writes the event to it in one piece, and drops it. The writer
///   scrubs what it holds when it is dropped, so a value that spans several
///   lines, such as a PEM key in a message, is scrubbed as a whole. A shared
///   writer also handles streams of newline-delimited JSON objects.
/// - **JSON.** A line that parses as a JSON object is scrubbed key by key and
///   leaf by leaf. Its original bytes are written only if the parsed value is
///   unchanged, its raw text has no match, and its raw text has no `\u` or
///   `\/` escape. Otherwise it is serialized again, in `serde_json`'s key
///   order unless the `preserve_order` feature is on, or scrubbed as text
///   when only its raw form matched. What comes out is a JSON object. If no
///   part of the line can be shown safely, it is `{"message":"<marker>"}`. In
///   mixed output the writer can scrub escaped JSON objects on their own
///   lines, provided no match spans the boundaries. If such an object cannot be decoded safely, the writer
///   replaces the batch with the marker. Other input is scrubbed as text.
/// - **No colour.** ANSI CSI sequences, including the spellings used by the
///   formatter for escaped ESC bytes, are removed before text is scrubbed.
///   Use `.with_ansi(false)` on the layer.
/// - **Buffer cap.** An event larger than 1 MiB (1,048,576 bytes) is replaced
///   with one redaction marker and a newline. The writer reports a
///   [`FailureReport`] with label `writer` and discards the rest of that event.
/// - **Shared writers.** A writer obtained via `make_writer()` treats input as
///   a line stream. [`flush`](io::Write::flush) writes complete lines and
///   keeps a partial one. At 1 MiB it does the same automatically, replacing
///   any oversized line. Use a fresh event writer via `make_writer_for()`
///   for multiline records that require whole-event redaction.
/// - **Nested events.** An event logged on the same thread while a writer is
///   scrubbing, for example from an [`on_hit`](crate::ScrubberBuilder::on_hit)
///   or [`on_failure`](crate::ScrubberBuilder::on_failure) observer, is
///   dropped. This prevents deadlock and recursion.
/// - **Loaded secrets.** Each unit (what one flush, full buffer or drop
///   writes) is scrubbed against one snapshot of the scrubber's set. While
///   secrets are loading, or after they failed to load, the unit is written
///   as the redaction marker followed by its line terminator.
/// - **Panics.** A panic while scrubbing or in the inner writer does not
///   unwind into the caller. The writer tries once to write the redaction
///   marker in place of the affected output.
/// - **HTTP wire dumps.** A `TRACE` event whose target starts with `ureq`
///   (the HTTP client of the secret providers, and its `ureq_proto`) is
///   dropped: it dumps request and response bytes, tokens included, as hex
///   rows that no literal match can find. ureq logs through the `log`
///   crate, and an event bridged from `log` by `tracing-log` reaches the
///   writer with the target `log`, so it is not caught here. Wrap the bridge
///   in `ScrubLogger` (`log` feature), as
///   `ScrubLogger::new(LogTracer::new(), scrubber)`, to drop those records
///   before they are bridged. Install the subscriber with
///   `tracing::subscriber::set_global_default` as below so that
///   `tracing_subscriber` does not install an unwrapped bridge via `.init()`.
///
/// ```no_run
/// use scrubber::{ScrubMakeWriter, Scrubber};
///
/// let scrubber = Scrubber::builder().with_defaults().build().unwrap();
/// let subscriber = tracing_subscriber::fmt()
///     .with_ansi(false)
///     .with_writer(ScrubMakeWriter::new(std::io::stderr, scrubber))
///     .finish();
/// tracing::subscriber::set_global_default(subscriber).unwrap();
/// ```
pub struct ScrubMakeWriter<M> {
    inner: M,
    scrubber: Scrubber,
}

impl<M> ScrubMakeWriter<M> {
    /// Wrap `inner` so that everything written through it is scrubbed with
    /// `scrubber`.
    pub fn new(inner: M, scrubber: Scrubber) -> Self {
        Self { inner, scrubber }
    }

    fn writer<W: io::Write>(&self, event: bool, make: impl FnOnce() -> W) -> ScrubWriter<'_, W> {
        // A nested event must not reach the inner `MakeWriter`, which may be
        // waiting on a lock the outer writer holds.
        let inner = if in_scrub() { None } else { Some(make()) };
        self.writer_to(inner, event)
    }

    /// A writer to `inner`; with `None` it discards what it is given.
    fn writer_to<W: io::Write>(&self, inner: Option<W>, event: bool) -> ScrubWriter<'_, W> {
        ScrubWriter {
            inner,
            scrubber: &self.scrubber,
            buf: Vec::new(),
            event,
            skipping: false,
        }
    }
}

impl<'a, M: MakeWriter<'a>> MakeWriter<'a> for ScrubMakeWriter<M> {
    type Writer = ScrubWriter<'a, M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        self.writer(false, || self.inner.make_writer())
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        // Drop it without asking the inner `MakeWriter` for a writer.
        if is_wire_dump(*meta.level() == Level::TRACE, meta.target()) {
            return self.writer_to(None, true);
        }
        self.writer(true, || self.inner.make_writer_for(meta))
    }
}

/// The writer made by [`ScrubMakeWriter`]. It buffers what it is given and
/// writes it scrubbed when it is flushed, when its buffer is full, and when it
/// is dropped.
pub struct ScrubWriter<'a, W: io::Write> {
    /// `None` for a writer made while another was scrubbing; it discards.
    inner: Option<W>,
    scrubber: &'a Scrubber,
    buf: Vec<u8>,
    /// Whether this writer holds one whole event.
    event: bool,
    /// Discarding the rest of an overlong event or line.
    skipping: bool,
}

impl<W: io::Write> ScrubWriter<'_, W> {
    /// Make room in a full buffer: write everything through the last line
    /// break as one unit, as `flush` does, or fail closed when there is none.
    fn drain_full(&mut self) -> io::Result<()> {
        if !self.event {
            if let Some(last) = self.buf.iter().rposition(|&b| b == b'\n') {
                let done = self.take_through(last);
                return self.emit(&done);
            }
        }
        self.buf.clear();
        self.skipping = true;
        let scrubber = self.scrubber;
        let reason = if self.event {
            "event over 1 MiB"
        } else {
            "line over 1 MiB"
        };
        self.guarded(b"\n", |inner| {
            scrubber.report(&FailureReport {
                label: "writer".into(),
                reason: reason.into(),
            });
            write_marker(inner, scrubber, b"\n")
        })
    }

    /// Remove and return the buffer up to and including index `last`.
    fn take_through(&mut self, last: usize) -> Vec<u8> {
        let tail = self.buf.split_off(last + 1);
        std::mem::replace(&mut self.buf, tail)
    }

    /// Scrub one unit and write it to the inner writer.
    fn emit(&mut self, unit: &[u8]) -> io::Result<()> {
        let scrubber = self.scrubber;
        let event = self.event;
        let (_, terminator) = split_terminator(unit);
        self.guarded(terminator, |inner| {
            // One snapshot per unit. While secrets are loading, or after they
            // failed to load, the whole unit becomes the marker.
            let Some(compiled) = scrubber.ready() else {
                return write_marker(inner, scrubber, terminator);
            };
            for part in parts(unit, event) {
                inner.write_all(&scrub_unit(scrubber, &compiled, part))?;
            }
            Ok(())
        })
    }

    /// Run `f` on the inner writer with `IN_SCRUB` set. If it panics, try once
    /// to write the marker and `terminator` instead.
    fn guarded(
        &mut self,
        terminator: &[u8],
        f: impl FnOnce(&mut W) -> io::Result<()>,
    ) -> io::Result<()> {
        let scrubber = self.scrubber;
        let Some(inner) = self.inner.as_mut() else {
            return Ok(());
        };
        let was = set_in_scrub(true);
        let result = match catch_unwind(AssertUnwindSafe(|| f(&mut *inner))) {
            Ok(result) => result,
            Err(payload) => {
                discard(payload);
                match catch_unwind(AssertUnwindSafe(|| {
                    write_marker(&mut *inner, scrubber, terminator)
                })) {
                    Ok(result) => result,
                    Err(payload) => {
                        discard(payload);
                        Err(io::Error::other("inner writer panicked"))
                    }
                }
            }
        };
        set_in_scrub(was);
        result
    }
}

impl<W: io::Write> io::Write for ScrubWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.inner.is_none() || data.is_empty() {
            return Ok(data.len());
        }
        if self.buf.len() >= CAP {
            self.drain_full()?;
        }
        if self.skipping {
            if self.event {
                return Ok(data.len());
            }
            return Ok(match data.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    self.skipping = false;
                    i + 1
                }
                None => data.len(),
            });
        }
        let n = data.len().min(CAP - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    /// Flush the inner writer. A line stream first writes complete lines.
    fn flush(&mut self) -> io::Result<()> {
        if !self.event {
            if let Some(last) = self.buf.iter().rposition(|&b| b == b'\n') {
                let done = self.take_through(last);
                self.emit(&done)?;
            }
        }
        let Some(inner) = self.inner.as_mut() else {
            return Ok(());
        };
        catch_unwind(AssertUnwindSafe(|| inner.flush())).unwrap_or_else(|payload| {
            discard(payload);
            Err(io::Error::other("inner writer panicked"))
        })
    }
}

impl<W: io::Write> Drop for ScrubWriter<'_, W> {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            let rest = std::mem::take(&mut self.buf);
            let _ = self.emit(&rest);
        }
        if let Some(inner) = self.inner.take() {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(move || drop(inner))) {
                discard(payload);
            }
        }
    }
}

fn write_marker(
    inner: &mut impl io::Write,
    scrubber: &Scrubber,
    terminator: &[u8],
) -> io::Result<()> {
    let mut out = scrubber.redaction().as_bytes().to_vec();
    out.extend_from_slice(terminator);
    inner.write_all(&out)
}

/// Only an explicitly shared stream can hold several JSON records.
fn parts(unit: &[u8], event: bool) -> Vec<&[u8]> {
    if !event && split_terminator(unit).0.contains(&b'\n') {
        let lines = unit.split_inclusive(|&byte| byte == b'\n');
        if lines
            .clone()
            .all(|line| parse_object(split_terminator(line).0).is_some())
        {
            return lines.collect();
        }
    }
    vec![unit]
}

/// Scrub one unit, keeping its terminator.
fn scrub_unit(scrubber: &Scrubber, c: &Compiled, unit: &[u8]) -> Vec<u8> {
    scrubber.render_log_record(c, unit, |body| match parse_object(body) {
        Some(value) => scrub_json_line(scrubber, c, body, &value),
        None => scrub_mixed(scrubber, c, body),
    })
}

/// Handle escaped JSON records embedded in a text batch. Keep the text
/// together between those records so multiline matches still work.
fn scrub_mixed(scrubber: &Scrubber, c: &Compiled, body: &[u8]) -> Vec<u8> {
    let Some(last_escape) = body.iter().rposition(|&b| b == b'\\') else {
        return scrub_text(scrubber, c, body);
    };
    let marker = scrubber.redaction();
    let mut objects = Vec::new();
    let mut start = 0;
    for line in body.split_inclusive(|&b| b == b'\n') {
        let end = start + line.len();
        if start > last_escape {
            break;
        }
        let (content, _) = split_terminator(line);
        let stripped = __strip_formatted_ansi(content);
        if stripped.trim_ascii_start().starts_with(b"{") {
            match parse_object(content) {
                Some(value) if content.contains(&b'\\') => objects.push((start..end, value)),
                Some(_) => {}
                // The object could continue onto another line or exceed
                // serde_json's limits. Raw matching cannot see decoded escapes.
                None => return marker.as_bytes().to_vec(),
            }
        }
        start = end;
    }
    if objects.is_empty() {
        return scrub_text(scrubber, c, body);
    }

    // Splitting detaches each piece's line ending. Include those boundaries
    // so we detect matches that extend into a separator.
    let mut cuts = Vec::new();
    for (range, _) in &objects {
        cuts.extend([
            split_terminator(&body[..range.start]).0.len(),
            range.start,
            range.start + split_terminator(&body[range.clone()]).0.len(),
            range.end,
        ]);
    }
    cuts.sort_unstable();
    let stripped = __strip_formatted_ansi(body);
    if !matches_stay_within_parts(scrubber, c, body, &cuts)
        || (stripped.as_ref() != body
            && !c
                .scan(marker, &stripped)
                .inspect_err(|failure| scrubber.report(failure))
                .is_ok_and(|found| found.spans.is_empty()))
    {
        return marker.as_bytes().to_vec();
    }

    let mut out = Vec::with_capacity(body.len());
    cuts.clear();
    let mut start = 0;
    let render_text = |text: &[u8]| scrub_text(scrubber, c, text);
    for (range, value) in objects {
        out.extend(scrubber.render_log_record(c, &body[start..range.start], render_text));
        cuts.push(out.len());
        out.extend(scrubber.render_log_record(c, &body[range.clone()], |json| {
            scrub_json_line(scrubber, c, json, &value)
        }));
        cuts.push(out.len());
        start = range.end;
    }
    out.extend(scrubber.render_log_record(c, &body[start..], render_text));
    // Rendering can change record bytes and introduce a match across a cut.
    if matches_stay_within_parts(scrubber, c, &out, &cuts) {
        out
    } else {
        marker.as_bytes().to_vec()
    }
}

/// Check that splitting at the given sorted offsets keeps every match intact.
fn matches_stay_within_parts(
    scrubber: &Scrubber,
    c: &Compiled,
    body: &[u8],
    cuts: &[usize],
) -> bool {
    c.scan(scrubber.redaction(), body)
        .inspect_err(|failure| scrubber.report(failure))
        .is_ok_and(|found| {
            found.spans.iter().all(|span| {
                let next_cut = cuts.partition_point(|&cut| cut <= span.start);
                cuts.get(next_cut).is_none_or(|&cut| cut >= span.end)
            })
        })
}

/// `body` as a JSON object, if it is one.
fn parse_object(body: &[u8]) -> Option<Value> {
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    match serde_json::from_str(text) {
        Ok(value @ Value::Object(_)) => Some(value),
        _ => None,
    }
}

/// Scrub one JSON record. What comes out is a JSON object again.
fn scrub_json_line(scrubber: &Scrubber, c: &Compiled, body: &[u8], value: &Value) -> Vec<u8> {
    let (scrubbed, changed) = scrubber.scrub_json_with(c, value, &Context::Log);
    if changed {
        // A rewritten number may hide a match in its original digits.
        return if has_rewritten_number(body) {
            json_marker(scrubber)
        } else {
            render_json(scrubber, c, &scrubbed)
        };
    }
    // The parsed value can hide bytes of the line: a repeated key keeps only
    // its last value, and an integer beyond 64 bits becomes a float. Keep the
    // line only if its text has no match either, and has no escape that could
    // spell a hidden value in a form the scan does not see.
    if !has_non_canonical_escape(body) {
        let text = scrub_text(scrubber, c, body);
        if text == body || parse_object(&text).is_some() {
            return text;
        }
    }
    // Serializing the parsed value drops what it hides.
    render_json(scrubber, c, value)
}

/// The record for a value whose strings and numbers are clean. A match that is
/// left spans several of them, so the whole record gives way to the marker.
fn render_json(scrubber: &Scrubber, c: &Compiled, value: &Value) -> Vec<u8> {
    match serde_json::to_vec(value) {
        Ok(out)
            if c.scan_json(scrubber.redaction(), &out)
                .is_ok_and(|found| found.spans.is_empty()) =>
        {
            out
        }
        _ => json_marker(scrubber),
    }
}

/// A JSON object that stands for a record that cannot be shown.
fn json_marker(scrubber: &Scrubber) -> Vec<u8> {
    serde_json::json!({ "message": scrubber.redaction() })
        .to_string()
        .into_bytes()
}

/// Detect numeric spellings serde_json will rewrite, including rounded large
/// integers. Input is already valid JSON. Ignore digits inside string tokens.
fn has_rewritten_number(mut rest: &[u8]) -> bool {
    while let Some((&byte, tail)) = rest.split_first() {
        match byte {
            b'"' => {
                let mut string = tail.iter();
                while let Some(&byte) = string.next() {
                    match byte {
                        b'"' => break,
                        b'\\' => {
                            string.next();
                        }
                        _ => {}
                    }
                }
                rest = string.as_slice();
            }
            b'-' | b'0'..=b'9' => {
                let len = 1 + tail
                    .iter()
                    .take_while(|&&b| matches!(b, b'0'..=b'9' | b'.' | b'-' | b'+' | b'e' | b'E'))
                    .count();
                let (token, after) = rest.split_at(len);
                if !serde_json::from_slice::<serde_json::Number>(token)
                    .is_ok_and(|n| n.to_string().as_bytes() == token)
                {
                    return true;
                }
                rest = after;
            }
            _ => rest = tail,
        }
    }
    false
}

/// Whether the JSON text holds a `\u` or `\/` escape. An escaped backslash
/// (`\\`) is skipped whole, so the `u` in `\\u` does not count.
fn has_non_canonical_escape(body: &[u8]) -> bool {
    let mut bytes = body.iter();
    while let Some(&b) = bytes.next() {
        if b == b'\\' && matches!(bytes.next(), Some(b'u' | b'/')) {
            return true;
        }
    }
    false
}

fn scrub_text(scrubber: &Scrubber, c: &Compiled, body: &[u8]) -> Vec<u8> {
    scrubber.scrub_formatted(c, body, None, &Context::Log)
}
