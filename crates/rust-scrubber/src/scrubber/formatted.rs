//! Redaction of formatted records. CSI removal can both reveal matches and
//! hide them, so keep the coverage of both scans in one coordinate system.

use std::ops::Range;

use super::{Compiled, Found, Scrubber, Surroundings};
use crate::ansi::{__strip_formatted_ansi, original_offsets, split_terminator, stripped_offsets};
use crate::spans::{Span, merge_spans};
use crate::{Context, FailureReport};

impl<'a> Found<'a> {
    fn protect(&mut self, range: Range<usize>, marker: &'a str) {
        if !range.is_empty() {
            self.spans.push(Span {
                start: range.start,
                end: range.end,
                replacement: marker,
            });
        }
    }

    fn replace_whole(&mut self, len: usize, marker: &'a str) {
        self.hits.clear();
        self.spans.clear();
        self.protect(0..len, marker);
    }

    /// A joined private key needs a single match covering its interior.
    fn covers_interior(&self, body: &[u8]) -> bool {
        let mut breaks = body.iter().enumerate().filter(|(_, b)| **b == b'\n');
        let Some((first, _)) = breaks.next() else {
            return false;
        };
        let last = breaks.next_back().map_or(first, |(i, _)| i);
        self.spans.iter().any(|s| s.start <= first && s.end > last)
    }
}

impl Compiled {
    /// Count matches on the visible text once. The original scan protects
    /// bytes that would otherwise escape detection after stripping.
    fn scan_formatted<'a>(
        &'a self,
        marker: &'a str,
        raw: &[u8],
        clean: &[u8],
        terminator_len: usize,
        joined_block: bool,
        around: &Surroundings<'_>,
    ) -> Result<Found<'a>, FailureReport> {
        let body = &clean[..clean.len() - terminator_len];
        let mut found = self.scan_in(marker, body, around)?;
        // Mandatory ranges and merged raw spans cannot stand in for a
        // single detector that protects an entire joined block.
        if joined_block && !found.covers_interior(body) {
            found.replace_whole(body.len(), marker);
            return Ok(found);
        }
        if raw.len() != clean.len() {
            let raw_body = &raw[..raw.len() - terminator_len];
            let mut raw_offset = original_offsets(raw_body);
            let raw_blocks: Vec<_> = around
                .blocks
                .iter()
                .map(|r| raw_offset(r.start)..raw_offset(r.end))
                .collect();
            let mut original = self.scan_in(
                marker,
                raw_body,
                &Surroundings {
                    blocks: &raw_blocks,
                    ..*around
                },
            )?;
            if let Some(range) = self.literals.terminator_match(raw, raw_body.len()) {
                original.protect(range, marker);
            }
            // Merging first gives ordered, non-overlapping endpoints. No
            // per-byte offset table is needed, even for whole-file input.
            let mut offset = stripped_offsets(raw_body);
            for span in merge_spans(original.spans, marker) {
                found.protect(offset(span.start)..offset(span.end), span.replacement);
            }
        }
        Ok(found)
    }
}

impl Scrubber {
    /// Render a body and keep its original line ending. Check literals against
    /// the full record before handing the body to the renderer.
    #[cfg(any(feature = "tracing", feature = "log"))]
    pub(crate) fn render_log_record(
        &self,
        c: &Compiled,
        unit: &[u8],
        render: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        if unit.is_empty() {
            return Vec::new();
        }
        let (body, terminator) = split_terminator(unit);
        let mut out = if c
            .literals
            .formatted_match_crosses_terminator(unit, body.len())
        {
            self.redaction().as_bytes().to_vec()
        } else {
            render(body)
        };
        out.extend_from_slice(terminator);
        out
    }

    /// Text from logging formatters and decoded JSON keys and values. `key`
    /// is the JSON key that a value belongs to.
    #[cfg(any(feature = "json", feature = "log"))]
    pub(crate) fn scrub_formatted(
        &self,
        c: &Compiled,
        raw: &[u8],
        key: Option<&[u8]>,
        context: &Context,
    ) -> Vec<u8> {
        let around = Surroundings {
            key,
            ..Surroundings::default()
        };
        let clean = __strip_formatted_ansi(raw);
        let result = c
            .scan_formatted(self.redaction(), raw, &clean, 0, false, &around)
            .map(|found| match std::str::from_utf8(&clean) {
                Ok(text) => found.widen(text),
                Err(_) => found,
            });
        self.render_bytes(&clean, context, result)
    }

    /// CLI support. The caller locates mandatory key ranges on the stripped
    /// body before any replacements change the input.
    #[doc(hidden)]
    pub fn __scrub_record(
        &self,
        unit: &[u8],
        joined_block: bool,
        protected: impl FnOnce(&[u8]) -> Vec<Range<usize>>,
    ) -> Vec<u8> {
        let clean = __strip_formatted_ansi(unit);
        let (_, terminator) = split_terminator(unit);
        let body = &clean[..clean.len() - terminator.len()];
        let marker = self.redaction();
        let mut out = if let Some(c) = self.ready() {
            let ranges = protected(body);
            if ranges.iter().any(|r| body.get(r.clone()).is_none())
                || ranges.windows(2).any(|pair| pair[0].end > pair[1].start)
            {
                return [marker.as_bytes(), terminator].concat();
            }
            let result = c
                .scan_formatted(
                    marker,
                    unit,
                    &clean,
                    terminator.len(),
                    joined_block,
                    &Surroundings {
                        blocks: &ranges,
                        ..Surroundings::default()
                    },
                )
                .map(|mut found| {
                    for range in ranges {
                        found.protect(range, marker);
                    }
                    if let Some(range) = c.literals.terminator_match(&clean, body.len()) {
                        found.protect(range, marker);
                    }
                    found
                });
            self.render_bytes(body, &Context::Manual, result)
        } else {
            marker.as_bytes().to_vec()
        };
        out.extend_from_slice(terminator);
        out
    }
}
