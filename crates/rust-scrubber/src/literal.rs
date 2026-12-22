//! Literal secret matching, without regard to letter case or to composed and
//! decomposed characters. Overlapping occurrences of one secret merge into a
//! single run.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
use std::ops::Range;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, BuildError, MatchKind};
use unicode_normalization::{UnicodeNormalization, char::canonical_combining_class};
use zeroize::Zeroizing;

/// One literal to look for. The value is wiped from memory when dropped.
pub(crate) struct LiteralEntry {
    pub hit_name: &'static str,
    pub value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for LiteralEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiteralEntry")
            .field("hit_name", &self.hit_name)
            .field("len", &self.value.len())
            .finish()
    }
}

/// A set of literals matched in one pass.
///
/// Entry indices are positions in the `entries` vector given to [`LiteralSet::new`]
/// after empty values and folded duplicates are dropped. [`len`](Self::len), [`hit_name`](Self::hit_name)
/// and the index passed to the `for_each_run` callback all use that numbering.
///
/// Each valid UTF-8 value is also matched in its Rust Debug-escaped and
/// JSON-escaped forms, including when a formatter escapes an already escaped
/// field. A form whose combining marks are not in canonical order is also
/// matched in its own order, see [`FoldedText::source_order`]. The variants are
/// extra automaton patterns that map back to their entry.
pub(crate) struct LiteralSet {
    /// Values that are valid UTF-8, folded. They are searched in folded text.
    text: Automaton,
    /// Other values, which are searched in the bytes as they are.
    bytes: Automaton,
    hit_names: Vec<&'static str>,
    /// Longest automaton pattern for each entry, in searched bytes.
    max_lengths: Vec<usize>,
    /// The most bytes that a literal which might extend into a record
    /// terminator can take up.
    max_terminated_len: usize,
}

/// ASCII case is left to the automaton, so ASCII text needs no folded copy.
struct Automaton {
    search: Option<AhoCorasick>,
    /// Entry index by pattern id.
    targets: Vec<usize>,
}

impl Automaton {
    fn new(patterns: &[(usize, Zeroizing<Vec<u8>>)]) -> Result<Self, BuildError> {
        let search = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(patterns.iter().map(|(_, p)| p.as_slice()))?,
            )
        };
        Ok(Self {
            search,
            targets: patterns.iter().map(|(target, _)| *target).collect(),
        })
    }

    /// Call `f(target, range)` for each occurrence, in order of its end.
    fn for_each(&self, hay: &[u8], f: &mut dyn FnMut(usize, Range<usize>)) {
        if let Some(search) = &self.search {
            for m in search.find_overlapping_iter(hay) {
                f(self.target(&m), m.range());
            }
        }
    }

    fn target(&self, m: &aho_corasick::Match) -> usize {
        self.targets[m.pattern().as_usize()]
    }
}

/// A folding can shrink a character from three bytes (the Kelvin sign) to one.
const MAX_SHRINK: usize = 3;

/// Characters that differ only in case or composition become the same ones:
/// decompose and lowercase first so both forms of sharp S expand to ss.
/// The upper/lower round trip also unites final and ordinary Greek sigma.
fn folded(chars: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    chars
        .nfd()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .nfd()
}

/// Like [`folded`], with the combining marks in the order they have in `text`.
fn folded_in_order(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars().flat_map(|c| folded(std::iter::once(c)))
}

/// A value as it is compared: folded if it is valid UTF-8.
fn fold(value: &[u8]) -> Zeroizing<Vec<u8>> {
    match std::str::from_utf8(value) {
        Ok(text) => collect(|| folded(text.chars())),
        Err(_) => Zeroizing::new(value.to_ascii_lowercase()),
    }
}

/// The text of `chars`. The buffer is sized first, so no copy of the value is
/// left behind in freed memory.
fn collect<I: Iterator<Item = char>>(chars: impl Fn() -> I) -> Zeroizing<Vec<u8>> {
    let len = chars().map(char::len_utf8).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    let mut buf = [0u8; 4];
    for c in chars() {
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    out
}

/// A folded copy of some text, with the way back to the original offsets.
struct FoldedText {
    bytes: Vec<u8>,
    /// The text with its combining marks in their original order, if that
    /// differs. A mark that follows a literal can sort into it.
    source_order: Option<Vec<u8>>,
    pieces: Vec<Piece>,
}

/// A part of the text: either bytes that were copied one to one, or one
/// character with the combining marks after it, folded as a whole.
struct Piece {
    folded: usize,
    original: usize,
    copied: bool,
}

impl FoldedText {
    fn new(hay: &[u8]) -> Self {
        let mut out = Self {
            bytes: Vec::with_capacity(hay.len() + hay.len() / 2),
            source_order: None,
            pieces: Vec::new(),
        };
        let mut at = 0;
        for chunk in hay.utf8_chunks() {
            out.push_text(at, chunk.valid());
            at += chunk.valid().len();
            out.push_copy(at, chunk.invalid());
            at += chunk.invalid().len();
        }
        out.push_piece(at, true);
        out.finish_source_order();
        out
    }

    fn finish_source_order(&mut self) {
        if let Some(other) = &mut self.source_order {
            other.extend_from_slice(&self.bytes[other.len()..]);
        }
    }

    fn push_piece(&mut self, original: usize, copied: bool) {
        self.pieces.push(Piece {
            folded: self.bytes.len(),
            original,
            copied,
        });
    }

    fn push_copy(&mut self, at: usize, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.push_piece(at, true);
            self.bytes.extend_from_slice(bytes);
        }
    }

    fn push_text(&mut self, offset: usize, text: &str) {
        let is_mark = |c: char| canonical_combining_class(c) != 0;
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            let mut ascii = rest.bytes().take_while(u8::is_ascii).count();
            if ascii > 0 && rest[ascii..].starts_with(is_mark) {
                ascii -= 1;
            }
            self.push_copy(offset + at, &rest.as_bytes()[..ascii]);
            at += ascii;
            let rest = &text[at..];
            let Some(first) = rest.chars().next() else {
                break;
            };
            let first = first.len_utf8();
            let marks = rest[first..]
                .find(|c| !is_mark(c))
                .unwrap_or(rest.len() - first);
            let character = &rest[..first + marks];
            self.push_piece(offset + at, false);
            let start = self.bytes.len();
            let mut buf = [0u8; 4];
            for c in folded(character.chars()) {
                self.bytes
                    .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            if marks > 0 {
                // Decompose each scalar independently. The resulting bytes
                // have the same length and map to the same original piece.
                let mut pos = start;
                for c in folded_in_order(character) {
                    let part = c.encode_utf8(&mut buf).as_bytes();
                    let end = pos + part.len();
                    if self.bytes[pos..end] != *part {
                        let other = self.source_order.get_or_insert_with(Vec::new);
                        other.extend_from_slice(&self.bytes[other.len()..pos]);
                        other.extend_from_slice(part);
                    }
                    pos = end;
                }
                debug_assert_eq!(pos, self.bytes.len());
            }
            at += character.len();
        }
    }

    fn original_start(&self, at: usize) -> usize {
        let piece = &self.pieces[self.pieces.partition_point(|p| p.folded <= at) - 1];
        piece.original + if piece.copied { at - piece.folded } else { 0 }
    }

    /// The original range of a match, with the whole of a character that it
    /// has only a part of.
    fn original(&self, range: Range<usize>) -> Range<usize> {
        let start = self.original_start(range.start);
        let index = self.pieces.partition_point(|p| p.folded <= range.end) - 1;
        let last = &self.pieces[index];
        let end = if last.copied || last.folded == range.end {
            last.original + (range.end - last.folded)
        } else {
            self.pieces[index + 1].original
        };
        start..end
    }
}

impl fmt::Debug for LiteralSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiteralSet")
            .field("len", &self.hit_names.len())
            .field(
                "patterns",
                &(self.text.targets.len() + self.bytes.targets.len()),
            )
            .finish()
    }
}

/// The value as Rust's `{:?}` writes a `&str`, without the surrounding quotes.
///
/// A character escapes to at most 10 bytes (`\u{10ffff}`), so the buffer is
/// sized for the worst case plus the quotes and never reallocates: no copy of
/// the value is left behind in freed memory.
fn debug_form(s: &str) -> Zeroizing<Vec<u8>> {
    let mut quoted = Zeroizing::new(String::with_capacity(s.len() * 10 + 2));
    // Writing to a `String` cannot fail.
    let _ = write!(quoted, "{s:?}");
    // Reuse the buffer: drop the closing quote, then shift out the opening one.
    let mut bytes = Zeroizing::new(std::mem::take(&mut *quoted).into_bytes());
    bytes.pop();
    bytes.remove(0);
    bytes
}

/// The value as a JSON string body: `"` `\` and control characters escaped,
/// `/` and non-ASCII left alone.
fn json_form(s: &str) -> Zeroizing<Vec<u8>> {
    let len = s
        .bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 8 | 12 => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let n = c as usize;
                out.extend_from_slice(b"\\u00");
                out.push(HEX[n >> 4]);
                out.push(HEX[n & 0xf]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out
}

/// One folded form of a value to look for.
struct Form {
    canonical: Zeroizing<Vec<u8>>,
    /// The form with its combining marks in their own order, if that differs.
    source_order: Option<Zeroizing<Vec<u8>>>,
}

impl Form {
    fn new(text: &[u8]) -> Self {
        let canonical = fold(text);
        let source_order = std::str::from_utf8(text)
            .ok()
            .map(|text| collect(|| folded_in_order(text)))
            .filter(|other| *other != canonical);
        Self {
            canonical,
            source_order,
        }
    }
}

/// The folded forms to look for: the value itself, then its escaped forms that
/// differ from it and from each other. Debug formatting escapes a combining
/// mark but not a composed character, so it has a form for each.
fn forms(value: &str) -> Vec<Form> {
    let collect = |chars: &mut dyn Iterator<Item = char>| {
        let mut out = Zeroizing::new(String::with_capacity(value.len() * MAX_SHRINK));
        out.extend(chars);
        out
    };
    let composed = collect(&mut value.nfc());
    let decomposed = collect(&mut value.nfd());
    let mut out = vec![Form::new(value.as_bytes())];
    let escaped = [
        debug_form(value),
        json_form(value),
        debug_form(&composed),
        debug_form(&decomposed),
        // A later Debug formatter will escape combining marks left intact
        // by JSON, so both spellings matter even if the first pass folds alike.
        json_form(&composed),
        json_form(&decomposed),
    ];
    let mut add = |text: &[u8]| {
        let form = Form::new(text);
        if out.iter().all(|other| other.canonical != form.canonical) {
            out.push(form);
        }
    };
    for spelling in &escaped {
        add(spelling);
    }
    // A Debug value inside another formatted field has already been escaped
    // once. Laravel's text formatter, for example, quotes a Debug struct as a
    // string and escapes its contents again.
    for (i, spelling) in escaped.iter().enumerate() {
        if spelling.as_slice() == value.as_bytes() || escaped[..i].contains(spelling) {
            continue;
        }
        let text = std::str::from_utf8(spelling).expect("escaped text is UTF-8");
        add(&debug_form(text));
        add(&json_form(text));
    }
    out
}

impl LiteralSet {
    /// Build a set from owned entries. See [`from_entries`](Self::from_entries).
    #[cfg(test)]
    pub(crate) fn new(entries: Vec<LiteralEntry>) -> Result<Self, BuildError> {
        Self::from_entries(&entries.iter().collect::<Vec<_>>())
    }

    /// Build a set in first occurrence order, skipping empty values and
    /// grouping equivalent spellings under one index. Fails only when the
    /// automaton exceeds a size limit; the error carries numbers, never the values.
    pub(crate) fn from_entries(entries: &[&LiteralEntry]) -> Result<Self, BuildError> {
        let kept: Vec<&LiteralEntry> = entries
            .iter()
            .copied()
            .filter(|e| !e.value.is_empty())
            .collect();
        // Group by folded identity, keeping the first source for attribution.
        // Generate escaped forms from every spelling before deduplicating.
        let folded: Vec<_> = kept.iter().map(|e| fold(&e.value)).collect();
        let mut indices = HashMap::new();
        let mut groups = Vec::new();
        let mut hit_names = Vec::new();
        let mut seen = HashSet::new();
        for (e, key) in kept.iter().zip(&folded) {
            if !seen.insert(e.value.as_slice()) {
                continue;
            }
            let index = *indices.entry(key.as_slice()).or_insert_with(|| {
                hit_names.push(e.hit_name);
                groups.push(Vec::new());
                groups.len() - 1
            });
            groups[index].push(e.value.as_slice());
        }
        let mut text = Vec::new();
        let mut bytes = Vec::new();
        for (entry, spellings) in groups.into_iter().enumerate() {
            if std::str::from_utf8(spellings[0]).is_err() {
                bytes.push((entry, Zeroizing::new(spellings[0].to_vec())));
                continue;
            }
            if let [single] = spellings.as_slice() {
                for form in forms(std::str::from_utf8(single).expect("UTF-8 literal")) {
                    text.push((entry, form.canonical));
                    text.extend(form.source_order.map(|other| (entry, other)));
                }
                continue;
            }
            let variants: Vec<_> = spellings
                .into_iter()
                .flat_map(|s| forms(std::str::from_utf8(s).expect("group of UTF-8 literals")))
                .collect();
            let mut emitted = HashSet::new();
            for form in &variants {
                for spelling in std::iter::once(&form.canonical).chain(&form.source_order) {
                    if emitted.insert(spelling.as_slice()) {
                        text.push((entry, spelling.clone()));
                    }
                }
            }
        }
        let mut max_lengths = vec![0; hit_names.len()];
        for (entry, spelling) in text.iter().chain(&bytes) {
            max_lengths[*entry] = max_lengths[*entry].max(spelling.len());
        }
        Ok(Self {
            text: Automaton::new(&text)?,
            bytes: Automaton::new(&bytes)?,
            hit_names,
            max_lengths,
            max_terminated_len: kept
                .iter()
                .filter(|e| matches!(e.value.last(), Some(b'\r' | b'\n')))
                .map(|e| fold(&e.value).len() * MAX_SHRINK)
                .max()
                .unwrap_or(0),
        })
    }

    /// Number of entries (empty values excluded).
    pub(crate) fn len(&self) -> usize {
        self.hit_names.len()
    }

    /// Hit name of entry `index`, numbered as described on [`LiteralSet`].
    pub(crate) fn hit_name(&self, index: usize) -> &'static str {
        self.hit_names[index]
    }

    /// The part of the body covered by any literal that extends into the line
    /// ending. Those matches overlap at the boundary, so one range covers them.
    pub(crate) fn terminator_match(&self, unit: &[u8], body_len: usize) -> Option<Range<usize>> {
        if self.max_terminated_len < 2 || body_len >= unit.len() {
            return None;
        }
        let start = body_len.saturating_sub(self.max_terminated_len - 1);
        let mut first = None;
        self.for_each_occurrence(&unit[start..], &mut |_, r, _| {
            let found = r.start + start;
            if found < body_len && r.end + start > body_len {
                first = Some(first.map_or(found, |f: usize| f.min(found)));
            }
        });
        first.map(|first| first..body_len)
    }

    /// Matches of an entry arrive in end order. The last argument is the
    /// earliest possible start of another match of that entry.
    fn for_each_occurrence(&self, hay: &[u8], f: &mut dyn FnMut(usize, Range<usize>, usize)) {
        let mut direct = |entry: usize, r: Range<usize>| {
            let earliest = r.end.saturating_sub(self.max_lengths[entry]);
            f(entry, r, earliest);
        };
        self.bytes.for_each(hay, &mut direct);
        if let Some(search) = self.text.search.as_ref().filter(|_| !hay.is_ascii()) {
            let text = FoldedText::new(hay);
            // Merge by end offset to keep each form's overlapping runs
            // together. An occurrence common to both orders counts once.
            let mut canonical = search.find_overlapping_iter(&text.bytes).peekable();
            let mut emit = |m: aho_corasick::Match| {
                let entry = self.text.target(&m);
                let earliest = m.end().saturating_sub(self.max_lengths[entry]);
                f(
                    entry,
                    text.original(m.range()),
                    text.original_start(earliest),
                );
            };
            if let Some(other) = &text.source_order {
                for m in search.find_overlapping_iter(other) {
                    if other[m.range()] == text.bytes[m.range()] {
                        continue;
                    }
                    while canonical.peek().is_some_and(|c| c.end() <= m.end()) {
                        emit(canonical.next().unwrap());
                    }
                    emit(m);
                }
            }
            canonical.for_each(emit);
        } else {
            self.text.for_each(hay, &mut direct);
        }
    }

    #[cfg(any(feature = "tracing", feature = "log"))]
    pub(crate) fn formatted_match_crosses_terminator(&self, unit: &[u8], body_len: usize) -> bool {
        if self.max_terminated_len < 2 || body_len >= unit.len() {
            return false;
        }
        if self.terminator_match(unit, body_len).is_some() {
            return true;
        }
        let terminator_len = unit.len() - body_len;
        let clean = crate::__strip_formatted_ansi(unit);
        clean.len() != unit.len()
            && self
                .terminator_match(&clean, clean.len() - terminator_len)
                .is_some()
    }

    /// One hit per overlapping run of an entry, including its escaped forms.
    /// Adjacent runs stay separate. A longer form can span several shorter
    /// hits, so retain disjoint runs within its reach until they are final.
    pub(crate) fn for_each_run(&self, hay: &[u8], f: &mut dyn FnMut(usize, Range<usize>)) {
        let mut pending = vec![VecDeque::<Range<usize>>::new(); self.len()];
        self.for_each_occurrence(hay, &mut |entry, mut r, earliest| {
            let runs = &mut pending[entry];
            while runs.front().is_some_and(|run| run.end <= earliest) {
                f(entry, runs.pop_front().unwrap());
            }
            while runs.back().is_some_and(|run| run.end > r.start) {
                r.start = r.start.min(runs.pop_back().unwrap().start);
            }
            runs.push_back(r);
        });
        for (entry, runs) in pending.into_iter().enumerate() {
            for run in runs {
                f(entry, run);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_of(secrets: &[&[u8]]) -> LiteralSet {
        LiteralSet::new(
            secrets
                .iter()
                .map(|s| LiteralEntry {
                    hit_name: "Secret",
                    value: Zeroizing::new(s.to_vec()),
                })
                .collect(),
        )
        .unwrap()
    }

    fn runs(secrets: &[&[u8]], hay: &[u8]) -> Vec<(usize, usize, usize)> {
        let set = set_of(secrets);
        let mut out = vec![];
        set.for_each_run(hay, &mut |i, r| out.push((i, r.start, r.end)));
        out.sort();
        out
    }

    #[test]
    fn a_literal_overlapping_itself_is_one_run() {
        assert_eq!(runs(&[b"abcabc"], b"x abcabcabc y"), vec![(0, 2, 11)]);
    }
    #[test]
    fn a_periodic_literal_run_is_one_run() {
        assert_eq!(runs(&[b"aaaa"], b"xaaaaaaay"), vec![(0, 1, 8)]);
    }
    #[test]
    fn adjacent_occurrences_are_separate_runs() {
        assert_eq!(runs(&[b"abcd"], b"abcdabcd"), vec![(0, 0, 4), (0, 4, 8)]);
    }
    #[test]
    fn binary_literals_are_matched() {
        assert_eq!(
            runs(&[b"\xff\x00\xff\x00"], b"\x01\xff\x00\xff\x00\xff\x00\x01"),
            vec![(0, 1, 7)]
        );
    }
    #[test]
    fn ascii_case_is_ignored() {
        assert_eq!(runs(&[b"Token-ABC"], b"token-abc"), vec![(0, 0, 9)]);
    }
    #[test]
    fn non_ascii_case_is_ignored() {
        assert_eq!(
            runs(&["Ünï".as_bytes()], "a üNÏ".as_bytes()),
            vec![(0, 2, 7)]
        );
    }
    #[test]
    fn each_literal_gets_its_own_runs() {
        assert_eq!(
            runs(
                &[b"svc_app", b"svc_app_S3cretTail"],
                b"login svc_app_S3cretTail"
            ),
            vec![(0, 6, 13), (1, 6, 24)]
        );
    }
    #[test]
    fn an_empty_set_finds_nothing() {
        assert!(runs(&[], b"abc").is_empty());
    }
    #[test]
    fn empty_values_are_dropped_and_indices_follow_the_kept_entries() {
        let set = set_of(&[b"", b"abc", b""]);
        assert_eq!(set.len(), 1);
        let mut out = vec![];
        set.for_each_run(b"xabc", &mut |i, r| out.push((i, r.start, r.end)));
        assert_eq!(out, vec![(0, 1, 4)]);
    }
    #[test]
    fn hit_names_follow_kept_indices() {
        let e = |n: &'static str, v: &[u8]| LiteralEntry {
            hit_name: n,
            value: Zeroizing::new(v.to_vec()),
        };
        let set = LiteralSet::new(vec![e("A", b""), e("B", b"b"), e("C", b"c")]).unwrap();
        assert_eq!((set.len(), set.hit_name(0), set.hit_name(1)), (2, "B", "C"));
    }
    #[test]
    fn debug_never_prints_the_value() {
        let e = LiteralEntry {
            hit_name: "Secret",
            value: Zeroizing::new(b"hunter2".to_vec()),
        };
        let s = format!("{e:?}");
        assert!(!s.contains("hunter2") && s.contains("Secret") && s.contains('7'));
    }
    #[test]
    fn forms_are_folded_and_distinct() {
        let forms = |s: &str| -> Vec<String> {
            let text = |f: &Form| String::from_utf8(f.canonical.to_vec()).unwrap();
            forms(s).iter().map(text).collect()
        };
        assert_eq!(forms("Plain/"), ["plain/"]);
        assert_eq!(forms("a\"b"), ["a\"b", r#"a\"b"#, r#"a\\\"b"#]);
        assert_eq!(forms("a\nb"), ["a\nb", r"a\nb", r"a\\nb"]);
        assert_eq!(
            forms("a\u{1}b"),
            [
                "a\u{1}b",
                r"a\u{1}b",
                r"a\u0001b",
                r"a\\u{1}b",
                r"a\\u0001b"
            ]
        );
        assert_eq!(forms("É"), ["e\u{301}", r"e\u{301}", r"e\\u{301}"]);
    }
    #[test]
    fn variant_runs_map_to_their_entry_and_debug_shows_counts() {
        let set = set_of(&[b"a\"b"]);
        let mut out = vec![];
        set.for_each_run(b"a\"b a\\\"b", &mut |i, r| out.push((i, r.start, r.end)));
        out.sort();
        assert_eq!((set.len(), out), (1, vec![(0, 0, 3), (0, 4, 8)]));
        let d = format!("{set:?}");
        assert!(d.contains("patterns: 3") && !d.contains('b'));
    }
}
