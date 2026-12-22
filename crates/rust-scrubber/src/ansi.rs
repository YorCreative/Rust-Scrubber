//! ANSI escape stripping.

use std::borrow::Cow;

/// Remove ANSI CSI sequences from `bytes`.
///
/// Only CSI sequences are removed: `ESC [`, any parameter bytes (0x30-0x3F),
/// any intermediate bytes (0x20-0x2F), then one final byte (0x40-0x7E). Other
/// escape kinds (OSC, single-character escapes) are left alone, and an ESC that
/// does not begin a complete CSI sequence is kept. Returns [`Cow::Borrowed`]
/// when nothing was removed.
pub fn strip_ansi(bytes: &[u8]) -> Cow<'_, [u8]> {
    strip(bytes, false)
}

/// CLI support for CSI sequences represented in formatted logs.
#[doc(hidden)]
pub fn __strip_formatted_ansi(bytes: &[u8]) -> Cow<'_, [u8]> {
    strip(bytes, true)
}

fn strip(bytes: &[u8], formatted: bool) -> Cow<'_, [u8]> {
    let mut copied = 0;
    let mut out = Vec::new();
    for range in sequences(bytes, formatted) {
        if copied == 0 {
            out.reserve(bytes.len());
        }
        out.extend_from_slice(&bytes[copied..range.start]);
        copied = range.end;
    }
    if copied == 0 {
        return Cow::Borrowed(bytes);
    }
    out.extend_from_slice(&bytes[copied..]);
    Cow::Owned(out)
}

fn sequences(bytes: &[u8], formatted: bool) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            let rest = &bytes[i..];
            let prefix = if rest.starts_with(b"\x1b[") {
                Some(2)
            } else if formatted && rest.first() == Some(&b'\\') {
                [b"\\x1b[".as_slice(), b"\\u{1b}[", b"\\u001b["]
                    .into_iter()
                    .find(|prefix| {
                        rest.get(..prefix.len())
                            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
                    })
                    .map(<[u8]>::len)
            } else {
                None
            };
            if let Some(end) = prefix.and_then(|len| csi_end(bytes, i + len)) {
                let range = i..end;
                i = end;
                return Some(range);
            }
            i += 1;
        }
        None
    })
}

/// Translate non-decreasing offsets to the stripped text in a single pass.
/// Positions inside a removed sequence collapse to its start.
pub(crate) fn stripped_offsets(bytes: &[u8]) -> impl FnMut(usize) -> usize + '_ {
    let mut ranges = sequences(bytes, true).peekable();
    let mut removed = 0;
    move |offset| {
        while let Some(range) = ranges.peek() {
            if offset < range.end {
                return offset.min(range.start) - removed;
            }
            removed += range.len();
            ranges.next();
        }
        offset - removed
    }
}

/// Map sorted boundaries in stripped text back to original byte offsets.
/// Keep complete CSI sequences on one side of each boundary.
pub(crate) fn original_offsets(bytes: &[u8]) -> impl FnMut(usize) -> usize + '_ {
    let mut ranges = sequences(bytes, true).peekable();
    let mut removed = 0;
    move |offset| {
        while let Some(range) = ranges.peek() {
            if offset + removed <= range.start {
                break;
            }
            removed += range.len();
            ranges.next();
        }
        offset + removed
    }
}

/// Index just past the CSI sequence whose parameter bytes start at `from`.
fn csi_end(bytes: &[u8], mut from: usize) -> Option<usize> {
    while bytes.get(from).is_some_and(|b| (0x30..=0x3f).contains(b)) {
        from += 1;
    }
    while bytes.get(from).is_some_and(|b| (0x20..=0x2f).contains(b)) {
        from += 1;
    }
    match bytes.get(from) {
        Some(b) if (0x40..=0x7e).contains(b) => Some(from + 1),
        _ => None,
    }
}

/// Split off one trailing `\n` or `\r\n`.
#[doc(hidden)]
pub fn split_terminator(unit: &[u8]) -> (&[u8], &[u8]) {
    if let Some(body) = unit.strip_suffix(b"\r\n") {
        (body, b"\r\n")
    } else if let Some(body) = unit.strip_suffix(b"\n") {
        (body, b"\n")
    } else {
        (unit, b"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_sgr_and_keeps_text() {
        assert_eq!(
            &*strip_ansi(b"\x1b[3mip\x1b[0m\x1b[2m=\x1b[0m1.2.3.4"),
            b"ip=1.2.3.4"
        );
    }

    #[test]
    fn plain_text_is_borrowed() {
        assert!(matches!(strip_ansi(b"plain"), Cow::Borrowed(_)));
    }

    #[test]
    fn visible_offsets_round_trip_across_adjacent_sequences() {
        let raw = b"\x1b[0mabc\\u001B[31m\\x1b[2mdef\x1b[0m";
        let mut original = original_offsets(raw);
        let mut stripped = stripped_offsets(raw);
        for visible in 0..=6 {
            let pos = original(visible);
            assert_eq!(stripped(pos), visible);
            assert_eq!(&*__strip_formatted_ansi(&raw[..pos]), &b"abcdef"[..visible]);
        }
    }

    #[test]
    fn a_lone_or_unterminated_escape_is_kept() {
        assert_eq!(&*strip_ansi(b"a\x1bb\x1b["), b"a\x1bb\x1b[");
    }
}
