//! Checks on the text in and around a candidate, shared by the built-ins.

use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;

/// The escaped or percent-encoded spelling of a byte, or a colour code. They
/// end in a letter or digit that is not part of the word after them.
macro_rules! before {
    ($mark:literal) => {
        concat!(
            "(?:",
            $mark,
            r"|\\[nrt]|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}",
            r"|(?:\x1b|\\x1[bB]|\\u001[bB]|\\u\{1[bB]\})\[[0-9;]*m)",
        )
    };
}

/// What may stand before a token: the start of the value, any byte that is not
/// a letter or digit, or one of the spellings above.
pub(super) const BEFORE_TOKEN: &str = before!("^|[^0-9A-Za-z]");

/// Like [`BEFORE_TOKEN`], but an underscore counts as part of a word.
pub(super) const BEFORE_WORD: &str = before!(r"\b");

/// Like [`BEFORE_TOKEN`], but an underscore or a dash counts as part of a name.
pub(super) const BEFORE_NAME: &str = before!("^|[^0-9A-Za-z_-]");

/// One space or dash of any kind, or a dot, between groups of digits. Debug
/// and JSON formatting escape the ones outside ASCII.
pub(super) const DIGIT_SEPARATOR: &str = concat!(
    r"(?:(?u:[-.\s\u{a0}\u{2007}\u{202f}\u{2010}-\u{2013}\u{2212}])",
    r"|\\u\{?(?:00a0|a0|2007|202f|201[0-3]|2212)\}?)",
);

/// The name of a field that holds a scheme and a credential.
pub(super) const AUTHORIZATION: &str = r"(?:authorization|(?:\b|[0-9_])auth)";

const SCHEMES: &str = "bearer|basic|digest|token|apikey|api-key|key|negotiate|ntlm|aws4-[a-z0-9-]+";

/// One piece of the gap between a scheme and its credential: white space, also
/// written out by a formatter or encoded.
macro_rules! gap_unit {
    () => {
        r"(?:[ \t]|\\t|%20)"
    };
}

/// What separates a scheme from its credential: pieces of white space, or the
/// `+` of a form body.
pub(super) const SCHEME_GAP: &str = concat!("(?:", gap_unit!(), r"+|\+)");

/// Like [`SCHEME_GAP`], but a `+` is part of the credential.
pub(super) const WHITE_GAP: &str = concat!("(?:", gap_unit!(), "+)");

/// Like [`SCHEME_GAP`], and also where a folded header goes on in the next
/// line.
pub(super) const FOLDED_SCHEME_GAP: &str =
    concat!("(?:", gap_unit!(), r"+|\+|[\n-\r]", gap_unit!(), "*)");

pub(super) fn is_scheme(value: &[u8]) -> bool {
    static SCHEME: StaticRegex = StaticRegex::new(|| compiled(&format!("^(?:{SCHEMES})$")));
    SCHEME.is_match(value)
}

/// The scheme that `value` starts with, and where its credential is.
pub(super) fn after_scheme(value: &[u8]) -> Option<(&[u8], Range<usize>)> {
    static SCHEME: StaticRegex =
        StaticRegex::new(|| compiled(&format!(r"^\s*({SCHEMES}){FOLDED_SCHEME_GAP}")));
    let found = SCHEME.captures(value)?;
    let credential = found.get(0)?.end()..value.len();
    (!credential.is_empty()).then_some((found.get(1)?.as_bytes(), credential))
}

/// The offsets of letters and digits in `range`, leaving out those that spell
/// an escaped [`DIGIT_SEPARATOR`].
pub(super) fn characters(hay: &[u8], range: Range<usize>) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = range.start;
    while at < range.end {
        if hay[at] == b'\\' {
            at += match hay.get(at + 2) {
                Some(b'{') => hay[at..].iter().position(|b| *b == b'}').unwrap_or(0) + 1,
                _ => 6,
            };
            continue;
        }
        if hay[at].is_ascii_alphanumeric() {
            out.push(at);
        }
        at += 1;
    }
    out
}

/// A regex written in this crate, compiled on first use.
pub(super) type StaticRegex = LazyLock<Regex>;

pub(super) fn compiled(source: &str) -> Regex {
    regex::bytes::RegexBuilder::new(source)
        .case_insensitive(true)
        .unicode(false)
        .build()
        .expect("static regex is valid")
}

pub(super) fn has_any(hay: &[u8], needles: &[&str]) -> bool {
    needles
        .iter()
        .any(|n| memchr::memmem::find(hay, n.as_bytes()).is_some())
}

/// A run of N consecutive digits is mandatory in several built-ins.
pub(super) fn has_digits<const N: usize>(hay: &[u8]) -> bool {
    let mut run = 0;
    hay.iter().any(|b| {
        run = if b.is_ascii_digit() { run + 1 } else { 0 };
        run >= N
    })
}

/// Whether the byte before `at` is the last one of an escape such as `\n`,
/// `\u0022` or `%3D`, and so not part of the word that starts at `at`.
pub(super) fn follows_escape(hay: &[u8], at: usize) -> bool {
    let before = &hay[..at];
    let hex = |tail: &[u8]| tail.iter().all(u8::is_ascii_hexdigit);
    let tail = |n: usize| before.len().checked_sub(n).map(|from| &before[from..]);
    tail(2).is_some_and(|t| t[0] == b'\\' && matches!(t[1], b'n' | b'r' | b't'))
        || tail(3).is_some_and(|t| t[0] == b'%' && hex(&t[1..]))
        || tail(6).is_some_and(|t| t.starts_with(b"\\u") && hex(&t[2..]))
}

/// Whether `range` lies in a run of 32 or more hex digits, such as a Git
/// commit or a checksum.
pub(super) fn in_long_hex_run(hay: &[u8], range: &Range<usize>) -> bool {
    const ENOUGH: usize = 32;
    let hex = |b: &&u8| b.is_ascii_hexdigit();
    let before = hay[..range.start].iter().rev().take(ENOUGH);
    let after = hay[range.end..].iter().take(ENOUGH);
    before.take_while(hex).count() + range.len() + after.take_while(hex).count() >= ENOUGH
}

/// Tells a token from the lower-case words of a URL slug.
pub(super) fn has_digit_or_upper(value: &[u8]) -> bool {
    value
        .iter()
        .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

pub(super) fn has_letter_and_digit(value: &[u8]) -> bool {
    value.iter().any(u8::is_ascii_digit) && value.iter().any(u8::is_ascii_alphabetic)
}

/// At least 20 bytes that switch between lower case, upper case and digits
/// about as often as random Base64 does. Words, versions and lists of
/// technologies switch far less.
pub(super) fn looks_random(value: &[u8]) -> bool {
    let class = |b: u8| match b {
        b'a'..=b'z' => 1,
        b'A'..=b'Z' => 2,
        b'0'..=b'9' => 3,
        _ => 0,
    };
    let switches = value
        .windows(2)
        .filter(|w| {
            let (a, b) = (class(w[0]), class(w[1]));
            a != 0 && b != 0 && a != b
        })
        .count();
    value.len() >= 20 && switches * 5 >= value.len() * 2
}

/// Whether `value` is the Base64 of a printable `user:password`.
pub(super) fn is_basic_credential(value: &[u8]) -> bool {
    let digits = value.trim_ascii_end();
    let padding = digits.iter().rev().take_while(|b| **b == b'=').count();
    let digits = &digits[..digits.len() - padding];
    if padding > 2 || digits.len() < 4 || digits.len() % 4 == 1 {
        return false;
    }
    let (mut bits, mut held, mut colon) = (0u32, 0, false);
    for &b in digits {
        let sextet = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return false,
        };
        bits = bits << 6 | u32::from(sextet);
        held += 6;
        if held >= 8 {
            held -= 8;
            let byte = (bits >> held) as u8;
            if byte < 0x20 || byte == 0x7f {
                return false;
            }
            colon |= byte == b':';
        }
    }
    colon
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_base64_of_a_user_and_password_is_a_basic_credential() {
        for (value, want) in [
            ("ZGVtbzpkZW1v", true),
            ("dXNlcjpwYXNzMQ==", true),
            ("knowledge", false),
            ("understanding", false),
            ("JavaScript", false),
            ("f9Iu+YwMiJEsQu/vBHlbUNZRkN", false),
            ("", false),
        ] {
            assert_eq!(is_basic_credential(value.as_bytes()), want, "{value}");
        }
    }

    #[test]
    fn random_text_switches_character_class_more_often_than_words() {
        for (value, want) in [
            ("f9Iu+YwMiJEsQu/vBHlbUNZRkN/ihdB1sNTU", true),
            ("HTML5/CSS3/JavaScript/TypeScript", false),
            ("AuthenticationProviderFactory", false),
            ("f9IuYwMiJ", false),
        ] {
            assert_eq!(looks_random(value.as_bytes()), want, "{value}");
        }
    }

    #[test]
    fn characters_of_an_escaped_separator_do_not_count() {
        let hay = r"12\u{2013}3-4\u00a05".as_bytes();
        assert_eq!(characters(hay, 0..hay.len()), [0, 1, 10, 12, 19]);
    }

    #[test]
    fn escapes_are_not_part_of_the_next_word() {
        for (before, want) in [
            (r"a\n", true),
            (r"\u0022", true),
            ("x%3D", true),
            ("an", false),
            ("", false),
        ] {
            assert_eq!(
                follows_escape(before.as_bytes(), before.len()),
                want,
                "{before}"
            );
        }
    }
}
