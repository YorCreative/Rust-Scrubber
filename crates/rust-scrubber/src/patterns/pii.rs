//! Personal identifiers.

use std::ops::Range;
use std::sync::Arc;

use super::text::{
    DIGIT_SEPARATOR, StaticRegex, characters, compiled, follows_escape, has_any, has_digits,
};
use super::valid_ssn;
use crate::pattern::{Refined, RegexPattern, UrlRole};

/// Match email addresses with a dotted domain, in any script, also with an
/// apostrophe in the local part or with `%40` for the `@`.
pub fn email_address() -> RegexPattern {
    RegexPattern::new(
        "EmailAddress",
        format!(
            concat!(
                r"({l}+(?:(?:\\?'|\xe2\x80\x99){l}+)*)",
                r"(?:@|%(?:25){{0,4}}40|\\u0040)",
                r"((?u:[\p{{L}}\p{{M}}\p{{N}}.-])+\.",
                r"(?:xn--[a-z0-9-]{{1,59}}|[a-z]{{2,63}}|{o}{o}+))",
            ),
            l = r"(?u:[\p{L}\p{M}\p{N}._%+-])",
            o = r"(?u:[[\p{L}\p{M}]--\p{Latin}])",
        ),
    )
    .requires(|hay| has_any(hay, &["@", "40"]))
    .refine(|hay, caps, range| {
        let (local, domain) = (caps.get(1).unwrap(), caps.get(2).unwrap());
        let is_remote =
            local.as_bytes() == b"git" && matches!(hay.get(range.end), Some(b':' | b'/'));
        if is_remote || is_version(domain.as_bytes()) {
            return Refined::Skip(range.end);
        }
        // A script transition inside the local part is not an address boundary.
        Refined::Redact(range)
    })
    .url_role(UrlRole::Yields)
    .testable(r#"johndoe321@example.associates"#)
}

/// `package@9.1.0-beta.two` is a version, not a domain. A domain can start with
/// numbers too, as in `10.20.30.example.com`.
fn is_version(domain: &[u8]) -> bool {
    static VERSION: StaticRegex = StaticRegex::new(|| {
        compiled(concat!(
            r"^\d+(?:\.\d+){2,3}(?:-[0-9a-z-]+(?:\.[0-9a-z-]+)?",
            r"|\.(?:release|final|ga|snapshot|canary|alpha|beta|rc|dev|post))$",
        ))
    });
    VERSION.is_match(domain)
}

/// Mask phone numbers with their extension: ten digits written in groups, with
/// an optional country code of 1, and numbers of nine or more digits that
/// start with `+` and a country code.
///
/// A bare run of digits is an identifier, a count or a time, not a phone.
pub fn phone_number() -> RegexPattern {
    const DASH: &str = r"(?u:[-\u{2010}-\u{2013}])";
    RegexPattern::new(
        "PhoneNumber",
        format!(
            concat!(
                r"(?:((?:\+|%2B)[1-9](?:(?:{s}|[()/]){{0,3}}\d){{8,14}})",
                r"|(?:(?:\+|%2B)?1{s}{{0,2}}|\d{{1,3}}[-.])?",
                r"(?:\(\d{{3}}\){s}{{0,2}}\d{{3}}{s}?\d{{4}}",
                r"|\d{{3}}{s}{{1,2}}\d{{3}}{s}{{1,2}}\d{{4}}",
                r"|\d{{3}}{d}\d{{7}}|\d{{6}}{d}\d{{4}}))",
                r"((?:\s{{0,2}}|;|,\s?)(?:extension|extn|ext|x|\#)[.:=\s]{{0,3}}\d{{1,15}})?",
            ),
            s = DIGIT_SEPARATOR,
            d = DASH,
        ),
    )
    .requires(|hay| has_digits::<3>(hay) || has_any(hay, &["+", "%2B", "%2b"]))
    .refine(|hay, caps, range| {
        let extension = caps.get(2).map(|e| e.range());
        let number = range.start..extension.as_ref().map_or(range.end, |e| e.start);
        let accepted = match caps.get(1) {
            Some(_) => international(hay, number.clone()),
            None => stands_alone(hay, &number).then_some(number.end),
        };
        match (accepted, extension) {
            (Some(end), Some(extension)) if end == number.end => {
                Refined::Redact(range.start..extension.end)
            }
            (Some(end), _) => Refined::Redact(range.start..end),
            (None, _) => Refined::Retry,
        }
    })
    .testable(r#"+1 (555) 000-0000"#)
    .replacement("(***) ***-****")
}

/// Whether a ten-digit number is not a piece of a longer identifier.
fn stands_alone(hay: &[u8], number: &Range<usize>) -> bool {
    let left = match &hay[..number.start] {
        [.., b'0'..=b'9'] => follows_escape(hay, number.start),
        [.., b'0'..=b'9', b'-' | b'.'] => false,
        // A table of numbers, unless the number has other marks of a phone.
        [.., b'0'..=b'9', b' '] => hay[number.clone()]
            .iter()
            .any(|b| !b.is_ascii_digit() && *b != b' '),
        _ => true,
    };
    left && ends_alone(hay, number.end)
}

fn ends_alone(hay: &[u8], end: usize) -> bool {
    !matches!(
        hay[end..],
        [b'0'..=b'9', ..] | [b'-' | b'.', b'0'..=b'9', ..]
    )
}

/// The end of an international number, or `None` if it is something else with
/// a plus sign, such as a timestamp or a date in a diff.
fn international(hay: &[u8], range: Range<usize>) -> Option<usize> {
    static DATE: StaticRegex =
        StaticRegex::new(|| compiled(r"^(?:\+|%2B)(?:19|20)\d\d-\d\d-\d\d(?:\D|$)"));
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'+';
    if hay[..range.start].last().is_some_and(word) && !follows_escape(hay, range.start)
        || DATE.is_match(&hay[range.start..])
    {
        return None;
    }
    let first = range.start + if hay[range.start] == b'%' { 3 } else { 1 };
    let digits = characters(hay, first..range.end);
    let alone = |n: usize| {
        let end = digits[n - 1] + 1;
        ends_alone(hay, end).then_some(end)
    };
    if hay[first] == b'1' {
        return if digits.len() < 11 { None } else { alone(11) };
    }
    // Drop a last group that goes on past the longest possible number.
    (9..=digits.len()).rev().find_map(alone)
}

/// Mask US Social Security numbers after checking the area, group and serial
/// fields. Both separators must be there, or neither.
pub fn social_security_number() -> RegexPattern {
    RegexPattern::new(
        "SocialSecurityNumber",
        r#"\b(\d{3})[-\s]?(\d{2})[-\s]?(\d{4})\b"#,
    )
    .requires(has_digits::<4>)
    .testable(r#"123-45-6789"#)
    .replacement("***-**-****")
    .guard(valid_ssn())
}

/// Mask dotted IPv4 addresses with octets from 0 through 255.
pub fn ip_address_v4() -> RegexPattern {
    RegexPattern::new("IpAddressV4", r#"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"#)
        .requires(|hay| memchr::memchr(b'.', hay).is_some())
        .testable(r#"192.168.0.1"#)
        .replacement("***.***.***.***")
}

/// Mask IPv6 addresses, including compressed and IPv4-mapped forms.
pub fn ip_address_v6() -> RegexPattern {
    // End on a nonempty group, a dotted IPv4 tail, or a pair of colons.
    // Keep the trailing-compression alternative separate so punctuation
    // after "2001:db8::" cannot become a third colon in the candidate.
    // A partial hex group in a following word (":denied") must backtrack.
    // Validate compression and group counts with the standard library.
    RegexPattern::new(
        "IpAddressV6",
        concat!(
            r"(?:[a-f0-9]{0,4}:){1,7}(?:",
            r"[a-f0-9]{0,4}:(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-f0-9]{1,4})\b",
            r"|[a-f0-9]{1,4}::)|[a-f0-9]{0,4}::",
        ),
    )
    .requires(|hay| memchr::memchr(b':', hay).is_some())
    .guard(Arc::new(|hay, caps| {
        let m = caps.get(0).unwrap();
        let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        let (before, after) = (&hay[..m.start()], &hay[m.end()..]);
        !before.last().is_some_and(word)
            && !after.first().is_some_and(word)
            && std::str::from_utf8(m.as_bytes())
                .is_ok_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
            && !is_source_code(before, m.as_bytes(), after)
    }))
    .testable(r#"2001:0db8:85a3:0000:0000:8a2e:0370:7334"#)
    .replacement("****:****:****:****:****:****:****:****")
}

/// Whether a valid but very short address is a path, a slice or an operator:
/// `db::add`, `f32::max(`, `a[::2]` or `x :: Int`.
fn is_source_code(before: &[u8], address: &[u8], after: &[u8]) -> bool {
    let groups = address
        .split(|b| *b == b':')
        .filter(|group| !group.is_empty())
        .count();
    // No path starts with the prefix of a range that is in use.
    static PREFIX: StaticRegex = StaticRegex::new(|| {
        compiled(concat!(
            "^(?:200[1-3]|2[4-9a-f][0-9a-f]{2}|3fff",
            "|fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}|ff0[0-9a-f]):",
        ))
    });
    let with_port = address == b"::1" && matches!(after, [b']', b':', b'0'..=b'9', ..]);
    if groups > 2 || with_port || address.contains(&b'.') || PREFIX.is_match(address) {
        return false;
    }
    let ends = matches!(
        after,
        [] | [b']' | b':' | b' ' | b',' | b';' | b'/' | b'"', ..]
    );
    let indexes = matches!(before, [.., b, b'[']
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b')' | b']'));
    if groups == 0 {
        let is_value = matches!(before, [] | [.., b'=' | b'[' | b'"']);
        return indexes || !ends || !is_value;
    }
    let called = matches!(after, [b'(' | b'<' | b'{' | b'!', ..]);
    let words = !address.iter().any(u8::is_ascii_digit);
    let open_ended = address.ends_with(b"::") && ends;
    indexes || called || (words && !open_ended)
}
