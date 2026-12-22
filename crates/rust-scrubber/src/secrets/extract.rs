//! Byte-level secret values: JSON flattening and the
//! `min_length` rule.
//!
//! JSON is walked as `&RawValue`, so a number leaf keeps its exact
//! source text and deep nesting never meets serde_json's recursion limit:
//! only the first 10 levels are ever parsed into containers, and
//! anything below is validated and skipped without recursion.

use std::fmt;

use indexmap::IndexMap;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::diag::{Action, DepthKind, ProviderFailure, safe_name};

/// Containers at this depth (the top one is 0) are not flattened.
const MAX_DEPTH: usize = 10;

/// PHP's `json_decode` nesting limit: 512 levels decode, 513 do not.
const DECODER_MAX_DEPTH: usize = 512;

/// PHP's default `trim()` set: the only bytes that count as blank.
const PHP_TRIM: &[u8] = b" \t\n\r\0\x0B";

/// A secret loaded from a provider: its name and its raw bytes.
///
/// `Debug` shows the name only.
#[derive(Clone, PartialEq, Eq)]
pub struct NamedSecret {
    /// The secret's key, or a dotted path below it for a flattened leaf.
    pub name: String,
    /// The value, zeroed on drop.
    pub value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for NamedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedSecret")
            .field("name", &safe_name(&self.name))
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Where extraction reports a failure it can go on from, such as a value
/// nested too deeply. Return `Ok(())` to carry on (continue mode) or the
/// failure to stop (strict mode); an `Err` is returned unchanged by the
/// extractor.
pub type Warn<'a> = dyn FnMut(ProviderFailure) -> Result<(), ProviderFailure> + 'a;

/// Turn a provider's raw value into its secrets.
///
/// - An empty value yields nothing.
/// - A non-empty JSON object or array yields its flattened leaves in
///   document order, then one secret named `name` holding `raw` unchanged.
///   That original is kept even when no leaf qualifies. An empty container
///   (`{}` or `[]`, whitespace allowed) yields nothing.
/// - Anything else (not UTF-8, not JSON, or a JSON scalar) yields one secret
///   named `name` holding `raw`.
///
/// Leaves are named `{name}.{key}` (array indices count from 0). A non-empty
/// string leaf holds its decoded text, a number leaf its JSON source text
/// (`1E+25` stays `1E+25`, where PHP would give `1.0E+25`), and booleans,
/// nulls and empty strings are dropped. Duplicate object keys keep their first
/// position and their last value.
///
/// A container nested 10 levels below the top is not flattened: each
/// non-empty one is a nesting-depth warning naming `name`. A value nested
/// more than 512 levels is a decoder-depth warning, and then, if `warn`
/// returns `Ok`, becomes one plain secret. Warnings never name a field.
pub fn extract_value(
    name: &str,
    raw: &[u8],
    warn: &mut Warn<'_>,
) -> Result<Vec<NamedSecret>, ProviderFailure> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    // JSON is attempted on UTF-8 only; PHP's decoder refuses anything else.
    if let Ok(text) = std::str::from_utf8(raw) {
        match decode(name, text) {
            Decoded::Empty => return Ok(Vec::new()),
            Decoded::Walked(walk) => {
                let mut secrets = walk.finish(name, warn)?;
                secrets.push(plain(name, raw));
                return Ok(secrets);
            }
            Decoded::TooDeep => {
                warn(ProviderFailure::depth(
                    DepthKind::Decoder,
                    name,
                    DECODER_MAX_DEPTH,
                ))?;
            }
            Decoded::Plain => {}
        }
    }
    Ok(vec![plain(name, raw)])
}

/// Flatten data a provider has already decoded, such as a Vault secret's
/// fields, without keeping an original.
///
/// Leaves and depth warnings are as for [`extract_value`]. `null` yields
/// nothing. Any other scalar is not secret data and fails as
/// `unexpected response`; a string that cannot be decoded (an unpaired
/// surrogate escape) fails as `invalid JSON response`. Both use action
/// `retrieve`, and the caller adds the provider and subject.
pub fn flatten_value(
    name: &str,
    value: &RawValue,
    warn: &mut Warn<'_>,
) -> Result<Vec<NamedSecret>, ProviderFailure> {
    match first_byte(value.get()) {
        Some(b'{' | b'[') => {
            let mut walk = Walk::default();
            walk.container(name, value, 0).map_err(|Undecodable| {
                ProviderFailure::new("invalid JSON response", Action::Retrieve)
            })?;
            walk.finish(name, warn)
        }
        Some(b'n') => Ok(Vec::new()),
        _ => Err(ProviderFailure::new(
            "unexpected response",
            Action::Retrieve,
        )),
    }
}

/// Whether a loaded value is worth a pattern: it is not blank
/// after trimming PHP's trim set (space, `\t`, `\n`, `\r`, `\0`, `\x0B`; a
/// non-breaking space is not blank), and `min_length` is 0 or the value has
/// at least `min_length` characters.
///
/// Characters are counted as [`String::from_utf8_lossy`] would: each maximal
/// invalid UTF-8 subsequence is one character, as PHP's `mb_strlen` counts
/// them. The whole value is counted, blanks included.
pub fn is_scrubbable(value: &[u8], min_length: usize) -> bool {
    if value.iter().all(|b| PHP_TRIM.contains(b)) {
        return false;
    }
    min_length == 0 || lossy_char_count(value) >= min_length
}

/// The value of `key` in the JSON object `v`; the last one if the key repeats.
/// `None` if `v` is not an object or has no such key.
#[cfg_attr(
    not(any(
        feature = "gitlab",
        feature = "vault",
        feature = "azure",
        feature = "gcp"
    )),
    allow(dead_code)
)]
pub(crate) fn object_get<'a>(v: &'a RawValue, key: &str) -> Option<&'a RawValue> {
    if first_byte(v.get()) != Some(b'{') {
        return None;
    }
    let map: IndexMap<String, &'a RawValue> = serde_json::from_str(v.get()).ok()?;
    map.get(key).copied()
}

/// A JSON string, decoded; `None` for anything else.
///
/// An escaped string passes through serde_json's scratch buffer, which is
/// not zeroed; the result is moved, not copied. Wrap it in `Zeroizing` when
/// it is secret.
#[cfg(any(
    feature = "gitlab",
    feature = "vault",
    feature = "azure",
    feature = "gcp"
))]
pub(crate) fn json_string(v: &RawValue) -> Option<String> {
    if !v.get().starts_with('"') {
        return None;
    }
    serde_json::from_str(v.get()).ok()
}

/// PHP's `empty()` for a string: neither `""` nor `"0"`.
#[cfg(any(feature = "azure", feature = "gcp"))]
pub(crate) fn filled(s: &str) -> bool {
    !s.is_empty() && s != "0"
}

/// Whether the raw JSON `v` is an object.
#[cfg(any(feature = "azure", feature = "gcp", feature = "vault"))]
pub(crate) fn is_object(v: &RawValue) -> bool {
    v.get().starts_with('{')
}

/// Whether the raw JSON `v` is `null`.
#[cfg(any(feature = "azure", feature = "gcp", feature = "vault"))]
pub(crate) fn is_null(v: &RawValue) -> bool {
    v.get() == "null"
}

/// Whether PHP's decoder would get past `text`'s nesting and surrogate
/// escapes: no more than 512 levels deep, and no unpaired `\u` surrogate.
/// Syntax is not checked here.
#[cfg(any(
    feature = "gitlab",
    feature = "vault",
    feature = "azure",
    feature = "gcp"
))]
pub(crate) fn within_decoder_limits(text: &str) -> bool {
    matches!(prescan(text), Scan::Fine)
}

/// The character count of `String::from_utf8_lossy(value)`, without copying
/// the value.
fn lossy_char_count(value: &[u8]) -> usize {
    value
        .utf8_chunks()
        .map(|chunk| chunk.valid().chars().count() + usize::from(!chunk.invalid().is_empty()))
        .sum()
}

fn plain(name: &str, raw: &[u8]) -> NamedSecret {
    NamedSecret {
        name: name.to_owned(),
        value: Zeroizing::new(raw.to_vec()),
    }
}

enum Decoded {
    /// `{}` or `[]`: nothing to load.
    Empty,
    /// A non-empty container, flattened.
    Walked(Walk),
    /// Nested deeper than the decoder accepts.
    TooDeep,
    /// Not a JSON container: the raw value is the secret.
    Plain,
}

/// The JSON text could not be decoded after all. PHP's decoder would have
/// refused the whole document, so the raw value becomes a plain secret.
struct Undecodable;

fn decode(name: &str, text: &str) -> Decoded {
    if !matches!(first_byte(text), Some(b'{' | b'[')) {
        return Decoded::Plain;
    }
    match prescan(text) {
        Scan::TooDeep => return Decoded::TooDeep,
        Scan::Invalid => return Decoded::Plain,
        Scan::Fine => {}
    }
    // Validates the whole document without recursion. A document with an
    // object key of serde_json's private raw-value token is refused here
    // too, and so becomes a plain secret where PHP would flatten it.
    let Ok(value) = serde_json::from_str::<&RawValue>(text) else {
        return Decoded::Plain;
    };
    if is_empty_container(value.get()) {
        return Decoded::Empty;
    }
    let mut walk = Walk::default();
    match walk.container(name, value, 0) {
        Ok(()) => Decoded::Walked(walk),
        Err(Undecodable) => Decoded::Plain,
    }
}

/// Leaves and cut-off containers found by a walk. Warnings are held until
/// the walk succeeds, so a document that turns out to be undecodable gives
/// none, as in PHP; holding them changes nothing else, since in strict mode
/// the first one ends extraction either way.
#[derive(Default)]
struct Walk {
    leaves: Vec<NamedSecret>,
    cut_off: usize,
}

impl Walk {
    fn finish(self, name: &str, warn: &mut Warn<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        for _ in 0..self.cut_off {
            warn(ProviderFailure::depth(DepthKind::Nesting, name, MAX_DEPTH))?;
        }
        Ok(self.leaves)
    }

    /// Flatten the object or array `value`, `depth` levels below the top.
    fn container(&mut self, path: &str, value: &RawValue, depth: usize) -> Result<(), Undecodable> {
        let text = value.get();
        if depth >= MAX_DEPTH {
            if !is_empty_container(text) {
                self.cut_off += 1;
            }
            return Ok(());
        }
        match first_byte(text) {
            Some(b'{') => {
                let map: IndexMap<String, &RawValue> =
                    serde_json::from_str(text).map_err(|_| Undecodable)?;
                for (key, child) in map {
                    self.element(format!("{path}.{key}"), child, depth)?;
                }
            }
            Some(b'[') => {
                let items: Vec<&RawValue> = serde_json::from_str(text).map_err(|_| Undecodable)?;
                for (index, child) in items.into_iter().enumerate() {
                    self.element(format!("{path}.{index}"), child, depth)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// One member of a container at `depth`.
    fn element(&mut self, path: String, value: &RawValue, depth: usize) -> Result<(), Undecodable> {
        let text = value.get();
        match first_byte(text) {
            Some(b'"') => {
                // The decoded text is moved, not copied, into the zeroed
                // buffer. An escaped string passes through serde_json's
                // scratch buffer first, which is not zeroed.
                let decoded: String = serde_json::from_str(text).map_err(|_| Undecodable)?;
                if !decoded.is_empty() {
                    self.leaves.push(NamedSecret {
                        name: path,
                        value: Zeroizing::new(decoded.into_bytes()),
                    });
                }
            }
            Some(b'-' | b'0'..=b'9') => self.leaves.push(NamedSecret {
                name: path,
                value: Zeroizing::new(text.as_bytes().to_vec()),
            }),
            Some(b'{' | b'[') => self.container(&path, value, depth + 1)?,
            // true, false, null
            _ => {}
        }
        Ok(())
    }
}

fn is_json_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn first_byte(text: &str) -> Option<u8> {
    text.bytes().find(|&b| !is_json_space(b))
}

/// Whether `text` is `{}` or `[]`, whitespace allowed.
fn is_empty_container(text: &str) -> bool {
    // Compared byte by byte, so no copy of the value is made.
    let mut inner = text.bytes().filter(|&b| !is_json_space(b));
    matches!(
        (inner.next(), inner.next(), inner.next()),
        (Some(b'{'), Some(b'}'), None) | (Some(b'['), Some(b']'), None)
    )
}

enum Scan {
    Fine,
    /// More than 512 levels of nesting.
    TooDeep,
    /// An unpaired surrogate escape, which PHP's decoder refuses.
    Invalid,
}

/// Find, in document order, the first point where PHP's decoder would stop:
/// nesting past 512 levels, or an unpaired `\u` surrogate escape. Brackets
/// inside strings do not count.
///
/// Other syntax errors are left to serde_json, after this scan. So invalid
/// JSON that also nests more than 512 levels deep is reported as too deep
/// even when PHP would have met the syntax error first and loaded the value
/// as a plain secret without a warning.
fn prescan(text: &str) -> Scan {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'[' | b'{' => {
                depth += 1;
                if depth > DECODER_MAX_DEPTH {
                    return Scan::TooDeep;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            b'"' => match skip_string(bytes, i + 1) {
                Some(end) => i = end,
                None => return Scan::Invalid,
            },
            _ => {}
        }
        i += 1;
    }
    Scan::Fine
}

/// The index of the quote closing the string that starts at `start` (or the
/// end of the text), or `None` at an unpaired surrogate escape.
fn skip_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => return Some(i),
            b'\\' if bytes.get(i + 1) == Some(&b'u') => match hex4(bytes, i + 2) {
                Some(0xD800..=0xDBFF) => {
                    let paired = bytes.get(i + 6) == Some(&b'\\')
                        && bytes.get(i + 7) == Some(&b'u')
                        && matches!(hex4(bytes, i + 8), Some(0xDC00..=0xDFFF));
                    if !paired {
                        return None;
                    }
                    i += 12;
                }
                Some(0xDC00..=0xDFFF) => return None,
                // A bad escape is a syntax error, found later.
                _ => i += 2,
            },
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    Some(bytes.len())
}

fn hex4(bytes: &[u8], at: usize) -> Option<u16> {
    let digits = bytes.get(at..at + 4)?;
    let text = std::str::from_utf8(digits).ok()?;
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(s: &str) -> Box<RawValue> {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn object_get_finds_the_last_value() {
        let v = raw(r#"{"data":{"data":{"a":1}},"x":"1","x":"2"}"#);
        let data = object_get(&v, "data").unwrap();
        assert_eq!(object_get(data, "data").unwrap().get(), r#"{"a":1}"#);
        assert_eq!(object_get(&v, "x").unwrap().get(), r#""2""#);
        assert!(object_get(&v, "missing").is_none());
        assert!(object_get(&raw("[1]"), "0").is_none());
        assert!(object_get(&raw("null"), "a").is_none());
    }

    #[cfg(any(
        feature = "gitlab",
        feature = "vault",
        feature = "azure",
        feature = "gcp"
    ))]
    #[test]
    fn json_string_decodes_strings_only() {
        assert_eq!(
            json_string(&raw(r#""a\"b\u00e9""#)).as_deref(),
            Some("a\"b\u{e9}")
        );
        assert_eq!(json_string(&raw(r#""""#)).as_deref(), Some(""));
        for other in ["1", "null", "true", "[\"a\"]", r#"{"a":"b"}"#] {
            assert_eq!(json_string(&raw(other)), None, "{other}");
        }
    }

    #[test]
    fn is_empty_container_allows_whitespace_only() {
        for empty in ["{}", "[]", " { } ", "\n[\t]\r\n"] {
            assert!(is_empty_container(empty), "{empty:?}");
        }
        for other in [
            "", "{", "[", "{]", "[}", "{}{}", "{} x", "[1]", "{ }}", "\u{a0}{}",
        ] {
            assert!(!is_empty_container(other), "{other:?}");
        }
    }

    #[cfg(any(feature = "azure", feature = "gcp"))]
    #[test]
    fn shared_helpers_match_php() {
        assert!(filled("a") && filled("00") && filled(" "));
        assert!(!filled("") && !filled("0"));
        assert!(is_object(&raw("{}")) && is_object(&raw(r#"{"a":1}"#)));
        assert!(!is_object(&raw("[]")) && !is_object(&raw("null")));
        assert!(is_null(&raw("null")));
        assert!(!is_null(&raw("0")) && !is_null(&raw(r#""null""#)));
    }

    #[test]
    fn prescan_counts_only_structural_brackets() {
        assert!(matches!(prescan(r#"["[[[", "\"{{"]"#), Scan::Fine));
        assert!(matches!(prescan(r#"["\ud83d\ude00"]"#), Scan::Fine));
        assert!(matches!(prescan(r#"["\ud83d"]"#), Scan::Invalid));
        assert!(matches!(prescan(r#"["\ude00"]"#), Scan::Invalid));
        assert!(matches!(prescan(r#"["\ud83d\u0041"]"#), Scan::Invalid));
        assert!(matches!(prescan(&"[".repeat(512)), Scan::Fine));
        assert!(matches!(prescan(&"[".repeat(513)), Scan::TooDeep));
        // Document order: the first problem wins.
        let deep_then_bad = format!("{}\"\\ud800\"", "[".repeat(513));
        assert!(matches!(prescan(&deep_then_bad), Scan::TooDeep));
        let bad_then_deep = format!("[\"\\ud800\",{}", "[".repeat(513));
        assert!(matches!(prescan(&bad_then_deep), Scan::Invalid));
    }

    #[test]
    fn lossy_count_matches_from_utf8_lossy() {
        for bytes in [
            &b"abc"[..],
            b"\xff\xfe\xfd",
            b"\xe4\xb8\xe4\xb8\xe4\xb8",
            "äöü".as_bytes(),
            b"a\xf0\x9f\x98b\xc3",
            b"",
        ] {
            assert_eq!(
                lossy_char_count(bytes),
                String::from_utf8_lossy(bytes).chars().count()
            );
        }
    }
}
