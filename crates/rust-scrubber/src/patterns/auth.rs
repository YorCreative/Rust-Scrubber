//! Authorization header credentials and passwords in URLs.

use std::ops::Range;

use super::text::{
    AUTHORIZATION, BEFORE_WORD, FOLDED_SCHEME_GAP, StaticRegex, after_scheme, compiled,
    has_letter_and_digit, is_basic_credential, looks_random,
};
use crate::pattern::{Refined, RegexPattern, UrlRole};

fn credential(name: &'static str, scheme: &str, alphabet: &str) -> RegexPattern {
    // In a decoded field the scheme has already been checked by keyed().
    // The credential runs to the end of the string, including punctuation.
    static DECODED: StaticRegex = StaticRegex::new(|| {
        compiled(&format!(
            r"(?s:\b(?:basic|bearer){FOLDED_SCHEME_GAP}(.+))\z"
        ))
    });
    RegexPattern::new(
        name,
        format!("{BEFORE_WORD}{scheme}{FOLDED_SCHEME_GAP}([{alphabet}]+)"),
    )
    .redact_group(1)
    .field_captures(&DECODED)
}

/// Keep a credential that follows an authorization field name, or that looks
/// like one by itself. `Basic knowledge` and `bearer of news` are neither.
fn accept(
    hay: &[u8],
    candidate: Range<usize>,
    value: Range<usize>,
    scheme: &[u8],
    looks_like_one: fn(&[u8]) -> bool,
) -> Refined {
    let named = || {
        hay[candidate.clone()]
            .windows(scheme.len())
            .position(|w| w.eq_ignore_ascii_case(scheme))
            .is_some_and(|at| follows_authorization_name(hay, candidate.start + at))
    };
    if looks_like_one(&hay[value.clone()]) || named() {
        Refined::Redact(value)
    } else {
        Refined::Skip(value.start)
    }
}

/// Whether `at` is the start of the value of an `authorization` or `auth`
/// field, in any spelling that headers, query strings and loggers use.
fn follows_authorization_name(hay: &[u8], at: usize) -> bool {
    const LOOK_BACK: usize = 80;
    static NAME: StaticRegex = StaticRegex::new(|| {
        compiled(&format!(
            concat!(
                // name: value, name=value, "name" => "value", "name":["value"]
                r#"(?:{name}\]?\\*["'`]?\s{{0,8}}(?:=>|:=|[:=]|%3a|%3d)(?:\s|\+|%20){{0,8}}"#,
                r#"(?:\[\s{{0,4}}|[a-z]{{1,12}}\(){{0,2}}\\*["'`]?"#,
                // ("name", "value")
                r#"|\(\\*["'`](?:proxy-)?{name}\\*["'`]\s{{0,4}},\s{{0,4}}\\*["'`]"#,
                r#")\s{{0,4}}$"#,
            ),
            name = AUTHORIZATION
        ))
    });
    // Keep the lookback bounded for the general grammar. Aligned
    // headers may have arbitrary horizontal padding on either side of
    // the separator. Walk only the adjacent whitespace, never the line.
    if NAME.is_match(&hay[at.saturating_sub(LOOK_BACK)..at]) {
        return true;
    }
    fn unpad(mut text: &[u8]) -> &[u8] {
        while matches!(text.last(), Some(b' ' | b'\t')) {
            text = &text[..text.len() - 1];
        }
        text
    }
    let before = unpad(&hay[..at]);
    let before = match before.last() {
        Some(b'"' | b'\'') => unpad(&before[..before.len() - 1]),
        _ => before,
    };
    let Some((b':' | b'=', key)) = before.split_last() else {
        return false;
    };
    let key = unpad(key);
    static KEY: StaticRegex = StaticRegex::new(|| compiled(&format!(r#"{AUTHORIZATION}["']?$"#)));
    KEY.is_match(&key[key.len().saturating_sub(LOOK_BACK)..])
}

/// The credential in the JSON value of an authorization key.
fn keyed(key: &[u8], value: &[u8], scheme: &[u8]) -> Option<Range<usize>> {
    static KEY: StaticRegex = StaticRegex::new(|| compiled(&format!("{AUTHORIZATION}$")));
    let (found, credential) = after_scheme(value)?;
    (found.eq_ignore_ascii_case(scheme) && KEY.is_match(key)).then_some(credential)
}

/// Redact the credential following `Basic`, preserving the scheme and spacing.
///
/// It must follow an authorization field name, be the Base64 of a
/// `user:password`, or look random.
pub fn authorization_basic() -> RegexPattern {
    credential("AuthorizationBasic", "basic", "a-z0-9=:_+/-")
        .testable(r#"basic f9Iu+YwMiJEsQu/vBHlbUNZRkN/ihdB1sNTU"#)
        .refine(|hay, caps, value| {
            accept(hay, caps.get(0).unwrap().range(), value, b"basic", |v| {
                is_basic_credential(v) || looks_random(v)
            })
        })
        .keyed(|key, value| keyed(key, value, b"basic"))
}

/// Redact the token following `Bearer`, including tokens separated by a formatted tab.
///
/// It must follow an authorization field name, have at least 16 characters
/// with a letter and a digit, or look random.
pub fn authorization_bearer() -> RegexPattern {
    credential("AuthorizationBearer", "bearer", "a-z0-9_~.=:+/-")
        .testable(r#"bearer YUzqdOgX_PXwGw7jkY1SVOEwEDDOkfKD3sAPGMKFN2smuVg9w_B9-/wQQl=UG_5_Pz56kLfMCnPXoY+10tS9JO5Sw8B0ho65"#)
        .refine(|hay, caps, value| {
            accept(hay, caps.get(0).unwrap().range(), value, b"bearer", |v| {
                (v.len() >= 16 && has_letter_and_digit(v)) || looks_random(v)
            })
        })
        .keyed(|key, value| keyed(key, value, b"bearer"))
}

/// Redact the password in `scheme://user:password@host`, keeping the rest.
///
/// The password runs to the last `@` before the path. A password with a raw
/// `/`, `?` or `#` is found too, unless it starts like a port number.
pub fn url_credentials() -> RegexPattern {
    // A raw quote, backslash or angle bracket ends a URL in a log or in source
    // code. An apostrophe does so only before punctuation. A formatter writes
    // a tab or a backslash in the password as two bytes.
    const PASSWORD: &str = r#"(?:[^\s"'<>`\\/?#]|'[^\s"'<>`\\/?#,:;)\]}]|\\\\|\\t)"#;
    // Standard user information also allows apostrophes beside other
    // sub-delimiters. The alternative for this spelling ends at the first `@`.
    const USERINFO: &str = r"[a-z0-9._~!$&'()*+,;=:%-]";
    RegexPattern::new(
        "UrlCredentials",
        format!(
            concat!(
                r#"://(?:([^\s"'<>`\\:/?#@]+):x-oauth-basic@"#,
                r#"|(?:[^\s"'<>`\\:/?#]|'+[a-z0-9._~!$&()*+,;=%-])*'*:({password}+'*|{userinfo}+)@"#,
                r#"|(?:[^\s"'<>`\\:/?#@]|'+[a-z0-9._~!$&()*+,;=%-])*'*:({password}+(?:[/?#]{password}+)+[/?#]?'*)@)"#,
            ),
            password = PASSWORD,
            userinfo = USERINFO,
        ),
    )
    .requires(|hay| memchr::memmem::find(hay, b"://").is_some())
    .testable("postgres://app:example-password@db:5432/app")
    .refine(|hay, caps, _| {
        // GitHub takes a token as the user, with this fixed password.
        if let Some(token) = caps.get(1) {
            return Refined::Redact(token.start()..caps.get(0).unwrap().end() - 1);
        }
        let Some(password) = caps.get(2).or(caps.get(3)) else {
            return Refined::Retry;
        };
        // What follows a port number is a path or another column.
        let digits = password
            .as_bytes()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let after = &password.as_bytes()[digits..];
        // In quoted collections the next email may supply the only '@'.
        // Check the opening quote too, since apostrophes and parentheses
        // are valid within user information.
        static NEXT_FIELD: StaticRegex =
            StaticRegex::new(|| compiled(r"^'\)*[,;]\(*(?:'|[a-z_][a-z0-9_.-]{0,63}=)"));
        let scheme_end = caps.get(0).unwrap().start();
        let quoted_key = hay[..password.start()].ends_with(b"':")
            && password.as_bytes().starts_with(b"'");
        let quoted_port = (1..=5).contains(&digits) && NEXT_FIELD.is_match(after);
        let crosses_field = (quoted_key || quoted_port)
            && hay[..scheme_end]
                .iter()
                .rev()
                .find(|&&b| !(b.is_ascii_alphanumeric() || b"+.-".contains(&b)))
                == Some(&b'\'');
        if matches!(after, [b'/' | b'?' | b'#', ..] | [b'\\', b't', ..])
            || crosses_field
            // image:tag@sha256:digest is a pinned container image.
            || hay[password.end()..].starts_with(b"@sha256:")
        {
            Refined::Skip(password.end())
        } else {
            Refined::Redact(password.range())
        }
    })
    .url_role(UrlRole::Password)
}
