//! Values that are secret because of the name of their field.
//!
//! A value is redacted to its end, whatever its characters. [`PLACEHOLDER`] and
//! [`Field::is_code`] list the ordinary values that stay.

use std::collections::HashMap;
use std::ops::Range;

use super::text::{
    AUTHORIZATION, BEFORE_NAME, BEFORE_TOKEN, SCHEME_GAP, StaticRegex, WHITE_GAP, after_scheme,
    compiled, has_any, has_letter_and_digit, is_scheme,
};
use crate::pattern::{Refined, RegexPattern};

macro_rules! password_word {
    () => {
        "passw(?:or)?d|passphrase|passcode|pwd"
    };
}
/// The type around a value in `Debug` output, as in `Some(` and `Password(`.
/// `{:#?}` starts a new line after it.
macro_rules! wrapper {
    () => {
        r"(?:Some|Ok|String|Secret|(?-i:[A-Z][A-Za-z0-9]*))\((?:\s|\\+[nrt])*"
    };
}
/// The words for a secret, in the name of its field and in an ordinary value
/// that only names it.
const SECRET_WORD: &str = concat!(password_word!(), "|secret|token|jwt|api[ _-]?key");
/// Words before `token` that make it something other than a credential.
const OTHER_TOKEN: &str =
    "(?:next|prev)?page|next|prev|eos|bos|pad|unk|cancellation|unexpected|expected";
/// Words that some other program put in place of a secret.
const MASKED: &str = "redacted|filtered|hidden|masked";
/// Laravel validation rules.
const RULE: &str = "required|nullable|sometimes|string|confirmed";
/// Other rules that stand beside those, alone and with parameters.
const OTHER_RULE: &str = concat!(
    "(?:bail|filled|present|prohibited|email|ascii|lowercase|uppercase|alpha_num|alpha_dash",
    "|current_password)$",
    "|(?:min|max|size|between|digits|digits_between|regex|not_regex|same|different|in|not_in",
    "|exists|unique|current_password|(?:doesnt_)?(?:start|end)s?_with",
    "|(?:required|present|missing|exclude|prohibited)_[a-z_]+):",
);
/// Names whose value is always a secret. They can have any prefix, and `pass`
/// one that sets it apart from `bypass`.
fn strong() -> String {
    [
        "(?:",
        SECRET_WORD,
        r"|(?:\b|_|db|smtp|mysql|pg|postgres|user|admin|root|ftp|mail|redis|proxy)pass",
        "|secret[_-]?key[_-]?base|app[_-]?key|auth[_-]?key",
        "|(?:secret|private|encryption|signing|master)[ _-]?(?:access[ _-]?)?key",
        ")(?:[_-]?(?:hash|digest|confirmation|[0-9]{1,2})",
        "|[_-](?:prod|production|staging|dev|development|test|local))?",
    ]
    .concat()
}
/// Names that often hold something harmless. Their value must look opaque.
const WEAK: &str = r"access[ _-]?key|session|sess(?:ion)?[_-]?id|connect\.sid";

/// Longer values are always taken. This also bounds the checks on rejected
/// values, which the search visits again.
const CHECKED_LENGTH: usize = 256;

/// The most bytes of a quoted value that goes on in later lines. A quote
/// further away more likely belongs to something else.
const MULTILINE_LENGTH: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    Password,
    Strong,
    WorkingDirectory,
    Weak,
    Authorization,
    /// `x-auth`, which holds nothing but a credential.
    AuthHeader,
}

impl Name {
    /// Whether the value can have an authorization scheme of any name.
    fn is_authorization(self) -> bool {
        matches!(self, Self::Authorization | Self::AuthHeader)
    }

    fn is_password(self) -> bool {
        matches!(self, Self::Password | Self::WorkingDirectory)
    }
}

/// Redact the values of fields named `password`, `secret`, `token`, `api_key`
/// and the like, in `key=value`, `key: value`, JSON, query strings, cookies
/// and headers. The name stays.
pub fn secret_field() -> RegexPattern {
    // The JSON decoder already located the value. Unlike a text assignment
    // it may start on another line or consist entirely of whitespace.
    static DECODED: StaticRegex = StaticRegex::new(|| {
        compiled(&format!(
            r"(?:({})|({WEAK})|({AUTHORIZATION}))\]?(=)(\s*)(?s:(.))",
            strong()
        ))
    });
    RegexPattern::new(
        "SecretField",
        format!(
            concat!(
                r#"(?:({strong})|({weak})|({authorization}))"#,
                r#"(?:\]|%5D)?\\{{0,7}}["'`]?[ \t]*"#,
                r#"(=>|:=|[:=]|%3[AD])([ \t]*)(\S)"#,
            ),
            strong = strong(),
            weak = WEAK,
            authorization = AUTHORIZATION,
        ),
    )
    .redact_group(6)
    .requires(|hay| has_any(hay, &[":", "=", "%3"]))
    .refine_fields(|hay, caps, value, objects| {
        let name_start = caps.get(0).unwrap().start();
        let Some((name, name_end)) = field_name(hay, caps) else {
            return Refined::Skip(value.start);
        };
        let separator = caps.get(4).unwrap();
        let before = preceding_byte(hay, name_start);
        let field = Field {
            name,
            spaced: !caps[5].is_empty() || separator.start() > name_end + 1 || before == Some(b'$'),
            attached: separator.start() == name_end,
            quoted: hay[name_end..separator.start()]
                .iter()
                .any(|b| b"\"'`".contains(b)),
            in_code: before == Some(b'$')
                || matches!(separator.as_bytes(), b"=>" | b":=") && hay[name_end] != b']',
            separator: separator.as_bytes(),
            // a query string or a form body
            query: separator.as_bytes().first() == Some(&b'%')
                || matches!(before, Some(b'?' | b'&' | b'#')),
        };
        let prompt_quote = field.prompt_quote(hay, value.start);
        if prompt_quote == Some(true) {
            return Refined::Skip(value.start);
        }
        if let Some(items) = field.list(hay, value.start, objects) {
            return field.secret_items(hay, value.start, items);
        }
        match field.value(hay, value.start) {
            // When the earlier quoting is ambiguous, also scan the possible
            // assignments inside this match. A quote paired with the wrong
            // partner must not conceal the next credential field.
            Some(range) if prompt_quote.is_none() => Refined::RedactEach(vec![range], value.start),
            Some(range) => Refined::Redact(range),
            None => Refined::Skip(value.start),
        }
    })
    .keyed(keyed)
    .field_captures(&DECODED)
    .testable("password=example-password")
}

/// Whether the built-in `SecretField` detector considers this name when
/// checking a structured value. The value itself can still be a placeholder.
/// Formatters can use this to preserve boundaries before scanning text.
pub fn is_secret_field_name(key: &str) -> bool {
    key_name(key.as_bytes()).is_some()
}

fn key_name(key: &[u8]) -> Option<Name> {
    static KEY: StaticRegex = StaticRegex::new(|| {
        compiled(&format!(
            r"(?:({})|({WEAK})|({AUTHORIZATION}))\]?$",
            strong()
        ))
    });
    field_name(key, &KEY.captures(key)?).map(|(name, _)| name)
}

/// The secret in a JSON value, by the same names.
fn keyed(key: &[u8], value: &[u8]) -> Option<Range<usize>> {
    let name = key_name(key)?;
    let (range, credential) = without_scheme(name, value, 0..value.len());
    is_secret(name, &value[range.clone()], credential).then_some(range)
}

/// The kind and the end of the name in one of the first three groups, unless
/// the text around it gives it another meaning.
fn field_name(hay: &[u8], caps: &regex::bytes::Captures<'_>) -> Option<(Name, usize)> {
    if let Some(weak) = caps.get(2) {
        return Some((Name::Weak, weak.end()));
    }
    let Some(strong) = caps.get(1) else {
        static HEADER: StaticRegex =
            StaticRegex::new(|| compiled(&format!("{BEFORE_TOKEN}x[_-]auth(?:orization)?$")));
        let end = caps.get(3)?.end();
        let name = if HEADER.is_match(last_bytes(&hay[..end])) {
            Name::AuthHeader
        } else {
            Name::Authorization
        };
        return Some((name, end));
    };
    let (start, word) = (strong.start(), strong.as_bytes());
    // `unexpected token=abc` is the end of a message and a field. Before a
    // colon, or in a key on its own, the words belong together.
    let phrase = caps.get(4).is_none_or(|separator| {
        separator.as_bytes().starts_with(b":") || separator.as_bytes() == b"=>"
    });
    let name = match word.to_ascii_lowercase().as_slice() {
        b"token" if is_other_token(hay, start, phrase) => None,
        // the result of a test
        b"pass" if hay[start..].starts_with(b"PASS:") => None,
        _ if word == b"PWD" && is_shell_variable(&hay[..strong.end()]) => {
            Some(Name::WorkingDirectory)
        }
        [b'p', b'a', b's', b's', _, ..] | b"pwd" => Some(Name::Password),
        _ => Some(Name::Strong),
    };
    Some((name?, strong.end()))
}

/// Whether the whole name at the end of `text` is `PWD` or `OLDPWD`. Another
/// prefix, as in `MYSQL_PWD`, makes it a password.
fn is_shell_variable(text: &[u8]) -> bool {
    static NAME: StaticRegex = StaticRegex::new(|| compiled(&format!("{BEFORE_NAME}(?:OLD)?PWD$")));
    NAME.is_match(last_bytes(text))
}

/// Enough of the end of `text` for a short name and what stands before it.
fn last_bytes(text: &[u8]) -> &[u8] {
    &text[text.len().saturating_sub(48)..]
}

/// Whether the word before the `token` at `at` gives it another meaning, as in
/// `next_page_token`, `nextPageToken` and, in a `phrase`, `Unexpected token`.
/// It must be a whole word of the same name, not the end of a path or of the
/// value of another field.
fn is_other_token(hay: &[u8], at: usize, phrase: bool) -> bool {
    // Enough for the longest word and a colour code before it.
    const LOOK_BACK: usize = 48;
    static WORD: StaticRegex =
        StaticRegex::new(|| compiled(&format!("({BEFORE_TOKEN})?({OTHER_TOKEN})([ _.-]?)$")));
    let before = &hay[at.saturating_sub(LOOK_BACK)..at];
    let Some(caps) = WORD.captures(before) else {
        return false;
    };
    let spaced = &caps[3] == b" ";
    let Some(mark) = caps.get(1) else {
        // In the middle of a word, unless the name is in camel case.
        let word = caps.get(2).unwrap().start();
        let camel = !before[word - 1].is_ascii_uppercase() && before[word].is_ascii_uppercase();
        return camel && !spaced;
    };
    let in_value = matches!(mark.as_bytes(), [b] if b"/=._-&?#@~+".contains(b));
    !spaced || phrase && !in_value
}

/// The byte before the path of names that the name at `at` ends.
fn preceding_byte(hay: &[u8], at: usize) -> Option<u8> {
    let name = |b: &u8| b.is_ascii_alphanumeric() || b"_-.[%".contains(b);
    let before = &hay[at.saturating_sub(64)..at];
    before.iter().rev().find(|b| !name(b)).copied()
}

/// Whether the field is one of a `Cookie` or `Set-Cookie` header.
fn in_cookie(hay: &[u8], at: usize) -> bool {
    static HEADER: StaticRegex =
        StaticRegex::new(|| compiled(r#"cookie\\{0,7}["']?[ \t]*[:=][^\r\n]*$"#));
    HEADER.is_match(&hay[at.saturating_sub(1024)..at])
}

struct Field<'a> {
    name: Name,
    /// Whether white space stands next to the separator, or `$` before the
    /// name, as in source code and prose.
    spaced: bool,
    /// Whether the separator directly follows the name.
    attached: bool,
    /// Whether a quote closes the name.
    quoted: bool,
    /// Whether the name or the separator is one that only source code has.
    in_code: bool,
    separator: &'a [u8],
    query: bool,
}

impl Field<'_> {
    /// Whether a quote after a colon closes a surrounding quoted prompt.
    /// None means the possible enclosing string is ambiguous.
    fn prompt_quote(&self, hay: &[u8], at: usize) -> Option<bool> {
        if !self.quoted && self.separator == b":" {
            if let Some((start, depth, quote)) = opening_quote(hay, at) {
                if start == at + depth + 1 && ends_text(&hay[start - 1..]) {
                    return closes_prompt(hay, at, depth, quote);
                }
            }
        }
        Some(false)
    }

    /// The secret that starts at `at`, or nothing if the value is ordinary.
    fn value(&self, hay: &[u8], at: usize) -> Option<Range<usize>> {
        if let Some((start, depth, quote)) = opening_quote(hay, at) {
            // "Enter password:" at the end of a line: that quote closes the
            // text around the name.
            let blank = self.quoted || self.separator[0] != b':';
            let range = start..quoted_end(hay, start, depth, quote, blank);
            let (range, credential) = without_scheme(self.name, hay, range);
            return is_secret(self.name, &hay[range.clone()], credential).then_some(range);
        }
        if self.name.is_authorization() {
            if let Some(range) = parameters(self.name, hay, at) {
                return Some(range);
            }
        }
        // A message can end with "password:" immediately before a named
        // credential field with its own quoted value.
        if self.separator == b":" && !self.quoted && self.spaced {
            if let Some(range) = self.quoted_assignment(hay, at) {
                return Some(range);
            }
        }
        let range = at..self.unquoted_end(hay, at);
        if is_scheme(&hay[range.clone()]) {
            // "Bearer abc": the credential is the next word.
            let start = range.end + gap(&hay[range.end..]);
            let end = self.unquoted_end(hay, start);
            if start > range.end
                && !is_prose(hay, &(start..end))
                && is_secret(self.name, &hay[start..end], true)
            {
                return Some(start..end);
            }
        }
        if self.name.is_authorization() {
            // The same for a scheme that is not known, if a token follows it.
            let start = range.end + gap(&hay[range.end..]);
            let end = self.unquoted_end(hay, start);
            if let Some(start) = unknown_scheme(self.name, &hay[..end], at) {
                return Some(start..end);
            }
        }
        let (range, credential) = without_scheme(self.name, hay, range);
        let value = &hay[range.clone()];
        let ordinary = value.len() <= CHECKED_LENGTH
            && (self.is_code(hay, at, value) || self.spaced && is_prose(hay, &range));
        (!ordinary && is_secret(self.name, value, credential)).then_some(range)
    }

    /// Protect the complete quoted credential in the next assignment.
    /// A password can itself look like an assignment, including one whose
    /// inner value resembles a placeholder. In that case protect the whole
    /// assignment if the outer field identifies it as a secret.
    fn quoted_assignment(&self, hay: &[u8], at: usize) -> Option<Range<usize>> {
        static ASSIGNMENT: StaticRegex =
            StaticRegex::new(|| compiled(r"^([a-z_][a-z0-9_.\[\]-]{0,63})[ \t]*=[ \t]*"));
        let caps = ASSIGNMENT.captures(&hay[at..])?;
        let name = key_name(&caps[1])?;
        let (start, depth, quote) = opening_quote(hay, at + caps.get(0)?.end())?;
        let end = quoted_end(hay, start, depth, quote, true);
        // A suffix joined to the quote makes this a single outer value.
        // Start scanning the suffix after the quote so embedded spaces in
        // the inner value cannot terminate the match early.
        if let Some(after) = after_quote(hay, end, depth, quote) {
            let outer_end = self.unquoted_end(hay, after);
            if outer_end > after {
                return Some(at..outer_end);
            }
        }
        let (value, credential) = without_scheme(name, hay, start..end);
        if is_secret(name, &hay[value.clone()], credential) {
            Some(value)
        } else {
            let end = after_quote(hay, end, depth, quote).unwrap_or(end);
            is_secret(self.name, &hay[at..end], false).then_some(at..end)
        }
    }

    /// The items of the list that starts at `at`, such as `["a", "b"]`, up to
    /// the first one that is broken. Nothing if there is no list, or possibly
    /// a value that only starts like one.
    fn list(&self, hay: &[u8], at: usize, objects: &mut ObjectEnds) -> Option<Vec<Range<usize>>> {
        static OPEN: StaticRegex =
            StaticRegex::new(|| compiled(concat!(r"^(?:\[|", wrapper!(), ")")));
        static GAP: StaticRegex = StaticRegex::new(|| compiled(r"^(?:[\s,]|\\+[nrt])+"));
        static WORD: StaticRegex =
            StaticRegex::new(|| compiled(r#"^([^\s,:;=(){}\[\]"'`\\]+=*)(?:[\s,\])]|\\+[nrt]|$)"#));
        let mut items = Vec::new();
        let (mut i, mut depth) = (at, 0);
        let (mut is_list, mut quoted, mut ended) = (false, false, true);
        // Whether a comma or an opening mark allows for another item.
        let mut separated = true;
        while i < hay.len() {
            let rest = &hay[i..];
            if let Some(open) = OPEN.find(rest).filter(|_| separated) {
                is_list |= rest[0] == b'[';
                depth += 1;
                i += open.end();
            } else if depth == 0 {
                return None;
            } else if let Some(gap) = GAP.find(rest) {
                separated |= gap.as_bytes().contains(&b',');
                i += gap.end();
            } else if matches!(rest[0], b']' | b')') {
                depth -= 1;
                if depth == 0 {
                    ended = self.closers(rest).1;
                    break;
                }
                separated = false;
                i += 1;
            } else if !separated {
                ended = false;
                break;
            } else if let Some((start, depth, quote)) = opening_quote(hay, i) {
                let end = quoted_end(hay, start, depth, quote, true);
                quoted |= items.is_empty();
                items.push(start..end);
                separated = false;
                match after_quote(hay, end, depth, quote) {
                    Some(after) => i = after,
                    None => break,
                }
            } else if is_list && rest[0] == b'{' {
                // Objects have their own field names. Resume the outer scan
                // here so those fields are also checked.
                let Some(end) = objects.end(hay, i) else {
                    ended = false;
                    break;
                };
                items.push(i..i);
                i = end;
                separated = false;
            } else if let Some(word) = WORD.captures(rest) {
                items.push(i..i + word[1].len());
                separated = false;
                i += word[1].len();
            } else {
                ended = false;
                break;
            }
        }
        // Without quotes, a password can start like a list, and the caller's
        // own marker can be a word in brackets.
        (is_list && (quoted || ended && items.len() > 1)).then_some(items)
    }

    /// Redact the secrets among the items of the list at `at`.
    fn secret_items(&self, hay: &[u8], at: usize, items: Vec<Range<usize>>) -> Refined {
        // 'password' => ['required', 'string', 'min:8']
        static VALIDATION: StaticRegex =
            StaticRegex::new(|| compiled(&format!("^(?:{RULE})(?:[|:]|$)")));
        static OTHER: StaticRegex = StaticRegex::new(|| compiled(&format!("^(?:{OTHER_RULE})")));
        let rules = items.iter().any(|i| VALIDATION.is_match(&hay[i.clone()]));
        let mut secrets = Vec::new();
        let mut ordinary = None;
        for item in items {
            let start = item.start;
            if item.is_empty() {
                ordinary.get_or_insert(start);
                continue;
            }
            let rule = rules && OTHER.is_match(&hay[item.clone()]);
            let (value, credential) = without_scheme(self.name, hay, item);
            if !rule && is_secret(self.name, &hay[value.clone()], credential) {
                secrets.push(value);
            } else {
                ordinary = ordinary.or(Some(start));
            }
        }
        match secrets.last().map(|last| last.end) {
            // An ordinary item can hold a field of its own.
            Some(end) => Refined::RedactEach(secrets, ordinary.unwrap_or(end)),
            None => Refined::Skip(at),
        }
    }

    /// The number of closing marks that `rest` starts with, and whether the
    /// value ends before them.
    fn closers(&self, rest: &[u8]) -> (usize, bool) {
        let closers = rest
            .iter()
            .take_while(|b| matches!(b, b',' | b';' | b')' | b']' | b'}' | b'|' | b'.'))
            .count();
        let next = &rest[closers..];
        // `"token":12,"n":1`
        let next_key = !self.attached && matches!(next, [b'"' | b'\'' | b'\\', ..]);
        // A tracing span closes with "}:" before the target.
        let span_end = rest.starts_with(b"}:") && ends_text(&rest[2..]);
        let ends = span_end || next_key || ends_text(next) || starts_next_field(next);
        (closers, ends)
    }

    fn unquoted_end(&self, hay: &[u8], at: usize) -> usize {
        let encoded = self.separator.first() == Some(&b'%');
        let mut i = at;
        while i < hay.len() {
            let rest = &hay[i..];
            let ends = match rest[0] {
                b if b.is_ascii_whitespace() => true,
                // `{"` opens an object, so there is no value before the quote.
                b'"' | b'`' | b'\'' => ends_text(rest) || is_structure(&hay[at..i]),
                b'\\' => match rest.get(1) {
                    Some(b'n' | b'r' | b't') => {
                        // Nothing but a break after `password:` is no value.
                        let blank = i == at && self.separator[0] != b'=';
                        match after_escape(rest).filter(|_| !blank) {
                            Some(len) => {
                                i += len;
                                continue;
                            }
                            None => true,
                        }
                    }
                    Some(b'"' | b'\'' | b'`') => true,
                    Some(b'u') => rest.starts_with(b"\\u00") || rest.starts_with(b"\\u{"),
                    _ => false,
                },
                b'<' => rest.get(1) == Some(&b'/'),
                b'&' | b'#' => self.query || starts_next_field(&rest[1..]),
                b'%' => encoded && rest.starts_with(b"%26"),
                b',' | b';' | b')' | b']' | b'}' | b'|' => {
                    let (closers, ends) = self.closers(rest);
                    if !ends {
                        i += closers;
                        continue;
                    }
                    true
                }
                b'.' => i > at && ends_text(&rest[1..]),
                _ => false,
            };
            if ends {
                break;
            }
            i += 1;
        }
        i
    }

    /// Whether an unquoted value is an expression or a type.
    fn is_code(&self, hay: &[u8], at: usize, value: &[u8]) -> bool {
        // config.password, settings.DB_PASSWORD, os.environ["KEY"]
        static PATH: StaticRegex = StaticRegex::new(|| {
            compiled(r#"^&?[$@]?[a-z_]+(?:(?:\?\.|\.|::|->)[a-z_]+)+(?:[(\[](?:["'$].*)?)?$"#)
        });
        // getToken(), Hash::make($value), Vec<u8>, SecretString, $password
        static EXPRESSION: StaticRegex = StaticRegex::new(|| {
            compiled(concat!(
                r#"^(?:[$@]?[a-z_]+(?:(?:\.|::|->)[a-z_]+)*!?(?:[(\[](?:["'$].*)?|<.*)"#,
                r"|\$[a-z_]+|(?-i:(?:[A-Z][a-z]+){2,}|Text|Secret|Vec|Option|Box))$",
            ))
        });
        // A password can look like those, so only the ones stay that are named
        // like a type or a secret: SecretString, Vec<u8>, $password
        static PASSWORD_EXPRESSION: StaticRegex = StaticRegex::new(|| {
            compiled(concat!(
                r#"^(?:[$@]?[a-z_]+(?:(?:\.|::|->)[a-z_]+)*!?[(\[](?:["'$].*)?"#,
                r"|(?-i:[A-Z][A-Za-z0-9]*)<[\w:<>&'\[\]]*",
                r"|\$[a-z_]*(?:pass|pwd|secret|token|key|hash)[a-z_]*",
                r"|(?-i:(?:[A-Z][a-z]+)*(?:String|Str|Text|Hash|Bytes)",
                r"|(?:Hashed|Encrypted|Secret)Password|Secret|Vec|Option|Box))$",
            ))
        });
        let expression = if self.name.is_password() && !self.in_code {
            &PASSWORD_EXPRESSION
        } else {
            &EXPRESSION
        };
        is_structure(value)
            // token::refresh
            || (self.attached && !self.spaced && self.separator == b":" && value[0] == b':')
            || (!self.query && PATH.is_match(value) && !in_cookie(hay, at))
            || (self.spaced && expression.is_match(value))
    }
}

/// Whether there are only the marks between values here, and no value.
fn is_structure(value: &[u8]) -> bool {
    value.iter().all(|b| b" \t,:;)]}([{=~>".contains(b))
}

/// The length of the part of `rest` that still belongs to an unquoted value,
/// which has a backslash and an `n`, `r` or `t` here. Nothing if a formatter
/// wrote out a line break or a tab, and a new field or sentence starts there.
fn after_escape(rest: &[u8]) -> Option<usize> {
    static BREAK: StaticRegex = StaticRegex::new(|| compiled(r"^(?:\\+r)?\\+[nrt]"));
    static NEW: StaticRegex = StaticRegex::new(|| {
        compiled(concat!(
            // a list, [INFO], the end of an object, {"a":1}, <tag>
            r#"^(?:[#*>|-]+(?:\s|$)|\[[\w .:,+-]*\]|[)\]}]+(?:[\s,;\\"']|$)|[{(\[]+["'`]|</?[a-z]"#,
            // 2026-12-15, 10:00:00
            r"|\d{1,4}[:/.-]\d{1,2}[:/.-]\d",
            // user=bob, Host: a
            r#"|[a-z_][\w.\[\]:-]*(?:=[^\s=\\]|:(?:[\s\\"']|$)))"#,
        ))
    });
    static WORD: StaticRegex =
        StaticRegex::new(|| compiled(r"^[a-z]+(?:[_'-][a-z]+)*[,.;:!?)\]}]*"));
    let mut i = 0;
    loop {
        i += BREAK.find(&rest[i..])?.end();
        let text = &rest[i..];
        if NEW.is_match(text) {
            return None;
        }
        let word = WORD.find(text).map_or(0, |word| word.end());
        let next = &text[word..];
        match next {
            // a blank line, the end of the text, or a string
            [] | [b'\\' | b'"' | b'\'' | b'`', ..] if word == 0 => return None,
            // `next line`
            [b, ..] if b.is_ascii_whitespace() => return None,
            // One word in this line. The next one decides.
            _ if BREAK.is_match(next) => i += word,
            _ => return Some(i + word),
        }
    }
}

/// Nested objects encountered while skipping an object in a list. The field
/// search resumes inside that object, so it can encounter the same children
/// again. Remember even the unfinished ones to avoid rescanning a truncated
/// record once per level. Discard the offsets at the end of this scan.
#[derive(Default)]
pub(crate) struct ObjectEnds(HashMap<usize, Option<usize>>);

impl ObjectEnds {
    fn end(&mut self, hay: &[u8], at: usize) -> Option<usize> {
        if let Some(end) = self.0.get(&at) {
            return *end;
        }
        let mut nested = Vec::new();
        let mut i = at + 1;
        while i < hay.len() {
            match hay[i] {
                b'{' => {
                    nested.push(i);
                    self.0.insert(i, None);
                }
                b'}' => match nested.pop() {
                    Some(start) => {
                        self.0.insert(start, Some(i + 1));
                    }
                    None => return Some(i + 1),
                },
                b'"' | b'\'' | b'\\' => {
                    let (start, escapes, quote) = opening_quote(hay, i)?;
                    let end = quoted_end(hay, start, escapes, quote, true);
                    i = after_quote(hay, end, escapes, quote)?;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        None
    }
}

/// The start of a quoted value, the number of backslashes before its quote,
/// and the quote. Sees through `Some(` and the prefix of a literal.
fn opening_quote(hay: &[u8], at: usize) -> Option<(usize, usize, u8)> {
    static OPENER: StaticRegex = StaticRegex::new(|| {
        compiled(concat!(
            "^(?:",
            wrapper!(),
            r#"){0,3}(?:b|r|u|f|br|rb)?(\\{0,15})(["'`])"#
        ))
    });
    let window = &hay[at..hay.len().min(at + 256)];
    let caps = OPENER.captures(window)?;
    Some((at + caps.get(0).unwrap().end(), caps[1].len(), caps[2][0]))
}

/// A quote after a bare prompt can close an enclosing string, as in
/// `prompt="Enter password:"`. Do not take the next field's opening quote
/// for the end of this prompt's supposed value.
fn closes_prompt(hay: &[u8], at: usize, depth: usize, quote: u8) -> Option<bool> {
    // Bound how many previous quotes each candidate visits. With more
    // complicated preceding text, keep both possible redactions.
    const LOOK_BACK_QUOTES: usize = 128;
    let before = &hay[..at];
    let mut inside = false;
    let mut nearest = None;
    for (count, i) in memchr::memrchr2_iter(quote, b'\n', before).enumerate() {
        if before[i] == b'\n' {
            break;
        }
        if count == LOOK_BACK_QUOTES {
            return None;
        }
        let slashes = before[..i]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if slashes < depth {
            break;
        }
        if (slashes - depth) / (depth + 1) % 2 != 0 {
            continue;
        }
        if quote == b'\'' && i > 0 && is_word(hay[i - 1]) && is_word(hay[i + 1]) {
            continue;
        }
        nearest.get_or_insert(i);
        inside = !inside;
    }
    // A nearby quote that looks like an opener can still be a closer (for
    // example, a field value ending in `=`). Check the preceding delimiters
    // as well before skipping the candidate.
    let opened = nearest.is_some_and(|i| i == depth || opens_value(hay, i, depth, quote));
    if inside && opened {
        // A quote inside another field (for example the apostrophe in
        // "'tis") can look like a prompt opener. A closing quote on this
        // line is evidence of a real value unless it opens the next field.
        if let Stop::Quote(i) = next_stop(hay, at + depth + 1, depth, quote) {
            if !opens_value(hay, i, depth, quote) {
                return None;
            }
        }
    }
    (inside == opened).then_some(inside)
}

/// Where the search for the end of a quoted value stops.
enum Stop {
    /// A quote like the one that opened the value.
    Quote(usize),
    /// A quote of the text around the value, which ends it too.
    Outer(usize),
    /// The end of the line or of the text.
    Line(usize),
}

/// The first stop from `at`, for a quote that stands behind `depth`
/// backslashes.
fn next_stop(hay: &[u8], at: usize, depth: usize, quote: u8) -> Stop {
    let mut slashes = 0;
    for (i, &b) in hay.iter().enumerate().skip(at) {
        match b {
            b'\\' => {
                slashes += 1;
                continue;
            }
            b'\n' => return Stop::Line(i),
            _ if slashes < depth && (b == quote || b == b'"') => return Stop::Outer(i - slashes),
            _ if b == quote && (slashes - depth) / (depth + 1) % 2 == 0 => return Stop::Quote(i),
            _ => slashes = 0,
        }
    }
    Stop::Line(hay.len())
}

/// The end of a value inside quotes that stand behind `depth` backslashes. It
/// goes on in later lines if one of them closes it, and ends with its line if
/// none does. `blank` allows for nothing at all in the first line.
fn quoted_end(hay: &[u8], start: usize, depth: usize, quote: u8, blank: bool) -> usize {
    let mut at = start;
    let line = loop {
        match next_stop(hay, at, depth, quote) {
            Stop::Outer(i) => return i,
            Stop::Line(i) => break i,
            Stop::Quote(i) => match hay.get(i + 1) {
                // Two quotes that stand for one, or an apostrophe.
                Some(next) if depth == 0 && *next == quote => at = i + 2,
                Some(next) if quote == b'\'' && next.is_ascii_alphanumeric() => at = i + 1,
                _ => return i - depth,
            },
        }
    };
    let cr = line < hay.len() && hay[start..line].ends_with(b"\r");
    let end = line - usize::from(cr);
    let first = &hay[start..end];
    if first.is_empty() && !blank || !first.is_empty() && is_between_quotes(first) {
        return end;
    }
    at = line + 1;
    while at < hay.len() && at - start <= MULTILINE_LENGTH {
        let i = match next_stop(hay, at, depth, quote) {
            Stop::Line(i) => {
                at = i + 1;
                continue;
            }
            Stop::Quote(i) if i - start <= MULTILINE_LENGTH => i,
            _ => break,
        };
        let next = hay.get(i + 1);
        if depth == 0 && next == Some(&quote) {
            at = i + 2;
        } else if opens_value(hay, i, depth, quote) {
            break;
        } else if quote == b'\'' && is_word(hay[i - 1]) && next.is_some_and(|b| is_word(*b)) {
            at = i + 1;
        } else {
            return i - depth;
        }
    }
    end
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || !b.is_ascii()
}

/// Whether the quote at `at` opens a value, and so can't close one that began
/// in a line before it.
fn opens_value(hay: &[u8], at: usize, depth: usize, quote: u8) -> bool {
    // `key=b'abc'`
    static PREFIX: StaticRegex =
        StaticRegex::new(|| compiled(r"[=:(\[{,][ \t]*(?:b|r|u|f|br|rb)$"));
    // Enough of a line to look for the other quote in.
    const LINE_LENGTH: usize = 1024;
    let mut from = at - depth;
    let before = hay[from - 1];
    if is_word(before) && PREFIX.is_match(&hay[from.saturating_sub(16)..from]) {
        return true;
    }
    let content = |b: &u8| is_word(*b) || b"_$%{[(@*~".contains(b);
    let markup = matches!(hay[at + 1..], [b'<', next, ..] if next != b'/');
    if markup || hay.get(at + 1).is_some_and(content) {
        return !is_word(before);
    }
    // `msg=" hello"`, but not `YWJj=" id=42` or a quote that starts its line:
    // it stands where a value starts, and its line has the other quote too.
    let indent = |b: &&u8| matches!(b, b' ' | b'\t');
    let starts_line = || hay[..from].iter().rev().find(|b| !indent(b)) == Some(&b'\n');
    if !b"=:([{, \t".contains(&before) || starts_line() {
        return false;
    }
    let hay = &hay[..hay.len().min(from + LINE_LENGTH)];
    let mut quotes = 0;
    while let Stop::Quote(i) = next_stop(hay, from, depth, quote) {
        quotes += 1;
        from = i + 1;
    }
    quotes % 2 == 0
}

/// The offset after the closing quote, if there is one at `end`.
fn after_quote(hay: &[u8], end: usize, depth: usize, quote: u8) -> Option<usize> {
    let (slashes, rest) = hay[end..].split_at_checked(depth)?;
    let closed = slashes.iter().all(|b| *b == b'\\') && rest.first() == Some(&quote);
    closed.then_some(end + depth + 1)
}

/// All the parameters after the scheme at `at`, as in `Digest username="jo",
/// response="abc"`. Together they are the credential. After a word that is not
/// known as a scheme they need the usual spelling, since other fields can
/// follow it.
fn parameters(name: Name, hay: &[u8], at: usize) -> Option<Range<usize>> {
    const SPACE: &str = r"(?:[ \t]|\\t|%20)*";
    static SCHEME: StaticRegex =
        StaticRegex::new(|| compiled(&format!("^([a-z][a-z0-9-]*){SCHEME_GAP}")));
    static NAME: StaticRegex =
        StaticRegex::new(|| compiled(&format!(r"^([\w*.-]+)({SPACE})=({SPACE})")));
    static QUOTE: StaticRegex = StaticRegex::new(|| compiled(r#"^(\\{0,15})(["'])"#));
    // With the quotes of `username*=UTF-8''J%C3%B6`.
    static WORD: StaticRegex = StaticRegex::new(|| compiled(r#"^(?:[^\s,"'\\]|'[\w%'])*"#));
    // A folded header goes on in the next line.
    static COMMA: StaticRegex = StaticRegex::new(|| {
        compiled(&format!(
            r"^{SPACE},{SPACE}(?:(?:\r?\n|(?:\\+r)?\\+n)[ \t]+)?"
        ))
    });
    // Digest, OAuth 1.0 and AWS signatures allow whitespace around their
    // parameter assignments.
    static SIGNATURE: StaticRegex =
        StaticRegex::new(|| compiled("^(?:digest|oauth|aws4-.+|[a-z0-9-]+-sha-?[0-9]+)$"));
    let scheme = SCHEME.captures(&hay[at..])?;
    let start = at + scheme.get(0).unwrap().end();
    let always = SIGNATURE.is_match(&scheme[1]);
    let known = always || is_scheme(&scheme[1]);
    if !known && (name == Name::AuthHeader || is_credential(&scheme[1])) {
        // The credential itself, and then another field.
        return None;
    }
    // OAuth can carry either signature parameters or a single padded
    // credential. In the latter case the next assignment is another field.
    if !always || scheme[1].eq_ignore_ascii_case(b"oauth") {
        if let Some(len) = padded_credential(&hay[start..]) {
            return Some(start..start + len);
        }
    }
    let mut end = None;
    let mut i = start;
    while let Some(caps) = NAME.captures(&hay[i..]) {
        let (before, after) = (!caps[2].is_empty(), !caps[3].is_empty());
        let from = i + caps.get(0).unwrap().end();
        let quote = QUOTE.captures(&hay[from..]);
        let single = quote.as_ref().is_some_and(|open| &open[2] == b"'");
        if !known && (before || after || single) {
            break;
        }
        if end.is_some() && key_name(&caps[1]).is_some_and(Name::is_authorization) {
            break;
        }
        let to = match &quote {
            Some(open) => {
                let (depth, quote) = (open[1].len(), open[2][0]);
                let close = quoted_end(hay, from + depth + 1, depth, quote, true);
                after_quote(hay, close, depth, quote).unwrap_or(close)
            }
            None => from + WORD.find(&hay[from..]).map_or(0, |word| word.end()),
        };
        let value = &hay[from..to];
        // `==` and `=>` are no assignment.
        if value.starts_with(b">") || before && value.starts_with(b"=") {
            break;
        }
        // Another field, as in `token=Bearer abc`.
        if quote.is_none() && is_scheme(value) && gap(&hay[to..]) > 0 {
            break;
        }
        let missing = value.is_empty() || after && !before;
        if end.is_none() && quote.is_none() && !always && missing {
            break;
        }
        end = Some(to);
        match COMMA.find(&hay[to..]) {
            Some(comma) => i = to + comma.end(),
            None => break,
        }
    }
    end.map(|end| start..end)
}

/// The length of the one credential that `rest` starts with, such as
/// `am86YWI=`, if its padding tells it from the name of a parameter.
fn padded_credential(rest: &[u8]) -> Option<usize> {
    static PADDED: StaticRegex = StaticRegex::new(|| compiled(r"^([\w.-]+)(=+)\\{0,15}"));
    // nonce, oauth_token, apiKey
    static NAME: StaticRegex =
        StaticRegex::new(|| compiled(r"^(?-i:[A-Z]?[a-z]+(?:[_.-]?[A-Z]?[a-z]+)*)$"));
    let caps = PADDED.captures(rest)?;
    let end = caps.get(2).unwrap().end();
    let next = &rest[caps.get(0).unwrap().end()..];
    let ends = |b: u8| b.is_ascii_whitespace() || b",;)]}\\\"'`".contains(&b);
    let is_name = caps[2].len() == 1 && NAME.is_match(&caps[1]);
    let found = match next {
        // The quote closes the string around the credential. A value in double
        // quotes can start with such a character too.
        [quote @ (b'"' | b'\''), after @ ..] => {
            after.first().is_none_or(|b| ends(*b) && b != quote) && !(is_name && *quote == b'"')
        }
        [b, ..] if !ends(*b) && *b != b'&' && caps[0].len() == end => false,
        _ => !is_name,
    };
    found.then_some(end)
}

/// The length of the gap after an authorization scheme.
fn gap(text: &[u8]) -> usize {
    static GAP: StaticRegex = StaticRegex::new(|| compiled(&format!("^{SCHEME_GAP}")));
    GAP.find(text).map_or(0, |m| m.end())
}

/// The value without the authorization scheme it starts with, and whether it
/// had one.
fn without_scheme(name: Name, hay: &[u8], value: Range<usize>) -> (Range<usize>, bool) {
    if let Some((_, credential)) = after_scheme(&hay[value.clone()]) {
        return (value.start + credential.start..value.end, true);
    }
    let unknown = name
        .is_authorization()
        .then(|| unknown_scheme(name, &hay[..value.end], value.start));
    match unknown.flatten() {
        Some(start) => (start..value.end, true),
        None => (value, false),
    }
}

/// The start of the credential in the authorization value from `at` to the end
/// of `hay`, if it starts with a word that can be a scheme. What follows must
/// be a single token or parameters in quotes, since it can also be a sentence.
fn unknown_scheme(name: Name, hay: &[u8], at: usize) -> Option<usize> {
    static SCHEME: StaticRegex =
        StaticRegex::new(|| compiled(&format!(r"^\s*([a-z][a-z0-9_-]*){WHITE_GAP}")));
    // A path, a URL or a date.
    static OTHER: StaticRegex =
        StaticRegex::new(|| compiled(r"^(?:/|[a-z][a-z0-9+.-]*://|\d{4}-\d\d-\d\d)"));
    let caps = SCHEME.captures(&hay[at..])?;
    let start = at + caps.get(0)?.end();
    let credential = hay[start..].trim_ascii_end();
    let padding = credential.iter().rev().take_while(|b| **b == b'=').count();
    let unpadded = &credential[..credential.len() - padding];
    let token = is_opaque(credential)
        && !credential.iter().any(u8::is_ascii_whitespace)
        && !starts_next_field(unpadded)
        && !OTHER.is_match(credential);
    let quoted = || credential.iter().any(|b| matches!(b, b'"' | b'\''));
    let found = token || quoted() && parameters(name, hay, at).is_some();
    (found && !is_credential(&caps[1])).then_some(start)
}

/// Whether the text or the string around a value ends here.
fn ends_text(rest: &[u8]) -> bool {
    let closes = |b: &u8| b.is_ascii_whitespace() || b",:;)]}>&.+\"'`\\".contains(b);
    match rest {
        [b'"' | b'\'' | b'`', after @ ..] => after.first().is_none_or(closes),
        [] | [b'\\', ..] | [b'<', b'/', ..] => true,
        [b, ..] => b.is_ascii_whitespace(),
    }
}

/// Whether `rest` begins with the `name=` of another field.
fn starts_next_field(rest: &[u8]) -> bool {
    static NEXT: StaticRegex = StaticRegex::new(|| compiled(r"^[a-z_][a-z0-9_. \[\]-]{0,40}="));
    NEXT.is_match(&rest[..rest.len().min(48)])
}

/// A plain word that another word follows, as in `The secret: hard work`.
fn is_prose(hay: &[u8], value: &Range<usize>) -> bool {
    static NEXT_WORD: StaticRegex = StaticRegex::new(|| compiled(r"^[,;.]? [a-z]+(?:[^\w=:]|$)"));
    let word = hay[value.clone()]
        .iter()
        .all(|b| b.is_ascii_alphabetic() || matches!(b, b'-' | b'\'' | b'/'));
    word && NEXT_WORD.is_match(&hay[value.end..hay.len().min(value.end + 48)])
}

/// Whether there is only what can stand between two quotes that were paired
/// wrongly.
fn is_between_quotes(value: &[u8]) -> bool {
    value.iter().all(|b| b" ,:;)]}".contains(b))
}

/// Whether the value looks like a key or a token, and not like text.
fn is_opaque(value: &[u8]) -> bool {
    value.len() >= 16 && has_letter_and_digit(value) && !value.contains(&b' ')
}

/// Whether the value of an authorization field is a credential by itself: one
/// that looks like a token, or a short one that is not the name of a method,
/// such as `oauth2` or `scram-sha-256`.
fn is_credential(value: &[u8]) -> bool {
    static METHOD: StaticRegex = StaticRegex::new(|| {
        compiled(concat!(
            "^(?:(?:[a-z]+[_-])*[a-z]*(?:oauth|sha|md|chap|ntlm|saml|krb|tls|ssl)-?v?[0-9_-]+",
            "|(?:aes|hmac|scram|sha|tls|ssl)[_-][a-z0-9_-]*)$",
        ))
    });
    let short = || {
        value.len() >= 8
            && has_letter_and_digit(value)
            && !value.iter().any(|b| b" \t\r\n/:.(%".contains(b))
            && !METHOD.is_match(value)
    };
    is_opaque(value) || short()
}

/// Whether a value that has a secret name can be a secret. `credential` says
/// that an authorization scheme stands before it.
fn is_secret(name: Name, value: &[u8], credential: bool) -> bool {
    static PLACEHOLDER: StaticRegex = StaticRegex::new(|| {
        let parts = [
            // words that stand for a value or say that there is none
            r"^(?:null|nil|none|undefined|true|false|yes|no|on|off|optional|",
            RULE,
            r"|str|&str|int|bool|boolean|number|any|text|unknown",
            r"|expired|invalid|missing|valid|revoked|rejected|denied|empty|unset|new|await|async",
            r"|function|",
            MASKED,
            // the name of a secret
            r"|(?:(?:my|your|the|new|old|current|user|db|access|refresh|client|csrf)[ _-]?)?(?:",
            SECRET_WORD,
            r"))$",
            // ${VAR} {{ name }} %s <name> [FILTERED]
            r"|^\$\{[a-z_][\w.]*\}$|^(?-i:\$\{[A-Z_][A-Z0-9_]*)$|^\$?\{\{(?:[\w. ]*\}\})?$|^%[sdvq]$",
            r"|^<(?:[a-z]+[ _-])*(?:key|value|name|",
            SECRET_WORD,
            r")>$|^\[(?:",
            MASKED,
            r")\]?$",
            // required|string|min:8
            r"|^(?:current_password|",
            RULE,
            r")[|:]",
        ];
        compiled(&parts.concat())
    });
    // The label of a field, as in "Enter your password". It has a whole word
    // for the secret. For a password that is one of its own names, since a
    // passphrase can have `key` or `token` in it. Only the message of a
    // validator can have digits: "The users.0.password field must be at least
    // 8 characters."
    fn label(words: &str) -> regex::bytes::Regex {
        const TEXT: &str = "[a-z ,.'?!:-]*";
        const FAILS: &str = "is|must|has|does|format|confirmation";
        let label = format!(r"^[a-z]{TEXT}\b(?:{words})s?\b{TEXT}$");
        let name = format!(r"[\w .-]*(?:\b|_)(?:{words})(?:\b|_)[\w .-]*");
        compiled(&format!(
            r"{label}|^the {name} ?field (?:{FAILS}) [\w ,.'-]+$"
        ))
    }
    static PASSWORD_LABEL: StaticRegex = StaticRegex::new(|| label(password_word!()));
    static LABEL: StaticRegex = StaticRegex::new(|| label(&format!("key|{SECRET_WORD}")));
    if value.len() > CHECKED_LENGTH {
        return true;
    }
    let label = match name {
        Name::Password => &PASSWORD_LABEL,
        _ => &LABEL,
    };
    // Nothing at all, or the mask of a pattern with one of its own.
    if value.iter().all(|b| b"*.:-() ".contains(b))
        || is_between_quotes(value)
        || PLACEHOLDER.is_match(value)
        || (value.contains(&b' ') && label.is_match(value))
    {
        return false;
    }
    // In quotes the value can go on in later lines.
    let first_line = || value.split(|b| *b == b'\n').next().unwrap_or_default();
    let opaque = || is_opaque(value) || is_opaque(first_line().trim_ascii_end());
    match name {
        Name::Password => true,
        // `PWD=/home/jo`
        Name::WorkingDirectory => !value.starts_with(b"/"),
        Name::Strong | Name::AuthHeader => {
            credential || value.len() > 3 || !value.iter().all(u8::is_ascii_digit)
        }
        Name::Weak => opaque(),
        Name::Authorization => credential || opaque() || is_credential(value),
    }
}
