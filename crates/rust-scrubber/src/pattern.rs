//! Pattern model and match iteration.

use regex::bytes::{Captures, Regex, RegexBuilder};
use std::borrow::Cow;
use std::fmt;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

/// Extra acceptance check run on a candidate match; return `false` to reject it.
///
/// A rejected candidate still costs a full match attempt, and the search then
/// resumes one byte after its start. Keep guarded patterns bounded in length,
/// or a long run of rejected candidates can take quadratic time.
pub type Guard = Arc<dyn Fn(&[u8], &Captures<'_>) -> bool + Send + Sync>;

/// A built-in's last word on a candidate: what to redact, or where to go on.
///
/// `range` is the configured group of `caps`. Unlike a [`Guard`], a refinement
/// can move the ends of the match, and it decides where the search resumes, so
/// a long rejected candidate is not searched again from each of its bytes.
pub(crate) type Refine = fn(&[u8], &Captures<'_>, Range<usize>) -> Refined;

type RefineFields =
    fn(&[u8], &Captures<'_>, Range<usize>, &mut crate::patterns::ObjectEnds) -> Refined;

#[derive(Clone, Copy)]
enum Refinement {
    Plain(Refine),
    Fields(RefineFields),
}

pub(crate) enum Refined {
    /// Redact this range and go on after it.
    Redact(Range<usize>),
    /// Redact each of these ranges, one match each, and go on at this offset.
    RedactEach(Vec<Range<usize>>, usize),
    /// Not a match. Go on one byte after the candidate's start. Only for
    /// candidates of bounded length.
    Retry,
    /// Not a match. Go on at this offset, inside or after the candidate.
    Skip(usize),
}

/// Finds the part of a JSON value to redact because of its key.
pub(crate) type KeyedValue = fn(key: &[u8], value: &[u8]) -> Option<Range<usize>>;

/// How a pattern takes part in telling a URL's password from an email address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlRole {
    None,
    /// Matches end at the `@` that closes a URL's user information.
    Password,
    /// Matches across such an `@` are not what they look like. Drop them.
    Yields,
}

/// A regex-based detection pattern.
///
/// Matching is ASCII case-insensitive and byte-oriented. Avoid alternatives that
/// can match the empty string (such as `x*|abc`). After an empty match PCRE
/// retries the same position for a non-empty one (`NOTEMPTY_ATSTART`), so it
/// finds `abc` in `abc`; this engine skips the empty match and moves on, so it
/// does not.
#[derive(Clone)]
#[must_use]
pub struct RegexPattern {
    name: Cow<'static, str>,
    source: Cow<'static, str>,
    testable: Option<Cow<'static, str>>,
    replacement: Option<Cow<'static, str>>,
    redact_group: usize,
    guard: Option<Guard>,
    block: Option<KeyBlock>,
    precheck: Option<fn(&[u8]) -> bool>,
    refine: Option<Refinement>,
    pub(crate) keyed: Option<KeyedValue>,
    field_captures: Option<&'static LazyLock<Regex>>,
    pub(crate) url_role: UrlRole,
}

/// The built-in armor expressions all match the first opener through the
/// last subsequent closer. Search from opposite ends to skip the key body.
/// An opener that no closer follows is redacted too if key material does.
#[derive(Clone)]
struct KeyBlock {
    open: &'static [u8],
    close: &'static [u8],
    /// Whether the END line of another key type closes an unfinished block.
    /// An OpenPGP comment can quote one, so armor ends only at its own.
    any_end: bool,
}

/// The END line of any private key.
const ANY_END: &str = "-----END (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----";

/// The break between two lines of Base64, real or escaped, with the marks that
/// source code and lists put around it.
macro_rules! line_break {
    () => {
        concat!(
            r#"(?:(?:[\s"'`,;\])}>+]|\\+[nrt"'])*(?:\n|\\+[nr])"#,
            r#"(?:[\s"'`,;\])}>+]|\\+[nrt"'])*)"#,
        )
    };
}

macro_rules! list_break {
    () => {
        r#"\\{0,7}["'`]\s{0,8},\s{0,8}\\{0,7}["'`]"#
    };
}

/// Prefixes written before each armor line by loggers and line-oriented
/// tools. An armor header such as Comment or Version can itself quote a
/// delimiter, so a name and colon alone cannot serve as a prefix.
macro_rules! log_prefix {
    () => {
        concat!(
            r"(?:(?:[\w./-]+[ \t]*\|",
            r"|\d{4}-\d\d-\d\d(?:T[\d:.+Z-]+)?[ \t]+(?:[a-z]+[ \t]+[\w.-]+:|std(?:out|err) [FP] )",
            r"|\[[^\]\r\n]+\](?:[ \t]+[\w.-]+\.[a-z]+:)?",
            r"|[a-z]{3} +\d\d? \d\d:\d\d:\d\d [\w.-]+ [\w.-]+(?:\[\d+\])?:",
            r"|(?:trace|debug|info|notice|warn(?:ing)?|error|critical|alert|emergency):",
            r"|(?:[\w./-]+:)?\d+:|\d+\t|# |// |\* |> )[ \t]*)",
        )
    };
}

/// Strip a recognized log prefix when checking OpenPGP line delimiters.
#[doc(hidden)]
pub fn __pgp_line(line: &[u8]) -> &[u8] {
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| key_regex(concat!(r"\A", log_prefix!())));
    let line = line.trim_ascii_start();
    PREFIX.find(line).map_or(line, |m| &line[m.end()..])
}

/// Other representations of a line break in a single rendered log entry.
macro_rules! rendered_break {
    () => {
        r"(?:#012|\\+(?:u000a|x0a|012)|<br[ \t]*/?>|&#(?:10|x0*a);|%0a|\r|\|)"
    };
}

/// OpenPGP footers occupy their own line. When the lines are escaped or
/// written as list items, require a preceding Base64 or checksum line so
/// punctuation in an armor comment cannot pass for a footer on its own line.
const PGP_FOOTER: &str = concat!(
    r"(?:\n[ \t]*",
    log_prefix!(),
    r#"?(?:\\{0,7}["'`])?|\\+n[ \t]*"#,
    log_prefix!(),
    r"=?[A-Z0-9+/]+={0,2}(?:\\+r)?\\+n[ \t]*",
    log_prefix!(),
    "|(?:",
    line_break!(),
    "|",
    list_break!(),
    "|",
    rendered_break!(),
    r")=?[A-Z0-9+/]+={0,2}(?:",
    line_break!(),
    "|",
    list_break!(),
    "|",
    rendered_break!(),
    // A formatter may fold a whole block to one space-separated line.
    r")|[ \t]+[A-Z0-9+/]{16,}={0,2}(?:[ \t]+=[A-Z0-9+/]{4})?[ \t]+)",
    "-----END PGP PRIVATE KEY BLOCK",
);

/// A change of case or from a digit to a letter inside a line, as random
/// Base64 has every few characters. Words have none: not after their first
/// capital, and not before a number at their end. Nor has a path.
macro_rules! change {
    () => {
        "(?-i:[a-z][A-Z]|[0-9][A-Za-z]|[A-Za-z0-9+][A-Z][a-z])"
    };
}

/// The beginning of DER-encoded or OpenSSH private key material.
macro_rules! key_start {
    () => {
        "(?-i:MII[A-P]|MI[GH][A-Za-z0-9+/](?:Ag|MF)|MHcCAQ|MC4CAQ|b3BlbnNz)"
    };
}

/// What can stand between the BEGIN line and what follows it: line breaks (real
/// or escaped), quotes or list punctuation.
macro_rules! lead {
    () => {
        r#"(?:\s|\\+[nrt"']|["'`,;\])}>+])"#
    };
}

/// Any armor headers after the BEGIN line. They can contain backslashes or
/// extension names, and a blank separator ends them. Without it they need a
/// known name.
macro_rules! armor_headers {
    () => {
        concat!(
            r"(?:(?:[A-Z0-9-]+:[^\r\n]*\r?\n)+\r?\n)?",
            "(?:(?:Proc-Type|DEK-Info|Comment|Version|Hash|Charset|MessageID|X-[A-Z0-9-]+):",
            r"(?:[^\r\n\\]|\\+[^nr\\\r\n]|\\\\+[nr])*",
            lead!(),
            "+)*",
        )
    };
}

/// Key material within a few lines, for logs that start each line of the key
/// with a prefix. Narrower runs must reach the end of their line and either
/// start like a known key type or have a digit followed by a letter. A long
/// CamelCase word at the end of a log line is not enough by itself.
macro_rules! prefixed_line {
    () => {
        concat!(
            r"(?:[^\n]{0,120}\n){1,3}(?:[^\n]{0,120}?[A-Z0-9+/]{60}|[ \t]*",
            log_prefix!(),
            "(?:",
            key_start!(),
            "[A-Z0-9+/]{8,}|",
            changing_run!("[0-9][A-Za-z]"),
            ")",
            r"[A-Z0-9+/]*={0,2}[ \t]*(?:\r?\n|\z))",
        )
    };
}

/// Include prefixed armor headers in both the per-block and per-value
/// scan budgets. A header can name another BEGIN on every line.
macro_rules! prefixed_headers {
    () => {
        concat!(
            r"(?:\r?\n|\\+n)(?:",
            log_prefix!(),
            r"(?:[a-z0-9-]+:[^\r\n\\]*)?(?:\r?\n|\\+n|\z))",
        )
    };
}

/// A run of about 16 characters with a change anywhere in it.
macro_rules! changing_run {
    () => {
        changing_run!(change!())
    };
    ($change:expr) => {
        concat!(
            "(?:",
            changing_run!($change, "{0,14}", "{13}|"),
            changing_run!($change, "{2,14}", "{11}|"),
            changing_run!($change, "{4,14}", "{9}|"),
            changing_run!($change, "{6,14}", "{7}|"),
            changing_run!($change, "{8,14}", "{5}|"),
            changing_run!($change, "{10,14}", "{3}|"),
            changing_run!($change, "{12,}", ")"),
        )
    };
    ($change:expr, $before:literal, $after:literal) => {
        concat!("[A-Z0-9+/]", $before, $change, "[A-Z0-9+/]", $after)
    };
}

/// What follows a BEGIN line when it opens a key, and is not just named in
/// prose: any armor headers, then Base64. A run of 16 characters must change
/// like Base64 does, since it could also be a path. Fewer could be a word, so a
/// narrow line must be the last of its string, or start like every key of some
/// kind, or several lines together must change like Base64.
const KEY_MATERIAL: &str = concat!(
    "(?:",
    lead!(),
    "{0,32}",
    armor_headers!(),
    "(?:",
    changing_run!(),
    // DER: a sequence of 256 bytes or more, or the start of a smaller key. Then
    // the name that every OpenSSH key starts with.
    "|",
    key_start!(),
    "(?:[A-Z0-9+/]|",
    line_break!(),
    ")",
    // Five changes, each at most five characters after the last.
    "|[A-Z0-9+/]{1,15}",
    line_break!(),
    "(?:[A-Z0-9+/]|",
    line_break!(),
    ")*",
    change!(),
    "(?:(?:",
    line_break!(),
    "?[A-Z0-9+/]){0,5}",
    line_break!(),
    "?",
    change!(),
    "){4}",
    // Nothing but such lines up to the end: one change is enough.
    "|(?:[A-Z0-9+/]|",
    line_break!(),
    ")*",
    change!(),
    "(?:[A-Z0-9+/]|",
    line_break!(),
    r#")*={0,2}(?:\s|\\+[nrt"'])*\z|"#,
    prefixed_line!(),
    ")",
    // Log prefixes also appear on the armor headers and blank separator.
    "|",
    prefixed_headers!(),
    "*",
    log_prefix!(),
    "(?:[A-Z0-9+/]{60}|",
    key_start!(),
    "|",
    changing_run!("[0-9][A-Za-z]"),
    ")",
    // The start of a first line, in the same string as the BEGIN line.
    r"|(?:[ \t]|\\+t){0,8}(?:[\r\n]|\\+[rn])(?:\s|\\+[nrt]){0,23}",
    armor_headers!(),
    r#"[A-Z0-9+/=]{1,15}(?:\\{0,7}["']|(?:\s|\\+[nrt]){0,8}\z)"#,
    // The next item of a list, where no line break shows that it is a line.
    "|",
    list_break!(),
    "[A-Z0-9+/]{0,13}",
    change!(),
    r#"[A-Z0-9+/]{0,13}={0,2}\\{0,7}["'`]\s{0,8}[,\])}])"#,
);

/// The most bytes of armor headers to read after a BEGIN line. Real ones have
/// a few hundred. Longer ones count as part of a key.
const ARMOR_LENGTH: usize = 8 * 1024;

/// The most bytes of armor headers to read in one value. Each header line can
/// name a BEGIN line of its own, which has all the lines after it to read.
const ARMOR_BUDGET: usize = 1024 * 1024;

fn key_regex(source: &str) -> Regex {
    RegexBuilder::new(source)
        .case_insensitive(true)
        .unicode(false)
        .build()
        .expect("static regex is valid")
}

/// Whether the text after a private key's BEGIN line starts with key material.
///
/// The private key patterns and the CLI decide with this one rule whether a
/// block without an END line is a key or a header named in prose.
#[doc(hidden)]
pub fn __has_key_material(after_header: &[u8]) -> bool {
    is_key_material(after_header, armor_length(after_header))
}

/// [`__has_key_material`] for text that starts with `armor` bytes of headers.
fn is_key_material(after_header: &[u8], armor: usize) -> bool {
    static KEY: LazyLock<Regex> = LazyLock::new(|| key_regex(&format!(r"\A{KEY_MATERIAL}")));
    // Field names and paths can look like short Base64 runs. A version
    // segment such as /v1beta/ even has a digit-to-letter transition.
    // Still check for a full body or a prefixed key on surrounding lines.
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        key_regex(concat!(
            r"\A",
            lead!(),
            r#"{0,32}?\\{0,7}(?:["'`][a-z_][\w.-]{0,63}\\{0,7}["'`]\s{0,8}(?::|=>)"#,
            r#"|["'`][\s,;]{1,8}[a-z_][\w.-]{0,63}=["'\w]"#,
            r"|/(?-i:[a-z0-9._-]+/[a-z0-9./_-]+)(?:\s|\z))",
        ))
    });
    static AFTER_FIELD: LazyLock<Regex> = LazyLock::new(|| {
        key_regex(concat!(
            r"\A(?:[^\n]{0,200}?[A-Z0-9+/]{60}|",
            prefixed_line!(),
            ")"
        ))
    });
    armor >= ARMOR_LENGTH
        || if FIELD.is_match(after_header) {
            AFTER_FIELD.is_match(after_header)
        } else {
            KEY.is_match(after_header)
        }
}

/// The length of the armor headers that the text starts with, and of a line
/// that starts like one. It is [`ARMOR_LENGTH`] if they are longer than that.
fn armor_length(after_header: &[u8]) -> usize {
    static HEADERS: LazyLock<Regex> = LazyLock::new(|| {
        key_regex(concat!(
            r"\A(?:",
            prefixed_headers!(),
            "+|",
            lead!(),
            r"{0,32}(?:[A-Z0-9-]+:[^\r\n]*\r?\n)*",
            armor_headers!(),
            r"(?:[A-Z0-9-]+:[^\r\n]*)?)",
        ))
    });
    let start = &after_header[..after_header.len().min(ARMOR_LENGTH)];
    HEADERS.find(start).map_or(0, |headers| headers.end())
}

impl KeyBlock {
    fn opening_end(&self, hay: &[u8]) -> Option<usize> {
        // Anchor on BEGIN after the first possible run of dashes. A
        // separator line of dashes should not trigger a check at each byte.
        const DASHES: &[u8] = b"-----";
        let first = memchr::memmem::find(hay, DASHES)?;
        // An offset in this slice points to the first dash in hay[first..].
        let candidates = &hay[first + DASHES.len()..];
        let offset = memchr::memchr2_iter(b'B', b'b', candidates)
            .find(|&i| starts_with_ignore_case(&hay[first + i..], self.open))?;
        Some(first + offset + self.open.len())
    }

    fn closing_end(&self, hay: &[u8]) -> Option<usize> {
        if !self.any_end {
            static FOOTER: LazyLock<Regex> =
                LazyLock::new(|| key_regex(&format!("{PGP_FOOTER}-----")));
            return FOOTER.find_iter(hay).last().map(|m| m.end() - 5);
        }
        let end = memchr::memchr2_iter(b'E', b'e', hay)
            .rfind(|&i| starts_with_ignore_case(&hay[i..], self.close))?;
        Some(end + self.close.len())
    }

    fn body(&self, hay: &[u8]) -> Option<Range<usize>> {
        let start = self.opening_end(hay)?;
        Some(start..start + self.closing_end(&hay[start..])?)
    }

    fn for_each_body(&self, hay: &[u8], blocks: &[Range<usize>], f: &mut dyn FnMut(Range<usize>)) {
        let finished = self.body(hay);
        let rest = finished.as_ref().map_or(0, |full| full.end);
        if let Some(full) = finished {
            self.finished_bodies(hay, full, blocks, f);
        }
        self.unfinished_blocks(hay, rest, f);
    }

    /// Blocks after the last closer, from BEGIN through the end of the value
    /// or the END line of another key type.
    fn unfinished_blocks(&self, hay: &[u8], mut from: usize, f: &mut dyn FnMut(Range<usize>)) {
        static END: LazyLock<Regex> = LazyLock::new(|| key_regex(ANY_END));
        let mut armor_read = 0;
        while let Some(end) = self.opening_end(&hay[from..]) {
            let body = from + end;
            from = body;
            let armor = armor_length(&hay[body..]);
            armor_read += armor;
            if armor_read > ARMOR_BUDGET || is_key_material(&hay[body..], armor) {
                let closer = if self.any_end {
                    END.find_at(hay, body)
                } else {
                    None
                };
                from = closer.map_or(hay.len(), |m| m.end());
                f(body - self.open.len()..from);
            }
        }
    }

    fn finished_bodies(
        &self,
        hay: &[u8],
        full: Range<usize>,
        blocks: &[Range<usize>],
        f: &mut dyn FnMut(Range<usize>),
    ) {
        // The CLI protects entire multiline blocks. Split a greedy match only
        // when both ends are protected and no delimiter in a gap could
        // belong to a key spanning several blocks.
        let first = blocks.partition_point(|r| r.end <= full.start);
        let last = blocks.partition_point(|r| r.start < full.end);
        let covered = &blocks[first..last];
        if covered.len() < 2
            || covered[0].start > full.start - self.open.len()
            || covered[covered.len() - 1].end < full.end
            || covered.windows(2).any(|pair| {
                let gap = &hay[pair[0].end..pair[1].start];
                self.opening_end(gap).is_some() || self.closing_end(gap).is_some()
            })
        {
            f(full);
            return;
        }
        for r in covered {
            if let Some(range) = self.body(&hay[r.clone()]) {
                f(r.start + range.start..r.start + range.end);
            }
        }
    }
}

fn starts_with_ignore_case(hay: &[u8], prefix: &[u8]) -> bool {
    hay.get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

impl fmt::Debug for RegexPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegexPattern")
            .field("name", &self.name)
            .finish()
    }
}

impl RegexPattern {
    /// Define a named byte regex. [`crate::ScrubberBuilder::build`] compiles it.
    pub fn new(name: impl Into<Cow<'static, str>>, source: impl Into<Cow<'static, str>>) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
            testable: None,
            replacement: None,
            redact_group: 0,
            guard: None,
            block: None,
            precheck: None,
            refine: None,
            keyed: None,
            field_captures: None,
            url_role: UrlRole::None,
        }
    }

    /// Supply a sample for [`crate::Scrubber::validate`] to check.
    pub fn testable(mut self, testable: impl Into<Cow<'static, str>>) -> Self {
        self.testable = Some(testable.into());
        self
    }

    /// Insert this literal marker for a match. Capture references are never expanded.
    pub fn replacement(mut self, replacement: impl Into<Cow<'static, str>>) -> Self {
        self.replacement = Some(replacement.into());
        self
    }

    /// Redact only this capture. Group zero selects the whole match.
    pub fn redact_group(mut self, group: usize) -> Self {
        self.redact_group = group;
        self
    }

    /// Accept a candidate only if this [`Guard`] returns true.
    /// For a match inferred from a decoded JSON key, the guard receives
    /// the decoded field as `key=value` and its regex captures.
    pub fn guard(mut self, guard: Guard) -> Self {
        self.guard = Some(guard);
        self
    }

    /// A necessary condition for a built-in match. A positive result must
    /// still go through the full regex and any caller-supplied guard.
    pub(crate) fn requires(mut self, check: fn(&[u8]) -> bool) -> Self {
        self.precheck = Some(check);
        self
    }

    /// Decide on each candidate with `refine`. See [`Refine`].
    pub(crate) fn refine(mut self, refine: Refine) -> Self {
        self.refine = Some(Refinement::Plain(refine));
        self
    }

    /// Share nested object boundaries across field matches in a single scan.
    pub(crate) fn refine_fields(mut self, refine: RefineFields) -> Self {
        self.refine = Some(Refinement::Fields(refine));
        self
    }

    /// Also redact JSON values that `keyed` picks by their key.
    pub(crate) fn keyed(mut self, keyed: KeyedValue) -> Self {
        self.keyed = Some(keyed);
        self
    }

    /// A decoded field can contain bytes that end a candidate in a text log.
    /// Keep the same capture indices when calling the guard on such fields.
    pub(crate) fn field_captures(mut self, re: &'static LazyLock<Regex>) -> Self {
        self.field_captures = Some(re);
        self
    }

    pub(crate) fn url_role(mut self, role: UrlRole) -> Self {
        self.url_role = role;
        self
    }

    /// Whether this pattern sets its own ends. Only built-ins do.
    pub(crate) fn is_refined(&self) -> bool {
        self.refine.is_some()
    }

    /// Both delimiters are literal ASCII, with no regex metacharacters.
    pub(crate) fn key_block(name: &'static str, open: &'static str, close: &'static str) -> Self {
        debug_assert!(open.starts_with("-----BEGIN ") && close.starts_with('E'));
        let any_end = !open.contains(" PGP ");
        let (finished, end) = if any_end {
            (format!("(.*{close})"), format!(r"(?:{ANY_END}|\z)"))
        } else {
            (format!("(.*{PGP_FOOTER})-----"), r"\z".to_owned())
        };
        let source = format!("{open}(?s){finished}|((?s){open}{KEY_MATERIAL}.*?{end})");
        let mut pattern = Self::new(name, source).redact_group(1);
        pattern.block = Some(KeyBlock {
            open: open.as_bytes(),
            close: close.as_bytes(),
            any_end,
        });
        pattern
    }

    /// The name used for selection, reports and hit counts.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The original regex source, before compilation.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The sample used for validation, if one was configured.
    pub fn testable_string(&self) -> Option<&str> {
        self.testable.as_deref()
    }

    /// The literal marker, or `None` to use the scrubber's marker.
    pub fn replacement_value(&self) -> Option<&str> {
        self.replacement.as_deref()
    }
}

/// A pattern with its compiled regex.
pub(crate) struct CompiledPattern {
    pub(crate) pattern: RegexPattern,
    re: Regex,
}

impl CompiledPattern {
    pub(crate) fn compile(pattern: RegexPattern) -> Result<Self, regex::Error> {
        let re = RegexBuilder::new(&pattern.source)
            .case_insensitive(true)
            .unicode(false)
            .build()?;
        Ok(Self { pattern, re })
    }

    /// A decoded leaf has no field syntax of its own. Reconstruct a plain
    /// assignment for a caller guard so its capture offsets refer to the
    /// same bytes the guard receives.
    pub(crate) fn accepts_field(&self, key: &[u8], value: &[u8]) -> bool {
        let Some(guard) = &self.pattern.guard else {
            return true;
        };
        let field = [key, b"=", value].concat();
        let re = self.pattern.field_captures.map_or(&self.re, |re| &**re);
        // A keyed match is already established. Only an explicit guard
        // rejection should put the original value back into the output.
        re.captures(&field).is_none_or(|caps| guard(&field, &caps))
    }

    /// The configured redact group, if the regex has no such capture group.
    pub(crate) fn missing_redact_group(&self) -> Option<usize> {
        let group = self.pattern.redact_group;
        (group >= self.re.captures_len()).then_some(group)
    }

    /// Calls `f` with the byte range to redact for each accepted, non-empty match.
    ///
    /// With a redact group, the next search starts at the group's start (or its
    /// end, for private key blocks), so a group preceded by a prefix
    /// behaves like PCRE's lookbehind.
    pub(crate) fn for_each_match(&self, hay: &[u8], f: &mut dyn FnMut(Range<usize>)) {
        self.for_each_match_with_blocks(hay, &[], f);
    }

    /// Only the greedy armor detectors need to know about the independent
    /// blocks identified by the CLI. Other matches may cross any boundary.
    pub(crate) fn for_each_match_with_blocks(
        &self,
        hay: &[u8],
        blocks: &[Range<usize>],
        f: &mut dyn FnMut(Range<usize>),
    ) {
        if self.pattern.precheck.is_some_and(|check| !check(hay)) {
            return;
        }
        let group = self.pattern.redact_group;
        // The common case needs only the full match. Avoid building captures
        // for each search, including the final search that finds nothing.
        if group == 0 && self.pattern.guard.is_none() && self.pattern.refine.is_none() {
            for m in self.re.find_iter(hay) {
                if !m.is_empty() {
                    f(m.range());
                }
            }
            return;
        }

        // A caller-supplied guard still needs all captures and may reject
        // the first opener. Use the regular search loop in that case.
        if let (1, None, Some(block)) = (group, &self.pattern.guard, &self.pattern.block) {
            block.for_each_body(hay, blocks, f);
            return;
        }
        self.for_each_capture(hay, f);
    }

    fn for_each_capture(&self, hay: &[u8], f: &mut dyn FnMut(Range<usize>)) {
        let group = self.pattern.redact_group;
        let mut pos = 0;
        let mut objects = None;
        while pos <= hay.len() {
            let Some(caps) = self.re.captures_at(hay, pos) else {
                break;
            };
            let whole = caps.get(0).expect("group 0 always exists");
            let mut target = caps.get(group);
            if target.is_none() && group == 1 && self.pattern.block.is_some() {
                // The second group is a whole unfinished block.
                target = caps.get(2);
            }
            let target =
                target.filter(|_| self.pattern.guard.as_ref().is_none_or(|g| g(hay, &caps)));
            let Some(target) = target else {
                pos = whole.start() + 1;
                continue;
            };
            if let Some(refine) = self.pattern.refine {
                let decision = match refine {
                    Refinement::Plain(check) => check(hay, &caps, target.range()),
                    Refinement::Fields(check) => {
                        check(hay, &caps, target.range(), objects.get_or_insert_default())
                    }
                };
                pos = match decision {
                    Refined::Redact(range) if range.is_empty() => whole.start() + 1,
                    Refined::Redact(range) => {
                        let end = range.end;
                        f(range);
                        end.max(whole.start() + 1)
                    }
                    Refined::RedactEach(ranges, at) => {
                        ranges.into_iter().for_each(&mut *f);
                        at.max(whole.start() + 1)
                    }
                    Refined::Retry => whole.start() + 1,
                    Refined::Skip(at) => at.max(whole.start() + 1),
                };
                continue;
            }
            if !target.is_empty() {
                f(target.range());
            }
            pos = if group == 0 {
                if whole.is_empty() {
                    whole.end() + 1
                } else {
                    whole.end()
                }
            } else if self.pattern.block.is_some() {
                target.end().max(pos + 1)
            } else {
                target.start().max(whole.start() + 1)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn spans(p: RegexPattern, hay: &str) -> Vec<(usize, usize)> {
        let c = CompiledPattern::compile(p).unwrap();
        let mut out = vec![];
        c.for_each_match(hay.as_bytes(), &mut |r| out.push((r.start, r.end)));
        out
    }

    #[test]
    fn matching_ignores_ascii_case() {
        assert_eq!(
            spans(RegexPattern::new("t", "[A-Z]+@x\\.com"), "Me@X.COM"),
            vec![(0, 8)]
        );
    }
    #[test]
    fn digit_class_is_ascii_only() {
        assert!(spans(RegexPattern::new("t", r"\d"), "\u{0663}").is_empty());
    }
    #[test]
    fn an_empty_matching_alternative_hides_a_later_one() {
        // PCRE would find "abc" here; see the note on `RegexPattern`.
        assert!(spans(RegexPattern::new("t", "x*|abc"), "abc").is_empty());
    }
    #[test]
    fn empty_matches_are_skipped_without_looping() {
        assert!(spans(RegexPattern::new("t", "x*"), "abc").is_empty());
    }
    #[test]
    fn redact_group_reports_only_the_group() {
        let p = RegexPattern::new("t", r"basic\s([a-z]+)").redact_group(1);
        assert_eq!(spans(p, "basic abc"), vec![(6, 9)]);
    }
    #[test]
    fn a_group_search_resumes_at_the_group_start() {
        // PCRE lookbehind parity: "(?<=bearer\s)..." finds both tokens
        let p = RegexPattern::new("t", r"bearer\s([a-z]*)").redact_group(1);
        assert_eq!(spans(p, "bearer bearer abc"), vec![(7, 13), (14, 17)]);
    }
    #[test]
    fn a_group_search_can_resume_at_the_group_end() {
        let p = RegexPattern::new("t", r"<(?s)(.*>)").redact_group(1);
        assert_eq!(spans(p, "<a> <b>"), vec![(1, 7), (5, 7)]);
        let block = RegexPattern::key_block("t", "-----BEGIN T-----", "END");
        assert_eq!(
            spans(block, "-----BEGIN T-----aEND -----BEGIN T-----bEND"),
            vec![(17, 43)]
        );
    }
    fn compare_with_captures(c: &CompiledPattern, input: &[u8]) {
        let mut expected = vec![];
        c.for_each_capture(input, &mut |r| expected.push(r));
        let mut actual = vec![];
        c.for_each_match(input, &mut |r| actual.push(r));
        assert_eq!(actual, expected, "{}", c.pattern.name());
    }

    #[test]
    fn optimized_search_agrees_with_captures_on_builtin_samples() {
        let patterns = crate::patterns::all();
        for pattern in &patterns {
            let c = CompiledPattern::compile(pattern.clone()).unwrap();
            for sample in &patterns {
                compare_with_captures(&c, sample.testable_string().unwrap().as_bytes());
            }
        }
    }

    #[test]
    fn key_blocks_match_the_regex_on_mixed_case_binary_and_partial_input() {
        for pattern in crate::patterns::all() {
            let Some(block) = &pattern.block else {
                continue;
            };
            let open = block.open.to_ascii_lowercase();
            let close = block.close.to_ascii_lowercase();
            let c = CompiledPattern::compile(pattern).unwrap();
            let input = [
                b"-----b bogus ".as_slice(),
                &close,
                b"---",
                &open,
                b"\xff\n",
                &close,
                &open,
                &close,
                b"---END",
                &open,
            ]
            .concat();
            compare_with_captures(&c, &input);
            compare_with_captures(&c, &[open.as_slice(), &close[..close.len() - 1]].concat());
            compare_with_captures(&c, &[close.as_slice(), &open].concat());
        }
    }

    #[test]
    fn key_block_respects_overridden_group_and_guard() {
        let block = crate::patterns::rsa_private_key();
        let input =
            "-----BEGIN RSA PRIVATE KEY-----a-----BEGIN RSA PRIVATE KEY-----bEND RSA PRIVATE KEY";
        assert_eq!(
            spans(block.clone().redact_group(0), input),
            vec![(0, input.len())]
        );
        let guarded = block.guard(Arc::new(|_, caps| {
            caps.get(1).unwrap().as_bytes().starts_with(b"b")
        }));
        assert_eq!(
            spans(guarded, input),
            vec![(input.find("bEND").unwrap(), input.len())]
        );
    }

    #[test]
    fn whole_match_search_preserves_empty_alternatives_and_byte_boundaries() {
        for regex in [
            r"x*|abc",
            r"a*|b",
            r"\b|.",
            r"(ab)?",
            r"(?-u:.)",
            r"(?u:.)",
            r"(a+)(b*)",
        ] {
            let c = CompiledPattern::compile(RegexPattern::new("test", regex)).unwrap();
            for hay in [b"".as_slice(), b"abc", b"ababa\xffab", "aéxy".as_bytes()] {
                compare_with_captures(&c, hay);
            }
        }
    }

    #[test]
    fn a_rejected_candidate_resumes_one_byte_later() {
        let g: Guard = Arc::new(|h, c| {
            let s = c.get(0).unwrap().start();
            s == 0 || !h[s - 1].is_ascii_alphanumeric()
        });
        let p = RegexPattern::new("t", "sk-[a-z]{3}").guard(g);
        assert_eq!(spans(p, "xsk-abc sk-def"), vec![(8, 14)]);
    }
    #[test]
    fn a_redact_group_beyond_the_capture_groups_is_missing() {
        let c =
            |g| CompiledPattern::compile(RegexPattern::new("t", "a(b)").redact_group(g)).unwrap();
        assert_eq!(
            (
                c(0).missing_redact_group(),
                c(1).missing_redact_group(),
                c(2).missing_redact_group()
            ),
            (None, None, Some(2))
        );
    }
    #[test]
    fn a_guard_rejecting_everything_terminates() {
        let p = RegexPattern::new("t", "a*").guard(Arc::new(|_, _| false));
        assert!(spans(p, "aaaa").is_empty());
    }
}
