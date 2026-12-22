//! The scrubbing run: building the scrubber from options, then line mode,
//! whole mode or validation.

use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::ops::Range;

use scrubber::{
    __has_key_material, __split_terminator as split_terminator, __strip_formatted_ansi, EnvLoader,
    Scrubber, Status, all_passed, patterns,
};

/// Line mode reads at most `LINE_CAP + 1` bytes per line. A line is kept when
/// its bytes before the `\n` number at most `LINE_CAP`; a `\r` before the
/// `\n` counts toward that, so a line of exactly `LINE_CAP` bytes plus `\r\n`
/// is replaced. A final line with no `\n` may have up to `LINE_CAP` bytes.
const LINE_CAP: u64 = 16_777_216;
/// Largest private key block joined in line mode, in bytes.
const PEM_BYTE_CAP: usize = 1_048_576;
/// Most lines in a private key block, BEGIN and END included.
const PEM_LINE_CAP: usize = 1_000;
/// Check for prose at this line. A block can still be in its armor headers.
const PEM_DECISION_LINE: usize = 16;
/// Fewer characters than this in narrow lines can be too few to tell a key
/// from a column of words. Wait for more of them before the check.
const PEM_DECISION_LEN: usize = 128;

const OVER_LONG_NOTICE: &[u8] = b"error: line over 16 MiB replaced\n";

/// Parsed command-line options for a scrubbing run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub only: Vec<String>,
    pub exclude: Vec<String>,
    pub secret_env: Vec<String>,
    pub env_loader: bool,
    pub redaction: Option<String>,
    pub whole: bool,
    pub validate: bool,
}

/// A failure that maps to exit code 2. Messages never carry argv or
/// environment values.
#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    Usage(String),
    Build(String),
    Env(String),
    Io(String),
}

impl CliError {
    pub fn message(&self) -> &str {
        match self {
            CliError::Usage(m) | CliError::Build(m) | CliError::Env(m) | CliError::Io(m) => m,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// How a run ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    ValidateFailed,
    BrokenPipe,
    Error(CliError),
}

/// A broken pipe ends the run quietly; any other I/O error is reported.
pub fn io_outcome(error: &io::Error) -> Outcome {
    if error.kind() == io::ErrorKind::BrokenPipe {
        Outcome::BrokenPipe
    } else {
        Outcome::Error(CliError::Io(error.to_string()))
    }
}

/// Write all of `bytes` and flush, so an error on either step is seen.
pub fn write_flush<W: Write>(out: &mut W, bytes: &[u8]) -> Outcome {
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => Outcome::Success,
        Err(e) => io_outcome(&e),
    }
}

/// Run the options against stdin and stdout.
pub fn run(options: &Options) -> Outcome {
    let scrubber = match build(options) {
        Ok(scrubber) => scrubber,
        Err(error) => return Outcome::Error(error),
    };
    let mut stdout = io::stdout().lock();
    if options.validate {
        return validate(&scrubber, &mut stdout);
    }
    let stdin = io::stdin().lock();
    let result = if options.whole {
        whole(&scrubber, stdin, &mut stdout)
    } else {
        stream(&scrubber, stdin, &mut stdout)
    };
    match result {
        Ok(()) => Outcome::Success,
        Err(e) => io_outcome(&e),
    }
}

/// Build the scrubber the options describe.
pub fn build(options: &Options) -> Result<Scrubber, CliError> {
    // Check both lists here so errors identify positions without echoing argv.
    for (flag, names) in [("--only", &options.only), ("--exclude", &options.exclude)] {
        if let Some(i) = names
            .iter()
            .position(|name| !patterns::NAMES.contains(&name.as_str()))
        {
            return Err(CliError::Build(format!(
                "{flag} value #{} is not a built-in pattern",
                i + 1
            )));
        }
    }
    let mut builder = Scrubber::builder();
    builder = if options.only.is_empty() {
        builder.with_defaults()
    } else {
        builder.only(&options.only)
    };
    for name in &options.exclude {
        builder = builder.exclude(name.as_str());
    }
    for (index, name) in options.secret_env.iter().enumerate() {
        builder = builder.secret(env_secret(index, name)?);
    }
    if options.env_loader {
        builder = builder.with_env(&EnvLoader::default());
    }
    if let Some(marker) = &options.redaction {
        builder = builder.redaction(marker.as_str());
    }
    let scrubber = builder
        .build()
        .map_err(|e| CliError::Build(e.to_string()))?;
    if scrubber.is_empty() {
        return Err(CliError::Build(
            "no patterns or literal secrets selected".into(),
        ));
    }
    Ok(scrubber)
}

/// The value of environment variable `name`, without trailing line
/// terminators. Errors identify the argument by position.
fn env_secret(index: usize, name: &str) -> Result<String, CliError> {
    if name.is_empty() || name.contains('=') {
        return Err(CliError::Env(format!(
            "--secret-from-env value #{} is not a valid variable name",
            index + 1
        )));
    }
    let value = match std::env::var(name) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Err(env_error(index, "is not set")),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(env_error(index, "is not valid UTF-8"));
        }
    };
    let trimmed = value.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(env_error(index, "is empty"));
    }
    Ok(trimmed.to_string())
}

fn env_error(index: usize, problem: &str) -> CliError {
    CliError::Env(format!("--secret-from-env value #{} {problem}", index + 1))
}

enum RecordKind {
    Line,
    KeyBlock,
    WholeInput,
}

/// Preserve the terminator and include it when checking literal secrets.
fn scrub_record(scrubber: &Scrubber, unit: &[u8], kind: RecordKind) -> Vec<u8> {
    scrubber.__scrub_record(unit, matches!(kind, RecordKind::KeyBlock), |content| {
        if matches!(kind, RecordKind::WholeInput) {
            private_key_ranges(content)
        } else {
            Vec::new()
        }
    })
}

fn marker_line(scrubber: &Scrubber) -> Vec<u8> {
    let mut line = scrubber.redaction().as_bytes().to_vec();
    line.push(b'\n');
    line
}

/// Read one line of at most `LINE_CAP + 1` bytes into `line`.
fn read_line<R: BufRead>(reader: &mut R, line: &mut Vec<u8>) -> io::Result<usize> {
    line.clear();
    reader.by_ref().take(LINE_CAP + 1).read_until(b'\n', line)
}

/// True when `read_line` stopped at the cap: the line goes on past it.
fn is_over_long(line: &[u8]) -> bool {
    line.len() as u64 > LINE_CAP && line.last() != Some(&b'\n')
}

const BEGIN: &[u8] = b"-----BEGIN ";
const END: &[u8] = b"-----END ";

const LABEL_END: &[u8] = b"-----";
const LABEL_CAP: usize = 128;
const PGP_LABEL: &[u8] = b"PGP PRIVATE KEY BLOCK";
const PGP_BEGIN: &[u8] = b"-----BEGIN PGP PRIVATE KEY BLOCK-----";
const PGP_END: &[u8] = b"-----END PGP PRIVATE KEY BLOCK-----";

fn opens_pgp(line: &[u8]) -> bool {
    let stripped = __strip_formatted_ansi(line);
    last_delimiter(&stripped, BEGIN).is_some_and(|(start, end)| {
        stripped[start + BEGIN.len()..end - LABEL_END.len()].eq_ignore_ascii_case(PGP_LABEL)
    })
}

fn ends_ignore_ascii_case(value: &[u8], suffix: &[u8]) -> bool {
    value.len() >= suffix.len() && value[value.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn private_key_label(label: &[u8]) -> bool {
    label.eq_ignore_ascii_case(b"PRIVATE KEY")
        || ends_ignore_ascii_case(label, b" PRIVATE KEY")
        || ends_ignore_ascii_case(label, b" PRIVATE KEY BLOCK")
}

/// OpenPGP footers start their own line (RFC 9580 §6.2).
fn is_delimiter_label(label: &[u8], begin: bool, at_line_start: bool) -> bool {
    private_key_label(label) && (begin || at_line_start || !label.eq_ignore_ascii_case(PGP_LABEL))
}

/// The span of the last BEGIN or END delimiter for a private-key label.
fn last_delimiter(text: &[u8], prefix: &[u8]) -> Option<(usize, usize)> {
    let content_start = text.len() - text.trim_ascii_start().len();
    text.windows(prefix.len())
        .enumerate()
        .rev()
        .filter(|(_, window)| window.eq_ignore_ascii_case(prefix))
        .find_map(|(start, _)| {
            let label = &text[start + prefix.len()..];
            let bounded = &label[..label.len().min(LABEL_CAP)];
            let end = bounded
                .windows(LABEL_END.len())
                .position(|w| w == LABEL_END)?;
            is_delimiter_label(&label[..end], prefix == BEGIN, start == content_start)
                .then_some((start, start + prefix.len() + end + LABEL_END.len()))
        })
}

/// True when the line contains a delimiter for a private-key label.
fn has_delimiter(line: &[u8], prefix: &[u8]) -> bool {
    let (content, _) = split_terminator(line);
    last_delimiter(&__strip_formatted_ansi(content), prefix).is_some()
}

/// A line that opens a private key block: it ends with a private key header,
/// which log or list punctuation may follow. A line that holds a complete
/// key, with its breaks escaped, and prose mentioning a header remain ordinary
/// lines.
fn is_pem_begin(line: &[u8]) -> bool {
    let (content, _) = split_terminator(line);
    pem_begin_at(&__strip_formatted_ansi(content)).is_some()
}

/// Whether a block that no END line closes is a key, by the rule of the
/// library. If not, its first line only names a header.
fn is_unfinished_key(block: &[u8]) -> bool {
    let block = __strip_formatted_ansi(block);
    last_delimiter(first_line(&block), BEGIN)
        .is_none_or(|(_, header_end)| __has_key_material(&block[header_end..]))
}

/// Whether a key has started in a block that is still open. Armor can have more
/// headers or log prefixes before the key, so also try individual lines.
fn holds_key_material(block: &[u8]) -> bool {
    let text = __strip_formatted_ansi(block);
    let line_starts = text.split_inclusive(|&b| b == b'\n').scan(0, |at, line| {
        *at += line.len();
        Some(*at)
    });
    is_unfinished_key(&text)
        || line_starts
            .take(PEM_DECISION_LINE)
            .any(|at| __has_key_material(&text[at..]))
}

/// A blank separator or more armor headers can push the first body line
/// beyond the prose check. Stay in block mode until the usual size limits.
fn still_in_headers(block: &[u8]) -> bool {
    let clean = __strip_formatted_ansi(block);
    clean
        .split(|&byte| byte == b'\n')
        .skip(1)
        .all(is_armor_header)
}

/// Whether the line is an armor header or the blank line after the headers.
fn is_armor_header(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    line.is_empty()
        || line.iter().position(|&b| b == b':').is_some_and(|i| {
            i > 0
                && line[..i]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

/// Whether only lines that can be Base64 follow the headers so far, and too
/// little of it to tell.
fn is_undecided(block: &[u8]) -> bool {
    let clean = __strip_formatted_ansi(block);
    let mut len = 0;
    clean
        .split(|&byte| byte == b'\n')
        .skip(1)
        .skip_while(|line| is_armor_header(line))
        .all(|line| {
            let line = line.trim_ascii();
            len += line.len();
            line.iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=\"',".contains(b))
        })
        && len < PEM_DECISION_LEN
}

fn pem_begin_at(content: &[u8]) -> Option<usize> {
    let (start, end) = last_delimiter(content, BEGIN)?;
    let tail = content[end..].trim_ascii();
    // A list of quoted lines may retain escaped line breaks and end in
    // punctuation, and joined strings in an operator. Keep prose and complete
    // inline keys out of block mode.
    let tail = tail
        .strip_prefix(b"\\r\\n")
        .or_else(|| tail.strip_prefix(b"\\n"))
        .unwrap_or(tail);
    let tail = tail
        .strip_prefix(b"\"")
        .or_else(|| tail.strip_prefix(b"'"))
        .unwrap_or(tail);
    tail.iter()
        .all(|b| b"])}, \t+.\\".contains(b))
        .then_some(start)
}

/// An armor header can quote a delimiter. In an OpenPGP block, count only
/// OpenPGP delimiters at the start of a line.
fn block_delimiters(line: &[u8], pgp: bool) -> (bool, bool) {
    if pgp {
        let stripped = __strip_formatted_ansi(line);
        let text = scrubber::__pgp_line(&stripped);
        let starts_with = |prefix: &[u8]| {
            text.get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        };
        return (starts_with(PGP_BEGIN), starts_with(PGP_END));
    }
    (has_delimiter(line, BEGIN), has_delimiter(line, END))
}

/// While inside OpenPGP armor, only OpenPGP delimiters affect nesting.
/// Resume normal PEM handling when the nested armor closes.
struct BlockDepth {
    total: usize,
    armor: usize,
}

impl BlockDepth {
    fn new(pgp: bool) -> Self {
        Self {
            total: 1,
            armor: usize::from(pgp),
        }
    }

    fn update(&mut self, begin: bool, end: bool, opens_armor: bool) -> bool {
        self.total += usize::from(begin);
        if begin && (self.armor > 0 || opens_armor) {
            self.armor += 1;
        }
        if end {
            self.total -= 1;
            self.armor = self.armor.saturating_sub(1);
        }
        begin
    }

    fn line(&mut self, line: &[u8]) -> bool {
        let (begin, end) = block_delimiters(line, self.armor > 0);
        self.update(begin, end, begin && opens_pgp(line))
    }

    fn discarded(&mut self, line: &DiscardedLine) -> bool {
        let (begin, end) = line.block_delimiters(self.armor > 0);
        self.update(begin, end, line.pgp)
    }
}

#[derive(Clone, Copy)]
enum Escape {
    Backslash,
    Unicode,
    Spelling(&'static [u8]),
    Start,
    Parameters,
    Intermediates,
}

/// Find PEM delimiters in a discarded line without retaining the line. The
/// dash prefix, delimiter and ANSI CSI can all cross a reader buffer boundary.
#[derive(Default)]
struct DiscardedLine {
    escape: Option<Escape>,
    dashes: usize,
    saw_non_whitespace: bool,
    dashes_at_start: bool,
    suffix: &'static [u8],
    label: Option<Vec<u8>>,
    matching_begin: bool,
    matching_at_start: bool,
    begin: bool,
    end: bool,
    open: bool,
    pgp: bool,
    pgp_begin: bool,
    pgp_end: bool,
}

impl DiscardedLine {
    fn block_delimiters(&self, pgp: bool) -> (bool, bool) {
        if pgp {
            (self.pgp_begin, self.pgp_end)
        } else {
            (self.begin, self.end)
        }
    }

    fn scan(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            match (self.escape, byte) {
                (_, 0x1b | b'\\') => {
                    if self.escape.is_some() {
                        self.dashes = 0;
                        self.suffix = b"";
                        self.label = None;
                        self.saw_non_whitespace = true;
                    }
                    self.escape = Some(if byte == 0x1b {
                        Escape::Start
                    } else {
                        Escape::Backslash
                    });
                    continue;
                }
                (Some(Escape::Backslash), b'x' | b'X') => {
                    self.escape = Some(Escape::Spelling(b"1b["))
                }
                (Some(Escape::Backslash), b'u' | b'U') => self.escape = Some(Escape::Unicode),
                (Some(Escape::Unicode), b'{') => self.escape = Some(Escape::Spelling(b"1b}[")),
                (Some(Escape::Unicode), b'0') => self.escape = Some(Escape::Spelling(b"01b[")),
                (Some(Escape::Spelling(rest)), byte) if rest[0].eq_ignore_ascii_case(&byte) => {
                    self.escape = Some(if rest.len() == 1 {
                        Escape::Parameters
                    } else {
                        Escape::Spelling(&rest[1..])
                    });
                }
                (Some(Escape::Start), b'[') => self.escape = Some(Escape::Parameters),
                (Some(Escape::Parameters), 0x30..=0x3f) => {}
                (Some(Escape::Parameters | Escape::Intermediates), 0x20..=0x2f) => {
                    self.escape = Some(Escape::Intermediates);
                }
                (Some(Escape::Parameters | Escape::Intermediates), 0x40..=0x7e) => {
                    self.escape = None;
                }
                _ => {
                    if self.escape.take().is_some() {
                        self.dashes = 0;
                        self.suffix = b"";
                        self.label = None;
                        self.saw_non_whitespace = true;
                    }
                    self.scan_delimiter(byte.to_ascii_uppercase());
                }
            }
        }
    }

    fn scan_delimiter(&mut self, byte: u8) {
        if let Some(label) = &mut self.label {
            label.push(byte);
            if let Some(label) = label.strip_suffix(LABEL_END) {
                if is_delimiter_label(label, self.matching_begin, self.matching_at_start) {
                    self.open = self.matching_begin;
                    if self.matching_begin {
                        self.pgp = label.eq_ignore_ascii_case(PGP_LABEL);
                        self.pgp_begin |= self.pgp && self.matching_at_start;
                    } else {
                        self.pgp_end |= label.eq_ignore_ascii_case(PGP_LABEL);
                    }
                    self.begin |= self.matching_begin;
                    self.end |= !self.matching_begin;
                }
                self.label = None;
            } else if label.len() == LABEL_CAP {
                self.label = None;
            }
        }
        if self.suffix.first() == Some(&byte) {
            if self.suffix.len() == 1 {
                self.label = Some(Vec::new());
            }
            self.suffix = &self.suffix[1..];
            return;
        }
        self.suffix = b"";
        if byte == b'-' {
            if self.dashes == 0 {
                self.dashes_at_start = !self.saw_non_whitespace;
            } else if self.dashes == LABEL_END.len() {
                self.dashes_at_start = false;
            }
            self.dashes = (self.dashes + 1).min(LABEL_END.len());
        } else {
            if self.dashes == LABEL_END.len() {
                self.matching_begin = byte == b'B';
                self.matching_at_start = self.dashes_at_start;
                self.suffix = match byte {
                    b'B' => b"EGIN ",
                    b'E' => b"ND ",
                    _ => b"",
                };
            }
            self.dashes = 0;
        }
        self.saw_non_whitespace |= !byte.is_ascii_whitespace();
    }
}

fn scan_overlong_line<R: BufRead>(reader: &mut R, prefix: &[u8]) -> io::Result<DiscardedLine> {
    let mut delimiters = DiscardedLine::default();
    delimiters.scan(prefix);
    loop {
        let chunk = match reader.fill_buf() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if chunk.is_empty() {
            return Ok(delimiters);
        }
        let end = chunk.iter().position(|&byte| byte == b'\n');
        let len = end.map_or(chunk.len(), |at| at + 1);
        delimiters.scan(&chunk[..len]);
        reader.consume(len);
        if end.is_some() {
            return Ok(delimiters);
        }
    }
}

/// Scrub `reader` line by line, joining private key blocks, into `out`.
pub fn stream<R: BufRead, W: Write>(
    scrubber: &Scrubber,
    mut reader: R,
    out: &mut W,
) -> io::Result<()> {
    let mut line = Vec::new();
    let mut unread = false;
    while unread || read_line(&mut reader, &mut line)? > 0 {
        unread = false;
        if is_over_long(&line) {
            out.write_all(&marker_line(scrubber))?;
            // Nothing useful can be done if stderr itself is closed.
            let _ = io::stderr().lock().write_all(OVER_LONG_NOTICE);
            let delimiters = scan_overlong_line(&mut reader, &line)?;
            if delimiters.open {
                discard_block(&mut reader, &mut line, BlockDepth::new(delimiters.pgp))?;
            }
        } else if is_pem_begin(&line) {
            let first = std::mem::take(&mut line);
            unread = pem_block(scrubber, &mut reader, out, first, &mut line)?;
        } else {
            out.write_all(&scrub_record(scrubber, &line, RecordKind::Line))?;
        }
    }
    out.flush()
}

/// Buffer a private key block from its BEGIN line `block` through the END
/// line and scrub it as one value. Returns whether `line` holds a line that
/// the caller has yet to process.
///
/// If no key material follows the BEGIN line by the next BEGIN line, line
/// [`PEM_DECISION_LINE`] or EOF, then these are ordinary lines. With narrow
/// lines the decision can take up to [`PEM_DECISION_LEN`] characters.
///
/// The block fails closed, whatever `--only` and `--exclude` say:
/// - an EOF before END writes the marker once;
/// - a block over the caps, or a second `-----BEGIN ` line inside it, writes
///   the marker once and drops input through the END line that closes the
///   outer block, counting nested BEGIN and END lines, or EOF;
/// - a block without one match covering its interior (unchanged, an END of
///   another kind, a key type no pattern knows, or only part of it redacted)
///   becomes the marker plus its terminator.
fn pem_block<R: BufRead, W: Write>(
    scrubber: &Scrubber,
    reader: &mut R,
    out: &mut W,
    mut block: Vec<u8>,
    line: &mut Vec<u8>,
) -> io::Result<bool> {
    let write_ordinary = |block: &[u8], out: &mut W| {
        block
            .split_inclusive(|&b| b == b'\n')
            .try_for_each(|line| out.write_all(&scrub_record(scrubber, line, RecordKind::Line)))
    };
    let mut depth = BlockDepth::new(opens_pgp(&block));
    let mut lines = 1;
    let mut decided = false;
    loop {
        if read_line(reader, line)? == 0 {
            if holds_key_material(&block) {
                out.write_all(&marker_line(scrubber))?;
            } else {
                write_ordinary(&block, out)?;
            }
            return Ok(false);
        }
        lines += 1;
        let over_long = is_over_long(line);
        let nested = if over_long {
            depth.discarded(&scan_overlong_line(reader, line)?)
        } else {
            depth.line(line)
        };
        if lines == PEM_DECISION_LINE && still_in_headers(&block) {
            decided = true;
        }
        let decide = nested || (!decided && lines >= PEM_DECISION_LINE && depth.total > 0);
        if decide && !over_long {
            // A short last line passes for the end of a key. The mark after
            // this one says that the text goes on.
            let next: [&[u8]; 2] = if nested { [b"", b""] } else { [line, b"-"] };
            decided = holds_key_material(&[&block, next[0], next[1]].concat());
            if !decided && (nested || !is_undecided(&[&block, next[0]].concat())) {
                write_ordinary(&block, out)?;
                return Ok(true);
            }
        }
        if nested || lines > PEM_LINE_CAP || block.len() + line.len() > PEM_BYTE_CAP {
            out.write_all(&marker_line(scrubber))?;
            discard_block(reader, line, depth)?;
            return Ok(false);
        }
        block.extend_from_slice(line);
        if depth.total == 0 {
            break;
        }
    }
    out.write_all(&scrub_record(scrubber, &block, RecordKind::KeyBlock))?;
    Ok(false)
}

/// Drop input until `depth` open blocks are closed, END line inclusive, or
/// EOF. A BEGIN line on the way opens one more.
fn discard_block<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    mut depth: BlockDepth,
) -> io::Result<()> {
    while depth.total > 0 && read_line(reader, line)? > 0 {
        if is_over_long(line) {
            depth.discarded(&scan_overlong_line(reader, line)?);
        } else {
            depth.line(line);
        }
    }
    Ok(())
}

/// Scrub all of `reader` as one value, protecting the original PEM ranges
/// even when a pattern changes their headers.
pub fn whole<R: Read, W: Write>(scrubber: &Scrubber, mut reader: R, out: &mut W) -> io::Result<()> {
    let mut input = Vec::new();
    reader.read_to_end(&mut input)?;
    out.write_all(&scrub_record(scrubber, &input, RecordKind::WholeInput))?;
    out.flush()
}

/// The first line of `text`, with its `\n` if it has one.
fn first_line(text: &[u8]) -> &[u8] {
    match text.iter().position(|&b| b == b'\n') {
        Some(i) => &text[..=i],
        None => text,
    }
}

/// Find private-key blocks before applying redactions. Leave the closing
/// line's terminator outside the range so surrounding records stay separate.
fn private_key_ranges(text: &[u8]) -> Vec<Range<usize>> {
    // Each header without a key costs a search to the end of the text.
    const MAX_NAMED_HEADERS: usize = 16;
    let mut named_headers = 0;
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let rest = &text[start..];
        let line = first_line(rest);
        let mut len = line.len();
        if let Some(header) = pem_begin_at(split_terminator(line).0) {
            let mut depth = BlockDepth::new(opens_pgp(line));
            while depth.total > 0 && len < rest.len() {
                let next = first_line(&rest[len..]);
                len += next.len();
                depth.line(next);
            }
            if depth.total > 0
                && named_headers < MAX_NAMED_HEADERS
                && !is_unfinished_key(&rest[..len])
            {
                named_headers += 1;
                start += line.len();
                continue;
            }
            let (content, _) = split_terminator(&rest[..len]);
            ranges.push(start + header..start + content.len());
        }
        start += len;
    }
    ranges
}

/// Print the validation table. Fails unless every row passed.
pub fn validate<W: Write>(scrubber: &Scrubber, out: &mut W) -> Outcome {
    let rows = scrubber.validate();
    let width = rows
        .iter()
        .map(|row| row.label.chars().count())
        .max()
        .unwrap_or(0);
    let mut table = String::new();
    for row in &rows {
        let status = match row.status {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Error => "ERROR",
        };
        table.push_str(&format!(
            "{status:<5}  {:<width$}  {}\n",
            row.label, row.message
        ));
    }
    match write_flush(out, table.as_bytes()) {
        Outcome::Success | Outcome::BrokenPipe if !all_passed(&rows) => Outcome::ValidateFailed,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scrubber::RegexPattern;

    #[test]
    fn an_overlong_line_scans_delimiters_and_ansi_across_buffers() {
        let tail = b"0m--begin RSA PRIVATE KEY-----\nfollowing line\n";
        let mut reader = io::BufReader::with_capacity(2, &tail[..]);
        let delimiters = scan_overlong_line(&mut reader, b"prefix---\x1b[").unwrap();
        assert!(delimiters.begin && delimiters.open && !delimiters.end);

        let mut next = String::new();
        reader.read_line(&mut next).unwrap();
        assert_eq!(next, "following line\n");

        let mut reader = &b"--end RSA PRIVATE KEY-----\n"[..];
        let delimiters =
            scan_overlong_line(&mut reader, b"-----BEGIN RSA PRIVATE KEY----- ---").unwrap();
        assert!(delimiters.begin && delimiters.end && !delimiters.open);

        let mut reader = io::BufReader::with_capacity(1, &b"B[31mGIN PRIVATE KEY-----\n"[..]);
        let delimiters = scan_overlong_line(&mut reader, b"-----BE\\u001").unwrap();
        assert!(delimiters.open);
    }

    /// A writer whose `write` or `flush` fails with the given kind.
    #[derive(Default)]
    struct Stub {
        write: Option<io::ErrorKind>,
        flush: Option<io::ErrorKind>,
        written: Vec<u8>,
    }

    impl Write for Stub {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self.write {
                Some(kind) => Err(kind.into()),
                None => {
                    self.written.extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self.flush {
                Some(kind) => Err(kind.into()),
                None => Ok(()),
            }
        }
    }

    fn failing_write(kind: io::ErrorKind) -> Stub {
        Stub {
            write: Some(kind),
            ..Stub::default()
        }
    }

    fn failing_flush(kind: io::ErrorKind) -> Stub {
        Stub {
            flush: Some(kind),
            ..Stub::default()
        }
    }

    fn defaults() -> Scrubber {
        Scrubber::builder().with_defaults().build().unwrap()
    }

    /// One pattern with no testable string, so validation fails.
    fn failing_validation() -> Scrubber {
        Scrubber::builder()
            .pattern(RegexPattern::new("NoTestable", "abc"))
            .build()
            .unwrap()
    }

    /// Run every mode into `stub_for()` and collect the outcomes.
    fn all_modes(stub_for: impl Fn() -> Stub) -> Vec<Outcome> {
        let scrubber = defaults();
        let input: &[u8] = b"a\nb";
        vec![
            write_flush(&mut stub_for(), b"text\n"),
            validate(&scrubber, &mut stub_for()),
            stream(&scrubber, input, &mut stub_for())
                .map_or_else(|e| io_outcome(&e), |()| Outcome::Success),
            whole(&scrubber, input, &mut stub_for())
                .map_or_else(|e| io_outcome(&e), |()| Outcome::Success),
        ]
    }

    #[test]
    fn a_broken_pipe_on_write_ends_quietly_in_every_mode() {
        for outcome in all_modes(|| failing_write(io::ErrorKind::BrokenPipe)) {
            assert_eq!(outcome, Outcome::BrokenPipe);
        }
    }

    #[test]
    fn a_broken_pipe_on_flush_ends_quietly_in_every_mode() {
        for outcome in all_modes(|| failing_flush(io::ErrorKind::BrokenPipe)) {
            assert_eq!(outcome, Outcome::BrokenPipe);
        }
    }

    #[test]
    fn other_write_and_flush_errors_are_io_errors_in_every_mode() {
        let outcomes = all_modes(|| failing_write(io::ErrorKind::PermissionDenied))
            .into_iter()
            .chain(all_modes(|| failing_flush(io::ErrorKind::Other)));
        for outcome in outcomes {
            assert!(
                matches!(outcome, Outcome::Error(CliError::Io(_))),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn a_failed_validation_into_a_broken_pipe_still_fails() {
        let scrubber = failing_validation();
        let mut stub = failing_write(io::ErrorKind::BrokenPipe);
        assert_eq!(validate(&scrubber, &mut stub), Outcome::ValidateFailed);
        let mut stub = failing_flush(io::ErrorKind::BrokenPipe);
        assert_eq!(validate(&scrubber, &mut stub), Outcome::ValidateFailed);
        let mut stub = Stub::default();
        assert_eq!(validate(&scrubber, &mut stub), Outcome::ValidateFailed);
        assert!(stub.written.starts_with(b"FAIL   NoTestable  "));
    }

    #[test]
    fn begin_lines_may_have_a_prefix_and_one_closing_quote() {
        let header = "-----BEGIN RSA PRIVATE KEY-----";
        assert!(is_pem_begin(format!("{header}\n").as_bytes()));
        assert!(is_pem_begin(
            format!("  INFO app: {header}  \r\n").as_bytes()
        ));
        assert!(is_pem_begin(format!("KEY=\"{header}\"\n").as_bytes()));
        assert!(is_pem_begin(format!("KEY='{header}'").as_bytes()));
        assert!(is_pem_begin(
            b"\x1b[2mx\x1b[0m -----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        ));
        assert!(!is_pem_begin(format!("KEY=\"{header}\"\"\n").as_bytes()));
        assert!(!is_pem_begin(format!("{header} and more\n").as_bytes()));
        assert!(!is_pem_begin(b"-----BEGIN CERTIFICATE-----\n"));
        assert!(!is_pem_begin(b"PRIVATE KEY-----\n"));
        let one_line = format!("KEY=\"{header}\\nMII\\n-----END RSA PRIVATE KEY-----\"\n");
        assert!(!is_pem_begin(one_line.as_bytes()));
        assert!(is_pem_begin(
            format!("-----END RSA PRIVATE KEY----- {header}\n").as_bytes()
        ));
    }
}
