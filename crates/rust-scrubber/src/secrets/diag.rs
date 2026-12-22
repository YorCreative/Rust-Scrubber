//! Diagnostics for secret providers.
//!
//! A [`ProviderFailure`] is assembled only from a provider name, a subject (a
//! secret or directory name, or an entry's position), an action and a fixed
//! category, never from a response body, an upstream error message or a
//! secret value. Names are cleaned and capped when they are stored.

use std::fmt;
use std::sync::OnceLock;

use regex::Regex;

/// The longest name, in characters, reflected into a diagnostic.
const MAX_NAME_CHARS: usize = 100;

/// What was being done when a provider failed: the verb of the diagnostic.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Action {
    /// `load`, the default.
    #[default]
    Load,
    /// `retrieve`.
    Retrieve,
    /// `list`.
    List,
    /// `read`.
    Read,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Action::Load => "load",
            Action::Retrieve => "retrieve",
            Action::List => "list",
            Action::Read => "read",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which depth limit a value or a directory ran into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DepthKind {
    /// A JSON secret nested deeper than the extractor flattens; its shallower
    /// leaves were still loaded.
    Nesting,
    /// A JSON secret nested deeper than the decoder accepts; none of its
    /// fields were loaded.
    Decoder,
    /// A Vault directory deeper than discovery descends.
    Directory,
}

#[derive(Clone, PartialEq, Eq)]
enum Kind {
    Plain {
        category: String,
    },
    Depth {
        kind: DepthKind,
        name: String,
        limit: usize,
    },
}

/// A safe diagnostic for a provider failure.
///
/// Its [`Display`](fmt::Display) is the exact message:
///
/// - `Scrubber: failed to {action} {subject} from provider {provider}: {category}`,
///   where the subject defaults to `secrets` and ` from provider {provider}`
///   is left out when no provider is set;
/// - for depth failures, the shapes of [`ProviderFailure::depth`].
///
/// The provider is stored as a [`safe_name`]; the subject and the category
/// are stored [`clean`]ed but not capped. Build subjects with
/// [`subject_secret`] and its siblings, which make the names inside them safe.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderFailure {
    kind: Kind,
    provider: Option<String>,
    subject: Option<String>,
    action: Action,
}

impl ProviderFailure {
    /// A failure with a fixed `category`, such as `unexpected response` or
    /// `HTTP 403`. Never pass upstream text or a secret value.
    pub fn new(category: impl Into<String>, action: Action) -> Self {
        Self {
            kind: Kind::Plain {
                category: clean(&category.into()),
            },
            provider: None,
            subject: None,
            action,
        }
    }

    /// A depth-limit failure for the secret (or, for
    /// [`DepthKind::Directory`], the Vault directory) `name`, which is never
    /// a dotted field path. The messages are:
    ///
    /// - nesting: `Scrubber: secret '{name}'[ from provider {p}] exceeds the
    ///   maximum nesting depth of {limit}; deeper values were not loaded`;
    /// - decoder: `Scrubber: secret '{name}'[ from provider {p}] exceeds the
    ///   maximum nesting depth of {limit}; the value could not be decoded, so
    ///   none of its fields were loaded`;
    /// - directory: `Scrubber: Vault path '{name}'[ from provider {p}] exceeds
    ///   the maximum directory depth of {limit}; secrets below it were not
    ///   loaded`, where `name` has no trailing slash.
    ///
    /// The subject is `secret '{name}'`, or `directory '{name}'` for a
    /// directory. [`subject`](Self::subject) and [`action`](Self::action)
    /// change the stored metadata only, never this message.
    pub fn depth(kind: DepthKind, name: &str, limit: usize) -> Self {
        let subject = match kind {
            DepthKind::Nesting | DepthKind::Decoder => subject_secret(name),
            DepthKind::Directory => subject_directory(name),
        };
        Self {
            kind: Kind::Depth {
                kind,
                name: safe_name(name),
                limit,
            },
            provider: None,
            subject: Some(subject),
            action: Action::Load,
        }
    }

    /// Set the provider: the registry key, such as `gitlab`.
    #[must_use]
    pub fn provider(mut self, provider: impl AsRef<str>) -> Self {
        self.provider = Some(safe_name(provider.as_ref()));
        self
    }

    /// Set the subject, built with [`subject_secret`] or a sibling.
    #[must_use]
    pub fn subject(mut self, subject: impl AsRef<str>) -> Self {
        self.subject = Some(clean(subject.as_ref()));
        self
    }

    /// Set the action.
    #[must_use]
    pub fn action(mut self, action: Action) -> Self {
        self.action = action;
        self
    }

    /// The category: the fixed phrase, or `nesting depth limit`,
    /// `decoder depth limit` or `directory depth limit`.
    pub fn category(&self) -> &str {
        match &self.kind {
            Kind::Plain { category } => category,
            Kind::Depth { kind, .. } => match kind {
                DepthKind::Nesting => "nesting depth limit",
                DepthKind::Decoder => "decoder depth limit",
                DepthKind::Directory => "directory depth limit",
            },
        }
    }

    /// The provider, as a safe name, if one is set.
    pub fn provider_key(&self) -> Option<&str> {
        self.provider.as_deref()
    }

    /// The subject, cleaned, if one is set.
    pub fn subject_text(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// The action.
    pub fn action_kind(&self) -> Action {
        self.action
    }

    /// The depth limit this failure reports, if it is a depth failure.
    pub fn depth_kind(&self) -> Option<DepthKind> {
        match &self.kind {
            Kind::Plain { .. } => None,
            Kind::Depth { kind, .. } => Some(*kind),
        }
    }
}

impl fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Kind::Plain { category } => {
                write!(
                    f,
                    "Scrubber: failed to {} {}",
                    self.action,
                    self.subject.as_deref().unwrap_or("secrets")
                )?;
                if let Some(provider) = &self.provider {
                    write!(f, " from provider {provider}")?;
                }
                write!(f, ": {category}")
            }
            Kind::Depth { kind, name, limit } => {
                match kind {
                    DepthKind::Directory => write!(f, "Scrubber: Vault path '{name}'")?,
                    DepthKind::Nesting | DepthKind::Decoder => {
                        write!(f, "Scrubber: secret '{name}'")?;
                    }
                }
                if let Some(provider) = &self.provider {
                    write!(f, " from provider {provider}")?;
                }
                match kind {
                    DepthKind::Nesting => write!(
                        f,
                        " exceeds the maximum nesting depth of {limit}; deeper values were not loaded"
                    ),
                    DepthKind::Decoder => write!(
                        f,
                        " exceeds the maximum nesting depth of {limit}; the value could not be decoded, so none of its fields were loaded"
                    ),
                    DepthKind::Directory => write!(
                        f,
                        " exceeds the maximum directory depth of {limit}; secrets below it were not loaded"
                    ),
                }
            }
        }
    }
}

/// Prints the diagnostic only: it holds nothing else worth showing.
impl fmt::Debug for ProviderFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ProviderFailure")
            .field(&self.to_string())
            .finish()
    }
}

impl std::error::Error for ProviderFailure {}

/// `secret '{name}'`, with `name` made safe.
pub fn subject_secret(name: &str) -> String {
    format!("secret '{}'", safe_name(name))
}

/// `directory '{path}'`, with `path` made safe. Listing failures pass the
/// path with its trailing slash, such as `app/`.
pub fn subject_directory(path: &str) -> String {
    format!("directory '{}'", safe_name(path))
}

/// `entry {n}`, for the nth (1-based) item a provider returned.
pub fn subject_entry(n: usize) -> String {
    format!("entry {n}")
}

/// `row {n}`, for the nth (1-based) row of a provider's listing.
pub fn subject_row(n: usize) -> String {
    format!("row {n}")
}

/// `entry {n} of directory '{dir}/'`, for the nth (1-based) entry of a Vault
/// directory. `dir` has no trailing slash.
pub fn subject_entry_of_directory(n: usize, dir: &str) -> String {
    format!("entry {n} of {}", subject_directory(&format!("{dir}/")))
}

/// Replace every `\p{C}` character with `?`: controls, format characters
/// (such as U+202E), private use and unassigned code points. U+FFFD becomes
/// `?` too, since PHP turns each invalid UTF-8 sequence into `?` before this
/// step and Rust's lossy conversion turns it into U+FFFD. Nothing is cut.
pub fn clean(text: &str) -> String {
    static UNSAFE: OnceLock<Option<Regex>> = OnceLock::new();
    match UNSAFE.get_or_init(|| Regex::new(r"[\p{C}\x{FFFD}]").ok()) {
        Some(re) => re.replace_all(text, "?").into_owned(),
        // The pattern is a constant and compiles; were it ever to fail, keep
        // only printable ASCII rather than let anything unsafe through.
        None => text
            .chars()
            .map(|c| {
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    '?'
                }
            })
            .collect(),
    }
}

/// A name as it may appear in a diagnostic: [`clean`], then cut to 97
/// characters plus `...` when it is longer than 100 characters. Applying it
/// twice changes nothing.
///
/// This is separate from the safe name used for pattern labels in reports:
/// PHP's `\p{C}` also covers unassigned code points (Cn), which provider
/// diagnostics match and pattern labels do not.
pub fn safe_name(name: &str) -> String {
    let cleaned = clean(name);
    if cleaned.chars().count() > MAX_NAME_CHARS {
        let mut out: String = cleaned.chars().take(MAX_NAME_CHARS - 3).collect();
        out.push_str("...");
        out
    } else {
        cleaned
    }
}
