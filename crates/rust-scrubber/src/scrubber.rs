//! The scrubber: builder, scanning, match budget and fail-closed redaction.
//!
//! The compiled set lives behind a lock so that secrets loaded at run time can
//! replace it. Every top-level call takes one snapshot of it (an `Arc` clone
//! under the read lock) and releases the lock before scanning, so no pattern
//! guard, observer, reporter or drop of an old set ever runs under the lock.

use std::any::Any;
#[cfg(feature = "secrets")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
#[cfg(all(test, feature = "secrets"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::env_loader::EnvLoader;
use crate::literal::{LiteralEntry, LiteralSet};
use crate::pattern::{CompiledPattern, RegexPattern, UrlRole};
use crate::patterns;
use crate::report::{Context, FailureLimiter, FailureReport, Hit, TestResult, safe_name};
#[cfg(feature = "secrets")]
use crate::secrets::{
    Action, LoadSummary, NamedSecret, ProviderFailure, SecretLoadError, SecretManager,
};
use crate::spans::{Span, redact_spans};

mod formatted;

/// Most matches one value may have; past this the value is replaced whole.
const MATCH_BUDGET: usize = 10_000;
const DEFAULT_REDACTION: &str = "**redacted**";
/// How often one failing pattern may be reported.
const REPORT_INTERVAL: Duration = Duration::from_secs(3600);
const SECRET_HIT_NAME: &str = "Secret";
const ENV_HIT_NAME: &str = "EnvValue";
/// Label of the report made when a scrub meets the `Failed` state.
const SECRETS_LABEL: &str = "secrets";
/// Limiter key of that report, apart from the `pattern:{label}` keys.
const FAILED_KEY: &str = "secrets:failed";
/// The `Failed` reason a reader sees when the state lock is poisoned.
const POISONED: &str = "state lock poisoned";
/// The category and `Failed` reason of a secret set that cannot be built.
#[cfg(feature = "secrets")]
const BUILD_FAILED: &str = "secret set could not be built";

type Reporter = Arc<dyn Fn(&FailureReport) + Send + Sync>;
type Observer = Arc<dyn Fn(&Hit<'_>) + Send + Sync>;

/// A configuration that cannot be turned into a [`Scrubber`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// A pattern (or the secret set, labelled `secrets`) failed to compile.
    InvalidPattern {
        /// The pattern name or the label for the literal set.
        label: String,
        /// The compilation diagnostic, which may include the regex source.
        message: String,
    },
    /// Two patterns share a name.
    DuplicateName(String),
    /// `only` named something that is not a built-in pattern.
    UnknownPattern(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::InvalidPattern { label, message } => {
                write!(f, "invalid pattern \"{label}\": {message}")
            }
            BuildError::DuplicateName(name) => write!(f, "duplicate pattern name \"{name}\""),
            BuildError::UnknownPattern(name) => write!(f, "unknown built-in pattern \"{name}\""),
        }
    }
}

impl std::error::Error for BuildError {}

/// Builds a [`Scrubber`].
#[must_use = "a builder does nothing until `build` is called"]
pub struct ScrubberBuilder {
    patterns: Vec<RegexPattern>,
    unknown_pattern: Option<String>,
    excluded: Vec<String>,
    secrets: Vec<LiteralEntry>,
    redaction: String,
    on_failure: Option<Reporter>,
    observers: Vec<Observer>,
    #[cfg(feature = "secrets")]
    manager: Option<SecretManager>,
}

impl fmt::Debug for ScrubberBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.patterns.iter().map(RegexPattern::name).collect();
        f.debug_struct("ScrubberBuilder")
            .field("patterns", &names)
            .field("secrets", &self.secrets.len())
            .finish()
    }
}

impl Default for ScrubberBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ScrubberBuilder {
    /// Start with no patterns or secrets and the marker `**redacted**`.
    pub fn new() -> Self {
        Self {
            patterns: Vec::new(),
            unknown_pattern: None,
            excluded: Vec::new(),
            secrets: Vec::new(),
            redaction: DEFAULT_REDACTION.to_owned(),
            on_failure: None,
            observers: Vec::new(),
            #[cfg(feature = "secrets")]
            manager: None,
        }
    }

    /// Add a regex pattern. Patterns are scanned in the order they are added.
    ///
    /// Two patterns with the same name make [`build`](Self::build) fail. To
    /// replace a built-in with your own pattern of that name, add the built-ins
    /// you want with [`only`](Self::only), leaving that name out, then add yours.
    pub fn pattern(mut self, pattern: RegexPattern) -> Self {
        self.patterns.push(pattern);
        self
    }

    /// Add every built-in pattern.
    pub fn with_defaults(mut self) -> Self {
        self.patterns.extend(patterns::all());
        self
    }

    /// Add just the named built-in patterns. A name that is not a built-in makes
    /// [`build`](Self::build) fail with [`BuildError::UnknownPattern`].
    ///
    /// To replace a built-in with a custom pattern of the same name, call `only`
    /// without that name, then add yours with [`pattern`](Self::pattern).
    pub fn only(mut self, names: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        for name in names {
            match patterns::by_name(name.as_ref()) {
                Some(p) => self.patterns.push(p),
                None => {
                    self.unknown_pattern
                        .get_or_insert_with(|| safe_name(name.as_ref()));
                }
            }
        }
        self
    }

    /// Leave out the pattern with this name.
    pub fn exclude(mut self, name: impl Into<String>) -> Self {
        self.excluded.push(name.into());
        self
    }

    /// Add a literal secret. Empty values are ignored.
    ///
    /// A value that is valid UTF-8 matches in any letter case, and whether its
    /// accented letters are composed (NFC) or decomposed (NFD). A match that ends
    /// inside a character takes all of it: the secret `resume` redacts `resumé`.
    /// In a value that is not valid UTF-8 only the case of ASCII letters is
    /// ignored.
    ///
    /// Equivalent values share one hit. The first registered source gets
    /// credit until a provider load, after which builder secrets take priority,
    /// followed by provider secrets and then environment values. Each
    /// registered spelling contributes its own escaped forms.
    ///
    /// A value that is valid UTF-8 is also matched in its Rust Debug-escaped and
    /// JSON-escaped forms, up to two levels of escaping for nested log fields.
    /// Occurrences of any form count as hits of that secret.
    pub fn secret(mut self, value: impl AsRef<[u8]>) -> Self {
        let value = value.as_ref();
        if !value.is_empty() {
            self.secrets.push(LiteralEntry {
                hit_name: SECRET_HIT_NAME,
                value: Zeroizing::new(value.to_vec()),
            });
        }
        self
    }

    /// Add the values `loader` selects from `vars` as literal secrets, reported
    /// under the hit name `EnvValue`. Equivalent values are grouped as for
    /// [`secret`](Self::secret).
    pub fn env_values<I: IntoIterator<Item = (String, String)>>(
        mut self,
        loader: &EnvLoader,
        vars: I,
    ) -> Self {
        for value in loader.values(vars) {
            self.secrets.push(LiteralEntry {
                hit_name: ENV_HIT_NAME,
                value: Zeroizing::new(value.into_bytes()),
            });
        }
        self
    }

    /// Add matching values from the process environment, as
    /// [`EnvLoader::process_vars`] reads it.
    pub fn with_env(self, loader: &EnvLoader) -> Self {
        self.env_values(loader, EnvLoader::process_vars())
    }

    /// The marker that replaces matches. Defaults to `**redacted**`.
    pub fn redaction(mut self, marker: impl Into<String>) -> Self {
        self.redaction = marker.into();
        self
    }

    /// Called when a value is replaced whole because a pattern failed. The
    /// default writes the report to stderr.
    pub fn on_failure(mut self, f: impl Fn(&FailureReport) + Send + Sync + 'static) -> Self {
        self.on_failure = Some(Arc::new(f));
        self
    }

    /// Called once per pattern that matched in a value, after the value was
    /// redacted successfully. May be added more than once; all observers run.
    /// A panicking observer is ignored.
    pub fn on_hit(mut self, f: impl Fn(&Hit<'_>) + Send + Sync + 'static) -> Self {
        self.observers.push(Arc::new(f));
        self
    }

    /// Load secrets from providers with `manager`.
    ///
    /// The built scrubber fails closed (every scrub returns the marker) until
    /// [`Scrubber::load_secrets`] succeeds.
    #[cfg(feature = "secrets")]
    pub fn secret_manager(mut self, manager: SecretManager) -> Self {
        self.manager = Some(manager);
        self
    }

    /// Compile the configured detectors. Invalid regexes, capture indices,
    /// duplicate names and unknown selections return a [`BuildError`].
    pub fn build(self) -> Result<Scrubber, BuildError> {
        let Self {
            patterns,
            unknown_pattern,
            excluded,
            secrets,
            redaction,
            on_failure,
            observers,
            #[cfg(feature = "secrets")]
            manager,
        } = self;

        if let Some(name) = unknown_pattern {
            return Err(BuildError::UnknownPattern(name));
        }

        let mut seen = HashSet::new();
        for p in &patterns {
            if !seen.insert(p.name()) {
                return Err(BuildError::DuplicateName(safe_name(p.name())));
            }
        }

        let mut compiled = Vec::with_capacity(patterns.len());
        for p in patterns
            .into_iter()
            .filter(|p| !excluded.iter().any(|e| e == p.name()))
        {
            let label = safe_name(p.name());
            let c = CompiledPattern::compile(p).map_err(|e| BuildError::InvalidPattern {
                label: label.clone(),
                message: e.to_string(),
            })?;
            if let Some(group) = c.missing_redact_group() {
                return Err(BuildError::InvalidPattern {
                    label,
                    message: format!("redact group {group} does not exist"),
                });
            }
            compiled.push(c);
        }

        // aho-corasick build errors describe size limits with numbers only.
        let literals =
            LiteralSet::from_entries(&secrets.iter().collect::<Vec<_>>()).map_err(|e| {
                BuildError::InvalidPattern {
                    label: "secrets".into(),
                    message: e.to_string(),
                }
            })?;
        let static_secrets = literals.len();

        let reporter = on_failure
            .unwrap_or_else(|| Arc::new(|report: &FailureReport| eprintln!("[scrubber] {report}")));

        // Loaded sets are ordered builder secrets, loaded, then environment
        // values, so keep the two kinds apart. The first set keeps the
        // builder order, as it always has.
        #[cfg(feature = "secrets")]
        let (secret_entries, env_entries): (Vec<_>, Vec<_>) = secrets
            .into_iter()
            .partition(|e| e.hit_name == SECRET_HIT_NAME);
        #[cfg(not(feature = "secrets"))]
        drop(secrets);

        let patterns: Arc<[CompiledPattern]> = compiled.into();
        let first = Compiled {
            patterns: patterns.clone(),
            literals,
            #[cfg(feature = "secrets")]
            loaded_names: Vec::new(),
        };
        // With a manager, nothing is served until the first load.
        #[cfg(feature = "secrets")]
        let state = match manager {
            Some(_) => Snap::Loading,
            None => Snap::Ready(Arc::new(first)),
        };
        #[cfg(not(feature = "secrets"))]
        let state = Snap::Ready(Arc::new(first));
        Ok(Scrubber {
            inner: Arc::new(Inner {
                state: RwLock::new(state),
                patterns,
                static_secrets,
                #[cfg(feature = "secrets")]
                secret_entries: dedupe_owned(secret_entries),
                #[cfg(feature = "secrets")]
                env_entries: dedupe_owned(env_entries),
                #[cfg(all(test, feature = "secrets"))]
                force_build_error: AtomicBool::new(false),
                #[cfg(feature = "secrets")]
                manager,
                redaction,
                reporter,
                observers,
                limiter: FailureLimiter::new(REPORT_INTERVAL),
            }),
        })
    }
}

/// A compiled set: the regex patterns, shared by every set of one scrubber,
/// and the literal secrets, rebuilt by each swap.
pub(crate) struct Compiled {
    pub(crate) patterns: Arc<[CompiledPattern]>,
    pub(crate) literals: LiteralSet,
    /// The loaded secrets' names with their `#N` suffixes, in load order.
    #[cfg(feature = "secrets")]
    loaded_names: Vec<String>,
}

/// Track the largest contributor as we scan, retaining the first on ties.
/// Charge a pattern only after counting all its matches, even on overflow.
#[derive(Default)]
struct MatchBudget {
    total: usize,
    largest_count: usize,
    largest_index: usize,
}

impl MatchBudget {
    fn charge(
        &mut self,
        index: usize,
        count: usize,
        compiled: &Compiled,
    ) -> Result<(), FailureReport> {
        if count > self.largest_count {
            self.largest_count = count;
            self.largest_index = index;
        }
        self.total += count;
        if self.total > MATCH_BUDGET {
            return Err(FailureReport {
                label: compiled.label(self.largest_index),
                reason: format!("more than {MATCH_BUDGET} matches in one value"),
            });
        }
        Ok(())
    }
}

impl Compiled {
    /// The loaded secrets' names, made unique with `#N` suffixes.
    #[cfg(feature = "secrets")]
    pub(crate) fn loaded_names(&self) -> &[String] {
        &self.loaded_names
    }

    /// Find every span to redact: regex patterns in builder order, then secrets.
    /// Fails when a pattern panics or the value has more than [`MATCH_BUDGET`] matches.
    pub(crate) fn scan<'a>(
        &'a self,
        redaction: &'a str,
        hay: &[u8],
    ) -> Result<Found<'a>, FailureReport> {
        self.scan_in(redaction, hay, &Surroundings::default())
    }

    /// Scan serialized JSON whose strings and numbers were scanned one by one
    /// before, for matches that span several of them. The patterns that take
    /// the key into account have seen every field.
    #[cfg(feature = "tracing")]
    pub(crate) fn scan_json<'a>(
        &'a self,
        redaction: &'a str,
        hay: &[u8],
    ) -> Result<Found<'a>, FailureReport> {
        let around = Surroundings {
            fields_done: true,
            ..Surroundings::default()
        };
        self.scan_in(redaction, hay, &around)
    }

    fn scan_in<'a>(
        &'a self,
        redaction: &'a str,
        hay: &[u8],
        around: &Surroundings<'_>,
    ) -> Result<Found<'a>, FailureReport> {
        let url_ats = self.url_ats(hay)?;
        let mut spans: Vec<Span<'_>> = Vec::new();
        let mut hits: Vec<(&str, usize)> = Vec::new();
        let mut budget = MatchBudget::default();

        for (index, p) in self.patterns.iter().enumerate() {
            if around.fields_done && p.pattern.keyed.is_some() {
                continue;
            }
            let replacement = p.pattern.replacement_value().unwrap_or(redaction);
            let mut count = 0;
            let mut keep = |r: Range<usize>| {
                count += 1;
                // Past the budget, keep counting but stop storing.
                if spans.len() < MATCH_BUDGET {
                    spans.push(Span {
                        start: r.start,
                        end: r.end,
                        replacement,
                    });
                }
            };
            let by_key = p.catch_guard(|| {
                around.key.zip(p.pattern.keyed).and_then(|(key, find)| {
                    find(key, hay)
                        .filter(|r| !is_marker(hay, r, replacement) && p.accepts_field(key, hay))
                })
            })?;
            if let Some(range) = &by_key {
                keep(range.clone());
            }
            p.for_each_match_caught(hay, around.blocks, &mut |r| {
                let within = |outer: &Range<usize>| outer.start <= r.start && r.end <= outer.end;
                let dropped = by_key.as_ref().is_some_and(within)
                    || p.pattern.is_refined() && is_marker(hay, &r, replacement)
                    || p.pattern.url_role == UrlRole::Yields && holds_any(&url_ats, &r);
                if !dropped {
                    keep(r);
                }
            })?;
            budget.charge(index, count, self)?;
            add_hits(&mut hits, p.pattern.name(), count);
        }

        // All secrets are matched in one pass, then charged to the budget one at a
        // time in order, as if each had been scanned separately.
        let mut literal_counts = vec![0; self.literals.len()];
        let matched = catch_unwind(AssertUnwindSafe(|| {
            self.literals.for_each_run(hay, &mut |i, r| {
                literal_counts[i] += 1;
                if spans.len() < MATCH_BUDGET {
                    spans.push(Span {
                        start: r.start,
                        end: r.end,
                        replacement: redaction,
                    });
                }
            })
        }));
        if let Err(payload) = matched {
            discard(payload);
            return Err(FailureReport {
                label: "secrets".into(),
                reason: "matching panicked".into(),
            });
        }
        for (i, count) in literal_counts.into_iter().enumerate() {
            budget.charge(self.patterns.len() + i, count, self)?;
            add_hits(&mut hits, self.literals.hit_name(i), count);
        }

        Ok(Found { spans, hits })
    }

    /// The offset of each `@` that ends the credentials of a URL, in order.
    /// What stands around it is a password and a host, not an email address.
    fn url_ats(&self, hay: &[u8]) -> Result<Vec<usize>, FailureReport> {
        let mut ats = Vec::new();
        let with_role = |role| move |p: &&CompiledPattern| p.pattern.url_role == role;
        if self.patterns.iter().any(|p| with_role(UrlRole::Yields)(&p)) {
            for p in self.patterns.iter().filter(with_role(UrlRole::Password)) {
                p.for_each_match_caught(hay, &[], &mut |r| ats.push(r.end))?;
            }
        }
        Ok(ats)
    }

    /// Label of the pattern at `index` in scan order.
    fn label(&self, index: usize) -> String {
        match self.patterns.get(index) {
            Some(p) => safe_name(p.pattern.name()),
            None => format!("secret #{}", index - self.patterns.len() + 1),
        }
    }
}

/// What the caller knows about the text it has scanned.
#[derive(Default, Clone, Copy)]
struct Surroundings<'a> {
    /// The private key blocks that the CLI found.
    blocks: &'a [Range<usize>],
    /// The JSON key of the value.
    key: Option<&'a [u8]>,
    /// Whether the patterns that look at names have nothing left to find.
    fields_done: bool,
}

impl CompiledPattern {
    /// The matches of this pattern, or a report if a guard panics.
    fn for_each_match_caught(
        &self,
        hay: &[u8],
        blocks: &[Range<usize>],
        f: &mut dyn FnMut(Range<usize>),
    ) -> Result<(), FailureReport> {
        self.catch_guard(|| self.for_each_match_with_blocks(hay, blocks, f))
    }

    fn catch_guard<T>(&self, scan: impl FnOnce() -> T) -> Result<T, FailureReport> {
        catch_unwind(AssertUnwindSafe(scan)).map_err(|payload| {
            discard(payload);
            FailureReport {
                label: safe_name(self.pattern.name()),
                reason: "guard panicked".into(),
            }
        })
    }
}

/// Whether the value was redacted before. The JSON log path scans its own
/// output again, and a marker can have the length or look of a secret.
fn is_marker(hay: &[u8], range: &Range<usize>, marker: &str) -> bool {
    hay[range.start..].starts_with(marker.as_bytes()) && range.len() <= marker.len()
}

fn holds_any(offsets: &[usize], range: &Range<usize>) -> bool {
    offsets
        .get(offsets.partition_point(|at| *at < range.start))
        .is_some_and(|at| *at < range.end)
}

/// The scrubber's state, and a snapshot of it.
///
/// Without the `secrets` feature nothing ever leaves `Ready`.
#[derive(Clone)]
#[cfg_attr(not(feature = "secrets"), allow(dead_code))]
pub(crate) enum Snap {
    /// Scrub with this set.
    Ready(Arc<Compiled>),
    /// The first load (or a load after a failure) is running: fail closed
    /// without reporting.
    Loading,
    /// Loading failed: fail closed, and report this reason.
    Failed(Arc<str>),
}

impl Snap {
    /// `ready`, `loading` or `failed`.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Snap::Ready(_) => "ready",
            Snap::Loading => "loading",
            Snap::Failed(_) => "failed",
        }
    }
}

/// The value held under the state lock. A [`Snap`] is a clone of it.
type State = Snap;

/// What one scan found in a value.
pub(crate) struct Found<'a> {
    pub spans: Vec<Span<'a>>,
    /// Matches per hit name: the pattern name, or `Secret` / `EnvValue` for
    /// literal secrets.
    pub hits: Vec<(&'a str, usize)>,
}

impl Found<'_> {
    fn widen(mut self, text: &str) -> Self {
        self.spans = self
            .spans
            .into_iter()
            .map(|span| widen_to_chars(text, span))
            .collect();
        self
    }
}

pub(crate) struct Inner {
    /// Never held while scanning or calling out; see [`Scrubber::snapshot`].
    state: RwLock<State>,
    /// The regex patterns every compiled set shares.
    pub(crate) patterns: Arc<[CompiledPattern]>,
    /// Number of builder and environment secrets after deduplication.
    pub(crate) static_secrets: usize,
    /// Builder `.secret()` entries, deduplicated, for rebuilding the set.
    #[cfg(feature = "secrets")]
    secret_entries: Vec<LiteralEntry>,
    /// `EnvValue` entries, deduplicated, for rebuilding the set.
    #[cfg(feature = "secrets")]
    env_entries: Vec<LiteralEntry>,
    /// Test switch: the next swap fails to build.
    #[cfg(all(test, feature = "secrets"))]
    force_build_error: AtomicBool,
    /// Loads secrets from providers, if the builder was given one.
    #[cfg(feature = "secrets")]
    manager: Option<SecretManager>,
    redaction: String,
    reporter: Reporter,
    observers: Vec<Observer>,
    /// Outside the compiled set, so its stamps survive a swap.
    limiter: FailureLimiter,
}

/// Redacts sensitive data from text. Cheap to clone; clones share their state.
#[derive(Clone)]
pub struct Scrubber {
    inner: Arc<Inner>,
}

impl fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self
            .inner
            .patterns
            .iter()
            .map(|p| p.pattern.name())
            .collect();
        let snap = self.snapshot();
        let secrets = match &snap {
            Snap::Ready(c) => c.literals.len(),
            Snap::Loading | Snap::Failed(_) => 0,
        };
        f.debug_struct("Scrubber")
            .field("patterns", &names)
            .field("secrets", &secrets)
            .field("state", &snap.name())
            .finish()
    }
}

impl Scrubber {
    /// Whether the current snapshot has no active patterns or literals.
    /// Pending or failed secret loads block output and do not count as empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.patterns.is_empty()
            && matches!(self.snapshot(), Snap::Ready(c) if c.literals.len() == 0)
    }

    pub(crate) fn inner(&self) -> &Inner {
        &self.inner
    }

    /// The current state. Holds the read lock only to clone it; a poisoned
    /// lock reads as `Failed`, so callers fail closed.
    pub(crate) fn snapshot(&self) -> Snap {
        match self.inner.state.read() {
            Ok(state) => (*state).clone(),
            Err(_) => Snap::Failed(Arc::from(POISONED)),
        }
    }

    /// The set to scrub with, or `None` when the caller must fail closed.
    /// A `Failed` state is reported, at most once per interval.
    pub(crate) fn ready(&self) -> Option<Arc<Compiled>> {
        match self.snapshot() {
            Snap::Ready(compiled) => Some(compiled),
            Snap::Loading => None,
            Snap::Failed(reason) => {
                if self.inner.limiter.should_report(FAILED_KEY, Instant::now()) {
                    self.deliver(&FailureReport {
                        label: SECRETS_LABEL.into(),
                        reason: reason.to_string(),
                    });
                }
                None
            }
        }
    }

    /// Start a load. From `Ready` this does nothing, so a reload keeps
    /// serving the last complete set; otherwise the state becomes
    /// `Loading`.
    #[cfg(feature = "secrets")]
    pub(crate) fn begin_loading(&self) {
        self.set_state(Snap::Loading, true);
    }

    /// Fail closed with `reason` until the next successful swap.
    #[cfg(feature = "secrets")]
    pub(crate) fn fail(&self, reason: String) {
        self.set_state(Snap::Failed(Arc::from(reason)), false);
    }

    /// Build a set from the builder secrets, `loaded` and the environment
    /// values, in that order, and serve it. The build runs outside the
    /// lock. If the set cannot be built the state becomes `Failed`.
    #[cfg(feature = "secrets")]
    pub(crate) fn swap_in(&self, loaded: Vec<NamedSecret>) -> Result<(), ProviderFailure> {
        match self.compile_loaded(loaded) {
            Some(compiled) => {
                self.set_state(Snap::Ready(Arc::new(compiled)), false);
                Ok(())
            }
            None => {
                self.fail(BUILD_FAILED.to_owned());
                Err(ProviderFailure::new(BUILD_FAILED, Action::Load))
            }
        }
    }

    #[cfg(feature = "secrets")]
    fn compile_loaded(&self, loaded: Vec<NamedSecret>) -> Option<Compiled> {
        let inner = &*self.inner;
        let mut names = Vec::with_capacity(loaded.len());
        let mut entries = Vec::with_capacity(loaded.len());
        for NamedSecret { name, value } in loaded {
            names.push(name);
            entries.push(LiteralEntry {
                hit_name: SECRET_HIT_NAME,
                value,
            });
        }
        #[cfg(test)]
        if inner.force_build_error.swap(false, Ordering::SeqCst) {
            return None;
        }
        let all: Vec<&LiteralEntry> = inner
            .secret_entries
            .iter()
            .chain(&entries)
            .chain(&inner.env_entries)
            .collect();
        let literals = LiteralSet::from_entries(&all).ok()?;
        Some(Compiled {
            patterns: inner.patterns.clone(),
            literals,
            loaded_names: suffix_names(names),
        })
    }

    /// Replace the state under the write lock, clearing any poison. With
    /// `keep_ready`, a healthy `Ready` state is left alone. The old state is
    /// dropped only after the lock is released.
    #[cfg(feature = "secrets")]
    fn set_state(&self, new: State, keep_ready: bool) {
        let old = {
            let (mut state, poisoned) = match self.inner.state.write() {
                Ok(guard) => (guard, false),
                Err(e) => (e.into_inner(), true),
            };
            if keep_ready && !poisoned && matches!(*state, Snap::Ready(_)) {
                return;
            }
            self.inner.state.clear_poison();
            std::mem::replace(&mut *state, new)
        };
        drop(old);
    }

    /// Start an empty [`ScrubberBuilder`]. Call [`ScrubberBuilder::with_defaults`] to add the built-ins.
    pub fn builder() -> ScrubberBuilder {
        ScrubberBuilder::new()
    }

    /// Load secrets from the [`SecretManager`]'s providers, in order, and
    /// serve them.
    ///
    /// - Before the first successful load, every scrub fails closed: it
    ///   returns the marker, and reports nothing.
    /// - A reload keeps serving the last complete set until the new one is
    ///   swapped in.
    /// - In continue mode (the default) a failure is a warning: the rest
    ///   still loads, and the warnings come back in [`LoadSummary`],
    ///   scrubbed with the loaded set, for you to log. A reload in which a
    ///   provider fails (an HTTP error, failed authentication, or the
    ///   deadline) still swaps in what it loaded, which does not hold that
    ///   provider's secrets: until the next good reload, its values are
    ///   caught only by the scrubber's patterns, such as the built-in ones,
    ///   and its other secrets. Use strict mode, which fails closed instead,
    ///   if that is not acceptable.
    /// - In strict mode the first failure fails the load. The scrubber then
    ///   fails closed, reporting the diagnostic to the `on_failure` reporter
    ///   (at most once an hour), until a load succeeds. It never retries on
    ///   its own: call `load_secrets` again. Within
    ///   [`LoadPolicy::retry_after_secs`](crate::secrets::LoadPolicy::retry_after_secs)
    ///   of the failure that returns [`SecretLoadError::Backoff`] without
    ///   calling any provider.
    ///
    /// No lock is held while providers run, so a provider may log through
    /// this scrubber. A panicking provider fails the load closed.
    ///
    /// The built-in providers' HTTP client, ureq, logs each request and
    /// response byte for byte at `TRACE`, tokens and secret values included,
    /// as hex rows no scrubber can match. `ScrubLogger` and `ScrubMakeWriter`
    /// drop those records; any other log route must keep `ureq*` targets
    /// below `TRACE`. See [`secrets`](crate::secrets).
    #[cfg(feature = "secrets")]
    pub fn load_secrets(&self) -> Result<LoadSummary, SecretLoadError> {
        match &self.inner.manager {
            Some(manager) => manager.load(self),
            None => Err(SecretLoadError::NoManager),
        }
    }

    /// Scrub `value` with `compiled`, without calling observers. A failure is
    /// reported, and gives the marker.
    #[cfg(feature = "secrets")]
    pub(crate) fn scrub_quietly(&self, compiled: &Compiled, value: &str) -> String {
        match self.redact_str(compiled, value) {
            Some((out, _)) => out,
            None => self.redaction().to_owned(),
        }
    }

    /// The marker that replaces matches.
    pub fn redaction(&self) -> &str {
        &self.inner.redaction
    }

    /// Scrub `value` in the [`Context::Manual`] context.
    #[must_use]
    pub fn scrub(&self, value: &str) -> String {
        self.scrub_in(value, &Context::Manual)
    }

    /// Scrub `value`. A match that cuts a character in two is widened to whole
    /// characters, so the result is always valid UTF-8. If a pattern fails, the
    /// failure is reported and the whole value becomes the redaction marker.
    #[must_use]
    pub fn scrub_in(&self, value: &str, context: &Context) -> String {
        let Some(compiled) = self.ready() else {
            return self.redaction().to_owned();
        };
        match self.redact_str(&compiled, value) {
            Some((out, hits)) => {
                self.notify(&hits, context);
                out
            }
            None => self.redaction().to_owned(),
        }
    }

    /// Scrub raw bytes. Matches are replaced exactly, without widening. Observers
    /// see the [`Context::Manual`] context.
    #[must_use]
    pub fn scrub_bytes(&self, value: &[u8]) -> Vec<u8> {
        self.scrub_bytes_in(value, &Context::Manual)
    }

    /// Scrub raw bytes like [`Scrubber::scrub_bytes`], reporting hits to
    /// observers under the given `context`.
    #[must_use]
    pub fn scrub_bytes_in(&self, value: &[u8], context: &Context) -> Vec<u8> {
        let Some(compiled) = self.ready() else {
            return self.redaction().as_bytes().to_vec();
        };
        self.render_bytes(value, context, compiled.scan(self.redaction(), value))
    }

    fn render_bytes(
        &self,
        value: &[u8],
        context: &Context,
        result: Result<Found<'_>, FailureReport>,
    ) -> Vec<u8> {
        match result {
            Ok(found) => {
                let out = redact_spans(value, found.spans, self.redaction());
                self.notify(&found.hits, context);
                out
            }
            Err(failure) => {
                self.report(&failure);
                self.redaction().as_bytes().to_vec()
            }
        }
    }

    /// Scrub `value` without calling observers, and say what matched. A failure
    /// is reported like any other, then counts as a match of the whole value.
    #[must_use]
    pub fn test(&self, value: &str) -> TestResult {
        let redacted = match self.ready() {
            Some(compiled) => {
                self.redact_str(&compiled, value)
                    .map(|(scrubbed, hits)| TestResult {
                        matched: !hits.is_empty(),
                        patterns: hits.into_iter().map(|(n, c)| (n.to_owned(), c)).collect(),
                        scrubbed,
                    })
            }
            None => None,
        };
        redacted.unwrap_or_else(|| TestResult {
            matched: true,
            patterns: Default::default(),
            scrubbed: self.redaction().to_owned(),
        })
    }

    /// The scrubbed text and its hits, or `None` after reporting a failure.
    fn redact_str<'a>(
        &'a self,
        compiled: &'a Compiled,
        value: &str,
    ) -> Option<(String, Vec<(&'a str, usize)>)> {
        let found = match compiled.scan(self.redaction(), value.as_bytes()) {
            Ok(found) => found,
            Err(report) => {
                self.report(&report);
                return None;
            }
        };
        let found = found.widen(value);
        match String::from_utf8(redact_spans(
            value.as_bytes(),
            found.spans,
            self.redaction(),
        )) {
            Ok(out) => Some((out, found.hits)),
            Err(_) => {
                self.report(&FailureReport {
                    label: "utf-8".into(),
                    reason: "invalid output".into(),
                });
                None
            }
        }
    }

    /// Report a failure, at most once per interval per pattern.
    pub(crate) fn report(&self, report: &FailureReport) {
        let key = format!("pattern:{}", report.label);
        if self.inner.limiter.should_report(&key, Instant::now()) {
            self.deliver(report);
        }
    }

    /// Call the reporter. A panicking reporter must not unwind into the
    /// caller's logging.
    fn deliver(&self, report: &FailureReport) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| (self.inner.reporter)(report))) {
            discard(payload);
        }
    }

    /// Run every observer for every hit name, ignoring panics.
    fn notify(&self, hits: &[(&str, usize)], context: &Context) {
        for &(pattern_name, hit_count) in hits {
            let hit = Hit {
                pattern_name,
                hit_count,
                context,
            };
            for observer in &self.inner.observers {
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| observer(&hit))) {
                    discard(payload);
                }
            }
        }
    }
}

/// Keep distinct original spellings for future loads. Their escaped forms
/// can differ even when they fold to the same literal.
#[cfg(feature = "secrets")]
fn dedupe_owned(entries: Vec<LiteralEntry>) -> Vec<LiteralEntry> {
    let mut seen = HashSet::new();
    let keep: Vec<_> = entries
        .iter()
        .map(|e| seen.insert(e.value.as_slice()))
        .collect();
    entries
        .into_iter()
        .zip(keep)
        .filter_map(|(e, keep)| keep.then_some(e))
        .collect()
}

/// Make loaded names unique: a name already taken becomes the
/// first of `name#2`, `name#3`, ... not taken. Only loaded names count.
#[cfg(feature = "secrets")]
fn suffix_names(names: Vec<String>) -> Vec<String> {
    let mut taken: HashSet<String> = HashSet::with_capacity(names.len());
    // The next suffix to try per name. Every lower one is taken already,
    // since names are only ever added.
    let mut next: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let unique = if taken.contains(&name) {
            let n = next.entry(name.clone()).or_insert(2);
            loop {
                let candidate = format!("{name}#{n}");
                *n += 1;
                if !taken.contains(&candidate) {
                    break candidate;
                }
            }
        } else {
            name
        };
        taken.insert(unique.clone());
        out.push(unique);
    }
    out
}

#[cfg(all(test, feature = "secrets"))]
mod scrubber_state;

#[cfg(all(test, feature = "secrets"))]
mod secret_loading;

/// Whether a record is one of ureq's wire dumps. The log wrappers drop them:
/// they hold secrets as hex rows, which no literal match can find.
#[cfg(any(feature = "log", feature = "tracing"))]
pub(crate) fn is_wire_dump(trace: bool, target: &str) -> bool {
    trace && target.starts_with("ureq")
}

/// Drop a caught panic payload. Dropping it may panic again; that second
/// payload is leaked instead, so nothing unwinds into the caller.
pub(crate) fn discard(payload: Box<dyn Any + Send>) {
    if let Err(again) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(again);
    }
}

fn add_hits<'a>(hits: &mut Vec<(&'a str, usize)>, name: &'a str, count: usize) {
    if count == 0 {
        return;
    }
    match hits.iter_mut().find(|(n, _)| *n == name) {
        Some((_, total)) => *total += count,
        None => hits.push((name, count)),
    }
}

/// Widen a span to the nearest character boundaries: start down, end up.
fn widen_to_chars<'a>(value: &str, mut span: Span<'a>) -> Span<'a> {
    debug_assert!(span.start <= span.end && span.end <= value.len());
    while !value.is_char_boundary(span.start) {
        span.start -= 1;
    }
    while !value.is_char_boundary(span.end) {
        span.end += 1;
    }
    span
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(sc: &Scrubber, hay: &str) -> Vec<(String, usize)> {
        let compiled = sc.ready().unwrap();
        compiled
            .scan(sc.redaction(), hay.as_bytes())
            .unwrap()
            .hits
            .into_iter()
            .map(|(n, c)| (n.to_owned(), c))
            .collect()
    }

    #[test]
    fn hits_are_totalled_per_hit_name() {
        let sc = Scrubber::builder()
            .pattern(RegexPattern::new("Digits", r"\d+"))
            .secret("abc")
            .secret("xyz")
            .build()
            .unwrap();
        assert_eq!(
            hits(&sc, "1 abc 22 xyz abc q"),
            vec![("Digits".to_owned(), 2), ("Secret".to_owned(), 3)]
        );
    }

    #[test]
    fn patterns_without_matches_have_no_hits() {
        let sc = Scrubber::builder()
            .pattern(RegexPattern::new("Digits", r"\d+"))
            .secret("abc")
            .build()
            .unwrap();
        assert!(hits(&sc, "nothing here").is_empty());
    }

    #[test]
    fn a_discarded_payload_is_dropped() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static DROPPED: AtomicBool = AtomicBool::new(false);
        struct Payload;
        impl Drop for Payload {
            fn drop(&mut self) {
                DROPPED.store(true, Ordering::SeqCst);
            }
        }
        discard(Box::new(Payload));
        assert!(DROPPED.load(Ordering::SeqCst));
    }

    #[test]
    fn a_payload_that_panics_on_drop_does_not_unwind() {
        struct Payload;
        impl Drop for Payload {
            fn drop(&mut self) {
                panic!("drop bug");
            }
        }
        discard(Box::new(Payload));
    }

    #[test]
    fn widening_moves_start_down_and_end_up() {
        let s = "a€b";
        let w = widen_to_chars(
            s,
            Span {
                start: 2,
                end: 3,
                replacement: "",
            },
        );
        assert_eq!((w.start, w.end), (1, 4));
    }
}
