//! The secret manager: runs providers in order, applies the failure policy
//! and strict-mode backoff, strips trailing newlines, checks `min_length`,
//! holds warnings until the loaded set is served, and swaps the
//! result into a running [`Scrubber`].

use std::cell::Cell;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::diag::{Action, ProviderFailure, subject_secret};
use super::extract::{NamedSecret, is_scrubbable};
use crate::scrubber::{Scrubber, Snap, discard};

/// The key that selects every secret a provider has.
const WILDCARD: &str = "*";
/// The category of a load that ran past [`LoadPolicy::deadline`].
const DEADLINE_EXCEEDED: &str = "load deadline exceeded";
/// The `Failed` reason and diagnostic of a load that panicked.
const PANICKED: &str = "loader panicked";

/// How a [`SecretManager`] loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPolicy {
    /// `true` (the default): a failure is a warning and the rest still
    /// loads. `false` (strict mode): the first failure fails the whole load.
    ///
    /// In continue mode a reload swaps in what it loaded, even when a
    /// provider failed (an HTTP error, failed authentication, or the
    /// deadline): the failed provider's secrets from the last load are not
    /// kept. Until the next good reload, those values are caught only by the
    /// scrubber's patterns, such as the built-in ones, and its other secrets.
    /// Use strict mode if a failed reload must not drop them; it fails closed
    /// instead.
    pub continue_on_failure: bool,
    /// In strict mode, how long after a failed load further loads are
    /// refused without calling any provider, in whole seconds. `0` never
    /// refuses. Defaults to `30`.
    pub retry_after_secs: u64,
    /// Values with fewer characters than this are not loaded. `0` (the
    /// default) loads every value that is not blank. A value is measured,
    /// and matched, without the `\r` and `\n` at its end.
    pub min_length: usize,
    /// The longest a whole load may take. Checked before each provider, each
    /// key and each request; a load past it stops with
    /// `load deadline exceeded`. Defaults to 300 seconds.
    ///
    /// A request already in flight is not cut short: it keeps its own
    /// timeout (30 seconds for the built-in providers). A load can therefore
    /// run past the deadline by up to one request timeout.
    pub deadline: Duration,
}

impl Default for LoadPolicy {
    fn default() -> Self {
        Self {
            continue_on_failure: true,
            retry_after_secs: 30,
            min_length: 0,
            deadline: Duration::from_secs(300),
        }
    }
}

/// A source of secrets, such as a secrets manager service.
pub trait SecretProvider: Send + Sync {
    /// The provider's key in diagnostics, such as `vault`.
    fn key(&self) -> &str;

    /// The configured keys. A `*` anywhere selects
    /// [`ProviderSession::load_all`]; otherwise each key is loaded in order
    /// with [`ProviderSession::load_key`].
    fn keys(&self) -> &[String];

    /// Open a session for one load, authenticating once. An error is one
    /// provider-level failure, and none of the provider's keys are loaded.
    fn begin(
        &self,
        cx: &mut LoadContext<'_>,
    ) -> Result<Box<dyn ProviderSession + '_>, ProviderFailure>;
}

/// One load's worth of access to a provider.
///
/// A failure the session can go on from (one bad row, one unreadable secret)
/// goes to [`LoadContext::warn`]; when that returns `Err`, return it. An
/// `Err` returned from these methods fails the whole call: for `load_all`,
/// the provider; for `load_key`, that key.
pub trait ProviderSession {
    /// Every secret the provider has.
    fn load_all(&mut self, cx: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure>;

    /// The secrets of one configured key.
    fn load_key(
        &mut self,
        key: &str,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ProviderFailure>;
}

/// The state of one load, passed to providers.
pub struct LoadContext<'a> {
    policy: &'a LoadPolicy,
    /// `None` when the deadline is too far away to represent.
    deadline: Option<Instant>,
    /// Set once a deadline check has failed.
    deadline_passed: Cell<bool>,
    /// Continue-mode warnings, held until the loaded set is served.
    warnings: Vec<String>,
    /// Set by the first strict-mode warning.
    strict_failed: bool,
    /// That warning, in case its provider drops the error.
    strict_failure: Option<ProviderFailure>,
}

impl fmt::Debug for LoadContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadContext")
            .field("policy", self.policy)
            .field("warnings", &self.warnings.len())
            .field("strict_failed", &self.strict_failed)
            .finish()
    }
}

impl<'a> LoadContext<'a> {
    pub(crate) fn new(policy: &'a LoadPolicy) -> Self {
        Self {
            policy,
            deadline: Instant::now().checked_add(policy.deadline),
            deadline_passed: Cell::new(false),
            warnings: Vec::new(),
            strict_failed: false,
            strict_failure: None,
        }
    }

    /// Report a failure the caller can go on from.
    ///
    /// In continue mode the diagnostic is held, and returned (scrubbed with
    /// the loaded secrets) in [`LoadSummary::warnings`]; this returns `Ok`.
    /// In strict mode the load has failed: this returns the failure, which
    /// the caller must return at once. Dropping it does not save the load.
    ///
    /// The failure is kept as given: set its provider before warning.
    #[must_use = "in strict mode the failure must be returned"]
    pub fn warn(&mut self, f: ProviderFailure) -> Result<(), ProviderFailure> {
        if self.policy.continue_on_failure {
            self.warnings.push(f.to_string());
            Ok(())
        } else {
            self.strict_failed = true;
            if self.strict_failure.is_none() {
                self.strict_failure = Some(f.clone());
            }
            Err(f)
        }
    }

    /// Fail with `load deadline exceeded` once the load's deadline has
    /// passed. Call it before each request, and return its error rather than
    /// warn it: the manager reports the deadline once, for the provider, and
    /// stops the load.
    pub fn check_deadline(&self) -> Result<(), ProviderFailure> {
        match self.deadline {
            Some(deadline) if Instant::now() >= deadline => {
                self.deadline_passed.set(true);
                Err(ProviderFailure::new(DEADLINE_EXCEEDED, Action::Load))
            }
            _ => Ok(()),
        }
    }

    /// The policy of this load.
    pub fn policy(&self) -> &LoadPolicy {
        self.policy
    }

    /// The held continue-mode warnings.
    #[cfg(test)]
    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Take the stored strict-mode failure, if one was warned.
    fn take_strict_failure(&mut self) -> Option<ProviderFailure> {
        if self.strict_failed {
            self.strict_failure.take()
        } else {
            None
        }
    }
}

/// What a load put in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadSummary {
    /// The loaded secrets' names in load order, made unique with `#N`
    /// suffixes. Values that are blank or shorter than
    /// [`LoadPolicy::min_length`] are left out.
    pub names: Vec<String>,
    /// Continue-mode diagnostics, in order, scrubbed with the loaded set.
    /// Log them: they hold names and categories, never values.
    pub warnings: Vec<String>,
}

/// Why [`Scrubber::load_secrets`] loaded nothing. `Display` is the diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretLoadError {
    /// Another load of this scrubber is running.
    AlreadyLoading,
    /// Strict mode: an earlier load failed less than
    /// [`LoadPolicy::retry_after_secs`] ago. No provider was called.
    Backoff(String),
    /// The load failed; the scrubber now fails closed until a load succeeds.
    Failed(String),
    /// The scrubber was built without a [`SecretManager`].
    NoManager,
}

impl fmt::Display for SecretLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretLoadError::AlreadyLoading => f.write_str("Scrubber: secrets are already loading"),
            SecretLoadError::Backoff(message) | SecretLoadError::Failed(message) => {
                f.write_str(message)
            }
            SecretLoadError::NoManager => f.write_str("Scrubber: no secret manager is configured"),
        }
    }
}

impl std::error::Error for SecretLoadError {}

/// A failed load, remembered for the strict-mode backoff. Holds the
/// diagnostic only, never a value.
struct Backoff {
    at: Instant,
    diagnostic: String,
}

/// Loads secrets from providers into a [`Scrubber`]; see
/// [`ScrubberBuilder::secret_manager`](crate::ScrubberBuilder::secret_manager)
/// and [`Scrubber::load_secrets`].
pub struct SecretManager {
    policy: LoadPolicy,
    providers: Vec<Box<dyn SecretProvider>>,
    /// Set while a load runs.
    loading: AtomicBool,
    /// The last failed load, until a load succeeds.
    backoff: Mutex<Option<Backoff>>,
}

impl fmt::Debug for SecretManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<String> = self
            .providers
            .iter()
            .map(|p| super::diag::safe_name(p.key()))
            .collect();
        f.debug_struct("SecretManager")
            .field("policy", &self.policy)
            .field("providers", &keys)
            .finish()
    }
}

/// Clears the loading flag when the load ends, even by a panic.
struct LoadingGuard<'a>(&'a AtomicBool);

impl Drop for LoadingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Which call a failure came from, which decides how it is completed.
#[derive(Clone, Copy)]
enum Scope<'a> {
    /// `begin` or `load_all`: only the provider is filled in.
    Provider,
    /// `load_key`: a failure without a subject becomes
    /// `failed to retrieve secret '{key}'`.
    Key(&'a str),
}

/// Whether the load goes on after a step.
enum Flow {
    Next,
    Stop,
}

impl SecretManager {
    /// Create an empty manager that applies this policy to every load.
    pub fn new(policy: LoadPolicy) -> Self {
        Self {
            policy,
            providers: Vec::new(),
            loading: AtomicBool::new(false),
            backoff: Mutex::new(None),
        }
    }

    /// Add a provider. Providers load in the order they are added.
    #[must_use]
    pub fn provider(mut self, provider: impl SecretProvider + 'static) -> Self {
        self.providers.push(Box::new(provider));
        self
    }

    /// Run one load into `sc`; see [`Scrubber::load_secrets`].
    pub(crate) fn load(&self, sc: &Scrubber) -> Result<LoadSummary, SecretLoadError> {
        if self
            .loading
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(SecretLoadError::AlreadyLoading);
        }
        let _guard = LoadingGuard(&self.loading);

        if !self.policy.continue_on_failure {
            if let Some(message) = self.backoff_message() {
                return Err(SecretLoadError::Backoff(message));
            }
        }

        sc.begin_loading();
        match catch_unwind(AssertUnwindSafe(|| self.load_into(sc))) {
            Ok(result) => result,
            Err(payload) => {
                discard(payload);
                Err(self.failed(sc, PANICKED.to_owned()))
            }
        }
    }

    /// The backoff diagnostic, if an earlier failure is still too recent.
    fn backoff_message(&self) -> Option<String> {
        let retry_after = self.policy.retry_after_secs;
        if retry_after == 0 {
            return None;
        }
        let backoff = self.backoff.lock().unwrap_or_else(|e| e.into_inner());
        let last = backoff.as_ref()?;
        let elapsed = last.at.elapsed().as_secs();
        if elapsed >= retry_after {
            return None;
        }
        let reason = last
            .diagnostic
            .strip_prefix("Scrubber: ")
            .unwrap_or(&last.diagnostic);
        Some(format!(
            "Scrubber: secrets failed to load {elapsed}s ago ({reason}); the provider is retried after {retry_after}s"
        ))
    }

    fn set_backoff(&self, value: Option<Backoff>) {
        let old = {
            let mut backoff = self.backoff.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *backoff, value)
        };
        drop(old);
    }

    /// Fail closed with `diagnostic`, and start the backoff.
    fn failed(&self, sc: &Scrubber, diagnostic: String) -> SecretLoadError {
        sc.fail(diagnostic.clone());
        self.set_backoff(Some(Backoff {
            at: Instant::now(),
            diagnostic: diagnostic.clone(),
        }));
        SecretLoadError::Failed(diagnostic)
    }

    fn load_into(&self, sc: &Scrubber) -> Result<LoadSummary, SecretLoadError> {
        let mut cx = LoadContext::new(&self.policy);
        let loaded = match self.collect(&mut cx) {
            Ok(loaded) => loaded,
            // Held warnings go with `cx`.
            Err(diagnostic) => return Err(self.failed(sc, diagnostic.to_string())),
        };
        if let Some(f) = cx.take_strict_failure() {
            return Err(self.failed(sc, f.to_string()));
        }
        if let Err(f) = sc.swap_in(loaded) {
            return Err(self.failed(sc, f.to_string()));
        }
        self.set_backoff(None);

        // Scrub the held warnings with the set just served.
        let warnings = std::mem::take(&mut cx.warnings);
        match sc.snapshot() {
            Snap::Ready(compiled) => Ok(LoadSummary {
                names: compiled.loaded_names().to_vec(),
                warnings: warnings
                    .iter()
                    .map(|w| sc.scrub_quietly(&compiled, w))
                    .collect(),
            }),
            // Only a load sets the state, and this one holds the guard.
            Snap::Loading | Snap::Failed(_) => Ok(LoadSummary {
                names: Vec::new(),
                warnings: warnings.iter().map(|_| sc.redaction().to_owned()).collect(),
            }),
        }
    }

    /// Run every provider in order. `Err` is the diagnostic of a failed
    /// strict-mode load.
    fn collect(&self, cx: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        let mut loaded = Vec::new();
        for provider in &self.providers {
            let flow = self.run_provider(provider.as_ref(), cx, &mut loaded)?;
            if let Flow::Stop = flow {
                break;
            }
        }
        Ok(loaded)
    }

    fn run_provider(
        &self,
        provider: &dyn SecretProvider,
        cx: &mut LoadContext<'_>,
        loaded: &mut Vec<NamedSecret>,
    ) -> Result<Flow, ProviderFailure> {
        let key = provider.key();
        if cx.check_deadline().is_err() {
            return self.deadline_passed(cx, key);
        }
        let mut session = match provider.begin(cx) {
            Ok(session) => session,
            // Without a session, none of this provider's keys load.
            Err(f) => return self.settle(cx, key, Scope::Provider, Err(f), loaded),
        };
        if let Flow::Stop = self.settle(cx, key, Scope::Provider, Ok(Vec::new()), loaded)? {
            return Ok(Flow::Stop);
        }

        let keys = provider.keys();
        if keys.iter().any(|k| k == WILDCARD) {
            if cx.check_deadline().is_err() {
                return self.deadline_passed(cx, key);
            }
            let result = session.load_all(cx);
            return self.settle(cx, key, Scope::Provider, result, loaded);
        }
        for k in keys {
            if cx.check_deadline().is_err() {
                return self.deadline_passed(cx, key);
            }
            let result = session.load_key(k, cx);
            if let Flow::Stop = self.settle(cx, key, Scope::Key(k), result, loaded)? {
                return Ok(Flow::Stop);
            }
        }
        Ok(Flow::Next)
    }

    /// Take one provider call's result: keep its scrubbable secrets, or
    /// complete and report its failure. `Err` fails a strict-mode load.
    fn settle(
        &self,
        cx: &mut LoadContext<'_>,
        provider: &str,
        scope: Scope<'_>,
        result: Result<Vec<NamedSecret>, ProviderFailure>,
        loaded: &mut Vec<NamedSecret>,
    ) -> Result<Flow, ProviderFailure> {
        // The first strict-mode warning fails the load, whatever the call
        // returned after it: a later error, the deadline, or secrets.
        if let Some(f) = cx.take_strict_failure() {
            return Err(complete(f, provider, scope));
        }
        match result {
            Ok(secrets) => {
                let min_length = self.policy.min_length;
                loaded.extend(
                    secrets
                        .into_iter()
                        .map(without_trailing_newlines)
                        .filter(|s| is_scrubbable(&s.value, min_length)),
                );
                Ok(Flow::Next)
            }
            // The cause is the deadline, whatever the provider made of it.
            Err(_) if cx.deadline_passed.get() => self.deadline_passed(cx, provider),
            Err(f) => {
                cx.warn(complete(f, provider, scope))?;
                Ok(Flow::Next)
            }
        }
    }

    /// The deadline has passed: report it once, for the whole provider, and
    /// stop the load.
    fn deadline_passed(
        &self,
        cx: &mut LoadContext<'_>,
        provider: &str,
    ) -> Result<Flow, ProviderFailure> {
        cx.deadline_passed.set(true);
        cx.warn(ProviderFailure::new(DEADLINE_EXCEEDED, Action::Load).provider(provider))?;
        Ok(Flow::Stop)
    }
}

/// Complete a failure from a provider call: fill in
/// a missing provider; a key's failure without a subject also becomes
/// `retrieve secret '{key}'`. A failure with its own subject keeps it and
/// its action.
fn complete(f: ProviderFailure, provider: &str, scope: Scope<'_>) -> ProviderFailure {
    let f = if f.provider_key().is_none() {
        f.provider(provider)
    } else {
        f
    };
    match scope {
        Scope::Key(key) if f.subject_text().is_none() => {
            f.subject(subject_secret(key)).action(Action::Retrieve)
        }
        Scope::Key(_) | Scope::Provider => f,
    }
}

/// `secret` without the `\r` and `\n` at the end of its value. A value
/// written with `echo` or read from a file often ends in a newline that the
/// application strips before using it; a log line holding the value with
/// its newline holds it without too, so the shorter form redacts both.
fn without_trailing_newlines(mut secret: NamedSecret) -> NamedSecret {
    let value = &mut secret.value;
    let keep = value.len()
        - value
            .iter()
            .rev()
            .take_while(|b| matches!(b, b'\r' | b'\n'))
            .count();
    // Zero what is cut before dropping it from the length.
    value[keep..].fill(0);
    value.truncate(keep);
    secret
}

/// [`complete`] for one secret's read in a provider's own flow.
pub(crate) fn complete_read(f: ProviderFailure, provider: &str, name: &str) -> ProviderFailure {
    complete(f, provider, Scope::Key(name))
}
