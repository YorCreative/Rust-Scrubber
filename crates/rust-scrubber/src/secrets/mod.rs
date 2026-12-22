//! Secrets loaded from providers: the manager, diagnostics and value
//! extraction.
//!
//! Requires the `secrets` feature.
//!
//! # Logging the HTTP client
//!
//! The providers make their requests with ureq, which logs every request and
//! response byte for byte at `TRACE`: tokens, client secrets and secret
//! values included. Each record is a row of hex and ASCII, which no literal
//! or pattern can match, so it cannot be scrubbed. The crate's own
//! `ScrubLogger` and `ScrubMakeWriter` drop those records. Any other log
//! route must keep `ureq*` targets below `TRACE`; so must a `tracing-log`
//! bridge that is not wrapped in `ScrubLogger`, since bridged records reach
//! `ScrubMakeWriter` with the target `log`.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(feature = "azure")]
mod azure;
mod diag;
mod extract;
#[cfg(feature = "gcp")]
mod gcp;
#[cfg(feature = "gitlab")]
mod gitlab;
#[cfg(any(
    feature = "gitlab",
    feature = "vault",
    feature = "azure",
    feature = "gcp"
))]
mod http;
mod listed;
mod manager;
#[cfg(feature = "vault")]
mod vault;

#[cfg(feature = "azure")]
pub use azure::{Azure, AzureConfig};
pub use diag::{
    Action, DepthKind, ProviderFailure, clean, safe_name, subject_directory, subject_entry,
    subject_entry_of_directory, subject_row, subject_secret,
};
pub use extract::{NamedSecret, Warn, extract_value, flatten_value, is_scrubbable};
#[cfg(feature = "gcp")]
pub use gcp::{Gcp, GcpConfig};
#[cfg(feature = "gitlab")]
pub use gitlab::{GitLab, GitLabConfig};
pub use manager::{
    LoadContext, LoadPolicy, LoadSummary, ProviderSession, SecretLoadError, SecretManager,
    SecretProvider,
};
#[cfg(feature = "vault")]
pub use vault::{Vault, VaultConfig};
