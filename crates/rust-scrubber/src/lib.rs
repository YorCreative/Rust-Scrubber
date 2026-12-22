//! Scrub credentials and personal information from text, byte streams and logs.
//!
//! Start with [`Scrubber::builder`]. An empty builder has no detectors.
//! Use [`ScrubberBuilder::with_defaults`] for the built-in [`patterns`] or
//! [`ScrubberBuilder::only`] to choose specific detectors. Add known values
//! with [`ScrubberBuilder::secret`] or load them with [`EnvLoader`].
//!
//! ```
//! use scrubber::Scrubber;
//!
//! let scrubber = Scrubber::builder()
//!     .only(["EmailAddress"])
//!     .secret("example-token")
//!     .build()?;
//!
//! assert_eq!(
//!     scrubber.scrub("user=help@example.com key=example-token"),
//!     "user=**redacted** key=**redacted**",
//! );
//! # Ok::<(), scrubber::BuildError>(())
//! ```
//!
//! # Integrations
//!
//! The default build handles text and bytes. Enable `json` for structured
//! values, `tracing` for `ScrubMakeWriter` or `log` for `ScrubLogger`.
//! Wrap each log destination that should receive scrubbed output.
//!
//! Enable `secrets` for custom providers or select `gitlab`, `vault`,
//! `azure` or `gcp`. Call `load_secrets()` before using a configured
//! manager. Use strict mode when a failed refresh must stop all output
//! except the redaction marker.
//!
//! See the [project guide](https://github.com/YorCreative/Rust-Scrubber)
//! for integration examples, provider settings and the command-line filter.

mod ansi;
mod env_loader;
#[cfg(feature = "json")]
mod json;
mod literal;
#[cfg(feature = "log")]
mod log_wrapper;
mod pattern;
pub mod patterns;
mod report;
mod scrubber;
#[cfg(feature = "secrets")]
pub mod secrets;
mod spans;
#[cfg(feature = "tracing")]
mod tracing_writer;
mod validate;
pub use ansi::strip_ansi;
#[doc(hidden)]
pub use ansi::{__strip_formatted_ansi, split_terminator as __split_terminator};
pub use env_loader::EnvLoader;
#[cfg(feature = "log")]
pub use log_wrapper::ScrubLogger;
#[doc(hidden)]
pub use pattern::{__has_key_material, __pgp_line};
pub use pattern::{Guard, RegexPattern};
pub use report::{Context, FailureReport, Hit, Stats, StatsSnapshot, TestResult};
pub use scrubber::{BuildError, Scrubber, ScrubberBuilder};
#[cfg(feature = "tracing")]
pub use tracing_writer::{ScrubMakeWriter, ScrubWriter};
pub use validate::{Status, ValidationRow, all_passed};

/// The version of this build of the library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
