//! Where the channels' scrubbed lines go.

use std::io::{self, Write as _, stderr, stdout};
use std::sync::{Arc, OnceLock};

use laravel::config::Config;
use laravel::config::logging::Destination;
use scrubber::{ScrubMakeWriter, Scrubber};
use tracing::Metadata;
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::fmt::MakeWriter as _;

/// A channel's writer. It drops its lines until it's opened.
#[derive(Clone, Default)]
pub(crate) struct Writer(Arc<OnceLock<ScrubMakeWriter<NonBlocking>>>);

impl Writer {
    /// Start writing to `destination`, until the guard is dropped.
    pub(crate) fn open(
        &self,
        destination: Destination,
        config: &Config,
        scrubber: Scrubber,
    ) -> Result<WorkerGuard, String> {
        let (lines, guard) = match destination {
            Destination::Stderr => tracing_appender::non_blocking(stderr()),
            Destination::Stdout => tracing_appender::non_blocking(stdout()),
            Destination::Daily => tracing_appender::non_blocking(daily_files(config)?),
            Destination::LaravelCloudSocket => {
                return Err(format!(
                    "only the framework can write the `{0}` channel; log to `stderr` instead, or \
                     leave `{0}` out of SCRUBBER_CHANNELS",
                    destination.name()
                ));
            }
        };
        let _ = self.0.set(ScrubMakeWriter::new(lines, scrubber));
        Ok(guard)
    }

    /// Scrub and write one event's line.
    pub(crate) fn write(&self, metadata: &Metadata<'_>, line: &str) -> io::Result<()> {
        match self.0.get() {
            Some(writer) => writer.make_writer_for(metadata).write_all(line.as_bytes()),
            None => Ok(()),
        }
    }
}

/// The same files, rotation and retention as the framework's `daily` channel.
fn daily_files(config: &Config) -> Result<RollingFileAppender, String> {
    let path = config.app.base_path.join(&config.logging.path);
    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("laravel")
        .filename_suffix("log")
        .max_log_files(config.logging.days)
        .build(&path)
        .map_err(|error| {
            format!(
                "log files can't be written in `{}`: {error}",
                path.display()
            )
        })
}
