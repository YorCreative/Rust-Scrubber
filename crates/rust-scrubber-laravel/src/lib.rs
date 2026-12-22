#![doc = include_str!("../README.md")]

mod channels;
mod commands;
mod config;
mod layer;
mod line;
mod logger;
mod provider;
mod recipe;
mod writer;

pub use channels::take_channels;
pub use config::ScrubberConfig;
pub use provider::ScrubberServiceProvider;
pub use scrubber;

/// The error that stops the application from starting.
fn refuse(reason: impl std::fmt::Display) -> laravel::Error {
    laravel::abort_with(500, format!("the log channels can't be scrubbed: {reason}"))
}

/// Channels an application intends to route through a scrubbing writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelSelection<'a> {
    /// Include every channel, including channels added later.
    All,
    /// Include only the listed channel names. An empty list selects nothing.
    Only(&'a [&'a str]),
}

impl ChannelSelection<'_> {
    /// Check a single channel name using exact, case-sensitive matching.
    pub fn includes(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(names) => names.contains(&name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ChannelSelection;

    #[test]
    fn selection_is_exact() {
        let channels = ChannelSelection::Only(&["daily", "stderr"]);
        assert!(channels.includes("stderr"));
        assert!(!channels.includes("Daily"));
        assert!(!channels.includes("daily_backup"));
        assert!(!ChannelSelection::Only(&[]).includes("daily"));
        assert!(!ChannelSelection::Only(&["*"]).includes("daily"));
    }
}
