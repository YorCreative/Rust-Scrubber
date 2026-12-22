use laravel::config::Section;

use crate::ChannelSelection;

/// The settings of this package. Each field names the variable it reads; the
/// [table above](crate#configuration) has the defaults.
#[derive(Debug, Clone, Section)]
pub struct ScrubberConfig {
    /// Whether log channels are scrubbed.
    #[env("SCRUBBER_ENABLED", default = true)]
    pub enabled: bool,
    /// The channels to scrub. Empty means every channel.
    #[env("SCRUBBER_CHANNELS", separator = ",")]
    pub channels: Vec<String>,
    /// The built-in patterns to use. Empty means every one.
    #[env("SCRUBBER_PATTERNS", separator = ",")]
    pub patterns: Vec<String>,
    /// The patterns to leave out, built-in or custom.
    #[env("SCRUBBER_EXCLUDE", separator = ",")]
    pub exclude: Vec<String>,
    /// The marker that replaces a match, or `None` for the library's.
    #[env("SCRUBBER_REDACTION")]
    pub redaction: Option<String>,
    /// Whether to scrub the values of the environment variables that
    /// [`EnvLoader`](scrubber::EnvLoader) selects by their names.
    #[env("SCRUBBER_ENV_VALUES", default = true)]
    pub env_values: bool,
}

impl ScrubberConfig {
    /// Whether the channel named `channel` is to be scrubbed.
    #[must_use]
    pub fn scrubs(&self, channel: &str) -> bool {
        let names: Vec<&str> = self.channels.iter().map(String::as_str).collect();
        let selection = if names.is_empty() {
            ChannelSelection::All
        } else {
            ChannelSelection::Only(&names)
        };
        self.enabled && selection.includes(channel)
    }
}
