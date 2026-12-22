//! Which channels this package writes, instead of the framework.

use laravel::config::logging::LogChannel;
use laravel::config::{Config, Env};

use crate::ScrubberConfig;

/// The channels taken away from the framework.
struct Taken(Vec<LogChannel>);

/// Take the selected log channels away from the framework, so that only
/// scrubbed lines are written.
///
/// Pass it to `with_config` in `src/app.rs`, after the last change to the log
/// channels. The application doesn't start without it.
///
/// # Panics
///
/// Panics when [`ScrubberServiceProvider`](crate::ScrubberServiceProvider)
/// isn't registered, since nothing would write the channels. That is while
/// the application is configured, before it logs anything.
pub fn take_channels(config: &mut Config, _: &Env) {
    let Some(settings) = config.get::<ScrubberConfig>().cloned() else {
        panic!(
            "`scrubber_laravel::take_channels` needs the `ScrubberServiceProvider`; add it in `with_providers`"
        );
    };
    let mut taken = taken(config);
    // A channel listed twice stays behind once, and `problem` finds it.
    config.logging.channels.retain(|channel| {
        let take = settings.scrubs(channel.destination.name())
            && taken
                .iter()
                .all(|other| other.destination != channel.destination);
        if take {
            taken.push(channel.clone());
        }
        !take
    });
    config.set(Taken(taken));
}

pub(crate) fn taken(config: &Config) -> Vec<LogChannel> {
    config
        .get::<Taken>()
        .map_or_else(Vec::new, |taken| taken.0.clone())
}

/// Why some selected channel would not be scrubbed, if that is so.
pub(crate) fn problem(config: &Config) -> Option<String> {
    let settings = config.section::<ScrubberConfig>();

    // The framework accepts any letter case, a selection doesn't.
    for name in &settings.channels {
        match name.parse::<LogChannel>() {
            Err(error) => return Some(format!("SCRUBBER_CHANNELS is invalid: {error}")),
            Ok(channel) if channel.destination.name() != name => {
                return Some(format!(
                    "SCRUBBER_CHANNELS names `{name}`; write `{}`",
                    channel.destination.name()
                ));
            }
            Ok(_) => {}
        }
    }

    if settings.enabled
        && !settings.channels.is_empty()
        && taken(config).is_empty()
        && !config
            .logging
            .channels
            .iter()
            .any(|c| settings.scrubs(c.destination.name()))
    {
        return Some("SCRUBBER_CHANNELS selects no active log channel".into());
    }

    config
        .logging
        .channels
        .iter()
        .map(|channel| channel.destination.name())
        .find(|name| settings.scrubs(name))
        .map(|name| {
            format!(
                "the framework still writes the `{name}` channel; list it once, and add \
                 `.with_config(scrubber_laravel::take_channels)` in `src/app.rs`, after the last \
                 change to the log channels"
            )
        })
}
