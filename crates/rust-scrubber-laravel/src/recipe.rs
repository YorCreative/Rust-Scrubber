//! What the application's scrubber is built from.

use std::sync::Arc;

use laravel::config::{Config, Env};
use scrubber::patterns::NAMES;
use scrubber::{EnvLoader, RegexPattern, Scrubber, ScrubberBuilder};

use crate::ScrubberConfig;

type Finish = dyn Fn(ScrubberBuilder, &Config) -> laravel::Result<Scrubber> + Send + Sync;

#[derive(Clone)]
pub(crate) struct Recipe {
    pub(crate) patterns: Vec<RegexPattern>,
    pub(crate) finish: Arc<Finish>,
}

impl Recipe {
    pub(crate) fn new() -> Self {
        Self {
            patterns: Vec::new(),
            finish: Arc::new(|builder, _| Ok(builder.build()?)),
        }
    }

    /// Build the scrubber, or say why it can't be built.
    pub(crate) fn build(&self, config: &Config) -> Result<Scrubber, String> {
        let settings = config.section::<ScrubberConfig>();
        let is_custom = |name: &str| self.patterns.iter().any(|pattern| pattern.name() == name);

        // The library ignores an unknown exclusion. Here it's a typo that
        // would go unnoticed.
        if let Some(name) = settings
            .exclude
            .iter()
            .find(|name| !is_custom(name) && !NAMES.contains(&name.as_str()))
        {
            return Err(format!(
                "SCRUBBER_EXCLUDE names `{name}`, which isn't a pattern"
            ));
        }

        let selected = if settings.patterns.is_empty() {
            NAMES.to_vec()
        } else {
            settings.patterns.iter().map(String::as_str).collect()
        };
        let mut builder =
            Scrubber::builder().only(selected.into_iter().filter(|name| !is_custom(name)));
        for pattern in &self.patterns {
            builder = builder.pattern(pattern.clone());
        }
        for name in &settings.exclude {
            builder = builder.exclude(name);
        }
        if let Some(marker) = &settings.redaction {
            builder = builder.redaction(marker);
        }
        if settings.env_values {
            let loader = EnvLoader {
                min_length: 8,
                ..EnvLoader::default()
            };
            builder = builder.env_values(&loader, variables());
        }

        (self.finish)(builder, config).map_err(|error| format!("{error:#}"))
    }
}

/// The process's variables as the framework reads them: a value has no quotes
/// around it, and one such as `null` is no value. A value that could be an
/// ordinary word is left out, since it would disappear from every line.
fn variables() -> Vec<(String, String)> {
    let process: Vec<(String, String)> = EnvLoader::process_vars().collect();
    let env: Env = process.iter().cloned().collect();
    let is_word =
        |value: &str| value.len() < 16 && value.bytes().all(|byte| byte.is_ascii_alphabetic());

    process
        .into_iter()
        .filter_map(|(key, _)| env.get::<String>(&key).map(|value| (key, value)))
        .filter(|(_, value)| !is_word(value))
        .collect()
}
