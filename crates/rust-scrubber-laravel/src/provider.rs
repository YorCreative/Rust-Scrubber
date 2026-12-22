use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use scrubber::secrets::SecretLoadError;
use scrubber::{RegexPattern, Scrubber, ScrubberBuilder};

use crate::logger::Logger;
use crate::recipe::Recipe;
use crate::refuse;

/// Scrubs the application's log channels, and puts the [`Scrubber`] in its
/// container.
///
/// Register it together with [`take_channels`](crate::take_channels).
#[must_use]
pub struct ScrubberServiceProvider {
    recipe: Recipe,
}

impl Default for ScrubberServiceProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ScrubberServiceProvider {
    /// A provider with the patterns that
    /// [`ScrubberConfig`](crate::ScrubberConfig) selects.
    pub fn new() -> Self {
        Self {
            recipe: Recipe::new(),
        }
    }

    /// Add a pattern of the application's own.
    ///
    /// It replaces the built-in pattern with the same name, if there is one.
    /// Give it a [sample](RegexPattern::testable), which `scrubber:validate`
    /// checks.
    pub fn pattern(mut self, pattern: RegexPattern) -> Self {
        self.recipe.patterns.push(pattern);
        self
    }

    /// Finish the scrubber yourself.
    ///
    /// `finish` gets a builder with everything configured so far. Add to it,
    /// such as a secret manager or an observer, and build it, or return a
    /// scrubber of your own. A secret manager loads when the application
    /// boots.
    pub fn build_with(
        mut self,
        finish: impl Fn(ScrubberBuilder, &Config) -> laravel::Result<Scrubber> + Send + Sync + 'static,
    ) -> Self {
        self.recipe.finish = Arc::new(finish);
        self
    }
}

impl ServiceProvider for ScrubberServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));

        let logger = Logger::new(app.config(), self.recipe.clone());
        logger.add_layers(app);
        app.instance_as(logger);
        app.singleton(
            |app| async move { app.resolve::<Logger>().await?.scrubber().map_err(refuse) },
        );
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let logger = app.resolve::<Logger>().await?;
        logger.check()?;

        let scrubber = app.resolve::<Scrubber>().await?;
        let loader = scrubber.clone();
        match laravel::task::spawn_blocking(move || loader.load_secrets()).await? {
            Ok(summary) => {
                logger.ensure_coverage(&scrubber).map_err(refuse)?;
                for warning in summary.warnings {
                    tracing::warn!("{warning}");
                }
                Ok(())
            }
            Err(SecretLoadError::NoManager) => Ok(()),
            Err(error) => Err(refuse(error)),
        }
    }
}
