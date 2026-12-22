//! The application's logger: its scrubbed channels, and the proof at boot that
//! nothing else writes them.

use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use laravel::config::Config;
use laravel::config::app::Environment;
use laravel::config::logging::LogChannel;
use laravel::container::Registrar;
use scrubber::Scrubber;
use tracing::level_filters::LevelFilter;
use tracing::subscriber::NoSubscriber;
use tracing::{Event, Metadata, Subscriber, dispatcher};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::recipe::Recipe;
use crate::writer::Writer;
use crate::{ScrubberConfig, channels, layer, refuse};

/// The container owns it, so the writers flush when the application ends.
pub(crate) struct Logger {
    config: Config,
    recipe: Recipe,
    scrubber: OnceLock<Result<Scrubber, String>>,
    problem: Option<String>,
    channels: Vec<(LogChannel, Writer)>,
    /// What keeps the open channels writing, or why one didn't open.
    guards: Mutex<Result<Vec<WorkerGuard>, String>>,
}

impl Logger {
    pub(crate) fn new(config: &Config, recipe: Recipe) -> Arc<Self> {
        Arc::new(Self {
            config: config.clone(),
            recipe,
            scrubber: OnceLock::new(),
            problem: channels::problem(config),
            channels: channels::taken(config)
                .into_iter()
                .map(|channel| (channel, Writer::default()))
                .collect(),
            guards: Mutex::new(Ok(Vec::new())),
        })
    }

    /// Check before opening writers and again after a provider load.
    pub(crate) fn ensure_coverage(&self, scrubber: &Scrubber) -> Result<(), String> {
        if self.config.section::<ScrubberConfig>().enabled && scrubber.is_empty() {
            return Err("no patterns or secrets selected".into());
        }
        Ok(())
    }

    /// The application's scrubber. The first call builds it.
    pub(crate) fn scrubber(&self) -> Result<Scrubber, String> {
        self.scrubber
            .get_or_init(|| {
                let scrubber = self.recipe.build(&self.config)?;
                self.ensure_coverage(&scrubber)?;
                Ok(scrubber)
            })
            .clone()
    }

    pub(crate) fn add_layers(self: &Arc<Self>, app: &mut Registrar) {
        if self.problem.is_some() {
            app.logging().layer(Silence);
            return;
        }
        app.logging()
            .layer(Installed(Arc::downgrade(self)).with_filter(LevelFilter::OFF));
        for (channel, writer) in &self.channels {
            app.logging().layer(layer::channel(
                channel,
                &self.config.logging,
                writer.clone(),
            ));
        }
    }

    fn open(&self) -> Result<Vec<WorkerGuard>, String> {
        let scrubber = self.scrubber()?;
        self.channels
            .iter()
            .map(|(channel, writer)| {
                writer.open(channel.destination, &self.config, scrubber.clone())
            })
            .collect()
    }

    /// Refuse to start unless every selected channel is written here.
    pub(crate) fn check(self: &Arc<Self>) -> laravel::Result<()> {
        if let Some(problem) = &self.problem {
            return Err(refuse(problem));
        }
        if !self.config.section::<ScrubberConfig>().enabled {
            return Ok(());
        }
        let installed = dispatcher::get_default(|current| {
            current
                .downcast_ref::<Installed>()
                .is_some_and(|installed| installed.0.as_ptr() == Arc::as_ptr(self))
        });
        if installed {
            let guards = self.guards.lock().unwrap_or_else(PoisonError::into_inner);
            return guards.as_ref().map(|_| ()).map_err(refuse);
        }
        // A test's application has no logger, unless the test installs one.
        let silent = dispatcher::get_default(|current| current.is::<NoSubscriber>());
        if silent && self.config.app.env == Environment::Testing {
            return Ok(());
        }
        Err(refuse(
            "the application's logger isn't installed; start the application with `run`, and \
             install no `tracing` subscriber of your own",
        ))
    }
}

/// Marks the logger as this application's, and opens its channels right before
/// it's installed. By then `.env` is in the process's environment.
struct Installed(Weak<Logger>);

impl<S: Subscriber> Layer<S> for Installed {
    fn on_layer(&mut self, _: &mut S) {
        if let Some(logger) = self.0.upgrade() {
            let opened = logger.open();
            *logger.guards.lock().unwrap_or_else(PoisonError::into_inner) = opened;
        }
    }
}

/// Keeps every channel quiet, the framework's too, until [`Logger::check`]
/// refuses to start: a line before that could hold a secret.
struct Silence;

impl<S: Subscriber> Layer<S> for Silence {
    fn enabled(&self, _: &Metadata<'_>, _: Context<'_, S>) -> bool {
        false
    }

    fn event_enabled(&self, _: &Event<'_>, _: Context<'_, S>) -> bool {
        false
    }
}
