//! The provider in an application under test, through its public API.

use laravel::container::Inject;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use scrubber::secrets::{
    Action, LoadContext, LoadPolicy, NamedSecret, ProviderFailure, ProviderSession, SecretManager,
    SecretProvider,
};
use scrubber::{RegexPattern, Scrubber};
use scrubber_laravel::{ScrubberServiceProvider, take_channels};

fn configure(provider: ScrubberServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_config(take_channels)
}

fn with_pattern(pattern: RegexPattern) -> Application {
    configure(ScrubberServiceProvider::new().pattern(pattern)).create()
}

fn in_environment(environment: &str) -> Application {
    configure(ScrubberServiceProvider::new())
        .with_env("APP_ENV", environment)
        .create()
}

fn order_number() -> RegexPattern {
    RegexPattern::new("OrderNumber", r"\border-\d{6}\b")
}

/// A secrets service that has one secret, or is down.
struct Service {
    keys: Vec<String>,
    up: bool,
}

impl Service {
    fn manager(up: bool) -> SecretManager {
        let keys = vec!["*".to_owned()];
        let policy = LoadPolicy {
            continue_on_failure: false,
            ..LoadPolicy::default()
        };
        SecretManager::new(policy).provider(Service { keys, up })
    }
}

impl SecretProvider for Service {
    fn key(&self) -> &str {
        "fake"
    }

    fn keys(&self) -> &[String] {
        &self.keys
    }

    fn begin(
        &self,
        _: &mut LoadContext<'_>,
    ) -> Result<Box<dyn ProviderSession + '_>, ProviderFailure> {
        if self.up {
            Ok(Box::new(Session))
        } else {
            Err(ProviderFailure::new("HTTP 503", Action::Load))
        }
    }
}

struct Session;

impl ProviderSession for Session {
    fn load_all(&mut self, _: &mut LoadContext<'_>) -> Result<Vec<NamedSecret>, ProviderFailure> {
        Ok(vec![NamedSecret {
            name: "db".to_owned(),
            value: b"plain-words-only".to_vec().into(),
        }])
    }

    fn load_key(
        &mut self,
        _: &str,
        cx: &mut LoadContext<'_>,
    ) -> Result<Vec<NamedSecret>, ProviderFailure> {
        self.load_all(cx)
    }
}

#[laravel::test]
async fn handlers_get_the_configured_scrubber() {
    let app = configure(ScrubberServiceProvider::new().pattern(order_number()))
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/scrubbed", async |scrubber: Inject<Scrubber>| {
                    scrubber.scrub("order-123456 for help@example.com")
                });
            });
        })
        .create();

    let response = app.get("/api/scrubbed").await;

    response
        .assert_ok()
        .assert_see("**redacted** for **redacted**");
}

#[laravel::test]
async fn a_custom_pattern_replaces_the_built_in_one_with_its_name() {
    let email = RegexPattern::new("EmailAddress", r"\b\w+@intranet\b").replacement("[staff]");
    let app = with_pattern(email);

    let scrubber = app.resolve::<Scrubber>().await;

    assert_eq!(
        scrubber.scrub("jo@intranet help@example.com"),
        "[staff] help@example.com"
    );
}

#[laravel::test]
async fn a_custom_pattern_that_matches_its_sample_passes_validation() {
    let app = with_pattern(order_number().testable("order-123456"));

    let result = app.command("scrubber:validate").await;

    result
        .assert_successful()
        .assert_output_contains("OrderNumber");
}

#[laravel::test]
async fn a_custom_pattern_that_misses_its_sample_fails_validation() {
    let app = with_pattern(order_number().testable("order-12"));

    let result = app.command("scrubber:validate").await;

    result.assert_exit_code(1).assert_output_missing("order-12");
}

#[laravel::test]
async fn a_secret_managers_secrets_are_loaded_at_boot() {
    let provider = ScrubberServiceProvider::new()
        .build_with(|builder, _| Ok(builder.secret_manager(Service::manager(true)).build()?));
    let app = configure(provider).create();

    let scrubber = app.resolve::<Scrubber>().await;

    assert_eq!(
        scrubber.scrub("uses plain-words-only here"),
        "uses **redacted** here"
    );
}

#[laravel::test]
async fn a_strict_secret_manager_that_fails_stops_the_application() {
    let provider = ScrubberServiceProvider::new()
        .build_with(|builder, _| Ok(builder.secret_manager(Service::manager(false)).build()?));
    let app = configure(provider).create();

    let error = app
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("HTTP 503"), "{error}");
}

#[laravel::test]
async fn an_application_under_test_boots_without_a_logger() {
    let app = in_environment("testing");

    let booted = app.boot().await;

    assert!(booted.is_ok(), "{booted:?}");
}

#[laravel::test]
async fn an_application_in_production_does_not_boot_without_a_logger() {
    let app = in_environment("production");

    let booted = app.boot().await;

    let error = booted.expect_err("booting should fail").to_string();
    assert!(error.contains("logger isn't installed"), "{error}");
}

#[laravel::test]
async fn provider_only_coverage_is_checked_after_the_load() {
    let provider = ScrubberServiceProvider::new().build_with(|_, _| {
        Ok(Scrubber::builder()
            .secret_manager(Service::manager(true))
            .build()?)
    });
    let app = configure(provider).create();
    app.boot().await.expect("loaded secret");
    assert_eq!(
        app.resolve::<Scrubber>().await.scrub("plain-words-only"),
        "**redacted**"
    );

    let empty = ScrubberServiceProvider::new().build_with(|_, _| {
        Ok(Scrubber::builder()
            .secret_manager(SecretManager::new(LoadPolicy::default()))
            .build()?)
    });
    let app = configure(empty).create();
    let error = app.boot().await.expect_err("no coverage").to_string();
    assert!(error.contains("no patterns or secrets"), "{error}");
}
