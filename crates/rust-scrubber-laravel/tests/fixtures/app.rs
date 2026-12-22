//! An application that logs the value of `LOGGED` in every way an application can. It is
//! set up in one of several ways, right and wrong. `tests/logs.rs` runs it and
//! reads what its channels wrote.

use std::process::ExitCode;

use laravel::Application;
use laravel::config::logging::{LogChannel, LogFormat};
use laravel::config::{Config, Env};
use laravel::console::command;
use laravel::container::Container;
use laravel::context;
use laravel::foundation::ServiceProvider;
use laravel::queue::{Queueable, job};
use scrubber_laravel::scrubber::RegexPattern;
use scrubber_laravel::{ScrubberServiceProvider, take_channels};

fn main() -> ExitCode {
    let setup = std::env::var("SETUP").unwrap_or_default();

    if setup == "own-subscriber" {
        tracing::subscriber::set_global_default(tracing_subscriber::registry()).expect("the first");
    }

    let mut app = Application::configure()
        .with_providers(|providers| {
            providers.add(LogsWhileBooting);
            if setup != "no-provider" {
                providers.add(ScrubberServiceProvider::new().pattern(
                    RegexPattern::new("OrderNumber", r"\border-\d{6}\b").testable("order-123456"),
                ));
            }
        })
        .with_commands(|commands, _| {
            commands.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/orders/{order}", order);
            });
        });
    if setup == "channels-in-code" {
        app = app.with_config(channels_in_code);
    }
    if setup != "no-take" {
        app = app.with_config(take_channels);
    }
    if setup == "channels-after" {
        app = app.with_config(channels_in_code);
    }
    app.run()
}

fn channels_in_code(config: &mut Config, _: &Env) {
    config.logging.channels = vec![
        LogChannel::stderr(),
        LogChannel::stdout().level("warn").format(LogFormat::Json),
    ];
}

/// Logs after the logger starts and before the scrubber's provider boots.
struct LogsWhileBooting;

impl ServiceProvider for LogsWhileBooting {
    async fn boot(&self, _: &Container) -> laravel::Result<()> {
        tracing::error!("early {}", secret());
        Ok(())
    }
}

fn secret() -> String {
    std::env::var("LOGGED").expect("the test sets LOGGED")
}

/// Log the secret in every way an application can.
#[command("leak")]
async fn leak() {
    let secret = secret();
    context::add("tenant", "acme");
    context::add("note", format!("in context {secret}"));
    context::add_hidden("plan", "hidden-value");

    tracing::info!("as message {secret}");
    tracing::info!(value = %secret, count = 3, "as field");
    {
        let span =
            tracing::info_span!("charge", card = %secret, later = tracing::field::Empty).entered();
        span.record("later", secret.as_str());
        tracing::info!("in span");
    }
    laravel::report(std::io::Error::other(format!("as error {secret}")));
    log::warn!("through log {secret}");
    log::trace!(target: "ureq_proto::wire", "wire dump 67 68 70 5f");
    log::trace!(target: "other", "not a wire dump");
    tracing::debug!("too quiet");
}

#[derive(Queueable)]
struct ProcessPodcast {
    podcast: u32,
}

#[job]
impl ProcessPodcast {
    async fn handle(self) {
        tracing::warn!(podcast.id = self.podcast, "the podcast timed out");
    }
}

/// Log in a job, and in a workflow. The workflow needs a database, so its
/// spans are made here, with the framework's names.
#[command("work")]
async fn work() -> laravel::Result<()> {
    ProcessPodcast { podcast: 7 }.dispatch().await?;

    let _workflow = tracing::info_span!(
        target: "laravel::workflow", "workflow",
        workflow.run = "run-1", workflow.name = "orders.fulfil", sentry.op = "workflow"
    )
    .entered();
    let _step = tracing::info_span!(
        target: "laravel::workflow", "step",
        workflow.run = "run-1", workflow.name = "orders.fulfil", workflow.step = "charge card", workflow.attempt = 1
    )
    .entered();
    let _query =
        tracing::info_span!(target: "laravel::db", "query", db.system = "sqlite").entered();
    tracing::warn!("the card was declined");
    Ok(())
}

/// Log more than a pipe holds right before the process ends.
#[command("flood")]
async fn flood() {
    for number in 0..40 {
        tracing::info!("long line {number:->4000}");
    }
}

async fn order() -> &'static str {
    tracing::info!("shipped to {}", secret());
    "shipped"
}

#[command("fields")]
async fn fields() {
    let value = secret();
    tracing::info!(value = ?value, "as debug");
    context::add("client_secret", value.clone());
    let _span = tracing::info_span!("login", api_key = %value).entered();
    tracing::info!(password = %value, token_count = 42, "signed in");
}

/// Log a token next to text that could be taken for part of its name.
#[command("neighbours")]
async fn neighbours() {
    let secret = secret();
    tracing::info!(path = %"/account/homepage", token = %secret, "request");
    tracing::info!(path = %"/account/home", token = %secret, "request");
    tracing::info!(token = %secret, "unexpected");
}

#[command("prompts")]
async fn prompts() {
    let value = secret();
    tracing::info!(prompt = "Enter password:", password = %value, "prompt field");
    tracing::info!(password = %value, "retry password:");
    let span = tracing::info_span!("prompt_span", prompt = "Enter password:", token = %value);
    let _entered = span.entered();
    context::add("client_secret", value);
    tracing::info!(prompt = "missing token:", "prompt context");
}

#[command("nested-debug")]
async fn nested_debug() {
    let value = secret();
    let details = Some((value.as_str(), "keep me"));
    let span = tracing::info_span!("nested", detail = ?details);
    let _entered = span.entered();
    context::add("note", format!("{details:?}"));
    tracing::info!(detail = ?details, "nested debug");
}

#[command("authorization")]
async fn authorization() {
    tracing::info!(
        authorization = "OAuth oauth_consumer_key = \"demo1\", oauth_signature = \"demo2\"",
        "signature parameters"
    );
    tracing::info!(
        authorization = "SSWS zq9w34ef56ab78cd90 ",
        "padded credential"
    );
}

/// Log a header map with more than one value for a header.
#[command("headers")]
async fn headers() {
    context::add("x-api-key", vec!["first-key-987", "second-key-654"]);
    context::add("host", vec!["a.example", "b.example"]);
    tracing::info!("received headers");
}

/// Log values that the framework writes in a form of its own.
#[command("shapes")]
async fn shapes() {
    tracing::info!(
        elapsed = 42_u128,
        offset = -42_i128,
        huge = u128::MAX,
        small = 7,
        "wide numbers"
    );
    tracing::info!(
        step = %"charge card",
        empty = %"",
        query = %"a=b c=d",
        list = ?["a b"],
        text = ?"a b",
        word = %"plain",
        "shown values"
    );
    tracing::info!("file lacks -----BEGIN RSA PRIVATE KEY-----");
}
