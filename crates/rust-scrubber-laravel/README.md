<br />
<br />
<div align="center">
  <a href="https://github.com/YorCreative">
    <img src="https://raw.githubusercontent.com/YorCreative/Rust-Scrubber/main/content/logo-2-color.png" alt="Rust Scrubber logo" width="128" height="128">
  </a>
</div>
<h3 align="center">Rust Scrubber for Laravel for Rust</h3>

<div align="center">
<a href="https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md"><img alt="GitHub license" src="https://img.shields.io/github/license/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/issues"><img alt="GitHub issues" src="https://img.shields.io/github/issues/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/network"><img alt="GitHub forks" src="https://img.shields.io/github/forks/YorCreative/Rust-Scrubber"></a>
<a href="https://crates.io/crates/scrubber-laravel"><img alt="Crates.io downloads" src="https://img.shields.io/crates/d/scrubber-laravel?color=green"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/YorCreative/Rust-Scrubber/actions/workflows/ci.yml/badge.svg"></a>
</div>

Keep credentials and personal information out of the logs of a
[Laravel for Rust](https://laravel.com/rust) application. Add one provider and
one line, and every log channel is written through
[Rust Scrubber](https://github.com/YorCreative/Rust-Scrubber). If a channel
can't be scrubbed, the application doesn't start.

```text
INFO command{command=users:import}: app::users: Imported **redacted** api_token=**redacted**
```

## Installation

You need an application on `laravel-rust` 0.4 and Rust 1.99 or later. One on
0.3 gets type errors, since it would hold two versions of the framework.

Run this in the application's directory.

```bash
cargo add scrubber-laravel@1.0.0
```

To work on the crate, add it from a checkout of this repository instead.

```bash
cargo add --path /path/to/Rust-Scrubber/crates/rust-scrubber-laravel
```

Then register the provider in `src/app.rs`, and take the log channels from the
framework:

```rust,no_run
use laravel::Application;
use scrubber_laravel::ScrubberServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(ScrubberServiceProvider::new());
    })
    .with_config(scrubber_laravel::take_channels);
```

The second line is needed because the framework offers no way to change what
its own channels write. `take_channels` removes the selected channels from its
configuration, and the provider writes them instead. If your application
changes its log channels in another `with_config`, put `take_channels` after
it. Channels from `LOG_CHANNEL` and `src/config/logging.rs` need nothing else.

Use synthetic data with `laravel scrubber:test`. The interactive prompt hides
what you type. The command prints the scrubbed result, including any text the
scrubber did not recognize.

```bash
echo 'Contact help@example.com' | laravel scrubber:test
# Contact **redacted**
```

## Custom Patterns

Add your application's own patterns to the provider. They work beside the
[built-in ones](https://github.com/YorCreative/Rust-Scrubber#selecting-built-in-patterns).

```rust,no_run
use laravel::Application;
use scrubber_laravel::ScrubberServiceProvider;
use scrubber_laravel::scrubber::RegexPattern;

Application::configure()
    .with_providers(|providers| {
        providers.add(
            ScrubberServiceProvider::new()
                .pattern(
                    RegexPattern::new("OrderNumber", r"\border-\d{6}\b")
                        .testable("order-123456"),
                )
                .pattern(
                    RegexPattern::new("CustomerId", r"customer=(\d+)")
                        .testable("customer=42")
                        .redact_group(1)
                        .replacement("[customer]"),
                ),
        );
    })
    .with_config(scrubber_laravel::take_channels);
```

A pattern with a built-in one's name replaces it. `testable` is a sample that
`laravel scrubber:validate` checks the pattern against.

## Configuration

Set these variables in `.env`. The application doesn't start with a value that
isn't valid, such as a misspelled channel or pattern.

With scrubbing enabled, an explicit channel list must include at least one
active destination. For example, selecting only `daily` when the application
logs only to `stderr` stops startup. Channels outside a partial selection
continue to receive the original events.

At least one pattern or literal secret must remain after exclusions and
secret loading. A provider-only configuration can start once the provider
supplies a secret. An empty configuration fails `scrubber:validate` too.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SCRUBBER_ENABLED` | `true` | Scrub the log channels. When `false`, the framework writes them as it did before. |
| `SCRUBBER_CHANNELS` | every channel | The channels to scrub, such as `daily,stderr`. |
| `SCRUBBER_PATTERNS` | every pattern | The built-in patterns to use, such as `EmailAddress,JsonWebToken`. Custom patterns run unless excluded. |
| `SCRUBBER_EXCLUDE` | none | The patterns to leave out. |
| `SCRUBBER_REDACTION` | `**redacted**` | The marker that replaces a match. |
| `SCRUBBER_ENV_VALUES` | `true` | Also scrub the values of [environment variables that are named like secrets](https://github.com/YorCreative/Rust-Scrubber#environment-loader-filtering). |

`SCRUBBER_ENV_VALUES` covers your `APP_KEY` and passwords, once `run` has
loaded `.env`. It leaves out a value that could be an ordinary word, which
would otherwise disappear from every line: one under 8 characters, or only
letters and under 16, such as `info`. Patterns still find such a value next to
its name, as in `DB_PASSWORD=info`, or in a URL, unless it is a word for the
secret itself: `DB_PASSWORD=password` stays, as a placeholder. Use `build_with`,
below, to choose the variables yourself.

To change a setting in code, change `ScrubberConfig` in `with_config`, before
`take_channels`:

```rust,no_run
use laravel::Application;
use scrubber_laravel::{ScrubberConfig, ScrubberServiceProvider};

Application::configure()
    .with_providers(|providers| {
        providers.add(ScrubberServiceProvider::new());
    })
    .with_config(|config, _| {
        config.section_mut::<ScrubberConfig>().exclude = vec!["IpAddressV4".into()];
    })
    .with_config(scrubber_laravel::take_channels);
```

In your own code, `ScrubberConfig::scrubs("daily")` tells
whether a channel is scrubbed, and `ChannelSelection` is the rule behind it.

```rust
use scrubber_laravel::ChannelSelection;

let channels = ChannelSelection::Only(&["daily", "stderr"]);
assert!(channels.includes("daily"));
assert!(!channels.includes("stdout"));
assert!(ChannelSelection::All.includes("stdout"));
```

## Usage

### In Handlers and Jobs

The application's `Scrubber` is in the container, for text that leaves your
application another way.

```rust
use laravel::container::Inject;
use scrubber_laravel::scrubber::Scrubber;

pub async fn show(scrubber: Inject<Scrubber>) -> String {
    scrubber.scrub("Contact help@example.com")
}
```

### Commands

| Command | Does |
| --- | --- |
| `laravel scrubber:validate` | Checks every pattern against its own sample. Exits with status 1 when one fails. |
| `laravel scrubber:test` | Reads a text from stdin, or from a prompt that hides what you type. Prints the scrubbed result, including any text that no pattern recognized, and the patterns that matched. |

### Secret Managers and Other Extensions

`build_with` hands you the builder with everything configured so far. Add what
you need and build it, or return a `Scrubber` you built yourself. For example,
this scrubs the values of your GitLab variables. Add the library with the
[feature of your provider](https://github.com/YorCreative/Rust-Scrubber#secret-manager-providers)
first, for example with
`cargo add scrubber --features gitlab`. With this crate from a checkout, take
the library from the same one:
`cargo add --path /path/to/Rust-Scrubber/crates/rust-scrubber --features gitlab`.

```rust,ignore
use scrubber::secrets::{GitLab, GitLabConfig, LoadPolicy, SecretManager};
use scrubber_laravel::ScrubberServiceProvider;

ScrubberServiceProvider::new().build_with(|builder, _config| {
    let gitlab = GitLab::new(GitLabConfig::from_env());
    let manager = SecretManager::new(LoadPolicy::default()).provider(gitlab);

    Ok(builder.secret_manager(manager).build()?)
})
```

The provider loads the secrets while the application boots. Until they are
loaded, each line is the marker alone. In strict mode a failed load stops the
application, otherwise it logs a warning.

## What Isn't Scrubbed

Only the selected log channels are. These are written by others:

- What a command prints, and the error that the console or a panic prints on
  stderr.
- Error pages, and OpenTelemetry traces.
- Layers your application adds in `with_logging`, such as Sentry's.

## Differences from the Framework's Lines

Levels, filters, `LOG_FORMAT`, JSON lines, context values, daily files and
their retention work as the
[framework documents them](https://laravel.com/rust). These differ:

- Lines have no colors.
- The `laravel-cloud-socket` channel can't be scrubbed. The application doesn't
  start while it's selected: log to `stderr` instead, or list the channels to
  scrub without it.
- The error of a failed command appears twice in a terminal: once from the
  console, and once as a text line on `stderr` or `stdout`.
- With `APP_ENV=local`, a finished request is a full line, not the short form.
- Text output quotes fields containing whitespace or punctuation so the
  scrubber can identify the entire value, including values logged with `%`.
  Put sensitive data in named fields instead of interpolating it into messages.
- JSON lines have no `cloud_request_id`, `trace_id` or `span_id`.
- Fields such as `otel.name` on your own spans and events stay. Of the
  framework's spans, a line shows only requests, commands, jobs, scheduled
  tasks and workflows. A request's details are only on lines inside its span.
- A line over 1 MiB, or one that a pattern fails on, is the marker alone. The
  reason is a plain `[scrubber]` line on stderr, also with `LOG_FORMAT=json`.
- `ureq`'s wire dumps at the `trace` level are left out, since they hold
  secrets in a form that no pattern finds.
- The last lines can be missing if blocking work still runs when the
  application ends.

## Roadmap

Events for detected secrets, as in the
[PHP package](https://github.com/YorCreative/Laravel-Scrubber). Until then,
count matches with an `on_hit` observer in `build_with`.

## Contributing

See the [contribution guide](https://github.com/YorCreative/Rust-Scrubber/blob/main/CONTRIBUTING.md)
for development and testing instructions. Please use synthetic data in
[issue reports](https://github.com/YorCreative/Rust-Scrubber/issues).

## License

Copyright (c) 2026 YorCreative. Licensed under the
[Apache License, Version 2.0](https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md).
