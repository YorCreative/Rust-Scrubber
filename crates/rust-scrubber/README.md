<br />
<br />
<div align="center">
  <a href="https://github.com/YorCreative">
    <img src="https://raw.githubusercontent.com/YorCreative/Rust-Scrubber/main/content/logo-2-color.png" alt="Rust Scrubber logo" width="128" height="128">
  </a>
</div>
<h3 align="center">Rust Scrubber</h3>

<div align="center">
<a href="https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md"><img alt="GitHub license" src="https://img.shields.io/github/license/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/issues"><img alt="GitHub issues" src="https://img.shields.io/github/issues/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/network"><img alt="GitHub forks" src="https://img.shields.io/github/forks/YorCreative/Rust-Scrubber"></a>
<a href="https://crates.io/crates/scrubber"><img alt="Crates.io downloads" src="https://img.shields.io/crates/d/scrubber?color=green"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/YorCreative/Rust-Scrubber/actions/workflows/ci.yml/badge.svg"></a>
</div>

Redact credentials and personal information from Rust strings, byte buffers,
JSON and application logs. Build a scrubber once and share it across threads.

## Installation

Requires Rust 1.85 or later. Add the library to your application.

```bash
cargo add scrubber@1.0.0
```

To use a checkout of the repository instead, run
`cargo add --path /path/to/Rust-Scrubber/crates/rust-scrubber`.

## Usage

### Redact Text and Known Secrets

**A fresh builder has no detectors.** Call `with_defaults()` to enable all
49 built-in patterns. Add exact values with `secret()` for application-specific
tokens that have no recognizable format.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder()
    .with_defaults()
    .secret("demo-token-123")
    .build()
    .unwrap();

assert_eq!(
    scrubber.scrub("help@example.com used demo-token-123"),
    "**redacted** used **redacted**"
);
```

Load encoded forms such as Base64 separately if they can appear in your logs.

### Check Which Patterns Matched

To narrow the scope, select [patterns by name](https://github.com/YorCreative/Rust-Scrubber/blob/main/crates/rust-scrubber/src/patterns/mod.rs).
Use `test()` to inspect the output and match counts without invoking hit callbacks.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder()
    .only(["EmailAddress"])
    .build()
    .unwrap();

let result = scrubber.test("Contact help@example.com");
assert_eq!(result.patterns.get("EmailAddress"), Some(&1));
assert_eq!(result.scrubbed, "Contact **redacted**");
```

### Scrub Structured JSON

Enable the `json` feature on `scrubber` and add `serde_json` to your application.
Parsing first lets the scrubber match decoded strings, including escaped
characters. It checks object keys as well as values.

```rust
use scrubber::Scrubber;
use serde_json::json;

let scrubber = Scrubber::builder().only(["EmailAddress"]).build().unwrap();
let input = serde_json::from_str(r#"{"contact":"help\u0040example.com","attempt":2}"#).unwrap();

assert_eq!(
    scrubber.scrub_json(&input),
    json!({"contact": "**redacted**", "attempt": 2})
);
```

### Protect a Logging Destination

Enable the `tracing` feature on `scrubber` and add `tracing` and
`tracing-subscriber` to your application. This example sends formatted
events through a scrubbing writer before they reach stderr.

```rust
use scrubber::{ScrubMakeWriter, Scrubber};

let scrubber = Scrubber::builder().with_defaults().build().unwrap();
let subscriber = tracing_subscriber::fmt()
    .with_ansi(false)
    .with_writer(ScrubMakeWriter::new(std::io::stderr, scrubber))
    .finish();

tracing::subscriber::set_global_default(subscriber).unwrap();
tracing::info!(email = "help@example.com", "Contact updated");
// The event includes email="**redacted**".
```

Only outputs routed through a scrubber are protected. If you also write to
a file, wrap that writer too. Test each destination with synthetic credentials.

## Cargo Features

The default build supports text and arbitrary bytes through `scrub()` and
`scrub_bytes()`. Enable Cargo features as needed.

| Feature | Use |
| --- | --- |
| `json` | Scrub decoded JSON with `scrub_json()`. |
| `preserve_order` | Keep JSON object insertion order. |
| `tracing` | Wrap a subscriber's writer with `ScrubMakeWriter`. |
| `log` | Wrap a logger with `ScrubLogger`. |
| `secrets` | Load secrets through a custom provider. |
| `gitlab`, `vault`, `azure`, `gcp` | Load values from the corresponding remote provider. |

Remote providers use the OS certificate trust store and build native code
through `aws-lc-sys`.

> **Important** The default provider policy accepts partial results. A reload
> can replace previously loaded secrets with an empty set. Check
> `summary.warnings` after each load or use [strict mode](https://github.com/YorCreative/Rust-Scrubber#failure-handling)
> when provider coverage is required.

[Logging examples](https://github.com/YorCreative/Rust-Scrubber#logging-detection--sanitization) ·
[Secret providers](https://github.com/YorCreative/Rust-Scrubber#secret-manager-providers) ·
[CLI](https://github.com/YorCreative/Rust-Scrubber/tree/main/crates/rust-scrubber-cli)

## Contributing

See the [contribution guide](https://github.com/YorCreative/Rust-Scrubber/blob/main/CONTRIBUTING.md)
for development and testing instructions. Please use synthetic data in
[issue reports](https://github.com/YorCreative/Rust-Scrubber/issues).

## License

Copyright (c) 2026 YorCreative. Licensed under the
[Apache License, Version 2.0](https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md).
