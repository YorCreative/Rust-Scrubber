<br />
<br />
<div align="center">
  <a href="https://github.com/YorCreative">
    <img src="https://raw.githubusercontent.com/YorCreative/Rust-Scrubber/main/content/logo-2-color.png" alt="Rust Scrubber logo" width="128" height="128">
  </a>
</div>
<h3 align="center">Rust Scrubber CLI</h3>

<div align="center">
<a href="https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md"><img alt="GitHub license" src="https://img.shields.io/github/license/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/issues"><img alt="GitHub issues" src="https://img.shields.io/github/issues/YorCreative/Rust-Scrubber"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/network"><img alt="GitHub forks" src="https://img.shields.io/github/forks/YorCreative/Rust-Scrubber"></a>
<a href="https://crates.io/crates/scrubber-cli"><img alt="Crates.io downloads" src="https://img.shields.io/crates/d/scrubber-cli?color=green"></a>
<a href="https://github.com/YorCreative/Rust-Scrubber/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/YorCreative/Rust-Scrubber/actions/workflows/ci.yml/badge.svg"></a>
</div>

Filter secrets and personal information from files and shell pipelines.
The `scrubber` executable reads stdin and writes sanitized bytes to stdout.
All 49 built-in patterns are active by default.

## Installation

Requires Rust 1.85 or later.

```bash
cargo install scrubber-cli --version 1.0.0 --locked
scrubber --version
```

To install from a checkout of the repository instead, run
`cargo install --path crates/rust-scrubber-cli --locked` in its root.

## Usage

### Filter a Stream

```bash
printf 'Contact help@example.com\n' | scrubber
# Contact **redacted**

scrubber < app.log > app.scrubbed.log
```

Use a separate output file. Redirecting to the input file truncates it
before the filter starts.

### Choose What to Redact

```bash
scrubber --only EmailAddress --only JsonWebToken --validate
scrubber --only EmailAddress --redaction '[hidden]' < app.log
scrubber --exclude PhoneNumber < app.log
scrubber --secret-from-env API_TOKEN < app.log
```

Use `--validate` to run the selected patterns against their test cases.
It exits without reading stdin. To check a real pipeline, pass synthetic
data through the same options you plan to deploy.

### Match a Secret from the Environment

Pass the variable name to `--secret-from-env`. This keeps the secret value
out of the command's arguments. Try it with a synthetic token in Bash.

```bash
printf 'token=demo-token-123\n' | API_TOKEN=demo-token-123 scrubber --secret-from-env API_TOKEN
# token=**redacted**
```

## Options

| Option | Behavior |
| --- | --- |
| `--only NAME` | Select a built-in pattern. Repeat for multiple patterns. |
| `--exclude NAME` | Skip a built-in pattern. Repeat for multiple exclusions. |
| `--secret-from-env VAR` | Read a UTF-8 literal by variable name. Trailing CR and LF characters are trimmed. Repeat for multiple variables. |
| `--env-loader` | Load environment values using the default suffix filters. |
| `--redaction TEXT` | Set a single-line replacement marker. |
| `--whole` | Read all input into memory and scrub it as one value, including matches across line boundaries. |
| `--validate` | Print the configured pattern checks without reading stdin. |
| `--help`, `--version` | Show usage or the installed version. |

See the [pattern names](https://github.com/YorCreative/Rust-Scrubber/blob/main/crates/rust-scrubber/src/patterns/mod.rs)
and [environment filters](https://github.com/YorCreative/Rust-Scrubber#environment-loader-filtering).
Unknown names and configurations with no active patterns or secrets fail
before the CLI reads stdin.

## Input Modes

The default mode streams lines and groups recognized multiline private keys.
It replaces ordinary lines over 16 MiB with the redaction marker and reports
them on stderr. Recognized private-key blocks are protected even when their
patterns are excluded. Incomplete blocks and blocks over 1 MiB or 1,000 lines
are replaced with the marker. If no key starts within 15 lines of a header, or
within 128 characters if the lines are narrow, these are ordinary lines.

For other secrets spanning lines, use `--whole` on bounded
input such as `scrubber --whole < message.txt`. This buffers the entire input.

Both modes accept non-UTF-8 bytes and strip ANSI CSI sequences. JSON is
treated as text. For decoded JSON, use the [Rust library](https://github.com/YorCreative/Rust-Scrubber#scrubbing-json).

## Exit Codes

A successful run can still contain matches. Check the sanitized output
separately when testing your configuration.

| Status | Meaning |
| --- | --- |
| 0 | Success, including an output pipe closed early. |
| 1 | Validation reported a failed check or an error. |
| 2 | Invalid arguments, invalid configuration or an I/O error. |

[Full CLI guide](https://github.com/YorCreative/Rust-Scrubber#command-line-usage)

## Contributing

See the [contribution guide](https://github.com/YorCreative/Rust-Scrubber/blob/main/CONTRIBUTING.md)
for development and testing instructions. Please use synthetic data in
[issue reports](https://github.com/YorCreative/Rust-Scrubber/issues).

## License

Copyright (c) 2026 YorCreative. Licensed under the
[Apache License, Version 2.0](https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md).
