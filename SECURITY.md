# Security Policy

This policy covers the `scrubber`, `scrubber-cli` and `scrubber-laravel` crates.

## Supported Versions

Security fixes go into the latest release. Please check that the problem also
occurs there.

## Reporting a Vulnerability

Please don't open a public issue or pull request. Use GitHub's private form:
open the repository's
[Security tab](https://github.com/YorCreative/Rust-Scrubber/security) and choose
**Report a vulnerability**.

Include the crate and its version, the enabled features, a small input that
shows the problem, and the output you expected.

**Never send a real credential.** Replace it with a made-up value of the same
shape. If a real one has reached a log, revoke it first.

## What to Report

- A secret that stays visible although the
  [README](https://github.com/YorCreative/Rust-Scrubber#readme) says it is
  redacted.
- Text that passes through unscrubbed after an error, or a secret in an error
  message.
- An input that makes scrubbing take far longer than its size explains.
- A flaw in how the secret manager providers connect or authenticate.

No pattern finds every secret. The README describes what the built-in patterns
leave visible on purpose. Please open an ordinary issue for a new credential
format, or for harmless text that is redacted.
