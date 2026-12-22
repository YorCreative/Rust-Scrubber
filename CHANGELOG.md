# Changelog

## Unreleased

### Fixed

Found by testing against real Vault and GitLab servers, Google Cloud Secret
Manager and Azure Key Vault, and compared with Laravel-Scrubber:

- A provider value stored with a trailing newline, as `echo` or a file
  leaves it, is now matched without the newline. Before, a log line holding
  the value as the application uses it was not redacted.
- GitLab wildcard discovery follows next pages on the configured host,
  using only the query of GitLab's link. Behind a proxy, or with an
  `external_url` that names another host, it stopped after the first 100
  variables. A link without a query is `invalid next page link`.
- A listed secret with nothing to read no longer fails a strict-mode load,
  or warns in continue mode: a Vault KV v2 secret whose current version is
  deleted or destroyed, a disabled Azure secret, or a GCP secret whose
  latest version is missing, disabled or destroyed. Named in `keys`, it is
  `no current version` (Vault, GCP) or HTTP 403 (Azure).
- A Vault key that ends in `?version=N` reads that version, and a GitLab key
  with a query, such as `DB_PASSWORD?filter[environment_scope]=production`,
  sends it. Both were HTTP 404.
- An empty GitLab project fails with `project not configured` before any
  request, instead of HTTP 404.

## 1.0.0

### Laravel for Rust

- Scrub the log channels of an application on `laravel-rust` 0.4: text and
  JSON, on stderr, stdout and daily files. Register `ScrubberServiceProvider`
  and add `take_channels` in `src/app.rs`.
- Refuse to start when a selected channel can't be scrubbed, or when a
  `SCRUBBER_*` variable isn't valid.
- Preserve field boundaries in text logs. Reject an explicit channel list
  with no active destination and an enabled scrubber with no patterns or
  secrets after loading.
- Add patterns of the application's own, or extend the scrubber in
  `build_with`, for example with a secret manager.
- Check patterns with `scrubber:validate`, and preview a synthetic text with
  `scrubber:test`, which also shows what no pattern recognizes.

### Core Library and CLI

- Scrub text and byte streams with 49 built-in patterns, custom regular
  expressions, literal secrets and filtered environment values.
- Scrub JSON keys and values and integrate with the Rust `log` and `tracing`
  ecosystems through optional features.
- Load secrets from GitLab, HashiCorp Vault, Azure Key Vault and Google
  Cloud Secret Manager, or implement a custom provider.
- Use the `scrubber` command to filter stdin, protect multiline private keys
  and validate the selected patterns.
- Redact the values of fields named `password`, `secret`, `token`, `api_key`
  and the like in text, JSON, query strings, cookies and headers
  (`SecretField`), and passwords in URLs (`UrlCredentials`).
- Detect GitLab, Vault, npm, PyPI, Hugging Face, Slack app and Anthropic OAuth
  tokens, temporary AWS key IDs, AWS secret access keys, encrypted JSON Web
  Tokens, and Diners Club, JCB, UnionPay and more Discover cards.

### Changed from Laravel-Scrubber

The README lists [every difference](README.md#differences-from-laravel-scrubber).
These redact less:

- `HerokuApiKey` no longer redacts every UUID. It matches `HRKU-` keys, and a
  UUID only after the word heroku.
- `AuthorizationBasic` and `AuthorizationBearer` need an authorization field
  name or a value that looks like a credential.
- `PhoneNumber` needs ten digits in groups, or a leading `+`. Bare runs of
  digits and seven-digit numbers stay.
- Card numbers and IBANs need a correct checksum.
- The prefixes of vendor tokens are case-sensitive.

### Fixed during release testing

- Keep identifiers, email addresses and unrelated fields intact around quoted
  URLs, padded OAuth credentials and private key headers mentioned in prose.
- Count overlapping escaped forms of one literal once. Preserve JSON guard
  callbacks for multiline passwords and mask the full value of a password
  containing a quoted assignment.
- Avoid repeated scans of nested objects in secret lists and long runs of
  prefixed armor headers.
- Preserve records after prefixed OpenPGP blocks and mask the entire body
  even when log prefixes also appear on armor headers.
- Mask passwords after usernames containing apostrophes, complete mixed-script
  email addresses and scalar list items after padded values or objects.
- Keep escaped spellings of equivalent Unicode secrets across reloads and
  honor caller guards for JSON matches inferred from field names.
- Protect private-key bodies wrapped in narrow, individually prefixed log lines,
  and ignore footer text quoted inside OpenPGP armor comments.
- Keep a prompt from consuming the name of the next structured secret field.
  Match registered literals in nested Debug and JSON-escaped values.
- Redact OAuth signature parameters with aligned assignments, authorization
  credentials with trailing whitespace and URL passwords containing apostrophes.
- A private key without its END line is redacted to the end of the value in
  the library and the logging wrappers, as in the CLI. The CLI no longer
  drops the text after a header that is only named in prose.
- Keep redacting multiline keys after long armor headers, even at EOF.
- Recognize private keys in lines of fewer than 16 characters, complete or cut
  off, in the library and in the CLI's line mode. Line mode also protects keys
  in strings that `+`, `.` or `\` joins.
- Redact passphrases with a word such as `monkey`, which were taken for the
  label of a field, and tokens after a path or message that ends in a word such
  as `page` or `unexpected`.
- Redact every item of a list under a secret name in text, and a quoted value
  that goes on in later lines.
- Redact all parameters of an `Authorization` header with spaces around `=` or
  before a comma, or with escaped quotes in a value. Redact a token without a
  scheme when another field follows it. Keep the text after a padded credential
  that ends a quoted string.
- Redact the credential after any authorization scheme, such as `OAuth`, `SSWS`
  or `Bot`, every value of `x-auth`, and short credentials in `auth`.
- Redact passwords that look like a type or a variable, as in
  `password: SummerTime`, those in `MYSQL_PWD` and the like that start with a
  slash, and the rest of one after a backslash and `n`, `r` or `t`.
- Redact secrets inside the types of `Debug` output, as in
  `Password("...")`, also in the several lines of `{:#?}`.
- Recognize aligned secret fields and authorization headers with wide padding.
- Match both forms of sharp S and keep literal coverage when a following
  combining mark changes normalization order, also if the literal's own marks
  are not in that order.
- JSON log events stay JSON objects, also when a match spans several values.
- Tokens after a color code, and all parameters of Digest and AWS Signature
  `Authorization` headers, are redacted.
- Emails with non-ASCII letters, apostrophes or `%40`, phone numbers with
  extensions or typographic separators, and grouped IBANs are redacted whole.
- Literal secrets match without regard to the case of any letter, and whether
  accented letters are composed or decomposed.
- Read at most 8 KiB of armor headers after a private key header. A value of 1 MB
  could take half a minute.
- A private key header that a path, a ruler or the next field follows no longer
  hides the text after it, or the whole of a JSON log event.
- Short IPv6 addresses next to brackets, as in `unknown[fd00::25]`, and emails at
  a domain that starts with numbers are redacted.
- The text lines of the Laravel crate quote values with a space or `=`, and its
  JSON lines keep 128-bit integers as numbers, as the framework does.
- Year ranges, timestamps, ZIP+4 codes, URL slugs, `::` in source code and
  other ordinary text are left alone.
- Basic and Bearer credentials are redacted when text formatters escape tabs.
- Vault reads and listings distinguish empty results from missing or
  malformed fields. Strict reloads fail closed on invalid responses.
- Colored records retain surrounding text when a match appears elsewhere.
  The CLI also preserves unaffected lines in whole-input mode.
- Compressed IPv6 addresses are fully masked before a punctuation colon,
  including addresses ending in `::`.
- Escaped ANSI colors with uppercase hex digits no longer split credentials.
- The CLI recognizes quoted private-key headers in lists and preserves
  records between separate multiline keys in `--whole` mode.
- Unknown CLI exclusions and configurations with no active detectors now
  exit with status 2 before reading stdin.
- State manipulation for tests is confined to test builds. The CLI no
  longer overwrites the library's generated API documentation.
