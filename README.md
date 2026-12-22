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

Rust Scrubber helps keep credentials and personal information out of your
application logs. It brings [Laravel-Scrubber](https://github.com/YorCreative/Laravel-Scrubber)
to Rust with a library for text, JSON and logging, and a command-line tool
for files and pipelines.

```bash
printf 'Contact help@example.com\n' | scrubber
# Contact **redacted**
```

## Requirements

- The core library and CLI require Rust and Cargo 1.85 or later.
- The Laravel adapter requires Rust and Cargo 1.99 or later and `laravel-rust` 0.4.
- The optional HTTP secret providers use the OS certificate trust store and
  build native code through `aws-lc-sys`.

## Installation

### From Git

To use the current state of `main`, add the library to your project or install
the command-line tool from GitHub.

```bash
cargo add scrubber --git https://github.com/YorCreative/Rust-Scrubber.git
cargo install --git https://github.com/YorCreative/Rust-Scrubber.git scrubber-cli --locked
```

### From crates.io

Add the [library](https://crates.io/crates/scrubber) to your Rust project.

```bash
cargo add scrubber@1.0.0
```

To use the [command-line tool](https://crates.io/crates/scrubber-cli), install
`scrubber-cli`. The executable is named `scrubber`.

```bash
cargo install scrubber-cli --version 1.0.0 --locked
scrubber --version
```

For a [Laravel for Rust](https://laravel.com/rust) application, use
[`scrubber-laravel`](crates/rust-scrubber-laravel/README.md). It scrubs the
application's log channels. Add it with `cargo add scrubber-laravel@1.0.0`, then
follow the adapter's registration steps.

## Configuration

Configure a scrubber with `Scrubber::builder()`. A fresh builder starts with
no patterns. Call `with_defaults()` to load the built-in collection, then add
literals, exclusions, and integrations to suit your application.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder()
    .with_defaults()
    .exclude("PhoneNumber")
    .redaction("[redacted]")
    .build()
    .unwrap();

assert_eq!(scrubber.scrub("Contact help@example.com"), "Contact [redacted]");
```

> **Note** The CLI enables all 49 built-in patterns by default. In a Rust
> application, choose `with_defaults()` or [select individual patterns](#selecting-built-in-patterns).

The default marker is `**redacted**`. Patterns with their own masks keep those
masks. A built `Scrubber` can be shared across threads. Clones share the same
compiled patterns and loaded secrets.

### Cargo Features

The library has no default features. Enable only the integrations you use.
For example, to scrub `tracing` output and load GitLab variables, use the
following command after publication.

```bash
cargo add scrubber@1.0.0 --features tracing,gitlab
```

For a Git dependency, add `features` to the existing `scrubber` entry in
`Cargo.toml`. Use the same approach for the examples below.

```toml
[dependencies]
scrubber = { git = "https://github.com/YorCreative/Rust-Scrubber.git", features = ["tracing", "gitlab"] }
```

| Feature | Enables |
| --- | --- |
| `json` | Scrubbing structured `serde_json::Value` data. |
| `preserve_order` | Preserving JSON object key order. Includes `json`. |
| `tracing` | `ScrubMakeWriter` for the `tracing-subscriber` formatter. Includes `json`. |
| `log` | `ScrubLogger` for the `log` facade. |
| `secrets` | `SecretManager` and the custom provider API. Includes `json`. |
| `gitlab`, `vault`, `azure`, `gcp` | The corresponding built-in secret provider. Each includes `secrets`. |

## Usage

### Logging Detection & Sanitization

Log scrubbing is opt-in. Use `ScrubMakeWriter` with `tracing` or `ScrubLogger`
with `log`. See [Log Output Opt-in](#log-output-opt-in) for where the
wrappers apply.

#### tracing

```bash
cargo add scrubber@1.0.0 --features tracing
cargo add tracing tracing-subscriber
```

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

To use the JSON formatter, enable `tracing-subscriber`'s `json` feature and
call `.json()` on the builder.

#### log

Enable the `log` feature and wrap your application's logger with
`ScrubLogger::new(inner_logger, scrubber)`. Install that wrapper with
`log::set_boxed_logger` and set the desired maximum level with
`log::set_max_level`.

For applications that bridge `log` records into `tracing`, register
the wrapped bridge and install the subscriber directly. Use this setup when
your application uses both logging facades.

```bash
cargo add scrubber@1.0.0 --features tracing,log
cargo add log tracing tracing-log tracing-subscriber
```

```rust
use scrubber::{ScrubLogger, ScrubMakeWriter, Scrubber};

let scrubber = Scrubber::builder().with_defaults().build().unwrap();
let subscriber = tracing_subscriber::fmt()
    .with_ansi(false)
    .with_writer(ScrubMakeWriter::new(std::io::stderr, scrubber.clone()))
    .finish();

tracing::subscriber::set_global_default(subscriber).unwrap();
let logger = ScrubLogger::new(tracing_log::LogTracer::new(), scrubber);
log::set_boxed_logger(Box::new(logger)).unwrap();
log::set_max_level(log::LevelFilter::Info);
log::info!("Contact help@example.com");
// The event includes Contact **redacted**.
```

`tracing_subscriber`'s `.init()` can install a bare bridge that hides the
original target from the writer's filter. The wrapped bridge drops `ureq`
HTTP wire dumps before forwarding. Keep `ureq*` below `TRACE` on logging
routes without that protection. Wire dumps can contain credentials in
fragmented hex rows.

### Direct Usage for Detection & Sanitization

Use `scrub` for a UTF-8 string, `scrub_bytes` for arbitrary bytes, or `test`
to inspect the sanitized output and counts by pattern without calling hit
observers. Use `strip_ansi` first when scrubbing raw terminal text containing
ANSI CSI sequences.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder().with_defaults().build().unwrap();
let result = scrubber.test("Contact help@example.com");

assert!(result.matched);
assert_eq!(result.patterns.get("EmailAddress"), Some(&1));
assert_eq!(result.scrubbed, "Contact **redacted**");
```

#### Scrubbing JSON

Enable the `json` feature and add `serde_json` to your application. Pass the
parsed value to `scrub_json` so that matching uses decoded strings.

```bash
cargo add scrubber@1.0.0 --features json
cargo add serde_json
```

```rust
use scrubber::Scrubber;
use serde_json::json;

let scrubber = Scrubber::builder().secret("demo-token").build().unwrap();
let input = json!({"message": "token=demo-token", "attempt": 2});

assert_eq!(
    scrubber.scrub_json(&input),
    json!({"message": "token=**redacted**", "attempt": 2}),
);
```

Object keys and string values are scrubbed. With the `SecretField` pattern the
key takes part, so the value of `"password"` is redacted. Numbers are scanned as JSON text
and become strings when redacted. Booleans and null stay as they are. When
keys collide after redaction, the later key wins. Containers past 64 levels
are replaced by `[depth limit reached]`. After 25,000 entries, further
containers become `[item limit reached]` and scalar values are still scrubbed.

### Detection Statistics API

Attach a `Stats` collector with `on_hit` to track the total number of matches
and the count per pattern.

```rust
use scrubber::{Scrubber, Stats};

let stats = Stats::new();
let collector = stats.clone();
let scrubber = Scrubber::builder()
    .only(["EmailAddress"])
    .on_hit(move |hit| collector.record(hit))
    .build()
    .unwrap();

assert_eq!(scrubber.scrub("Contact help@example.com"), "Contact **redacted**");
assert_eq!(stats.snapshot().total_scrubs, 1);
stats.reset();
```

Clones of `Stats` share their counts. Create separate collectors when you
need independent totals. For colored output, counts reflect matches in the
visible text. Checking the original bytes for additional protection does
not increment the counts a second time.

### Hit Callbacks

Register one or more `on_hit` callbacks to receive a pattern name, match
count, and context after successful redaction. The callback receives no
matched text. Logging integrations use `Context::Log`. Direct calls use
`Context::Manual` by default, and the `*_in` methods accept a custom context.
Literal and environment matches are reported under `Secret` and `EnvValue`.

### Command-Line Usage

```bash
scrubber < app.log > app.scrubbed.log
scrubber --only EmailAddress --only JsonWebToken < app.log
scrubber --secret-from-env API_TOKEN --env-loader < app.log
scrubber --whole < message.txt
```

The CLI reads stdin and writes scrubbed bytes to stdout. It uses all built-in
patterns by default. Both input modes accept non-UTF-8 bytes and remove ANSI
CSI sequences, including common escaped forms produced by log formatters.
The CLI checks both the original and color-free text and applies their
matches together. Unrelated lines keep their content in `--whole` mode.

The CLI rejects unknown pattern names and configurations that leave no
patterns or literal secrets active. Both filtering and `--validate` exit with
status 2 in these cases, before reading stdin.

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

Use `--whole` for a known secret that spans lines. Line mode processes
ordinary lines independently. The CLI treats JSON as text. For decoded keys
and values, see [Scrubbing JSON](#scrubbing-json).

Line mode joins recognized multiline private keys. It replaces incomplete
blocks with [key material](#private-keys), and blocks over 1 MiB or 1,000
lines, with the marker. If no key starts within 15 lines of a header, or
within 128 characters if the lines are narrow, these are ordinary lines.
Ordinary lines over 16 MiB are replaced and reported on
stderr. Whole mode also protects recognized multiline private-key blocks,
including when their patterns are excluded. The CLI checks literals that extend into the final LF or CRLF
and keeps the line ending. A quoted key header can end with a list comma
or an escaped line break. OpenPGP blocks close at their own footer, so an
armor comment quoting another footer cannot expose the body.

Exit status is `0` for success, including closing an output pipe early, `1`
for validation with a `FAIL` or `ERROR` row, and `2` for a usage,
configuration, or other I/O error. Remote secret providers are configured
through the library.

## Log Output Opt-in

Wrap each destination that needs scrubbing. With `tracing`, pass
`ScrubMakeWriter` to the formatter's `.with_writer(...)` as shown in
[Logging Detection & Sanitization](#logging-detection--sanitization). With
`log`, wrap the logger before registering it with `log::set_boxed_logger`.

### What Gets Scrubbed

| Integration | What it scrubs |
| --- | --- |
| `ScrubMakeWriter` | Formatted text and JSON, including messages, event fields, and span fields. |
| `ScrubLogger` | The formatted message. The wrapper forwards the level, target, module, file, and line, and drops structured `log/kv` fields. |

`ScrubMakeWriter` scrubs each formatted event as a unit. It replaces events
over 1 MiB with one marker. Both logging wrappers preserve a final LF or
CRLF and replace the record with a marker if a literal extends into that
line ending. Both remove raw CSI color codes and common escaped forms.
A JSON event stays a JSON object. If no part of it can be shown safely, it
becomes `{"message":"**redacted**"}`. The bare marker still replaces an event
over 1 MiB, and every event while secrets have yet to load.

## Regex Pattern Opt-in

The default set is a starting point, not a guarantee. It covers common names of
secret fields, the token formats of the services listed below, private keys,
card numbers and a few kinds of personal data. It can't know the secrets that
only your application has, so [add patterns of your own](#extending-the-scrubber)
for those, and name values you already know with `secret(...)`.

### Selecting Built-in Patterns

Use `only([...])` to select specific built-in patterns by name.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder()
    .only(["EmailAddress", "JsonWebToken"])
    .build()
    .unwrap();

assert_eq!(scrubber.scrub("Contact help@example.com"), "Contact **redacted**");
```

> **Note** The library includes 49 built-in patterns. The full list is
> available as [`patterns::NAMES`](https://github.com/YorCreative/Rust-Scrubber/blob/main/crates/rust-scrubber/src/patterns/mod.rs).

### Credential Detection

| Pattern | Detects |
| --- | --- |
| `SecretField` | The values of fields named `password`, `secret`, `token`, `api_key` and the like. See [Secrets by Name](#secrets-by-name). |
| `UrlCredentials` | The password in `scheme://user:password@host`. Apostrophes may occur in the username or password. The scheme, user and host stay. |
| `AuthorizationBasic`, `AuthorizationBearer` | Credentials in [authorization headers](#authorization-headers), and text after `Basic` or `Bearer` that looks like a credential. |
| `JsonWebToken` | Signed and encrypted JSON Web Tokens. |
| `OpenAiApiKey`, `AnthropicApiKey` | OpenAI and Anthropic API keys, and Anthropic OAuth tokens. |
| `StripeSecretKey` | Stripe secret, restricted, and webhook signing keys. |
| `GithubPersonalAccessToken` | Classic and fine-grained GitHub tokens and other supported GitHub token prefixes. |
| `GitlabToken`, `VaultToken` | GitLab tokens with a documented prefix, such as `glpat-`, and Vault tokens (`hvs.`, `hvb.`, `hvr.`). |
| `AwsAccessKey`, `AwsSecretAccessKey` | AWS key IDs (`AKIA`, `ASIA`), and secret access keys that follow their name. |
| `NpmToken`, `PypiToken`, `HuggingFaceToken`, `SlackToken` | Tokens of these services, by their prefixes. |
| `HerokuApiKey` | Keys that start with `HRKU-`, and a UUID that follows the word heroku. |
| `RsaPrivateKey`, `OpensshPrivateKey` and five more | [Private key blocks](#private-keys). |

The prefixes of vendor tokens are case-sensitive, and a letter or digit must
not stand directly before them. Other patterns ignore ASCII letter case.

#### Secrets by Name

`SecretField` redacts a value by the name of its field: `password`, `passwd`,
`pwd`, `pass`, `passphrase`, `secret`, `token`, `jwt`, `auth`, `api_key`, `app_key`, `auth_key`,
`private_key`, `secret_key`, `secret_key_base`, `encryption_key`, `signing_key`
and names that end in one of these, such as `access_token`, `client_secret`,
`x-api-key`, `x-auth` or `DB_PASSWORD`. A number or an environment may follow, as in
`password2` or `DB_PASSWORD_PROD`. The name stays. It reads `key=value`, `key: value`,
`"key":"value"` (also with escaped quotes), `'key' => 'value'`, query strings,
form bodies, cookies and headers.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder().only(["SecretField"]).build().unwrap();

assert_eq!(
    scrubber.scrub("login user=bob password=demo-pass, token: demo-token"),
    "login user=bob password=**redacted**, token: **redacted**",
);
assert_eq!(
    scrubber.scrub("token_count: 12, password: null"),
    "token_count: 12, password: null",
);
```

The value can have any characters. In quotes it ends at the closing quote, also
when that is in a later line of the same text, up to 16 KiB on. If no later
quote closes it, it ends with its line. Without quotes it ends at white space,
at `&` in a query string, and at a quote or closing punctuation where the text
ends or another field starts. `\n`, `\r` and `\t` written as two characters end
it where a new line, field or sentence seems to follow, as in
`password=abc\nnext line`. Otherwise they are part of it, as in
`password=abc\tiger9`. In `Debug` output the names of types around a value stay,
as in `Some(ApiToken("..."))`. Each item of a list such as `["a", "b"]` is a
value. Padded items and scalar items after an object are also checked.
Laravel validation rules such as `["required", "min:8"]` stay. All
parameters of a `Digest`, OAuth signature or AWS Signature header are one value,
with any fields that follow them after a comma.

In `scrub_json` and in JSON log events the key of a string or number decides in
the same way, also for the items of an array.

Text, source code and templates use the same names for other things, so these
values stay:

- empty values, `null`, `true`, `false`, words such as `required`, `string`,
  `expired` or `password` itself, and labels and messages such as `"Enter your
  password"` or `"The password field must be at least 10 characters."`. These
  have the whole word for the secret. In a password field that is `password`,
  `passphrase`, `passcode` or `pwd`.
- placeholders: `${DB_PASSWORD}`, `{{ token }}`, `<token>`, `%s`, `[FILTERED]`
  and `********`.
- source code without quotes: `os.environ[...]` and dotted names of letters
  only, such as `settings.password`. After a space also function calls, types
  and variables. In a password field only those types and variables that are
  named like one, such as `SecretString`, `Option<String>` and `$password`:
  `password: SummerTime` and `password: $ecret` are redacted.
- the path in `PWD=/home/jo` and `OLDPWD=/home/jo`, and a number of up to three
  digits for names other than `password`, as in `token: 12`.
- a plain word that another word follows, when a space stands after the
  separator, as in `The secret: hard work and patience`. An unquoted passphrase
  of plain words, `password: correct horse battery`, looks the same and stays
  too.
- values of `session`, `session_id` and `access_key` with fewer than 16
  characters or without a digit.
- values of `auth` and `authorization` without a scheme that have fewer than 8
  characters or no digit, or that name a method, as in `auth: ok` and
  `auth: sha256`. Those of `x-auth` are always redacted.

The pattern does not see a secret without a separator (`the password is ...`,
`--password ...`), a name and value in separate fields
(`{"name": "password", "value": "..."}`) or values of XML elements.

#### Authorization Headers

`AuthorizationBasic` and `AuthorizationBearer` redact any value after an
`Authorization`, `Proxy-Authorization` or `auth` field name. Without that name
the value must look like a credential. `Basic` needs the Base64 of a
`user:password`, or random-looking text of 20 characters or more. `Bearer`
needs 16 characters with a letter and a digit, or the same random-looking text.
So `Basic knowledge of Rust` and `bearer of news` stay, and so does a short or
purely alphabetic token without its header name. Add such a token with
`secret(...)`. With another scheme after one of these names, such as `Token`,
`SecretField` redacts the credential. After a scheme that it does not know, such
as `OAuth` or `SSWS`, the credential needs 16 characters with a letter and a
digit, or parameters such as `key="..."`.

#### Private Keys

A complete private key block loses its body. Its BEGIN and END lines and the
text after it stay. A block without an END line, as in a truncated log field, is
redacted from BEGIN to the end of the value, or to the END line of another
private key type. That needs key material after BEGIN: Base64, possibly after
armor headers or wrapped in narrow lines. OpenPGP blocks also support a
repeated log prefixes such as `app | ` and `[INFO] ` on armor headers, body
and footer, as well as rendered line breaks such as `#012`.
More than 8 KiB of armor headers count as a key too. A header that is only
named in prose stays, also before a path or
the next field of a record, unless a full line of Base64 stands there. Key lines
of fewer than 16 characters that each start with a log prefix are not
recognized.

### PII Detection with Partial Masking

| Pattern | Detects | Masked output |
| --- | --- | --- |
| `SocialSecurityNumber` | US Social Security numbers | `***-**-****` |
| `PhoneNumber` | Phone numbers | `(***) ***-****` |
| `IpAddressV4` | IPv4 addresses | `***.***.***.***` |
| `IpAddressV6` | IPv6 addresses | `****:****:****:****:****:****:****:****` |
| `Iban` | International Bank Account Numbers | `********************` |

`EmailAddress` finds addresses in any script, also with an apostrophe before
the `@` or with `%40` for it. A change of script within the local part keeps
the entire name in the match, including adjacent letters without a separator.
It leaves `git@host:path` alone.

`PhoneNumber` redacts ten digits in groups, with an optional country code of 1,
and numbers of nine to fifteen digits after a `+`, each with its extension.
A bare run of digits stays, and so do seven-digit numbers and national numbers
outside North America.

`Iban` accepts compact and grouped numbers with the length of a registered
country and a correct checksum. The card patterns (American Express, Diners
Club, Discover, JCB, Mastercard, Troy, UnionPay and Visa) accept spaces, dashes
and dots between groups and require a correct Luhn checksum.

`SocialSecurityNumber` also redacts nine digits without separators. Exclude it
if your text has identifiers of that length.

The authorization detectors accept spaces, tabs and the escaped `\t` that
text formatters write in log fields. Bearer tokens can contain tildes.
The IPv6 detector preserves punctuation after compressed addresses, and leaves
paths in source code such as `db::add` alone.

Matches are collected against the same input before replacement. Overlapping
matches combine into one span. If the replacement texts disagree, the
scrubber uses its default marker for that span.

```rust
use scrubber::Scrubber;

let scrubber = Scrubber::builder()
    .only(["AuthorizationBearer", "IpAddressV6"])
    .build()
    .unwrap();

assert_eq!(
    scrubber.scrub(r"Authorization: Bearer\tdemo-token"),
    r"Authorization: Bearer\t**redacted**",
);
assert_eq!(
    scrubber.scrub("peer=2001:db8::1: connected"),
    "peer=****:****:****:****:****:****:****:****: connected",
);
```

### Differences from Laravel-Scrubber

35 of the patterns come from Laravel-Scrubber. They give the same result on its
samples, apart from these deliberate differences:

| Pattern | Laravel-Scrubber | Rust Scrubber |
| --- | --- | --- |
| Card patterns | Any digits with the right prefix, and any 17 characters that start with 34 or 37 at the end of a value. | Requires a Luhn checksum. Also finds dots between groups and more Discover prefixes. |
| `Iban` | Compact, without a checksum. | Compact or grouped, with the country's length and a checksum. |
| `PhoneNumber` | Seven or ten digits, with or without separators. | Ten digits in groups, or an international number with `+`, and the extension. |
| `SocialSecurityNumber` | Accepts one separator without the other. | Both or neither, so a ZIP+4 code stays. |
| `EmailAddress` | ASCII only. | Any script, apostrophes and `%40`. |
| `AuthorizationBasic`, `AuthorizationBearer` | Any word after `Basic` or `Bearer`. | After an authorization name, or if it looks like a credential. |
| `HerokuApiKey` | Any UUID. | `HRKU-` keys, and a UUID only after the word heroku. |
| `GoogleCaptcha` | Also any 40-character value that starts with 6. | `6L` and 38 characters. |
| `TwilioAccountSid`, `TwilioAppSid` | 32 letters, digits, dashes or underscores. | 32 hex digits. |
| Tokens with a vendor prefix | In any letter case, and some inside a longer word. | Case-sensitive, at the start of a word. A slug of lower-case words stays. |
| `JsonWebToken` | Three parts. | Also the five parts of an encrypted token. |
| `SlackToken`, `AnthropicApiKey`, `AwsAccessKey` | `xox` tokens, API keys and `AKIA`. | Also app tokens (`xapp-`), OAuth tokens and `ASIA`. |
| Private key patterns | Need an END line. | Also redact a block that was cut off. |
| `IpAddressV6` | Any valid address. | Leaves paths, slices and operators in source code. |

These patterns exist only here: `OpensshPrivateKey`, `EncryptedPrivateKey`,
`DsaPrivateKey`, `AwsSecretAccessKey`, `DinersCreditCard`, `GitlabToken`,
`HuggingFaceToken`, `JcbCreditCard`, `NpmToken`, `PypiToken`, `SecretField`,
`UnionPayCreditCard`, `UrlCredentials` and `VaultToken`.

### Excluding Built-in Patterns

Call `with_defaults()` followed by `.exclude("PhoneNumber")` to use the
collection without the phone number detector. Repeat `exclude` for each
pattern you want to skip. See [Extending the Scrubber](#extending-the-scrubber)
to add your own pattern.

## Environment Loader Filtering

`secret(...)` adds a known value as a literal, including byte strings. UTF-8
secrets match in any letter case, with accented letters composed or decomposed,
and also in their Rust Debug-escaped and JSON-escaped forms, including when a
formatter escapes a nested value twice. Overlapping forms of one secret
count as one hit. Adjacent occurrences count separately. Equivalent
registrations retain the escaped forms of each spelling. The first source
gets credit until a provider load. After a load, builder secrets take
priority, followed by provider secrets and then environment values.
A match that ends
inside a character takes all of it. A byte string that is not UTF-8 matches as
it is, apart from the case of ASCII letters. Load other representations, such
as Base64, explicitly when your application uses them.

`with_env(&EnvLoader::default())` loads values from the process environment.
By default, variable names ending in `token`, `key`, `secret`, or `password`
are selected. Globs match the entire name, ignore ASCII case, and support
`*` as a wildcard.

### Minimum Length

The environment loader skips blank values and values shorter than four
characters. Set `EnvLoader::min_length` to change the cutoff. A value of
`0` allows any nonblank value.

### Key Exclusions

Exclusion globs take precedence over includes. Set both filters on the
`EnvLoader` you pass to the builder.

```rust
use scrubber::{EnvLoader, Scrubber};

let loader = EnvLoader {
    key_globs: vec!["MYAPP_*_TOKEN".into(), "MYAPP_*_PASSWORD".into()],
    min_length: 6,
    exclusions: vec!["MYAPP_DEMO_TOKEN".into()],
};
let scrubber = Scrubber::builder()
    .env_values(&loader, [
        ("MYAPP_API_TOKEN".into(), "example-api-token".into()),
        ("MYAPP_DEMO_TOKEN".into(), "example-demo-token".into()),
    ])
    .build()
    .unwrap();

assert_eq!(
    scrubber.scrub("example-api-token example-demo-token"),
    "**redacted** example-demo-token",
);
```

The example uses `env_values(&loader, pairs)` with supplied name/value pairs.
Use `with_env(&loader)` to apply those filters to the process environment.

## About the Scrubber

### Secret Storage

Secrets are kept in memory for matching. Secret buffers are zeroized where
the library controls their allocation, and the library's Debug output omits
their values. The matcher and HTTP client can retain copies in memory.

### Pattern Failures

An invalid regex or duplicate pattern name returns a build error. If a guard
panics at runtime or the value exceeds 10,000 matches, the affected value is
replaced by the marker. The default reporter writes to stderr at most once
an hour per failing pattern. Override it with `on_failure`. A failed value
produces no hit statistics. In structured JSON, a failed key or leaf is
redacted independently of its siblings.

### Secret Manager Providers

Use a `SecretManager` to load external secrets as literal matches. Enable the
provider feature, add the provider to the manager, and call `load_secrets()`
on the built scrubber during startup. Loading is synchronous.

```bash
cargo add scrubber@1.0.0 --features gitlab
```

```rust
use scrubber::Scrubber;
use scrubber::secrets::{GitLab, GitLabConfig, LoadPolicy, SecretManager};

let mut config = GitLabConfig::from_env();
config.keys = vec!["DB_PASSWORD".into(), "API_TOKEN".into()];

let manager = SecretManager::new(LoadPolicy::default()).provider(GitLab::new(config));
let scrubber = Scrubber::builder()
    .with_defaults()
    .secret_manager(manager)
    .build()
    .unwrap();

let summary = scrubber.load_secrets().unwrap();
for warning in summary.warnings {
    eprintln!("{warning}");
}
```

Every built-in provider has a `from_env()` config constructor. Set `keys`
to specific names or use `["*"]`, the default, to discover keys. Give the
provider credentials permission to read those values and, for discovery, to
list them. A load summary lists the loaded names, giving duplicates numbered
suffixes, and returns warnings scrubbed with the loaded set.

#### Failure Handling

| Setting | Default | Behavior |
| --- | --- | --- |
| `continue_on_failure` | `true` | Retain successful results and return warnings for failed operations. A partial reload replaces the previous snapshot, so values omitted by the reload lose provider-backed coverage. |
| `retry_after_secs` | `30` | In strict mode, wait this long before calling providers again after a failure. Set to `0` for immediate retry eligibility. |
| `deadline` | 300 seconds | Stop starting more work after the deadline. An in-flight request keeps its own timeout. |

Before the first successful load, the scrubber emits the redaction marker for
every value. During a reload, it uses the previous snapshot until the load
finishes.

> **Important** The default policy can install an empty set when every
> provider fails. Check `summary.warnings` after each load. If your
> application requires provider-backed redaction, use strict mode.

```rust
use scrubber::secrets::{GitLab, GitLabConfig, LoadPolicy, SecretManager};

let policy = LoadPolicy {
    continue_on_failure: false,
    ..LoadPolicy::default()
};
let manager = SecretManager::new(policy).provider(GitLab::new(GitLabConfig::from_env()));
```

Pass this manager to the builder as in the GitLab example above.
After a strict load fails, subsequent scrubs emit the marker for every
value. Retry with `load_secrets()` after the backoff expires. A successful
load restores normal scrubbing. The manager does not retry automatically.

A listed secret with nothing to read is not a failure and is skipped
quietly in both modes: a Vault KV v2 secret whose current version is deleted
or destroyed, a disabled Azure secret, or a GCP secret whose latest version
is missing, disabled or destroyed. Named in `keys`, it is a failure:
`no current version`, or HTTP 403 from Azure.

Strict mode handles reported provider failures. A successful response may
still load no values. For example, GitLab can withhold a variable value,
Azure can return an empty value, and a GCP response can omit the payload.
If your application requires specific secrets, check `summary.names` after
each load before allowing the application to log.

#### Short Values

`LoadPolicy::min_length` defaults to `0`, so short nonblank provider values
can match even inside unrelated text. Set a positive minimum to skip values
shorter than that many characters. This setting is independent of the
[environment loader minimum](#minimum-length).

Newlines at the end of a value, as `echo` or a file leaves them, are
ignored: the value is matched, and measured, without them. A log line that
holds the value with its newline is redacted too.

#### GitLab CI/CD Variables

Enable `gitlab` and construct `GitLab` with `GitLabConfig::from_env()` as shown
in the [provider setup](#secret-manager-providers). Set `GITLAB_PROJECT_ID`
to a numeric ID or project path and set `GITLAB_TOKEN`. An empty project
fails with `project not configured` before any request. For a self-hosted
instance, set `config.host` to its URL. The default is `https://gitlab.com`.

Wildcard discovery follows up to 200 pages. GitLab's next-page link names
the host in its `external_url` setting, which behind a proxy is not the one
you configured, so only the link's query is used, on the configured host and
path. The token is never sent anywhere else.

A variable defined in several environment scopes can't be read by its key
alone (GitLab answers HTTP 409). Add the scope to the key as a query, such
as `DB_PASSWORD?filter[environment_scope]=production`.

#### HashiCorp Vault

Enable `vault` and construct `Vault` with `VaultConfig::from_env()`.
Set `VAULT_TOKEN` and use `VAULT_ADDR` for the server URL, which defaults
to `http://127.0.0.1:8200`. Select the mount, directory, and namespace with
`VAULT_ENGINE`, `VAULT_PATH`, and `VAULT_NAMESPACE`. The mount defaults
to `secret`, and `VAULT_KV_VERSION` defaults to `2`. Keys are relative to the
configured directory. Wildcard discovery descends up to 10 directory levels.
A key that ends in `?version=N`, such as `app/db?version=2`, reads that KV v2
version. Any other `?` in a key is part of the secret's name.

| Operation | Expected Vault response | Empty result |
| --- | --- | --- |
| KV v1 read | Object at `data` | `{}` or `null` at `data` |
| KV v2 read | Object at `data.data` | `{}` or `null` at `data.data` |
| Directory listing | Array at `data.keys` | `[]` at `data.keys` |

A missing field or an unexpected type is a provider failure even when Vault
returns HTTP 200. In continue mode the manager returns a warning. In strict
mode it fails the load and replaces subsequent output with the marker until
a load succeeds.

#### Azure Key Vault

Enable `azure` and construct `Azure` with `AzureConfig::from_env()`.
Set `AZURE_VAULT_URL` to your vault URL. The provider selects authentication
in this order.

1. **Direct access token** from `AZURE_VAULT_ACCESS_TOKEN`.
2. **Managed identity** through `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`
   or through Azure IMDS. Set `MSI_ENDPOINT` to select IMDS without probing.
3. **Client credentials** from `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and
   `AZURE_CLIENT_SECRET` when neither of the preceding methods is selected.

#### Google Cloud Secret Manager

Enable `gcp` and construct `Gcp` with `GcpConfig::from_env()`.
Set `GOOGLE_CLOUD_PROJECT`. The provider uses `GOOGLE_SECRET_MANAGER_TOKEN`
when supplied and otherwise requests a token from the metadata server for
the default service account. Each read uses the latest secret version.

#### JSON Secret Values

Providers flatten JSON objects and arrays to a maximum nesting depth of 10.
They load string leaves as decoded text and number leaves as their original
numeric text. GitLab, Azure, and GCP also retain the original nonempty object
or array as a literal. Vault loads the individual fields. The minimum length
applies independently to each loaded value. For example, a secret named
`database-config` might contain the following object.

```json
{
  "host": "db.example.com",
  "credentials": {
    "password": "example-only-password"
  }
}
```

The leaf values are named `database-config.host` and
`database-config.credentials.password`. Each one is scrubbed wherever its
value appears, even by itself.

## Extending the Scrubber

Use `RegexPattern` to add a named application-specific rule next to the
defaults. Rust regex syntax supports capture groups. Use `redact_group(n)` to
replace just one capture and `replacement(...)` to give that pattern its own
literal marker.

```rust
use scrubber::{RegexPattern, Scrubber, all_passed};

let pattern = RegexPattern::new("DoorCode", r"door code (?:is )?([0-9]{4,8})")
    .redact_group(1)
    .testable("door code 4821");

let scrubber = Scrubber::builder()
    .with_defaults()
    .pattern(pattern)
    .build()
    .unwrap();

assert_eq!(
    scrubber.scrub("The door code is 4821, password=demo-pass"),
    "The door code is **redacted**, password=**redacted**",
);
assert!(all_passed(&scrubber.validate()));
```

Use `guard(...)` to apply custom checks to a candidate before it counts as a
match. For matches inferred from JSON keys, the guard sees the decoded field
as `key=value` with regex captures from that text. Keep guarded matches bounded
in length so a series of rejected candidates stays inexpensive to scan.

### Validating Regex Patterns

Run `Scrubber::validate()` to check each pattern against its test string, or
use the CLI to check the built-in patterns and environment literals selected
for that run.

```bash
scrubber --only EmailAddress --only JsonWebToken --validate
```

```text
PASS   EmailAddress  Matched its testable string
PASS   JsonWebToken  Matched its testable string
```

- `PASS` means the test string matched.
- `WARN` means the test string matches and the replacement contains a
  backreference token. The scrubber inserts that token literally.
- `FAIL` means the test string is missing or yields no match.
- `ERROR` means the check could not complete, for example because a guard
  panicked or configured secrets have yet to load.

`all_passed` accepts `PASS` and `WARN`.

## Testing

Run the workspace tests from a checkout. Provider tests use local mock
servers and require no cloud credentials.

```bash
cargo test --locked --workspace --all-features
cargo test --locked -p scrubber --features json,tracing,log
```

Or run the full suite with Docker Compose.

```bash
docker compose run --rm rust-scrubber cargo test --locked --workspace --all-features
```

The built-in tests include fixtures generated by Laravel-Scrubber's PHP
matcher. The Rust collection also includes OpenSSH, encrypted PKCS#8, and
DSA private-key patterns.

Build the API documentation locally with all integrations enabled.

```bash
cargo doc --locked -p scrubber --all-features --no-deps --open
```

See the [contribution guide](https://github.com/YorCreative/Rust-Scrubber/blob/main/CONTRIBUTING.md)
and [changelog](https://github.com/YorCreative/Rust-Scrubber/blob/main/CHANGELOG.md).
To report a vulnerability, follow the
[security policy](https://github.com/YorCreative/Rust-Scrubber/blob/main/SECURITY.md).

## Credits

- [Yorda](https://github.com/yordadev)
- [All Contributors](https://github.com/YorCreative/Rust-Scrubber/graphs/contributors)

### Special Thanks

- [Andrés Testi](https://github.com/andytesti)

## License

Copyright (c) 2026 YorCreative. Licensed under the
[Apache License, Version 2.0](https://github.com/YorCreative/Rust-Scrubber/blob/main/LICENSE.md).
