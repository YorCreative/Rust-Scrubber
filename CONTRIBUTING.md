# Contributing

Contributions are **welcome** and will be fully **credited**.

Please read and understand the contribution guide before creating an issue or pull request.

## Etiquette

This project is open source, and as such, the maintainers give their free time to build and maintain the source code
held within. They make the code freely available in the hope that it will be of use to other developers. It would be
extremely unfair for them to suffer abuse or anger for their hard work.

Please be considerate towards maintainers when raising issues or presenting pull requests. Let's show the
world that developers are civilized and selfless people.

It's the duty of the maintainer to ensure that all submissions to the project are of sufficient
quality to benefit the project. Many developers have different skillsets, strengths, and weaknesses. Respect the maintainer's decision, and do not be upset or abusive if your submission is not used.

## Viability

When requesting or submitting new features, first consider whether it might be useful to others. Open
source projects are used by many developers, who may have entirely different needs to your own. Think about
whether or not your feature is likely to be used by other users of the project.

## Procedure

Before filing an issue:

- Attempt to replicate the problem, to ensure that it wasn't a coincidental incident.
- Check to make sure your feature suggestion isn't already present within the project.
- Check the pull requests tab to ensure that the bug doesn't have a fix in progress.
- Check the pull requests tab to ensure that the feature isn't already in progress.

Before submitting a pull request:

- Check the codebase to ensure that your feature doesn't already exist.
- Check the pull requests to ensure that another person hasn't already submitted the feature or fix.

## Requirements

If the project maintainer has any additional requirements, you will find them listed here.

- **rustfmt and clippy** - run `cargo fmt` and `cargo clippy --workspace --all-targets --all-features -- -D warnings`.

- **Add tests!** - Your patch won't be accepted if it doesn't have tests.

- **Document any change in behaviour** - Make sure the `README.md` and any other relevant documentation are kept up-to-date.

- **Consider our release cycle** - We try to follow [SemVer v2.0.0](http://semver.org/). Randomly breaking public APIs is not an option.

- **One pull request per feature** - If you want to do more than one thing, send multiple pull requests.

- **Send coherent history** - Make sure each individual commit in your pull request is meaningful. If you had to make multiple intermediate commits while developing, please [squash them](http://www.git-scm.com/book/en/v2/Git-Tools-Rewriting-History#Changing-Multiple-Commit-Messages) before submitting.

## Benchmarks

Run the core benchmark on an idle machine with the same Rust toolchain for
each revision.

```bash
cargo bench --locked -p scrubber --features json --bench scrub
```

The first five cases use the full default detector set. The remaining cases
run one detector at a time on its validation sample. The benchmark checks
outputs before timing, warms each case and reports the median of nine batch
averages in nanoseconds per call. Setup and JSON parsing are excluded.

## Release checks

Run these checks from a clean checkout of the release commit with stable Rust.
The provider tests start local HTTP servers. They require no cloud credentials.

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
cargo test --locked --workspace --all-features
cargo test --locked -p scrubber --features json,tracing,log
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --locked --workspace --all-features --no-deps
cargo package --locked -p scrubber -p scrubber-cli -p scrubber-laravel
```

Packaging the crates together lets Cargo verify the CLI and the Laravel crate
against the local library package before any crate is published. CI also runs
the tests of the library and the CLI on Rust 1.85, and those of the Laravel
crate on Rust 1.99, which its framework needs. It checks individual features
and audits the locked dependencies. Test the Laravel crate with
`cargo test -p scrubber-laravel`, without naming a test: only then does Cargo
rebuild the example application that the tests run.

If you package several revisions with the same version, Cargo can reuse an
earlier local copy of the library. Use a fresh target directory for that
check by adding `--target-dir "$(mktemp -d)"` to the package command.

All three crates inherit the workspace version. Update that version and the
`scrubber` dependency in both the CLI and Laravel manifests. Refresh the
lockfile, READMEs and [changelog](CHANGELOG.md). Publish `scrubber` first.
Once crates.io lists that version, publish `scrubber-cli` and verify the
installation and `scrubber --validate` from the README.

Publish `scrubber-laravel` at the same workspace version once `scrubber`
is available. Verify its installation and provider registration in a new
Laravel for Rust 0.4 application.

**Happy coding**!
