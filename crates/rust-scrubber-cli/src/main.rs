mod run;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use lexopt::prelude::*;

use run::{CliError, Options, Outcome};

const HELP: &str = "\
Scrub secrets and personal data from text on stdin.

Usage: scrubber [OPTIONS] < input > output

Options:
      --only NAME            Use only this built-in pattern (repeatable)
      --exclude NAME         Leave out this built-in pattern (repeatable)
      --secret-from-env VAR  Also scrub the value of environment variable VAR (repeatable)
      --env-loader           Also scrub values of variables named *token, *key, *secret, *password
      --redaction TEXT       Replacement text (default: **redacted**)
      --whole                Read all of stdin (no size limit) as one value
      --validate             Check the patterns, print a table, exit 1 if any FAIL or ERROR
  -h, --help                 Print this help
  -V, --version              Print the version

Input is read line by line; private key blocks (BEGIN ... END) are joined and
scrubbed whole. Select at least one pattern or literal secret. Unknown pattern
names are errors. ANSI colour codes are removed before scrubbing.
";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run(Options),
    Help,
    Version,
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

fn map_lexopt(error: lexopt::Error) -> CliError {
    match error {
        lexopt::Error::UnexpectedArgument(_) => usage("unexpected argument"),
        lexopt::Error::UnexpectedOption(_) => usage("unknown option"),
        lexopt::Error::UnexpectedValue { option, .. } => {
            usage(format!("option '{option}' takes no value"))
        }
        lexopt::Error::NonUnicodeValue(_) => usage("argument is not valid unicode"),
        error @ lexopt::Error::MissingValue { .. } => usage(error.to_string()),
        lexopt::Error::ParsingFailed { .. } | lexopt::Error::Custom(_) => usage("invalid argument"),
    }
}

fn string_value(parser: &mut lexopt::Parser) -> Result<String, CliError> {
    parser
        .value()
        .map_err(map_lexopt)?
        .into_string()
        .map_err(|_| usage("argument is not valid unicode"))
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, CliError> {
    let mut parser = lexopt::Parser::from_args(args);
    let mut options = Options::default();
    while let Some(arg) = parser.next().map_err(map_lexopt)? {
        match arg {
            Long("only") => options.only.push(string_value(&mut parser)?),
            Long("exclude") => options.exclude.push(string_value(&mut parser)?),
            Long("secret-from-env") => options.secret_env.push(string_value(&mut parser)?),
            Long("env-loader") => options.env_loader = true,
            Long("redaction") => {
                let marker = string_value(&mut parser)?;
                // One line in gives one line out only if the marker has no
                // line break.
                if marker.contains(['\r', '\n']) {
                    return Err(usage("--redaction value must not contain a line break"));
                }
                options.redaction = Some(marker);
            }
            Long("whole") => options.whole = true,
            Long("validate") => options.validate = true,
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Value(_) => return Err(usage("unexpected argument")),
            other => return Err(map_lexopt(other.unexpected())),
        }
    }
    Ok(Command::Run(options))
}

fn exit_code(outcome: &Outcome) -> i32 {
    match outcome {
        Outcome::Success | Outcome::BrokenPipe => 0,
        Outcome::ValidateFailed => 1,
        Outcome::Error(_) => 2,
    }
}

fn write_stdout(text: &str) -> Outcome {
    run::write_flush(&mut io::stdout().lock(), text.as_bytes())
}

fn execute(args: impl IntoIterator<Item = OsString>) -> Outcome {
    match parse(args) {
        Ok(Command::Help) => write_stdout(HELP),
        Ok(Command::Version) => write_stdout(&format!("scrubber {}\n", env!("CARGO_PKG_VERSION"))),
        Ok(Command::Run(options)) => run::run(&options),
        Err(error) => Outcome::Error(error),
    }
}

fn report(error: &CliError) {
    let mut text = format!("error: {error}\n");
    if matches!(error, CliError::Usage(_)) {
        text.push_str("Run 'scrubber --help' for usage.\n");
    }
    // Nothing useful can be done if stderr itself is closed.
    let _ = io::stderr().lock().write_all(text.as_bytes());
}

fn main() -> ExitCode {
    let outcome = execute(std::env::args_os().skip(1));
    if let Outcome::Error(error) = &outcome {
        report(error);
    }
    ExitCode::from(exit_code(&outcome) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn repeated_flags_and_equals_form_parse() {
        let command = parse(args(&[
            "--only",
            "a",
            "--only=b",
            "--exclude",
            "c",
            "--exclude=d",
            "--secret-from-env",
            "X",
            "--secret-from-env=Y",
            "--env-loader",
            "--redaction=[x]",
            "--whole",
            "--validate",
        ]))
        .unwrap();
        let expected = Options {
            only: strings(&["a", "b"]),
            exclude: strings(&["c", "d"]),
            secret_env: strings(&["X", "Y"]),
            env_loader: true,
            redaction: Some("[x]".to_string()),
            whole: true,
            validate: true,
        };
        assert_eq!(command, Command::Run(expected));
    }

    #[test]
    fn no_arguments_gives_default_options() {
        assert_eq!(parse(args(&[])).unwrap(), Command::Run(Options::default()));
    }

    #[test]
    fn help_and_version_flags() {
        assert_eq!(parse(args(&["-h"])).unwrap(), Command::Help);
        assert_eq!(parse(args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse(args(&["-V"])).unwrap(), Command::Version);
        assert_eq!(parse(args(&["--version"])).unwrap(), Command::Version);
    }

    #[test]
    fn a_positional_argument_error_omits_the_value() {
        let error = parse(args(&["hunter2"])).unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert_eq!(error.to_string(), "unexpected argument");
    }

    #[test]
    fn a_value_on_a_flag_error_omits_the_value() {
        let error = parse(args(&["--whole=hunter2"])).unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert_eq!(error.to_string(), "option '--whole' takes no value");
    }

    #[test]
    fn an_unknown_option_error_omits_the_option_and_value() {
        let error = parse(args(&["--secret=hunter2"])).unwrap_err();
        assert_eq!(error.to_string(), "unknown option");
    }

    #[test]
    fn a_missing_value_is_a_usage_error() {
        assert!(matches!(
            parse(args(&["--only"])).unwrap_err(),
            CliError::Usage(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_non_unicode_value_error_omits_the_value() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(b"hunter2\xff".to_vec());
        let error = parse([OsString::from("--only"), bad]).unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn exit_codes_map_every_outcome() {
        assert_eq!(exit_code(&Outcome::Success), 0);
        assert_eq!(exit_code(&Outcome::ValidateFailed), 1);
        assert_eq!(exit_code(&Outcome::BrokenPipe), 0);
        for error in [
            CliError::Usage(String::new()),
            CliError::Build(String::new()),
            CliError::Env(String::new()),
            CliError::Io(String::new()),
        ] {
            assert_eq!(exit_code(&Outcome::Error(error)), 2);
        }
    }

    #[test]
    fn help_text_ends_with_a_newline_and_names_every_flag() {
        for flag in [
            "--only",
            "--exclude",
            "--secret-from-env",
            "--env-loader",
            "--redaction",
            "--whole",
            "--validate",
            "--help",
            "--version",
        ] {
            assert!(HELP.contains(flag), "{flag}");
        }
        assert!(HELP.ends_with("before scrubbing.\n"));
    }
}
