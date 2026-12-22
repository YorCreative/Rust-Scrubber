//! What an application's channels write, read from a real process.

use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use serde_json::Value;

const MARKER: &str = "**redacted**";

/// The library's own sample of a GitHub token.
fn token() -> String {
    let pattern = scrubber::patterns::all()
        .into_iter()
        .find(|pattern| pattern.name() == "GithubPersonalAccessToken")
        .expect("a built-in pattern");
    pattern.testable_string().expect("a sample").to_owned()
}

/// The fixture application, in a directory of its own.
struct App {
    directory: tempfile::TempDir,
    command: Command,
}

/// What a run of the application left behind.
struct Run {
    status: ExitStatus,
    stderr: String,
    stdout: String,
    daily: String,
}

impl App {
    fn new(command: &[&str]) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let mut process = Command::new(binary());
        process
            .args(command)
            .current_dir(directory.path())
            .env_clear()
            .env("LOGGED", token())
            .env("QUEUE_CONNECTION", "sync")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self {
            directory,
            command: process,
        }
    }

    fn env(mut self, key: &str, value: &str) -> Self {
        self.command.env(key, value);
        self
    }

    fn envs(self, vars: &[(&str, &str)]) -> Self {
        vars.iter()
            .fold(self, |app, (key, value)| app.env(key, value))
    }

    fn run(mut self) -> Run {
        let child = self.command.spawn().expect("the application runs");
        self.finish(child)
    }

    fn finish(&self, child: std::process::Child) -> Run {
        let output = child.wait_with_output().expect("the application ends");
        Run {
            status: output.status,
            stderr: String::from_utf8(output.stderr).expect("text"),
            stdout: String::from_utf8(output.stdout).expect("text"),
            daily: daily(self.directory.path()),
        }
    }
}

impl Run {
    fn channels(&self) -> [(&str, &str); 3] {
        [
            ("stderr", &self.stderr),
            ("stdout", &self.stdout),
            ("daily", &self.daily),
        ]
    }
}

/// Cargo builds the example for `cargo test`, in the target directory that
/// also holds this test's own binary.
fn binary() -> PathBuf {
    let test = std::env::current_exe().expect("this test's path");
    test.ancestors()
        .map(|directory| directory.join("examples/scrubbed-app"))
        .find(|path| path.exists())
        .expect("the fixture; build it with `cargo build -p scrubber-laravel --examples`")
}

fn daily(directory: &Path) -> String {
    let Ok(files) = std::fs::read_dir(directory.join("storage/logs")) else {
        return String::new();
    };
    files
        .map(|file| std::fs::read_to_string(file.expect("a file").path()).expect("text"))
        .collect()
}

fn line<'a>(output: &'a str, text: &str) -> &'a str {
    output
        .lines()
        .find(|line| line.contains(text))
        .unwrap_or_else(|| panic!("no line has `{text}` in:\n{output}"))
}

fn json(output: &str) -> Vec<Value> {
    output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
        .collect()
}

/// JSON lines without what differs from run to run.
fn comparable(output: &str) -> Vec<Value> {
    let mut lines = json(output);
    for line in &mut lines {
        assert!(line["time"].take().is_string());
        for id in ["/request/id", "/job/id"] {
            if let Some(id) = line.pointer_mut(id) {
                assert!(id.take().is_string());
            }
        }
        if let Some(duration) = line.pointer_mut("/fields/duration_ms") {
            assert!(duration.take().is_number());
            let message = line["message"].as_str().expect("a message");
            line["message"] = message.rsplit_once(' ').expect("a duration").0.into();
        }
    }
    lines
}

#[test]
fn no_channel_writes_a_secret_however_it_was_logged() {
    for format in ["text", "json"] {
        let app = App::new(&["leak"]).envs(&[
            ("LOG_CHANNEL", "stderr,stdout,daily"),
            ("LOG_FORMAT", format),
            ("LOG_LEVEL", "info,ureq_proto=trace,other=trace"),
        ]);

        let run = app.run();

        assert!(run.status.success(), "{}", run.stderr);
        for (channel, output) in run.channels() {
            assert!(
                !output.contains(&token()),
                "{format} on {channel}:\n{output}"
            );
            assert!(
                !output.contains("hidden-value"),
                "{format} on {channel}:\n{output}"
            );
            assert!(
                !output.contains("wire dump 67"),
                "{format} on {channel}:\n{output}"
            );
            assert!(
                !output.contains("too quiet"),
                "{format} on {channel}:\n{output}"
            );
            for (kept, scrubbed) in [
                ("early", 1),
                ("as message", 2),
                ("as field", 2),
                ("in span", 3),
                ("as error", 2),
                ("through log", 2),
                ("not a wire dump", 1),
            ] {
                let line = line(output, kept);
                assert_eq!(
                    line.matches(MARKER).count(),
                    scrubbed,
                    "{format} on {channel}: {line}"
                );
            }
            assert!(
                line(output, "as field").contains("acme"),
                "{format} on {channel}"
            );
        }
    }
}

#[test]
fn a_text_line_reads_like_the_frameworks() {
    let app = App::new(&["leak"]).env("LOGGED", "harmless");

    let run = app.run();

    let (time, rest) = line(&run.stderr, "as field")
        .split_once(' ')
        .expect("a time");
    assert!(time.ends_with('Z') && time.contains('T'), "{time}");
    assert_eq!(
        rest,
        " INFO command{command=leak}: scrubbed_app: as field value=harmless count=3 \
         tenant=acme note=\"in context harmless\""
    );
    assert!(!run.stderr.contains('\u{1b}'), "no colors");
}

/// Runs `lines` with the scrubber on and off, requires the same lines, and
/// returns them.
fn lines_the_scrubber_leaves_alone(lines: impl Fn(&str) -> Vec<Value>) -> Vec<Value> {
    let [scrubbed, frameworks] = ["true", "false"].map(lines);
    assert_eq!(scrubbed, frameworks);
    frameworks
}

#[test]
fn json_lines_equal_the_frameworks() {
    for command in ["leak", "work", "shapes"] {
        let lines = |enabled: &str| {
            let run = App::new(&[command])
                .envs(&[
                    ("LOGGED", "harmless"),
                    ("LOG_FORMAT", "json"),
                    ("SCRUBBER_ENABLED", enabled),
                ])
                .run();
            comparable(&run.stderr)
        };

        let frameworks = lines_the_scrubber_leaves_alone(lines);

        assert!(frameworks.len() > 1);
    }
}

#[test]
fn wide_numbers_stay_numbers_in_json_lines() {
    let run = App::new(&["shapes"]).env("LOG_FORMAT", "json").run();

    let lines = json(&run.stderr);
    let fields = &lines
        .iter()
        .find(|line| line["message"] == "wide numbers")
        .expect("the line")["fields"];

    assert_eq!(fields["elapsed"], 42);
    assert_eq!(fields["offset"], -42);
    assert_eq!(fields["huge"], u128::MAX.to_string());
}

/// A bare value with a space or `=` would read like more fields.
#[test]
fn text_fields_are_quoted_like_the_frameworks() {
    let [scrubbed, frameworks] = ["true", "false"].map(|enabled| {
        let run = App::new(&["shapes"]).env("SCRUBBER_ENABLED", enabled).run();
        ["wide numbers", "shown values", "file lacks"].map(|message| {
            let (_, rest) = line(&run.stderr, message).split_once(' ').expect("a time");
            rest.to_owned()
        })
    });

    assert_eq!(scrubbed, frameworks);
    assert!(
        scrubbed[1].contains(r#" step="charge card" empty="" query="a=b c=d" "#),
        "{}",
        scrubbed[1]
    );
}

#[test]
fn a_served_requests_json_lines_equal_the_frameworks() {
    let lines = |enabled: &str| {
        let app = App::new(&["serve"]).envs(&[
            ("LOGGED", "harmless"),
            ("LOG_CHANNEL", "stdout"),
            ("LOG_FORMAT", "json"),
            ("SCRUBBER_ENABLED", enabled),
        ]);
        comparable(&serve(app, "/api/orders/7").0.stdout)
    };

    let frameworks = lines_the_scrubber_leaves_alone(lines);

    assert!(
        frameworks
            .iter()
            .any(|line| line["fields"]["status"] == 200)
    );
}

#[test]
fn channels_set_in_code_keep_their_own_level_and_format() {
    let app = App::new(&["leak"]).env("SETUP", "channels-in-code");

    let run = app.run();

    assert!(line(&run.stderr, "as message").contains(MARKER));
    let stdout = json(&run.stdout);
    assert_eq!(
        stdout.len(),
        3,
        "early, the error and the warning: {}",
        run.stdout
    );
    assert!(!run.stdout.contains(&token()));
}

#[test]
fn a_channel_that_is_not_selected_stays_with_the_framework() {
    let app = App::new(&["leak"]).envs(&[
        ("LOG_CHANNEL", "stderr,daily"),
        ("SCRUBBER_CHANNELS", "daily"),
    ]);

    let run = app.run();

    assert!(line(&run.stderr, "as message").contains(&token()));
    assert!(line(&run.daily, "as message").contains(MARKER));
    assert!(!run.daily.contains(&token()));
}

#[test]
fn the_daily_channel_keeps_the_configured_number_of_files() {
    let app = App::new(&["leak"]).envs(&[("LOG_CHANNEL", "daily"), ("LOG_DAILY_DAYS", "2")]);
    let logs = app.directory.path().join("storage/logs");
    std::fs::create_dir_all(&logs).expect("a directory");
    for day in ["01", "02", "03"] {
        std::fs::write(logs.join(format!("laravel.2020-01-{day}.log")), "").expect("a file");
    }
    let kept = app.directory.path().join("storage/logs");
    let App {
        directory,
        mut command,
    } = app;

    command.output().expect("the application runs");

    assert_eq!(std::fs::read_dir(kept).expect("files").count(), 2);
    drop(directory);
}

#[test]
fn environment_values_and_custom_patterns_are_scrubbed() {
    let app = App::new(&["leak"]).env("LOGGED", "order-123456 by plain-words-only, null");
    std::fs::write(
        app.directory.path().join(".env"),
        "PAYMENT_TOKEN=plain-words-only\nMAIL_PASSWORD=null\nLOG_CHANNEL=stdout",
    )
    .expect("a file");

    let run = app.run();

    let message = line(&run.stdout, "as message");
    assert!(
        message.contains(&format!("as message {MARKER} by {MARKER}, null")),
        "{message}"
    );
}

#[test]
fn a_weak_environment_value_does_not_damage_the_lines() {
    for (value, shown) in [
        ("info", "info"),
        ("password", "password"),
        ("2026", "2026"),
        ("ab1-xy7", "ab1-xy7"),
        ("ab1-xy78", MARKER),
        ("abcdefghijklmno", "abcdefghijklmno"),
        ("abcdefghijklmnop", MARKER),
        ("lettersonlysecret", MARKER),
        ("zq9w-34e", MARKER),
    ] {
        let app = App::new(&["leak"]).envs(&[
            ("LOG_FORMAT", "json"),
            ("LOGGED", value),
            ("DB_PASSWORD", value),
        ]);

        let run = app.run();

        let lines = json(&run.stderr);
        let message = format!("as message {shown}");
        let line = lines.iter().find(|line| line["message"] == message);
        assert_eq!(
            line.unwrap_or_else(|| panic!("{value}:\n{}", run.stderr))["level"],
            "info",
            "{value}"
        );
    }
}

#[test]
fn the_configured_patterns_and_marker_are_used() {
    let app = App::new(&["leak"]).envs(&[
        ("LOGGED", "help@example.com 203.0.113.7 order-123456"),
        ("SCRUBBER_PATTERNS", "EmailAddress,IpAddressV4"),
        ("SCRUBBER_EXCLUDE", "IpAddressV4"),
        ("SCRUBBER_REDACTION", "[gone]"),
    ]);

    let run = app.run();

    let message = line(&run.stderr, "as message");
    assert!(
        message.contains("as message [gone] 203.0.113.7 [gone]"),
        "{message}"
    );
}

#[test]
fn every_line_is_written_before_the_process_ends() {
    let mut app = App::new(&["flood"]).env("LOG_CHANNEL", "stderr,daily");

    let child = app.command.spawn().expect("the application runs");
    let logged = || daily(app.directory.path()).matches("long line").count() == 40;
    retry(|| logged().then_some(())).expect("every line in the file");
    // Most of them wait for this pipe. An application that doesn't wait for
    // its writers gets the time to end without them.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let run = app.finish(child);

    for output in [&run.stderr, &run.daily] {
        let lines = output.lines().filter(|line| line.contains("long line"));
        assert_eq!(lines.count(), 40);
    }
}

#[test]
fn a_served_requests_lines_are_scrubbed_and_name_the_request() {
    let app = App::new(&["serve"]).env("LOG_FORMAT", "json");

    let (run, response) = serve(app, &format!("/api/orders/{}", token()));

    assert!(response.ends_with("shipped"), "{response}");
    assert!(run.status.success());
    assert!(!run.stderr.contains(&token()), "{}", run.stderr);
    for text in ["shipped to", "GET /api/orders"] {
        let line: Value = serde_json::from_str(line(&run.stderr, text)).expect("JSON");
        assert_eq!(line["request"]["method"], "GET");
        assert_eq!(line["request"]["route"], "/api/orders/{order}");
        assert_eq!(line["request"]["path"], format!("/api/orders/{MARKER}"));
        assert!(line["request"]["id"].is_string());
    }
}

/// Serve one request, and stop the application.
fn serve(app: App, path: &str) -> (Run, String) {
    let port = free_port();
    let mut app = app.env("APP_ENV", "local");
    app.command.args(["--port", &port]);
    let child = app.command.spawn().expect("the application runs");

    let response = get(&port, path);
    let stopped = Command::new("sh")
        .args(["-c", &format!("kill -TERM {}", child.id())])
        .status();

    assert!(stopped.expect("sh runs").success());
    (app.finish(child), response)
}

fn free_port() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
    listener
        .local_addr()
        .expect("an address")
        .port()
        .to_string()
}

/// The response to a request, once the server answers.
fn get(port: &str, path: &str) -> String {
    let request = || {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )?;
        std::io::read_to_string(stream)
    };
    retry(|| request().ok()).expect("the server answers")
}

/// What `attempt` returns, once it does, or nothing after ten seconds.
fn retry<T>(attempt: impl Fn() -> Option<T>) -> Option<T> {
    (0..200).find_map(|_| {
        attempt().or_else(|| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            None
        })
    })
}

#[test]
fn an_application_that_cant_scrub_its_channels_does_not_start() {
    let cases = [
        (
            "no take_channels",
            ("SETUP", "no-take"),
            "add `.with_config(scrubber_laravel::take_channels)`",
        ),
        (
            "no provider",
            ("SETUP", "no-provider"),
            "needs the `ScrubberServiceProvider`",
        ),
        (
            "channels changed later",
            ("SETUP", "channels-after"),
            "still writes the `stderr` channel",
        ),
        (
            "a subscriber of its own",
            ("SETUP", "own-subscriber"),
            "logger isn't installed",
        ),
        (
            "a channel listed twice",
            ("LOG_CHANNEL", "stdout,stdout"),
            "`stdout` channel; list it once",
        ),
        (
            "the Cloud socket",
            ("LOG_CHANNEL", "laravel-cloud-socket"),
            "only the framework can write",
        ),
        (
            "an unknown channel",
            ("SCRUBBER_CHANNELS", "dialy"),
            "SCRUBBER_CHANNELS is invalid",
        ),
        (
            "a channel in capitals",
            ("SCRUBBER_CHANNELS", "Stderr"),
            "write `stderr`",
        ),
        (
            "an unknown pattern",
            ("SCRUBBER_PATTERNS", "Emial"),
            "unknown built-in pattern \"Emial\"",
        ),
        (
            "an unknown exclusion",
            ("SCRUBBER_EXCLUDE", "Emial"),
            "SCRUBBER_EXCLUDE names `Emial`",
        ),
        (
            "an invalid switch",
            ("SCRUBBER_ENABLED", "maybe"),
            "SCRUBBER_ENABLED",
        ),
    ];
    for (case, (name, value), reason) in cases {
        let app = App::new(&["leak"])
            .env("LOG_CHANNEL", "stderr,stdout,daily")
            .env(name, value);

        let run = app.run();

        assert!(!run.status.success(), "{case} started");
        assert!(run.stderr.contains(reason), "{case}:\n{}", run.stderr);
        for (channel, output) in run.channels() {
            assert!(!output.contains(&token()), "{case} on {channel}:\n{output}");
        }
    }
}

#[test]
fn an_application_whose_log_files_cant_be_written_does_not_start() {
    let app = App::new(&["leak"]).env("LOG_CHANNEL", "daily");
    std::fs::write(app.directory.path().join("storage"), "not a directory").expect("a file");

    let run = app.run();

    assert!(!run.status.success());
    assert!(
        run.stderr.contains("log files can't be written in"),
        "{}",
        run.stderr
    );
}

#[test]
fn switched_off_the_framework_writes_its_channels_itself() {
    let app = App::new(&["leak"]).env("SCRUBBER_ENABLED", "false");

    let run = app.run();

    assert!(run.status.success(), "{}", run.stderr);
    assert!(line(&run.stderr, "as message").contains(&token()));
}

/// Run `scrubber:test` with `text` on stdin.
fn preview(text: &str) -> Run {
    let mut app = App::new(&["scrubber:test"]).env("LOG_LEVEL", "off");
    app.command.stdin(Stdio::piped());
    let mut child = app.command.spawn().expect("the application runs");
    let mut stdin = child.stdin.take().expect("a pipe");
    stdin.write_all(text.as_bytes()).expect("the text is read");
    drop(stdin);
    app.finish(child)
}

/// As the README says: the command is a preview, so it shows what stays.
#[test]
fn a_text_that_no_pattern_recognizes_is_shown() {
    let run = preview("unrecognized-demo-438\n");
    assert!(run.status.success(), "{}", run.stderr);
    assert_eq!(run.stdout, "unrecognized-demo-438\n");

    let run = preview("unrecognized-demo-438 password=demo-123 end\n");
    assert_eq!(
        run.stdout,
        format!("unrecognized-demo-438 password={MARKER} end\n")
    );
    assert!(run.stderr.contains("SecretField: 1"), "{}", run.stderr);
}

#[test]
fn a_text_from_stdin_is_shown_scrubbed() {
    let run = preview(&format!("my token is {}\n", token()));

    assert_eq!(run.stdout, format!("my token is {MARKER}\n"));
    assert!(
        run.stderr.contains("GithubPersonalAccessToken: 1"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains(&token()), "{}", run.stderr);
}

#[test]
fn structured_fields_keep_their_boundaries_in_both_formats() {
    for format in ["text", "json"] {
        for value in [
            "alpha8 brave9 planet7",
            "demo.synthetic.value",
            "alpha\"secret end",
            "abc\\new",
            "violet monkey comet",
            "violet turkey yellow",
            "violet mango comet",
        ] {
            let run = App::new(&["fields"])
                .env("LOGGED", value)
                .env("LOG_FORMAT", format)
                .run();
            assert!(run.status.success(), "{}", run.stderr);
            let record = line(&run.stderr, "signed in");
            assert_eq!(record.matches(MARKER).count(), 3, "{record}");
            let count = match format {
                "text" => "token_count=42",
                _ => "\"token_count\":42",
            };
            assert!(record.contains(count), "{record}");
            for part in [
                "brave9",
                "planet7",
                "synthetic",
                "secret end",
                "new",
                "violet",
                "comet",
                "yellow",
            ] {
                assert!(!record.contains(part), "{record}");
            }
        }
    }
}

#[test]
fn a_token_is_scrubbed_whatever_stands_before_it() {
    for format in ["text", "json"] {
        let run = App::new(&["neighbours"])
            .env("LOGGED", "demo-123")
            .env("LOG_FORMAT", format)
            .run();

        assert!(run.status.success(), "{}", run.stderr);

        let (page, home, message, token) = match format {
            "text" => (
                " path=/account/homepage ",
                " path=/account/home ",
                ": unexpected token=",
                "token=**redacted**",
            ),
            _ => (
                "\"path\":\"/account/homepage\"",
                "\"path\":\"/account/home\"",
                "\"message\":\"unexpected\"",
                "\"token\":\"**redacted**\"",
            ),
        };
        for kept in [page, home, message] {
            let record = line(&run.stderr, kept);
            assert!(record.contains(token), "{record}");
            assert!(!record.contains("demo-123"), "{record}");
        }
    }
}

#[test]
fn prompts_keep_their_following_structured_fields() {
    for format in ["text", "json"] {
        let run = App::new(&["prompts"])
            .env("LOGGED", "demo-92 lavender")
            .env("SCRUBBER_ENV_VALUES", "false")
            .env("LOG_FORMAT", format)
            .run();
        assert!(run.status.success(), "{}", run.stderr);
        for (message, count) in [
            ("prompt field", 1),
            ("retry password:", 1),
            ("prompt context", 2),
        ] {
            let record = line(&run.stderr, message);
            assert_eq!(record.matches(MARKER).count(), count, "{record}");
            assert!(
                !record.contains("demo-92") && !record.contains("lavender"),
                "{record}"
            );
        }
        if format == "text" {
            assert!(
                line(&run.stderr, "prompt field")
                    .contains(r#"prompt="Enter password:" password="**redacted**""#)
            );
            assert!(
                line(&run.stderr, "retry password:")
                    .contains(r#"retry password: password="**redacted**""#)
            );
            let record = line(&run.stderr, "prompt context");
            assert!(
                record.contains(r#"prompt="Enter password:" token="**redacted**""#),
                "{record}"
            );
            assert!(record.contains(r#"prompt="missing token:" client_secret="**redacted**""#));
        } else {
            let records = json(&run.stderr);
            let field = records
                .iter()
                .find(|line| line["message"] == "prompt field")
                .unwrap();
            assert_eq!(field["fields"]["prompt"], "Enter password:");
            assert_eq!(field["fields"]["password"], MARKER);
        }
    }
}

#[test]
fn authorization_credentials_keep_their_boundaries() {
    for format in ["text", "json"] {
        let run = App::new(&["authorization"])
            .env("LOGGED", "harmless")
            .env("LOG_FORMAT", format)
            .run();
        assert!(run.status.success(), "{}", run.stderr);
        let oauth = line(&run.stderr, "signature parameters");
        let padded = line(&run.stderr, "padded credential");
        assert!(
            oauth.contains("OAuth **redacted**")
                && !oauth.contains("demo1")
                && !oauth.contains("demo2"),
            "{oauth}"
        );
        assert!(
            padded.contains("SSWS **redacted**") && !padded.contains("zq9w34ef56ab78cd90"),
            "{padded}"
        );
    }
}

#[test]
fn every_value_of_a_secret_header_is_scrubbed() {
    for (format, secret, host) in [
        (
            "text",
            r#" x-api-key=["**redacted**","**redacted**"]"#,
            r#" host=["a.example","b.example"]"#,
        ),
        (
            "json",
            r#""x-api-key":["**redacted**","**redacted**"]"#,
            r#""host":["a.example","b.example"]"#,
        ),
    ] {
        let run = App::new(&["headers"]).env("LOG_FORMAT", format).run();

        assert!(run.status.success(), "{}", run.stderr);
        let record = line(&run.stderr, "received headers");
        assert!(record.contains(secret) && record.contains(host), "{record}");
    }
}

#[test]
fn an_enabled_but_empty_configuration_cannot_log_or_validate() {
    for cmd in ["leak", "scrubber:validate"] {
        let run = App::new(&[cmd])
            .envs(&[
                ("SCRUBBER_PATTERNS", "EmailAddress"),
                ("SCRUBBER_EXCLUDE", "EmailAddress,OrderNumber"),
                ("SCRUBBER_ENV_VALUES", "false"),
                ("LOGGED", "help@example.com"),
            ])
            .run();
        assert!(!run.status.success(), "{cmd}: {}", run.stdout);
        assert!(
            run.stderr.contains("no patterns or secrets"),
            "{}",
            run.stderr
        );
        assert!(!run.stderr.contains("help@example.com"));
    }
}

#[test]
fn enabled_selection_must_cover_an_active_channel() {
    let run = App::new(&["leak"])
        .env("LOG_CHANNEL", "stderr")
        .env("SCRUBBER_CHANNELS", "daily")
        .run();
    assert!(!run.status.success());
    assert!(
        run.stderr.contains("no active log channel"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains(&token()));
}

#[test]
fn selective_and_disabled_configurations_still_work() {
    let run = App::new(&["fields"])
        .env("SCRUBBER_EXCLUDE", "SecretField")
        .env("LOGGED", "demo.synthetic.value")
        .run();
    assert!(run.status.success(), "{}", run.stderr);
    let record = line(&run.stderr, "signed in");
    assert_eq!(
        record.matches("demo.synthetic.value").count(),
        3,
        "{record}"
    );

    let run = App::new(&["headers"])
        .env("SCRUBBER_EXCLUDE", "SecretField")
        .run();
    let record = line(&run.stderr, "received headers");
    assert!(
        record.contains(r#"x-api-key=["first-key-987","second-key-654"]"#),
        "{record}"
    );

    let run = App::new(&["leak"])
        .env("SCRUBBER_CHANNELS", "daily")
        .env("LOG_CHANNEL", "stderr")
        .env("SCRUBBER_ENABLED", "false")
        .run();
    assert!(run.status.success(), "{}", run.stderr);
    assert!(run.stderr.contains(&token()));

    let run = App::new(&["leak"])
        .env("SCRUBBER_PATTERNS", "EmailAddress")
        .env("SCRUBBER_EXCLUDE", "EmailAddress,OrderNumber")
        .env("PAYMENT_TOKEN", "demo-credential-14")
        .env("LOGGED", "demo-credential-14")
        .run();
    assert!(run.status.success(), "{}", run.stderr);
    assert!(!run.stderr.contains("demo-credential-14"));
    assert!(line(&run.stderr, "as message").contains(MARKER));
}

#[test]
fn text_spans_preserve_placeholders_and_the_closing_delimiter() {
    for value in ["null", "required", "false"] {
        let run = App::new(&["fields"]).env("LOGGED", value).run();
        let record = line(&run.stderr, "signed in");
        assert!(
            record.contains(&format!("login{{api_key={value}}}: ")),
            "{record}"
        );
        assert!(!record.contains(MARKER), "{record}");
    }
}

#[test]
fn debug_strings_are_not_escaped_twice() {
    let run = App::new(&["fields"])
        .env("LOGGED", "demo\"literal-42")
        .env("PAYMENT_TOKEN", "demo\"literal-42")
        .run();
    let record = line(&run.stderr, "as debug");
    assert!(!record.contains("literal-42"), "{record}");
    assert!(record.contains("value=\"**redacted**\""), "{record}");
}

#[test]
fn nested_debug_values_protect_registered_literals_in_every_field() {
    for format in ["text", "json"] {
        for value in ["demo\"literal-42", "demo\\literal-42"] {
            let run = App::new(&["nested-debug"])
                .env("LOGGED", value)
                .env("PAYMENT_TOKEN", value)
                .env("LOG_FORMAT", format)
                .run();
            assert!(run.status.success(), "{}", run.stderr);
            let record = line(&run.stderr, "nested debug");
            assert_eq!(record.matches(MARKER).count(), 3, "{record}");
            assert_eq!(record.matches("keep me").count(), 3, "{record}");
            assert!(!record.contains("literal-42"), "{record}");
        }
    }
}

#[test]
fn prefixed_armor_and_url_passwords_are_scrubbed_in_both_formats() {
    let body = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5";
    let armor = format!(
        "app | -----BEGIN PGP PRIVATE KEY BLOCK-----\napp | Version: Test\napp | Comment: One\napp | Comment: Two\napp | \napp | {body}\napp | -----END PGP PRIVATE KEY BLOCK-----\nafter"
    );
    for format in ["text", "json"] {
        for (input, private, kept) in [
            (armor.as_str(), body, "after"),
            (
                "postgres://o'neil:demo-pass@db:5432/app",
                "demo-pass",
                "@db:5432/app",
            ),
        ] {
            let run = App::new(&["leak"])
                .envs(&[
                    ("LOG_FORMAT", format),
                    ("LOGGED", input),
                    ("SCRUBBER_ENV_VALUES", "false"),
                ])
                .run();
            assert!(run.status.success(), "{}", run.stderr);
            assert!(
                run.stderr.contains("as message")
                    && run.stderr.contains(MARKER)
                    && run.stderr.contains(kept)
                    && !run.stderr.contains(private),
                "{}",
                run.stderr
            );
        }
    }
}
