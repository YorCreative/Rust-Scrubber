use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};
use std::thread;

use scrubber::patterns;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_scrubber"))
}

/// Run the binary with `input` on stdin, fed from a thread so a large input
/// cannot deadlock against a full stdout pipe.
fn run_with(args: &[&str], envs: &[(&str, &str)], input: Vec<u8>) -> Output {
    let mut child = bin()
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let feeder = thread::spawn(move || {
        // The child may exit before reading everything.
        let _ = stdin.write_all(&input);
    });
    let output = child.wait_with_output().unwrap();
    let _ = feeder.join();
    output
}

fn testable(pattern: scrubber::RegexPattern) -> String {
    pattern.testable_string().unwrap().to_string()
}

fn rsa_pem() -> String {
    testable(patterns::rsa_private_key())
}

/// The PEM's lines between BEGIN and END.
fn interior_lines(pem: &str) -> Vec<String> {
    let lines: Vec<&str> = pem.lines().collect();
    lines[1..lines.len() - 1]
        .iter()
        .map(|l| l.to_string())
        .collect()
}

fn assert_no_interior(output: &[u8], pem: &str) {
    let text = String::from_utf8_lossy(output);
    for line in interior_lines(pem) {
        assert!(!text.contains(&line), "interior line leaked: {text}");
    }
}

#[test]
fn a_secret_on_argv_is_rejected() {
    let output = bin().args(["--secret", "hunter2"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("--help"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn a_positional_secret_is_rejected_without_echo() {
    let output = bin().arg("hunter2").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("--help"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
}

#[test]
fn help_and_version() {
    let help = bin().arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("--whole"));
    assert!(text.starts_with("Scrub secrets and personal data from text on stdin.\n"));

    let version = bin().arg("--version").output().unwrap();
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        format!("scrubber {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn empty_input_prints_nothing_and_exits_zero() {
    let output = bin().arg("--whole").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn lines_are_scrubbed_and_terminators_kept() {
    let output = run_with(
        &["--secret-from-env", "S1"],
        &[("S1", "hunter2")],
        b"a hunter2\r\nb\n\xff hunter2".to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"a **redacted**\r\nb\n\xff **redacted**");
    assert!(output.stderr.is_empty());
}

#[test]
fn a_trailing_newline_in_the_env_value_is_trimmed() {
    let output = run_with(
        &["--secret-from-env", "S1"],
        &[("S1", "hunter2\n")],
        b"x hunter2\n".to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"x **redacted**\n");
}

#[test]
fn an_unset_secret_variable_names_the_argument_position() {
    let output = bin()
        .env_remove("NOPE_UNSET_VAR")
        .args(["--secret-from-env", "NOPE_UNSET_VAR"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr, "error: --secret-from-env value #1 is not set\n");
}

#[test]
fn an_empty_secret_variable_is_an_error_without_its_value() {
    let output = run_with(&["--secret-from-env", "S1"], &[("S1", "\r\n")], Vec::new());
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr, "error: --secret-from-env value #1 is empty\n");
}

#[test]
fn line_mode_redacts_a_pem_block() {
    let pem = rsa_pem();
    let input = format!("before\n{pem}\nafter\n");
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_no_interior(&output.stdout, &pem);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("before\n"), "{text}");
    assert!(text.ends_with("\nafter\n"), "{text}");
}

#[test]
fn a_crlf_pem_block_is_redacted_and_keeps_its_terminator() {
    let pem = rsa_pem();
    let input = format!("{}\r\nafter\r\n", pem.replace('\n', "\r\n"));
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_no_interior(&output.stdout, &pem);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.ends_with("-----\r\nafter\r\n"), "{text}");
}

#[test]
fn an_unterminated_pem_block_fails_closed() {
    let pem = rsa_pem();
    let lines: Vec<&str> = pem.lines().collect();
    let input = format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], lines[3]);
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\n");
}

#[test]
fn a_pem_block_over_the_line_cap_is_discarded_through_its_end_line() {
    let output = run_with(
        &["--only", "RsaPrivateKey"],
        &[],
        rsa_block(1_001).into_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn a_pem_block_over_the_byte_cap_is_discarded_through_its_end_line() {
    let mut input = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
    let body = "B".repeat(600_000);
    input.push_str(&format!("{body}\n{body}\n"));
    input.push_str("-----END RSA PRIVATE KEY-----\nafter\n");
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn an_over_long_line_is_replaced_and_reported() {
    let mut input = b"a\n".to_vec();
    input.extend(std::iter::repeat_n(b'x', 16_777_217));
    input.extend_from_slice(b"\nb\n");
    let output = run_with(&[], &[], input);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"a\n**redacted**\nb\n");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr, "error: line over 16 MiB replaced\n");
}

#[test]
fn an_over_long_begin_line_discards_its_block() {
    let mut input = b"-----BEGIN RSA PRIVATE KEY-----".to_vec();
    input.extend(std::iter::repeat_n(b'x', 16_777_217));
    input.extend_from_slice(b"\nSECRETBODY\n-----END RSA PRIVATE KEY-----\nafter\n");
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn a_begin_after_the_line_cap_discards_its_block() {
    let mut input = vec![b'x'; 16_777_218];
    input.extend_from_slice(b"-----BEGIN RSA PRIVATE KEY-----\nsynthetic key body\n-----END RSA PRIVATE KEY-----\nafter\n");
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn formatter_escaped_colour_cannot_split_a_literal_secret() {
    let output = run_with(
        &["--secret-from-env", "S1"],
        &[("S1", "hunter2")],
        b"token hunt\\x1b[31mer2\\u{1b}[0m\n".to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"token **redacted**\n");
}

#[test]
fn uppercase_hex_in_escaped_colour_cannot_split_credentials() {
    for args in [
        &["--secret-from-env", "S1"][..],
        &["--whole", "--secret-from-env", "S1"][..],
    ] {
        let input = b"Authorization: Bearer demo\\u001B[31mvalue\\x1B[0m and hunt\\u{1B}[0mer2\r\n";
        let output = run_with(args, &[("S1", "hunter2")], input.to_vec());
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            b"Authorization: Bearer **redacted** and **redacted**\r\n"
        );
    }
}

#[test]
fn line_mode_does_not_join_ordinary_lines() {
    let output = run_with(
        &["--secret-from-env", "S1"],
        &[("S1", "hunter2")],
        b"hunt\ner2\n".to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"hunt\ner2\n");
}

#[test]
fn whole_mode_scrubs_everything_as_one_value() {
    let pem = rsa_pem();
    let input = format!("before\n{pem}\nafter\n");
    let output = run_with(
        &["--whole", "--only", "RsaPrivateKey"],
        &[],
        input.into_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_no_interior(&output.stdout, &pem);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("before\n"), "{text}");
    assert!(text.ends_with("\nafter\n"), "{text}");
}

#[test]
fn ansi_input_is_stripped_before_scrubbing() {
    let output = run_with(&[], &[], b"\x1b[2mip=\x1b[0m192.168.0.1\n".to_vec());
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("192.168.0.1"), "{text}");
    assert!(text.ends_with('\n'), "{text}");
}

#[test]
fn exclude_and_repeated_only() {
    let email = testable(patterns::email_address());
    let jwt = testable(patterns::json_web_token());
    let input = format!("e {email}\nj {jwt}\n");
    let output = run_with(
        &[
            "--only",
            "EmailAddress",
            "--only",
            "JsonWebToken",
            "--exclude",
            "JsonWebToken",
        ],
        &[],
        input.into_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("e **redacted**\nj {jwt}\n")
    );

    let output = run_with(
        &["--env-loader"],
        &[("API_TOKEN", "tok-12345")],
        b"x tok-12345\n".to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"x **redacted**\n");
}

#[test]
fn validate_passes_with_defaults() {
    let output = bin().arg("--validate").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), patterns::NAMES.len(), "{text}");
    for line in text.lines() {
        assert!(line.starts_with("PASS"), "{line}");
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn validate_aligns_labels_and_lists_secrets() {
    let output = bin()
        .args([
            "--validate",
            "--only",
            "IpAddressV4",
            "--secret-from-env",
            "S1",
        ])
        .env("S1", "hunter2")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "PASS   IpAddressV4  Matched its testable string\n\
         PASS   secret #1    Literal secret\n"
    );
}

#[test]
fn unknown_only_name_is_a_build_error() {
    let output = bin().args(["--only", "Nope"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "error: --only value #1 is not a built-in pattern\n"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn invalid_or_empty_detector_selections_stop_before_reading_input() {
    for (selection, message) in [
        (
            ["--exclude", "IpAddressV4", "--exclude", "private-argument"],
            "--exclude value #2 is not a built-in pattern",
        ),
        (
            ["--only", "EmailAddress", "--exclude", "EmailAddress"],
            "no patterns or literal secrets selected",
        ),
    ] {
        for validate in [false, true] {
            let mut args = selection.to_vec();
            if validate {
                args.push("--validate");
            }
            let output = run_with(&args, &[], b"help@example.com\n".to_vec());
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                format!("error: {message}\n")
            );
        }
    }
}

#[test]
fn a_literal_only_configuration_is_valid() {
    let output = run_with(
        &[
            "--only",
            "EmailAddress",
            "--exclude",
            "EmailAddress",
            "--secret-from-env",
            "S1",
        ],
        &[("S1", "demo-token")],
        b"demo-token help@example.com\n".to_vec(),
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"**redacted** help@example.com\n");
}

#[test]
fn an_invalid_variable_name_names_the_position_only() {
    for name in ["", "A=hunter2"] {
        let output = bin()
            .args(["--secret-from-env", "S1", "--secret-from-env", name])
            .env("S1", "value1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            stderr,
            "error: --secret-from-env value #2 is not a valid variable name\n"
        );
        assert!(!stderr.contains("hunter2"), "{stderr}");
    }
}

/// A BEGIN line, `body` lines and an END line, then `after`.
fn rsa_block(body: usize) -> String {
    let mut input = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
    for i in 0..body {
        input.push_str(&format!("BODY{i:04}abcdefghijklmnop\n"));
    }
    input.push_str("-----END RSA PRIVATE KEY-----\nafter\n");
    input
}

#[test]
fn a_block_of_exactly_the_line_cap_is_scrubbed_and_one_more_line_is_not() {
    let output = run_with(
        &["--only", "RsaPrivateKey"],
        &[],
        rsa_block(998).into_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "-----BEGIN RSA PRIVATE KEY-----**redacted**-----\nafter\n"
    );

    let output = run_with(
        &["--only", "RsaPrivateKey"],
        &[],
        rsa_block(999).into_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn an_unknown_key_kind_under_the_defaults_fails_closed() {
    let input = "-----BEGIN XYZ PRIVATE KEY-----\n\
                 b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
                 QyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2KdwAAAJgXy1mZF8tZ\n\
                 mQAAAAtzc2gtZWQyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2Kdw\n\
                 -----END XYZ PRIVATE KEY-----\n";
    let output = run_with(&[], &[], input.as_bytes().to_vec());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\n");
}

#[test]
fn an_openssh_key_is_redacted_by_its_pattern() {
    let input = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
                 b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
                 QyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2KdwAAAJgXy1mZF8tZ\n\
                 -----END OPENSSH PRIVATE KEY-----\n";
    let output = run_with(&[], &[], input.as_bytes().to_vec());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        output.stdout,
        b"-----BEGIN OPENSSH PRIVATE KEY-----**redacted**-----\n"
    );
}

#[test]
fn a_block_whose_end_kind_differs_fails_closed() {
    let pem = rsa_pem();
    let lines: Vec<&str> = pem.lines().collect();
    let input = format!(
        "{}\n{}\n{}\n-----END DSA PRIVATE KEY-----\nafter\n",
        lines[0], lines[1], lines[2]
    );
    let output = run_with(&[], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn a_nested_begin_writes_the_marker_once_and_discards_through_end() {
    let pem = rsa_pem();
    let lines: Vec<&str> = pem.lines().collect();
    let input = format!(
        "{begin}\n{a}\n{begin}\n{b}\n-----END RSA PRIVATE KEY-----\nafter\n",
        begin = lines[0],
        a = lines[1],
        b = lines[2]
    );
    let output = run_with(&["--only", "RsaPrivateKey"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    // Two BEGIN lines and one END line leave the block open to EOF.
    assert_eq!(output.stdout, b"**redacted**\n");
}

#[test]
fn nested_blocks_are_discarded_through_the_matching_end_line() {
    let begin = "-----BEGIN RSA PRIVATE KEY-----";
    let end = "-----END RSA PRIVATE KEY-----";
    let input = format!("{begin}\nx\n{begin}\ny\n{end}\nz\n{end}\nafter\n");
    let output = run_with(&[], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn a_key_block_fails_closed_when_its_pattern_is_not_selected() {
    let pem = rsa_pem();
    let input = format!("before\n{pem}\nafter\n");
    let output = run_with(&["--only", "EmailAddress"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"before\n**redacted**\nafter\n");
}

#[test]
fn custom_redaction_text() {
    let output = run_with(
        &["--redaction", "[X]", "--secret-from-env", "S1"],
        &[("S1", "hunter2")],
        b"x hunter2\n".to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"x [X]\n");
}

#[test]
fn closed_stdout_exits_quietly() {
    let mut child = bin()
        .args(["--secret-from-env", "S1"])
        .env("S1", "hunter2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = b"x hunter2\n".repeat(157_287);
    let feeder = thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut stdout = child.stdout.take().unwrap();
    let mut head = [0u8; 16];
    stdout.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"x **redacted**\nx");
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    let _ = feeder.join();
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn validate_into_a_closed_pipe_exits_quietly() {
    let mut child = bin()
        .arg("--validate")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut head = [0u8; 1];
    stdout.read_exact(&mut head).unwrap();
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_no_key_lines(output: &[u8], pem: &str) {
    assert_no_interior(output, pem);
    let text = String::from_utf8_lossy(output);
    assert!(!text.contains("-----END "), "END line leaked: {text}");
}

#[test]
fn a_key_after_a_log_prefix_is_joined_and_redacted() {
    let pem = rsa_pem();
    let input = format!("2026-12-10T08:00:00.000000Z  INFO app: {pem}\nafter\n");
    let output = run_with(&[], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_no_key_lines(&output.stdout, &pem);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.starts_with("2026-12-10T08:00:00.000000Z  INFO app: "),
        "{text}"
    );
    assert!(text.ends_with("\nafter\n"), "{text}");
}

#[test]
fn a_key_with_a_prefix_on_every_body_line_is_protected() {
    let body = interior_lines(&rsa_pem()).concat();
    for width in [16, 32, 48] {
        for prefix in ["app | ", "2026-12-10T08:00:00Z INFO app: "] {
            let mut key = format!("{prefix}-----BEGIN RSA PRIVATE KEY-----\n");
            for line in body.as_bytes().chunks(width) {
                key.push_str(&format!("{prefix}{}\n", std::str::from_utf8(line).unwrap()));
            }
            let complete = format!("{key}{prefix}-----END RSA PRIVATE KEY-----\nafter\n");
            for args in [
                &[][..],
                &["--exclude", "RsaPrivateKey"][..],
                &["--whole"][..],
                &["--whole", "--exclude", "RsaPrivateKey"][..],
            ] {
                for (input, expected_lines) in [(&key, 1), (&complete, 2)] {
                    let output = run_with(args, &[], input.as_bytes().to_vec());
                    assert!(output.status.success());
                    let text = String::from_utf8(output.stdout).unwrap();
                    assert_eq!(text.lines().count(), expected_lines, "{width}, {args:?}");
                    assert!(text.contains("**redacted**") && !text.contains(&body[..width]));
                    assert!(expected_lines == 1 || text.ends_with("\nafter\n"));
                }
            }
        }
    }
}

#[test]
fn a_quoted_env_style_key_is_joined_and_redacted() {
    let pem = rsa_pem();
    for quote in ['"', '\''] {
        let input = format!("KEY={quote}{pem}{quote}\nafter\n");
        let output = run_with(&[], &[], input.into_bytes());
        assert_eq!(output.status.code(), Some(0));
        assert_no_key_lines(&output.stdout, &pem);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.ends_with("\nafter\n"), "{text}");
    }
}

#[test]
fn a_quoted_header_in_a_list_opens_a_private_key_block() {
    for args in [&[][..], &["--whole", "--only", "EmailAddress"][..]] {
        for suffix in ["\",", "'],", "\\n", "\\r\\n\","] {
            let input = format!(
                "key=\"-----BEGIN PRIVATE KEY-----{suffix}\nsynthetic body\n-----END PRIVATE KEY-----\nafter\n"
            );
            let output = run_with(args, &[], input.into_bytes());
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(!text.contains("synthetic body"), "{text}");
            assert!(
                text.contains("**redacted**") && text.ends_with("\nafter\n"),
                "{text}"
            );
        }
    }
}

#[test]
fn a_key_header_mentioned_mid_line_does_not_open_a_block() {
    let input = "the header -----BEGIN RSA PRIVATE KEY----- starts a key\nnext line\n";
    let output = run_with(&[], &[], input.as_bytes().to_vec());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, input.as_bytes());
}

#[test]
fn a_key_header_at_the_end_of_prose_keeps_the_text_after_it() {
    let input = "a PEM file starts with -----BEGIN RSA PRIVATE KEY-----\n\
                 and the text goes on\nto the last line\n";
    for args in [&[][..], &["--whole"][..]] {
        let output = run_with(args, &[], input.as_bytes().to_vec());
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(String::from_utf8(output.stdout).unwrap(), input);
    }
}

#[test]
fn headers_without_a_key_do_not_drop_the_rest_of_the_input() {
    let header = "-----BEGIN RSA PRIVATE KEY-----";
    let log = "the text goes on\n".repeat(1_100);
    for (name, input) in [
        (
            "grep over two files",
            format!("a.pem: {header}\nb.pem: {header}\nkeep me\n"),
        ),
        ("over the line cap", format!("starts with {header}\n{log}")),
        (
            "one word on each line",
            format!("starts with {header}\n{}", "ok\n".repeat(1_100)) + "the end\n",
        ),
    ] {
        let output = run_with(&[], &[], input.clone().into_bytes());
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout == input.as_bytes(), "{name}");
    }
}

#[test]
fn a_key_after_headers_without_one_is_still_redacted() {
    let pem = rsa_pem();
    let input = format!("it starts with -----BEGIN PRIVATE KEY-----\n{pem}\nafter\n");
    let output = run_with(&[], &[], input.into_bytes());
    assert_no_key_lines(&output.stdout, &pem);
    assert!(output.stdout.ends_with(b"\nafter\n"));
}

#[test]
fn a_key_below_many_armor_headers_fails_closed() {
    let comments = "Comment: made up for this test\n".repeat(12);
    let body = "lFgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVB\n".repeat(4);
    for colour in ["", "\x1b[32m"] {
        let input = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n{comments}\n{colour}{body}");
        let output = run_with(&[], &[], input.into_bytes());
        assert_eq!(output.stdout, b"**redacted**\n");
    }
}

#[test]
fn whole_mode_redacts_a_key_after_a_header_named_in_prose() {
    let pem = rsa_pem();
    let prose = "it starts with -----BEGIN RSA PRIVATE KEY-----\nthen\nthe\nbody\nfollows\n";
    let input = format!("{prose}{}", &pem[..pem.len() / 2]);
    let output = run_with(&["--whole"], &[], input.into_bytes());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{prose}**redacted**")
    );
}

/// A `MakeWriter` that appends every event to a shared buffer.
#[derive(Clone, Default)]
struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
    type Writer = Buffer;
    fn make_writer(&'a self) -> Buffer {
        self.clone()
    }
}

#[test]
fn a_key_logged_through_tracing_fmt_is_redacted_by_the_cli() {
    let pem = rsa_pem();
    for ansi in [false, true] {
        let buffer = Buffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(ansi)
            .with_writer(buffer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("{}", pem);
            tracing::info!("after");
        });
        let logged = buffer.0.lock().unwrap().clone();
        let control = String::from_utf8_lossy(&logged);
        assert!(
            control.contains("-----END RSA PRIVATE KEY-----"),
            "{control}"
        );

        let output = run_with(&[], &[], logged);
        assert_eq!(output.status.code(), Some(0));
        assert_no_key_lines(&output.stdout, &pem);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("**redacted**"), "{text}");
        assert!(text.trim_end().ends_with("after"), "{text}");
    }
}

fn openssh_key() -> &'static str {
    "-----BEGIN XYZ PRIVATE KEY-----\n\
     b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
     QyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2KdwAAAJgXy1mZF8tZ\n\
     mQAAAAtzc2gtZWQyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2Kdw\n\
     -----END XYZ PRIVATE KEY-----\n"
}

#[test]
fn whole_mode_fails_closed_on_a_key_block_no_pattern_redacts() {
    let output = run_with(&["--whole"], &[], openssh_key().as_bytes().to_vec());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\n");

    let input = format!("before\n{}after", openssh_key());
    let output = run_with(&["--whole"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"before\n**redacted**\nafter");
}

#[test]
fn whole_mode_protects_pem_after_a_secret_matches_its_label() {
    let input = b"before\n-----BEGIN PRIVATE KEY-----\nsynthetic key body\n-----END PRIVATE KEY-----\nafter\n";
    let output = run_with(
        &[
            "--whole",
            "--only",
            "EmailAddress",
            "--secret-from-env",
            "S1",
        ],
        &[("S1", "PRIVATE")],
        input.to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"before\n**redacted**\nafter\n");
}

#[test]
fn logged_pem_with_a_bracket_is_kept_open_past_an_unrelated_end_label() {
    let input = b"key=[-----BEGIN PGP PRIVATE KEY BLOCK-----]\nComment: -----END PGP PRIVATE KEY BLOCK-----\nComment: -----END REPORT-----\n\nsynthetic key body\n-----END PGP PRIVATE KEY BLOCK-----\nafter\n";
    for args in [&[][..], &["--whole"][..]] {
        let output = run_with(args, &[], input.to_vec());
        assert_eq!(output.status.code(), Some(0));
        assert!(
            !output
                .stdout
                .windows(b"synthetic key body".len())
                .any(|w| w == b"synthetic key body")
        );
        assert!(output.stdout.ends_with(b"after\n"));
    }
}

#[test]
fn whole_mode_merges_a_literal_match_overlapping_a_protected_key() {
    let input = b"before prefix\n-----BEGIN PRIVATE KEY-----\nsynthetic key body\n-----END PRIVATE KEY-----\nafter\n";
    let output = run_with(
        &[
            "--whole",
            "--only",
            "EmailAddress",
            "--secret-from-env",
            "S1",
        ],
        &[("S1", "prefix\n-----BEGIN")],
        input.to_vec(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"before **redacted**\nafter\n");
}

#[test]
fn whole_mode_keeps_records_between_independent_private_keys() {
    let key = "-----BEGIN PRIVATE KEY-----\r\nsynthetic body\r\n-----END PRIVATE KEY-----";
    for colour in ["", "\x1b[31m"] {
        let input = format!(
            "{colour}before\r\n{key}\r\nkeep me\r\n{colour}help@example.com\r\n{key}\r\nafter\r\n"
        );
        let out = run_with(&["--whole"], &[], input.into_bytes());
        assert!(out.status.success());
        assert_eq!(
            out.stdout,
            b"before\r\n**redacted**\r\nkeep me\r\n**redacted**\r\n**redacted**\r\nafter\r\n"
        );
    }
}

#[test]
fn whole_mode_keeps_coverage_when_a_key_encloses_other_blocks() {
    let inner = "-----BEGIN RSA PRIVATE KEY-----\ninner\n-----END RSA PRIVATE KEY-----";
    let input = format!(
        "-----BEGIN PRIVATE KEY----- inline\nleft\n{inner}\ncenter\n{inner}\nright\n-----END PRIVATE KEY-----\nafter\n"
    );
    let out = run_with(&["--whole"], &[], input.into_bytes());
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        b"-----BEGIN PRIVATE KEY-----**redacted**-----\nafter\n"
    );
}

#[test]
fn whole_mode_discards_nested_blocks_through_the_matching_end_line() {
    let begin = "-----BEGIN XYZ PRIVATE KEY-----";
    let end = "-----END XYZ PRIVATE KEY-----";
    let input = format!("{begin}\nx\n{begin}\ny\n{end}\nz\n{end}\nafter\n");
    let output = run_with(&["--whole"], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn a_mistaken_secret_given_as_a_variable_name_is_not_echoed() {
    let token = format!("ghp_{}", "A1b2C3d4E5".repeat(4));
    let long = "A".repeat(65);
    for name in [
        token.as_str(),
        "hunter2 pass",
        "pa$$w0rd",
        "1HUNTER2",
        "SYNTHETICREDENTIAL",
        long.as_str(),
    ] {
        let output = bin()
            .env_remove(name)
            .args(["--secret-from-env", name])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr, "error: --secret-from-env value #1 is not set\n");
    }
}

#[test]
fn a_redaction_with_a_line_break_is_a_usage_error() {
    for marker in ["\n", "[X]\rhunter2", "a\nhunter2"] {
        let output = bin().args(["--redaction", marker]).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            stderr,
            "error: --redaction value must not contain a line break\n\
             Run 'scrubber --help' for usage.\n"
        );
        assert!(output.stdout.is_empty());
    }
}

/// The PEM as one `.env` line, its line breaks written as `\n`.
fn escaped_env_line(pem: &str) -> String {
    format!("KEY=\"{}\"", pem.replace('\n', "\\n"))
}

#[test]
fn a_line_holding_a_whole_escaped_key_is_an_ordinary_line() {
    let pem = rsa_pem();
    let input = format!("{}\nafter1\nafter2\n", escaped_env_line(&pem));
    let output = run_with(&[], &[], input.into_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert_no_interior(&output.stdout, &pem);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("**redacted**"), "{text}");
    assert!(text.ends_with("\nafter1\nafter2\n"), "{text}");
}

#[test]
fn whole_mode_keeps_the_lines_after_a_whole_escaped_key() {
    let pem = rsa_pem();
    let input = format!("{}\nafter1\nafter2\n", escaped_env_line(&pem));
    let output = run_with(
        &["--whole", "--only", "EmailAddress"],
        &[],
        input.into_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.ends_with("\nafter1\nafter2\n"), "{text}");
}

#[test]
fn lower_and_mixed_case_variable_names_are_not_echoed() {
    for name in ["ghp_abcDEF123secret", "http_proxy"] {
        let output = bin()
            .env_remove(name)
            .args(["--secret-from-env", name])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr, "error: --secret-from-env value #1 is not set\n");
    }
}

#[test]
fn armor_comments_quoting_delimiters_do_not_change_the_block_boundaries() {
    for args in [&[][..], &["--whole", "--exclude", "PgpPrivateBlock"][..]] {
        for comment in [
            "-----END PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----END PGP PRIVATE KEY BLOCK-----",
        ] {
            let input = format!(
                "before\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: {comment}\n\nc3ludGhldGlj\n-----END PGP PRIVATE KEY BLOCK-----\nafter\n"
            );
            let output = run_with(args, &[], input.into_bytes());
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(!text.contains("c3ludGhldGlj"), "{text}");
            assert!(
                text.starts_with("before\n") && text.ends_with("\nafter\n"),
                "{text}"
            );
        }
    }
}

#[test]
fn env_loader_matches_when_a_secret_ends_at_the_input_terminator() {
    for args in [&["--env-loader"][..], &["--whole", "--env-loader"][..]] {
        for newline in ["\n", "\r\n"] {
            let token = format!("sample-token{newline}");
            let output = run_with(
                args,
                &[("APP_TOKEN", &token)],
                format!("before {token}").into_bytes(),
            );
            assert!(output.status.success());
            assert_eq!(
                output.stdout,
                format!("before **redacted**{newline}").as_bytes()
            );
        }
    }
}

#[test]
fn replacing_only_pem_line_breaks_does_not_count_as_scrubbing_the_body() {
    let input =
        b"-----BEGIN PRIVATE KEY-----\nMIIDsyntheticbody\n-----END PRIVATE KEY-----\nafter\n";
    let output = run_with(
        &[
            "--only",
            "EmailAddress",
            "--secret-from-env",
            "S1",
            "--secret-from-env",
            "S2",
        ],
        &[("S1", "\nMI"), ("S2", "\n-----")],
        input.to_vec(),
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"**redacted**\nafter\n");
}

#[test]
fn nested_armor_comments_cannot_close_outer_blocks() {
    let opening = "before\n-----BEGIN PRIVATE KEY-----\nMIIBugIBAAKBgQDfakeFAKE\n";
    let nested_begin = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n";
    let rest = "Comment: -----END PRIVATE KEY-----\nComment: -----END PRIVATE KEY-----\n\nc3ludGhldGlj\n-----END PGP PRIVATE KEY BLOCK-----\n-----END PRIVATE KEY-----\nafter\n";
    for args in [&[][..], &["--whole", "--only", "EmailAddress"][..]] {
        let input = format!("{opening}{nested_begin}{rest}");
        let out = run_with(args, &[], input.into_bytes());
        assert!(out.status.success());
        assert_eq!(out.stdout, b"before\n**redacted**\nafter\n");
    }
    // The nested opener can also arrive after the line buffer's limit.
    let input = format!("{opening}{}{nested_begin}{rest}", " ".repeat(16_777_217));
    let out = run_with(&[], &[], input.into_bytes());
    assert!(out.status.success());
    assert_eq!(out.stdout, b"before\n**redacted**\nafter\n");
}

#[test]
fn colour_and_secrets_in_independent_records_keep_the_surrounding_text() {
    let input = b"\x1b[32mINFO\x1b[0m start\r\ncontact help@example.com\r\nfinish\xff\r\n";
    for args in [&[][..], &["--whole"][..]] {
        let output = run_with(args, &[], input.to_vec());
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            b"INFO start\r\ncontact **redacted**\r\nfinish\xff\r\n"
        );
    }
}

#[test]
fn raw_and_stripped_matches_keep_their_positions_across_ansi_sequences() {
    let input = b"\x1b[32mINFO\x1b[0m a\x1b[31mbc / d\\u001b[0mef / help@example.com / end\n";
    for args in [
        &["--secret-from-env", "S1", "--secret-from-env", "S2"][..],
        &[
            "--whole",
            "--secret-from-env",
            "S1",
            "--secret-from-env",
            "S2",
        ][..],
    ] {
        let output = run_with(
            args,
            &[("S1", "a\x1b[31mbc"), ("S2", "def")],
            input.to_vec(),
        );
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            b"INFO **redacted** / **redacted** / **redacted** / end\n"
        );
    }
}

#[test]
fn ansi_and_a_match_do_not_shift_mandatory_key_ranges() {
    let input = b"\x1b[32mINFO\x1b[0m help@example.com\n-----BEGIN PRIVATE KEY-----\nexample\n-----END PRIVATE KEY-----\nend\n";
    let output = run_with(&["--whole", "--only", "EmailAddress"], &[], input.to_vec());
    assert!(output.status.success());
    assert_eq!(output.stdout, b"INFO **redacted**\n**redacted**\nend\n");
}

#[test]
fn long_armor_preambles_protect_complete_and_truncated_bodies() {
    let body = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5";
    for count in [13, 14, 16, 64] {
        let comments = match count {
            16 => "Comment: path\\file\r\n",
            64 => "X-Custom1: synthetic header\r\n",
            _ => "Comment: synthetic header\r\n",
        }
        .repeat(count);
        let block = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\r\n{comments}\r\n{body}\r\n");
        for suffix in ["", "-----END PGP PRIVATE KEY BLOCK-----\r\nafter\n"] {
            for args in [&[][..], &["--whole"][..]] {
                let output = run_with(args, &[], format!("{block}{suffix}").into_bytes());
                assert!(output.status.success());
                let text = String::from_utf8(output.stdout).unwrap();
                assert!(
                    text.contains("**redacted**") && !text.contains(body),
                    "{count}, {args:?}: {text}"
                );
                assert!(suffix.is_empty() || text.ends_with("after\n"));
            }
        }
    }
}

/// The library's PKCS#8 sample with its body in lines of `width` characters.
fn narrow_key(width: usize) -> (Vec<String>, String) {
    let sample = testable(scrubber::patterns::ssh_dsa_private_key());
    let body: Vec<char> = interior_lines(&sample).concat().chars().collect();
    let lines: Vec<String> = body.chunks(width).map(|l| l.iter().collect()).collect();
    let text = format!("-----BEGIN PRIVATE KEY-----\n{}\n", lines.join("\n"));
    (lines, text)
}

#[test]
fn a_key_is_protected_however_narrow_its_lines_are() {
    for width in [4, 8, 12, 15, 16, 64] {
        let (lines, key) = narrow_key(width);
        for args in [
            &[][..],
            &["--whole"][..],
            &["--exclude", "SshDsaPrivateKey"][..],
        ] {
            for newline in ["\n", "\r\n"] {
                let end = "-----END PRIVATE KEY-----\nafter\n";
                let input = format!("before\n{key}{end}").replace('\n', newline);
                let output = run_with(args, &[], input.into_bytes());
                assert!(output.status.success());
                let text = String::from_utf8(output.stdout).unwrap();
                for line in &lines {
                    assert!(!text.contains(line), "{width}, {args:?}: {text}");
                }
                assert!(
                    text.starts_with(&format!("before{newline}"))
                        && text.contains("**redacted**")
                        && text.ends_with(&format!("{newline}after{newline}")),
                    "{width}, {args:?}: {text}"
                );
            }
        }
    }
}

/// Source code joins the lines of a key with an operator.
#[test]
fn a_key_in_joined_strings_is_protected() {
    let (lines, _) = narrow_key(64);
    for (quote, join) in [("'", " +"), ("\"", " ."), ("\"", " \\"), ("\"", "+")] {
        let row = |line: &str| format!("  {quote}{line}\\n{quote}{join}\n");
        let body: String = lines.iter().map(|line| row(line)).collect();
        let input = format!(
            "before\nkey = {}{body}  {quote}-----END RSA PRIVATE KEY-----{quote}\nafter\n",
            row("-----BEGIN RSA PRIVATE KEY-----").trim_start()
        );
        let output = run_with(&[], &[], input.into_bytes());
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        for line in &lines {
            assert!(!text.contains(line), "{join:?}: {text}");
        }
        assert!(text.starts_with("before\n") && text.ends_with("after\n"));
    }
    // The end of a sentence is no operator.
    let prose = "The file starts with -----BEGIN RSA PRIVATE KEY-----.\nCheck it.\n";
    let output = run_with(&[], &[], prose.as_bytes().to_vec());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), prose);
}

/// The Base64 of plain text changes between letters and digits less often than
/// that of a key.
#[test]
fn a_narrow_body_of_encoded_text_is_protected() {
    let text = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamts";
    for width in 4..=16 {
        let line = &text[..width];
        let body = format!("{line}\n").repeat(17);
        for end in ["", "-----END PRIVATE KEY-----\nafter\n"] {
            let input = format!("-----BEGIN PRIVATE KEY-----\n{body}{end}");
            let output = run_with(&[], &[], input.into_bytes());
            let out = String::from_utf8(output.stdout).unwrap();
            assert!(
                !out.contains(line) && out.contains("**redacted**"),
                "{width}: {out}"
            );
            assert!(end.is_empty() || out.ends_with("\nafter\n"), "{out}");
        }
    }
}

#[test]
fn a_narrow_key_that_is_cut_off_is_protected() {
    for width in [4, 8, 12, 15, 16, 64] {
        let (lines, key) = narrow_key(width);
        let header = key.lines().next().unwrap();
        for count in [1, 2, 3, 14, 15, 16, lines.len()] {
            let body = lines[..count.min(lines.len())].join("\n");
            for args in [&[][..], &["--whole"][..]] {
                let input = format!("before\n{header}\n{body}\n");
                let output = run_with(args, &[], input.into_bytes());
                assert!(output.status.success());
                assert_eq!(
                    String::from_utf8(output.stdout).unwrap(),
                    "before\n**redacted**\n",
                    "{width}, {count} lines, {args:?}"
                );
            }
        }
    }
}

/// The line of each header passes for an armor header of those above.
#[test]
fn headers_that_look_like_armor_headers_take_linear_time() {
    for end in ["\n", " "] {
        let input = format!("A:-----BEGIN RSA PRIVATE KEY-----{end}").repeat(10_000);
        for args in [&[][..], &["--whole"][..]] {
            let start = std::time::Instant::now();
            let output = run_with(args, &[], input.clone().into_bytes());
            assert!(output.status.success());
            let took = start.elapsed();
            assert!(took.as_secs() < 5, "{args:?} took {took:?}");
        }
    }
}

#[test]
fn a_log_after_a_header_named_in_prose_is_kept() {
    let log: String = (1..100).map(|n| format!("log line {n} is ok\n")).collect();
    for next in [
        "/etc/ssl/private/server.key is empty",
        "================================",
    ] {
        let input = format!("expected -----BEGIN RSA PRIVATE KEY-----\n{next}\n{log}");
        for args in [&[][..], &["--whole"][..]] {
            let output = run_with(args, &[], input.clone().into_bytes());
            assert!(output.status.success());
            assert!(output.stdout == input.as_bytes(), "{next}, {args:?}");
        }
    }
}

/// The body can begin right before the line that decides.
#[test]
fn a_narrow_key_below_armor_headers_is_protected() {
    let body = "lFgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/Ub7O1u10AAP9XBeW6lzGOLx7zHH9AsUDUTb2pggYGMzd0P3ulJ2AfvQ4RtCZB";
    for width in [4, 8, 12, 15] {
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(width)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        for count in [0, 1, 11, 12, 13, 14, 16] {
            let comments = "Comment: synthetic header\n".repeat(count);
            let key = format!(
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\n{comments}\n{}\n",
                lines.join("\n")
            );
            for end in ["", "-----END PGP PRIVATE KEY BLOCK-----\nafter\n"] {
                for args in [&[][..], &["--whole"][..]] {
                    let output = run_with(args, &[], format!("{key}{end}").into_bytes());
                    assert!(output.status.success());
                    let text = String::from_utf8(output.stdout).unwrap();
                    assert!(
                        !lines.iter().any(|line| text.contains(line))
                            && text.contains("**redacted**"),
                        "{width}, {count} headers, {args:?}: {text}"
                    );
                    assert!(end.is_empty() || text.ends_with("\nafter\n"), "{text}");
                }
            }
        }
    }
}

#[test]
fn a_column_of_words_after_a_header_is_kept() {
    let header = "it starts with -----BEGIN RSA PRIVATE KEY-----";
    for column in [
        "then\nthe\nbody\nfollows\n".repeat(300),
        (1..1_100).map(|n| format!("line{n}\n")).collect(),
        (1..1_100).map(|n| format!("{n}\n")).collect(),
        "y\n".repeat(1_100),
        "GitHub\nREADME\nsrc/main\nYouTube\nthe end\n".repeat(20),
    ] {
        // Other patterns read a column of numbers as one long number.
        let key_only = ["--only", "RsaPrivateKey", "--whole"];
        for args in [&key_only[..2], &key_only[..]] {
            let input = format!("{header}\n{column}the last line\n");
            let output = run_with(args, &[], input.clone().into_bytes());
            assert!(output.status.success());
            assert!(
                output.stdout == input.as_bytes(),
                "{args:?}: {}",
                &column[..40]
            );
        }
    }
}

#[test]
fn a_prefixed_pgp_footer_ends_the_block() {
    let input=b"before\napp | -----BEGIN PGP PRIVATE KEY BLOCK-----\napp | Version: Test\napp | Comment: One\napp | Comment: Two\napp | \napp | YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5\napp | -----END PGP PRIVATE KEY BLOCK-----\nafter\n";
    for args in [
        &[][..],
        &["--whole"][..],
        &["--exclude", "PgpPrivateBlock"][..],
    ] {
        let out = run_with(args, &[], input.to_vec());
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains("**redacted**")
                && text.ends_with("\nafter\n")
                && !text.contains("YWJjZGVm")
        );
    }
}

#[test]
fn rendered_key_records_preserve_the_following_line() {
    let pgp = testable(patterns::pgp_private_block());
    let body = pgp.split_once("\n\n").unwrap().1.lines().next().unwrap();
    let prefixed = pgp
        .lines()
        .map(|line| format!("[INFO] {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    for args in [&[][..], &["--whole"][..]] {
        for block in [&prefixed, &pgp.replace('\n', "#012")] {
            let output = run_with(args, &[], format!("before\n{block}\nafter\n").into_bytes());
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.starts_with("before\n") && text.ends_with("\nafter\n"));
            assert!(text.contains("**redacted**") && !text.contains(body));
        }
        let prose = b"Expected -----BEGIN RSA PRIVATE KEY-----\nrequest_id=1234567890abcdef\nnormal log line\n";
        let output = run_with(args, &[], prose.to_vec());
        assert!(output.status.success());
        assert_eq!(output.stdout, prose);
    }
}
