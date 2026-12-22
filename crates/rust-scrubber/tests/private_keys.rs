use scrubber::{Scrubber, Status};

const BLOCKS: [(&str, &str); 3] = [
    (
        "OPENSSH PRIVATE KEY",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
         QyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2KdwAAAJgXy1mZF8tZ\n\
         mQAAAAtzc2gtZWQyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2Kdw",
    ),
    (
        "ENCRYPTED PRIVATE KEY",
        "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQIfakeSaltAAAAAgIIAAAw\n\
         DAYIKoZIhvcNAgkFADAUBggqhkiG9w0DBwQIfakeIvAAAAAABIIEyFAKEBODYFAKEBOD\n\
         Y0ZBS0VCT0RZRkFLRUJPRFlGQUtFQk9EWUZBS0VCT0RZRkFLRUJPRFlGQUtFQk9EWQ==",
    ),
    (
        "DSA PRIVATE KEY",
        "MIIBugIBAAKBgQDfakeDSAkeyBodyFAKEfakeDSAkeyBodyFAKEfakeDSAkeyBodyFAKE\n\
         ZmFrZWRzYWtleWJvZHlmYWtlZHNha2V5Ym9keWZha2Vkc2FrZXlib2R5ZmFrZWRzYWtl\n\
         eWJvZHlmYWtlZHNha2V5Ym9keQIVAJfakeFAKEfakeFAKEfakeFAKEfakeFA",
    ),
];

#[test]
fn each_new_key_kind_is_redacted_by_default() {
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    for (kind, body) in BLOCKS {
        let block = format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----");
        let out = sc.scrub(&format!("a\n{block}\nb"));
        assert!(out.starts_with("a\n"), "{kind}: {out}");
        assert!(out.ends_with("\nb"), "{kind}: {out}");
        assert!(out.contains("**redacted**"), "{kind}: {out}");
        for line in body.lines() {
            assert!(!out.contains(line), "{kind}: {out}");
        }
    }
}

#[test]
fn new_kinds_validate_pass() {
    for name in ["OpensshPrivateKey", "EncryptedPrivateKey", "DsaPrivateKey"] {
        let sc = Scrubber::builder().only([name]).build().unwrap();
        let rows = sc.validate();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, Status::Pass, "{name}");
    }
}

fn defaults() -> Scrubber {
    Scrubber::builder().with_defaults().build().unwrap()
}

/// A key cut off in its second line, as in a truncated log field.
fn unfinished(kind: &str) -> String {
    format!(
        "-----BEGIN {kind}-----\nMIIBugIBAAKBgQDfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKE\nZmFrZWRz"
    )
}

/// Every private key header that a built-in knows.
const KINDS: [&str; 7] = [
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
];

#[test]
fn a_key_without_its_end_line_is_redacted_to_the_end_of_the_value() {
    let sc = defaults();
    for kind in KINDS {
        let key = unfinished(kind);
        for (form, text) in [
            ("line breaks", key.clone()),
            ("CRLF", key.replace('\n', "\r\n")),
            ("escaped once", key.replace('\n', "\\n")),
            ("escaped twice", key.replace('\n', "\\\\n")),
            ("no breaks", key.replace('\n', "")),
            ("log prefixes", key.replace('\n', "\n2026-12-15 INFO app: ")),
        ] {
            let input = format!("key is {text}");
            assert_eq!(sc.scrub(&input), "key is **redacted**", "{kind}, {form}");
            assert_eq!(
                sc.scrub_bytes(input.as_bytes()),
                b"key is **redacted**",
                "{kind}, {form}"
            );
        }
    }
}

#[test]
fn an_unfinished_key_with_armor_headers_is_redacted() {
    let body = "lFgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVB";
    let pgp = format!(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: Demo 1\nComment: made up\n\n{body}"
    );
    let pem = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A\n\n{body}"
    );
    for key in [pgp, pem] {
        assert_eq!(defaults().scrub(&key), "**redacted**", "{key}");
    }
}

#[test]
fn an_armor_comment_cannot_close_a_pgp_private_key() {
    let sc = defaults();
    let begin = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
    let end = "-----END PGP PRIVATE KEY BLOCK-----";
    let body = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5";
    for comment in [
        format!("Comment: {end}"),
        format!("X-Example: the footer is {end}"),
        format!("Comment: \"example\", \"{end}\""),
    ] {
        let key = format!("{begin}\n{comment}\n\n{body}");
        for text in [
            key.clone(),
            key.replace('\n', "\r\n"),
            key.replace('\n', "\\n"),
            key.replace('\n', "\\\\n"),
        ] {
            assert_eq!(sc.scrub(&text), "**redacted**");
            assert_eq!(sc.scrub_bytes(text.as_bytes()), b"**redacted**");
        }
        #[cfg(feature = "json")]
        assert_eq!(
            sc.scrub_json(&serde_json::json!({"message": key})),
            serde_json::json!({"message": "**redacted**"})
        );
        let complete = format!("{key}\n{end}\nafter");
        for newline in ["\n", "\r\n", "\\n", "\\\\n"] {
            assert_eq!(
                sc.scrub(&complete.replace('\n', newline)),
                format!("{begin}**redacted**-----{newline}after")
            );
        }
    }
    // A comment can contain a literal backslash as well as a quoted footer.
    // Formatting the armor as a string must keep those characters distinct
    // from its line breaks.
    let key = format!("{begin}\nComment: example \\n {end}\n\n{body}");
    for text in [
        key.clone(),
        format!("{key:?}"),
        serde_json::to_string(&key).unwrap(),
    ] {
        assert!(!sc.scrub(&text).contains(body));
    }
}

/// The Base64 of a key in lines of `width` characters.
fn wrapped(body: &str, width: usize) -> Vec<String> {
    let text: Vec<char> = body.chars().filter(|c| !c.is_whitespace()).collect();
    text.chunks(width)
        .map(|line| line.iter().collect())
        .collect()
}

/// The body of the library's own PKCS#8 sample.
fn sample_body() -> String {
    let pattern = scrubber::patterns::ssh_dsa_private_key();
    let sample = pattern.testable_string().unwrap();
    let lines: Vec<&str> = sample.lines().collect();
    lines[1..lines.len() - 1].concat()
}

#[test]
fn an_unfinished_key_is_redacted_however_narrow_its_lines_are() {
    let sc = defaults();
    for width in [4, 8, 12, 15, 16, 64] {
        let lines = wrapped(&sample_body(), width);
        for count in [2, 3, lines.len() / 2, lines.len()] {
            let key = format!("-----BEGIN PRIVATE KEY-----\n{}", lines[..count].join("\n"));
            for (form, text) in [
                ("line breaks", key.clone()),
                ("last line break", format!("{key}\n")),
                ("CRLF", key.replace('\n', "\r\n")),
                ("escaped once", key.replace('\n', "\\n")),
                ("escaped twice", key.replace('\n', "\\\\r\\\\n")),
                ("indented", key.replace('\n', "\n        ")),
                ("joined strings", key.replace('\n', "\\n\" +\n    \"")),
            ] {
                assert_eq!(
                    sc.scrub(&format!("key is {text}")),
                    "key is **redacted**",
                    "{width}, {count} lines, {form}"
                );
            }
        }
    }
}

#[test]
fn an_unfinished_key_with_prefixed_body_lines_is_redacted() {
    let sc = defaults();
    for width in [16, 32, 48] {
        let lines = wrapped(&sample_body(), width);
        let prefixed: String = lines.iter().map(|line| format!("app | {line}\n")).collect();
        let key = format!("app | -----BEGIN PRIVATE KEY-----\n{prefixed}");
        assert_eq!(sc.scrub(&key), "app | **redacted**");
    }
}

#[test]
fn an_unfinished_narrow_key_of_any_kind_is_redacted() {
    for (kind, body) in BLOCKS {
        for width in [12, 15] {
            let key = wrapped(body, width).join("\n");
            let input = format!("key is -----BEGIN {kind}-----\n{key}");
            assert_eq!(
                defaults().scrub(&input),
                "key is **redacted**",
                "{kind}, {width}"
            );
        }
    }
    let body = "lFgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/U";
    let key = wrapped(body, 12).join("\n");
    let input = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: Demo 1\n\n{key}");
    assert_eq!(defaults().scrub(&input), "**redacted**");
}

#[test]
fn a_column_of_words_after_a_header_is_left_alone() {
    let sc = defaults();
    for words in [
        "then\nthe\nbody\nfollows\nthis\nheader\nof\na\nkey",
        "Then\nthe\nBODY\nfollows",
        "step1\nstep2\nstep3\nstep4\nstep5",
        "README\nsrc/main\nsrc/lib\nCargo",
        "GitHub\nGitLab\nYouTube\nLinkedIn\nand more",
        "1\n2\n3\n10\n20\n30\n2026",
        "MIIE...\nand so on",
    ] {
        let text = format!("it starts with -----BEGIN RSA PRIVATE KEY-----\n{words}\n");
        assert_eq!(sc.scrub(&text), text);
    }
}

#[test]
fn text_after_a_complete_key_is_kept() {
    let body = "MIIBugIBAAKBgQDfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKE";
    for kind in KINDS {
        let input =
            format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\nthe text goes on");
        assert_eq!(
            defaults().scrub(&input),
            format!("-----BEGIN {kind}-----**redacted**-----\nthe text goes on")
        );
    }
}

#[test]
fn a_key_after_a_complete_one_is_redacted_too() {
    let key = unfinished("RSA PRIVATE KEY");
    let input = format!("{key}\n-----END RSA PRIVATE KEY-----\nsecond\n{key}");
    assert_eq!(
        defaults().scrub(&input),
        "-----BEGIN RSA PRIVATE KEY-----**redacted**-----\nsecond\n**redacted**"
    );
}

#[test]
fn an_end_line_of_another_kind_ends_an_unfinished_key() {
    let key = unfinished("RSA PRIVATE KEY");
    let input = format!("{key}\n-----END PRIVATE KEY-----\nthe text goes on");
    assert_eq!(defaults().scrub(&input), "**redacted**\nthe text goes on");
}

#[test]
fn a_header_named_in_prose_is_left_alone() {
    let sc = defaults();
    for text in [
        "a file with -----BEGIN RSA PRIVATE KEY----- at the top is a key",
        "it starts with `-----BEGIN PRIVATE KEY-----`.",
        "grep -l '-----BEGIN OPENSSH PRIVATE KEY-----' ~/.ssh/*",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nis the first line of the file",
        "if text.contains(\"-----BEGIN EC PRIVATE KEY-----\") {\n    return true;\n}",
    ] {
        assert_eq!(sc.scrub(text), text);
    }
}

#[cfg(feature = "json")]
#[test]
fn an_unfinished_key_in_a_json_string_is_redacted() {
    let key = unfinished("RSA PRIVATE KEY");
    let escaped = key.replace('\n', "\\n");
    let value = serde_json::json!({"a": key, "b": escaped, "n": 1});
    assert_eq!(
        defaults().scrub_json(&value),
        serde_json::json!({"a": "**redacted**", "b": "**redacted**", "n": 1})
    );
}

#[test]
fn many_key_headers_take_linear_time() {
    let sc = defaults();
    for piece in [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY----- in prose\n",
        "-----BEGIN RSA PRIVATE KEY-----\nComment: x\n",
        "-----BEGIN RSA PRIVATE KEY-----\nword\nword\n",
        "-----BEGIN RSA PRIVATE KEY-----\\n\\n\\n",
        "-----BEGIN RSA PRIVATE KEY-----\n        \n        \n",
        // The line of each header passes for an armor header of those above.
        "A:-----BEGIN RSA PRIVATE KEY-----\n",
        "A:-----BEGIN RSA PRIVATE KEY----- ",
        "Comment:-----BEGIN RSA PRIVATE KEY-----\n",
        "Comment:-----BEGIN RSA PRIVATE KEY-----\\n",
        "app | Comment: -----BEGIN PRIVATE KEY-----\n",
        &("A:-----BEGIN RSA PRIVATE KEY-----\n".repeat(230) + "ok\n"),
        &("Comment:-----BEGIN RSA PRIVATE KEY-----\\n".repeat(190) + "ok\n"),
    ] {
        let start = std::time::Instant::now();
        let _ = sc.scrub(&piece.repeat(8_000 * 31 / piece.len()));
        let took = start.elapsed();
        assert!(took.as_secs() < 5, "{:?} took {took:?}", &piece[..31]);
    }
}

/// What stands after the header is neither random nor in its string.
#[test]
fn text_after_a_header_named_in_prose_is_kept() {
    let sc = defaults();
    let header = "-----BEGIN RSA PRIVATE KEY-----";
    for text in [
        format!("expected {header}\n/etc/ssl/private/server.key is empty\nrequest 42 failed"),
        format!("expected {header}\n================\nlog line 1 is ok"),
        format!("expected {header}\nconfiguration/directory missing"),
        format!("expected {header}\nERROR app: MissingConfigurationKey\nlog line 1 is ok"),
        format!("expected {header}\nrequest_id=1234567890abcdef\nnormal log line"),
        format!("expected {header}\n/v1beta/projects/list\nnormal log line"),
        format!("the first line is {header} here"),
        format!("msg=\"file lacks {header}\" next=\"ok\""),
        format!("msg=\"file lacks {header}\" requestIdentifier=\"ok\" n=1"),
        format!(r#"{{"message":"file lacks {header}","target":"app","n":1}}"#),
        format!(r#"{{"fields":{{"message":"file lacks {header}"}},"target":"app"}}"#),
        format!(r#"{{"message":"file lacks {header}","requestIdentifier":"a","n":1}}"#),
        format!(r#"{{\"message\":\"file lacks {header}\",\"requestIdentifier\":\"a\"}}"#),
    ] {
        assert_eq!(sc.scrub(&text), text);
    }
}

#[test]
fn an_unfinished_key_in_several_strings_is_redacted() {
    let sc = defaults();
    let lines = [
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA",
        "QyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R",
    ];
    let header = "-----BEGIN OPENSSH PRIVATE KEY-----";
    for text in [
        format!(r#"["{header}","{}","{}"]"#, lines[0], lines[1]),
        format!(
            "\"{header}\\n\" +\n    \"{}\\n\" +\n    \"{}\"",
            lines[0], lines[1]
        ),
        format!(r#"{{"key":"{header}\n{}"#, &lines[0][..16]),
    ] {
        let out = sc.scrub(&text);
        assert!(out.ends_with("**redacted**"), "{out}");
        assert!(!lines.iter().any(|line| out.contains(&line[..16])), "{out}");
    }
}

/// The first bytes of a small key are the same in every key of its kind.
#[test]
fn an_unfinished_narrow_key_is_recognized_by_its_start() {
    let header = "-----BEGIN PRIVATE KEY-----";
    for lines in [
        ["MHcCAQEE", "IJelL7Je", "pxwM/Xds", "Wpoa"],
        ["MIGkAgEB", "bdefghij", "klmnopqr", "stuv"],
        ["MIGHAgEA", "bdefghij", "klmnopqr", "stuv"],
        ["MIHsMFcG", "bdefghij", "klmnopqr", "stuv"],
        ["MC4CAQAw", "bdefghij", "klmnopqr", "stuv"],
        ["b3BlbnNz", "bdefghij", "klmnopqr", "stuv"],
    ] {
        let text = format!("{header}\n{} ... (truncated)", lines.join("\n"));
        let out = defaults().scrub(&text);
        assert!(out.starts_with("**redacted**"), "{out}");
        assert!(!out.contains(lines[0]), "{out}");
    }
    let words = format!("expected {header}\nMIGRATION\nfailed at step two");
    assert_eq!(defaults().scrub(&words), words);
}

/// Items of a list have no line break between them.
#[test]
fn an_unfinished_narrow_key_in_a_list_is_redacted() {
    let header = "-----BEGIN EC PRIVATE KEY-----";
    for items in [
        r#""MHcCAQEE","IHHLGZFv","d0uWkRFw""#,
        r#""MHcCAQEEIHHL", "GZFvd0uWkRFw", "e""#,
        r#""MHcCAQEEIHH""#,
        r#"\"MHcCAQEEIHHL\",\"GZFvd0uWkRFw\""#,
    ] {
        let quote = if items.starts_with('\\') {
            "\\\""
        } else {
            "\""
        };
        let out = defaults().scrub(&format!("[{quote}{header}{quote},{items}]"));
        assert_eq!(out, format!("[{quote}**redacted**"), "{items}");
    }
    let words = format!(r#"["{header}","server","client 2"]"#);
    assert_eq!(defaults().scrub(&words), words);
}

/// The name of a field after the header is no key, but its value can be one.
#[test]
fn a_key_in_the_field_after_its_header_is_redacted() {
    let body = wrapped(&sample_body(), 64)[..2].concat();
    let header = "-----BEGIN PRIVATE KEY-----";
    for text in [
        format!(r#"{{"begin":"{header}","body":"{body}"}}"#),
        format!(r#"begin="{header}" body="{body}""#),
    ] {
        let out = defaults().scrub(&text);
        assert!(!out.contains(&body[..32]), "{out}");
    }
}

/// Armor headers beyond any real length, and then a key.
#[test]
fn a_key_below_very_long_armor_headers_is_redacted() {
    let body = "lFgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVB";
    for comments in [
        "Comment: made up for this test\n".repeat(1_000),
        format!("Comment: {}\n", "made up ".repeat(4_000)),
    ] {
        let key = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n{comments}\n{body}");
        assert_eq!(defaults().scrub(&key), "**redacted**");
    }
}

#[test]
fn prefixed_pgp_armor_preserves_following_records() {
    let pattern = scrubber::patterns::pgp_private_block();
    let body = pattern
        .testable_string()
        .unwrap()
        .split_once("\n\n")
        .unwrap()
        .1;
    for sc in [
        defaults(),
        Scrubber::builder()
            .only(["PgpPrivateBlock"])
            .build()
            .unwrap(),
    ] {
        for (prefix, headers) in [
            ("app | ", ""),
            ("app | ", "Version: Test\n"),
            ("app | ", "Version: Test\nComment: One\n"),
            ("app | ", "Version: Test\nComment: One\nComment: Two\n"),
            ("[INFO] ", ""),
            ("INFO: ", "Version: Test\nComment: One\nComment: Two\n"),
            (
                "[2026-12-18 11:02:40] local.INFO: ",
                "Version: Test\nComment: One\nComment: Two\n",
            ),
            ("Dec 18 11:02:40 host worker[12]: ", ""),
        ] {
            let block = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n{headers}\n{body}");
            let logged = block
                .lines()
                .map(|line| format!("{prefix}{line}"))
                .collect::<Vec<_>>()
                .join("\n");
            let input = format!("before\n{logged}\nafter");
            let output = sc.scrub(&input);
            assert!(
                output.starts_with("before\n")
                    && output.ends_with("\nafter")
                    && output.contains("**redacted**")
            );
            assert!(!body.lines().any(|line| output.contains(line)));
            assert_eq!(sc.scrub_bytes(input.as_bytes()), output.as_bytes());
            #[cfg(feature = "json")]
            assert_eq!(
                sc.scrub_json(&serde_json::json!({"message":input}))["message"],
                output
            );
        }
    }
}

#[test]
fn rendered_pgp_line_breaks_preserve_the_next_record() {
    let sc = defaults();
    let pgp = scrubber::patterns::pgp_private_block();
    let sample = pgp.testable_string().unwrap();
    let first = sample.split_once("\n\n").unwrap().1.lines().next().unwrap();
    for sep in ["#012", r"\u000a", r"\x0a", "<br>", "&#10;", "%0A", " "] {
        let block = sample.replace('\n', sep);
        let output = sc.scrub(&format!("before\n{block}\nafter"));
        assert!(
            output.starts_with("before\n") && output.ends_with("\nafter"),
            "{sep}"
        );
        assert!(
            output.contains("**redacted**") && !output.contains(first),
            "{sep}"
        );
    }
}
