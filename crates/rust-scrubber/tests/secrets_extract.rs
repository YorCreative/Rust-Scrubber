#![cfg(feature = "secrets")]

use scrubber::secrets::{
    Action, DepthKind, NamedSecret, ProviderFailure, clean, extract_value, flatten_value,
    is_scrubbable, safe_name, subject_directory, subject_entry, subject_entry_of_directory,
    subject_row, subject_secret,
};
use serde_json::value::RawValue;

/// Continue mode: every warning is kept as its message, and extraction goes on.
fn extract(name: &str, raw: &[u8]) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut warn = |f: ProviderFailure| {
        warnings.push(f.to_string());
        Ok(())
    };
    let secrets = extract_value(name, raw, &mut warn).unwrap();
    (pairs(secrets), warnings)
}

/// Strict mode: the first warning is returned as the error.
fn extract_strict(name: &str, raw: &[u8]) -> Result<Vec<NamedSecret>, ProviderFailure> {
    let mut warn = |f: ProviderFailure| Err(f);
    extract_value(name, raw, &mut warn)
}

fn pairs(secrets: Vec<NamedSecret>) -> Vec<(String, Vec<u8>)> {
    secrets
        .into_iter()
        .map(|s| (s.name.clone(), s.value.to_vec()))
        .collect()
}

fn names(secrets: &[(String, Vec<u8>)]) -> Vec<&str> {
    secrets.iter().map(|(n, _)| n.as_str()).collect()
}

fn pair(name: &str, value: &str) -> (String, Vec<u8>) {
    (name.to_owned(), value.as_bytes().to_vec())
}

/// `{"n":` wrapped `levels - 1` times around `{"leaf":"deep-value-8888"}`.
fn nested_objects(levels: usize) -> String {
    format!(
        "{}{{\"leaf\":\"deep-value-8888\"}}{}",
        "{\"n\":".repeat(levels - 1),
        "}".repeat(levels - 1)
    )
}

#[test]
fn diagnostic_shapes() {
    let f = ProviderFailure::new("RuntimeException", Action::Retrieve)
        .provider("aws")
        .subject(subject_secret("db"));
    assert_eq!(
        f.to_string(),
        "Scrubber: failed to retrieve secret 'db' from provider aws: RuntimeException"
    );
    assert_eq!(f.category(), "RuntimeException");
    assert_eq!(f.provider_key(), Some("aws"));
    assert_eq!(f.subject_text(), Some("secret 'db'"));
    assert_eq!(f.action_kind(), Action::Retrieve);
    assert_eq!(f.depth_kind(), None);

    assert_eq!(subject_secret("a"), "secret 'a'");
    assert_eq!(subject_directory("app/"), "directory 'app/'");
    assert_eq!(subject_entry(3), "entry 3");
    assert_eq!(subject_row(7), "row 7");
    assert_eq!(
        subject_entry_of_directory(2, "app"),
        "entry 2 of directory 'app/'"
    );
    assert_eq!(
        subject_entry_of_directory(1, "a\nb"),
        "entry 1 of directory 'a?b/'"
    );

    let none = ProviderFailure::new("RuntimeException", Action::Load);
    assert_eq!(
        none.to_string(),
        "Scrubber: failed to load secrets: RuntimeException"
    );
    assert_eq!(none.provider_key(), None);
    assert_eq!(none.subject_text(), None);

    assert_eq!(
        ProviderFailure::new("provider is not registered", Action::Load)
            .provider("foo")
            .to_string(),
        "Scrubber: failed to load secrets from provider foo: provider is not registered"
    );
    assert_eq!(
        ProviderFailure::new("not a Secret (int)", Action::Load)
            .provider("stub")
            .subject(subject_entry(2))
            .to_string(),
        "Scrubber: failed to load entry 2 from provider stub: not a Secret (int)"
    );
    assert_eq!(
        ProviderFailure::new("unexpected response", Action::Retrieve)
            .provider("gitlab")
            .subject(subject_secret("DB\nKEY"))
            .to_string(),
        "Scrubber: failed to retrieve secret 'DB?KEY' from provider gitlab: unexpected response"
    );
    assert_eq!(
        ProviderFailure::new("HTTP 403", Action::List)
            .provider("vault")
            .subject(subject_directory("app/"))
            .to_string(),
        "Scrubber: failed to list directory 'app/' from provider vault: HTTP 403"
    );
    assert_eq!(
        ProviderFailure::new("invalid variable", Action::Read)
            .provider("gitlab")
            .subject(subject_row(101))
            .to_string(),
        "Scrubber: failed to read row 101 from provider gitlab: invalid variable"
    );

    // The provider is a safe name; the subject and the category are cleaned
    // but not capped.
    let long_provider = "p".repeat(150);
    let f = ProviderFailure::new("a\x1bb", Action::Load)
        .provider(format!("va\nult{long_provider}"))
        .subject(format!("entry 1 \u{202E}{}", "s".repeat(150)));
    let expected_provider = format!("va?ult{}...", "p".repeat(91));
    assert_eq!(
        f.to_string(),
        format!(
            "Scrubber: failed to load entry 1 ?{} from provider {expected_provider}: a?b",
            "s".repeat(150)
        )
    );
    assert_eq!(f.category(), "a?b");
    assert_eq!(f.provider_key(), Some(expected_provider.as_str()));

    // Debug never prints more than the diagnostic.
    let debug = format!("{f:?}");
    assert!(debug.contains("Scrubber: failed to load"), "{debug}");

    let s = NamedSecret {
        name: "db.password".into(),
        value: b"hunter2-sentinel".to_vec().into(),
    };
    let debug = format!("{s:?}");
    assert!(debug.contains("db.password"), "{debug}");
    assert!(!debug.contains("hunter2-sentinel"), "{debug}");
}

#[test]
fn action_setter_overrides() {
    let base = || ProviderFailure::new("boom", Action::Load).provider("stub");
    for (action, word) in [
        (Action::Load, "load"),
        (Action::Retrieve, "retrieve"),
        (Action::List, "list"),
        (Action::Read, "read"),
    ] {
        let f = base().action(action);
        assert_eq!(f.action_kind(), action);
        assert_eq!(
            f.to_string(),
            format!("Scrubber: failed to {word} secrets from provider stub: boom")
        );
    }
    // A later setter wins.
    assert_eq!(
        ProviderFailure::new("boom", Action::Retrieve)
            .action(Action::List)
            .action(Action::Read)
            .to_string(),
        "Scrubber: failed to read secrets: boom"
    );
    // So does a later provider or subject.
    assert_eq!(
        ProviderFailure::new("boom", Action::Load)
            .provider("a")
            .provider("b")
            .subject(subject_entry(1))
            .subject(subject_row(2))
            .to_string(),
        "Scrubber: failed to load row 2 from provider b: boom"
    );
}

#[test]
fn names_are_cleaned_and_capped() {
    assert_eq!(safe_name("a\nb\x1bc\u{202E}d"), "a?b?c?d");
    assert_eq!(clean("a\nb\x1bc\u{202E}d"), "a?b?c?d");
    // Invalid UTF-8 arrives as U+FFFD after a lossy conversion.
    assert_eq!(clean(&String::from_utf8_lossy(b"a\xFFb")), "a?b");
    assert_eq!(clean("a\u{FFFD}b"), "a?b");
    // Private use and unassigned code points are \p{C} too.
    assert_eq!(clean("a\u{E000}b\u{378}c"), "a?b?c");
    // Ordinary text is untouched.
    assert_eq!(safe_name("db.password-é ä"), "db.password-é ä");
    assert_eq!(safe_name(""), "");

    let x100 = "x".repeat(100);
    assert_eq!(safe_name(&x100), x100);
    let x101 = "x".repeat(101);
    assert_eq!(safe_name(&x101), format!("{}...", "x".repeat(97)));
    let x500 = safe_name(&"x".repeat(500));
    assert_eq!(x500.chars().count(), 100);
    assert!(x500.ends_with("..."));
    // Characters, not bytes.
    assert_eq!(
        safe_name(&"é".repeat(101)),
        format!("{}...", "é".repeat(97))
    );
    // clean() never caps.
    assert_eq!(clean(&x101), x101);

    for name in [x101.as_str(), "a\nb\x1bc\u{202E}d", "plain", "\u{378}"] {
        let once = safe_name(name);
        assert_eq!(safe_name(&once), once);
        assert_eq!(clean(&clean(name)), clean(name));
    }
}

#[test]
fn depth_messages() {
    let nesting = ProviderFailure::depth(DepthKind::Nesting, "bundle", 10);
    assert_eq!(
        nesting.to_string(),
        "Scrubber: secret 'bundle' exceeds the maximum nesting depth of 10; deeper values were not loaded"
    );
    assert_eq!(nesting.category(), "nesting depth limit");
    assert_eq!(nesting.subject_text(), Some("secret 'bundle'"));
    assert_eq!(nesting.depth_kind(), Some(DepthKind::Nesting));
    assert_eq!(nesting.provider_key(), None);
    assert_eq!(
        nesting.provider("gitlab").to_string(),
        "Scrubber: secret 'bundle' from provider gitlab exceeds the maximum nesting depth of 10; deeper values were not loaded"
    );

    let decoder = ProviderFailure::depth(DepthKind::Decoder, "root", 512);
    assert_eq!(
        decoder.to_string(),
        "Scrubber: secret 'root' exceeds the maximum nesting depth of 512; the value could not be decoded, so none of its fields were loaded"
    );
    assert_eq!(decoder.category(), "decoder depth limit");
    assert_eq!(decoder.subject_text(), Some("secret 'root'"));
    assert_eq!(
        decoder.provider("google").to_string(),
        "Scrubber: secret 'root' from provider google exceeds the maximum nesting depth of 512; the value could not be decoded, so none of its fields were loaded"
    );

    let directory = ProviderFailure::depth(DepthKind::Directory, "app\n/", 10);
    assert_eq!(
        directory.to_string(),
        "Scrubber: Vault path 'app?/' exceeds the maximum directory depth of 10; secrets below it were not loaded"
    );
    assert_eq!(directory.category(), "directory depth limit");
    assert_eq!(directory.subject_text(), Some("directory 'app?/'"));
    let directory = directory.provider("vault");
    assert_eq!(
        directory.to_string(),
        "Scrubber: Vault path 'app?/' from provider vault exceeds the maximum directory depth of 10; secrets below it were not loaded"
    );
    assert_eq!(directory.provider_key(), Some("vault"));

    // The name is a safe name.
    let long = ProviderFailure::depth(DepthKind::Nesting, &"n".repeat(120), 10);
    assert!(
        long.to_string()
            .starts_with(&format!("Scrubber: secret '{}...' exceeds", "n".repeat(97)))
    );
}

#[test]
fn flattening_order_and_names() {
    let raw = r#"{"username":"u","password":"p@ss","port":5432,"tls":true,"opts":{"key":"k"}}"#;
    let (secrets, warnings) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![
            pair("db.username", "u"),
            pair("db.password", "p@ss"),
            pair("db.port", "5432"),
            pair("db.opts.key", "k"),
            pair("db", raw),
        ]
    );
    assert!(warnings.is_empty());

    // Escapes are decoded in the leaf; the original keeps them.
    let raw = r#"{"password":"päss\/word","tls":true}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![pair("db.password", "päss/word"), pair("db", raw)]
    );
    let raw = r#"{"password":"pass\\word-zyx-9842","u":"é😀"}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![
            pair("db.password", "pass\\word-zyx-9842"),
            pair("db.u", "é😀"),
            pair("db", raw),
        ]
    );

    // Array indices and surrounding whitespace.
    let raw = " [\"a\", [\"b\", null], {\"c\": -1.5e3}] \n";
    let (secrets, _) = extract("x", raw.as_bytes());
    assert_eq!(
        names(&secrets),
        vec!["x.0", "x.1.0", "x.2.c", "x"],
        "{secrets:?}"
    );
    assert_eq!(secrets[2].1, b"-1.5e3");
    assert_eq!(secrets[3].1, raw.as_bytes());

    // Vault: the same flattening, without the original.
    let value: Box<RawValue> =
        serde_json::from_str(r#"{"username":"u","password":"Pa55-w0rd!","n":{"x":1}}"#).unwrap();
    let mut warn = |f: ProviderFailure| Err(f);
    let secrets = pairs(flatten_value("db", &value, &mut warn).unwrap());
    assert_eq!(
        secrets,
        vec![
            pair("db.username", "u"),
            pair("db.password", "Pa55-w0rd!"),
            pair("db.n.x", "1"),
        ]
    );
}

#[test]
fn kept_originals() {
    for raw in [
        r#"{"enabled":true}"#,
        r#"{"a":null}"#,
        r#"{"a":{}}"#,
        "[true,false]",
        r#"{"a":""}"#,
    ] {
        let (secrets, warnings) = extract("config", raw.as_bytes());
        assert_eq!(secrets, vec![pair("config", raw)], "{raw}");
        assert!(warnings.is_empty());
    }

    let (secrets, _) = extract("x", br#"{"pin":"0"}"#);
    assert_eq!(
        secrets,
        vec![pair("x.pin", "0"), pair("x", r#"{"pin":"0"}"#)]
    );
    let (secrets, _) = extract("x", br#"{"pin":0}"#);
    assert_eq!(secrets, vec![pair("x.pin", "0"), pair("x", r#"{"pin":0}"#)]);

    // Vault keeps no original, so a leafless secret loads nothing.
    for raw in [r#"{"enabled":true}"#, r#"{"a":{}}"#, "{}", "null"] {
        let value: Box<RawValue> = serde_json::from_str(raw).unwrap();
        let mut warn = |f: ProviderFailure| Err(f);
        assert!(
            flatten_value("v", &value, &mut warn).unwrap().is_empty(),
            "{raw}"
        );
    }
}

#[test]
fn empty_containers_and_scalars() {
    for raw in ["{}", "[]", " \n\t{ \r\n}\n ", "\t[ \n ]  ", ""] {
        let (secrets, warnings) = extract("x", raw.as_bytes());
        assert!(secrets.is_empty(), "{raw:?}");
        assert!(warnings.is_empty());
    }

    assert_eq!(extract("x", b"plain").0, vec![pair("x", "plain")]);
    assert_eq!(extract("x", b"0").0, vec![pair("x", "0")]);
    // A blank value is still a value here; min_length decides later.
    assert_eq!(extract("x", b"  ").0, vec![pair("x", "  ")]);
    for raw in [
        "123",
        "\"str\"",
        "true",
        "null",
        " 12.5 ",
        r#"{"a":"#,
        r#"{"a":1}x"#,
        "[1,]",
        r#"{"a":"\ud800"}"#,
        r#"{"a":"\udc00x"}"#,
    ] {
        assert_eq!(
            extract("x", raw.as_bytes()).0,
            vec![pair("x", raw)],
            "{raw}"
        );
    }

    // Vault: a scalar other than null is not secret data.
    let value: Box<RawValue> = serde_json::from_str("\"s\"").unwrap();
    let mut warn = |f: ProviderFailure| Err(f);
    let err = flatten_value("v", &value, &mut warn).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Scrubber: failed to retrieve secrets: unexpected response"
    );
}

#[test]
fn duplicate_keys_last_wins_at_first_position() {
    let raw = r#"{"token":"first-value-1111","token":"last-value-2222"}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![pair("db.token", "last-value-2222"), pair("db", raw)]
    );

    let raw = r#"{"token":"first-value-1111","other":"o","token":"last-value-2222"}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![
            pair("db.token", "last-value-2222"),
            pair("db.other", "o"),
            pair("db", raw),
        ]
    );

    // A later non-leaf drops the earlier leaf.
    let raw = r#"{"a":"first","b":"b","a":true}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(secrets, vec![pair("db.b", "b"), pair("db", raw)]);
}

#[test]
fn big_integer_leaf_keeps_its_digits() {
    let raw = r#"{"id":12345678901234567890123}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![pair("db.id", "12345678901234567890123"), pair("db", raw)]
    );

    // Every number keeps its source text.
    let raw = r#"{"f":30.5,"e":1E+25,"n":-0,"big":-98765432109876543210.000001}"#;
    let (secrets, _) = extract("db", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![
            pair("db.f", "30.5"),
            pair("db.e", "1E+25"),
            pair("db.n", "-0"),
            pair("db.big", "-98765432109876543210.000001"),
            pair("db", raw),
        ]
    );

    let value: Box<RawValue> = serde_json::from_str(r#"{"id":12345678901234567890123}"#).unwrap();
    let mut warn = |f: ProviderFailure| Err(f);
    assert_eq!(
        pairs(flatten_value("v", &value, &mut warn).unwrap()),
        vec![pair("v.id", "12345678901234567890123")]
    );
}

#[test]
fn binary_values_round_trip() {
    let raw = b"\x00\x01\x02\x03\xFF\xFE";
    let (secrets, warnings) = extract("bin", raw);
    assert_eq!(secrets, vec![("bin".to_owned(), raw.to_vec())]);
    assert!(warnings.is_empty());

    // Invalid UTF-8 is never parsed as JSON, even when it looks like JSON.
    let raw = b"{\"a\":\"\xFF\"}";
    assert_eq!(
        extract("bin", raw).0,
        vec![("bin".to_owned(), raw.to_vec())]
    );
}

#[test]
fn nesting_depth_10_warns_and_stops() {
    // `deep` holds 10 more containers, so its innermost one sits at depth 11
    // and the container at depth 10 is cut off.
    let deep = nested_objects(11);
    let raw = format!(r#"{{"shallow":"keep-me-7777","deep":{deep}}}"#);
    let (secrets, warnings) = extract("root", raw.as_bytes());
    assert_eq!(
        secrets,
        vec![pair("root.shallow", "keep-me-7777"), pair("root", &raw)]
    );
    assert_eq!(
        warnings,
        vec![
            "Scrubber: secret 'root' exceeds the maximum nesting depth of 10; deeper values were not loaded"
        ]
    );

    // Strict mode stops at the warning.
    let err = extract_strict("root", raw.as_bytes()).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("secret 'root'"), "{message}");
    assert!(!message.contains("root.deep"));
    assert!(!message.contains("deep-value-8888"));
    assert!(!message.contains("keep-me-7777"));
    assert_eq!(err.depth_kind(), Some(DepthKind::Nesting));

    // Every leaf too deep: the original alone, and one warning.
    let raw = format!(r#"{{"deep":{deep}}}"#);
    let (secrets, warnings) = extract("root", raw.as_bytes());
    assert_eq!(secrets, vec![pair("root", &raw)]);
    assert_eq!(warnings.len(), 1);

    // A leaf 10 segments below the name is kept; an empty container at
    // depth 10 is no loss and gives no warning.
    let raw = format!(
        "{}{{\"leaf\":\"ten\",\"e\":{{}},\"a\":[]}}{}",
        "{\"n\":".repeat(9),
        "}".repeat(9)
    );
    let (secrets, warnings) = extract("root", raw.as_bytes());
    assert_eq!(
        names(&secrets),
        vec![format!("root{}.leaf", ".n".repeat(9)).as_str(), "root"]
    );
    assert!(warnings.is_empty(), "{warnings:?}");

    // Each cut-off container warns, as in PHP.
    let raw = format!(r#"{{"a":{deep},"b":{deep}}}"#);
    let (_, warnings) = extract("root", raw.as_bytes());
    assert_eq!(warnings.len(), 2);

    // Vault: the same limit on decoded data.
    let value: Box<RawValue> =
        serde_json::from_str(&format!(r#"{{"shallow":"keep-me-7777","deep":{deep}}}"#)).unwrap();
    let mut warnings = Vec::new();
    let mut warn = |f: ProviderFailure| {
        warnings.push(f.to_string());
        Ok(())
    };
    let secrets = pairs(flatten_value("app/db", &value, &mut warn).unwrap());
    assert_eq!(secrets, vec![pair("app/db.shallow", "keep-me-7777")]);
    assert_eq!(
        warnings,
        vec![
            "Scrubber: secret 'app/db' exceeds the maximum nesting depth of 10; deeper values were not loaded"
        ]
    );
    let mut strict = |f: ProviderFailure| Err(f);
    assert!(flatten_value("app/db", &value, &mut strict).is_err());
}

#[test]
fn decoder_depth_512_boundary() {
    // 512 levels decode: only the extractor's own limit of 10 applies.
    let raw = nested_objects(512);
    let (secrets, warnings) = extract("root", raw.as_bytes());
    assert_eq!(secrets, vec![pair("root", &raw)]);
    assert_eq!(
        warnings,
        vec![
            "Scrubber: secret 'root' exceeds the maximum nesting depth of 10; deeper values were not loaded"
        ]
    );
    let arrays = format!("{}{}", "[".repeat(512), "]".repeat(512));
    let (_, warnings) = extract("root", arrays.as_bytes());
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("depth of 10;"));

    // 513 levels are refused whole.
    let raw = nested_objects(513);
    let decoder = "Scrubber: secret 'root' exceeds the maximum nesting depth of 512; the value could not be decoded, so none of its fields were loaded";
    let (secrets, warnings) = extract("root", raw.as_bytes());
    assert_eq!(secrets, vec![pair("root", &raw)]);
    assert_eq!(warnings, vec![decoder]);
    let err = extract_strict("root", raw.as_bytes()).unwrap_err();
    assert_eq!(err.to_string(), decoder);
    assert_eq!(err.depth_kind(), Some(DepthKind::Decoder));
    assert!(!err.to_string().contains("deep-value-8888"));

    let arrays = format!("{}{}", "[".repeat(513), "]".repeat(513));
    let (secrets, warnings) = extract("root", arrays.as_bytes());
    assert_eq!(secrets, vec![pair("root", &arrays)]);
    assert_eq!(warnings, vec![decoder]);
    // Unclosed brackets past the limit still hit the decoder limit first.
    let open = "[".repeat(600);
    assert_eq!(extract("root", open.as_bytes()).1, vec![decoder]);

    // Brackets inside strings are not nesting, escaped quotes included.
    let raw = format!(r#"["{}","\"{}"]"#, "[".repeat(600), "{".repeat(600));
    let (secrets, warnings) = extract("s", raw.as_bytes());
    assert_eq!(names(&secrets), vec!["s.0", "s.1", "s"]);
    assert!(warnings.is_empty());
}

#[test]
fn scrubbable_rules() {
    let values: [(&str, &[u8]); 10] = [
        ("three", b"abc"),
        ("zero", b"0"),
        ("empty", b""),
        ("blank", b" \t\r\n"),
        ("nul", b"\0\0\0\0\0"),
        ("four", b"abcd"),
        ("umlauts", "äöü".as_bytes()),
        ("binary3", b"\xff\xfe\xfd"),
        ("binary4", b"\xff\xfe\xfd\xfc"),
        ("truncated", b"\xe4\xb8\xe4\xb8\xe4\xb8"),
    ];
    let loaded = |min: usize| -> Vec<&str> {
        values
            .iter()
            .filter(|(_, v)| is_scrubbable(v, min))
            .map(|(n, _)| *n)
            .collect()
    };
    assert_eq!(
        loaded(0),
        vec![
            "three",
            "zero",
            "four",
            "umlauts",
            "binary3",
            "binary4",
            "truncated"
        ]
    );
    assert_eq!(loaded(4), vec!["four", "binary4"]);
    assert!(is_scrubbable(b"\xe4\xb8\xe4\xb8\xe4\xb8", 3));
    assert!(!is_scrubbable(b"\xe4\xb8\xe4\xb8\xe4\xb8", 4));
    assert!(is_scrubbable("äöü".as_bytes(), 3));
    assert!(!is_scrubbable("äöü".as_bytes(), 4));

    // The whole PHP trim set is blank, and nothing else is.
    assert!(!is_scrubbable(b" \t\n\r\0\x0B", 0));
    assert!(!is_scrubbable(b"\x0B", 0));
    assert!(is_scrubbable("\u{a0}".as_bytes(), 0));
    assert!(is_scrubbable(b"\x0C", 0));
    // Surrounding blanks count toward the length.
    assert!(is_scrubbable(b"  ab  ", 6));
    assert!(!is_scrubbable(b"  ab  ", 7));
    assert!(is_scrubbable(b"\tx\n", 1));
}
