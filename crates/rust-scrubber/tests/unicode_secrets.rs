//! Literal secrets in any script: letter case, composed and decomposed forms.

use scrubber::Scrubber;

fn with_secret(secret: impl AsRef<[u8]>) -> Scrubber {
    Scrubber::builder().secret(secret).build().unwrap()
}

#[test]
fn letter_case_and_composition_do_not_matter() {
    for (name, secret, text) in [
        ("same", "Pässwörd", "Pässwörd"),
        ("upper case", "pässwörd", "PÄSSWÖRD"),
        ("lower case", "PÄSSWÖRD", "pässwörd"),
        (
            "composed, decomposed text",
            "pässwörd",
            "pa\u{308}sswo\u{308}rd",
        ),
        (
            "decomposed, composed text",
            "pa\u{308}sswo\u{308}rd",
            "PÄSSWÖRD",
        ),
        (
            "marks in another order",
            "q\u{323}\u{307}x1",
            "q\u{307}\u{323}x1",
        ),
        ("Greek, with a final sigma", "ΟΔΥΣΣΕΥΣ-1", "οδυσσευς-1"),
        ("Cyrillic", "Пароль-1", "пАРОЛЬ-1"),
        ("sharp s", "straße-1", "STRASSE-1"),
        (
            "Hangul",
            "비밀번호",
            "\u{1107}\u{1175}\u{1106}\u{1175}\u{11af}\u{1107}\u{1165}\u{11ab}\u{1112}\u{1169}",
        ),
        ("no letters of two cases", "秘密の鍵", "秘密の鍵"),
    ] {
        let sc = with_secret(secret);
        let input = format!("früh {text}, später");
        assert_eq!(sc.scrub(&input), "früh **redacted**, später", "{name}");
        assert_eq!(
            sc.scrub_bytes(input.as_bytes()),
            "früh **redacted**, später".as_bytes(),
            "{name}"
        );
    }
}

#[test]
fn escaped_text_is_matched_in_every_form() {
    let sc = with_secret("Pä\"ss-1");
    for text in ["PÄ\"SS-1", "Pa\u{308}\"ss-1"] {
        let json = serde_json::to_string(text).unwrap();
        for logged in [format!("{text:?}"), json] {
            assert_eq!(sc.scrub(&logged), "\"**redacted**\"", "{logged}");
        }
    }
}

#[test]
fn nested_json_and_debug_match_either_unicode_spelling() {
    let spellings = ["Pä\"ss-1", "Pa\u{308}\"ss-1"];
    for secret in spellings {
        let sc = with_secret(secret);
        for value in spellings {
            let json = serde_json::to_string(value).unwrap();
            let debug = format!("{value:?}");
            for logged in [format!("{json:?}"), serde_json::to_string(&debug).unwrap()] {
                let result = sc.test(&logged);
                assert_eq!(result.scrubbed, r#""\"**redacted**\"""#);
                assert_eq!(result.patterns["Secret"], 1);
            }
        }
    }
}

#[test]
fn a_match_never_splits_a_character() {
    for (secret, text, want) in [
        ("resume", "é RESUMÉ é", "é **redacted** é"),
        ("resume", "resume\u{301}s", "**redacted**s"),
        ("schlu", "Schlüssel", "**redacted**ssel"),
        ("\u{308}sse", "Schlüssel", "Schl**redacted**l"),
    ] {
        assert_eq!(with_secret(secret).scrub(text), want, "{secret} in {text}");
    }
}

#[test]
fn bytes_that_are_not_utf_8_match_as_they_are() {
    let secret = b"key-\xff\xc3-Ab";
    let sc = with_secret(secret);
    let found = sc.scrub_bytes("é ".as_bytes());
    assert_eq!(found, "é ".as_bytes());
    assert_eq!(
        sc.scrub_bytes(&[b"\xc3\xa9 ".as_slice(), b"KEY-\xff\xc3-aB", b" \xfe"].concat()),
        b"\xc3\xa9 **redacted** \xfe"
    );
}

#[test]
fn text_around_invalid_bytes_is_still_searched() {
    let sc = with_secret("schlüssel");
    assert_eq!(
        sc.scrub_bytes(&[b"\xff\xe2\x82".as_slice(), "SCHLÜSSEL".as_bytes(), b"\xc3"].concat()),
        b"\xff\xe2\x82**redacted**\xc3"
    );
}

#[test]
fn secrets_that_differ_only_in_case_or_form_are_one_hit() {
    let sc = Scrubber::builder()
        .secret("schlüssel")
        .secret("SCHLU\u{308}SSEL")
        .build()
        .unwrap();
    let result = sc.test("ein Schlüssel");
    assert_eq!(result.patterns["Secret"], 1);
}

#[cfg(feature = "json")]
#[test]
fn json_keys_and_values_are_searched_in_every_form() {
    let sc = with_secret("schlüssel");
    assert_eq!(
        sc.scrub_json(&serde_json::json!({"SCHLÜSSEL": "schlu\u{308}ssel é"})),
        serde_json::json!({"**redacted**": "**redacted** é"})
    );
}

#[cfg(feature = "log")]
#[test]
fn a_secret_that_ends_in_the_line_break_of_a_record_is_found() {
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Seen(Arc<Mutex<String>>);
    impl log::Log for Seen {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &log::Record<'_>) {
            *self.0.lock().unwrap() = record.args().to_string();
        }
        fn flush(&self) {}
    }
    let seen = Seen::default();
    let logger = scrubber::ScrubLogger::new(seen.clone(), with_secret("äöü-ÄÖÜ\n"));
    let decomposed = "A\u{308}O\u{308}U\u{308}-a\u{308}o\u{308}u\u{308}\n";
    log::Log::log(
        &logger,
        &log::Record::builder()
            .args(format_args!("{decomposed}"))
            .build(),
    );
    assert_eq!(*seen.0.lock().unwrap(), "**redacted**\n");
}

#[test]
fn long_text_takes_linear_time() {
    let sc = with_secret("schlüssel-schlüssel");
    for piece in [
        "schlüssel-",
        "\u{308}",
        "é",
        "e\u{301}",
        "漢字",
        "\u{1100}\u{1161}",
    ] {
        let start = std::time::Instant::now();
        let _ = sc.scrub(&piece.repeat(400_000 / piece.len()));
        assert!(start.elapsed().as_secs() < 10, "{piece:?}");
    }
}

#[test]
fn unicode_boundaries_preserve_exact_matches_and_counts() {
    for (secret, input) in [
        ("Straße7", "STRAẞE7"),
        ("STRAẞE7", "Straße7"),
        ("café", "café\u{327}"),
        ("café", "cafe\u{301}\u{327}"),
        ("café", "café"),
    ] {
        let sc = with_secret(secret);
        let result = sc.test(&format!("keep {input} and tea-free"));
        assert_eq!(
            result.scrubbed, "keep **redacted** and tea-free",
            "{input:?}"
        );
        assert_eq!(result.patterns["Secret"], 1);
        assert_eq!(sc.scrub("cafe and cafeteria"), "cafe and cafeteria");
    }
}

#[test]
fn a_trailing_mark_cannot_hide_a_literal_with_reordered_marks() {
    let secret = "demo7q\u{0307}\u{0323}";
    let sc = with_secret(secret);
    for suffix in ["", "\u{0334}"] {
        let result = sc.test(&format!("keep {secret}{suffix} end"));
        assert_eq!(result.scrubbed, "keep **redacted** end");
        assert_eq!(result.patterns["Secret"], 1);
    }
}

#[test]
fn marks_in_any_order_are_one_hit_for_each_occurrence() {
    let dot = "\u{0307}";
    let below = "\u{0323}";
    let overlay = "\u{0334}";
    for secret in [
        // out of order, in order, inside the secret, at both ends
        format!("demo7q{dot}{below}"),
        format!("demo7q{below}{dot}"),
        format!("q{dot}{below}demo7"),
        format!("{dot}{below}demo7q{dot}{below}"),
    ] {
        let sc = with_secret(&secret);
        let other = secret.replace(&format!("{dot}{below}"), &format!("{below}{dot}"));
        // Marks at the start belong to the last character before them, and a
        // match never splits a character.
        let adjacent = if secret.starts_with(dot) { 1 } else { 2 };
        for (text, hits) in [
            (secret.clone(), 1),
            (secret.to_uppercase(), 1),
            (other, 1),
            (format!("{secret}{overlay}"), 1),
            (format!("{secret} and {secret}{overlay}"), 2),
            (format!("{secret}{secret}"), adjacent),
        ] {
            let result = sc.test(&format!("keep {text} end"));
            assert!(!result.scrubbed.contains("demo7"), "{secret:?} in {text:?}");
            assert!(
                result.scrubbed.starts_with("keep") && result.scrubbed.ends_with(" end"),
                "{secret:?} in {text:?}: {}",
                result.scrubbed
            );
            assert_eq!(result.patterns["Secret"], hits, "{secret:?} in {text:?}");
        }
        // Another mark in place of one of the secret's is another text.
        let different = secret.replace(dot, "\u{0308}");
        assert_eq!(sc.scrub(&different), different);
    }
}

#[test]
fn escaped_forms_with_reordered_marks_are_matched_before_another_mark() {
    let secret = "de\"mo\\7q\u{0307}\u{0323}";
    let sc = with_secret(secret);
    for suffix in ["", "\u{0334}"] {
        let text = format!("{secret}{suffix}");
        for logged in [serde_json::to_string(&text).unwrap(), format!("{text:?}")] {
            let result = sc.test(&format!("a {logged} b"));
            assert!(!result.scrubbed.contains("mo"), "{}", result.scrubbed);
            assert!(
                result.scrubbed.starts_with("a \"**redacted**")
                    && result.scrubbed.ends_with("\" b"),
                "{}",
                result.scrubbed
            );
            assert_eq!(result.patterns["Secret"], 1, "{logged}");
        }
    }
}

#[test]
fn reordered_marks_between_invalid_bytes_keep_their_offsets() {
    let secret = "demo7q\u{0307}\u{0323}";
    let sc = with_secret(secret);
    let input = [
        b"\xff\xc3 ".as_slice(),
        secret.as_bytes(),
        "\u{0334}".as_bytes(),
        b"\xe2\x82 x \xfe",
    ]
    .concat();
    assert_eq!(
        sc.scrub_bytes(&input),
        b"\xff\xc3 **redacted**\xe2\x82 x \xfe"
    );
}

#[test]
fn many_reordered_marks_take_linear_time() {
    let sc = with_secret("q\u{0307}\u{0323}q\u{0307}\u{0323}");
    for piece in [
        "q\u{0307}\u{0323}",
        "q\u{0307}\u{0323}\u{0334}",
        "\u{0307}\u{0323}",
    ] {
        let start = std::time::Instant::now();
        let _ = sc.scrub(&piece.repeat(400_000 / piece.len()));
        assert!(start.elapsed().as_secs() < 10, "{piece:?}");
    }
}

#[test]
fn equivalent_registrations_keep_all_spellings_in_either_order() {
    for (a, b) in [
        ("café-résumé1", "café-re\u{301}sumé1"),
        ("demo7q\u{0323}\u{0307}", "demo7q\u{0307}\u{0323}"),
    ] {
        for (first, second) in [(a, b), (b, a)] {
            let sc = Scrubber::builder()
                .secret(first)
                .secret(second)
                .build()
                .unwrap();
            assert_eq!(sc.validate().len(), 1);
            for value in [a, b] {
                for (input, want) in [
                    (format!("{value:?}"), "\"**redacted**\""),
                    (format!("{value}\u{0334}"), "**redacted**"),
                ] {
                    let result = sc.test(&input);
                    assert_eq!(result.scrubbed, want);
                    assert_eq!(result.patterns["Secret"], 1);
                }
            }
        }
    }
}
