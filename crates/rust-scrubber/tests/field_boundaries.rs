use scrubber::Scrubber;

fn fields() -> Scrubber {
    Scrubber::builder().only(["SecretField"]).build().unwrap()
}

#[test]
fn earlier_quotes_do_not_turn_a_password_into_a_prompt() {
    let sc = fields();
    for (input, want) in [
        (
            r#"note="'tis the season" password: '+demo-92' id=42"#,
            r#"note="'tis the season" password: '**redacted**' id=42"#,
        ),
        (
            "note=\"unfinished\npassword: \" demo-92 lavender\" id=42",
            "note=\"unfinished\npassword: \"**redacted**\" id=42",
        ),
        (
            r#"msg="bad password: " demo-92" id=42"#,
            r#"msg="bad password: "**redacted**" id=42"#,
        ),
        (
            r#"prompt="Enter password:" password=" demo-92" id=42"#,
            r#"prompt="Enter password:" password="**redacted**" id=42"#,
        ),
    ] {
        assert_eq!(sc.scrub(input), want, "{input}");
        assert_eq!(sc.scrub_bytes(input.as_bytes()), want.as_bytes());
    }
}

#[test]
fn an_assignment_inside_a_password_must_end_at_a_field_boundary() {
    let sc = fields();
    for input in [
        r#"password: token="abc"suffix77 id=42"#,
        r#"password: token="two words"suffix77 id=42"#,
        r#"password: token="null"suffix77 id=42"#,
    ] {
        assert_eq!(sc.scrub(input), "password: **redacted** id=42");
    }
    assert_eq!(
        sc.scrub(r#"retry password: token="two words" id=42"#),
        r#"retry password: token="**redacted**" id=42"#
    );
}

#[test]
fn padded_oauth_credentials_do_not_consume_the_next_field() {
    let sc = fields();
    for credential in ["zq9w34ef56ab78cd90=", "am86YWI=", "am86YQ=="] {
        for suffix in [" id=42", ", user=bob, status=200"] {
            let input = format!("Authorization: OAuth {credential}{suffix}");
            assert_eq!(
                sc.scrub(&input),
                format!("Authorization: OAuth **redacted**{suffix}")
            );
        }
    }
    assert_eq!(
        sc.scrub(r#"Authorization: OAuth oauth_signature= "demo", oauth_nonce = "test" id=42"#),
        "Authorization: OAuth **redacted** id=42"
    );
}

#[test]
fn nested_lists_keep_object_fields_and_later_scalars_separate() {
    let sc = fields();
    let input = r#"token=[{"nested":{"token":[{"note":"}","password":"demo-92"},"inner-1"]}},"outer-2"] id=42"#;
    let result = sc.test(input);
    assert_eq!(
        result.scrubbed,
        r#"token=[{"nested":{"token":[{"note":"}","password":"**redacted**"},"**redacted**"]}},"**redacted**"] id=42"#
    );
    assert_eq!(result.patterns["SecretField"], 3);
}

#[test]
fn repeated_unfinished_objects_are_scanned_in_linear_time() {
    let sc = fields();
    let input = r#"{"token":[{"a":1,"#.repeat(6_000) + r#""password":"demo-92""#;
    let start = std::time::Instant::now();
    let output = sc.scrub(&input);
    assert!(output.ends_with(r#""password":"**redacted**""#));
    assert!(start.elapsed().as_secs() < 5);
}
