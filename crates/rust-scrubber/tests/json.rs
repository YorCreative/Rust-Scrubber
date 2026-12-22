#![cfg(feature = "json")]

use std::sync::{Arc, Mutex};

use scrubber::{Context, RegexPattern, Scrubber};
use serde_json::json;

fn sc() -> Scrubber {
    Scrubber::builder()
        .secret("hunter2")
        .secret("987654321")
        .build()
        .unwrap()
}

#[test]
fn keys_and_string_leaves_are_scrubbed() {
    assert_eq!(
        sc().scrub_json(&json!({"hunter2": "pw=hunter2", "ok": "plain"})),
        json!({"**redacted**": "pw=**redacted**", "ok": "plain"})
    );
}

#[test]
fn numbers_keep_their_type_unless_redacted() {
    assert_eq!(
        sc().scrub_json(&json!({"acct": 987654321, "n": 42, "f": 1.5, "b": true, "z": null})),
        json!({"acct": "**redacted**", "n": 42, "f": 1.5, "b": true, "z": null})
    );
}

#[test]
fn a_top_level_scalar_is_scrubbed() {
    assert_eq!(
        sc().scrub_json(&json!("x hunter2")),
        json!("x **redacted**")
    );
}

#[test]
fn sixty_four_levels_are_kept_and_the_sixty_fifth_is_cut() {
    let nest = |n| {
        let mut v = json!("leaf");
        for _ in 0..n {
            v = json!([v]);
        }
        v
    };
    assert_eq!(sc().scrub_json(&nest(64)), nest(64));
    let out = sc().scrub_json(&nest(70));
    let mut cur = &out;
    for _ in 0..64 {
        cur = &cur[0];
    }
    assert_eq!(cur, &json!("[depth limit reached]"));
}

#[test]
fn containers_after_the_item_limit_are_cut_but_scalars_are_still_scrubbed() {
    let mut items: Vec<_> = (0..12_501).map(|_| json!({"a": 1})).collect();
    items.push(json!("hunter2"));
    let out = sc().scrub_json(&json!(items));
    assert_eq!(out[12_499], json!({"a": 1}));
    assert_eq!(out[12_500], json!("[item limit reached]"));
    assert_eq!(out[12_501], json!("**redacted**"));
}

#[test]
fn a_failing_leaf_fails_alone() {
    let sc = Scrubber::builder()
        .secret("hunter2")
        .pattern(RegexPattern::new("Boom", "boom").guard(Arc::new(|_, _| panic!("guard"))))
        .on_failure(|_| {})
        .build()
        .unwrap();
    assert_eq!(
        sc.scrub_json(&json!({"a": "boom", "b": "x hunter2"})),
        json!({"a": "**redacted**", "b": "x **redacted**"})
    );
}

#[test]
fn keys_that_scrub_to_the_same_text_collapse() {
    let out = sc().scrub_json(&json!({"hunter2": 1, "HUNTER2": 2}));
    assert_eq!(out.as_object().unwrap().len(), 1);
    assert!(out.get("**redacted**").is_some());
}

#[test]
fn hits_use_the_given_context() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let sc = Scrubber::builder()
        .secret("hunter2")
        .on_hit(move |h| s.lock().unwrap().push(h.context.clone()))
        .build()
        .unwrap();
    let _ = sc.scrub_json_in(&json!({"k": "hunter2"}), &Context::Log);
    assert_eq!(*seen.lock().unwrap(), [Context::Log]);
}

#[test]
fn ansi_in_a_scrubbed_leaf_preserves_context_and_field_names() {
    let sc = Scrubber::builder().secret("demo-token").build().unwrap();
    let input = json!({"\u{1b}[32mkey demo-token":"start demo-token\u{1b}[0m end"});
    assert_eq!(
        sc.scrub_json(&input),
        json!({"key **redacted**":"start **redacted** end"})
    );
}

fn defaults() -> Scrubber {
    Scrubber::builder().with_defaults().build().unwrap()
}

#[test]
fn the_key_makes_a_value_a_secret() {
    let sc = defaults();
    assert_eq!(
        sc.scrub_json(&json!({
            "user": "bob",
            "password": "letmein",
            "db": {"DB_PASSWORD": "correct horse battery staple", "port": 5432},
            "x-api-key": ["abc-def-1", ["abc-def-2"]],
            "pin_secret": 12345678,
            "accessToken": "Bearer abc123",
            "Authorization": ["Bearer demo-token", "Basic abc"],
            "Proxy-Authorization": "Bearer\n demo-token",
            "auth": "Token\n demo-token",
            "x-auth": "Bearer demo-token ",
            "heroku": "82d1fb27-cb69-4b42-8daf-b6ebff0f7bef",
            "SecretAccessKey": "abcdEFGH0123/+abcdEFGH0123/+abcdEFGH0123",
        })),
        json!({
            "user": "bob",
            "password": "**redacted**",
            "db": {"DB_PASSWORD": "**redacted**", "port": 5432},
            "x-api-key": ["**redacted**", ["**redacted**"]],
            "pin_secret": "**redacted**",
            "accessToken": "Bearer **redacted**",
            "Authorization": ["Bearer **redacted**", "Basic **redacted**"],
            "Proxy-Authorization": "Bearer\n **redacted**",
            "auth": "Token\n **redacted**",
            "x-auth": "Bearer **redacted**",
            "heroku": "**redacted**",
            "SecretAccessKey": "**redacted**",
        })
    );
}

#[test]
fn every_item_of_an_array_under_a_secret_key_is_redacted() {
    let value = json!({"x-api-key": ["abc123", ")zq9w", 12345678, null, ["zq9wz"]]});
    let r = "**redacted**";
    assert_eq!(
        defaults().scrub_json(&value),
        json!({"x-api-key": [r, r, r, null, [r]]})
    );
}

#[test]
fn a_passphrase_is_a_secret_and_a_label_is_not() {
    let sc = defaults();
    let r = "**redacted**";
    for phrase in [
        "violet monkey comet",
        "violet turkey yellow",
        "violet mango comet",
    ] {
        assert_eq!(
            sc.scrub_json(
                &json!({"password": phrase, "api_key": phrase, "db": {"client_secret": [phrase]}, "token_count": 42})
            ),
            json!({"password": r, "api_key": r, "db": {"client_secret": [r]}, "token_count": 42}),
            "{phrase}"
        );
    }
    let labels = json!({
        "password": "Enter your password",
        "passphrase": "Enter your passphrase",
        "api_key": "Enter your API key",
        "errors": {"password": ["The password field is required.", "The password field must be at least 10 characters."]},
        "rules": {"password": "required|string|min:8"},
        "secret": "<your-secret>",
    });
    assert_eq!(sc.scrub_json(&labels), labels);
}

#[test]
fn ordinary_values_of_secret_keys_are_kept() {
    let value = json!({
        "password": null,
        "token": true,
        "secret": "",
        "api_key": "null",
        "client_secret": "**redacted**",
        "token_count": 12,
        "next_page_token": "abc123",
        "password_reset": "sent",
        "passwords": {"min_length": 8},
        "errors": {"password": ["The password field is required."]},
        "rules": {"password": "required|string|min:8"},
        "labels": {"password": "Password"},
    });
    assert_eq!(defaults().scrub_json(&value), value);
}

#[test]
fn one_secret_found_by_key_and_by_pattern_is_one_hit_each() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = hits.clone();
    let sc = Scrubber::builder()
        .only(["SecretField"])
        .on_hit(move |hit| {
            seen.lock()
                .unwrap()
                .push((hit.pattern_name.to_owned(), hit.hit_count))
        })
        .build()
        .unwrap();
    let out = sc.scrub_json(&json!({"password": "token=abc123 x"}));
    assert_eq!(out, json!({"password": "**redacted**"}));
    assert_eq!(*hits.lock().unwrap(), [("SecretField".to_owned(), 1)]);
}

#[test]
fn excluding_the_field_pattern_ignores_the_key() {
    let sc = Scrubber::builder()
        .with_defaults()
        .exclude("SecretField")
        .build()
        .unwrap();
    let value = json!({"password": "letmein"});
    assert_eq!(sc.scrub_json(&value), value);
}

#[test]
fn keyed_json_matches_respect_capture_guards() {
    use scrubber::patterns;
    for (pattern, key, value, masked) in [
        (
            patterns::secret_field(),
            "password",
            "demo-123",
            "**redacted**",
        ),
        (
            patterns::authorization_bearer(),
            "authorization",
            "Bearer demo-123",
            "Bearer **redacted**",
        ),
        (
            patterns::authorization_bearer(),
            "authorization",
            "Bearer $demo",
            "Bearer **redacted**",
        ),
        (
            patterns::authorization_basic(),
            "authorization",
            "Basic $demo",
            "Basic **redacted**",
        ),
        (
            patterns::authorization_basic(),
            "authorization",
            "Basic ZGVtbzoxMjM=",
            "Basic **redacted**",
        ),
        (
            patterns::heroku_api_key(),
            "heroku",
            "12345678-1234-1234-1234-123456789abc",
            "**redacted**",
        ),
        (
            patterns::heroku_api_key(),
            "heroku/app",
            "12345678-1234-1234-1234-123456789abc",
            "**redacted**",
        ),
        (
            patterns::aws_secret_access_key(),
            "SecretAccessKey",
            "EXAMPLEnotArealKEY0123456789/EXAMPLE+000",
            "**redacted**",
        ),
    ] {
        for accept in [false, true] {
            let hits = Arc::new(Mutex::new(0));
            let seen = hits.clone();
            let sc = Scrubber::builder()
                .pattern(pattern.clone().guard(Arc::new(move |_, caps| {
                    accept && caps.get(1).or_else(|| caps.get(2)).is_some()
                })))
                .on_hit(move |hit| *seen.lock().unwrap() += hit.hit_count)
                .build()
                .unwrap();
            let expected = if accept { masked } else { value };
            assert_eq!(
                sc.scrub_json(&json!({(key):[value]})),
                json!({(key):[expected]})
            );
            assert_eq!(*hits.lock().unwrap(), usize::from(accept));
        }
    }
}

#[test]
fn multiline_password_guards_see_the_decoded_field() {
    let passwords = ["\ndemo-92", "\r\ndemo-92", "\u{b}demo-92", "\u{c}demo-92"];
    for accept in [true, false] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let sc = Scrubber::builder()
            .pattern(
                scrubber::patterns::secret_field().guard(Arc::new(move |field, captures| {
                    let key = captures.get(1).unwrap();
                    assert_eq!(&field[key.range()], b"password");
                    seen.lock().unwrap().push(field.to_vec());
                    accept
                })),
            )
            .build()
            .unwrap();
        let input = json!({"password": passwords});
        let expected = if accept {
            json!({"password": vec!["**redacted**"; 4]})
        } else {
            input.clone()
        };
        assert_eq!(sc.scrub_json(&input), expected);
        assert_eq!(
            *calls.lock().unwrap(),
            passwords.map(|p| format!("password={p}").into_bytes())
        );
    }
}

#[test]
fn a_panicking_field_guard_fails_only_its_leaf() {
    let sc = Scrubber::builder()
        .pattern(scrubber::patterns::secret_field().guard(Arc::new(|_, _| panic!("guard"))))
        .on_failure(|_| {})
        .build()
        .unwrap();
    assert_eq!(
        sc.scrub_json(&json!({"password":"demo-123","user":"Jo"})),
        json!({"password":"**redacted**","user":"Jo"})
    );
}
