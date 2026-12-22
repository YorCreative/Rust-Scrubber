//! Built-in patterns stay linear on adversarial input, and match counts follow PHP.

use std::time::{Duration, Instant};

use scrubber::Scrubber;

/// Generous for debug builds; the quadratic versions took over a minute here.
const BOUND: Duration = Duration::from_secs(2);

fn only(name: &str) -> Scrubber {
    Scrubber::builder().only([name]).build().unwrap()
}

#[test]
fn word_boundary_token_patterns_are_linear_on_rejected_candidates() {
    let input = format!("a{}", "ask-proj-".repeat(16_000));
    let sc = only("OpenAiApiKey");
    let t = Instant::now();
    let r = sc.test(&input);
    let elapsed = t.elapsed();
    assert!(!r.matched);
    assert!(elapsed < BOUND, "took {elapsed:?}");
}

#[test]
fn token_patterns_need_a_non_word_byte_before_them() {
    let key = "sk-proj-9TjLmQ0aXbR2vN6wYcE4dPfGhK1sZuA7oI3rB5tW8yUqMxVnCgJlDeSh";
    let sc = only("OpenAiApiKey");
    assert_eq!(sc.scrub(&format!("x{key}")), format!("x{key}"));
    assert_eq!(sc.scrub(&format!("_{key}")), format!("_{key}"));
    assert_eq!(sc.scrub(&format!("-{key}")), "-**redacted**");
    assert_eq!(sc.scrub(key), "**redacted**");
}

#[test]
fn two_private_keys_in_one_value_are_one_match() {
    let k = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----";
    let r = only("RsaPrivateKey").test(&format!("{k} and {k}"));
    assert_eq!(r.patterns["RsaPrivateKey"], 1);
    assert_eq!(
        r.scrubbed,
        "-----BEGIN RSA PRIVATE KEY-----**redacted**-----"
    );
}

#[test]
fn bearer_still_finds_a_token_that_follows_another() {
    let r =
        only("AuthorizationBearer").test("Authorization: bearer xbearer Authorization: bearer abc");
    assert_eq!(r.patterns["AuthorizationBearer"], 2);
    assert_eq!(
        r.scrubbed,
        "Authorization: bearer **redacted** Authorization: bearer **redacted**"
    );
}

#[test]
fn private_key_patterns_are_linear_on_repeated_headers() {
    let input = format!(
        "{}END RSA PRIVATE KEY",
        "-----BEGIN RSA PRIVATE KEY-----".repeat(4000)
    );
    let sc = only("RsaPrivateKey");
    let t = Instant::now();
    let r = sc.test(&input);
    let elapsed = t.elapsed();
    assert_eq!(r.patterns["RsaPrivateKey"], 1);
    assert!(elapsed < BOUND, "took {elapsed:?}");
}

#[test]
fn credentials_allow_multiple_spaces_and_the_complete_bearer_alphabet() {
    for (scheme, token) in [("Basic", "dXNlcjpwYXNz"), ("Bearer", "left~right+/==")] {
        for gap in [" ", "  ", "\t", r"\t", r" \t\t "] {
            let input = format!("Authorization: {scheme}{gap}{token}");
            let expected = format!("Authorization: {scheme}{gap}**redacted**");
            assert_eq!(
                only(&format!("Authorization{scheme}")).scrub(&input),
                expected
            );
        }
    }
}

#[test]
fn compressed_ipv6_is_masked_as_one_address() {
    let sc = only("IpAddressV6");
    for ip in [
        "2001:db8::1",
        "::1",
        "2001:db8::",
        "::ffff:192.0.2.1",
        "2001:db8::1234:5678",
    ] {
        assert!(ip.parse::<std::net::Ipv6Addr>().is_ok());
        assert_eq!(
            sc.scrub(&format!("peer=[{ip}]:80")),
            "peer=[****:****:****:****:****:****:****:****]:80"
        );
    }
    for ip in [
        "::1",
        "2001:db8::1",
        "2001:db8::",
        "::",
        "2001:db8:1:2:3:4:5:6",
        "::ffff:192.0.2.1",
    ] {
        assert_eq!(
            sc.scrub(&format!("peer={ip}: connected")),
            "peer=****:****:****:****:****:****:****:****: connected"
        );
    }
    assert_eq!(
        sc.scrub("peer=2001:db8::1:denied"),
        "peer=****:****:****:****:****:****:****:****:denied"
    );
    assert_eq!(sc.scrub("crate::module 12:34:56"), "crate::module 12:34:56");
}

#[test]
fn ipv6_compression_at_every_group_boundary() {
    let sc = only("IpAddressV6");
    let mask = "****:****:****:****:****:****:****:****";
    for start in 0..8 {
        for end in start + 1..=8 {
            let head = vec!["abcd"; start].join(":");
            let tail = vec!["1234"; 8 - end].join(":");
            let ip = format!("{head}::{tail}");
            assert!(ip.parse::<std::net::Ipv6Addr>().is_ok());
            for suffix in ["", ": connected", ":denied"] {
                assert_eq!(
                    sc.scrub(&format!("{ip}{suffix}")),
                    format!("{mask}{suffix}"),
                    "{ip}{suffix}"
                );
            }
        }
    }
}

#[test]
fn amex_in_the_middle_of_a_message_is_fully_masked() {
    let sc = only("AmericanExpressCreditCard");
    for card in ["3782 822463 10005", "340000000000009", "3782-822463-10005"] {
        assert_eq!(
            sc.scrub(&format!("card={card} approved")),
            "card=**redacted** approved"
        );
    }
}

#[test]
fn mastercard_two_series_is_fully_masked() {
    let sc = only("MasterCardCreditCard");
    for card in [
        "2223000048400011",
        "2221 0000 0000 0009",
        "2720-9900-0000-0007",
    ] {
        assert_eq!(sc.scrub(card), "**redacted**");
    }
    for other in ["2220000000000000", "2721000000000004"] {
        assert_eq!(sc.scrub(other), other);
    }
}

#[test]
fn a_leading_capture_cannot_count_the_same_match_twice() {
    let sc = Scrubber::builder()
        .pattern(scrubber::RegexPattern::new("demo", "(abc)").redact_group(1))
        .build()
        .unwrap();
    assert_eq!(sc.test("x abc").patterns["demo"], 1);
    assert_eq!(sc.test(&" abc".repeat(5001)).patterns["demo"], 5001);
}
