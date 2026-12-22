use scrubber::{EnvLoader, Scrubber, Stats};

fn vars(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn keys_match_globs_case_insensitively() {
    let got = EnvLoader::default().values(vars(&[
        ("GITHUB_TOKEN", "ghp_x1"),
        ("API_KEY", "k-123"),
        ("HOME", "/root"),
    ]));
    assert_eq!(got, ["ghp_x1", "k-123"]);
}

#[test]
fn values_shorter_than_min_length_are_skipped() {
    assert!(
        EnvLoader::default()
            .values(vars(&[("RELEASE_TOKEN", "a")]))
            .is_empty()
    );
    assert_eq!(
        EnvLoader {
            min_length: 0,
            ..Default::default()
        }
        .values(vars(&[("RELEASE_TOKEN", "a")])),
        ["a"]
    );
}

#[test]
fn length_counts_characters() {
    assert_eq!(
        EnvLoader::default().values(vars(&[("X_KEY", "äöüß")])),
        ["äöüß"]
    );
}

#[test]
fn blank_values_are_skipped() {
    let l = EnvLoader {
        min_length: 0,
        ..Default::default()
    };
    assert!(l.values(vars(&[("X_KEY", " \t\n\r\0\x0B")])).is_empty());
}

#[test]
fn exclusions_skip_keys() {
    let l = EnvLoader {
        exclusions: vec!["LIVEWIRE_*".into()],
        ..Default::default()
    };
    assert!(
        l.values(vars(&[("LIVEWIRE_RELEASE_TOKEN", "abcd")]))
            .is_empty()
    );
}

#[test]
fn exclusion_wins_over_a_matching_key_glob() {
    let l = EnvLoader {
        key_globs: vec!["*_token".into()],
        exclusions: vec!["skip_*".into()],
        ..Default::default()
    };
    let got = l.values(vars(&[
        ("SKIP_ME_TOKEN", "abcd"),
        ("KEEP_ME_TOKEN", "efgh"),
    ]));
    assert_eq!(got, ["efgh"]);
}

#[test]
fn star_in_the_middle_and_anchoring() {
    let l = EnvLoader {
        key_globs: vec!["A*Z".into()],
        ..Default::default()
    };
    let got = l.values(vars(&[
        ("AZ", "v-1111"),
        ("a_middle_z", "v-2222"),
        ("AZZ", "v-3333"),
        ("XAZ", "v-4444"),
        ("A", "v-5555"),
    ]));
    assert_eq!(got, ["v-1111", "v-2222", "v-3333"]);
    let multi = EnvLoader {
        key_globs: vec!["a*b*c".into()],
        ..Default::default()
    };
    assert_eq!(
        multi.values(vars(&[
            ("AxBxC", "1234"),
            ("ABC", "5678"),
            ("AC", "9999"),
            ("ACB", "0000")
        ])),
        ["1234", "5678"]
    );
}

#[test]
fn glob_without_star_must_equal_the_key_and_other_chars_are_literal() {
    let l = EnvLoader {
        key_globs: vec!["a.b".into()],
        ..Default::default()
    };
    assert_eq!(
        l.values(vars(&[("A.B", "1234"), ("AxB", "5678")])),
        ["1234"]
    );
}

#[test]
fn values_keep_order_and_drop_duplicates() {
    let got = EnvLoader::default().values(vars(&[
        ("A_KEY", "same"),
        ("B_KEY", "other"),
        ("C_KEY", "same"),
    ]));
    assert_eq!(got, ["same", "other"]);
}

#[test]
fn a_shared_credential_counts_one_hit() {
    let stats = Stats::new();
    let st = stats.clone();
    let sc = Scrubber::builder()
        .env_values(
            &EnvLoader::default(),
            vars(&[("DB_PASSWORD", "Hunter2!"), ("REDIS_PASSWORD", "Hunter2!")]),
        )
        .on_hit(move |h| st.record(h))
        .build()
        .unwrap();
    assert_eq!(sc.scrub("pw=Hunter2!"), "pw=**redacted**");
    assert_eq!(stats.snapshot().patterns_matched["EnvValue"], 1);
}

#[test]
fn loaded_values_are_scrubbed_as_env_values() {
    let stats = Stats::new();
    let st = stats.clone();
    let sc = Scrubber::builder()
        .env_values(&EnvLoader::default(), vars(&[("DB_PASSWORD", "Hunter2!")]))
        .on_hit(move |h| st.record(h))
        .build()
        .unwrap();
    assert_eq!(sc.scrub("pw=hunter2!"), "pw=**redacted**");
    assert_eq!(stats.snapshot().patterns_matched["EnvValue"], 1);
}
