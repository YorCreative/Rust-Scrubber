//! Read and flatten secrets listed by Azure Key Vault and GCP Secret Manager.

// Used by the Azure and GCP providers only: a build with neither (the
// `secrets` feature alone, or only GitLab or Vault) has no caller.
#![cfg_attr(not(any(feature = "azure", feature = "gcp")), allow(dead_code))]

use std::fmt;

use zeroize::Zeroizing;

use super::diag::{Action, ProviderFailure, subject_entry, subject_secret};
use super::extract::{NamedSecret, extract_value};
use super::manager::{LoadContext, complete_read};

/// One row of a provider's listing: the secret's name, or `None` when the
/// row has no usable one.
pub(crate) struct ListedRow {
    pub name: Option<String>,
}

/// One secret as read: the name the provider answered with, which may differ
/// from the name requested, and its raw value.
pub(crate) struct ReadOk {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ReadOk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOk")
            .field("name", &super::diag::safe_name(&self.name))
            .field("value", &"<redacted>")
            .finish()
    }
}

/// PHP's `basename`: the last `/`-separated segment, trailing `/` ignored.
/// A listed secret's name is the basename of its full name or id.
pub(crate) fn basename(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// The category of a read that found no current value to load: a GCP
/// secret with no version, or whose latest version is disabled or
/// destroyed. A listed secret that answers it is skipped without a warning;
/// one named in `keys` is a failure.
pub(crate) const NO_CURRENT_VERSION: &str = "no current version";

/// The function that reads one secret by name.
pub(crate) type Read<'a> = dyn FnMut(&str) -> Result<ReadOk, ProviderFailure> + 'a;

/// Read every listed row in order. A row without a name is
/// `failed to list entry {n}` (1-based) `: invalid secret metadata`; a failed
/// read is `failed to retrieve secret '{name}'` unless the failure names its
/// own subject. Each is one warning, and the other rows still load. A read
/// that is [`NO_CURRENT_VERSION`] is skipped without one. Each value read
/// goes through [`extract_value`] under the name answered.
pub(crate) fn read_listed(
    provider: &str,
    rows: Vec<ListedRow>,
    read: &mut Read<'_>,
    cx: &mut LoadContext<'_>,
) -> Result<Vec<NamedSecret>, ProviderFailure> {
    let mut out = Vec::new();
    for (i, row) in rows.into_iter().enumerate() {
        let name = match row.name {
            Some(name) if !name.is_empty() => name,
            _ => {
                cx.warn(
                    ProviderFailure::new("invalid secret metadata", Action::List)
                        .provider(provider)
                        .subject(subject_entry(i + 1)),
                )?;
                continue;
            }
        };
        out.extend(read_entry(provider, &name, read, cx, true)?);
    }
    Ok(out)
}

/// Read one secret, by a listed name or an explicit key, as
/// [`read_listed`] reads each row. An answer whose name is empty is
/// `failed to retrieve secret '{key}'`: `unexpected response`.
pub(crate) fn read_one(
    provider: &str,
    key: &str,
    read: &mut Read<'_>,
    cx: &mut LoadContext<'_>,
) -> Result<Vec<NamedSecret>, ProviderFailure> {
    read_entry(provider, key, read, cx, false)
}

/// [`read_one`], for a `listed` secret or a configured key.
fn read_entry(
    provider: &str,
    key: &str,
    read: &mut Read<'_>,
    cx: &mut LoadContext<'_>,
    listed: bool,
) -> Result<Vec<NamedSecret>, ProviderFailure> {
    // Each read is a request: the deadline is checked first, and returned,
    // never warned.
    cx.check_deadline()?;
    let ok = match read(key) {
        Ok(ok) => ok,
        // Listed, but nothing to load: not a failure.
        Err(f) if listed && f.category() == NO_CURRENT_VERSION => return Ok(Vec::new()),
        Err(f) => {
            cx.warn(complete_read(f, provider, key))?;
            return Ok(Vec::new());
        }
    };
    // The answered name keys the loaded secrets: it must not be empty.
    if ok.name.is_empty() {
        cx.warn(
            ProviderFailure::new("unexpected response", Action::Retrieve)
                .provider(provider)
                .subject(subject_secret(key)),
        )?;
        return Ok(Vec::new());
    }
    extract_value(&ok.name, &ok.value, &mut |f| cx.warn(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::manager::LoadPolicy;

    fn row(name: Option<&str>) -> ListedRow {
        ListedRow {
            name: name.map(str::to_owned),
        }
    }

    /// Reads `bad` and `bad\nsecret` as failures, `renamed` as `answered`,
    /// and anything else as `value-of-{name}`.
    fn reader(name: &str) -> Result<ReadOk, ProviderFailure> {
        match name {
            "bad" | "bad\nsecret" => Err(ProviderFailure::new("HTTP 500", Action::Retrieve)),
            "unusable" => Err(
                ProviderFailure::new("unexpected response", Action::Retrieve)
                    .subject(subject_secret("requested")),
            ),
            "renamed" => Ok(ReadOk {
                name: "answered".into(),
                value: b"renamed-value".to_vec().into(),
            }),
            _ => Ok(ReadOk {
                name: name.to_owned(),
                value: format!("value-of-{name}").into_bytes().into(),
            }),
        }
    }

    #[test]
    fn basename_is_the_last_segment() {
        assert_eq!(basename("https://v/secrets/secret1"), "secret1");
        assert_eq!(basename("https://v/secrets/secret1/"), "secret1");
        assert_eq!(basename("projects/p/secrets/x"), "x");
        assert_eq!(basename("projects/p/secrets/"), "secrets");
        assert_eq!(basename("plain"), "plain");
        assert_eq!(basename(""), "");
        assert_eq!(basename("/"), "");
    }

    fn names(secrets: &[NamedSecret]) -> Vec<&str> {
        secrets.iter().map(|s| s.name.as_str()).collect()
    }

    #[test]
    fn read_listed_rows_and_subjects() {
        let policy = LoadPolicy::default();
        let mut cx = LoadContext::new(&policy);
        let rows = vec![
            row(Some("good-one")),
            row(None),
            row(Some("")),
            row(Some("bad\nsecret")),
            row(Some("unusable")),
            row(Some("renamed")),
            row(Some("good-two")),
        ];
        let got = read_listed("azure", rows, &mut reader, &mut cx).unwrap();
        assert_eq!(names(&got), ["good-one", "answered", "good-two"]);
        assert_eq!(got[1].value.as_slice(), b"renamed-value");
        assert_eq!(
            cx.warnings(),
            [
                "Scrubber: failed to list entry 2 from provider azure: invalid secret metadata",
                "Scrubber: failed to list entry 3 from provider azure: invalid secret metadata",
                "Scrubber: failed to retrieve secret 'bad?secret' from provider azure: HTTP 500",
                "Scrubber: failed to retrieve secret 'requested' from provider azure: unexpected response",
            ]
        );
    }

    #[test]
    fn values_go_through_the_extractor() {
        let policy = LoadPolicy::default();
        let mut cx = LoadContext::new(&policy);
        let mut read = |name: &str| {
            Ok::<_, ProviderFailure>(ReadOk {
                name: name.to_owned(),
                value: br#"{"user":"u-1","pass":"p-2"}"#.to_vec().into(),
            })
        };
        let got = read_listed("gcp", vec![row(Some("db"))], &mut read, &mut cx).unwrap();
        assert_eq!(names(&got), ["db.user", "db.pass", "db"]);
        assert!(cx.warnings().is_empty());
    }

    #[test]
    fn strict_mode_stops_at_the_first_failure() {
        let policy = LoadPolicy {
            continue_on_failure: false,
            ..LoadPolicy::default()
        };
        let mut cx = LoadContext::new(&policy);
        let rows = vec![row(Some("good-one")), row(None), row(Some("good-two"))];
        let mut calls = Vec::new();
        let mut read = |name: &str| {
            calls.push(name.to_owned());
            reader(name)
        };
        let err = read_listed("google", rows, &mut read, &mut cx).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Scrubber: failed to list entry 2 from provider google: invalid secret metadata"
        );
        assert_eq!(calls, ["good-one"]);

        let mut cx = LoadContext::new(&policy);
        let err = read_one("google", "bad", &mut reader, &mut cx).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Scrubber: failed to retrieve secret 'bad' from provider google: HTTP 500"
        );
    }

    #[test]
    fn read_one_reads_an_explicit_key() {
        let policy = LoadPolicy::default();
        let mut cx = LoadContext::new(&policy);
        let got = read_one("azure", "k", &mut reader, &mut cx).unwrap();
        assert_eq!(names(&got), ["k"]);
        assert_eq!(got[0].value.as_slice(), b"value-of-k");
        assert!(
            read_one("azure", "bad", &mut reader, &mut cx)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            cx.warnings(),
            ["Scrubber: failed to retrieve secret 'bad' from provider azure: HTTP 500"]
        );
    }

    #[test]
    fn an_empty_answered_name_is_an_unexpected_response() {
        let message = "Scrubber: failed to retrieve secret 'bad-secret' from provider azure: unexpected response";
        let mut read = |_: &str| {
            Ok::<_, ProviderFailure>(ReadOk {
                name: String::new(),
                value: b"unloaded-secret-47c9".to_vec().into(),
            })
        };
        let policy = LoadPolicy::default();
        let mut cx = LoadContext::new(&policy);
        assert!(
            read_one("azure", "bad-secret", &mut read, &mut cx)
                .unwrap()
                .is_empty()
        );
        let rows = vec![row(Some("bad-secret"))];
        assert!(
            read_listed("azure", rows, &mut read, &mut cx)
                .unwrap()
                .is_empty()
        );
        assert_eq!(cx.warnings(), [message, message]);

        let strict = LoadPolicy {
            continue_on_failure: false,
            ..LoadPolicy::default()
        };
        let mut cx = LoadContext::new(&strict);
        let err = read_one("azure", "bad-secret", &mut read, &mut cx).unwrap_err();
        assert_eq!(err.to_string(), message);
    }

    #[test]
    fn the_deadline_is_checked_before_each_read_and_never_warned() {
        let policy = LoadPolicy {
            deadline: std::time::Duration::ZERO,
            ..LoadPolicy::default()
        };
        let mut cx = LoadContext::new(&policy);
        let mut calls = 0;
        let mut read = |name: &str| {
            calls += 1;
            reader(name)
        };
        let err = read_one("azure", "k", &mut read, &mut cx).unwrap_err();
        assert_eq!(err.category(), "load deadline exceeded");
        let err = read_listed("azure", vec![row(Some("k"))], &mut read, &mut cx).unwrap_err();
        assert_eq!(err.category(), "load deadline exceeded");
        assert_eq!(calls, 0);
        assert!(cx.warnings().is_empty());
    }

    #[test]
    fn read_ok_debug_hides_the_value() {
        let ok = ReadOk {
            name: "db".into(),
            value: b"hidden-value-0d1e".to_vec().into(),
        };
        let shown = format!("{ok:?}");
        assert!(shown.contains("db"));
        assert!(!shown.contains("hidden-value-0d1e"));
    }
}
