//! Picks secret values out of environment-style variables by key name.

/// Selects environment variables whose values should be scrubbed.
///
/// Keys are matched against `key_globs` (case-insensitively, `*` only) and
/// dropped if they match any of `exclusions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvLoader {
    /// Key globs to include. `*` matches any run of characters, including none;
    /// the glob must match the whole key, ignoring ASCII case.
    pub key_globs: Vec<String>,
    /// Minimum value length, counted in characters. Shorter values are skipped.
    pub min_length: usize,
    /// Key globs to leave out. These win over `key_globs`.
    pub exclusions: Vec<String>,
}

impl Default for EnvLoader {
    /// Globs `*token`, `*key`, `*secret` and `*password`, a minimum length of 4
    /// and no exclusions.
    fn default() -> Self {
        Self {
            key_globs: ["*token", "*key", "*secret", "*password"]
                .map(String::from)
                .to_vec(),
            min_length: 4,
            exclusions: Vec::new(),
        }
    }
}

impl EnvLoader {
    /// The variables of this process. Those whose name or value is not valid
    /// UTF-8 are skipped.
    pub fn process_vars() -> impl Iterator<Item = (String, String)> {
        std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
    }

    /// The values of the variables that match, in input order. A value equal to
    /// an earlier one is left out, so a shared credential is scrubbed and
    /// counted once. Blank values (only space, tab, newline, carriage return,
    /// NUL or vertical tab) and values shorter than `min_length` are skipped.
    pub fn values<I: IntoIterator<Item = (String, String)>>(&self, vars: I) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (key, value) in vars {
            if self.key_globs.iter().any(|g| glob_matches(g, &key))
                && !self.exclusions.iter().any(|g| glob_matches(g, &key))
                && !is_blank(&value)
                && value.chars().count() >= self.min_length
                && !out.contains(&value)
            {
                out.push(value);
            }
        }
        out
    }
}

fn is_blank(s: &str) -> bool {
    s.bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0 | 0x0B))
}

/// Whole-key glob match where only `*` is special and letters compare ignoring
/// ASCII case.
fn glob_matches(glob: &str, key: &str) -> bool {
    let (glob, key) = (glob.as_bytes(), key.as_bytes());
    let mut parts = glob.split(|&b| b == b'*');
    let first = parts.next().unwrap_or_default();
    let Some(last) = parts.next_back() else {
        return glob.eq_ignore_ascii_case(key);
    };
    if key.len() < first.len() + last.len()
        || !key[..first.len()].eq_ignore_ascii_case(first)
        || !key[key.len() - last.len()..].eq_ignore_ascii_case(last)
    {
        return false;
    }
    let mut rest = &key[first.len()..key.len() - last.len()];
    for part in parts {
        match find_ignore_case(rest, part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    true
}

fn find_ignore_case(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}
