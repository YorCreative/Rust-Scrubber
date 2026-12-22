use serde_json::{Map, Value};

use crate::ansi::__strip_formatted_ansi;
use crate::scrubber::Compiled;
use crate::{Context, Scrubber};

const MAX_DEPTH: usize = 64;
const MAX_ITEMS: isize = 25_000;
const DEPTH_MARKER: &str = "[depth limit reached]";
const ITEM_MARKER: &str = "[item limit reached]";

impl Scrubber {
    /// Scrub a JSON value in the [`Context::Manual`] context. See
    /// [`scrub_json_in`](Self::scrub_json_in).
    #[must_use]
    pub fn scrub_json(&self, value: &Value) -> Value {
        self.scrub_json_in(value, &Context::Manual)
    }

    /// Scrub every object key and every string and number leaf of `value`.
    /// String keys and values have ANSI CSI sequences removed before scanning.
    /// The key of a string or number, or of the array it is in, takes part:
    /// with the `SecretField` pattern the value of `"password"` is redacted.
    ///
    /// Booleans and nulls are returned unchanged. A number is scanned as its
    /// JSON text and stays a number unless part of it is redacted; then it
    /// becomes the scrubbed string. PHP scans `(string)$float`, so `1.0` is
    /// `"1"` in PHP and `"1.0"` here.
    ///
    /// Limits, per call: containers nested deeper than 64 levels are replaced
    /// by the string `"[depth limit reached]"`. After 25,000 entries have been
    /// visited, further containers are replaced by `"[item limit reached]"`;
    /// scalars are still scrubbed. The top-level value is never cut.
    ///
    /// If two keys scrub to the same text, the later one wins. A failing
    /// pattern affects only the string it failed on. While secrets are
    /// loading, or after they failed to load, the whole value becomes the
    /// redaction marker as a string.
    #[must_use]
    pub fn scrub_json_in(&self, value: &Value, context: &Context) -> Value {
        self.scrub_json_tracked(value, context).0
    }

    /// Like [`scrub_json_in`](Self::scrub_json_in), also reporting whether any
    /// key or leaf changed, or any container was replaced by a marker.
    pub(crate) fn scrub_json_tracked(&self, value: &Value, context: &Context) -> (Value, bool) {
        match self.ready() {
            Some(compiled) => self.scrub_json_with(&compiled, value, context),
            None => (Value::String(self.redaction().to_owned()), true),
        }
    }

    /// [`scrub_json_tracked`](Self::scrub_json_tracked) against a snapshot
    /// already taken.
    pub(crate) fn scrub_json_with(
        &self,
        c: &Compiled,
        value: &Value,
        context: &Context,
    ) -> (Value, bool) {
        let mut walk = Walk {
            scrubber: self,
            compiled: c,
            context,
            remaining: MAX_ITEMS,
            changed: false,
        };
        let out = match value {
            Value::Array(_) | Value::Object(_) => walk.container(value, 1, None),
            _ => walk.value(value, 1, None),
        };
        (out, walk.changed)
    }
}

/// One pass over a JSON value. `key` is the object key that a value belongs
/// to, also for the items of an array, since it can make the value a secret.
struct Walk<'a> {
    scrubber: &'a Scrubber,
    compiled: &'a Compiled,
    context: &'a Context,
    remaining: isize,
    changed: bool,
}

impl Walk<'_> {
    fn text(&mut self, s: &str, key: Option<&[u8]>) -> String {
        let out = self
            .scrubber
            .scrub_formatted(self.compiled, s.as_bytes(), key, self.context);
        let out = String::from_utf8(out).unwrap_or_else(|_| self.scrubber.redaction().to_owned());
        self.changed |= out != s;
        out
    }

    fn value(&mut self, value: &Value, level: usize, key: Option<&[u8]>) -> Value {
        match value {
            Value::String(s) => Value::String(self.text(s, key)),
            Value::Number(n) => {
                let text = n.to_string();
                let out = self.text(&text, key);
                if out == text {
                    value.clone()
                } else {
                    Value::String(out)
                }
            }
            Value::Bool(_) | Value::Null => value.clone(),
            Value::Array(_) | Value::Object(_) => {
                if level > MAX_DEPTH {
                    self.changed = true;
                    Value::String(DEPTH_MARKER.to_owned())
                } else if self.remaining <= 0 {
                    self.changed = true;
                    Value::String(ITEM_MARKER.to_owned())
                } else {
                    self.container(value, level, key)
                }
            }
        }
    }

    fn container(&mut self, value: &Value, level: usize, key: Option<&[u8]>) -> Value {
        match value {
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    self.remaining -= 1;
                    out.push(self.value(item, level + 1, key));
                }
                Value::Array(out)
            }
            Value::Object(entries) => {
                let mut out = Map::new();
                for (key, item) in entries {
                    self.remaining -= 1;
                    let scrubbed = self.text(key, None);
                    let child = self.value(
                        item,
                        level + 1,
                        Some(&__strip_formatted_ansi(key.as_bytes())),
                    );
                    out.insert(scrubbed, child);
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::{Context, Scrubber};

    #[test]
    fn tracked_flag_is_exact() {
        let sc = Scrubber::builder().secret("hunter2").build().unwrap();
        let clean = json!({"a": [1, 1.5, true, null, "plain"]});
        assert_eq!(
            sc.scrub_json_tracked(&clean, &Context::Manual),
            (clean.clone(), false)
        );
        assert!(
            sc.scrub_json_tracked(&json!({"hunter2": 1}), &Context::Manual)
                .1
        );
        assert!(
            sc.scrub_json_tracked(&json!(["hunter2"]), &Context::Manual)
                .1
        );
        let mut deep = json!("x");
        for _ in 0..70 {
            deep = json!([deep]);
        }
        assert!(sc.scrub_json_tracked(&deep, &Context::Manual).1);
    }
}
