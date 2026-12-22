//! Merging of overlapping match spans and literal replacement insertion.

/// A matched byte range and the text that should replace it.
pub(crate) struct Span<'a> {
    pub start: usize,
    pub end: usize,
    pub replacement: &'a str,
}

/// Coalesce overlaps and order the remaining spans by byte position.
pub(crate) fn merge_spans<'a>(mut spans: Vec<Span<'a>>, default: &'a str) -> Vec<Span<'a>> {
    spans.sort_unstable_by_key(|s| s.start);
    // dedup_by passes the later span first. Extend the retained span so
    // subsequent overlaps see the full run, including transitive overlaps.
    spans.dedup_by(|next, last| {
        if next.start >= last.end {
            return false;
        }
        last.end = last.end.max(next.end);
        if last.replacement != next.replacement {
            last.replacement = default;
        }
        true
    });
    spans
}

/// Replace each run of overlapping spans once. A run whose spans want
/// different replacements gets `default`. Replacements are inserted as given.
pub(crate) fn redact_spans(content: &[u8], spans: Vec<Span<'_>>, default: &str) -> Vec<u8> {
    let merged = merge_spans(spans, default);
    let mut result = Vec::with_capacity(content.len());
    let mut position = 0;
    for span in &merged {
        result.extend_from_slice(&content[position..span.start]);
        result.extend_from_slice(span.replacement.as_bytes());
        position = span.end;
    }
    result.extend_from_slice(&content[position..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(content: &str, spans: &[(usize, usize, &str)]) -> String {
        let v = spans
            .iter()
            .map(|&(s, e, rep)| Span {
                start: s,
                end: e,
                replacement: rep,
            })
            .collect();
        String::from_utf8(redact_spans(content.as_bytes(), v, "**redacted**")).unwrap()
    }

    #[test]
    fn separate_spans_keep_their_own_replacement() {
        assert_eq!(
            r(
                "mask-me-42 and token-1234",
                &[(0, 10, "[MASKED]"), (15, 25, "**redacted**")]
            ),
            "[MASKED] and **redacted**"
        );
    }

    #[test]
    fn replacements_are_inserted_literally() {
        assert_eq!(r("value mask-me-42", &[(6, 16, "[$0]")]), "value [$0]");
    }

    #[test]
    fn adjacent_spans_keep_their_own_replacements() {
        assert_eq!(
            r("left-1right-2", &[(0, 6, "[L]"), (6, 13, "[R]")]),
            "[L][R]"
        );
    }

    #[test]
    fn overlapping_spans_with_conflicting_replacements_get_the_default() {
        assert_eq!(
            r(
                "value mask-42-tail end",
                &[(6, 13, "[MASKED]"), (11, 18, "[TAIL]")]
            ),
            "value **redacted** end"
        );
    }

    #[test]
    fn overlapping_spans_with_the_same_replacement_keep_it() {
        assert_eq!(
            r(
                "value mask-42-tail end",
                &[(6, 13, "[MASKED]"), (11, 18, "[MASKED]")]
            ),
            "value [MASKED] end"
        );
    }

    #[test]
    fn a_contained_span_is_absorbed() {
        assert_eq!(
            r(
                "login svc_app_S3cretTail",
                &[(6, 13, "**redacted**"), (6, 24, "**redacted**")]
            ),
            "login **redacted**"
        );
    }

    #[test]
    fn transitive_overlaps_merge_in_place_without_merging_adjacent_runs() {
        assert_eq!(
            r(
                "abcdefghij",
                &[
                    (5, 8, "A"),
                    (1, 2, "B"),
                    (8, 9, "C"),
                    (1, 4, "A"),
                    (3, 6, "A")
                ]
            ),
            "a**redacted**Cj"
        );
    }

    #[test]
    fn no_spans_returns_the_content() {
        assert_eq!(r("abc", &[]), "abc");
    }
}
