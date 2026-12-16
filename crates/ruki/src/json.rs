//! A minimal JSON value and serializer for `--json` output.
//!
//! Ruki builds its JSON documents explicitly from report types instead of deriving them with
//! `serde`. Field names are therefore written out in one place ([`crate::report`]) and cannot
//! change by renaming a Rust field, and no serialization framework is needed.
//!
//! The serializer escapes every control character (including ESC, so no ANSI sequence can
//! reach a terminal through JSON), quotes and backslashes, and emits pretty-printed UTF-8.

use std::fmt::Write as _;

/// A JSON value. Object members keep insertion order, which makes the output stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
    /// An object whose member names are data, not fixed field names (for example environment
    /// variable names). Names are escaped like any string.
    Map(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn str(s: impl Into<String>) -> Self {
        Self::Str(s.into())
    }

    /// An integer value. All integers Ruki emits fit in 64 bits.
    pub(crate) fn int(v: impl Into<i128>) -> Self {
        Self::Int(v.into())
    }

    /// A count or position. Saturates (never truncates silently) on exotic targets.
    pub(crate) fn count(v: usize) -> Self {
        Self::Int(i128::from(u64::try_from(v).unwrap_or(u64::MAX)))
    }

    /// `null` for `None`, otherwise the mapped value.
    pub(crate) fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> Self) -> Self {
        v.map_or(Self::Null, f)
    }

    /// Serializes with two-space indentation and a trailing newline.
    pub(crate) fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Self::Str(s) => write_string(out, s),
            Self::Array(items) if items.is_empty() => out.push_str("[]"),
            Self::Array(items) => {
                out.push_str("[\n");
                let inner = indent.saturating_add(2);
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_indent(out, inner);
                    item.write(out, inner);
                }
                out.push('\n');
                push_indent(out, indent);
                out.push(']');
            }
            Self::Object(members) => {
                write_members(out, indent, members.iter().map(|(k, v)| (*k, v)));
            }
            Self::Map(members) => {
                write_members(out, indent, members.iter().map(|(k, v)| (k.as_str(), v)));
            }
        }
    }
}

fn write_members<'a>(
    out: &mut String,
    indent: usize,
    members: impl ExactSizeIterator<Item = (&'a str, &'a Json)>,
) {
    if members.len() == 0 {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let inner = indent.saturating_add(2);
    for (i, (key, value)) in members.enumerate() {
        if i > 0 {
            out.push_str(",\n");
        }
        push_indent(out, inner);
        write_string(out, key);
        out.push_str(": ");
        value.write(out, inner);
    }
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn push_indent(out: &mut String, n: usize) {
    out.extend(std::iter::repeat_n(' ', n));
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // All other C0 controls, DEL and C1 controls (incl. ESC and CSI): never emitted raw.
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_quotes_backslashes_and_controls() {
        let v = Json::str("a\"b\\c\u{1b}[31m\u{7f}\u{9b}\n");
        assert_eq!(
            v.to_pretty_string(),
            "\"a\\\"b\\\\c\\u001b[31m\\u007f\\u009b\\n\"\n"
        );
    }

    #[test]
    fn maps_keep_order_and_escape_names() {
        let v = Json::Map(vec![
            ("PATH".to_owned(), Json::str("/usr/bin")),
            ("A\u{1b}\"".to_owned(), Json::Null),
        ]);
        assert_eq!(
            v.to_pretty_string(),
            "{\n  \"PATH\": \"/usr/bin\",\n  \"A\\u001b\\\"\": null\n}\n"
        );
        assert_eq!(Json::Map(vec![]).to_pretty_string(), "{}\n");
    }

    #[test]
    fn pretty_prints_nested_values_in_insertion_order() {
        let v = Json::Object(vec![
            ("b", Json::int(1u8)),
            ("a", Json::Array(vec![Json::Null, Json::Bool(true)])),
            ("e", Json::Array(vec![])),
            ("o", Json::Object(vec![])),
        ]);
        assert_eq!(
            v.to_pretty_string(),
            "{\n  \"b\": 1,\n  \"a\": [\n    null,\n    true\n  ],\n  \"e\": [],\n  \"o\": {}\n}\n"
        );
    }

    #[test]
    fn non_ascii_text_is_kept_verbatim() {
        assert_eq!(Json::str("é→").to_pretty_string(), "\"é→\"\n");
    }
}
