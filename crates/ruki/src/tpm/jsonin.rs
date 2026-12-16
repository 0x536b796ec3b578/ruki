//! A small, strict JSON reader for the two machine-readable inputs of the TPM2 module:
//! `cryptsetup luksDump --dump-json-metadata` and systemd's `/run/log/systemd/tpm2-measure.log`
//! (JSON-SEQ records).
//!
//! `ruki` has no JSON parser dependency on purpose (`json.rs` writes JSON by hand). This reader covers RFC 8259 values,
//! keeps numbers as their source text, refuses duplicate object keys, bounds the nesting depth
//! and the input size, and never panics.

/// A JSON value. Object members keep their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// The number as written (validated syntax).
    Number(String),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

/// Upper bound on one document (the LUKS2 JSON area is at most 4 MiB).
pub(crate) const MAX_INPUT: usize = 4 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

impl Value {
    /// The member `key` of an object.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    /// A non-negative integer written as a JSON number or as a decimal string (LUKS2 writes
    /// keyslot ids as strings and PCR indexes as numbers).
    pub(crate) fn as_u32(&self) -> Option<u32> {
        let text = match self {
            Self::Number(n) | Self::Str(n) => n,
            _ => return None,
        };
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    }
}

/// Parses one complete JSON document (surrounding whitespace allowed).
///
/// # Errors
///
/// A description with the byte offset.
pub(crate) fn parse(text: &str) -> Result<Value, String> {
    if text.len() > MAX_INPUT {
        return Err(format!("JSON input larger than {MAX_INPUT} bytes"));
    }
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(p.err("trailing data after the JSON value"));
    }
    Ok(v)
}

/// Parses JSON-SEQ (RFC 7464): records separated by the ASCII record separator (0x1E). Empty
/// records are skipped. A record that does not parse is returned as an error at its position.
///
/// # Errors
///
/// A description naming the record number (1-based).
pub(crate) fn parse_seq(text: &str) -> Result<Vec<Value>, String> {
    if text.len() > MAX_INPUT {
        return Err(format!("JSON-SEQ input larger than {MAX_INPUT} bytes"));
    }
    let mut out = Vec::new();
    for (n, rec) in (1usize..).zip(text.split('\u{1e}')) {
        if rec.trim().is_empty() {
            continue;
        }
        out.push(parse(rec).map_err(|e| format!("record {n}: {e}"))?);
    }
    Ok(out)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

// Index arithmetic is bounded: `i` only grows while it is below `b.len()` (at most MAX_INPUT) or
// by the length of a literal that was just matched inside `b`.
impl Parser<'_> {
    fn err(&self, what: &str) -> String {
        format!("{what} at byte {}", self.i)
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.b.get(self.i..self.i + lit.len()) == Some(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(self.err("JSON nested too deeply"));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') if self.eat(b"true") => Ok(Value::Bool(true)),
            Some(b'f') if self.eat(b"false") => Ok(Value::Bool(false)),
            Some(b'n') if self.eat(b"null") => Ok(Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.err("expected a JSON value")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, String> {
        self.i += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.eat(b"}") {
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected an object key"));
            }
            let key = self.string()?;
            if members.iter().any(|(k, _)| *k == key) {
                return Err(self.err(&format!("duplicate object key {key:?}")));
            }
            self.ws();
            if !self.eat(b":") {
                return Err(self.err("expected ':'"));
            }
            self.ws();
            let v = self.value(depth + 1)?;
            members.push((key, v));
            self.ws();
            if self.eat(b",") {
                continue;
            }
            if self.eat(b"}") {
                return Ok(Value::Object(members));
            }
            return Err(self.err("expected ',' or '}'"));
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.eat(b"]") {
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            if self.eat(b",") {
                continue;
            }
            if self.eat(b"]") {
                return Ok(Value::Array(items));
            }
            return Err(self.err("expected ',' or ']'"));
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        self.eat(b"-");
        let digits = |p: &mut Self| {
            let s = p.i;
            while matches!(p.peek(), Some(b'0'..=b'9')) {
                p.i += 1;
            }
            p.i > s
        };
        if self.eat(b"0") {
        } else if !digits(self) {
            return Err(self.err("invalid number"));
        }
        if self.eat(b".") && !digits(self) {
            return Err(self.err("invalid number fraction"));
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !digits(self) {
                return Err(self.err("invalid number exponent"));
            }
        }
        let text = std::str::from_utf8(self.b.get(start..self.i).unwrap_or_default())
            .map_err(|_| self.err("invalid number"))?;
        Ok(Value::Number(text.to_owned()))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let s = self
            .b
            .get(self.i..self.i + 4)
            .ok_or_else(|| self.err("truncated \\u escape"))?;
        let t = std::str::from_utf8(s).map_err(|_| self.err("invalid \\u escape"))?;
        let v = u32::from_str_radix(t, 16).map_err(|_| self.err("invalid \\u escape"))?;
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            let chunk = std::str::from_utf8(self.b.get(start..self.i).unwrap_or_default())
                .map_err(|_| self.err("invalid UTF-8 in string"))?;
            out.push_str(chunk);
            match self.peek() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = self.peek().ok_or_else(|| self.err("truncated escape"))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                if !self.eat(b"\\u") {
                                    return Err(self.err("unpaired surrogate"));
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("invalid surrogate pair"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            out.push(
                                char::from_u32(code)
                                    .ok_or_else(|| self.err("invalid \\u code point"))?,
                            );
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                _ => return Err(self.err("unterminated string or control character")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_values_and_keeps_numbers_as_text() {
        let v = parse(r#" {"a": [1, -2.5e3, "xé\n"], "b": {"c": true, "d": null}} "#)
            .unwrap_or(Value::Null);
        let a = v.get("a").and_then(Value::as_array).unwrap_or_default();
        assert_eq!(a.first(), Some(&Value::Number("1".into())));
        assert_eq!(a.get(1), Some(&Value::Number("-2.5e3".into())));
        assert_eq!(a.get(2).and_then(Value::as_str), Some("xé\n"));
        assert_eq!(
            v.get("b").and_then(|b| b.get("c")).and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn integers_from_numbers_or_decimal_strings() {
        assert_eq!(Value::Number("15".into()).as_u32(), Some(15));
        assert_eq!(Value::Str("3".into()).as_u32(), Some(3));
        assert_eq!(Value::Str("-3".into()).as_u32(), None);
        assert_eq!(Value::Number("1.5".into()).as_u32(), None);
    }

    #[test]
    fn rejects_malformed_documents() {
        for bad in [
            "",
            "{",
            r#"{"a":1,"a":2}"#,
            "[1,]",
            "01",
            r#""\ud800""#,
            "\"a\u{1}\"",
            "1 2",
            "tru",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} must be refused");
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn json_seq_skips_empty_records_and_reports_the_bad_one() {
        let ok = parse_seq("\u{1e}{\"pcr\":15}\n\u{1e}{\"pcr\":11}\n").unwrap_or_default();
        assert_eq!(ok.len(), 2);
        let bad = parse_seq("\u{1e}{\"pcr\":15}\n\u{1e}{oops}\n");
        assert!(bad.is_err_and(|e| e.starts_with("record 3")));
    }
}
