//! Minimal `os-release` parser for the UKI `.osrel` section (os-release(5) syntax: `KEY=value`
//! lines, `#` comments, optional single or double quotes).

/// Parsed `os-release` fields, in file order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsRelease {
    fields: Vec<(String, String)>,
}

/// A malformed `os-release` line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OsReleaseError {
    #[error("os-release line {line} is not KEY=value")]
    NotAssignment {
        /// 1-based line number.
        line: usize,
    },
    #[error("os-release line {line} has an invalid key")]
    InvalidKey {
        /// 1-based line number.
        line: usize,
    },
    #[error("os-release line {line} has an unterminated quote")]
    UnterminatedQuote {
        /// 1-based line number.
        line: usize,
    },
}

impl OsRelease {
    /// Parses `os-release` text.
    pub fn parse(text: &str) -> Result<Self, OsReleaseError> {
        let mut fields = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = i.saturating_add(1);
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let (key, value) = l
                .split_once('=')
                .ok_or(OsReleaseError::NotAssignment { line })?;
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(OsReleaseError::InvalidKey { line });
            }
            fields.push((key.to_owned(), unquote(value, line)?.to_owned()));
        }
        Ok(Self { fields })
    }

    /// The value of `key` (the last assignment wins, as in shell semantics).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// All fields in file order.
    #[must_use]
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }
}

fn unquote(value: &str, line: usize) -> Result<&str, OsReleaseError> {
    for q in ['"', '\''] {
        if let Some(rest) = value.strip_prefix(q) {
            return rest
                .strip_suffix(q)
                .ok_or(OsReleaseError::UnterminatedQuote { line });
        }
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fedora_style_os_release() {
        let o = OsRelease::parse(
            "NAME=\"Fedora Linux\"\n# comment\n\nVERSION_ID=44\nID=fedora\nCPE_NAME='cpe:/o:fedoraproject:fedora:44'\n",
        )
        .unwrap();
        assert_eq!(o.get("NAME"), Some("Fedora Linux"));
        assert_eq!(o.get("ID"), Some("fedora"));
        assert_eq!(o.get("VERSION_ID"), Some("44"));
        assert_eq!(o.get("CPE_NAME"), Some("cpe:/o:fedoraproject:fedora:44"));
        assert_eq!(o.get("MISSING"), None);
        assert_eq!(o.fields().len(), 4);
    }

    #[test]
    fn rejects_malformed_lines() {
        assert_eq!(
            OsRelease::parse("ID=fedora\njunk\n"),
            Err(OsReleaseError::NotAssignment { line: 2 })
        );
        assert_eq!(
            OsRelease::parse("id=x"),
            Err(OsReleaseError::InvalidKey { line: 1 })
        );
        assert_eq!(
            OsRelease::parse("=x"),
            Err(OsReleaseError::InvalidKey { line: 1 })
        );
        assert_eq!(
            OsRelease::parse("NAME=\"Fedora"),
            Err(OsReleaseError::UnterminatedQuote { line: 1 })
        );
    }

    #[test]
    fn last_assignment_wins() {
        assert_eq!(OsRelease::parse("ID=a\nID=b").unwrap().get("ID"), Some("b"));
    }
}
