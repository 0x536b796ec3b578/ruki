//! Sanitising untrusted text for terminal output.
//!
//! Boot entry descriptions, file paths and OptionalData come from firmware variables that any
//! root process (or the firmware itself) can set. Printed raw, they could carry terminal escape
//! sequences (ANSI/CSI/OSC) or bidirectional-override characters that change how the output
//! looks. Every firmware-derived string passes through [`clean`] before it reaches the
//! human-readable output.

use std::fmt::Write as _;

/// Replaces control characters and bidirectional formatting characters with a visible
/// `\u{…}` escape. All other characters, including non-ASCII text, are kept.
pub(crate) fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || is_bidi_control(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Lower-case hex of `bytes` without separators.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_and_bidi_overrides_are_neutralised() {
        assert_eq!(clean("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(clean("x\u{202e}y"), "x\\u{202e}y");
        assert_eq!(clean("\u{9b}31m"), "\\u{9b}31m");
        assert_eq!(clean("Fedora é \\EFI\\x"), "Fedora é \\EFI\\x");
    }

    #[test]
    fn hex_is_lowercase_and_unseparated() {
        assert_eq!(hex(&[0x00, 0xab, 0x7f]), "00ab7f");
    }
}
