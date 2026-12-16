//! UCS-2 / UTF-16LE string handling for firmware data.
//!
//! UEFI uses `CHAR16` strings (UCS-2, little-endian, NUL-terminated). Decoding accepts any
//! valid UTF-16 and rejects unpaired surrogates. Encoding is limited to the Basic
//! Multilingual Plane without NUL, which is what UEFI `CHAR16` can represent.

use crate::decode::{DecodeError, DecodeErrorKind};

/// Decodes a NUL-terminated UCS-2 string at the start of `data`.
///
/// Returns the string and the number of bytes consumed, including the terminator.
///
/// # Errors
///
/// [`DecodeErrorKind::UnterminatedString`] if no 16-bit NUL is found;
/// [`DecodeErrorKind::InvalidUtf16`] if the units before the terminator are not valid UTF-16.
pub fn decode_nul_terminated(data: &[u8]) -> Result<(String, usize), DecodeError> {
    let mut units = Vec::new();
    let (pairs, _odd_tail) = data.as_chunks::<2>();
    for (i, pair) in pairs.iter().enumerate() {
        let unit = u16::from_le_bytes(*pair);
        if unit == 0 {
            let consumed = i.saturating_add(1).saturating_mul(2);
            return decode_units(&units).map(|s| (s, consumed));
        }
        units.push(unit);
    }
    Err(DecodeError::new(
        data.len(),
        DecodeErrorKind::UnterminatedString,
    ))
}

/// Decodes a whole buffer as UTF-16LE, ignoring one trailing NUL if present.
///
/// # Errors
///
/// [`DecodeErrorKind::OddLength`] for odd-length input; [`DecodeErrorKind::InvalidUtf16`] for
/// invalid sequences or embedded NULs.
pub fn decode_whole(data: &[u8]) -> Result<String, DecodeError> {
    if !data.len().is_multiple_of(2) {
        return Err(DecodeError::new(
            0,
            DecodeErrorKind::OddLength { length: data.len() },
        ));
    }
    let mut units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    if units.last() == Some(&0) {
        units.pop();
    }
    if units.contains(&0) {
        return Err(DecodeError::new(0, DecodeErrorKind::InvalidUtf16));
    }
    decode_units(&units)
}

fn decode_units(units: &[u16]) -> Result<String, DecodeError> {
    char::decode_utf16(units.iter().copied())
        .collect::<Result<String, _>>()
        .map_err(|_| DecodeError::new(0, DecodeErrorKind::InvalidUtf16))
}

/// Error returned when a string cannot be represented as a UEFI `CHAR16` string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeStringError {
    #[error("string contains a NUL character")]
    EmbeddedNul,
    #[error("character {0:?} is not representable in UCS-2")]
    NotUcs2(char),
}

/// Encodes `s` as NUL-terminated UCS-2 (little-endian).
pub fn encode_nul_terminated(s: &str) -> Result<Vec<u8>, EncodeStringError> {
    let mut out = Vec::with_capacity(s.len().saturating_add(1).saturating_mul(2));
    for c in s.chars() {
        if c == '\0' {
            return Err(EncodeStringError::EmbeddedNul);
        }
        let unit = u16::try_from(u32::from(c)).map_err(|_| EncodeStringError::NotUcs2(c))?;
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_nul_terminated_and_reports_consumed_bytes() {
        let bytes = [b'F', 0, b'e', 0, 0, 0, 0xFF, 0xFF];
        assert_eq!(decode_nul_terminated(&bytes).unwrap(), ("Fe".to_owned(), 6));
    }

    #[test]
    fn missing_terminator_is_an_error() {
        let err = decode_nul_terminated(&[b'A', 0, b'B', 0]).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::UnterminatedString);
    }

    #[test]
    fn odd_trailing_byte_without_terminator_is_unterminated() {
        let err = decode_nul_terminated(&[b'A', 0, b'B']).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::UnterminatedString);
    }

    #[test]
    fn unpaired_surrogate_is_rejected() {
        let err = decode_nul_terminated(&[0x00, 0xD8, 0, 0]).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::InvalidUtf16);
    }

    #[test]
    fn encode_round_trips_bmp_text() {
        let encoded = encode_nul_terminated("\\EFI\\fedora\\shimx64.efi").unwrap();
        let (decoded, used) = decode_nul_terminated(&encoded).unwrap();
        assert_eq!(decoded, "\\EFI\\fedora\\shimx64.efi");
        assert_eq!(used, encoded.len());
    }

    #[test]
    fn encode_rejects_non_bmp_and_nul() {
        assert_eq!(
            encode_nul_terminated("a\u{1F600}"),
            Err(EncodeStringError::NotUcs2('\u{1F600}'))
        );
        assert_eq!(
            encode_nul_terminated("a\0b"),
            Err(EncodeStringError::EmbeddedNul)
        );
    }

    #[test]
    fn decode_whole_accepts_optional_terminator() {
        assert_eq!(decode_whole(&[b'x', 0]).unwrap(), "x");
        assert_eq!(decode_whole(&[b'x', 0, 0, 0]).unwrap(), "x");
        assert!(decode_whole(b"x").is_err());
        assert!(decode_whole(&[b'x', 0, 0, 0, b'y', 0]).is_err());
    }
}
