//! Bounds-checked little-endian decoding helpers and the structured decode error.
//!
//! All decoders in this crate operate on untrusted firmware data. They never index slices
//! directly and never panic; every out-of-bounds access becomes a [`DecodeError`] that
//! records the byte offset at which decoding failed.

use std::fmt;

/// Why a byte sequence could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// Fewer bytes were available than the structure requires.
    Truncated {
        /// Bytes required from the current offset.
        needed: usize,
        /// Bytes actually available from the current offset.
        available: usize,
    },
    /// A device path node declared a length below the 4-byte header size or beyond the
    /// remaining data.
    InvalidNodeLength {
        /// The declared node length.
        length: u16,
    },
    /// A device path list ended without an End-Entire node (type 0x7F, subtype 0xFF).
    MissingEndNode,
    /// A value that must be a sequence of 16-bit units had an odd byte length.
    OddLength {
        /// The offending byte length.
        length: usize,
    },
    /// A fixed-size value (for example `BootNext`) had the wrong length.
    UnexpectedLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// A UCS-2 string had no NUL terminator within the available data.
    UnterminatedString,
    /// A UCS-2 string contained an unpaired surrogate or another invalid UTF-16 sequence.
    InvalidUtf16,
}

impl fmt::Display for DecodeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "truncated: needed {needed} bytes, {available} available")
            }
            Self::InvalidNodeLength { length } => {
                write!(f, "invalid device path node length {length}")
            }
            Self::MissingEndNode => f.write_str("device path has no end-entire node"),
            Self::OddLength { length } => write!(f, "odd byte length {length}"),
            Self::UnexpectedLength { expected, actual } => {
                write!(f, "unexpected length {actual}, expected {expected}")
            }
            Self::UnterminatedString => f.write_str("string has no NUL terminator"),
            Self::InvalidUtf16 => f.write_str("string is not valid UTF-16"),
        }
    }
}

/// A structured decoding failure: what went wrong and at which byte offset.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind} at byte offset {offset}")]
pub struct DecodeError {
    /// Byte offset (relative to the start of the decoded buffer) where decoding failed.
    pub offset: usize,
    /// The kind of failure.
    pub kind: DecodeErrorKind,
}

impl DecodeError {
    pub(crate) fn new(offset: usize, kind: DecodeErrorKind) -> Self {
        Self { offset, kind }
    }

    /// Returns a copy of this error with its offset shifted by `base`, saturating on overflow.
    pub(crate) fn shifted(self, base: usize) -> Self {
        Self {
            offset: self.offset.saturating_add(base),
            kind: self.kind,
        }
    }
}

/// A forward-only, bounds-checked reader over a byte slice.
#[derive(Debug, Clone)]
pub(crate) struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Current offset from the start of the buffer.
    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    /// Bytes not yet consumed.
    pub(crate) fn remaining(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// Consumes exactly `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let rest = self.remaining();
        let slice = rest.get(..n).ok_or_else(|| {
            DecodeError::new(
                self.pos,
                DecodeErrorKind::Truncated {
                    needed: n,
                    available: rest.len(),
                },
            )
        })?;
        // `n <= rest.len()`, so this cannot exceed `data.len()`.
        self.pos = self.pos.saturating_add(n);
        Ok(slice)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let start = self.pos;
        let slice = self.take(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| {
            DecodeError::new(
                start,
                DecodeErrorKind::Truncated {
                    needed: N,
                    available: slice.len(),
                },
            )
        })
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.array::<1>()?))
    }

    pub(crate) fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array::<2>()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_values_in_order() {
        let mut c = Cursor::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        assert_eq!(c.u8().unwrap(), 0x01);
        assert_eq!(c.u16().unwrap(), 0x0302);
        assert_eq!(c.u32().unwrap(), 0x0706_0504);
        assert_eq!(c.position(), 7);
        assert!(c.remaining().is_empty());
    }

    #[test]
    fn truncation_reports_offset_and_sizes() {
        let mut c = Cursor::new(&[0xAA, 0xBB, 0xCC]);
        c.u8().unwrap();
        let err = c.u32().unwrap_err();
        assert_eq!(err.offset, 1);
        assert_eq!(
            err.kind,
            DecodeErrorKind::Truncated {
                needed: 4,
                available: 2
            }
        );
    }

    #[test]
    fn shifted_error_adds_base_offset() {
        let err = DecodeError::new(3, DecodeErrorKind::MissingEndNode).shifted(10);
        assert_eq!(err.offset, 13);
    }
}
