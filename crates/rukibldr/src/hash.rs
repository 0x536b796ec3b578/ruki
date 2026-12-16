//! SHA-256 digests of files and byte slices.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use sha2::{Digest, Sha256};

/// A SHA-256 digest. [`Display`](fmt::Display) and [`FromStr`] use 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wraps raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Hashes a byte slice.
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }

    /// Hashes everything a reader yields until end of file.
    ///
    /// # Errors
    ///
    /// Returns the first I/O error other than [`io::ErrorKind::Interrupted`].
    pub fn of_reader<R: Read + ?Sized>(reader: &mut R) -> io::Result<Self> {
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(buf.get(..n).unwrap_or_default()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self(hasher.finalize().into()))
    }

    /// Hashes a regular file, streaming it in 64 KiB blocks.
    ///
    /// # Errors
    ///
    /// [`HashError::Open`] if the file cannot be opened or inspected, [`HashError::NotAFile`] if
    /// the path is not a regular file, [`HashError::Read`] if reading fails part-way.
    pub fn of_file(path: &Path) -> Result<Self, HashError> {
        let open_err = |source| HashError::Open {
            path: path.to_path_buf(),
            source,
        };
        let mut file = File::open(path).map_err(open_err)?;
        let meta = file.metadata().map_err(open_err)?;
        if !meta.is_file() {
            return Err(HashError::NotAFile {
                path: path.to_path_buf(),
            });
        }
        Self::of_reader(&mut file).map_err(|source| HashError::Read {
            path: path.to_path_buf(),
            source,
        })
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

/// The string is not 64 lowercase hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a SHA-256 digest must be 64 lowercase hexadecimal digits")]
pub struct ParseDigestError;

impl FromStr for Sha256Digest {
    type Err = ParseDigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0_u8; 32];
        decode_lower_hex(s, &mut out).ok_or(ParseDigestError)?;
        Ok(Self(out))
    }
}

/// Decodes exactly `out.len() * 2` lowercase hex digits into `out`.
pub(crate) fn decode_lower_hex(s: &str, out: &mut [u8]) -> Option<()> {
    let bytes = s.as_bytes();
    if bytes.len() != out.len().checked_mul(2)? {
        return None;
    }
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    for (slot, [hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (lower_hex_value(*hi)? << 4) | lower_hex_value(*lo)?;
    }
    Some(())
}

fn lower_hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

/// Failure to hash a file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HashError {
    #[error("cannot open {path} for hashing: {source}")]
    Open {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    #[error("{path} is not a regular file")]
    NotAFile { path: PathBuf },
    #[error("cannot read {path} while hashing: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    // FIPS 180-2 test vectors.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_vectors() {
        assert_eq!(Sha256Digest::of_bytes(b"").to_string(), EMPTY);
        assert_eq!(Sha256Digest::of_bytes(b"abc").to_string(), ABC);
    }

    #[test]
    fn display_and_parse_round_trip() {
        let d = Sha256Digest::of_bytes(b"abc");
        assert_eq!(d.to_string().parse::<Sha256Digest>(), Ok(d));
        assert_eq!(format!("{d:?}"), format!("Sha256Digest({ABC})"));
    }

    #[test]
    fn parse_rejects_bad_input() {
        for bad in [
            "",
            &ABC[..63],
            &format!("{ABC}0"),
            &ABC.to_uppercase(),
            &ABC.replacen('b', "g", 1),
            &ABC.replacen('b', " ", 1),
        ] {
            assert_eq!(
                bad.parse::<Sha256Digest>(),
                Err(ParseDigestError),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn missing_file_is_open_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = Sha256Digest::of_file(&dir.path().join("absent")).unwrap_err();
        assert!(
            matches!(err, HashError::Open { ref source, .. } if source.kind() == io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn directory_is_not_a_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Sha256Digest::of_file(dir.path()),
            Err(HashError::NotAFile { .. })
        ));
    }

    /// A reader that fails after yielding some data, as a disk error would.
    struct FailingReader(u8);
    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("injected read failure"));
            }
            self.0 -= 1;
            buf[0] = 1;
            Ok(1)
        }
    }

    /// A reader that is interrupted once, then succeeds.
    struct InterruptedOnce(bool, &'static [u8]);
    impl Read for InterruptedOnce {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.0 {
                self.0 = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.1.read(buf)
        }
    }

    #[test]
    fn read_failure_is_reported() {
        let err = Sha256Digest::of_reader(&mut FailingReader(3)).unwrap_err();
        assert_eq!(err.to_string(), "injected read failure");
    }

    #[test]
    fn interrupted_reads_are_retried() {
        let d = Sha256Digest::of_reader(&mut InterruptedOnce(false, b"abc")).unwrap();
        assert_eq!(d.to_string(), ABC);
    }
}
