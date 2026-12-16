//! Validated identifiers: kernel release, build id, kernel-install entry token.
//!
//! Each type can only be constructed through validation, so a value that exists is safe to use
//! in a file name or on a kernel command line (parse, don't validate).

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::str::FromStr;

use crate::hash::decode_lower_hex;

/// Maximum length of a [`KernelRelease`] (well within every filesystem's name limit).
pub const MAX_KERNEL_RELEASE_LEN: usize = 64;
/// Maximum length of an [`EntryToken`].
pub const MAX_ENTRY_TOKEN_LEN: usize = 64;

/// Invalid identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    #[error("{what} is empty")]
    Empty {
        /// Which identifier.
        what: &'static str,
    },
    #[error("{what} is {len} bytes long, but the maximum is {max}")]
    TooLong {
        /// Which identifier.
        what: &'static str,
        /// Actual length in bytes.
        len: usize,
        /// Maximum length in bytes.
        max: usize,
    },
    #[error("{what} contains the invalid character {ch:?} at byte {pos}")]
    InvalidChar {
        /// Which identifier.
        what: &'static str,
        /// The offending character.
        ch: char,
        /// Its byte offset.
        pos: usize,
    },
    #[error("{what} must start with an ASCII letter or digit")]
    InvalidStart {
        /// Which identifier.
        what: &'static str,
    },
    #[error("{what} must not contain \"..\"")]
    DotDot {
        /// Which identifier.
        what: &'static str,
    },
    #[error("a build id must be 32 lowercase hexadecimal digits")]
    BuildIdFormat,
    #[error("a build id must not be all zeros")]
    BuildIdZero,
}

/// Validates the common identifier grammar: 1..=`max` bytes from `[A-Za-z0-9]` plus `extra`,
/// starting with an ASCII letter or digit, without `..`.
fn validate(what: &'static str, s: &str, max: usize, extra: &[char]) -> Result<(), IdError> {
    if s.is_empty() {
        return Err(IdError::Empty { what });
    }
    if s.len() > max {
        return Err(IdError::TooLong {
            what,
            len: s.len(),
            max,
        });
    }
    if let Some((pos, ch)) = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || extra.contains(c)))
    {
        return Err(IdError::InvalidChar { what, ch, pos });
    }
    if !s.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(IdError::InvalidStart { what });
    }
    if s.contains("..") {
        return Err(IdError::DotDot { what });
    }
    Ok(())
}

/// A kernel release (`uname -r`, the `KVER` of kernel-install), for example
/// `7.3.6-200.fc44.x86_64`.
///
/// Grammar: 1..=64 bytes of `[A-Za-z0-9._+-]`, starting with a letter or digit, never `..`.
/// It is therefore safe as a single path component.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KernelRelease(String);

impl KernelRelease {
    /// The release as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for KernelRelease {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, IdError> {
        validate(
            "kernel release",
            s,
            MAX_KERNEL_RELEASE_LEN,
            &['.', '_', '+', '-'],
        )?;
        Ok(Self(s.to_owned()))
    }
}

impl TryFrom<&str> for KernelRelease {
    type Error = IdError;
    fn try_from(s: &str) -> Result<Self, IdError> {
        s.parse()
    }
}

impl fmt::Display for KernelRelease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A kernel-install entry token (`KERNEL_INSTALL_ENTRY_TOKEN`): a machine id or a literal such as
/// `fedora`.
///
/// Grammar: 1..=64 bytes of `[A-Za-z0-9._-]`, starting with a letter or digit, never `..`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryToken(String);

impl EntryToken {
    /// The token as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for EntryToken {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, IdError> {
        validate("entry token", s, MAX_ENTRY_TOKEN_LEN, &['.', '_', '-'])?;
        Ok(Self(s.to_owned()))
    }
}

impl TryFrom<&str> for EntryToken {
    type Error = IdError;
    fn try_from(s: &str) -> Result<Self, IdError> {
        s.parse()
    }
}

impl fmt::Display for EntryToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A random 128-bit identifier of one UKI build. It is embedded in the UKI command line as
/// `ruki.uki=<id>` and in its file name. Displayed as 32 lowercase hex digits.
///
/// An all-zero id is rejected everywhere, so a broken or zero-filled entropy source cannot produce
/// a valid id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BuildId([u8; 16]);

/// Path of the entropy source.
pub const URANDOM: &str = "/dev/urandom";

/// Failure to generate a [`BuildId`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildIdError {
    #[error("cannot open {URANDOM}: {0}")]
    Open(#[source] io::Error),
    #[error("short read from the entropy source: fewer than 16 bytes")]
    ShortRead,
    #[error("cannot read the entropy source: {0}")]
    Read(#[source] io::Error),
    #[error("the entropy source returned all zeros")]
    AllZero,
}

impl BuildId {
    /// Generates a new id from [`URANDOM`].
    pub fn generate() -> Result<Self, BuildIdError> {
        let mut f = File::open(URANDOM).map_err(BuildIdError::Open)?;
        Self::from_entropy(&mut f)
    }

    /// Reads exactly 16 bytes from `source`. Retries interrupted reads; a source that ends early is
    /// a [`BuildIdError::ShortRead`].
    pub fn from_entropy<R: Read + ?Sized>(source: &mut R) -> Result<Self, BuildIdError> {
        let mut bytes = [0_u8; 16];
        source.read_exact(&mut bytes).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                BuildIdError::ShortRead
            } else {
                BuildIdError::Read(e)
            }
        })?;
        if bytes == [0; 16] {
            return Err(BuildIdError::AllZero);
        }
        Ok(Self(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl FromStr for BuildId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, IdError> {
        let mut bytes = [0_u8; 16];
        decode_lower_hex(s, &mut bytes).ok_or(IdError::BuildIdFormat)?;
        if bytes == [0; 16] {
            return Err(IdError::BuildIdZero);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for BuildId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for BuildId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BuildId({self})")
    }
}

/// The ESP file name of a Ruki UKI: `<token>-<KVER>-<build-id>.efi`.
///
/// At most 64 + 1 + 64 + 1 + 32 + 4 = 166 bytes, within the 255-character FAT long-name limit.
/// The validated identifiers contain no path separators.
#[must_use]
pub fn uki_file_name(token: &EntryToken, release: &KernelRelease, build: &BuildId) -> String {
    format!("{token}-{release}-{build}.efi")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn accepts_fedora_kernel_releases() {
        for ok in [
            "7.3.6-200.fc44.x86_64",
            "7.3.6-300.fc45.x86_64",
            "6.12.0-211.74.1.el10_2.x86_64",
            "6.19.0-0.rc1.20261201git1234.1.fc45.x86_64+debug",
            "1",
        ] {
            assert_eq!(ok.parse::<KernelRelease>().unwrap().as_str(), ok);
        }
    }

    #[test]
    fn rejects_invalid_kernel_releases() {
        let long = "1".repeat(65);
        let cases: &[(&str, IdError)] = &[
            (
                "",
                IdError::Empty {
                    what: "kernel release",
                },
            ),
            (
                &long,
                IdError::TooLong {
                    what: "kernel release",
                    len: 65,
                    max: 64,
                },
            ),
            (
                "7.3/../x",
                IdError::InvalidChar {
                    what: "kernel release",
                    ch: '/',
                    pos: 3,
                },
            ),
            (
                "7.3 6",
                IdError::InvalidChar {
                    what: "kernel release",
                    ch: ' ',
                    pos: 3,
                },
            ),
            (
                "7.3\n6",
                IdError::InvalidChar {
                    what: "kernel release",
                    ch: '\n',
                    pos: 3,
                },
            ),
            (
                "7.3é",
                IdError::InvalidChar {
                    what: "kernel release",
                    ch: 'é',
                    pos: 3,
                },
            ),
            (
                ".7",
                IdError::InvalidStart {
                    what: "kernel release",
                },
            ),
            (
                "-7",
                IdError::InvalidStart {
                    what: "kernel release",
                },
            ),
            (
                "7..3",
                IdError::DotDot {
                    what: "kernel release",
                },
            ),
        ];
        for (input, want) in cases {
            assert_eq!(
                input.parse::<KernelRelease>().as_ref(),
                Err(want),
                "{input:?}"
            );
        }
    }

    #[test]
    fn entry_token_grammar() {
        assert!("fedora".parse::<EntryToken>().is_ok());
        assert!(
            "0123456789abcdef0123456789abcdef"
                .parse::<EntryToken>()
                .is_ok()
        );
        assert!(
            "a+b".parse::<EntryToken>().is_err(),
            "'+' is not allowed in tokens"
        );
        assert!("a/b".parse::<EntryToken>().is_err());
        assert!("".parse::<EntryToken>().is_err());
        assert!("a..b".parse::<EntryToken>().is_err());
        assert!("x".repeat(65).parse::<EntryToken>().is_err());
    }

    #[test]
    fn build_id_round_trip_and_rejections() {
        let s = "0123456789abcdef0123456789abcdef";
        let id: BuildId = s.parse().unwrap();
        assert_eq!(id.to_string(), s);
        assert_eq!(format!("{id:?}"), format!("BuildId({s})"));
        assert_eq!("0".repeat(32).parse::<BuildId>(), Err(IdError::BuildIdZero));
        for bad in [
            "",
            "0123",
            &s.to_uppercase(),
            &format!("{s}0"),
            &s.replacen('1', "g", 1),
        ] {
            assert_eq!(
                bad.parse::<BuildId>(),
                Err(IdError::BuildIdFormat),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn build_id_from_entropy() {
        let bytes: Vec<u8> = (1..=16).collect();
        let id = BuildId::from_entropy(&mut bytes.as_slice()).unwrap();
        assert_eq!(id.to_string(), "0102030405060708090a0b0c0d0e0f10");
    }

    #[test]
    fn build_id_short_read_is_an_error() {
        let ten = [7_u8; 10];
        assert!(matches!(
            BuildId::from_entropy(&mut ten.as_slice()),
            Err(BuildIdError::ShortRead)
        ));
        assert!(matches!(
            BuildId::from_entropy(&mut io::empty()),
            Err(BuildIdError::ShortRead)
        ));
    }

    #[test]
    fn build_id_all_zero_entropy_is_an_error() {
        assert!(matches!(
            BuildId::from_entropy(&mut io::repeat(0)),
            Err(BuildIdError::AllZero)
        ));
    }

    /// Yields one byte per call, so `read_exact` must loop over partial reads.
    struct Trickle(u8);
    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 = self.0.wrapping_add(1);
            buf[0] = self.0;
            Ok(1)
        }
    }

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected"))
        }
    }

    #[test]
    fn build_id_partial_reads_are_completed_and_errors_reported() {
        assert_eq!(
            BuildId::from_entropy(&mut Trickle(0)).unwrap().to_string(),
            "0102030405060708090a0b0c0d0e0f10"
        );
        assert!(matches!(
            BuildId::from_entropy(&mut Broken),
            Err(BuildIdError::Read(_))
        ));
    }

    #[test]
    fn build_id_generate_from_urandom() {
        let a = BuildId::generate().unwrap();
        let b = BuildId::generate().unwrap();
        assert_ne!(a, b, "two 128-bit random ids collided");
        assert_eq!(a.to_string().parse::<BuildId>().unwrap(), a);
    }

    #[test]
    fn uki_file_name_format_and_bound() {
        let name = uki_file_name(
            &"fedora".parse().unwrap(),
            &"7.3.6-200.fc44.x86_64".parse().unwrap(),
            &"0123456789abcdef0123456789abcdef".parse().unwrap(),
        );
        assert_eq!(
            name,
            "fedora-7.3.6-200.fc44.x86_64-0123456789abcdef0123456789abcdef.efi"
        );
        let longest = uki_file_name(
            &"t".repeat(64).parse().unwrap(),
            &"1".repeat(64).parse().unwrap(),
            &"f".repeat(32).parse().unwrap(),
        );
        assert_eq!(longest.len(), 166);
    }

    proptest! {
        #[test]
        fn accepted_releases_are_single_safe_path_components(s in "\\PC{0,80}") {
            if let Ok(r) = s.parse::<KernelRelease>() {
                prop_assert!(!r.as_str().contains('/'));
                prop_assert!(!r.as_str().contains(".."));
                prop_assert!(!r.as_str().is_empty() && r.as_str().len() <= 64);
                prop_assert_eq!(r.to_string(), s);
            }
        }

        #[test]
        fn build_id_display_parse_round_trip(bytes in proptest::array::uniform16(any::<u8>())) {
            prop_assume!(bytes != [0; 16]);
            let id = BuildId::from_entropy(&mut bytes.as_slice()).unwrap();
            prop_assert_eq!(id.to_string().parse::<BuildId>().unwrap(), id);
        }
    }
}
