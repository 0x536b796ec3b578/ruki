//! EFI GUIDs in their on-disk (mixed-endian) encoding.
//!
//! UEFI and GPT store GUIDs with the first three fields little-endian and the last two
//! fields as plain bytes. The textual form is the usual
//! `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, printed in lowercase (the form Linux uses in
//! efivarfs file names and `/dev/disk/by-partuuid`).

use std::fmt;
use std::str::FromStr;

/// A GUID stored as the 16 bytes found in firmware variables and GPT headers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid([u8; 16]);

/// `EFI_GLOBAL_VARIABLE` (`8be4df61-93ca-11d2-aa0d-00e098032b8c`): `Boot####`, `BootOrder`,
/// `BootNext`, `BootCurrent`, `SecureBoot`, …
pub const EFI_GLOBAL_VARIABLE: Guid = Guid([
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
]);

/// systemd Boot Loader Interface vendor GUID (`4a67b082-0a4c-41cf-b6c7-440b29bb8c4f`):
/// `LoaderInfo`, `StubInfo`, `StubImageIdentifier`, …
pub const LOADER_INFO: Guid = Guid([
    0x82, 0xb0, 0x67, 0x4a, 0x4c, 0x0a, 0xcf, 0x41, 0xb6, 0xc7, 0x44, 0x0b, 0x29, 0xbb, 0x8c, 0x4f,
]);

/// GPT partition type of an EFI System Partition (`c12a7328-f81f-11d2-ba4b-00a0c93ec93b`).
pub const ESP_PARTITION_TYPE: Guid = Guid([
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
]);

impl Guid {
    /// Creates a GUID from its 16-byte on-disk (mixed-endian) representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the 16-byte on-disk (mixed-endian) representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns `true` if all bytes are zero.
    #[must_use]
    pub fn is_nil(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let d2 = u16::from_le_bytes([b[4], b[5]]);
        let d3 = u16::from_le_bytes([b[6], b[7]]);
        write!(
            f,
            "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

/// Error returned when parsing a textual GUID fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid GUID string {input:?}")]
pub struct ParseGuidError {
    input: String,
}

impl FromStr for Guid {
    type Err = ParseGuidError;

    /// Parses `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (case-insensitive).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ParseGuidError {
            input: s.to_owned(),
        };
        let groups: Vec<&str> = s.split('-').collect();
        let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        if lens != [8, 4, 4, 4, 12] || !s.chars().all(|c| c == '-' || c.is_ascii_hexdigit()) {
            return Err(err());
        }
        let hex: String = groups.concat();
        let mut text = [0u8; 16];
        for (i, slot) in text.iter_mut().enumerate() {
            let pair = hex.get(i.saturating_mul(2)..i.saturating_mul(2).saturating_add(2));
            *slot = pair
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(err)?;
        }
        let [t0, t1, t2, t3, t4, t5, t6, t7, rest @ ..] = text;
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&[t3, t2, t1, t0, t5, t4, t7, t6]);
        out[8..].copy_from_slice(&rest);
        Ok(Self(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_variable_guid_formats_like_efivarfs() {
        assert_eq!(
            EFI_GLOBAL_VARIABLE.to_string(),
            "8be4df61-93ca-11d2-aa0d-00e098032b8c"
        );
        assert_eq!(
            LOADER_INFO.to_string(),
            "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
        );
    }

    #[test]
    fn esp_type_has_its_documented_text_form() {
        assert_eq!(
            ESP_PARTITION_TYPE.to_string(),
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        );
    }

    #[test]
    fn parse_and_format_round_trip() {
        // Linux filesystem data partition type GUID (public, not machine-specific).
        let text = "0fc63daf-8483-4772-8e79-3d69d8477de4";
        let g: Guid = text.parse().unwrap();
        // First field is stored little-endian on disk.
        assert_eq!(
            &g.as_bytes()[..8],
            &[0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47]
        );
        assert_eq!(g.to_string(), text);
    }

    #[test]
    fn parse_is_case_insensitive() {
        let a: Guid = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C".parse().unwrap();
        assert_eq!(a, EFI_GLOBAL_VARIABLE);
    }

    #[test]
    fn parse_rejects_malformed_input() {
        for bad in [
            "",
            "not-a-guid",
            "8be4df61-93ca-11d2-aa0d-00e098032b8",
            "8be4df6193ca11d2aa0d00e098032b8c",
            "8be4df61-93ca-11d2-aa0d-00e098032b8g",
        ] {
            assert!(bad.parse::<Guid>().is_err(), "{bad} should be rejected");
        }
    }
}
