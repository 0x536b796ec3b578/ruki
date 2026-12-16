//! `Boot####` (`EFI_LOAD_OPTION`), `BootOrder`, `BootNext` and `BootCurrent`.
//!
//! `EFI_LOAD_OPTION`, little-endian and packed: `Attributes: u32`, `FilePathListLength: u16`,
//! NUL-terminated `CHAR16` description, the device path list, then optional data. Decoding is
//! bounded and lossless: `decode(b)?.encode()? == b`.

use std::fmt;
use std::str::FromStr;

use crate::decode::{Cursor, DecodeError, DecodeErrorKind};
use crate::devpath::{DevicePath, EncodeDevicePathError};
use crate::guid::Guid;
use crate::ucs2;

/// Index of a `Boot####` variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootIndex(pub u16);

impl fmt::Display for BootIndex {
    /// Formats as four uppercase hex digits, as used in variable names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04X}", self.0)
    }
}

impl BootIndex {
    /// The efivarfs variable name, e.g. `Boot0004`.
    #[must_use]
    pub fn variable_name(&self) -> String {
        format!("Boot{self}")
    }

    /// Parses a variable name of the form `Boot` + exactly four hex digits.
    ///
    /// Lowercase hex is accepted (Linux matches case-insensitively). Returns `None` for
    /// other names such as `BootOrder` or `BootCurrent`.
    #[must_use]
    pub fn from_variable_name(name: &str) -> Option<Self> {
        let hex = name.strip_prefix("Boot")?;
        if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u16::from_str_radix(hex, 16).ok().map(Self)
    }

    /// Decodes a 2-byte `BootNext`/`BootCurrent` value.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedLength`] unless exactly 2 bytes are given.
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let bytes = <[u8; 2]>::try_from(data).map_err(|_| {
            DecodeError::new(
                0,
                DecodeErrorKind::UnexpectedLength {
                    expected: 2,
                    actual: data.len(),
                },
            )
        })?;
        Ok(Self(u16::from_le_bytes(bytes)))
    }
}

impl FromStr for BootIndex {
    type Err = std::num::ParseIntError;

    /// Parses hex digits such as `0004` or `4`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        u16::from_str_radix(s, 16).map(Self)
    }
}

/// The `BootOrder` variable: an ordered list of boot option indices.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootOrder(pub Vec<BootIndex>);

impl BootOrder {
    /// Decodes a `BootOrder` value (array of `u16`, little-endian).
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::OddLength`] if the length is odd.
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if !data.len().is_multiple_of(2) {
            return Err(DecodeError::new(
                0,
                DecodeErrorKind::OddLength { length: data.len() },
            ));
        }
        let mut c = Cursor::new(data);
        let mut out = Vec::with_capacity(data.len() / 2);
        while !c.remaining().is_empty() {
            out.push(BootIndex(c.u16()?));
        }
        Ok(Self(out))
    }

    /// Encodes to the on-firmware representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.0.iter().flat_map(|i| i.0.to_le_bytes()).collect()
    }

    /// Returns `true` if `index` appears in the order.
    #[must_use]
    pub fn contains(&self, index: BootIndex) -> bool {
        self.0.contains(&index)
    }
}

impl fmt::Display for BootOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, idx) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{idx}")?;
        }
        Ok(())
    }
}

/// `EFI_LOAD_OPTION` attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LoadOptionAttributes(pub u32);

impl LoadOptionAttributes {
    /// `LOAD_OPTION_ACTIVE`.
    pub const ACTIVE: u32 = 0x0000_0001;
    /// `LOAD_OPTION_FORCE_RECONNECT`.
    pub const FORCE_RECONNECT: u32 = 0x0000_0002;
    /// `LOAD_OPTION_HIDDEN`.
    pub const HIDDEN: u32 = 0x0000_0008;
    /// `LOAD_OPTION_CATEGORY` mask.
    pub const CATEGORY_MASK: u32 = 0x0000_1F00;
    /// `LOAD_OPTION_CATEGORY_BOOT` (value 0 within the category mask).
    pub const CATEGORY_BOOT: u32 = 0x0000_0000;
    /// `LOAD_OPTION_CATEGORY_APP`.
    pub const CATEGORY_APP: u32 = 0x0000_0100;

    /// `LOAD_OPTION_ACTIVE` is set.
    #[must_use]
    pub fn is_active(self) -> bool {
        self.0 & Self::ACTIVE != 0
    }

    /// `LOAD_OPTION_HIDDEN` is set.
    #[must_use]
    pub fn is_hidden(self) -> bool {
        self.0 & Self::HIDDEN != 0
    }

    /// `LOAD_OPTION_FORCE_RECONNECT` is set.
    #[must_use]
    pub fn is_force_reconnect(self) -> bool {
        self.0 & Self::FORCE_RECONNECT != 0
    }

    /// The category bits (`attributes & LOAD_OPTION_CATEGORY`).
    #[must_use]
    pub fn category(self) -> u32 {
        self.0 & Self::CATEGORY_MASK
    }
}

/// A heuristic interpretation of `OptionalData`. The raw bytes remain authoritative.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OptionalDataView {
    /// No optional data.
    Empty,
    /// Valid UCS-2 text (e.g. a shim second-stage path or a kernel command line).
    Text(String),
    /// Exactly 16 bytes that are not text, displayed as a GUID (e.g. EDK2 auto-created
    /// boot option markers).
    Guid(Guid),
    /// Opaque binary data.
    Binary,
}

/// A decoded `Boot####` variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOption {
    pub attributes: LoadOptionAttributes,
    /// Human-readable description.
    pub description: String,
    /// The `FilePathList`.
    pub device_path: DevicePath,
    /// Optional data, preserved byte-exactly.
    pub optional_data: Vec<u8>,
}

/// Error returned when a load option cannot be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeLoadOptionError {
    #[error("description not representable: {0}")]
    Description(#[from] ucs2::EncodeStringError),
    /// The device path could not be encoded.
    #[error(transparent)]
    DevicePath(#[from] EncodeDevicePathError),
    #[error("device path list too long ({0} bytes)")]
    FilePathListTooLong(usize),
}

impl LoadOption {
    /// Decodes an `EFI_LOAD_OPTION`.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] whose offset is relative to the start of `data`.
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let mut c = Cursor::new(data);
        let attributes = LoadOptionAttributes(c.u32()?);
        let file_path_len = usize::from(c.u16()?);
        let desc_start = c.position();
        let (description, desc_len) =
            ucs2::decode_nul_terminated(c.remaining()).map_err(|e| e.shifted(desc_start))?;
        c.take(desc_len)?;
        let path_start = c.position();
        let path_bytes = c.take(file_path_len)?;
        let device_path = DevicePath::decode(path_bytes).map_err(|e| e.shifted(path_start))?;
        let optional_data = c.remaining().to_vec();
        Ok(Self {
            attributes,
            description,
            device_path,
            optional_data,
        })
    }

    /// Encodes to the on-firmware representation.
    ///
    /// Used to prove lossless decoding and to build new entries.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeLoadOptionError> {
        let desc = ucs2::encode_nul_terminated(&self.description)?;
        let path = self.device_path.encode()?;
        let path_len = u16::try_from(path.len())
            .map_err(|_| EncodeLoadOptionError::FilePathListTooLong(path.len()))?;
        let mut out = Vec::with_capacity(
            6usize
                .saturating_add(desc.len())
                .saturating_add(path.len())
                .saturating_add(self.optional_data.len()),
        );
        out.extend_from_slice(&self.attributes.0.to_le_bytes());
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(&desc);
        out.extend_from_slice(&path);
        out.extend_from_slice(&self.optional_data);
        Ok(out)
    }

    /// Heuristic interpretation of [`Self::optional_data`].
    #[must_use]
    pub fn optional_data_view(&self) -> OptionalDataView {
        let d = &self.optional_data;
        if d.is_empty() {
            return OptionalDataView::Empty;
        }
        // Text heuristic (as used by virt-firmware): first unit is a non-zero ASCII-range
        // character encoded as UCS-2.
        if d.len() >= 2
            && d.first().is_some_and(|b| *b != 0)
            && d.get(1) == Some(&0)
            && let Ok(text) = ucs2::decode_whole(d)
        {
            return OptionalDataView::Text(text);
        }
        if let Ok(bytes) = <[u8; 16]>::try_from(d.as_slice()) {
            return OptionalDataView::Guid(Guid::from_bytes(bytes));
        }
        OptionalDataView::Binary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devpath::{DevicePathNode, HardDriveNode};

    fn sample() -> LoadOption {
        LoadOption {
            attributes: LoadOptionAttributes(LoadOptionAttributes::ACTIVE),
            description: "Fedora".into(),
            device_path: DevicePath {
                nodes: vec![
                    DevicePathNode::HardDrive(HardDriveNode {
                        partition_number: 1,
                        partition_start: 0x800,
                        partition_size: 0x0012_c000,
                        signature: *"11111111-2222-3333-4444-555555555555"
                            .parse::<Guid>()
                            .unwrap()
                            .as_bytes(),
                        mbr_type: 2,
                        signature_type: 2,
                    }),
                    DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
                ],
                end_data: vec![],
                trailing: vec![],
            },
            optional_data: vec![],
        }
    }

    #[test]
    fn round_trips_a_fedora_shim_entry() {
        let bytes = sample().encode().unwrap();
        // FilePathListLength = 42 (HD) + 52 (FilePath) + 4 (End).
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 98);
        assert_eq!(LoadOption::decode(&bytes).unwrap(), sample());
    }

    #[test]
    fn truncated_header_is_reported() {
        let err = LoadOption::decode(&[1, 0, 0]).unwrap_err();
        assert!(matches!(err.kind, DecodeErrorKind::Truncated { .. }));
    }

    #[test]
    fn file_path_list_longer_than_data_is_reported_at_path_offset() {
        let mut bytes = sample().encode().unwrap();
        bytes.truncate(bytes.len() - 10);
        let err = LoadOption::decode(&bytes).unwrap_err();
        // "Fedora\0" occupies 14 bytes after the 6-byte header.
        assert_eq!(err.offset, 20);
        assert!(matches!(err.kind, DecodeErrorKind::Truncated { .. }));
    }

    #[test]
    fn device_path_error_offset_is_absolute() {
        // Valid header, description "A", FilePathListLength 4 but the node is not an end node.
        let mut bytes = vec![1, 0, 0, 0, 4, 0, b'A', 0, 0, 0];
        bytes.extend_from_slice(&[0x04, 0x04, 0x02, 0x00]);
        let err = LoadOption::decode(&bytes).unwrap_err();
        assert_eq!(err.offset, 10);
        assert_eq!(err.kind, DecodeErrorKind::InvalidNodeLength { length: 2 });
    }

    #[test]
    fn optional_data_views() {
        let mut lo = sample();
        assert_eq!(lo.optional_data_view(), OptionalDataView::Empty);
        lo.optional_data = ucs2::encode_nul_terminated("\\EFI\\Linux\\x.efi").unwrap();
        assert_eq!(
            lo.optional_data_view(),
            OptionalDataView::Text("\\EFI\\Linux\\x.efi".into())
        );
        lo.optional_data = vec![
            0x4e, 0xac, 0x08, 0x81, 0x11, 0x9f, 0x59, 0x4d, 0x85, 0x0e, 0xe2, 0x1a, 0x52, 0x2c,
            0x59, 0xb2,
        ];
        assert_eq!(
            lo.optional_data_view(),
            OptionalDataView::Guid("8108ac4e-9f11-4d59-850e-e21a522c59b2".parse().unwrap())
        );
        lo.optional_data = vec![0, 1, 2];
        assert_eq!(lo.optional_data_view(), OptionalDataView::Binary);
    }

    #[test]
    fn boot_index_names() {
        assert_eq!(
            BootIndex::from_variable_name("Boot0004"),
            Some(BootIndex(4))
        );
        assert_eq!(
            BootIndex::from_variable_name("Boot00ab"),
            Some(BootIndex(0xab))
        );
        assert_eq!(BootIndex::from_variable_name("BootOrder"), None);
        assert_eq!(BootIndex::from_variable_name("BootCurrent"), None);
        assert_eq!(BootIndex::from_variable_name("Boot00041"), None);
        assert_eq!(BootIndex(0x1A).variable_name(), "Boot001A");
    }

    #[test]
    fn boot_order_and_boot_next_values() {
        let order = BootOrder::decode(&[4, 0, 3, 0, 2, 0]).unwrap();
        assert_eq!(order.to_string(), "0004,0003,0002");
        assert_eq!(order.encode(), vec![4, 0, 3, 0, 2, 0]);
        assert!(BootOrder::decode(&[4, 0, 3]).is_err());
        assert_eq!(BootIndex::decode(&[4, 0]).unwrap(), BootIndex(4));
        assert!(matches!(
            BootIndex::decode(&[4, 0, 0]).unwrap_err().kind,
            DecodeErrorKind::UnexpectedLength { .. }
        ));
    }

    #[test]
    fn attribute_flags() {
        let a = LoadOptionAttributes(
            LoadOptionAttributes::ACTIVE
                | LoadOptionAttributes::HIDDEN
                | LoadOptionAttributes::CATEGORY_APP,
        );
        assert!(a.is_active() && a.is_hidden() && !a.is_force_reconnect());
        assert_eq!(a.category(), LoadOptionAttributes::CATEGORY_APP);
        assert_eq!(
            LoadOptionAttributes(1).category(),
            LoadOptionAttributes::CATEGORY_BOOT
        );
    }
}
