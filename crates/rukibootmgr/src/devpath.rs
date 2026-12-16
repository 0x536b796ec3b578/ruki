//! UEFI device paths. A node is decoded into a typed variant only if re-encoding it reproduces
//! the original bytes; anything else is kept raw, so decoding is lossless.

use std::fmt;

use crate::decode::{Cursor, DecodeError, DecodeErrorKind};
use crate::guid::Guid;
use crate::ucs2;

const HEADER_LEN: usize = 4;

/// Hardware device path type.
pub const TYPE_HARDWARE: u8 = 0x01;
/// ACPI device path type.
pub const TYPE_ACPI: u8 = 0x02;
/// Messaging device path type.
pub const TYPE_MESSAGING: u8 = 0x03;
/// Media device path type.
pub const TYPE_MEDIA: u8 = 0x04;
/// End of device path type.
pub const TYPE_END: u8 = 0x7F;

/// Partition signature interpretation of a Hard Drive node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionSignature {
    /// GPT partition GUID (`SignatureType` 0x02).
    Gpt(Guid),
    /// MBR disk signature (`SignatureType` 0x01), first four bytes of the field.
    Mbr(u32),
    /// No signature (`SignatureType` 0x00).
    None,
    /// An unrecognised `SignatureType` value.
    Other(u8),
}

/// Media Hard Drive node (`0x04/0x01`, 42 bytes). Fields are kept raw for lossless re-encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardDriveNode {
    /// 1-based partition number (0 means the whole disk).
    pub partition_number: u32,
    /// Starting LBA in units of the device's **logical block size** (not always 512 bytes).
    pub partition_start: u64,
    /// Size in logical blocks.
    pub partition_size: u64,
    /// Raw 16-byte signature field.
    pub signature: [u8; 16],
    /// Partition format: 0x01 = MBR, 0x02 = GPT.
    pub mbr_type: u8,
    /// Signature type: 0x00 none, 0x01 MBR, 0x02 GUID.
    pub signature_type: u8,
}

impl HardDriveNode {
    /// Interprets the signature field according to `signature_type`.
    #[must_use]
    pub fn partition_signature(&self) -> PartitionSignature {
        match self.signature_type {
            0x00 => PartitionSignature::None,
            0x01 => {
                let [a, b, c, d, ..] = self.signature;
                PartitionSignature::Mbr(u32::from_le_bytes([a, b, c, d]))
            }
            0x02 => PartitionSignature::Gpt(Guid::from_bytes(self.signature)),
            other => PartitionSignature::Other(other),
        }
    }
}

/// A single decoded device path node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DevicePathNode {
    /// Hardware PCI node (`0x01/0x01`).
    Pci {
        /// PCI function number.
        function: u8,
        /// PCI device number.
        device: u8,
    },
    /// ACPI node (`0x02/0x01`), e.g. `PciRoot`.
    Acpi {
        /// Compressed EISA HID.
        hid: u32,
        uid: u32,
    },
    /// Messaging SATA node (`0x03/0x12`).
    Sata {
        hba_port: u16,
        /// Port multiplier port (0xFFFF = direct connection).
        port_multiplier_port: u16,
        /// Logical unit number.
        lun: u16,
    },
    /// Messaging NVMe namespace node (`0x03/0x17`).
    Nvme {
        /// Namespace identifier.
        namespace_id: u32,
        /// IEEE extended unique identifier.
        eui64: [u8; 8],
    },
    /// Messaging URI node (`0x03/0x18`), e.g. HTTP boot.
    Uri(String),
    /// Media Hard Drive node (`0x04/0x01`).
    HardDrive(HardDriveNode),
    /// Media File Path node (`0x04/0x04`), a `\`-separated path on the partition.
    FilePath(String),
    /// Media firmware file node (`0x04/0x06`).
    FirmwareFile(Guid),
    /// Media firmware volume node (`0x04/0x07`).
    FirmwareVolume(Guid),
    /// End of one device path instance (`0x7F/0x01`); more instances follow.
    EndInstance,
    /// Any node not decoded into a typed variant, preserved byte-exactly.
    Unknown {
        node_type: u8,
        /// Node subtype.
        sub_type: u8,
        /// Payload after the 4-byte header.
        data: Vec<u8>,
    },
}

/// Error returned when a device path cannot be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeDevicePathError {
    #[error("device path node too large ({0} bytes)")]
    NodeTooLarge(usize),
    #[error("file path not representable: {0}")]
    String(#[from] ucs2::EncodeStringError),
}

impl DevicePathNode {
    /// Returns `(type, subtype)` of this node.
    #[must_use]
    pub fn type_and_subtype(&self) -> (u8, u8) {
        match self {
            Self::Pci { .. } => (TYPE_HARDWARE, 0x01),
            Self::Acpi { .. } => (TYPE_ACPI, 0x01),
            Self::Sata { .. } => (TYPE_MESSAGING, 0x12),
            Self::Nvme { .. } => (TYPE_MESSAGING, 0x17),
            Self::Uri(_) => (TYPE_MESSAGING, 0x18),
            Self::HardDrive(_) => (TYPE_MEDIA, 0x01),
            Self::FilePath(_) => (TYPE_MEDIA, 0x04),
            Self::FirmwareFile(_) => (TYPE_MEDIA, 0x06),
            Self::FirmwareVolume(_) => (TYPE_MEDIA, 0x07),
            Self::EndInstance => (TYPE_END, 0x01),
            Self::Unknown {
                node_type,
                sub_type,
                ..
            } => (*node_type, *sub_type),
        }
    }

    fn payload(&self) -> Result<Vec<u8>, EncodeDevicePathError> {
        Ok(match self {
            Self::Pci { function, device } => vec![*function, *device],
            Self::Acpi { hid, uid } => [hid.to_le_bytes(), uid.to_le_bytes()].concat(),
            Self::Sata {
                hba_port,
                port_multiplier_port,
                lun,
            } => [
                hba_port.to_le_bytes(),
                port_multiplier_port.to_le_bytes(),
                lun.to_le_bytes(),
            ]
            .concat(),
            Self::Nvme {
                namespace_id,
                eui64,
            } => [&namespace_id.to_le_bytes()[..], &eui64[..]].concat(),
            Self::Uri(s) => s.as_bytes().to_vec(),
            Self::HardDrive(hd) => {
                let mut v = Vec::with_capacity(38);
                v.extend_from_slice(&hd.partition_number.to_le_bytes());
                v.extend_from_slice(&hd.partition_start.to_le_bytes());
                v.extend_from_slice(&hd.partition_size.to_le_bytes());
                v.extend_from_slice(&hd.signature);
                v.push(hd.mbr_type);
                v.push(hd.signature_type);
                v
            }
            Self::FilePath(p) => ucs2::encode_nul_terminated(p)?,
            Self::FirmwareFile(g) | Self::FirmwareVolume(g) => g.as_bytes().to_vec(),
            Self::EndInstance => Vec::new(),
            Self::Unknown { data, .. } => data.clone(),
        })
    }

    /// Encodes this node including its 4-byte header.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeDevicePathError> {
        let payload = self.payload()?;
        let total = payload.len().saturating_add(HEADER_LEN);
        let len = u16::try_from(total).map_err(|_| EncodeDevicePathError::NodeTooLarge(total))?;
        let (t, s) = self.type_and_subtype();
        let mut out = Vec::with_capacity(total);
        out.push(t);
        out.push(s);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decodes a typed candidate from `(type, subtype, payload)`. Returns `None` when the
    /// payload does not match the typed layout exactly.
    fn typed(node_type: u8, sub_type: u8, data: &[u8]) -> Option<Self> {
        let mut c = Cursor::new(data);
        let node = match (node_type, sub_type) {
            (TYPE_HARDWARE, 0x01) => Self::Pci {
                function: c.u8().ok()?,
                device: c.u8().ok()?,
            },
            (TYPE_ACPI, 0x01) => Self::Acpi {
                hid: c.u32().ok()?,
                uid: c.u32().ok()?,
            },
            (TYPE_MESSAGING, 0x12) => Self::Sata {
                hba_port: c.u16().ok()?,
                port_multiplier_port: c.u16().ok()?,
                lun: c.u16().ok()?,
            },
            (TYPE_MESSAGING, 0x17) => Self::Nvme {
                namespace_id: c.u32().ok()?,
                eui64: c.array::<8>().ok()?,
            },
            (TYPE_MESSAGING, 0x18) => Self::Uri(String::from_utf8(data.to_vec()).ok()?),
            (TYPE_MEDIA, 0x01) => Self::HardDrive(HardDriveNode {
                partition_number: c.u32().ok()?,
                partition_start: c.u64().ok()?,
                partition_size: c.u64().ok()?,
                signature: c.array::<16>().ok()?,
                mbr_type: c.u8().ok()?,
                signature_type: c.u8().ok()?,
            }),
            (TYPE_MEDIA, 0x04) => Self::FilePath(ucs2::decode_nul_terminated(data).ok()?.0),
            (TYPE_MEDIA, 0x06) => Self::FirmwareFile(Guid::from_bytes(c.array::<16>().ok()?)),
            (TYPE_MEDIA, 0x07) => Self::FirmwareVolume(Guid::from_bytes(c.array::<16>().ok()?)),
            (TYPE_END, 0x01) if data.is_empty() => Self::EndInstance,
            _ => return None,
        };
        // Accept the typed form only if it reproduces the payload exactly (lossless).
        match node.payload() {
            Ok(p) if p == data => Some(node),
            _ => None,
        }
    }
}

impl fmt::Display for DevicePathNode {
    /// Formats nodes similarly to `efibootmgr -v` for easy comparison.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pci { function, device } => write!(f, "Pci({device:#x},{function:#x})"),
            Self::Acpi {
                hid: 0x0a03_41d0,
                uid,
            } => write!(f, "PciRoot({uid:#x})"),
            Self::Acpi { hid, uid } => write!(f, "Acpi({hid:#x},{uid:#x})"),
            Self::Sata {
                hba_port,
                port_multiplier_port,
                lun,
            } => {
                write!(f, "Sata({hba_port},{port_multiplier_port},{lun})")
            }
            Self::Nvme {
                namespace_id,
                eui64,
            } => {
                write!(f, "NVMe({namespace_id:#x},")?;
                for (i, b) in eui64.iter().enumerate() {
                    if i > 0 {
                        f.write_str("-")?;
                    }
                    write!(f, "{b:02X}")?;
                }
                f.write_str(")")
            }
            Self::Uri(u) => write!(f, "Uri({u})"),
            Self::HardDrive(hd) => match hd.partition_signature() {
                PartitionSignature::Gpt(g) => write!(
                    f,
                    "HD({},GPT,{g},{:#x},{:#x})",
                    hd.partition_number, hd.partition_start, hd.partition_size
                ),
                PartitionSignature::Mbr(sig) => write!(
                    f,
                    "HD({},MBR,{sig:#x},{:#x},{:#x})",
                    hd.partition_number, hd.partition_start, hd.partition_size
                ),
                PartitionSignature::None | PartitionSignature::Other(_) => write!(
                    f,
                    "HD({},sigtype {:#x},{:#x},{:#x})",
                    hd.partition_number, hd.signature_type, hd.partition_start, hd.partition_size
                ),
            },
            Self::FilePath(p) => f.write_str(p),
            Self::FirmwareFile(g) => write!(f, "FvFile({g})"),
            Self::FirmwareVolume(g) => write!(f, "FvVol({g})"),
            Self::EndInstance => f.write_str(","),
            Self::Unknown {
                node_type,
                sub_type,
                data,
            } => {
                write!(f, "Node({node_type:#04x},{sub_type:#04x},")?;
                for b in data {
                    write!(f, "{b:02x}")?;
                }
                f.write_str(")")
            }
        }
    }
}

/// A decoded device path list (the `FilePathList` of a load option).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DevicePath {
    /// Nodes in order, excluding the terminating End-Entire node.
    pub nodes: Vec<DevicePathNode>,
    /// Payload of the End-Entire node itself (normally empty: the node is 4 bytes).
    pub end_data: Vec<u8>,
    /// Bytes found after the End-Entire node (normally empty), preserved for lossless encoding.
    pub trailing: Vec<u8>,
}

impl DevicePath {
    /// Decodes a complete device path list that must contain an End-Entire node.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] with the offset of the first malformed node.
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let mut c = Cursor::new(data);
        let mut nodes = Vec::new();
        loop {
            if c.remaining().is_empty() {
                return Err(DecodeError::new(
                    c.position(),
                    DecodeErrorKind::MissingEndNode,
                ));
            }
            let start = c.position();
            let node_type = c.u8()?;
            let sub_type = c.u8()?;
            let length = c.u16()?;
            let payload_len = usize::from(length).checked_sub(HEADER_LEN).ok_or_else(|| {
                DecodeError::new(start, DecodeErrorKind::InvalidNodeLength { length })
            })?;
            if payload_len > c.remaining().len() {
                return Err(DecodeError::new(
                    start,
                    DecodeErrorKind::InvalidNodeLength { length },
                ));
            }
            let payload = c.take(payload_len)?;
            if node_type == TYPE_END && sub_type == 0xFF {
                return Ok(Self {
                    nodes,
                    end_data: payload.to_vec(),
                    trailing: c.remaining().to_vec(),
                });
            }
            let node = DevicePathNode::typed(node_type, sub_type, payload).unwrap_or_else(|| {
                DevicePathNode::Unknown {
                    node_type,
                    sub_type,
                    data: payload.to_vec(),
                }
            });
            nodes.push(node);
        }
    }

    /// Encodes the list including the End-Entire node and any trailing bytes.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeDevicePathError> {
        let mut out = Vec::new();
        for node in &self.nodes {
            out.extend_from_slice(&node.encode()?);
        }
        let end = DevicePathNode::Unknown {
            node_type: TYPE_END,
            sub_type: 0xFF,
            data: self.end_data.clone(),
        };
        out.extend_from_slice(&end.encode()?);
        out.extend_from_slice(&self.trailing);
        Ok(out)
    }

    /// The first Hard Drive node, if any.
    #[must_use]
    pub fn hard_drive(&self) -> Option<&HardDriveNode> {
        self.nodes.iter().find_map(|n| match n {
            DevicePathNode::HardDrive(hd) => Some(hd),
            _ => None,
        })
    }

    /// The file path of the first instance: all consecutive File Path nodes joined with `\`.
    /// Returns `None` if the first instance contains no File Path node.
    #[must_use]
    pub fn file_path(&self) -> Option<String> {
        let parts: Vec<&str> = self
            .nodes
            .iter()
            .take_while(|n| !matches!(n, DevicePathNode::EndInstance))
            .filter_map(|n| match n {
                DevicePathNode::FilePath(p) => Some(p.as_str()),
                _ => None,
            })
            .collect();
        if parts.is_empty() {
            return None;
        }
        let mut joined = String::new();
        for p in parts {
            if !joined.is_empty() && !joined.ends_with('\\') && !p.starts_with('\\') {
                joined.push('\\');
            }
            joined.push_str(p);
        }
        Some(joined)
    }
}

impl fmt::Display for DevicePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, node) in self.nodes.iter().enumerate() {
            if i > 0 {
                f.write_str("/")?;
            }
            write!(f, "{node}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid(s: &str) -> Guid {
        s.parse().unwrap()
    }

    fn hd_node() -> DevicePathNode {
        DevicePathNode::HardDrive(HardDriveNode {
            partition_number: 1,
            partition_start: 0x800,
            partition_size: 0x0012_c000,
            signature: *guid("11111111-2222-3333-4444-555555555555").as_bytes(),
            mbr_type: 2,
            signature_type: 2,
        })
    }

    #[test]
    fn decodes_hd_plus_file_path_like_efibootmgr() {
        let dp = DevicePath {
            nodes: vec![
                hd_node(),
                DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
            ],
            end_data: vec![],
            trailing: vec![],
        };
        let bytes = dp.encode().unwrap();
        // HD node header as produced by real firmware: type 4, subtype 1, length 42.
        assert_eq!(&bytes[..4], &[0x04, 0x01, 0x2a, 0x00]);
        let decoded = DevicePath::decode(&bytes).unwrap();
        assert_eq!(decoded, dp);
        assert_eq!(
            decoded.to_string(),
            "HD(1,GPT,11111111-2222-3333-4444-555555555555,0x800,0x12c000)/\\EFI\\fedora\\shimx64.efi"
        );
        assert_eq!(
            decoded.file_path().as_deref(),
            Some("\\EFI\\fedora\\shimx64.efi")
        );
    }

    #[test]
    fn decodes_firmware_auto_created_sata_path() {
        let bytes = [
            0x02, 0x01, 0x0c, 0x00, 0xd0, 0x41, 0x03, 0x0a, 0, 0, 0, 0, // PciRoot(0)
            0x01, 0x01, 0x06, 0x00, 0x02, 0x1f, // Pci(0x1f,0x2)
            0x03, 0x12, 0x0a, 0x00, 0x01, 0x00, 0xff, 0xff, 0x00, 0x00, // Sata(1,65535,0)
            0x7f, 0xff, 0x04, 0x00,
        ];
        let dp = DevicePath::decode(&bytes).unwrap();
        assert_eq!(dp.to_string(), "PciRoot(0x0)/Pci(0x1f,0x2)/Sata(1,65535,0)");
        assert_eq!(dp.encode().unwrap(), bytes);
    }

    #[test]
    fn unknown_node_types_are_preserved() {
        let bytes = [
            0x05, 0x01, 0x07, 0x00, 0xAA, 0xBB, 0xCC, 0x7f, 0xff, 0x04, 0x00,
        ];
        let dp = DevicePath::decode(&bytes).unwrap();
        assert_eq!(
            dp.nodes,
            vec![DevicePathNode::Unknown {
                node_type: 5,
                sub_type: 1,
                data: vec![0xAA, 0xBB, 0xCC]
            }]
        );
        assert_eq!(dp.encode().unwrap(), bytes);
    }

    #[test]
    fn known_type_with_unexpected_length_falls_back_to_unknown() {
        // A PCI node with a 3-byte payload (spec says 2).
        let bytes = [
            0x01, 0x01, 0x07, 0x00, 0x02, 0x1f, 0x99, 0x7f, 0xff, 0x04, 0x00,
        ];
        let dp = DevicePath::decode(&bytes).unwrap();
        assert!(matches!(
            dp.nodes[0],
            DevicePathNode::Unknown {
                node_type: 1,
                sub_type: 1,
                ..
            }
        ));
        assert_eq!(dp.encode().unwrap(), bytes);
    }

    #[test]
    fn file_path_with_garbage_after_nul_is_preserved_as_unknown() {
        let bytes = [
            0x04, 0x04, 0x0a, 0x00, b'a', 0, 0, 0, 0xEE, 0xEE, 0x7f, 0xff, 0x04, 0x00,
        ];
        let dp = DevicePath::decode(&bytes).unwrap();
        assert!(matches!(
            dp.nodes[0],
            DevicePathNode::Unknown {
                node_type: 4,
                sub_type: 4,
                ..
            }
        ));
        assert_eq!(dp.encode().unwrap(), bytes);
    }

    #[test]
    fn rejects_node_length_below_header_size() {
        let err = DevicePath::decode(&[0x04, 0x04, 0x02, 0x00]).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::InvalidNodeLength { length: 2 });
        assert_eq!(err.offset, 0);
    }

    #[test]
    fn rejects_node_length_beyond_buffer() {
        let err = DevicePath::decode(&[0x04, 0x04, 0x40, 0x00, 0, 0]).unwrap_err();
        assert_eq!(
            err.kind,
            DecodeErrorKind::InvalidNodeLength { length: 0x40 }
        );
    }

    #[test]
    fn rejects_missing_end_node() {
        let bytes = [0x01, 0x01, 0x06, 0x00, 0x02, 0x1f];
        let err = DevicePath::decode(&bytes).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::MissingEndNode);
        assert_eq!(err.offset, 6);
    }

    #[test]
    fn preserves_trailing_bytes_and_instances() {
        let mut bytes = DevicePath {
            nodes: vec![
                DevicePathNode::FilePath("\\a".into()),
                DevicePathNode::EndInstance,
                DevicePathNode::FilePath("\\b".into()),
            ],
            end_data: vec![],
            trailing: vec![],
        }
        .encode()
        .unwrap();
        bytes.extend_from_slice(&[1, 2, 3]);
        let dp = DevicePath::decode(&bytes).unwrap();
        assert_eq!(dp.trailing, vec![1, 2, 3]);
        assert_eq!(dp.file_path().as_deref(), Some("\\a"));
        assert_eq!(dp.encode().unwrap(), bytes);
    }

    #[test]
    fn mbr_signature_is_interpreted() {
        let hd = HardDriveNode {
            partition_number: 1,
            partition_start: 2048,
            partition_size: 4096,
            signature: [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            mbr_type: 1,
            signature_type: 1,
        };
        assert_eq!(
            hd.partition_signature(),
            PartitionSignature::Mbr(0x1234_5678)
        );
    }
}
