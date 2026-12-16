//! Resolution of boot entries to disks, partitions, mount points and files, from symbolic links
//! and text files only; no block device is opened. A file is `Missing` only after its directory
//! was listed. Loader kinds are guessed from file names, for diagnostics only.

use std::path::PathBuf;

use crate::devpath::{DevicePathNode, HardDriveNode, PartitionSignature};
use crate::guid::Guid;
use crate::loadopt::{LoadOption, OptionalDataView};
use crate::observation::{Observation, classify_io};
use crate::system::{FileStatus, MountEntry, SystemRoot};

/// What kind of target a boot entry points at.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetKind {
    /// A file on a partition (Hard Drive node + File Path).
    PartitionFile,
    /// A partition without a file path (firmware applies the removable-media default path).
    Partition,
    /// An application inside the firmware volume (setup, boot manager menu, …).
    FirmwareApplication,
    /// A device path without a partition node (e.g. auto-created removable or DVD entries).
    Device,
    /// A network URI (HTTP boot).
    Network(String),
    /// A device path this implementation cannot interpret.
    Unsupported(String),
}

/// Heuristic classification of an EFI executable by its file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderKind {
    /// `shim*.efi`.
    Shim,
    /// `grub*.efi`.
    Grub,
    /// `systemd-boot*.efi`.
    SystemdBoot,
    /// Any `.efi` below `\EFI\Linux\` (UKI location per the Boot Loader Specification).
    Uki,
    /// The removable-media path `\EFI\BOOT\BOOT*.EFI`.
    RemovableMediaDefault,
    /// None of the above.
    Other,
}

impl LoaderKind {
    /// Classifies a `\`-separated EFI path.
    #[must_use]
    pub fn classify(efi_path: &str) -> Self {
        let comps = efi_components(efi_path);
        let lower: Vec<String> = comps.iter().map(|c| c.to_ascii_lowercase()).collect();
        let name = lower.last().map(String::as_str).unwrap_or_default();
        let dir = lower
            .get(..lower.len().saturating_sub(1))
            .unwrap_or_default();
        if dir == ["efi", "boot"] && name.starts_with("boot") {
            Self::RemovableMediaDefault
        } else if name.starts_with("shim") {
            Self::Shim
        } else if name.starts_with("grub") {
            Self::Grub
        } else if name.starts_with("systemd-boot") {
            Self::SystemdBoot
        } else if dir == ["efi", "linux"] && name.ends_with(".efi") {
            Self::Uki
        } else {
            Self::Other
        }
    }
}

/// Splits an EFI path into its non-empty components.
#[must_use]
pub fn efi_components(efi_path: &str) -> Vec<String> {
    efi_path
        .split('\\')
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A mount of the partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRef {
    pub mount_point: PathBuf,
    /// File system type.
    pub fs_type: String,
    /// Root of the mount within the file system.
    pub root: PathBuf,
    /// Mounted read-only.
    pub read_only: bool,
}

/// Information about a partition found on the running system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionInfo {
    /// Kernel block device name (e.g. `vda1`, `nvme0n1p1`).
    pub block_device: String,
    /// Parent disk name (e.g. `vda`).
    pub disk: Observation<String>,
    /// `major:minor`.
    pub device_number: Observation<String>,
    /// Partition number according to sysfs.
    pub partition_number: Observation<u32>,
    /// Start in 512-byte sectors (sysfs convention).
    pub start_512: Observation<u64>,
    /// Size in 512-byte sectors (sysfs convention).
    pub size_512: Observation<u64>,
    /// The disk's logical block size in bytes.
    pub logical_block_size: Observation<u32>,
    /// Current mounts of this partition.
    pub mounts: Observation<Vec<MountRef>>,
}

/// Consistency of a Hard Drive node's LBA values with the partition table as seen by Linux.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SectorCheck {
    /// Start, size and partition number match, using the disk's logical block size.
    Consistent {
        /// Logical block size used for the comparison.
        logical_block_size: u32,
    },
    /// The node stores 512-byte sector values on a disk whose logical block size is not 512
    /// (e.g. 4Kn). EDK2 matches Hard Drive nodes by partition number and signature only, so
    /// this may still boot, but it violates the UEFI definition (LBA units).
    Encoded512OnLargerBlocks {
        /// The disk's logical block size.
        logical_block_size: u32,
    },
    /// Values do not match.
    Mismatch(String),
    /// Not enough information to compare.
    Unknown(String),
}

/// Partition-level resolution of a Hard Drive node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionResolution {
    /// The node's signature.
    pub signature: PartitionSignature,
    /// The matching partition on this system.
    pub partition: Observation<PartitionInfo>,
    /// Consistency of the node's LBA values with sysfs.
    pub sector_check: SectorCheck,
}

/// A file referenced by a boot entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResolution {
    /// The `\`-separated EFI path.
    pub efi_path: String,
    /// Heuristic classification.
    pub loader: LoaderKind,
    /// Mount point used for the check, if the partition is mounted.
    pub mount_point: Option<PathBuf>,
    /// Existence status.
    pub status: FileStatus,
}

/// Where a shim second stage comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondStageSource {
    /// The first token of the entry's OptionalData (UCS-2 text starting with `\`).
    OptionalData,
    /// No path in OptionalData: shim's compiled-in default loader in shim's directory
    /// (`grub<arch>.efi`, e.g. `grubx64.efi`). Inferred, not read from the binary.
    ShimDefaultLoader,
}

/// A shim chain: shim → second stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainResolution {
    /// How the second stage was determined.
    pub source: SecondStageSource,
    pub second_stage: FileResolution,
}

/// The read-only resolution of one load option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub kind: TargetKind,
    /// Partition resolution (if the device path has a Hard Drive node).
    pub partition: Option<PartitionResolution>,
    /// The first-stage file (if the device path has a File Path).
    pub file: Option<FileResolution>,
    /// The second stage, if the first stage is shim.
    pub chain: Option<ChainResolution>,
}

/// Resolves a load option against the running system. Read-only.
#[must_use]
pub fn resolve(
    option: &LoadOption,
    system: &SystemRoot,
    mounts: &Observation<Vec<MountEntry>>,
) -> Resolution {
    let dp = &option.device_path;
    let first_instance: Vec<&DevicePathNode> = dp
        .nodes
        .iter()
        .take_while(|n| !matches!(n, DevicePathNode::EndInstance))
        .collect();

    let Some(hd) = dp.hard_drive() else {
        let kind = if first_instance
            .iter()
            .any(|n| matches!(n, DevicePathNode::FirmwareFile(_)))
        {
            TargetKind::FirmwareApplication
        } else if let Some(DevicePathNode::Uri(u)) = first_instance
            .iter()
            .find(|n| matches!(n, DevicePathNode::Uri(_)))
        {
            TargetKind::Network(u.clone())
        } else if first_instance.iter().any(|n| {
            matches!(
                n,
                DevicePathNode::Pci { .. }
                    | DevicePathNode::Acpi { .. }
                    | DevicePathNode::Sata { .. }
                    | DevicePathNode::Nvme { .. }
            )
        }) {
            TargetKind::Device
        } else if dp.file_path().is_some() {
            TargetKind::Unsupported("file path without a partition node".into())
        } else {
            TargetKind::Unsupported(format!("device path {dp}"))
        };
        return Resolution {
            kind,
            partition: None,
            file: None,
            chain: None,
        };
    };

    let partition = resolve_partition(hd, system, mounts);
    let mount_point = partition
        .partition
        .present()
        .and_then(|p| p.mounts.present())
        .and_then(|m| {
            m.iter()
                .find(|m| m.root == std::path::Path::new("/"))
                .map(|m| m.mount_point.clone())
        });

    let Some(efi_path) = dp.file_path() else {
        return Resolution {
            kind: TargetKind::Partition,
            partition: Some(partition),
            file: None,
            chain: None,
        };
    };
    let file = check_file(
        &efi_path,
        &partition.partition,
        mount_point.as_ref(),
        system,
    );
    let chain = (file.loader == LoaderKind::Shim).then(|| {
        shim_chain(
            option,
            &efi_path,
            &partition.partition,
            mount_point.as_ref(),
            system,
        )
    });
    Resolution {
        kind: TargetKind::PartitionFile,
        partition: Some(partition),
        file: Some(file),
        chain,
    }
}

fn check_file(
    efi_path: &str,
    partition: &Observation<PartitionInfo>,
    mount_point: Option<&PathBuf>,
    system: &SystemRoot,
) -> FileResolution {
    let status = match (partition, mount_point) {
        (Observation::Present(_), Some(mp)) => system.file_status(mp, &efi_components(efi_path)),
        (Observation::Present(_), None) => FileStatus::Unknown("partition is not mounted".into()),
        (Observation::Inaccessible(a), _) => FileStatus::Inaccessible(a.clone()),
        (other, _) => FileStatus::Unknown(format!("partition {}", other.state())),
    };
    FileResolution {
        efi_path: efi_path.to_owned(),
        loader: LoaderKind::classify(efi_path),
        mount_point: mount_point.cloned(),
        status,
    }
}

fn shim_chain(
    option: &LoadOption,
    shim_path: &str,
    partition: &Observation<PartitionInfo>,
    mount_point: Option<&PathBuf>,
    system: &SystemRoot,
) -> ChainResolution {
    let from_optional_data = match option.optional_data_view() {
        OptionalDataView::Text(t) => t
            .split_whitespace()
            .next()
            .filter(|tok| tok.starts_with('\\'))
            .map(str::to_owned),
        _ => None,
    };
    let (source, second) = match from_optional_data {
        Some(p) => (SecondStageSource::OptionalData, p),
        None => {
            let mut comps = efi_components(shim_path);
            let shim_name = comps.pop().unwrap_or_default();
            // shim<arch>.efi -> grub<arch>.efi (shim's DEFAULT_LOADER, relative to its directory).
            let suffix = shim_name.get(4..).unwrap_or(".efi").to_owned();
            comps.push(format!("grub{suffix}"));
            (
                SecondStageSource::ShimDefaultLoader,
                format!("\\{}", comps.join("\\")),
            )
        }
    };
    ChainResolution {
        source,
        second_stage: check_file(&second, partition, mount_point, system),
    }
}

fn resolve_partition(
    hd: &HardDriveNode,
    system: &SystemRoot,
    mounts: &Observation<Vec<MountEntry>>,
) -> PartitionResolution {
    let signature = hd.partition_signature();
    let partition = match signature {
        PartitionSignature::Gpt(guid) => lookup_partition(guid, system, mounts),
        PartitionSignature::Mbr(_) => {
            Observation::Unsupported("MBR partition signatures are not resolved".into())
        }
        PartitionSignature::None | PartitionSignature::Other(_) => {
            Observation::Unsupported(format!("partition signature type {:#x}", hd.signature_type))
        }
    };
    let sector_check = match partition.present() {
        Some(p) => check_sectors(hd, p),
        None => SectorCheck::Unknown(format!("partition {}", partition.state())),
    };
    PartitionResolution {
        signature,
        partition,
        sector_check,
    }
}

fn lookup_partition(
    guid: Guid,
    system: &SystemRoot,
    mounts: &Observation<Vec<MountEntry>>,
) -> Observation<PartitionInfo> {
    let link_path = format!("/dev/disk/by-partuuid/{guid}");
    let target = match system.read_link(&link_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Missing only if the by-partuuid directory itself is present and readable.
            return match system.exists("/dev/disk/by-partuuid") {
                Ok(true) => Observation::Missing,
                Ok(false) => Observation::Unknown("/dev/disk/by-partuuid does not exist".into()),
                Err(e) => classify_io(&e, "/dev/disk/by-partuuid"),
            };
        }
        Err(e) => return classify_io(&e, &link_path),
    };
    let Some(name) = target.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Observation::Invalid(format!("{link_path} -> {}", target.display()));
    };
    let base = format!("/sys/class/block/{name}");
    let read = |attr: &str| -> Observation<String> {
        match system.read_to_string(&format!("{base}/{attr}")) {
            Ok(s) => Observation::Present(s.trim().to_owned()),
            Err(e) => classify_io(&e, &format!("{base}/{attr}")),
        }
    };
    let parse_u64 = |o: Observation<String>| {
        o.and_then(|s| {
            s.parse::<u64>().map_or_else(
                |e| Observation::Invalid(e.to_string()),
                Observation::Present,
            )
        })
    };
    let disk: Observation<String> = match system.read_link(&base) {
        Ok(p) => p
            .parent()
            .and_then(|d| d.file_name())
            .map_or(Observation::Invalid(format!("{base} has no parent")), |d| {
                Observation::Present(d.to_string_lossy().into_owned())
            }),
        Err(e) => classify_io(&e, &base),
    };
    let logical_block_size = disk.clone().and_then(|d| {
        let path = format!("/sys/class/block/{d}/queue/logical_block_size");
        match system.read_to_string(&path) {
            Ok(s) => s.trim().parse::<u32>().map_or_else(
                |e| Observation::Invalid(e.to_string()),
                Observation::Present,
            ),
            Err(e) => classify_io(&e, &path),
        }
    });
    let device_number = read("dev");
    let part_mounts = match (&device_number, mounts) {
        (Observation::Present(dev), Observation::Present(m)) => Observation::Present(
            m.iter()
                .filter(|e| &e.device == dev)
                .map(|e| MountRef {
                    mount_point: e.mount_point.clone(),
                    fs_type: e.fs_type.clone(),
                    root: e.root.clone(),
                    read_only: e.is_read_only(),
                })
                .collect(),
        ),
        (Observation::Present(_), other) => other.clone().map(|_| Vec::new()),
        (other, _) => other.clone().map(|_| Vec::new()),
    };
    Observation::Present(PartitionInfo {
        block_device: name,
        disk,
        partition_number: read("partition").and_then(|s| {
            s.parse::<u32>().map_or_else(
                |e| Observation::Invalid(e.to_string()),
                Observation::Present,
            )
        }),
        start_512: parse_u64(read("start")),
        size_512: parse_u64(read("size")),
        logical_block_size,
        device_number,
        mounts: part_mounts,
    })
}

/// Compares a Hard Drive node with sysfs values (sysfs `start`/`size` are 512-byte sectors).
#[must_use]
pub fn check_sectors(hd: &HardDriveNode, p: &PartitionInfo) -> SectorCheck {
    let (Some(&start), Some(&size), Some(&lbs)) = (
        p.start_512.present(),
        p.size_512.present(),
        p.logical_block_size.present(),
    ) else {
        return SectorCheck::Unknown("sysfs start/size/logical_block_size unavailable".into());
    };
    if lbs == 0 || lbs % 512 != 0 {
        return SectorCheck::Unknown(format!("unexpected logical block size {lbs}"));
    }
    let factor = u64::from(lbs / 512);
    let (Some(exp_start), Some(exp_size)) = (start.checked_div(factor), size.checked_div(factor))
    else {
        return SectorCheck::Unknown("invalid block size factor".into());
    };
    let number_ok = p
        .partition_number
        .present()
        .is_none_or(|n| *n == hd.partition_number);
    if hd.partition_start == exp_start && hd.partition_size == exp_size && number_ok {
        SectorCheck::Consistent {
            logical_block_size: lbs,
        }
    } else if lbs != 512 && hd.partition_start == start && hd.partition_size == size {
        SectorCheck::Encoded512OnLargerBlocks {
            logical_block_size: lbs,
        }
    } else {
        SectorCheck::Mismatch(format!(
            "node start={:#x} size={:#x} number={}; expected start={exp_start:#x} size={exp_size:#x} (block size {lbs}){}",
            hd.partition_start,
            hd.partition_size,
            hd.partition_number,
            if number_ok {
                String::new()
            } else {
                format!(
                    ", sysfs partition number {:?}",
                    p.partition_number.present()
                )
            }
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_loaders() {
        assert_eq!(
            LoaderKind::classify("\\EFI\\fedora\\shimx64.efi"),
            LoaderKind::Shim
        );
        assert_eq!(
            LoaderKind::classify("\\EFI\\fedora\\grubx64.efi"),
            LoaderKind::Grub
        );
        assert_eq!(
            LoaderKind::classify("\\EFI\\Linux\\abc-7.3.6.efi"),
            LoaderKind::Uki
        );
        assert_eq!(
            LoaderKind::classify("\\EFI\\BOOT\\BOOTX64.EFI"),
            LoaderKind::RemovableMediaDefault
        );
        assert_eq!(
            LoaderKind::classify("\\EFI\\systemd\\systemd-bootx64.efi"),
            LoaderKind::SystemdBoot
        );
        assert_eq!(
            LoaderKind::classify("\\EFI\\Microsoft\\Boot\\bootmgfw.efi"),
            LoaderKind::Other
        );
    }

    fn part(start: u64, size: u64, lbs: u32) -> PartitionInfo {
        PartitionInfo {
            block_device: "sda1".into(),
            disk: Observation::Present("sda".into()),
            device_number: Observation::Present("8:1".into()),
            partition_number: Observation::Present(1),
            start_512: Observation::Present(start),
            size_512: Observation::Present(size),
            logical_block_size: Observation::Present(lbs),
            mounts: Observation::Present(vec![]),
        }
    }

    fn hd(start: u64, size: u64) -> HardDriveNode {
        HardDriveNode {
            partition_number: 1,
            partition_start: start,
            partition_size: size,
            signature: [0; 16],
            mbr_type: 2,
            signature_type: 2,
        }
    }

    #[test]
    fn sector_check_512_disk() {
        assert_eq!(
            check_sectors(&hd(2048, 1_228_800), &part(2048, 1_228_800, 512)),
            SectorCheck::Consistent {
                logical_block_size: 512
            }
        );
    }

    #[test]
    fn sector_check_4kn_disk_correct_and_misencoded() {
        // sysfs: start 2048*8 = 16384 sectors of 512 bytes = LBA 2048 on a 4096-byte disk.
        let p = part(16_384, 9_830_400, 4096);
        assert_eq!(
            check_sectors(&hd(2048, 1_228_800), &p),
            SectorCheck::Consistent {
                logical_block_size: 4096
            }
        );
        assert_eq!(
            check_sectors(&hd(16_384, 9_830_400), &p),
            SectorCheck::Encoded512OnLargerBlocks {
                logical_block_size: 4096
            }
        );
        assert!(matches!(
            check_sectors(&hd(1, 1), &p),
            SectorCheck::Mismatch(_)
        ));
    }

    #[test]
    fn sector_check_unknown_without_sysfs_data() {
        let mut p = part(1, 1, 512);
        p.logical_block_size = Observation::Missing;
        assert!(matches!(
            check_sectors(&hd(1, 1), &p),
            SectorCheck::Unknown(_)
        ));
    }
}
