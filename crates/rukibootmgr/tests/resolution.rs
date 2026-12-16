//! Boot target resolution against a fixture `/sys`, `/proc`, `/dev` and ESP tree.

mod common;

use common::*;
use rukibootmgr::devpath::DevicePathNode;
use rukibootmgr::firmware::{EfiBoot, EfivarfsMount, FirmwareStatus};
use rukibootmgr::resolve::{LoaderKind, SecondStageSource, SectorCheck, TargetKind, resolve};
use rukibootmgr::system::{FileStatus, SystemRoot};
use rukibootmgr::vars::MemoryReader;
use rukibootmgr::{Observation, ucs2};

fn setup() -> (tempfile::TempDir, SystemRoot) {
    let dir = tempfile::tempdir().unwrap();
    system_tree(dir.path());
    let sys = SystemRoot::with_root(dir.path());
    (dir, sys)
}

fn shim_entry(optional_data: Vec<u8>) -> rukibootmgr::loadopt::LoadOption {
    option(
        "Fedora",
        vec![
            hd(ESP_UUID, 1, 2048, 1_228_800),
            DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
        ],
        optional_data,
    )
}

#[test]
fn shim_to_grub_chain_resolves_partition_mount_and_files() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    let r = resolve(&shim_entry(vec![]), &sys, &mounts);

    assert_eq!(r.kind, TargetKind::PartitionFile);
    let part = r.partition.as_ref().unwrap();
    let info = part.partition.present().unwrap();
    assert_eq!(info.block_device, "vda1");
    assert_eq!(info.disk, Observation::Present("vda".into()));
    assert_eq!(info.mounts.present().unwrap()[0].fs_type, "vfat");
    assert_eq!(
        part.sector_check,
        SectorCheck::Consistent {
            logical_block_size: 512
        }
    );

    let file = r.file.as_ref().unwrap();
    assert_eq!(file.loader, LoaderKind::Shim);
    assert_eq!(file.status, FileStatus::Present);

    let chain = r.chain.as_ref().unwrap();
    assert_eq!(chain.source, SecondStageSource::ShimDefaultLoader);
    assert_eq!(chain.second_stage.efi_path, "\\EFI\\fedora\\grubx64.efi");
    assert_eq!(chain.second_stage.loader, LoaderKind::Grub);
    assert_eq!(chain.second_stage.status, FileStatus::Present);
}

#[test]
fn shim_to_uki_chain_reports_missing_uki_when_directory_is_listable() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    let r = resolve(
        &shim_entry(ucs2::encode_nul_terminated("\\EFI\\Linux\\abc-7.3.6.efi").unwrap()),
        &sys,
        &mounts,
    );
    let chain = r.chain.unwrap();
    assert_eq!(chain.source, SecondStageSource::OptionalData);
    assert_eq!(chain.second_stage.loader, LoaderKind::Uki);
    assert_eq!(chain.second_stage.status, FileStatus::Missing);
}

#[test]
fn root_only_esp_is_inaccessible_never_missing() {
    let (d, sys) = setup();
    let efi_dir = d.path().join("boot/efi/EFI");
    if !make_unreadable(&efi_dir) {
        restore_permissions(&efi_dir);
        eprintln!("skipped: running with privileges that bypass file permissions");
        return;
    }
    let mounts = Observation::Present(sys.mounts().unwrap());
    let r = resolve(
        &shim_entry(ucs2::encode_nul_terminated("\\EFI\\Linux\\absent.efi").unwrap()),
        &sys,
        &mounts,
    );
    restore_permissions(&efi_dir);
    assert!(matches!(
        r.file.unwrap().status,
        FileStatus::Inaccessible(_)
    ));
    assert!(matches!(
        r.chain.unwrap().second_stage.status,
        FileStatus::Inaccessible(_)
    ));
}

#[test]
fn case_insensitive_lookup_finds_fat_style_names() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    let entry = option(
        "fallback",
        vec![
            hd(ESP_UUID, 1, 2048, 1_228_800),
            DevicePathNode::FilePath("\\efi\\boot\\bootx64.efi".into()),
        ],
        vec![],
    );
    let file = resolve(&entry, &sys, &mounts).file.unwrap();
    assert_eq!(file.status, FileStatus::Present);
    assert_eq!(file.loader, LoaderKind::RemovableMediaDefault);
}

#[test]
fn unmounted_partition_gives_unknown_file_status() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    // sdb1 (4Kn) exists but is not mounted. LBA values in 4096-byte units.
    let entry = option(
        "4kn",
        vec![
            hd(DISK4K_UUID, 1, 2048, 1_228_800),
            DevicePathNode::FilePath("\\EFI\\x.efi".into()),
        ],
        vec![],
    );
    let r = resolve(&entry, &sys, &mounts);
    assert_eq!(
        r.partition.as_ref().unwrap().sector_check,
        SectorCheck::Consistent {
            logical_block_size: 4096
        }
    );
    assert!(matches!(r.file.unwrap().status, FileStatus::Unknown(_)));
}

#[test]
fn four_kn_disk_with_512_byte_encoded_node_is_flagged() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    // 512-byte-sector values (as blkid/udev report them) used on a 4096-byte-sector disk.
    let entry = option(
        "4kn-bad",
        vec![
            hd(DISK4K_UUID, 1, 16_384, 9_830_400),
            DevicePathNode::FilePath("\\EFI\\x.efi".into()),
        ],
        vec![],
    );
    let r = resolve(&entry, &sys, &mounts);
    assert_eq!(
        r.partition.unwrap().sector_check,
        SectorCheck::Encoded512OnLargerBlocks {
            logical_block_size: 4096
        }
    );
}

#[test]
fn unknown_partuuid_is_missing() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    let entry = option(
        "gone",
        vec![
            hd(UNKNOWN_UUID, 1, 2048, 2048),
            DevicePathNode::FilePath("\\EFI\\x.efi".into()),
        ],
        vec![],
    );
    let r = resolve(&entry, &sys, &mounts);
    assert!(r.partition.unwrap().partition.is_missing());
    assert!(matches!(r.file.unwrap().status, FileStatus::Unknown(_)));
}

#[test]
fn non_partition_targets_are_classified() {
    let (_d, sys) = setup();
    let mounts = Observation::Present(sys.mounts().unwrap());
    let fw = option(
        "setup",
        vec![
            DevicePathNode::FirmwareVolume("7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1".parse().unwrap()),
            DevicePathNode::FirmwareFile("462caa21-7614-4503-836e-8ab6f4662331".parse().unwrap()),
        ],
        vec![],
    );
    assert_eq!(
        resolve(&fw, &sys, &mounts).kind,
        TargetKind::FirmwareApplication
    );
    let dvd = option(
        "dvd",
        vec![
            DevicePathNode::Acpi {
                hid: 0x0a03_41d0,
                uid: 0,
            },
            DevicePathNode::Pci {
                function: 2,
                device: 0x1f,
            },
        ],
        vec![],
    );
    assert_eq!(resolve(&dvd, &sys, &mounts).kind, TargetKind::Device);
    let http = option(
        "http",
        vec![DevicePathNode::Uri(
            "http://example.invalid/boot.efi".into(),
        )],
        vec![],
    );
    assert!(matches!(
        resolve(&http, &sys, &mounts).kind,
        TargetKind::Network(_)
    ));
    let odd = option(
        "odd",
        vec![DevicePathNode::Unknown {
            node_type: 5,
            sub_type: 1,
            data: vec![],
        }],
        vec![],
    );
    assert!(matches!(
        resolve(&odd, &sys, &mounts).kind,
        TargetKind::Unsupported(_)
    ));
}

#[test]
fn firmware_probe_on_fixture_tree() {
    let (_d, sys) = setup();
    let vars = MemoryReader::new();
    let fw = FirmwareStatus::probe(&sys, &vars);
    assert_eq!(fw.efi_boot, EfiBoot::Uefi);
    assert_eq!(fw.platform_size, Observation::Present(64));
    assert!(matches!(
        fw.efivarfs,
        EfivarfsMount::Mounted {
            read_only: false,
            ..
        }
    ));
    assert!(fw.secure_boot.is_missing());
}

#[test]
fn firmware_probe_without_efi() {
    let dir = tempfile::tempdir().unwrap();
    let sys = SystemRoot::with_root(dir.path());
    let fw = FirmwareStatus::probe(&sys, &MemoryReader::new());
    assert_eq!(fw.efi_boot, EfiBoot::NotUefi);
    assert!(fw.platform_size.is_missing());
    assert!(matches!(fw.efivarfs, EfivarfsMount::Unknown(_)));
}

#[test]
fn partition_type_reads_the_udev_database() {
    let dir = tempfile::tempdir().unwrap();
    let udev = dir.path().join("run/udev/data");
    std::fs::create_dir_all(&udev).unwrap();
    std::fs::write(
        udev.join("b253:1"),
        "S:disk/by-partuuid/x\nE:ID_FS_TYPE=vfat\nE:ID_PART_ENTRY_TYPE=c12a7328-f81f-11d2-ba4b-00a0c93ec93b\nE:ID_PART_ENTRY_UUID=8a94ec6d-d42e-4b54-9ba6-b1cc44f5254d\n",
    )
    .unwrap();
    std::fs::write(udev.join("b253:2"), "E:ID_FS_TYPE=ext4\n").unwrap();
    std::fs::write(udev.join("b253:3"), "E:ID_PART_ENTRY_TYPE=nonsense\n").unwrap();
    let s = SystemRoot::with_root(dir.path());
    assert_eq!(
        s.partition_type("253:1")
            .present()
            .map(ToString::to_string)
            .as_deref(),
        Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
    );
    assert_eq!(
        s.partition_uuid("253:1")
            .present()
            .map(ToString::to_string)
            .as_deref(),
        Some("8a94ec6d-d42e-4b54-9ba6-b1cc44f5254d")
    );
    assert_eq!(
        s.udev_property("253:2", "ID_FS_TYPE")
            .present()
            .map(String::as_str),
        Some("ext4")
    );
    assert!(s.partition_type("253:2").is_missing());
    assert!(matches!(s.partition_type("253:3"), Observation::Invalid(_)));
    // No database entry at all: undeterminable, not absent.
    assert!(matches!(s.partition_type("253:9"), Observation::Unknown(_)));
    for bad in ["", "253", ":1", "253:", "../x:1", "253:1/../2"] {
        assert!(
            matches!(s.partition_type(bad), Observation::Invalid(_)),
            "{bad}"
        );
    }
}
