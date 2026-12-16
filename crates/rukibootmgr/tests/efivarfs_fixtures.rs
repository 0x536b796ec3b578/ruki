//! `EfivarfsReader` + `BootSnapshot` against efivarfs-format fixture directories.

mod common;

use common::*;
use rukibootmgr::devpath::DevicePathNode;
use rukibootmgr::guid::{EFI_GLOBAL_VARIABLE, LOADER_INFO};
use rukibootmgr::loadopt::{BootIndex, BootOrder, OptionalDataView};
use rukibootmgr::snapshot::BootSnapshot;
use rukibootmgr::stub::BootIdentity;
use rukibootmgr::vars::{EfivarfsReader, VarId, VarReader};
use rukibootmgr::{DecodeErrorKind, Observation};

fn populated_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    write_var(d, "BootOrder", GLOBAL, 7, &[4, 0, 3, 0, 2, 0, 0, 0, 9, 0]);
    write_var(d, "BootCurrent", GLOBAL, 6, &[4, 0]);
    // Firmware application (EDK2 setup): FvVol/FvFile.
    let fw = option(
        "EFI Firmware Setup",
        vec![
            DevicePathNode::FirmwareVolume("7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1".parse().unwrap()),
            DevicePathNode::FirmwareFile("462caa21-7614-4503-836e-8ab6f4662331".parse().unwrap()),
        ],
        vec![],
    );
    write_var(d, "Boot0000", GLOBAL, 7, &fw.encode().unwrap());
    // Auto-created SATA DVD entry with EDK2's 16-byte GUID marker in OptionalData.
    let dvd = option(
        "UEFI QEMU DVD-ROM QM00003 ",
        vec![
            DevicePathNode::Acpi {
                hid: 0x0a03_41d0,
                uid: 0,
            },
            DevicePathNode::Pci {
                function: 2,
                device: 0x1f,
            },
            DevicePathNode::Sata {
                hba_port: 1,
                port_multiplier_port: 0xffff,
                lun: 0,
            },
        ],
        vec![
            0x4e, 0xac, 0x08, 0x81, 0x11, 0x9f, 0x59, 0x4d, 0x85, 0x0e, 0xe2, 0x1a, 0x52, 0x2c,
            0x59, 0xb2,
        ],
    );
    write_var(d, "Boot0002", GLOBAL, 7, &dvd.encode().unwrap());
    // Fedora shim -> GRUB (default loader).
    let fedora = option(
        "Fedora",
        vec![
            hd(ESP_UUID, 1, 0x800, 0x12_c000),
            DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
        ],
        vec![],
    );
    write_var(d, "Boot0004", GLOBAL, 7, &fedora.encode().unwrap());
    // Malformed (truncated) entry; listed but not decodable.
    let mut bad = fedora.encode().unwrap();
    bad.truncate(20);
    write_var(d, "Boot0003", GLOBAL, 7, &bad);
    // Unknown device path node type (BBS 0x05): must be preserved.
    let bbs = option(
        "Legacy",
        vec![DevicePathNode::Unknown {
            node_type: 5,
            sub_type: 1,
            data: vec![1, 2, 3, 4],
        }],
        vec![],
    );
    write_var(d, "Boot0007", GLOBAL, 7, &bbs.encode().unwrap());
    // Non-boot variables and an unparseable file name.
    write_var(d, "SecureBoot", GLOBAL, 6, &[1]);
    write_var(
        d,
        "LoaderInfo",
        &LOADER_INFO.to_string(),
        6,
        &text("GRUB 2.12"),
    );
    std::fs::write(d.join("not-a-variable"), b"x").unwrap();
    dir
}

#[test]
fn snapshot_decodes_all_entries_and_isolates_failures() {
    let dir = populated_dir();
    let reader = EfivarfsReader::with_root(dir.path());
    let s = BootSnapshot::read(&reader);

    assert_eq!(s.boot_current, Observation::Present(BootIndex(4)));
    assert!(s.boot_next.is_missing(), "BootNext absent must be Missing");
    assert_eq!(
        s.boot_order,
        Observation::Present(BootOrder(vec![
            BootIndex(4),
            BootIndex(3),
            BootIndex(2),
            BootIndex(0),
            BootIndex(9)
        ]))
    );
    assert!(s.listing.present().is_some());

    let fedora = s.entries[&BootIndex(4)]
        .load_option
        .clone()
        .unwrap()
        .unwrap();
    assert_eq!(fedora.description, "Fedora");
    assert!(fedora.attributes.is_active());
    assert_eq!(
        fedora.device_path.to_string(),
        format!("HD(1,GPT,{ESP_UUID},0x800,0x12c000)/\\EFI\\fedora\\shimx64.efi")
    );

    let dvd = s.entries[&BootIndex(2)]
        .load_option
        .clone()
        .unwrap()
        .unwrap();
    assert_eq!(
        dvd.device_path.to_string(),
        "PciRoot(0x0)/Pci(0x1f,0x2)/Sata(1,65535,0)"
    );
    assert!(matches!(
        dvd.optional_data_view(),
        OptionalDataView::Guid(_)
    ));

    let fw = s.entries[&BootIndex(0)]
        .load_option
        .clone()
        .unwrap()
        .unwrap();
    assert!(fw.device_path.to_string().starts_with("FvVol(7cb8bdc9"));

    // Malformed entry is reported with a structured error, others still decoded.
    let bad = s.entries[&BootIndex(3)]
        .load_option
        .clone()
        .unwrap()
        .unwrap_err();
    assert!(matches!(bad.kind, DecodeErrorKind::Truncated { .. }));

    // Unknown node preserved byte-exactly.
    let legacy = s.entries[&BootIndex(7)]
        .load_option
        .clone()
        .unwrap()
        .unwrap();
    assert_eq!(
        legacy.device_path.nodes,
        vec![DevicePathNode::Unknown {
            node_type: 5,
            sub_type: 1,
            data: vec![1, 2, 3, 4]
        }]
    );

    // Boot0009 is referenced by BootOrder but does not exist.
    assert_eq!(s.entries_not_in_order(), vec![BootIndex(7)]);
}

#[test]
fn raw_bytes_round_trip_for_every_decodable_entry() {
    let dir = populated_dir();
    let s = BootSnapshot::read(&EfivarfsReader::with_root(dir.path()));
    for e in s.entries.values() {
        if let (Some(Ok(lo)), Some((_, raw))) = (&e.load_option, e.raw.present()) {
            assert_eq!(
                &lo.encode().unwrap(),
                raw,
                "lossless decode of {}",
                e.variable_name
            );
        }
    }
}

#[test]
fn listing_reports_unrecognized_names() {
    let dir = populated_dir();
    let listing = EfivarfsReader::with_root(dir.path()).list();
    let listing = listing.present().unwrap();
    assert_eq!(
        listing.unrecognized_names,
        vec!["not-a-variable".to_owned()]
    );
}

#[test]
fn missing_efivarfs_directory_is_missing_not_error() {
    let dir = tempfile::tempdir().unwrap();
    let reader = EfivarfsReader::with_root(dir.path().join("absent"));
    assert!(reader.list().is_missing());
    let s = BootSnapshot::read(&reader);
    assert!(s.boot_current.is_missing());
    assert!(s.entries.is_empty());
}

#[test]
fn short_variable_file_is_invalid() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(format!("BootNext-{GLOBAL}")), [7, 0]).unwrap();
    let s = BootSnapshot::read(&EfivarfsReader::with_root(dir.path()));
    assert_eq!(s.boot_next.state(), "invalid");
}

#[test]
fn unreadable_variable_is_inaccessible_not_missing() {
    let dir = populated_dir();
    let path = dir.path().join(format!("Boot0004-{GLOBAL}"));
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        eprintln!("skipped: running with privileges that bypass file permissions");
        return;
    }
    let s = BootSnapshot::read(&EfivarfsReader::with_root(dir.path()));
    let e = &s.entries[&BootIndex(4)];
    assert_eq!(e.raw.state(), "inaccessible");
    assert!(e.load_option.is_none());
}

#[test]
fn stub_identity_from_fixture() {
    let dir = populated_dir();
    let id = BootIdentity::read(&EfivarfsReader::with_root(dir.path()));
    assert_eq!(id.loader_info, Observation::Present("GRUB 2.12".into()));
}

#[test]
fn immutability_is_reported_without_failing() {
    let dir = populated_dir();
    let reader = EfivarfsReader::with_root(dir.path());
    let id = VarId::new("SecureBoot", EFI_GLOBAL_VARIABLE).unwrap();
    // A regular fixture file is not immutable; some file systems do not support inode flags.
    match reader.immutable(&id) {
        Observation::Present(flag) => assert!(!flag),
        Observation::Unsupported(_) => {}
        other => panic!("unexpected {other:?}"),
    }
    let absent = VarId::new("Nope", EFI_GLOBAL_VARIABLE).unwrap();
    assert!(reader.immutable(&absent).is_missing());
}
