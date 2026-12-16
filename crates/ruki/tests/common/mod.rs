//! Fixtures for `ruki` CLI tests. Everything lives in temporary directories or in memory; the
//! host's firmware, efivarfs and file systems are never read by these tests.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use rukibootmgr::devpath::{DevicePath, DevicePathNode, HardDriveNode};
use rukibootmgr::guid::{EFI_GLOBAL_VARIABLE, Guid, LOADER_INFO};
use rukibootmgr::loadopt::{LoadOption, LoadOptionAttributes};
use rukibootmgr::system::SystemRoot;
use rukibootmgr::ucs2;
use rukibootmgr::vars::{MemoryReader, VarId};

pub const ESP_UUID: &str = "11111111-2222-3333-4444-555555555555";
pub const ATTRS: u32 = 7;

pub fn gid(name: &str) -> VarId {
    VarId::new(name, EFI_GLOBAL_VARIABLE).unwrap()
}

pub fn lid(name: &str) -> VarId {
    VarId::new(name, LOADER_INFO).unwrap()
}

pub fn text(s: &str) -> Vec<u8> {
    ucs2::encode_nul_terminated(s).unwrap()
}

pub fn hd() -> DevicePathNode {
    DevicePathNode::HardDrive(HardDriveNode {
        partition_number: 1,
        partition_start: 2048,
        partition_size: 1_228_800,
        signature: *ESP_UUID.parse::<Guid>().unwrap().as_bytes(),
        mbr_type: 2,
        signature_type: 2,
    })
}

pub fn option(description: &str, nodes: Vec<DevicePathNode>, active: bool) -> Vec<u8> {
    LoadOption {
        attributes: LoadOptionAttributes(if active {
            LoadOptionAttributes::ACTIVE
        } else {
            0
        }),
        description: description.into(),
        device_path: DevicePath {
            nodes,
            end_data: vec![],
            trailing: vec![],
        },
        optional_data: vec![],
    }
    .encode()
    .unwrap()
}

pub fn shim_entry() -> Vec<u8> {
    option(
        "Fedora",
        vec![
            hd(),
            DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
        ],
        true,
    )
}

pub fn setup_entry() -> Vec<u8> {
    option(
        "EFI Firmware Setup",
        vec![
            DevicePathNode::FirmwareVolume("7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1".parse().unwrap()),
            DevicePathNode::FirmwareFile("462caa21-7614-4503-836e-8ab6f4662331".parse().unwrap()),
        ],
        true,
    )
}

pub fn order(indices: &[u16]) -> Vec<u8> {
    indices.iter().flat_map(|i| i.to_le_bytes()).collect()
}

/// A fully readable OVMF-like machine booted through shim → GRUB:
/// Boot0001 Fedora (shim, current, first), Boot0000 firmware setup, Secure Boot on.
pub fn healthy_vars() -> MemoryReader {
    MemoryReader::new()
        .with_var(gid("BootOrder"), ATTRS, &order(&[1, 0]))
        .with_var(gid("BootCurrent"), 6, &[1, 0])
        .with_var(gid("Boot0000"), ATTRS, &setup_entry())
        .with_var(gid("Boot0001"), ATTRS, &shim_entry())
        .with_var(gid("SecureBoot"), 6, &[1])
        .with_var(gid("SetupMode"), 6, &[0])
        .with_var(lid("LoaderInfo"), 6, &text("GRUB 2.12"))
        .with_var(
            lid("LoaderDevicePartUUID"),
            6,
            &text(&ESP_UUID.to_uppercase()),
        )
}

/// Fixture system tree: UEFI, efivarfs mounted rw, `vda1` = ESP (vfat) at `/boot/efi`, with
/// `EFI/fedora/{shimx64.efi,grubx64.efi}` and an empty `EFI/Linux`.
pub fn system_tree(root: &Path) {
    let w = |rel: &str, content: &str| {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    };
    let l = |target: &str, rel: &str| {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        symlink(target, p).unwrap();
    };
    w("sys/firmware/efi/fw_platform_size", "64\n");
    w(
        "sys/devices/virtual/block/vda/queue/logical_block_size",
        "512\n",
    );
    w("sys/devices/virtual/block/vda/vda1/dev", "252:1\n");
    w("sys/devices/virtual/block/vda/vda1/partition", "1\n");
    w("sys/devices/virtual/block/vda/vda1/start", "2048\n");
    w("sys/devices/virtual/block/vda/vda1/size", "1228800\n");
    l("../../devices/virtual/block/vda", "sys/class/block/vda");
    l(
        "../../devices/virtual/block/vda/vda1",
        "sys/class/block/vda1",
    );
    l("../../vda1", &format!("dev/disk/by-partuuid/{ESP_UUID}"));
    w(
        "proc/self/mountinfo",
        "22 1 252:3 /root / rw,relatime - btrfs /dev/mapper/root rw\n\
         61 22 252:1 / /boot/efi rw,relatime - vfat /dev/vda1 rw,fmask=0077,dmask=0077\n\
         25 21 0:24 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime - efivarfs efivarfs rw\n",
    );
    w("boot/efi/EFI/fedora/shimx64.efi", "shim");
    w("boot/efi/EFI/fedora/grubx64.efi", "grub");
    fs::create_dir_all(root.join("boot/efi/EFI/Linux")).unwrap();
}

/// A legacy-BIOS tree: no `/sys/firmware/efi`, no efivarfs mount.
pub fn bios_tree(root: &Path) {
    fs::create_dir_all(root.join("sys/firmware")).unwrap();
    fs::create_dir_all(root.join("proc/self")).unwrap();
    fs::write(
        root.join("proc/self/mountinfo"),
        "22 1 252:3 / / rw,relatime - xfs /dev/vda3 rw\n",
    )
    .unwrap();
}

pub fn system(root: &Path) -> SystemRoot {
    SystemRoot::with_root(root)
}

/// Removes all permissions from `path`. Returns `false` if the process can still list it (e.g.
/// running as root), in which case permission tests must be skipped.
pub fn make_unreadable(path: &Path) -> bool {
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    fs::read_dir(path).is_err()
}

pub fn restore_permissions(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}
