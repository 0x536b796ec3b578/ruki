//! Shared fixture builders for integration tests. Everything is created inside temporary
//! directories; the host's firmware and file systems are never touched.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use rukibootmgr::devpath::{DevicePath, DevicePathNode, HardDriveNode};
use rukibootmgr::guid::Guid;
use rukibootmgr::loadopt::{LoadOption, LoadOptionAttributes};
use rukibootmgr::ucs2;

pub const ESP_UUID: &str = "11111111-2222-3333-4444-555555555555";
pub const DISK4K_UUID: &str = "66666666-7777-8888-9999-aaaaaaaaaaaa";
pub const UNKNOWN_UUID: &str = "deadbeef-0000-0000-0000-000000000000";
pub const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Writes an efivarfs-format file: 4-byte LE attributes + data.
pub fn write_var(dir: &Path, name: &str, guid: &str, attrs: u32, data: &[u8]) {
    let mut bytes = attrs.to_le_bytes().to_vec();
    bytes.extend_from_slice(data);
    fs::write(dir.join(format!("{name}-{guid}")), bytes).unwrap();
}

pub fn hd(uuid: &str, number: u32, start: u64, size: u64) -> DevicePathNode {
    DevicePathNode::HardDrive(HardDriveNode {
        partition_number: number,
        partition_start: start,
        partition_size: size,
        signature: *uuid.parse::<Guid>().unwrap().as_bytes(),
        mbr_type: 2,
        signature_type: 2,
    })
}

pub fn option(description: &str, nodes: Vec<DevicePathNode>, optional_data: Vec<u8>) -> LoadOption {
    LoadOption {
        attributes: LoadOptionAttributes(LoadOptionAttributes::ACTIVE),
        description: description.into(),
        device_path: DevicePath {
            nodes,
            end_data: vec![],
            trailing: vec![],
        },
        optional_data,
    }
}

pub fn text(s: &str) -> Vec<u8> {
    ucs2::encode_nul_terminated(s).unwrap()
}

/// Builds a fixture system tree:
/// - `vda` (512-byte sectors), `vda1` = ESP mounted at `/boot/efi` (252:1);
/// - `sdb` (4096-byte sectors), `sdb1` not mounted (8:17);
/// - ESP contents: `EFI/fedora/{shimx64.efi,grubx64.efi}`, `EFI/BOOT/BOOTX64.EFI`, empty `EFI/Linux`.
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
    w(
        "sys/devices/virtual/block/sdb/queue/logical_block_size",
        "4096\n",
    );
    w("sys/devices/virtual/block/sdb/sdb1/dev", "8:17\n");
    w("sys/devices/virtual/block/sdb/sdb1/partition", "1\n");
    w("sys/devices/virtual/block/sdb/sdb1/start", "16384\n");
    w("sys/devices/virtual/block/sdb/sdb1/size", "9830400\n");
    l("../../devices/virtual/block/sdb", "sys/class/block/sdb");
    l(
        "../../devices/virtual/block/sdb/sdb1",
        "sys/class/block/sdb1",
    );
    l("../../vda1", &format!("dev/disk/by-partuuid/{ESP_UUID}"));
    l("../../sdb1", &format!("dev/disk/by-partuuid/{DISK4K_UUID}"));
    w(
        "proc/self/mountinfo",
        "22 1 252:3 /root / rw,relatime - btrfs /dev/mapper/root rw\n\
         61 22 252:1 / /boot/efi rw,relatime - vfat /dev/vda1 rw,fmask=0077,dmask=0077\n\
         25 21 0:24 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime - efivarfs efivarfs rw\n",
    );
    w("boot/efi/EFI/fedora/shimx64.efi", "shim");
    w("boot/efi/EFI/fedora/grubx64.efi", "grub");
    w("boot/efi/EFI/BOOT/BOOTX64.EFI", "fallback");
    fs::create_dir_all(root.join("boot/efi/EFI/Linux")).unwrap();
}

/// Removes all permissions from `path`. Returns `false` if the current process can still list
/// it afterwards (e.g. running as root), in which case permission tests must be skipped.
pub fn make_unreadable(path: &Path) -> bool {
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    fs::read_dir(path).is_err()
}

pub fn restore_permissions(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}
