//! Detection of the EFI environment: firmware mode, efivarfs mount, Secure Boot variables.

use std::path::{Path, PathBuf};

use crate::guid::EFI_GLOBAL_VARIABLE;
use crate::observation::{Observation, classify_io};
use crate::system::SystemRoot;
use crate::vars::{EFIVARFS_PATH, VarId, VarReader};

/// Whether the running system was booted through UEFI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EfiBoot {
    /// `/sys/firmware/efi` exists: booted in UEFI mode.
    Uefi,
    /// `/sys/firmware/efi` is absent: legacy BIOS boot, or EFI runtime disabled.
    NotUefi,
    /// Could not be determined.
    Unknown(String),
}

/// Mount state of efivarfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EfivarfsMount {
    /// Mounted at `mount_point`.
    Mounted {
        mount_point: PathBuf,
        /// `true` if mounted read-only.
        read_only: bool,
    },
    /// No efivarfs entry in the mount table.
    NotMounted,
    /// The mount table could not be read.
    Unknown(String),
}

/// A firmware boolean variable value (`SecureBoot`, `SetupMode`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareFlag {
    /// Value 1.
    Enabled,
    /// Value 0.
    Disabled,
    /// Any other single-byte value.
    Other(u8),
}

/// Snapshot of the EFI environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareStatus {
    /// UEFI boot mode.
    pub efi_boot: EfiBoot,
    /// `/sys/firmware/efi/fw_platform_size` (32 or 64).
    pub platform_size: Observation<u8>,
    /// efivarfs mount state.
    pub efivarfs: EfivarfsMount,
    /// `SecureBoot` (global GUID): whether Secure Boot is enforced.
    pub secure_boot: Observation<FirmwareFlag>,
    /// `SetupMode` (global GUID): whether the platform is in setup mode (no PK).
    pub setup_mode: Observation<FirmwareFlag>,
    /// `AuditMode` (global GUID), UEFI 2.5+; often absent.
    pub audit_mode: Observation<FirmwareFlag>,
    /// `DeployedMode` (global GUID), UEFI 2.5+; often absent.
    pub deployed_mode: Observation<FirmwareFlag>,
}

impl FirmwareStatus {
    /// Probes the environment. Read-only.
    #[must_use]
    pub fn probe(system: &SystemRoot, vars: &dyn VarReader) -> Self {
        let efi_boot = match system.exists("/sys/firmware/efi") {
            Ok(true) => EfiBoot::Uefi,
            Ok(false) => EfiBoot::NotUefi,
            Err(e) => EfiBoot::Unknown(format!("/sys/firmware/efi: {e}")),
        };
        let platform_size = match system.read_to_string("/sys/firmware/efi/fw_platform_size") {
            Ok(s) => match s.trim().parse::<u8>() {
                Ok(v) => Observation::Present(v),
                Err(e) => Observation::Invalid(format!("fw_platform_size {s:?}: {e}")),
            },
            Err(e) => classify_io(&e, "/sys/firmware/efi/fw_platform_size"),
        };
        let efivarfs = match system.mounts() {
            Ok(mounts) => mounts
                .iter()
                .rev() // the last matching mount is the visible one
                .find(|m| m.fs_type == "efivarfs" && m.mount_point == Path::new(EFIVARFS_PATH))
                .map_or(EfivarfsMount::NotMounted, |m| EfivarfsMount::Mounted {
                    mount_point: m.mount_point.clone(),
                    read_only: m.is_read_only(),
                }),
            Err(e) => EfivarfsMount::Unknown(format!("/proc/self/mountinfo: {e}")),
        };
        Self {
            efi_boot,
            platform_size,
            efivarfs,
            secure_boot: read_flag(vars, "SecureBoot"),
            setup_mode: read_flag(vars, "SetupMode"),
            audit_mode: read_flag(vars, "AuditMode"),
            deployed_mode: read_flag(vars, "DeployedMode"),
        }
    }
}

fn read_flag(vars: &dyn VarReader, name: &str) -> Observation<FirmwareFlag> {
    let Ok(id) = VarId::new(name, EFI_GLOBAL_VARIABLE) else {
        return Observation::Unknown(format!("invalid variable name {name}"));
    };
    vars.read(&id).and_then(|raw| match raw.data.as_slice() {
        [0] => Observation::Present(FirmwareFlag::Disabled),
        [1] => Observation::Present(FirmwareFlag::Enabled),
        [v] => Observation::Present(FirmwareFlag::Other(*v)),
        other => Observation::Invalid(format!("{name}: expected 1 byte, found {}", other.len())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vars::MemoryReader;

    fn gid(name: &str) -> VarId {
        VarId::new(name, EFI_GLOBAL_VARIABLE).unwrap()
    }

    #[test]
    fn flags_are_decoded_and_malformed_values_reported() {
        let r = MemoryReader::new()
            .with_var(gid("SecureBoot"), 6, &[1])
            .with_var(gid("SetupMode"), 6, &[0])
            .with_var(gid("AuditMode"), 6, &[0, 0]);
        assert_eq!(
            read_flag(&r, "SecureBoot"),
            Observation::Present(FirmwareFlag::Enabled)
        );
        assert_eq!(
            read_flag(&r, "SetupMode"),
            Observation::Present(FirmwareFlag::Disabled)
        );
        assert_eq!(read_flag(&r, "AuditMode").state(), "invalid");
        assert!(read_flag(&r, "DeployedMode").is_missing());
    }
}
