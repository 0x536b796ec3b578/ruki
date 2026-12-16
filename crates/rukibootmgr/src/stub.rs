//! systemd-stub and boot-loader identity variables (vendor GUID
//! `4a67b082-0a4c-41cf-b6c7-440b29bb8c4f`).
//!
//! `StubInfo` proves only that systemd-stub ran; `StubImageIdentifier` is the path the stub was
//! loaded from, as the firmware formats it. All of these are volatile and writable by root: they
//! are reliability signals, not attestation.

use crate::decode::DecodeErrorKind;
use crate::guid::{Guid, LOADER_INFO};
use crate::observation::Observation;
use crate::ucs2;
use crate::vars::{VarId, VarReader};

/// Decoded boot-loader / systemd-stub identity variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootIdentity {
    /// `StubInfo`, e.g. `systemd-stub 262.2-1.fc45`.
    pub stub_info: Observation<String>,
    /// `StubImageIdentifier` (firmware-formatted path text).
    pub stub_image_identifier: Observation<String>,
    pub stub_device_part_uuid: Observation<Guid>,
    /// `StubDeviceURL` (network boot).
    pub stub_device_url: Observation<String>,
    /// `StubFeatures` bit mask.
    pub stub_features: Observation<u64>,
    /// `StubProfile` (decimal text).
    pub stub_profile: Observation<String>,
    /// `StubPcrKernelImage` (decimal text).
    pub stub_pcr_kernel_image: Observation<String>,
    /// `StubPcrKernelParameters` (decimal text).
    pub stub_pcr_kernel_parameters: Observation<String>,
    /// `LoaderInfo`, e.g. `GRUB 2.12`.
    pub loader_info: Observation<String>,
    pub loader_image_identifier: Observation<String>,
    pub loader_device_part_uuid: Observation<Guid>,
    pub loader_firmware_info: Observation<String>,
    pub loader_firmware_type: Observation<String>,
}

impl BootIdentity {
    /// Reads the identity variables. Read-only.
    #[must_use]
    pub fn read(vars: &dyn VarReader) -> Self {
        Self {
            stub_info: read_text(vars, "StubInfo"),
            stub_image_identifier: read_text(vars, "StubImageIdentifier"),
            stub_device_part_uuid: read_guid_text(vars, "StubDevicePartUUID"),
            stub_device_url: read_text(vars, "StubDeviceURL"),
            stub_features: read_u64(vars, "StubFeatures"),
            stub_profile: read_text(vars, "StubProfile"),
            stub_pcr_kernel_image: read_text(vars, "StubPcrKernelImage"),
            stub_pcr_kernel_parameters: read_text(vars, "StubPcrKernelParameters"),
            loader_info: read_text(vars, "LoaderInfo"),
            loader_image_identifier: read_text(vars, "LoaderImageIdentifier"),
            loader_device_part_uuid: read_guid_text(vars, "LoaderDevicePartUUID"),
            loader_firmware_info: read_text(vars, "LoaderFirmwareInfo"),
            loader_firmware_type: read_text(vars, "LoaderFirmwareType"),
        }
    }
}

fn read_raw(vars: &dyn VarReader, name: &str) -> Observation<Vec<u8>> {
    match VarId::new(name, LOADER_INFO) {
        Ok(id) => vars.read(&id).map(|r| r.data),
        Err(e) => Observation::Unknown(e.to_string()),
    }
}

fn read_text(vars: &dyn VarReader, name: &str) -> Observation<String> {
    read_raw(vars, name).and_then(|data| match ucs2::decode_whole(&data) {
        Ok(s) => Observation::Present(s),
        Err(e) if matches!(e.kind, DecodeErrorKind::OddLength { .. }) => {
            Observation::Invalid(format!("{name}: not a UCS-2 string ({e})"))
        }
        Err(e) => Observation::Invalid(format!("{name}: {e}")),
    })
}

fn read_guid_text(vars: &dyn VarReader, name: &str) -> Observation<Guid> {
    read_text(vars, name).and_then(|s| match s.parse::<Guid>() {
        Ok(g) => Observation::Present(g),
        Err(e) => Observation::Invalid(format!("{name}: {e}")),
    })
}

fn read_u64(vars: &dyn VarReader, name: &str) -> Observation<u64> {
    read_raw(vars, name).and_then(|data| match <[u8; 8]>::try_from(data.as_slice()) {
        Ok(b) => Observation::Present(u64::from_le_bytes(b)),
        Err(_) => Observation::Invalid(format!("{name}: expected 8 bytes, found {}", data.len())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vars::MemoryReader;

    fn lid(name: &str) -> VarId {
        VarId::new(name, LOADER_INFO).unwrap()
    }

    #[test]
    fn grub_boot_has_loader_info_but_no_stub_variables() {
        let r = MemoryReader::new()
            .with_var(
                lid("LoaderInfo"),
                6,
                &ucs2::encode_nul_terminated("GRUB 2.12").unwrap(),
            )
            .with_var(
                lid("LoaderDevicePartUUID"),
                6,
                &ucs2::encode_nul_terminated("0FC63DAF-8483-4772-8E79-3D69D8477DE4").unwrap(),
            );
        let id = BootIdentity::read(&r);
        assert_eq!(id.loader_info, Observation::Present("GRUB 2.12".into()));
        assert!(id.stub_info.is_missing());
        assert_eq!(
            id.loader_device_part_uuid
                .present()
                .map(ToString::to_string)
                .as_deref(),
            Some("0fc63daf-8483-4772-8e79-3d69d8477de4")
        );
    }

    #[test]
    fn stub_variables_are_decoded() {
        let r = MemoryReader::new()
            .with_var(
                lid("StubInfo"),
                6,
                &ucs2::encode_nul_terminated("systemd-stub 262").unwrap(),
            )
            .with_var(
                lid("StubImageIdentifier"),
                6,
                &ucs2::encode_nul_terminated("\\EFI\\Linux\\a.efi").unwrap(),
            )
            .with_var(lid("StubFeatures"), 6, &0x1fu64.to_le_bytes());
        let id = BootIdentity::read(&r);
        assert_eq!(
            id.stub_image_identifier,
            Observation::Present("\\EFI\\Linux\\a.efi".into())
        );
        assert_eq!(id.stub_features, Observation::Present(0x1f));
    }

    #[test]
    fn malformed_values_are_invalid() {
        let r = MemoryReader::new()
            .with_var(lid("StubInfo"), 6, b"x")
            .with_var(lid("StubFeatures"), 6, &[1, 2, 3])
            .with_var(
                lid("StubDevicePartUUID"),
                6,
                &ucs2::encode_nul_terminated("nope").unwrap(),
            );
        let id = BootIdentity::read(&r);
        assert_eq!(id.stub_info.state(), "invalid");
        assert_eq!(id.stub_features.state(), "invalid");
        assert_eq!(id.stub_device_part_uuid.state(), "invalid");
    }
}
