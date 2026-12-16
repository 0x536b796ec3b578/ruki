//! Secure Boot trust state: `db`, `dbx`, `MokListRT`, `MokListXRT`, `MokListTrustedRT`,
//! `SbatLevelRT` and `MokSBStateRT` (present only when shim validation is disabled). Decoding
//! only; policy is the caller's.

use crate::guid::Guid;
use crate::observation::Observation;
use crate::siglist::{self, SignatureEntry};
use crate::vars::{VarId, VarReader};

/// `EFI_IMAGE_SECURITY_DATABASE_GUID` (`d719b2cb-3d3a-4596-a3bc-dad00e67656f`): `db`, `dbx`.
pub const IMAGE_SECURITY_DATABASE: Guid = Guid::from_bytes([
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
]);

/// shim's vendor GUID (`605dab50-e046-4300-abb6-3dd810dd8b23`): `MokListRT`, `SbatLevelRT`, …
pub const SHIM_LOCK: Guid = Guid::from_bytes([
    0x50, 0xab, 0x5d, 0x60, 0x46, 0xe0, 0x00, 0x43, 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23,
]);

/// The decoded trust state. Every field is an [`Observation`], so "absent" and "could not
/// read" stay distinct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustState {
    /// Firmware allow list `db`.
    pub db: Observation<Vec<SignatureEntry>>,
    /// Firmware deny list `dbx`.
    pub dbx: Observation<Vec<SignatureEntry>>,
    /// shim's run-time allow list `MokListRT` (includes shim's built-in vendor certificate).
    pub mok_list: Observation<Vec<SignatureEntry>>,
    /// shim's run-time deny list `MokListXRT`.
    pub mok_list_x: Observation<Vec<SignatureEntry>>,
    /// `MokListTrustedRT` data byte(s).
    pub mok_list_trusted: Observation<Vec<u8>>,
    /// `SbatLevelRT` as text (trailing NULs removed).
    pub sbat_level: Observation<String>,
    /// `MokSBStateRT` data: present only if shim validation is disabled.
    pub mok_sb_state: Observation<Vec<u8>>,
}

impl TrustState {
    /// Reads and decodes the trust variables. Read-only.
    #[must_use]
    pub fn read(vars: &dyn VarReader) -> Self {
        Self {
            db: read_list(vars, "db", IMAGE_SECURITY_DATABASE),
            dbx: read_list(vars, "dbx", IMAGE_SECURITY_DATABASE),
            mok_list: read_list(vars, "MokListRT", SHIM_LOCK),
            mok_list_x: read_list(vars, "MokListXRT", SHIM_LOCK),
            mok_list_trusted: read_data(vars, "MokListTrustedRT", SHIM_LOCK),
            sbat_level: read_data(vars, "SbatLevelRT", SHIM_LOCK).and_then(|d| {
                let text = d.split(|b| *b == 0).next().unwrap_or_default();
                match std::str::from_utf8(text) {
                    Ok(s) => Observation::Present(s.to_owned()),
                    Err(e) => Observation::Invalid(format!("SbatLevelRT is not UTF-8: {e}")),
                }
            }),
            mok_sb_state: read_data(vars, "MokSBStateRT", SHIM_LOCK),
        }
    }
}

fn read_data(vars: &dyn VarReader, name: &str, guid: Guid) -> Observation<Vec<u8>> {
    match VarId::new(name, guid) {
        Ok(id) => vars.read(&id).map(|raw| raw.data),
        Err(e) => Observation::Unknown(e.to_string()),
    }
}

fn read_list(vars: &dyn VarReader, name: &str, guid: Guid) -> Observation<Vec<SignatureEntry>> {
    read_data(vars, name, guid).and_then(|data| match siglist::decode(&data) {
        Ok(entries) => Observation::Present(entries),
        Err(e) => Observation::Invalid(format!("{name}: {e}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siglist::{CERT_X509, SignatureType};
    use crate::vars::MemoryReader;

    fn x509_list(der: &[u8]) -> Vec<u8> {
        let size = 28 + 16 + der.len();
        let mut v = CERT_X509.as_bytes().to_vec();
        v.extend_from_slice(&(size as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&((16 + der.len()) as u32).to_le_bytes());
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(der);
        v
    }

    #[test]
    fn guids_have_their_documented_text_form() {
        assert_eq!(
            IMAGE_SECURITY_DATABASE.to_string(),
            "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
        );
        assert_eq!(
            SHIM_LOCK.to_string(),
            "605dab50-e046-4300-abb6-3dd810dd8b23"
        );
    }

    #[test]
    fn reads_and_decodes_present_variables_and_reports_absent_ones() {
        let id = |n| VarId::new(n, SHIM_LOCK).unwrap();
        let r = MemoryReader::new()
            .with_var(id("MokListRT"), 6, &x509_list(b"cert"))
            .with_var(id("SbatLevelRT"), 6, b"sbat,1,2024040900\nshim,4\n\0")
            .with_var(id("MokListXRT"), 6, &[1, 2, 3]);
        let t = TrustState::read(&r);
        let mok = t.mok_list.present().unwrap();
        assert_eq!(mok.len(), 1);
        assert_eq!(mok[0].kind, SignatureType::X509);
        assert_eq!(mok[0].data, b"cert");
        assert_eq!(
            t.sbat_level.present().unwrap(),
            "sbat,1,2024040900\nshim,4\n"
        );
        assert!(matches!(t.mok_list_x, Observation::Invalid(_)));
        assert!(t.mok_sb_state.is_missing());
        assert!(t.db.is_missing());
    }
}
