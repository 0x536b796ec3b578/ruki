//! `EFI_SIGNATURE_LIST` sequences (UEFI 2.10 §32.4.1) in `db`, `dbx`, `KEK`, `MokListRT` and
//! `MokListXRT`. Every size is checked against the remaining input; a malformed list is an error
//! with its offset.

use crate::guid::Guid;

/// `EFI_CERT_SHA256_GUID` (`c1c41626-504c-4092-aca9-41f936934328`).
pub const CERT_SHA256: Guid = Guid::from_bytes([
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
]);
/// `EFI_CERT_X509_GUID` (`a5c059a1-94e4-4aa7-87b5-ab155c2bf072`).
pub const CERT_X509: Guid = Guid::from_bytes([
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
]);
/// `EFI_CERT_SHA1_GUID` (`826ca512-cf10-4ac9-b187-be01496631bd`).
pub const CERT_SHA1: Guid = Guid::from_bytes([
    0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd,
]);
/// `EFI_CERT_X509_SHA256_GUID` (`3bd2a492-96c0-4079-b420-fcf98ef103ed`).
pub const CERT_X509_SHA256: Guid = Guid::from_bytes([
    0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
]);

/// Size of the fixed list header (GUID + three `UINT32`).
const LIST_HEADER: usize = 28;
/// Size of `SignatureOwner`.
const OWNER: usize = 16;

/// The kind of a signature list, from its `SignatureType` GUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SignatureType {
    /// `EFI_CERT_SHA256`: an image digest.
    Sha256,
    /// `EFI_CERT_SHA1`: an image digest.
    Sha1,
    /// `EFI_CERT_X509`: a DER certificate.
    X509,
    /// `EFI_CERT_X509_SHA256`: a certificate's TBS digest plus revocation time.
    X509Sha256,
    /// Any other type, kept by GUID.
    Other(Guid),
}

impl SignatureType {
    /// Classifies a `SignatureType` GUID.
    #[must_use]
    pub fn from_guid(guid: Guid) -> Self {
        if guid == CERT_SHA256 {
            Self::Sha256
        } else if guid == CERT_SHA1 {
            Self::Sha1
        } else if guid == CERT_X509 {
            Self::X509
        } else if guid == CERT_X509_SHA256 {
            Self::X509Sha256
        } else {
            Self::Other(guid)
        }
    }

    /// A stable snake_case name (`other` for unknown types).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::X509 => "x509",
            Self::X509Sha256 => "x509_sha256",
            Self::Other(_) => "other",
        }
    }
}

/// One `EFI_SIGNATURE_DATA` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEntry {
    /// The list's type.
    pub kind: SignatureType,
    /// `SignatureOwner`.
    pub owner: Guid,
    /// The signature data (a DER certificate for [`SignatureType::X509`]).
    pub data: Vec<u8>,
}

/// Why a signature-list sequence could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed EFI_SIGNATURE_LIST at byte {offset}: {reason}")]
pub struct SigListError {
    /// Byte offset of the offending list.
    pub offset: usize,
    /// What is wrong.
    pub reason: &'static str,
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let chunk: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(chunk)).ok()
}

/// Decodes a complete sequence of signature lists (the data of `db`, `dbx`, `MokListRT`, …).
///
/// An empty input is an empty sequence.
///
/// # Errors
///
/// [`SigListError`] if a list header is truncated, a size is inconsistent (list smaller than
/// its header, signature smaller than its owner GUID, entries not filling the list exactly) or
/// a list extends past the end of the input.
pub fn decode(bytes: &[u8]) -> Result<Vec<SignatureEntry>, SigListError> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let err = |reason| SigListError { offset, reason };
        let header = bytes
            .get(offset..)
            .and_then(|rest| rest.get(..LIST_HEADER))
            .ok_or_else(|| err("truncated list header"))?;
        let guid_bytes: [u8; 16] = header
            .get(..16)
            .and_then(|g| g.try_into().ok())
            .ok_or_else(|| err("truncated type GUID"))?;
        let kind = SignatureType::from_guid(Guid::from_bytes(guid_bytes));
        let list_size = u32_at(header, 16).ok_or_else(|| err("truncated list size"))?;
        let header_size = u32_at(header, 20).ok_or_else(|| err("truncated header size"))?;
        let sig_size = u32_at(header, 24).ok_or_else(|| err("truncated signature size"))?;
        let list_end = offset
            .checked_add(list_size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| err("list extends past the end of the data"))?;
        let first = LIST_HEADER
            .checked_add(header_size)
            .filter(|f| *f <= list_size)
            .ok_or_else(|| err("list smaller than its headers"))?;
        if sig_size < OWNER {
            return Err(err("signature size smaller than the owner GUID"));
        }
        let body_len = list_size
            .checked_sub(first)
            .ok_or_else(|| err("negative body"))?;
        if body_len.checked_rem(sig_size) != Some(0) {
            return Err(err("signatures do not fill the list exactly"));
        }
        let body = bytes
            .get(
                offset
                    .checked_add(first)
                    .ok_or_else(|| err("offset overflow"))?..list_end,
            )
            .ok_or_else(|| err("body out of range"))?;
        for sig in body.chunks_exact(sig_size) {
            let (owner, data) = sig
                .split_at_checked(OWNER)
                .ok_or_else(|| err("short signature"))?;
            let owner: [u8; 16] = owner.try_into().map_err(|_| err("short owner"))?;
            entries.push(SignatureEntry {
                kind,
                owner: Guid::from_bytes(owner),
                data: data.to_vec(),
            });
        }
        offset = list_end;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(kind: Guid, header: &[u8], sigs: &[(&[u8; 16], &[u8])]) -> Vec<u8> {
        let sig_size = 16 + sigs.first().map_or(0, |(_, d)| d.len());
        let size = LIST_HEADER + header.len() + sig_size * sigs.len();
        let mut v = kind.as_bytes().to_vec();
        v.extend_from_slice(&(size as u32).to_le_bytes());
        v.extend_from_slice(&(header.len() as u32).to_le_bytes());
        v.extend_from_slice(&(sig_size as u32).to_le_bytes());
        v.extend_from_slice(header);
        for (owner, data) in sigs {
            v.extend_from_slice(*owner);
            v.extend_from_slice(data);
        }
        v
    }

    #[test]
    fn empty_input_is_an_empty_sequence() {
        assert_eq!(decode(&[]).unwrap(), Vec::new());
    }

    #[test]
    fn decodes_several_lists_of_different_types() {
        let owner = [7u8; 16];
        let mut bytes = list(
            CERT_SHA256,
            &[],
            &[(&owner, &[1u8; 32]), (&owner, &[2u8; 32])],
        );
        bytes.extend(list(CERT_X509, &[], &[(&owner, b"DER-certificate")]));
        bytes.extend(list(
            Guid::from_bytes([9; 16]),
            &[0xaa, 0xbb],
            &[(&owner, &[3u8; 4])],
        ));
        let e = decode(&bytes).unwrap();
        assert_eq!(e.len(), 4);
        assert_eq!(e[0].kind, SignatureType::Sha256);
        assert_eq!(e[1].data, vec![2u8; 32]);
        assert_eq!(e[2].kind, SignatureType::X509);
        assert_eq!(e[2].data, b"DER-certificate");
        assert_eq!(e[3].kind, SignatureType::Other(Guid::from_bytes([9; 16])));
        assert_eq!(e[3].kind.name(), "other");
        assert_eq!(e[0].owner, Guid::from_bytes(owner));
    }

    #[test]
    fn known_guids_have_their_documented_text_form() {
        assert_eq!(
            CERT_SHA256.to_string(),
            "c1c41626-504c-4092-aca9-41f936934328"
        );
        assert_eq!(
            CERT_X509.to_string(),
            "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
        );
        assert_eq!(
            CERT_SHA1.to_string(),
            "826ca512-cf10-4ac9-b187-be01496631bd"
        );
        assert_eq!(
            CERT_X509_SHA256.to_string(),
            "3bd2a492-96c0-4079-b420-fcf98ef103ed"
        );
    }

    #[test]
    fn malformed_lists_are_errors_with_offsets() {
        let owner = [0u8; 16];
        let good = list(CERT_SHA256, &[], &[(&owner, &[1u8; 32])]);
        // Truncated anywhere.
        for cut in 1..good.len() {
            assert!(decode(&good[..cut]).is_err(), "cut at {cut}");
        }
        // Second list malformed: offset points at it.
        let mut two = good.clone();
        two.extend_from_slice(&good[..20]);
        assert_eq!(decode(&two).unwrap_err().offset, good.len());
        // Signature size smaller than the owner GUID.
        let mut bad = good.clone();
        bad[24..28].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            decode(&bad).unwrap_err().reason,
            "signature size smaller than the owner GUID"
        );
        // Signatures not filling the list.
        let mut bad = good.clone();
        bad[24..28].copy_from_slice(&47u32.to_le_bytes());
        assert!(decode(&bad).is_err());
        // Header size larger than the list.
        let mut bad = good;
        bad[20..24].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(
            decode(&bad).unwrap_err().reason,
            "list smaller than its headers"
        );
    }

    #[test]
    fn huge_sizes_never_panic() {
        let mut bytes = CERT_X509.as_bytes().to_vec();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&bytes).is_err());
    }
}
