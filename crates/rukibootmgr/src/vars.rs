//! Read-only access to EFI variables.
//!
//! **Safety boundary:** this module (this crate) exposes no way to create, modify,
//! truncate or delete an EFI variable. [`VarReader`] has read methods only. The efivarfs
//! implementation opens files exclusively with [`File::open`] (`O_RDONLY`).
//!
//! efivarfs file format (Linux `Documentation/filesystems/efivarfs.rst`): file name
//! `<Name>-<guid>`; content = 4-byte little-endian attributes followed by the variable data.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::guid::Guid;
use crate::observation::{AccessError, Observation, classify_io};

/// Default efivarfs mount point.
pub const EFIVARFS_PATH: &str = "/sys/firmware/efi/efivars";

/// Identifier of an EFI variable: name plus vendor GUID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarId {
    name: String,
    guid: Guid,
}

/// Error returned for an invalid variable name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid EFI variable name {0:?}")]
pub struct InvalidVarName(String);

impl VarId {
    /// Creates a variable identifier.
    ///
    /// # Errors
    ///
    /// Rejects empty names and names containing `/` or NUL (they cannot form a single
    /// efivarfs file name).
    pub fn new(name: &str, guid: Guid) -> Result<Self, InvalidVarName> {
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(InvalidVarName(name.to_owned()));
        }
        Ok(Self {
            name: name.to_owned(),
            guid,
        })
    }

    /// The variable name (e.g. `BootOrder`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The vendor GUID.
    #[must_use]
    pub fn guid(&self) -> Guid {
        self.guid
    }

    /// The efivarfs file name `<name>-<guid>`.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}-{}", self.name, self.guid)
    }

    /// Parses an efivarfs file name `<name>-<guid>`.
    #[must_use]
    pub fn from_file_name(file_name: &str) -> Option<Self> {
        // The GUID is always 36 characters, preceded by '-'.
        let split = file_name.len().checked_sub(37)?;
        let name = file_name.get(..split)?;
        let sep = file_name.get(split..split.checked_add(1)?)?;
        let guid = file_name.get(split.checked_add(1)?..)?.parse().ok()?;
        if sep != "-" {
            return None;
        }
        Self::new(name, guid).ok()
    }
}

impl fmt::Display for VarId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.file_name())
    }
}

/// EFI variable attributes (`EFI_VARIABLE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VarAttributes(pub u32);

impl VarAttributes {
    /// `EFI_VARIABLE_NON_VOLATILE`.
    pub const NON_VOLATILE: u32 = 0x01;
    /// `EFI_VARIABLE_BOOTSERVICE_ACCESS`.
    pub const BOOTSERVICE_ACCESS: u32 = 0x02;
    /// `EFI_VARIABLE_RUNTIME_ACCESS`.
    pub const RUNTIME_ACCESS: u32 = 0x04;
}

/// A variable as read from efivarfs: attributes and data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawVar {
    /// Attributes (first 4 bytes of the efivarfs file).
    pub attributes: VarAttributes,
    /// Variable data (the remaining bytes).
    pub data: Vec<u8>,
}

impl RawVar {
    /// Parses the efivarfs file representation.
    ///
    /// # Errors
    ///
    /// Returns a description if the content is shorter than the 4-byte attribute header.
    pub fn from_efivarfs_bytes(bytes: &[u8]) -> Result<Self, String> {
        let (head, data) = bytes.split_first_chunk::<4>().ok_or_else(|| {
            format!(
                "{} bytes is shorter than the 4-byte attribute header",
                bytes.len()
            )
        })?;
        Ok(Self {
            attributes: VarAttributes(u32::from_le_bytes(*head)),
            data: data.to_vec(),
        })
    }
}

/// Result of listing variables.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VarListing {
    /// Parsed variable identifiers.
    pub ids: Vec<VarId>,
    /// Directory entries whose names could not be parsed as `<name>-<guid>`.
    pub unrecognized_names: Vec<String>,
}

/// Read-only access to EFI variables. There are deliberately no write methods.
pub trait VarReader {
    /// Lists all variables.
    fn list(&self) -> Observation<VarListing>;

    /// Reads a variable.
    ///
    /// [`Observation::Missing`] means the store positively reported that the variable does not
    /// exist. Permission problems are [`Observation::Inaccessible`].
    fn read(&self, id: &VarId) -> Observation<RawVar>;

    /// Reports whether the variable is marked immutable (efivarfs `chattr +i`).
    fn immutable(&self, id: &VarId) -> Observation<bool>;
}

/// [`VarReader`] backed by an efivarfs directory.
#[derive(Debug, Clone)]
pub struct EfivarfsReader {
    root: PathBuf,
}

impl Default for EfivarfsReader {
    fn default() -> Self {
        Self::new()
    }
}

impl EfivarfsReader {
    /// Reads the system's efivarfs at [`EFIVARFS_PATH`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_root(EFIVARFS_PATH)
    }

    /// Reads an efivarfs-formatted directory at `root` (for fixtures and tests).
    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The directory this reader uses.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, id: &VarId) -> PathBuf {
        self.root.join(id.file_name())
    }
}

impl VarReader for EfivarfsReader {
    fn list(&self) -> Observation<VarListing> {
        let ctx = self.root.display().to_string();
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(err) => return classify_io(&err, &ctx),
        };
        let mut listing = VarListing::default();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => return Observation::Unknown(format!("{ctx}: {err}")),
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            match VarId::from_file_name(&name) {
                Some(id) => listing.ids.push(id),
                None => listing.unrecognized_names.push(name),
            }
        }
        listing.ids.sort();
        listing.unrecognized_names.sort();
        Observation::Present(listing)
    }

    fn read(&self, id: &VarId) -> Observation<RawVar> {
        let path = self.path(id);
        let ctx = path.display().to_string();
        // Read-only open. This crate never opens an EFI variable with write access.
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => return classify_io(&err, &ctx),
        };
        let mut bytes = Vec::new();
        if let Err(err) = file.read_to_end(&mut bytes) {
            return match err.kind() {
                std::io::ErrorKind::PermissionDenied => {
                    Observation::Inaccessible(AccessError::from_io(&err, &ctx))
                }
                _ => Observation::Unknown(format!("{ctx}: {err}")),
            };
        }
        match RawVar::from_efivarfs_bytes(&bytes) {
            Ok(v) => Observation::Present(v),
            Err(reason) => Observation::Invalid(format!("{ctx}: {reason}")),
        }
    }

    fn immutable(&self, id: &VarId) -> Observation<bool> {
        let path = self.path(id);
        let ctx = path.display().to_string();
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => return classify_io(&err, &ctx),
        };
        // FS_IOC_GETFLAGS through rustix (no unsafe code in this crate).
        match rustix::fs::ioctl_getflags(&file) {
            Ok(flags) => Observation::Present(flags.contains(rustix::fs::IFlags::IMMUTABLE)),
            Err(errno) => {
                let err = std::io::Error::from(errno);
                match err.kind() {
                    std::io::ErrorKind::PermissionDenied => {
                        Observation::Inaccessible(AccessError::from_io(&err, &ctx))
                    }
                    _ => {
                        Observation::Unsupported(format!("{ctx}: inode flags not available: {err}"))
                    }
                }
            }
        }
    }
}

/// An in-memory [`VarReader`] for tests and simulations.
///
/// It is populated once through its builder methods and then only read. It is unrelated to
/// firmware state.
#[derive(Debug, Clone, Default)]
pub struct MemoryReader {
    vars: BTreeMap<VarId, Observation<RawVar>>,
    immutable: BTreeMap<VarId, bool>,
    listing: Option<Observation<VarListing>>,
}

impl MemoryReader {
    /// Creates an empty reader.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a readable variable.
    #[must_use]
    pub fn with_var(mut self, id: VarId, attributes: u32, data: &[u8]) -> Self {
        self.vars.insert(
            id,
            Observation::Present(RawVar {
                attributes: VarAttributes(attributes),
                data: data.to_vec(),
            }),
        );
        self
    }

    /// Adds a variable whose read yields the given non-present observation (e.g. inaccessible).
    #[must_use]
    pub fn with_observation(mut self, id: VarId, obs: Observation<RawVar>) -> Self {
        self.vars.insert(id, obs);
        self
    }

    /// Marks a variable as immutable.
    #[must_use]
    pub fn with_immutable(mut self, id: VarId) -> Self {
        self.immutable.insert(id, true);
        self
    }

    /// Overrides the listing result (e.g. to simulate an unreadable directory).
    #[must_use]
    pub fn with_listing(mut self, listing: Observation<VarListing>) -> Self {
        self.listing = Some(listing);
        self
    }
}

impl VarReader for MemoryReader {
    fn list(&self) -> Observation<VarListing> {
        if let Some(l) = &self.listing {
            return l.clone();
        }
        Observation::Present(VarListing {
            ids: self.vars.keys().cloned().collect(),
            unrecognized_names: vec![],
        })
    }

    fn read(&self, id: &VarId) -> Observation<RawVar> {
        self.vars.get(id).cloned().unwrap_or(Observation::Missing)
    }

    fn immutable(&self, id: &VarId) -> Observation<bool> {
        match self.vars.get(id) {
            Some(Observation::Present(_)) => {
                Observation::Present(self.immutable.get(id).copied().unwrap_or(false))
            }
            Some(other) => other.clone().map(|_| false),
            None => Observation::Missing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guid::EFI_GLOBAL_VARIABLE;

    #[test]
    fn var_id_file_name_round_trip() {
        let id = VarId::new("BootOrder", EFI_GLOBAL_VARIABLE).unwrap();
        assert_eq!(
            id.file_name(),
            "BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        );
        assert_eq!(VarId::from_file_name(&id.file_name()), Some(id));
    }

    #[test]
    fn unparseable_file_names_are_rejected() {
        for n in [
            "BootOrder",
            "x-8be4df61-93ca-11d2-aa0d-00e098032b8",
            "-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "Bootx8be4df61-93ca-11d2-aa0d-00e098032b8c",
        ] {
            assert!(VarId::from_file_name(n).is_none(), "{n}");
        }
    }

    #[test]
    fn invalid_names_are_rejected() {
        assert!(VarId::new("", EFI_GLOBAL_VARIABLE).is_err());
        assert!(VarId::new("a/b", EFI_GLOBAL_VARIABLE).is_err());
    }

    #[test]
    fn raw_var_requires_attribute_header() {
        assert!(RawVar::from_efivarfs_bytes(&[7, 0, 0]).is_err());
        let v = RawVar::from_efivarfs_bytes(&[7, 0, 0, 0, 4, 0]).unwrap();
        assert_eq!(v.attributes, VarAttributes(7));
        assert_eq!(v.data, vec![4, 0]);
    }

    #[test]
    fn memory_reader_reports_missing_and_inaccessible_distinctly() {
        let a = VarId::new("A", EFI_GLOBAL_VARIABLE).unwrap();
        let b = VarId::new("B", EFI_GLOBAL_VARIABLE).unwrap();
        let denied = Observation::Inaccessible(AccessError {
            kind: std::io::ErrorKind::PermissionDenied,
            detail: "B".into(),
        });
        let r = MemoryReader::new().with_observation(b.clone(), denied);
        assert!(r.read(&a).is_missing());
        assert_eq!(r.read(&b).state(), "inaccessible");
        assert_eq!(r.immutable(&b).state(), "inaccessible");
    }
}
