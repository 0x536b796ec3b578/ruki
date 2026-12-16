//! The firmware writer (feature `firmware-write`). Not a variable editor: a store is addressed
//! through [`Target`] (`Boot####`, `BootNext`, `BootOrder` under the EFI global GUID), and only
//! the six [`VarOp`]s exist, each with an exact precondition re-read just before the write:
//!
//! | Operation | Variable | Precondition |
//! |---|---|---|
//! | [`VarOp::CreateEntry`] | create `Boot####` | index unused and unreferenced |
//! | [`VarOp::SetNext`] | create `BootNext` | `BootNext` absent; entry has the given bytes |
//! | [`VarOp::ClearNext`] | delete `BootNext` | `BootNext` is the given index |
//! | [`VarOp::PrependOrder`] | replace `BootOrder` | exact list; entry has the given bytes |
//! | [`VarOp::RemoveFromOrder`] | replace `BootOrder` | exact list; another entry remains |
//! | [`VarOp::DeleteEntry`] | delete `Boot####` | exact bytes; unreferenced |
//!
//! Each operation writes once (efivarfs: one `write(2)` of attributes and data, or one
//! `unlink(2)`) and reads the variable back; an unverified write is an error and the observed
//! state is reported for reconciliation. Ownership policy is the caller's.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::devpath::{DevicePathNode, PartitionSignature};
use crate::guid::EFI_GLOBAL_VARIABLE;
use crate::loadopt::{BootIndex, BootOrder, LoadOption, LoadOptionAttributes};
use crate::observation::Observation;
use crate::vars::{
    EFIVARFS_PATH, EfivarfsReader, RawVar, VarAttributes, VarId, VarListing, VarReader,
};

/// The attributes of every variable this module writes: non-volatile, boot-service and runtime
/// access (UEFI 2.10 §3.3, Table 3-1: `Boot####`, `BootOrder`, `BootNext` are `NV, BS, RT`).
pub const BOOT_VAR_ATTRIBUTES: u32 =
    VarAttributes::NON_VOLATILE | VarAttributes::BOOTSERVICE_ACCESS | VarAttributes::RUNTIME_ACCESS;

/// The largest `Boot####` value this module creates.
pub const MAX_ENTRY_BYTES: usize = 2048;

/// The largest `BootOrder` (in entries) this module rewrites.
pub const MAX_ORDER_ENTRIES: usize = 256;

/// Proof that `ruki` authorized firmware writes for the operation at hand.
///
/// The library cannot check the authorization; the type exists so that every call site that can
/// change firmware state is explicit and easy to find.
#[derive(Debug)]
pub struct WritePermit {
    _private: (),
}

impl WritePermit {
    /// Creates a permit. Call this only in `ruki`, for an explicitly requested operation on
    /// resources Ruki owns, as root and under Ruki's system lock.
    #[must_use]
    pub fn granted() -> Self {
        Self { _private: () }
    }
}

/// The variables that can be written. This enum **is** the allow-list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Entry(BootIndex),
    BootNext,
    BootOrder,
}

impl Target {
    /// The variable name (uppercase hex for entries).
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Entry(i) => i.variable_name(),
            Self::BootNext => "BootNext".to_owned(),
            Self::BootOrder => "BootOrder".to_owned(),
        }
    }

    /// The variable identifier, always under the EFI global GUID.
    ///
    /// # Errors
    ///
    /// Never in practice: the names above are valid. The error is propagated, not unwrapped.
    pub fn id(self) -> Result<VarId, StoreError> {
        VarId::new(&self.name(), EFI_GLOBAL_VARIABLE).map_err(|e| StoreError::Io(e.to_string()))
    }
}

/// Why a store refused or failed a mutation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("the EFI variable store is unavailable: {0}")]
    Unavailable(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("the EFI variable store is read-only: {0}")]
    ReadOnly(String),
    #[error("{0} is immutable")]
    Immutable(String),
    #[error("the immutable flag of {0} could not be determined")]
    ImmutableUnknown(String),
    #[error("{0} already exists")]
    AlreadyExists(String),
    #[error("{0} does not exist")]
    NotFound(String),
    #[error("the firmware rejected the value of {0}")]
    Rejected(String),
    #[error("no space left in the EFI variable store ({0})")]
    NoSpace(String),
    #[error("short write to {name}: {written} of {expected} bytes")]
    ShortWrite {
        /// The variable.
        name: String,
        /// Bytes written.
        written: usize,
        /// Bytes given.
        expected: usize,
    },
    #[error("{0}")]
    Io(String),
}

impl StoreError {
    /// A stable snake_case code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "firmware_unavailable",
            Self::PermissionDenied(_) => "firmware_permission_denied",
            Self::ReadOnly(_) => "firmware_read_only",
            Self::Immutable(_) => "variable_immutable",
            Self::ImmutableUnknown(_) => "variable_immutable_unknown",
            Self::AlreadyExists(_) => "variable_exists",
            Self::NotFound(_) => "variable_missing",
            Self::Rejected(_) => "firmware_rejected_value",
            Self::NoSpace(_) => "firmware_no_space",
            Self::ShortWrite { .. } => "firmware_short_write",
            Self::Io(_) => "firmware_io_error",
        }
    }
}

/// A variable store that can create and replace the variables of [`Target`], and delete
/// `BootNext` or a `Boot####` entry (never `BootOrder`). Values are the variable **data**; the attributes are always
/// [`BOOT_VAR_ATTRIBUTES`].
pub trait BootVarStore: VarReader {
    /// Creates the variable. Fails with [`StoreError::AlreadyExists`] if it exists.
    ///
    /// # Errors
    ///
    /// See [`StoreError`]. After any error the state of the variable is unknown.
    fn create(&self, target: Target, data: &[u8]) -> Result<(), StoreError>;

    /// Replaces the value of an existing variable. Fails with [`StoreError::NotFound`] if it
    /// does not exist, and refuses an immutable variable.
    ///
    /// # Errors
    ///
    /// See [`StoreError`]. After any error the state of the variable is unknown.
    fn replace(&self, target: Target, data: &[u8]) -> Result<(), StoreError>;

    /// Deletes `BootNext`.
    ///
    /// # Errors
    ///
    /// See [`StoreError`]. After any error the state of the variable is unknown.
    fn delete_boot_next(&self) -> Result<(), StoreError>;

    /// Deletes `Boot<index>`. Policy (ownership, references) is checked by [`apply`], not here.
    ///
    /// # Errors
    ///
    /// See [`StoreError`]. After any error the state of the variable is unknown.
    fn delete_entry(&self, index: BootIndex) -> Result<(), StoreError>;
}

fn store_error(errno: Errno, name: &str) -> StoreError {
    let detail = format!("{name}: {}", std::io::Error::from(errno));
    match errno {
        Errno::ACCESS | Errno::PERM => StoreError::PermissionDenied(detail),
        Errno::ROFS => StoreError::ReadOnly(detail),
        Errno::EXIST => StoreError::AlreadyExists(name.to_owned()),
        Errno::NOENT => StoreError::NotFound(name.to_owned()),
        Errno::INVAL => StoreError::Rejected(detail),
        Errno::NOSPC => StoreError::NoSpace(detail),
        _ => StoreError::Io(detail),
    }
}

/// [`BootVarStore`] backed by an efivarfs directory.
#[derive(Debug, Clone)]
pub struct EfivarfsStore {
    reader: EfivarfsReader,
}

impl EfivarfsStore {
    /// The system's efivarfs at [`EFIVARFS_PATH`]. **Writes through this store change the
    /// firmware's variables.** Never use it on a development host.
    #[must_use]
    pub fn system() -> Self {
        Self::with_root(EFIVARFS_PATH)
    }

    /// An efivarfs-formatted directory at `root` (fixtures and tests).
    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self {
            reader: EfivarfsReader::with_root(root),
        }
    }

    fn path(&self, id: &VarId) -> PathBuf {
        self.reader.root().join(id.file_name())
    }

    fn check_root(&self) -> Result<(), StoreError> {
        match std::fs::metadata(self.reader.root()) {
            Ok(m) if m.is_dir() => Ok(()),
            Ok(_) => Err(StoreError::Unavailable(format!(
                "{} is not a directory",
                self.reader.root().display()
            ))),
            Err(e) => Err(StoreError::Unavailable(format!(
                "{}: {e}",
                self.reader.root().display()
            ))),
        }
    }

    /// The immutable flag must be positively clear. It is never changed.
    fn check_mutable(&self, id: &VarId) -> Result<(), StoreError> {
        match self.reader.immutable(id) {
            Observation::Present(false) => Ok(()),
            Observation::Present(true) => Err(StoreError::Immutable(id.name().to_owned())),
            Observation::Missing => Err(StoreError::NotFound(id.name().to_owned())),
            Observation::Inaccessible(a) => Err(StoreError::PermissionDenied(a.to_string())),
            _ => Err(StoreError::ImmutableUnknown(id.name().to_owned())),
        }
    }

    /// One `open(2)` with exactly `flags`, then exactly one `write(2)` of attributes + data.
    fn write_once(&self, target: Target, flags: OFlags, data: &[u8]) -> Result<(), StoreError> {
        let id = target.id()?;
        let name = id.name().to_owned();
        let mut buf = Vec::with_capacity(data.len().saturating_add(4));
        buf.extend_from_slice(&BOOT_VAR_ATTRIBUTES.to_le_bytes());
        buf.extend_from_slice(data);
        let fd = rustix::fs::open(
            self.path(&id),
            flags | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map_err(|e| store_error(e, &name))?;
        let written = rustix::io::write(&fd, &buf).map_err(|e| store_error(e, &name))?;
        if written == buf.len() {
            Ok(())
        } else {
            Err(StoreError::ShortWrite {
                name,
                written,
                expected: buf.len(),
            })
        }
    }
}

impl VarReader for EfivarfsStore {
    fn list(&self) -> Observation<VarListing> {
        self.reader.list()
    }
    fn read(&self, id: &VarId) -> Observation<RawVar> {
        self.reader.read(id)
    }
    fn immutable(&self, id: &VarId) -> Observation<bool> {
        self.reader.immutable(id)
    }
}

impl BootVarStore for EfivarfsStore {
    fn create(&self, target: Target, data: &[u8]) -> Result<(), StoreError> {
        self.check_root()?;
        self.write_once(target, OFlags::CREATE | OFlags::EXCL, data)
    }

    fn replace(&self, target: Target, data: &[u8]) -> Result<(), StoreError> {
        self.check_root()?;
        self.check_mutable(&target.id()?)?;
        self.write_once(target, OFlags::empty(), data)
    }

    fn delete_boot_next(&self) -> Result<(), StoreError> {
        self.unlink_var(Target::BootNext)
    }

    fn delete_entry(&self, index: BootIndex) -> Result<(), StoreError> {
        self.unlink_var(Target::Entry(index))
    }
}

impl EfivarfsStore {
    /// The single `unlink(2)` of this module; `BootOrder` is refused.
    fn unlink_var(&self, target: Target) -> Result<(), StoreError> {
        if target == Target::BootOrder {
            return Err(StoreError::Io("BootOrder is never deleted".into()));
        }
        self.check_root()?;
        let id = target.id()?;
        self.check_mutable(&id)?;
        rustix::fs::unlink(self.path(&id)).map_err(|e| store_error(e, id.name()))
    }
}

/// A fault injected into the next mutation of a [`MemoryStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The mutation fails with this error and changes nothing.
    Fail(StoreError),
    /// The mutation is applied, but this error is returned.
    ApplyThenFail(StoreError),
    /// The mutation reports success but changes nothing.
    Ignore,
    /// The mutation reports success but stores these bytes instead (a create or replace), or
    /// leaves the variable in place (a delete).
    Corrupt(Vec<u8>),
}

/// One mutation a [`MemoryStore`] was asked to perform (whatever its result).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    /// [`BootVarStore::create`].
    Create(String, Vec<u8>),
    /// [`BootVarStore::replace`].
    Replace(String, Vec<u8>),
    /// [`BootVarStore::delete_boot_next`].
    DeleteBootNext,
    /// [`BootVarStore::delete_entry`] (the variable name).
    DeleteEntry(String),
}

#[derive(Debug, Default)]
struct MemoryState {
    vars: BTreeMap<VarId, Observation<RawVar>>,
    immutable: BTreeSet<VarId>,
    faults: Vec<Fault>,
    log: Vec<Mutation>,
    unavailable: bool,
}

/// An in-memory [`BootVarStore`] with fault injection, for tests and simulations. It is
/// unrelated to firmware state: passing a test against it proves the logic, not that a real
/// firmware accepts the write.
#[derive(Debug, Default)]
pub struct MemoryStore {
    state: RefCell<MemoryState>,
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A store whose every read is unknown and whose every mutation is
    /// [`StoreError::Unavailable`] (efivarfs not mounted).
    #[must_use]
    pub fn unavailable() -> Self {
        let s = Self::default();
        s.state.borrow_mut().unavailable = true;
        s
    }

    /// Adds a readable variable (any name: fixtures also need foreign variables).
    #[must_use]
    pub fn with_var(self, id: VarId, attributes: u32, data: &[u8]) -> Self {
        self.state.borrow_mut().vars.insert(
            id,
            Observation::Present(RawVar {
                attributes: VarAttributes(attributes),
                data: data.to_vec(),
            }),
        );
        self
    }

    /// Adds a variable whose read yields a non-present observation.
    #[must_use]
    pub fn with_observation(self, id: VarId, obs: Observation<RawVar>) -> Self {
        self.state.borrow_mut().vars.insert(id, obs);
        self
    }

    /// Marks a variable immutable.
    #[must_use]
    pub fn with_immutable(self, id: VarId) -> Self {
        self.state.borrow_mut().immutable.insert(id);
        self
    }

    /// Queues a fault for the next mutation (first queued, first used).
    pub fn inject(&self, fault: Fault) {
        self.state.borrow_mut().faults.push(fault);
    }

    /// Every mutation requested so far, in order.
    #[must_use]
    pub fn mutations(&self) -> Vec<Mutation> {
        self.state.borrow().log.clone()
    }

    /// The current data of a variable, if present.
    #[must_use]
    pub fn data(&self, id: &VarId) -> Option<Vec<u8>> {
        match self.state.borrow().vars.get(id) {
            Some(Observation::Present(v)) => Some(v.data.clone()),
            _ => None,
        }
    }

    fn mutate(
        &self,
        id: &VarId,
        log: Mutation,
        value: Option<&[u8]>,
        must_exist: bool,
    ) -> Result<(), StoreError> {
        let mut st = self.state.borrow_mut();
        st.log.push(log);
        if st.unavailable {
            return Err(StoreError::Unavailable("memory store".into()));
        }
        let exists = st.vars.contains_key(id);
        if must_exist && !exists {
            return Err(StoreError::NotFound(id.name().to_owned()));
        }
        if !must_exist && exists {
            return Err(StoreError::AlreadyExists(id.name().to_owned()));
        }
        if must_exist && st.immutable.contains(id) {
            return Err(StoreError::Immutable(id.name().to_owned()));
        }
        let fault = if st.faults.is_empty() {
            None
        } else {
            Some(st.faults.remove(0))
        };
        let present = |data: &[u8]| {
            Observation::Present(RawVar {
                attributes: VarAttributes(BOOT_VAR_ATTRIBUTES),
                data: data.to_vec(),
            })
        };
        let apply = |st: &mut MemoryState, v: Option<&[u8]>| match v {
            Some(d) => {
                st.vars.insert(id.clone(), present(d));
            }
            None => {
                st.vars.remove(id);
            }
        };
        match fault {
            None => {
                apply(&mut st, value);
                Ok(())
            }
            Some(Fault::Fail(e)) => Err(e),
            Some(Fault::ApplyThenFail(e)) => {
                apply(&mut st, value);
                Err(e)
            }
            Some(Fault::Ignore) => Ok(()),
            Some(Fault::Corrupt(bytes)) => {
                if value.is_some() {
                    apply(&mut st, Some(&bytes));
                }
                Ok(())
            }
        }
    }
}

impl VarReader for MemoryStore {
    fn list(&self) -> Observation<VarListing> {
        let st = self.state.borrow();
        if st.unavailable {
            return Observation::Unknown("the EFI variable store is unavailable".into());
        }
        Observation::Present(VarListing {
            ids: st.vars.keys().cloned().collect(),
            unrecognized_names: vec![],
        })
    }

    fn read(&self, id: &VarId) -> Observation<RawVar> {
        let st = self.state.borrow();
        if st.unavailable {
            return Observation::Unknown("the EFI variable store is unavailable".into());
        }
        st.vars.get(id).cloned().unwrap_or(Observation::Missing)
    }

    fn immutable(&self, id: &VarId) -> Observation<bool> {
        let st = self.state.borrow();
        match st.vars.get(id) {
            Some(Observation::Present(_)) => Observation::Present(st.immutable.contains(id)),
            Some(other) => other.clone().map(|_| false),
            None => Observation::Missing,
        }
    }
}

impl BootVarStore for MemoryStore {
    fn create(&self, target: Target, data: &[u8]) -> Result<(), StoreError> {
        let id = target.id()?;
        let log = Mutation::Create(target.name(), data.to_vec());
        self.mutate(&id, log, Some(data), false)
    }

    fn replace(&self, target: Target, data: &[u8]) -> Result<(), StoreError> {
        let id = target.id()?;
        let log = Mutation::Replace(target.name(), data.to_vec());
        self.mutate(&id, log, Some(data), true)
    }

    fn delete_boot_next(&self) -> Result<(), StoreError> {
        let id = Target::BootNext.id()?;
        self.mutate(&id, Mutation::DeleteBootNext, None, true)
    }

    fn delete_entry(&self, index: BootIndex) -> Result<(), StoreError> {
        let target = Target::Entry(index);
        let id = target.id()?;
        self.mutate(&id, Mutation::DeleteEntry(target.name()), None, true)
    }
}

/// One firmware change. Each variant carries the exact state it expects to find.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarOp {
    /// Create `Boot<index>` with exactly `bytes`.
    CreateEntry {
        /// The entry index.
        index: BootIndex,
        /// The encoded load option (see [`validate_entry`]).
        bytes: Vec<u8>,
    },
    /// Create `BootNext` = `index`. `BootNext` must be absent and `Boot<index>` must have
    /// exactly `entry_bytes`.
    SetNext {
        /// The entry index.
        index: BootIndex,
        /// The bytes the entry must have.
        entry_bytes: Vec<u8>,
    },
    /// Delete `BootNext`, which must be exactly `index`.
    ClearNext {
        /// The value `BootNext` must have.
        index: BootIndex,
    },
    /// Replace `BootOrder` (which must be exactly `expected`) by `index` followed by every
    /// other index of `expected` in its order. `Boot<index>` must have exactly `entry_bytes`.
    PrependOrder {
        /// The index to move or add to the front.
        index: BootIndex,
        /// The bytes the entry must have.
        entry_bytes: Vec<u8>,
        /// The `BootOrder` that must be found.
        expected: BootOrder,
    },
    /// Replace `BootOrder` (which must be exactly `expected` and contain `index`) by `expected`
    /// without `index`, every other index in its order. The result is never empty.
    RemoveFromOrder {
        /// The index to remove.
        index: BootIndex,
        /// The `BootOrder` that must be found.
        expected: BootOrder,
    },
    /// Delete `Boot<index>`, which must have exactly `entry_bytes` and must not be referenced by
    /// `BootOrder` or `BootNext`.
    DeleteEntry {
        /// The entry index.
        index: BootIndex,
        /// The bytes the entry must have.
        entry_bytes: Vec<u8>,
    },
}

impl VarOp {
    /// A short name for diagnostics.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::CreateEntry { .. } => "create_entry",
            Self::SetNext { .. } => "set_boot_next",
            Self::ClearNext { .. } => "clear_boot_next",
            Self::PrependOrder { .. } => "prepend_boot_order",
            Self::RemoveFromOrder { .. } => "remove_from_boot_order",
            Self::DeleteEntry { .. } => "delete_entry",
        }
    }
}

/// A successful [`apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The variable was written and read back.
    Written,
    /// The requested state already held (`PrependOrder` with the index already first): nothing
    /// was written.
    AlreadySatisfied,
}

/// What a re-read found after a store error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The variable is as it was before the attempt.
    NotApplied,
    /// The variable has the intended value although the store reported an error.
    Applied,
    /// Neither, or the variable could not be read.
    Unknown,
}

impl WriteOutcome {
    /// A stable snake_case name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::NotApplied => "not_applied",
            Self::Applied => "applied",
            Self::Unknown => "unknown",
        }
    }
}

/// Why [`apply`] did not succeed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    #[error("invalid operation: {0}")]
    Invalid(String),
    #[error("precondition failed ({code}): {detail}")]
    Precondition {
        /// A stable snake_case code.
        code: &'static str,
        /// What was found.
        detail: String,
    },
    #[error("firmware write failed: {error} (variable afterwards: {})", observed.name())]
    Write {
        /// The store's error.
        error: StoreError,
        /// The state found by re-reading.
        observed: WriteOutcome,
    },
    /// The store reported success, but reading the variable back did not show the intended
    /// value.
    #[error("read-back verification failed: {0}")]
    Verify(String),
}

impl ApplyError {
    /// A stable snake_case code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_firmware_operation",
            Self::Precondition { code, .. } => code,
            Self::Write { error, .. } => error.code(),
            Self::Verify(_) => "firmware_readback_mismatch",
        }
    }

    /// Whether the firmware was certainly not changed by this attempt.
    #[must_use]
    pub fn nothing_written(&self) -> bool {
        matches!(self, Self::Invalid(_) | Self::Precondition { .. })
    }
}

fn pre(code: &'static str, detail: impl Into<String>) -> ApplyError {
    ApplyError::Precondition {
        code,
        detail: detail.into(),
    }
}

/// Checks that `bytes` is a boot entry of the only shape this module creates: an active load
/// option whose device path is exactly one GPT Hard Drive node and one File Path node, with a
/// non-empty description, that re-encodes to the same bytes, at most [`MAX_ENTRY_BYTES`] long.
///
/// This is stricter than the kernel's structural validation.
///
/// # Errors
///
/// A description of the first violation.
pub fn validate_entry(bytes: &[u8]) -> Result<LoadOption, String> {
    if bytes.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "{} bytes exceeds the {MAX_ENTRY_BYTES}-byte limit",
            bytes.len()
        ));
    }
    let opt = LoadOption::decode(bytes).map_err(|e| format!("not a load option: {e}"))?;
    if opt.attributes.0 != LoadOptionAttributes::ACTIVE {
        return Err(format!(
            "attributes {:#x} are not exactly ACTIVE",
            opt.attributes.0
        ));
    }
    if opt.description.is_empty() {
        return Err("empty description".into());
    }
    if !opt.device_path.end_data.is_empty() || !opt.device_path.trailing.is_empty() {
        return Err("data after the device path end node".into());
    }
    match opt.device_path.nodes.as_slice() {
        [DevicePathNode::HardDrive(hd), DevicePathNode::FilePath(p)] => {
            if !matches!(hd.partition_signature(), PartitionSignature::Gpt(g) if !g.is_nil())
                || hd.mbr_type != 0x02
            {
                return Err("the Hard Drive node is not a GPT partition with a GUID".into());
            }
            if hd.partition_number == 0 {
                return Err("the Hard Drive node has partition number 0".into());
            }
            if !p.starts_with('\\') || p.len() < 2 {
                return Err(format!("file path {p:?} is not an absolute EFI path"));
            }
        }
        _ => return Err("the device path is not exactly HD(GPT)/File".into()),
    }
    match opt.encode() {
        Ok(again) if again == bytes => Ok(opt),
        Ok(_) => Err("the entry does not re-encode to the same bytes".into()),
        Err(e) => Err(format!("the entry cannot be re-encoded: {e}")),
    }
}

fn read_target(
    store: &dyn BootVarStore,
    target: Target,
) -> Result<Observation<RawVar>, ApplyError> {
    let id = target
        .id()
        .map_err(|e| ApplyError::Invalid(e.to_string()))?;
    Ok(store.read(&id))
}

/// `Ok(None)` if positively missing; an error for every undetermined state.
fn read_optional(store: &dyn BootVarStore, target: Target) -> Result<Option<RawVar>, ApplyError> {
    match read_target(store, target)? {
        Observation::Present(v) => Ok(Some(v)),
        Observation::Missing => Ok(None),
        other => Err(pre(
            "firmware_state_unknown",
            format!("{} is {}", target.name(), other.state()),
        )),
    }
}

fn require_entry(
    store: &dyn BootVarStore,
    index: BootIndex,
    expected: &[u8],
) -> Result<(), ApplyError> {
    match read_optional(store, Target::Entry(index))? {
        Some(v) if v.data == expected => Ok(()),
        Some(_) => Err(pre(
            "entry_changed",
            format!("Boot{index} does not have the expected bytes"),
        )),
        None => Err(pre("entry_missing", format!("Boot{index} does not exist"))),
    }
}

fn boot_index_value(v: &RawVar, name: &str) -> Result<BootIndex, ApplyError> {
    BootIndex::decode(&v.data).map_err(|e| {
        pre(
            "firmware_state_unknown",
            format!("{name} is malformed: {e}"),
        )
    })
}

/// Classifies the variable after a store error.
fn observe_after(
    store: &dyn BootVarStore,
    target: Target,
    before: Option<&[u8]>,
    intended: Option<&[u8]>,
) -> WriteOutcome {
    let now = match read_target(store, target) {
        Ok(Observation::Present(v)) => Some(v.data),
        Ok(Observation::Missing) => None,
        _ => return WriteOutcome::Unknown,
    };
    if now.as_deref() == intended {
        WriteOutcome::Applied
    } else if now.as_deref() == before {
        WriteOutcome::NotApplied
    } else {
        WriteOutcome::Unknown
    }
}

/// Reads the variable back and requires exactly `intended` (the fixed attributes).
fn verify(
    store: &dyn BootVarStore,
    target: Target,
    intended: Option<&[u8]>,
) -> Result<(), ApplyError> {
    let name = target.name();
    match (read_target(store, target)?, intended) {
        (Observation::Present(v), Some(d)) => {
            if v.data != d {
                Err(ApplyError::Verify(format!(
                    "{name} does not have the written value"
                )))
            } else if v.attributes.0 != BOOT_VAR_ATTRIBUTES {
                Err(ApplyError::Verify(format!(
                    "{name} has attributes {:#x}, expected {BOOT_VAR_ATTRIBUTES:#x}",
                    v.attributes.0
                )))
            } else {
                Ok(())
            }
        }
        (Observation::Missing, None) => Ok(()),
        (Observation::Present(_), None) => Err(ApplyError::Verify(format!("{name} still exists"))),
        (other, _) => Err(ApplyError::Verify(format!(
            "{name} is {} after the write",
            other.state()
        ))),
    }
}

fn finish(
    store: &dyn BootVarStore,
    target: Target,
    result: Result<(), StoreError>,
    before: Option<&[u8]>,
    intended: Option<&[u8]>,
) -> Result<Applied, ApplyError> {
    match result {
        Ok(()) => verify(store, target, intended).map(|()| Applied::Written),
        Err(error) => Err(ApplyError::Write {
            observed: observe_after(store, target, before, intended),
            error,
        }),
    }
}

fn create_entry(
    store: &dyn BootVarStore,
    index: BootIndex,
    bytes: &[u8],
) -> Result<Applied, ApplyError> {
    validate_entry(bytes).map_err(ApplyError::Invalid)?;
    // Any spelling of the index (Linux matches hex case-insensitively) must be absent.
    let listing = match store.list() {
        Observation::Present(l) => l,
        other => {
            return Err(pre(
                "firmware_state_unknown",
                format!("the variable list is {}", other.state()),
            ));
        }
    };
    if listing.ids.iter().any(|id| {
        id.guid() == EFI_GLOBAL_VARIABLE && BootIndex::from_variable_name(id.name()) == Some(index)
    }) {
        return Err(pre("entry_exists", format!("Boot{index} already exists")));
    }
    if read_optional(store, Target::Entry(index))?.is_some() {
        return Err(pre("entry_exists", format!("Boot{index} already exists")));
    }
    if let Some(v) = read_optional(store, Target::BootOrder)? {
        let order = BootOrder::decode(&v.data).map_err(|e| {
            pre(
                "firmware_state_unknown",
                format!("BootOrder is malformed: {e}"),
            )
        })?;
        if order.contains(index) {
            return Err(pre(
                "index_referenced",
                format!("BootOrder already references {index}"),
            ));
        }
    }
    if let Some(v) = read_optional(store, Target::BootNext)?
        && boot_index_value(&v, "BootNext")? == index
    {
        return Err(pre(
            "index_referenced",
            format!("BootNext already references {index}"),
        ));
    }
    let result = store.create(Target::Entry(index), bytes);
    finish(store, Target::Entry(index), result, None, Some(bytes))
}

fn set_next(
    store: &dyn BootVarStore,
    index: BootIndex,
    entry_bytes: &[u8],
) -> Result<Applied, ApplyError> {
    require_entry(store, index, entry_bytes)?;
    if let Some(v) = read_optional(store, Target::BootNext)? {
        let detail = BootIndex::decode(&v.data).map_or_else(
            |_| "BootNext is set (malformed)".to_owned(),
            |i| format!("BootNext is already set to {i}"),
        );
        return Err(pre("boot_next_present", detail));
    }
    let value = index.0.to_le_bytes();
    let result = store.create(Target::BootNext, &value);
    finish(store, Target::BootNext, result, None, Some(&value))
}

fn clear_next(store: &dyn BootVarStore, index: BootIndex) -> Result<Applied, ApplyError> {
    let Some(v) = read_optional(store, Target::BootNext)? else {
        return Err(pre("boot_next_absent", "BootNext is not set"));
    };
    let found = boot_index_value(&v, "BootNext")?;
    if found != index {
        return Err(pre(
            "boot_next_changed",
            format!("BootNext is {found}, not {index}"),
        ));
    }
    let result = store.delete_boot_next();
    finish(store, Target::BootNext, result, Some(&v.data), None)
}

/// Validates an expected `BootOrder` (non-empty, bounded, no duplicates).
fn check_expected_order(expected: &BootOrder) -> Result<(), ApplyError> {
    if expected.0.is_empty() {
        return Err(ApplyError::Invalid(
            "BootOrder is empty and was not changed".into(),
        ));
    }
    if expected.0.len() > MAX_ORDER_ENTRIES {
        return Err(ApplyError::Invalid(format!(
            "BootOrder has more than {MAX_ORDER_ENTRIES} entries"
        )));
    }
    let unique: BTreeSet<BootIndex> = expected.0.iter().copied().collect();
    if unique.len() != expected.0.len() {
        return Err(ApplyError::Invalid(
            "the expected BootOrder contains duplicates".into(),
        ));
    }
    Ok(())
}

/// Requires the live `BootOrder` to be exactly `expected` with the fixed attributes; returns
/// its encoding.
fn require_order(store: &dyn BootVarStore, expected: &BootOrder) -> Result<Vec<u8>, ApplyError> {
    let Some(v) = read_optional(store, Target::BootOrder)? else {
        return Err(pre("boot_order_changed", "BootOrder does not exist"));
    };
    let before = expected.encode();
    if v.data != before {
        return Err(pre(
            "boot_order_changed",
            "BootOrder is not the expected list",
        ));
    }
    if v.attributes.0 != BOOT_VAR_ATTRIBUTES {
        return Err(pre(
            "firmware_state_unknown",
            format!("BootOrder has attributes {:#x}", v.attributes.0),
        ));
    }
    Ok(before)
}

fn prepend_order(
    store: &dyn BootVarStore,
    index: BootIndex,
    entry_bytes: &[u8],
    expected: &BootOrder,
) -> Result<Applied, ApplyError> {
    check_expected_order(expected)?;
    require_entry(store, index, entry_bytes)?;
    let before = require_order(store, expected)?;
    if expected.0.first() == Some(&index) {
        return Ok(Applied::AlreadySatisfied);
    }
    // Non-empty by construction: `index` first, then every other index in its order.
    let new = BootOrder(
        std::iter::once(index)
            .chain(expected.0.iter().copied().filter(|i| *i != index))
            .collect(),
    )
    .encode();
    let result = store.replace(Target::BootOrder, &new);
    finish(store, Target::BootOrder, result, Some(&before), Some(&new))
}

fn remove_from_order(
    store: &dyn BootVarStore,
    index: BootIndex,
    expected: &BootOrder,
) -> Result<Applied, ApplyError> {
    check_expected_order(expected)?;
    if !expected.0.contains(&index) {
        return Err(ApplyError::Invalid(format!(
            "the expected BootOrder does not contain {index}"
        )));
    }
    let rest: Vec<BootIndex> = expected.0.iter().copied().filter(|i| *i != index).collect();
    if rest.is_empty() {
        return Err(ApplyError::Invalid(format!(
            "removing {index} would empty BootOrder (no boot path would remain)"
        )));
    }
    let before = require_order(store, expected)?;
    let new = BootOrder(rest).encode();
    let result = store.replace(Target::BootOrder, &new);
    finish(store, Target::BootOrder, result, Some(&before), Some(&new))
}

fn entry_deletion(
    store: &dyn BootVarStore,
    index: BootIndex,
    entry_bytes: &[u8],
) -> Result<Applied, ApplyError> {
    if entry_bytes.is_empty() {
        return Err(ApplyError::Invalid(
            "an entry is deleted only for exact, known bytes".into(),
        ));
    }
    require_entry(store, index, entry_bytes)?;
    if let Some(v) = read_optional(store, Target::BootOrder)? {
        let order = BootOrder::decode(&v.data).map_err(|e| {
            pre(
                "firmware_state_unknown",
                format!("BootOrder is malformed: {e}"),
            )
        })?;
        if order.contains(index) {
            return Err(pre(
                "index_referenced",
                format!("BootOrder still references {index}"),
            ));
        }
    }
    if let Some(v) = read_optional(store, Target::BootNext)?
        && boot_index_value(&v, "BootNext")? == index
    {
        return Err(pre(
            "index_referenced",
            format!("BootNext references {index}"),
        ));
    }
    let result = store.delete_entry(index);
    finish(store, Target::Entry(index), result, Some(entry_bytes), None)
}

/// Applies one operation: validate, check the precondition, write once, read back.
///
/// # Errors
///
/// See [`ApplyError`]. Only [`ApplyError::Write`] and [`ApplyError::Verify`] can leave the
/// firmware changed; [`ApplyError::nothing_written`] tells them apart.
pub fn apply(
    _permit: &WritePermit,
    store: &dyn BootVarStore,
    op: &VarOp,
) -> Result<Applied, ApplyError> {
    match op {
        VarOp::CreateEntry { index, bytes } => create_entry(store, *index, bytes),
        VarOp::SetNext { index, entry_bytes } => set_next(store, *index, entry_bytes),
        VarOp::ClearNext { index } => clear_next(store, *index),
        VarOp::PrependOrder {
            index,
            entry_bytes,
            expected,
        } => prepend_order(store, *index, entry_bytes, expected),
        VarOp::RemoveFromOrder { index, expected } => remove_from_order(store, *index, expected),
        VarOp::DeleteEntry { index, entry_bytes } => entry_deletion(store, *index, entry_bytes),
    }
}
