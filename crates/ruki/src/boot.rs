//! The only code in `ruki` that changes EFI variables, and only for entries Ruki owns: creating
//! an entry, staging and unstaging `BootNext`, promotion and rollback in `BootOrder`, and
//! retirement of unreferenced owned entries.
//!
//! Ownership is byte equality between the live `Boot####` and the ledger. A foreign `BootNext`
//! is never overwritten or deleted; staging is deferred while another component may use the
//! next boot. Every write is recorded as an intent first, so a crash leaves state the next
//! locked run reconciles. An undetermined fact refuses.

use std::path::PathBuf;

use rukibldr::place::{self, EspFile};
use rukibldr::{BuildId, KernelRelease};
use rukibootmgr::Observation;
use rukibootmgr::devpath::{DevicePath, DevicePathNode, HardDriveNode};
use rukibootmgr::guid::{EFI_GLOBAL_VARIABLE, Guid};
use rukibootmgr::loadopt::{BootIndex, BootOrder, LoadOption, LoadOptionAttributes};
use rukibootmgr::resolve::{self, SecondStageSource, SectorCheck};
use rukibootmgr::snapshot::BootSnapshot;
use rukibootmgr::system::{FileStatus, SystemRoot};
use rukibootmgr::ucs2;
use rukibootmgr::vars::VarId;
use rukibootmgr::write::{self, ApplyError, BootVarStore, Target, VarOp, WritePermit};

use crate::install::{EspTarget, InstallFailure, LOCK_TIMEOUT};
use crate::json::Json;
use crate::output::{self, Level, Line, sentence, short};
use crate::state::intent::{
    BootNextFact, CreateEntryOutcome, EntryFact, FileFact, Intent, RetireFacts, RetirePlan,
    RetireStep, SetOrderOutcome, StageNextOutcome, plan_retire, reconcile_create_entry,
    reconcile_set_order, reconcile_stage_next,
};
use crate::state::store::pending_intents_locked;
use crate::state::{BootId, BuildRecord, BuildState, EspPath, Ledger, StateError, StateLock};
use crate::{Environment, ExitStatus};

/// The first-stage loader of every Ruki entry: Fedora's shim on the ESP (x86_64).
pub const SHIM_PATH: &str = "\\EFI\\fedora\\shimx64.efi";
/// fwupd's vendor GUID for its `fwupd-*` update-info variables (fwupd 2.1.10).
const FWUPD_GUID: &str = "0abba7dc-e516-4167-bbf5-4d9d1c739416";
/// The description of fwupd's boot entry.
const FWUPD_ENTRY: &str = "Linux Firmware Updater";
/// `EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED` (UEFI 2.10 §8.5.4).
const OS_INDICATIONS_FILE_CAPSULE: u64 = 0x4;
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The fewest digits that name a build on the command line.
pub const MIN_BUILD_PREFIX: usize = 8;

/// The arguments of `ruki boot register|stage|unstage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootArgs {
    /// The build id or the first digits of it (at least [`MIN_BUILD_PREFIX`]).
    pub build: String,
    /// `--esp`: the ESP mount point, if several ESPs exist.
    pub esp: Option<PathBuf>,
}

/// Which command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Register,
    Stage,
    Unstage,
}

impl Verb {
    fn name(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Stage => "stage",
            Self::Unstage => "unstage",
        }
    }
}

/// A completed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BootDone {
    /// `registered`, `already_registered`, `staged`, `already_staged`, `deferred`, `unstaged`,
    /// `not_staged`.
    pub(crate) action: &'static str,
    pub(crate) build: BuildId,
    pub(crate) kver: KernelRelease,
    pub(crate) index: Option<u16>,
    pub(crate) state: BuildState,
    /// Why staging was deferred: `(code, text)`.
    pub(crate) deferral: Option<(&'static str, String)>,
    pub(crate) firmware_changed: bool,
    pub(crate) generation: u64,
    pub(crate) reconciled: Vec<String>,
}

/// The result of a boot command.
#[derive(Debug)]
pub(crate) enum BootResult {
    Done(BootDone),
    Failed(InstallFailure),
}

impl BootResult {
    pub(crate) fn status(&self) -> ExitStatus {
        match self {
            Self::Done(d) if d.deferral.is_some() => ExitStatus::Warnings,
            Self::Done(_) => ExitStatus::Success,
            Self::Failed(f) => f.status,
        }
    }
}

/// What the core functions work with: the lock, the variable store and this boot's id.
pub(crate) struct Ctx<'a> {
    pub(crate) lock: &'a StateLock,
    pub(crate) store: &'a dyn BootVarStore,
    pub(crate) boot_id: Option<BootId>,
}

pub(crate) fn refuse(
    code: &'static str,
    stage: &'static str,
    message: impl Into<String>,
) -> InstallFailure {
    InstallFailure::new(code, stage, message, ExitStatus::Refused)
}

pub(crate) fn st(stage: &'static str) -> impl Fn(StateError) -> InstallFailure {
    move |e| InstallFailure::state(stage, &e)
}

pub(crate) fn idx(i: u16) -> String {
    BootIndex(i).to_string()
}

fn global(name: &str) -> Result<VarId, InstallFailure> {
    VarId::new(name, EFI_GLOBAL_VARIABLE).map_err(|e| {
        InstallFailure::new(
            "internal_error",
            "firmware",
            e.to_string(),
            ExitStatus::Fatal,
        )
    })
}

pub(crate) fn entry_fact(store: &dyn BootVarStore, index: u16) -> EntryFact {
    let Ok(id) = Target::Entry(BootIndex(index)).id() else {
        return EntryFact::Unknown;
    };
    match store.read(&id) {
        Observation::Present(v) => EntryFact::Bytes(v.data),
        Observation::Missing => EntryFact::Absent,
        _ => EntryFact::Unknown,
    }
}

pub(crate) fn boot_next_fact(store: &dyn BootVarStore) -> BootNextFact {
    let Ok(id) = Target::BootNext.id() else {
        return BootNextFact::Unknown;
    };
    match store.read(&id) {
        Observation::Present(v) => {
            BootIndex::decode(&v.data).map_or(BootNextFact::Unknown, |i| BootNextFact::Value(i.0))
        }
        Observation::Missing => BootNextFact::Absent,
        _ => BootNextFact::Unknown,
    }
}

fn apply_failure(stage: &'static str, e: &ApplyError) -> InstallFailure {
    let status = if e.nothing_written() {
        ExitStatus::Refused
    } else {
        ExitStatus::FirmwareFailed
    };
    InstallFailure::new(e.code(), stage, e.to_string(), status)
}

/// Reconciles every pending `create_entry` and `stage_next` intent from observed firmware
/// state. It never writes firmware: it adopts what is provably Ruki's into the ledger and drops
/// the rest. An undetermined fact keeps the intent and refuses.
pub(crate) fn reconcile_firmware(
    lock: &StateLock,
    store: Option<&dyn BootVarStore>,
    boot_id: Option<&BootId>,
) -> Result<Vec<String>, InstallFailure> {
    let stage = "reconcile";
    let mut notes = Vec::new();
    for p in pending_intents_locked(lock).map_err(st(stage))? {
        let (seq, intent) = p.content.map_err(st(stage))?;
        if !matches!(
            intent,
            Intent::CreateEntry { .. } | Intent::StageNext { .. } | Intent::SetOrder { .. }
        ) {
            continue;
        }
        let Some(store) = store else {
            return Err(InstallFailure::new(
                "firmware_unavailable",
                stage,
                format!(
                    "the interrupted operation {seq} ({}) cannot be finished without the EFI variables",
                    intent.kind()
                ),
                ExitStatus::EfiUnavailable,
            ));
        };
        let undetermined = || {
            refuse(
                "reconciliation_undetermined",
                stage,
                format!(
                    "the interrupted operation {seq} was not finished because the firmware state is unknown"
                ),
            )
        };
        match &intent {
            Intent::CreateEntry {
                build,
                index,
                bytes,
            } => match reconcile_create_entry(bytes, &entry_fact(store, *index)) {
                CreateEntryOutcome::AdoptRegistered => {
                    let mut ledger = lock.open_ledger().map_err(st(stage))?;
                    let base = ledger.generation;
                    let adopt = ledger
                        .get(build)
                        .is_some_and(|r| r.state == BuildState::Installed);
                    if adopt {
                        let rec = ledger
                            .transition(build, BuildState::Registered)
                            .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
                        rec.entry = Some(*index);
                        rec.entry_bytes = Some(bytes.clone());
                        lock.commit(base, &mut ledger).map_err(st(stage))?;
                        notes.push(format!(
                            "finished an interrupted operation: Boot{} was already created",
                            idx(*index)
                        ));
                    } else {
                        notes.push(format!(
                            "finished an interrupted operation: Boot{} was already recorded",
                            idx(*index)
                        ));
                    }
                    lock.complete_intent(seq).map_err(st(stage))?;
                }
                CreateEntryOutcome::NotCreated => {
                    lock.complete_intent(seq).map_err(st(stage))?;
                    notes
                        .push("dropped an interrupted operation: no entry was created".to_string());
                }
                CreateEntryOutcome::Foreign => {
                    lock.complete_intent(seq).map_err(st(stage))?;
                    notes.push(format!(
                        "dropped an interrupted operation: Boot{} belongs to another writer and was not changed",
                        idx(*index)
                    ));
                }
                CreateEntryOutcome::Undetermined => return Err(undetermined()),
            },
            Intent::StageNext {
                build,
                index,
                boot_id: staged_in,
            } => {
                let mut ledger = lock.open_ledger().map_err(st(stage))?;
                let ours = match (
                    ledger.get(build).and_then(|r| r.entry_bytes.clone()),
                    entry_fact(store, *index),
                ) {
                    (_, EntryFact::Unknown) => None,
                    (Some(b), EntryFact::Bytes(live)) => Some(b == live),
                    _ => Some(false),
                };
                let outcome =
                    reconcile_stage_next(*index, staged_in, boot_id, boot_next_fact(store), ours);
                match outcome {
                    StageNextOutcome::AdoptStaged => {
                        let base = ledger.generation;
                        if ledger
                            .get(build)
                            .is_some_and(|r| r.state.can_transition_to(BuildState::Staged))
                        {
                            let rec = ledger
                                .transition(build, BuildState::Staged)
                                .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
                            rec.boot_id = Some(staged_in.clone());
                            lock.commit(base, &mut ledger).map_err(st(stage))?;
                        }
                        lock.complete_intent(seq).map_err(st(stage))?;
                        notes.push(format!(
                            "finished an interrupted operation: the trial boot of Boot{} is recorded as staged",
                            idx(*index)
                        ));
                    }
                    StageNextOutcome::StaleOwnBootNext => {
                        lock.complete_intent(seq).map_err(st(stage))?;
                        notes.push(format!(
                            "Boot{} is still set as the next boot from an earlier boot. `sudo ruki boot unstage {}` cancels it",
                            idx(*index),
                            short(build)
                        ));
                    }
                    StageNextOutcome::NotStaged => {
                        lock.complete_intent(seq).map_err(st(stage))?;
                        notes.push(
                            "dropped an interrupted operation: the trial boot was not staged"
                                .to_string(),
                        );
                    }
                    StageNextOutcome::Undetermined => return Err(undetermined()),
                }
            }
            Intent::SetOrder {
                build,
                old,
                new,
                rejects,
            } => {
                let current = boot_order(store).ok();
                match reconcile_set_order(old, new, current.as_deref()) {
                    SetOrderOutcome::AdoptGood => {
                        let mut ledger = lock.open_ledger().map_err(st(stage))?;
                        let base = ledger.generation;
                        if ledger
                            .get(build)
                            .is_some_and(|r| r.state.can_transition_to(BuildState::Good))
                        {
                            make_good(&mut ledger, build, rejects.as_ref())
                                .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
                            lock.commit(base, &mut ledger).map_err(st(stage))?;
                            notes.push(format!(
                                "finished an interrupted operation: build {} is recorded as the default",
                                short(build)
                            ));
                        } else {
                            notes.push("finished an interrupted operation: the boot order was already recorded".to_string());
                        }
                        lock.complete_intent(seq).map_err(st(stage))?;
                    }
                    SetOrderOutcome::RerunConfirm => {
                        lock.complete_intent(seq).map_err(st(stage))?;
                        notes.push(
                            "dropped an interrupted operation: the boot order was not changed"
                                .to_string(),
                        );
                    }
                    SetOrderOutcome::ForeignChange => {
                        lock.complete_intent(seq).map_err(st(stage))?;
                        notes.push("dropped an interrupted operation: another writer changed the boot order".to_string());
                    }
                    SetOrderOutcome::Undetermined => return Err(undetermined()),
                }
            }
            _ => {}
        }
    }
    Ok(notes)
}

/// `BootOrder` as indices. Every state other than a present, well-formed variable is an error.
pub(crate) fn boot_order(store: &dyn BootVarStore) -> Result<Vec<u16>, String> {
    let id = Target::BootOrder
        .id()
        .map_err(|e| format!("BootOrder: {e}"))?;
    match store.read(&id) {
        Observation::Present(v) => BootOrder::decode(&v.data)
            .map(|o| o.0.iter().map(|i| i.0).collect())
            .map_err(|e| format!("BootOrder is malformed: {e}")),
        other => Err(format!("BootOrder is {}", other.state())),
    }
}

/// Records `build` as the good build: any other good build becomes superseded first, except
/// `rejects` (a rollback), which becomes rejected.
fn make_good(
    ledger: &mut Ledger,
    build: &BuildId,
    rejects: Option<&BuildId>,
) -> Result<(), crate::state::LedgerError> {
    let others: Vec<BuildId> = ledger
        .records()
        .filter(|r| r.state == BuildState::Good && r.id != *build)
        .map(|r| r.id)
        .collect();
    for other in others {
        let to = if Some(&other) == rejects {
            BuildState::Rejected
        } else {
            BuildState::Superseded
        };
        ledger.transition(&other, to)?;
    }
    // `ruki enable` re-promotes the build that is already good.
    if ledger
        .get(build)
        .is_some_and(|r| r.state != BuildState::Good)
    {
        ledger.transition(build, BuildState::Good)?;
    }
    Ok(())
}

/// Promotion: moves the build's own entry to the front of `BootOrder`, keeping every
/// other index in its order, and records the build as good (the previous good build becomes
/// superseded, or rejected if it is `rejects`). The caller has already decided that the build
/// may be promoted (a healthy trial for `boot confirm`, an explicit request for `boot rollback`).
///
/// `BootOrder` must be readable and non-empty; it is re-read and compared by the writer
/// immediately before the single write, and read back. If the entry is already first, nothing
/// is written to firmware.
pub(crate) fn promote_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    build: &BuildId,
    action: &'static str,
    rejects: Option<&BuildId>,
) -> Result<BootDone, InstallFailure> {
    let stage = "promote";
    let rec = record(ctx, build, stage)?;
    if rec.state != BuildState::Good && !rec.state.can_transition_to(BuildState::Good) {
        return Err(refuse(
            "invalid_state",
            stage,
            format!(
                "build {} cannot become the default ({})",
                short(build),
                rec.state
            ),
        ));
    }
    let (index, bytes) = owned_entry(ctx, &rec, stage)?;
    check_esp_file(esp, &rec, stage)?;
    let old = boot_order(ctx.store).map_err(|e| refuse("boot_order_unavailable", stage, e))?;
    if old.is_empty() {
        return Err(refuse(
            "boot_order_unavailable",
            stage,
            "BootOrder is empty",
        ));
    }
    let already_first = old.first() == Some(&index);
    let mut seq = None;
    if !already_first {
        let new: Vec<u16> = std::iter::once(index)
            .chain(old.iter().copied().filter(|i| *i != index))
            .collect();
        seq = Some(
            ctx.lock
                .record_intent(&Intent::SetOrder {
                    build: *build,
                    old: old.clone(),
                    new,
                    rejects: rejects.copied(),
                })
                .map_err(st(stage))?,
        );
        prepend_entry(ctx, stage, index, bytes, &old)
            .map_err(|f| reconcile_after_failure(ctx, f))?;
    }
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    make_good(&mut ledger, build, rejects).map_err(|e| refuse(e.code(), stage, e.to_string()))?;
    ledger.clear_failure(&rec.kver);
    ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    if let Some(seq) = seq {
        ctx.lock.complete_intent(seq).map_err(st(stage))?;
    }
    done(ctx, action, build, !already_first, None)
}

/// The single `BootOrder` prepend: moves (or adds) an owned entry to the front; every other index
/// keeps its order. The writer re-reads `old` as an exact precondition.
fn prepend_entry(
    ctx: &Ctx<'_>,
    stage: &'static str,
    index: u16,
    bytes: Vec<u8>,
    old: &[u16],
) -> Result<(), InstallFailure> {
    let op = VarOp::PrependOrder {
        index: BootIndex(index),
        entry_bytes: bytes,
        expected: BootOrder(old.iter().copied().map(BootIndex).collect()),
    };
    write::apply(&WritePermit::granted(), ctx.store, &op)
        .map(|_| ())
        .map_err(|e| apply_failure(stage, &e))
}

/// Puts an owned build's entry at the front of `BootOrder` **without** changing any ledger state
/// (`ruki enable` restoring the rollback target behind the good build). No intent is recorded:
/// an interruption leaves only a position change that the next promotion or enable redoes.
fn reposition_core(
    ctx: &Ctx<'_>,
    build: &BuildId,
    stage: &'static str,
) -> Result<bool, InstallFailure> {
    let rec = record(ctx, build, stage)?;
    let (index, bytes) = owned_entry(ctx, &rec, stage)?;
    let old = boot_order(ctx.store).map_err(|e| refuse("boot_order_unavailable", stage, e))?;
    if old.is_empty() || old.first() == Some(&index) {
        return Ok(false);
    }
    prepend_entry(ctx, stage, index, bytes, &old)?;
    Ok(true)
}

/// After a failed firmware write: make the ledger truthful at once, and report what was done.
fn reconcile_after_failure(ctx: &Ctx<'_>, mut f: InstallFailure) -> InstallFailure {
    match reconcile_firmware(ctx.lock, Some(ctx.store), ctx.boot_id.as_ref()) {
        Ok(notes) => f.reconciled.extend(notes),
        Err(r) => f.reconciled.push(format!(
            "the state after the failure could not be determined: {}",
            r.message
        )),
    }
    f
}

pub(crate) fn record(
    ctx: &Ctx<'_>,
    build: &BuildId,
    stage: &'static str,
) -> Result<BuildRecord, InstallFailure> {
    let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    ledger
        .get(build)
        .cloned()
        .ok_or_else(|| refuse("unknown_build", stage, format!("there is no build {build}")))
}

/// The entry Ruki owns for `rec`: its index, if the live bytes still equal the ledger's.
pub(crate) fn owned_entry(
    ctx: &Ctx<'_>,
    rec: &BuildRecord,
    stage: &'static str,
) -> Result<(u16, Vec<u8>), InstallFailure> {
    let (Some(index), Some(bytes)) = (rec.entry, rec.entry_bytes.clone()) else {
        return Err(refuse(
            "not_registered",
            stage,
            format!(
                "build {} has no boot entry. Run `sudo ruki boot register {}` first",
                short(&rec.id),
                short(&rec.id)
            ),
        ));
    };
    match entry_fact(ctx.store, index) {
        EntryFact::Bytes(live) if live == bytes => Ok((index, bytes)),
        EntryFact::Unknown => Err(refuse(
            "firmware_state_unknown",
            stage,
            format!("Boot{} could not be read", idx(index)),
        )),
        _ => Err(refuse(
            "entry_not_owned",
            stage,
            format!(
                "Boot{} was changed by another program. Ruki does not touch it",
                idx(index)
            ),
        )),
    }
}

/// The installed file must still be exactly the recorded one.
pub(crate) fn check_esp_file(
    esp: &EspTarget,
    rec: &BuildRecord,
    stage: &'static str,
) -> Result<EspPath, InstallFailure> {
    let (Some(path), Some(sha)) = (rec.esp_path.clone(), rec.sha256) else {
        return Err(refuse(
            "not_installed",
            stage,
            format!("build {} has no installed UKI", short(&rec.id)),
        ));
    };
    match place::observe(&esp.mount, esp.device, path.file_name()) {
        EspFile::Present { sha256, .. } if sha256 == sha => Ok(path),
        EspFile::Present { .. } => Err(refuse(
            "installed_file_mismatch",
            stage,
            format!("{path} is not the file Ruki installed"),
        )),
        EspFile::Absent => Err(refuse(
            "installed_file_missing",
            stage,
            format!("{path} is not on the ESP"),
        )),
        EspFile::NotRegular | EspFile::Unknown(_) => Err(refuse(
            "esp_state_unknown",
            stage,
            format!("{path} could not be checked"),
        )),
    }
}

/// The lowest index that is neither an existing variable nor referenced by `BootOrder`,
/// `BootNext` or `BootCurrent`. Every deciding fact must be determined.
fn allocate_index(store: &dyn BootVarStore) -> Result<u16, InstallFailure> {
    let stage = "register";
    let snap = BootSnapshot::read(store);
    let unknown = |what: &str, state: &str| {
        refuse(
            "firmware_state_unknown",
            stage,
            format!("{what} is {state}"),
        )
    };
    if !matches!(snap.listing, Observation::Present(())) {
        return Err(unknown("the variable list", snap.listing.state()));
    }
    if !matches!(
        snap.boot_order,
        Observation::Present(_) | Observation::Missing
    ) {
        return Err(unknown("BootOrder", snap.boot_order.state()));
    }
    for (name, obs) in [
        ("BootNext", &snap.boot_next),
        ("BootCurrent", &snap.boot_current),
    ] {
        if !matches!(obs, Observation::Present(_) | Observation::Missing) {
            return Err(unknown(name, obs.state()));
        }
    }
    (0..=u16::MAX)
        .find(|i| !snap.entries.contains_key(&BootIndex(*i)))
        .ok_or_else(|| refuse("no_free_index", stage, "every Boot#### index is in use"))
}

/// Builds the exact bytes of a Ruki boot entry: an active load option for
/// Fedora's shim on the selected ESP, whose optional data is the NUL-terminated UTF-16 path of
/// the UKI (shim's second stage).
///
/// The Hard Drive node is taken from the running system (partition number, start and size in
/// logical blocks, GPT partition GUID) and the finished entry is resolved again: it must point
/// at the selected ESP device, with consistent sectors, an existing shim and an existing UKI.
pub(crate) fn entry_bytes(
    system: &SystemRoot,
    esp: &EspTarget,
    kver: &KernelRelease,
    build: &BuildId,
    esp_path: &EspPath,
) -> Result<Vec<u8>, InstallFailure> {
    let stage = "register";
    let bad = |msg: String| refuse("entry_not_constructible", stage, msg);
    let partuuid: Guid = esp
        .partuuid
        .as_deref()
        .ok_or_else(|| bad("the ESP's partition GUID is unknown".into()))?
        .parse()
        .map_err(|_| bad("the ESP's partition GUID is malformed".into()))?;
    let optional_data = ucs2::encode_nul_terminated(esp_path.as_str())
        .map_err(|e| bad(format!("UKI path: {e}")))?;
    let option = |number: u32, start: u64, size: u64| LoadOption {
        attributes: LoadOptionAttributes(LoadOptionAttributes::ACTIVE),
        description: format!("Ruki {kver} {build}"),
        device_path: DevicePath {
            nodes: vec![
                DevicePathNode::HardDrive(HardDriveNode {
                    partition_number: number,
                    partition_start: start,
                    partition_size: size,
                    signature: *partuuid.as_bytes(),
                    mbr_type: 0x02,
                    signature_type: 0x02,
                }),
                DevicePathNode::FilePath(SHIM_PATH.to_owned()),
            ],
            end_data: Vec::new(),
            trailing: Vec::new(),
        },
        optional_data: optional_data.clone(),
    };
    let mounts = match system.mounts() {
        Ok(m) => Observation::Present(m),
        Err(e) => return Err(bad(format!("/proc/self/mountinfo: {e}"))),
    };
    let probe = resolve::resolve(&option(1, 0, 0), system, &mounts);
    let part = probe
        .partition
        .as_ref()
        .and_then(|p| p.partition.present())
        .ok_or_else(|| bad(format!("partition {partuuid} could not be resolved")))?;
    let device = format!("{}:{}", esp.device.0, esp.device.1);
    if part.device_number.present() != Some(&device) {
        return Err(bad(format!(
            "partition {partuuid} is not the selected ESP device {device}"
        )));
    }
    let (Some(&number), Some(&start), Some(&size), Some(&lbs)) = (
        part.partition_number.present(),
        part.start_512.present(),
        part.size_512.present(),
        part.logical_block_size.present(),
    ) else {
        return Err(bad("the ESP's partition geometry is not readable".into()));
    };
    // sysfs reports 512-byte sectors; the node stores logical blocks.
    let to_lba = |v: u64| {
        let bytes = v.checked_mul(512)?;
        let lbs = u64::from(lbs);
        (lbs != 0 && bytes.is_multiple_of(lbs)).then(|| bytes.checked_div(lbs))?
    };
    let (Some(start), Some(size)) = (to_lba(start), to_lba(size)) else {
        return Err(bad(format!(
            "the ESP's geometry is not a multiple of its {lbs}-byte logical block size"
        )));
    };
    let opt = option(number, start, size);
    // Second pass: the finished entry must resolve to exactly what is intended.
    let res = resolve::resolve(&opt, system, &mounts);
    let consistent = res
        .partition
        .as_ref()
        .is_some_and(|p| matches!(p.sector_check, SectorCheck::Consistent { .. }));
    if !consistent {
        return Err(bad(
            "the entry's partition node is not consistent with the system".into(),
        ));
    }
    if res.file.as_ref().map(|f| &f.status) != Some(&FileStatus::Present) {
        return Err(bad(format!("{SHIM_PATH} was not found on the ESP")));
    }
    let chain_ok = res.chain.as_ref().is_some_and(|c| {
        c.source == SecondStageSource::OptionalData
            && c.second_stage.efi_path == esp_path.as_str()
            && c.second_stage.status == FileStatus::Present
    });
    if !chain_ok {
        return Err(bad(format!(
            "{esp_path} is not resolved as shim's second stage on the ESP"
        )));
    }
    let bytes = opt.encode().map_err(|e| bad(e.to_string()))?;
    write::validate_entry(&bytes).map_err(bad)?;
    Ok(bytes)
}

fn done(
    ctx: &Ctx<'_>,
    action: &'static str,
    build: &BuildId,
    firmware_changed: bool,
    deferral: Option<(&'static str, String)>,
) -> Result<BootDone, InstallFailure> {
    let ledger = ctx.lock.open_ledger().map_err(st("ledger"))?;
    let rec = ledger
        .get(build)
        .ok_or_else(|| refuse("unknown_build", "ledger", format!("build {build} vanished")))?;
    Ok(BootDone {
        action,
        build: *build,
        kver: rec.kver.clone(),
        index: rec.entry,
        state: rec.state,
        deferral,
        firmware_changed,
        generation: ledger.generation,
        reconciled: Vec::new(),
    })
}

/// Builds the entry bytes for a record and its installed file.
pub(crate) type MakeBytes<'a> =
    dyn Fn(&BuildRecord, &EspPath) -> Result<Vec<u8>, InstallFailure> + 'a;

/// `ruki boot register`: create the build's boot entry. `make_bytes` builds the entry bytes for
/// the record and its installed file.
pub(crate) fn register_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    build: &BuildId,
    make_bytes: &MakeBytes<'_>,
) -> Result<BootDone, InstallFailure> {
    let stage = "register";
    let rec = record(ctx, build, stage)?;
    if rec.entry.is_some() {
        // Idempotent only while the entry is still provably Ruki's.
        owned_entry(ctx, &rec, stage)?;
        return done(ctx, "already_registered", build, false, None);
    }
    if rec.state != BuildState::Installed {
        return Err(refuse(
            "not_installed",
            stage,
            format!(
                "build {} cannot get a boot entry ({})",
                short(build),
                rec.state
            ),
        ));
    }
    let esp_path = check_esp_file(esp, &rec, stage)?;
    let bytes = make_bytes(&rec, &esp_path)?;
    write::validate_entry(&bytes).map_err(|e| refuse("entry_not_constructible", stage, e))?;
    let index = allocate_index(ctx.store)?;
    let seq = ctx
        .lock
        .record_intent(&Intent::CreateEntry {
            build: *build,
            index,
            bytes: bytes.clone(),
        })
        .map_err(st(stage))?;
    let op = VarOp::CreateEntry {
        index: BootIndex(index),
        bytes: bytes.clone(),
    };
    if let Err(e) = write::apply(&WritePermit::granted(), ctx.store, &op) {
        return Err(reconcile_after_failure(ctx, apply_failure(stage, &e)));
    }
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    let r = ledger
        .transition(build, BuildState::Registered)
        .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
    r.entry = Some(index);
    r.entry_bytes = Some(bytes);
    ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    ctx.lock.complete_intent(seq).map_err(st(stage))?;
    done(ctx, "registered", build, true, None)
}

/// A reason not to take the next boot now (fwupd markers in the variable store): an
/// fwupd update-info variable, fwupd's boot entry, or the capsule-on-disk bit of
/// `OsIndications`. An undetermined fact is itself a reason.
pub(crate) fn firmware_update_marker(
    store: &dyn BootVarStore,
) -> Result<Option<(&'static str, String)>, InstallFailure> {
    let stage = "stage";
    let fwupd: Guid = FWUPD_GUID.parse().map_err(|_| {
        InstallFailure::new("internal_error", stage, "fwupd GUID", ExitStatus::Fatal)
    })?;
    let Observation::Present(listing) = store.list() else {
        return Ok(Some((
            "firmware_state_unknown",
            "the variable list could not be read".into(),
        )));
    };
    if listing
        .ids
        .iter()
        .any(|id| id.guid() == fwupd && id.name().starts_with("fwupd-"))
    {
        return Ok(Some((
            "fwupd_update_pending",
            "a firmware update is pending (fwupd)".into(),
        )));
    }
    let snap = BootSnapshot::read(store);
    if let Some(e) = snap
        .entries
        .values()
        .find(|e| matches!(&e.load_option, Some(Ok(o)) if o.description == FWUPD_ENTRY))
    {
        return Ok(Some((
            "fwupd_entry_present",
            format!(
                "a firmware update is pending (Boot{}, {FWUPD_ENTRY})",
                e.index
            ),
        )));
    }
    match store.read(&global("OsIndications")?) {
        Observation::Missing => Ok(None),
        Observation::Present(v) => match <[u8; 8]>::try_from(v.data.as_slice()) {
            Ok(b) if u64::from_le_bytes(b) & OS_INDICATIONS_FILE_CAPSULE == 0 => Ok(None),
            Ok(_) => Ok(Some((
                "capsule_update_pending",
                "a firmware update is pending (OsIndications)".into(),
            ))),
            Err(_) => Ok(Some((
                "firmware_state_unknown",
                "OsIndications is malformed".into(),
            ))),
        },
        other => Ok(Some((
            "firmware_state_unknown",
            format!("OsIndications is {}", other.state()),
        ))),
    }
}

/// Staging is deferred, never forced: nothing is written to firmware.
fn defer(
    ctx: &Ctx<'_>,
    build: &BuildId,
    reason: (&'static str, String),
) -> Result<BootDone, InstallFailure> {
    let stage = "stage";
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    if ledger
        .get(build)
        .is_some_and(|r| r.state.can_transition_to(BuildState::Deferred))
    {
        ledger
            .transition(build, BuildState::Deferred)
            .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
        ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    }
    done(ctx, "deferred", build, false, Some(reason))
}

/// `ruki boot stage`: point `BootNext` at the build's entry for one trial boot.
pub(crate) fn stage_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    build: &BuildId,
) -> Result<BootDone, InstallFailure> {
    let stage = "stage";
    let rec = record(ctx, build, stage)?;
    let (index, bytes) = owned_entry(ctx, &rec, stage)?;
    {
        let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
        if let Some(other) = ledger
            .records()
            .find(|r| r.state == BuildState::Staged && r.id != *build)
        {
            return Err(refuse(
                "another_build_staged",
                stage,
                format!(
                    "the next boot already tries build {}. Run `sudo ruki boot unstage {}` first",
                    short(&other.id),
                    short(&other.id)
                ),
            ));
        }
    }
    check_esp_file(esp, &rec, stage)?;
    match boot_next_fact(ctx.store) {
        BootNextFact::Unknown => {
            return Err(refuse(
                "firmware_state_unknown",
                stage,
                "BootNext could not be read",
            ));
        }
        BootNextFact::Value(v) if v == index => {
            return if rec.state == BuildState::Staged
                && rec.boot_id.is_some()
                && rec.boot_id == ctx.boot_id
            {
                done(ctx, "already_staged", build, false, None)
            } else {
                Err(refuse(
                    "stale_own_boot_next",
                    stage,
                    format!(
                        "Boot{} is still set as the next boot from an earlier boot. Run `sudo ruki boot unstage {}` first",
                        idx(index),
                        short(build)
                    ),
                ))
            };
        }
        BootNextFact::Value(v) => {
            return defer(
                ctx,
                build,
                (
                    "boot_next_present",
                    format!("another program has set Boot{} as the next boot", idx(v)),
                ),
            );
        }
        BootNextFact::Absent => {}
    }
    if !rec.state.can_transition_to(BuildState::Staged) {
        return Err(refuse(
            "invalid_state",
            stage,
            format!(
                "build {} cannot have a trial boot ({})",
                short(build),
                rec.state
            ),
        ));
    }
    if let Some(reason) = firmware_update_marker(ctx.store)? {
        return defer(ctx, build, reason);
    }
    let boot_id = ctx.boot_id.clone().ok_or_else(|| {
        refuse(
            "boot_id_unavailable",
            stage,
            format!("{BOOT_ID_PATH} could not be read"),
        )
    })?;
    let seq = ctx
        .lock
        .record_intent(&Intent::StageNext {
            build: *build,
            index,
            boot_id: boot_id.clone(),
        })
        .map_err(st(stage))?;
    let op = VarOp::SetNext {
        index: BootIndex(index),
        entry_bytes: bytes,
    };
    if let Err(e) = write::apply(&WritePermit::granted(), ctx.store, &op) {
        return Err(reconcile_after_failure(ctx, apply_failure(stage, &e)));
    }
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    let r = ledger
        .transition(build, BuildState::Staged)
        .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
    r.boot_id = Some(boot_id);
    ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    ctx.lock.complete_intent(seq).map_err(st(stage))?;
    done(ctx, "staged", build, true, None)
}

/// Automatic staging (the hook, `ruki update`, `ruki boot reconcile`): stages `build`
/// only if it is not older than the `good` build or than a staged or trying build. A staged
/// build of an older (or the same) kernel release that has not been tried yet is unstaged first
/// (its `BootNext` is Ruki's own), so that the next boot tries the newest kernel. Explicit
/// `ruki boot stage` keeps the stricter [`stage_core`] rules.
pub(crate) fn stage_candidate(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    build: &BuildId,
) -> Result<BootDone, InstallFailure> {
    use crate::vercmp::cmp_kver;
    use std::cmp::Ordering;
    let stage = "stage";
    let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let rec = ledger
        .get(build)
        .cloned()
        .ok_or_else(|| refuse("unknown_build", stage, format!("there is no build {build}")))?;
    if ledger.disabled {
        return done(ctx, "disabled", build, false, None);
    }
    if ledger
        .records()
        .any(|r| r.state == BuildState::Good && cmp_kver(&rec.kver, &r.kver) == Ordering::Less)
    {
        return done(ctx, "older_than_good", build, false, None);
    }
    if ledger.records().any(|r| {
        r.id != *build
            && matches!(r.state, BuildState::Staged | BuildState::Trying)
            && cmp_kver(&rec.kver, &r.kver) == Ordering::Less
    }) {
        return done(ctx, "older_than_trial", build, false, None);
    }
    let replaced: Vec<BuildId> = ledger
        .records()
        .filter(|r| r.id != *build && r.state == BuildState::Staged)
        .map(|r| r.id)
        .collect();
    drop(ledger);
    let mut notes = Vec::new();
    for other in replaced {
        unstage_core(ctx, &other)?;
        notes.push(format!(
            "the trial boot of build {} was cancelled in favour of this one",
            short(&other)
        ));
    }
    let mut d = stage_core(ctx, esp, build)?;
    d.reconciled.extend(notes);
    Ok(d)
}

/// `ruki boot unstage`: delete `BootNext` if, and only if, it points at the build's own entry.
pub(crate) fn unstage_core(ctx: &Ctx<'_>, build: &BuildId) -> Result<BootDone, InstallFailure> {
    let stage = "unstage";
    let rec = record(ctx, build, stage)?;
    let (index, _) = owned_entry(ctx, &rec, stage)?;
    let changed = match boot_next_fact(ctx.store) {
        BootNextFact::Unknown => {
            return Err(refuse(
                "firmware_state_unknown",
                stage,
                "BootNext could not be read",
            ));
        }
        BootNextFact::Value(v) if v != index => {
            return Err(refuse(
                "foreign_boot_next",
                stage,
                format!(
                    "the next boot is set to Boot{}, which is not the entry of build {}. It was not changed",
                    idx(v),
                    short(build)
                ),
            ));
        }
        BootNextFact::Absent => false,
        BootNextFact::Value(_) => {
            clear_own_next(ctx, stage, index)?;
            true
        }
    };
    // The ledger follows the observed fact: BootNext is absent now.
    if rec.state == BuildState::Staged {
        let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
        let base = ledger.generation;
        let r = ledger
            .transition(build, BuildState::Registered)
            .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
        r.boot_id = None;
        ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    }
    done(
        ctx,
        if changed { "unstaged" } else { "not_staged" },
        build,
        changed,
        None,
    )
}

pub(crate) fn read_boot_id(env: &Environment) -> Option<BootId> {
    std::fs::read_to_string(env.system.path(std::path::Path::new(BOOT_ID_PATH)))
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// Reconciles pending firmware intents with this environment's store, for commands that do not
/// write firmware themselves (`ruki update`): an interrupted
/// `ruki boot register|stage` must not leave the ledger untruthful or block them.
pub(crate) fn reconcile_for(
    lock: &StateLock,
    env: &Environment,
    esp: &EspTarget,
) -> Result<Vec<String>, InstallFailure> {
    let boot_id = read_boot_id(env);
    let mut notes = reconcile_firmware(lock, env.firmware.as_deref(), boot_id.as_ref())?;
    let has_retire = pending_intents_locked(lock)
        .map_err(st("reconcile"))?
        .iter()
        .any(|p| matches!(&p.content, Ok((_, Intent::Retire { .. }))));
    if has_retire {
        let store = env.firmware.as_deref().ok_or_else(|| {
            InstallFailure::new(
                "firmware_unavailable",
                "reconcile",
                "an interrupted removal cannot be finished without the EFI variables",
                ExitStatus::EfiUnavailable,
            )
        })?;
        let ctx = Ctx {
            lock,
            store,
            boot_id,
        };
        notes.extend(reconcile_retire(&ctx, esp)?);
    }
    Ok(notes)
}

/// The common frame of every command that may write firmware: root → variable store usable →
/// ESP (unless `need_esp` is false) → lock → reconcile pending firmware intents → `f`.
/// The reconciliation notes are returned with the result and attached to a failure.
pub(crate) fn session<T>(
    env: &Environment,
    command: &str,
    need_esp: bool,
    esp_arg: Option<&std::path::Path>,
    f: impl FnOnce(&Ctx<'_>, Option<&EspTarget>) -> Result<T, InstallFailure>,
) -> Result<(T, Vec<String>), InstallFailure> {
    crate::install::check_root(env).map_err(|mut e| {
        e.message = format!("`ruki {command}` must be run as root");
        e
    })?;
    let store = env.firmware.as_deref().ok_or_else(|| {
        InstallFailure::new(
            "firmware_unavailable",
            "firmware",
            "the EFI variables are not available",
            ExitStatus::EfiUnavailable,
        )
    })?;
    if !matches!(store.list(), Observation::Present(_)) {
        return Err(InstallFailure::new(
            "firmware_unavailable",
            "firmware",
            "the EFI variables could not be read. Check that the system was booted in UEFI mode and that efivarfs is mounted",
            ExitStatus::EfiUnavailable,
        ));
    }
    let esp = if need_esp {
        Some(crate::install::select_esp(env, esp_arg)?)
    } else {
        None
    };
    let lock = StateLock::acquire(&env.state, LOCK_TIMEOUT)
        .map_err(|e| InstallFailure::state("lock", &e))?;
    let ctx = Ctx {
        lock: &lock,
        store,
        boot_id: read_boot_id(env),
    };
    let mut reconciled = reconcile_firmware(&lock, Some(store), ctx.boot_id.as_ref())?;
    if let Some(esp) = esp.as_ref() {
        reconciled.extend(reconcile_retire(&ctx, esp)?);
    }
    let with_notes = |mut e: InstallFailure| {
        let mut notes = reconciled.clone();
        notes.append(&mut e.reconciled);
        e.reconciled = notes;
        e
    };
    let other = pending_intents_locked(&lock)
        .map_err(st("reconcile"))?
        .len();
    if other > 0 {
        return Err(with_notes(refuse(
            "pending_intent",
            "reconcile",
            format!(
                "{other} interrupted operation(s) must be finished first. Run `sudo ruki update`"
            ),
        )));
    }
    match f(&ctx, esp.as_ref()) {
        Ok(v) => Ok((v, reconciled)),
        Err(e) => Err(with_notes(e)),
    }
}

/// Runs a boot command.
pub(crate) fn run(verb: Verb, args: &BootArgs, env: &Environment) -> BootResult {
    // Unstaging needs no ESP: it must work even if the ESP is not mounted.
    let need_esp = verb != Verb::Unstage;
    let result = session(
        env,
        &format!("boot {}", verb.name()),
        need_esp,
        args.esp.as_deref(),
        |ctx, esp| {
            let ledger = ctx.lock.open_ledger().map_err(st("ledger"))?;
            if verb != Verb::Unstage && ledger.disabled {
                return Err(refuse(
                    "ruki_disabled",
                    "disabled",
                    crate::workflow::DISABLED_TEXT,
                ));
            }
            let build = find_build(&ledger, &args.build)?;
            match (verb, esp) {
                (Verb::Register, Some(esp)) => register_core(ctx, esp, &build, &|rec, path| {
                    entry_bytes(&env.system, esp, &rec.kver, &rec.id, path)
                }),
                (Verb::Stage, Some(esp)) => stage_core(ctx, esp, &build),
                _ => unstage_core(ctx, &build),
            }
        },
    );
    match result {
        Ok((mut d, reconciled)) => {
            d.reconciled = reconciled;
            BootResult::Done(d)
        }
        Err(e) => BootResult::Failed(e),
    }
}

/// What a retirement did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Retired {
    pub(crate) build: BuildId,
    pub(crate) kver: KernelRelease,
    pub(crate) from: BuildState,
    /// Why it was retired (`kernel_removed`, `superseded`, `failed_trial`, …).
    pub(crate) reason: &'static str,
    /// Firmware and ESP changes, in order (`boot_next_cleared`, `removed_from_boot_order`,
    /// `entry_deleted`, `file_deleted`, `artifacts_removed`).
    pub(crate) steps: Vec<&'static str>,
}

/// `BootOrder` as indices, with a missing variable read as empty (nothing to remove from).
fn boot_order_or_empty(store: &dyn BootVarStore) -> Option<Vec<u16>> {
    let id = Target::BootOrder.id().ok()?;
    match store.read(&id) {
        Observation::Present(v) => BootOrder::decode(&v.data)
            .ok()
            .map(|o| o.0.iter().map(|i| i.0).collect()),
        Observation::Missing => Some(Vec::new()),
        _ => None,
    }
}

/// The observed facts a retirement plan needs. `None`: a fact could not be determined.
fn retire_facts(ctx: &Ctx<'_>, esp: &EspTarget, rec: &BuildRecord) -> Option<RetireFacts> {
    let in_boot_order = match rec.entry {
        Some(i) => Some(boot_order_or_empty(ctx.store)?.contains(&i)),
        None => Some(false),
    };
    let entry = match rec.entry {
        Some(i) => entry_fact(ctx.store, i),
        None => EntryFact::Absent,
    };
    let file = match &rec.esp_path {
        Some(p) => crate::install::fact(place::observe(&esp.mount, esp.device, p.file_name())),
        None => FileFact::Absent,
    };
    Some(RetireFacts {
        in_boot_order,
        entry,
        file,
    })
}

/// Removes an owned entry's index from `BootOrder` (every other index keeps its order). Refuses
/// rather than empty `BootOrder`.
fn remove_own_from_order(
    ctx: &Ctx<'_>,
    stage: &'static str,
    index: u16,
) -> Result<bool, InstallFailure> {
    let old = boot_order_or_empty(ctx.store).ok_or_else(|| {
        refuse(
            "firmware_state_unknown",
            stage,
            "BootOrder could not be read",
        )
    })?;
    if !old.contains(&index) {
        return Ok(false);
    }
    if old.len() == 1 {
        return Err(refuse(
            "boot_order_would_be_empty",
            stage,
            format!("Boot{} is the only entry in BootOrder", idx(index)),
        ));
    }
    let op = VarOp::RemoveFromOrder {
        index: BootIndex(index),
        expected: BootOrder(old.iter().copied().map(BootIndex).collect()),
    };
    write::apply(&WritePermit::granted(), ctx.store, &op).map_err(|e| apply_failure(stage, &e))?;
    Ok(true)
}

/// Deletes `BootNext` if it is the given (owned) index.
fn clear_own_next(ctx: &Ctx<'_>, stage: &'static str, index: u16) -> Result<(), InstallFailure> {
    let op = VarOp::ClearNext {
        index: BootIndex(index),
    };
    write::apply(&WritePermit::granted(), ctx.store, &op)
        .map(|_| ())
        .map_err(|e| apply_failure(stage, &e))
}

/// Performs the planned steps of a retirement, in order.
fn run_retire_steps(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    rec: &BuildRecord,
    steps: &[RetireStep],
) -> Result<Vec<&'static str>, InstallFailure> {
    let stage = "retire";
    let mut done = Vec::new();
    for step in steps {
        match step {
            RetireStep::RemoveFromBootOrder(i) => {
                if remove_own_from_order(ctx, stage, *i)? {
                    done.push("removed_from_boot_order");
                }
            }
            RetireStep::DeleteEntry(i) => {
                // A BootNext that points at the entry is Ruki's (the bytes are the ledger's):
                // it is cleared first, so that nothing references the deleted index.
                if boot_next_fact(ctx.store) == BootNextFact::Value(*i) {
                    clear_own_next(ctx, stage, *i)?;
                    done.push("boot_next_cleared");
                }
                let op = VarOp::DeleteEntry {
                    index: BootIndex(*i),
                    entry_bytes: rec.entry_bytes.clone().unwrap_or_default(),
                };
                write::apply(&WritePermit::granted(), ctx.store, &op)
                    .map_err(|e| apply_failure(stage, &e))?;
                done.push("entry_deleted");
            }
            RetireStep::DeleteFile(path) => {
                let sha = rec.sha256.ok_or_else(|| {
                    refuse(
                        "ledger_incomplete",
                        stage,
                        format!("{path} has no recorded hash"),
                    )
                })?;
                if place::remove_owned(&esp.mount, esp.device, path.file_name(), &sha)
                    .map_err(|e| InstallFailure::place(&e))?
                {
                    done.push("file_deleted");
                }
            }
        }
    }
    Ok(done)
}

/// The index of another boot entry (any but the build's own) that names the build's
/// ESP file, as a file-path node or as shim's second stage (OptionalData). An entry that cannot
/// be decoded is searched for the UTF-16 file name, which is unique (it contains the build id).
/// `None`: the entries could not all be read (undetermined).
fn referenced_by_other_entry(store: &dyn BootVarStore, rec: &BuildRecord) -> Option<Option<u16>> {
    let Some(path) = &rec.esp_path else {
        return Some(None);
    };
    let norm = |s: &str| s.trim().replace('/', "\\").to_ascii_lowercase();
    let target = norm(path.as_str());
    let name_utf16: Vec<u8> = path
        .file_name()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let snap = BootSnapshot::read(store);
    if !matches!(snap.listing, Observation::Present(())) {
        return None;
    }
    for e in snap.entries.values() {
        if Some(e.index.0) == rec.entry {
            continue;
        }
        let raw = match &e.raw {
            Observation::Present((_, raw)) => raw,
            // Referenced (BootOrder/BootNext/BootCurrent) but absent: refers to nothing.
            Observation::Missing => continue,
            _ => return None,
        };
        let decoded = match &e.load_option {
            Some(Ok(lo)) => {
                let file = lo
                    .device_path
                    .nodes
                    .iter()
                    .any(|n| matches!(n, DevicePathNode::FilePath(p) if norm(p) == target));
                let second = ucs2::decode_nul_terminated(&lo.optional_data)
                    .ok()
                    .and_then(|(s, _)| s.split_whitespace().next().map(norm))
                    .is_some_and(|s| s == target);
                file || second
            }
            _ => false,
        };
        let raw_hit = !name_utf16.is_empty()
            && raw
                .windows(name_utf16.len())
                .any(|w| w == name_utf16.as_slice());
        if decoded || raw_hit {
            return Some(Some(e.index.0));
        }
    }
    Some(None)
}

/// Plans the remaining steps for `rec` from observed facts.
fn plan_for(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    rec: &BuildRecord,
) -> Result<Vec<RetireStep>, InstallFailure> {
    let stage = "retire";
    match referenced_by_other_entry(ctx.store, rec) {
        None => {
            return Err(refuse(
                "retire_undetermined",
                stage,
                "the boot entries could not all be read",
            ));
        }
        Some(Some(other)) => {
            return Err(refuse(
                "file_referenced",
                stage,
                format!(
                    "Boot{} also uses the UKI of build {}",
                    idx(other),
                    short(&rec.id)
                ),
            ));
        }
        Some(None) => {}
    }
    let facts = retire_facts(ctx, esp, rec).ok_or_else(|| {
        refuse(
            "retire_undetermined",
            stage,
            format!("the firmware state of build {} could not be read", rec.id),
        )
    })?;
    match plan_retire(
        rec.entry,
        rec.esp_path.as_ref(),
        rec.entry_bytes.as_deref(),
        rec.sha256.as_ref(),
        &facts,
    ) {
        RetirePlan::RollForward(steps) => Ok(steps),
        RetirePlan::Blocked(code) => Err(refuse(
            code,
            stage,
            format!(
                "the boot entry or UKI of build {} was changed by another program",
                short(&rec.id)
            ),
        )),
        RetirePlan::Undetermined => Err(refuse(
            "retire_undetermined",
            stage,
            format!("the state of build {} could not be determined", rec.id),
        )),
    }
}

/// Marks the build retired, removes its artifacts and completes the intent.
fn finish_retire(
    ctx: &Ctx<'_>,
    rec: &BuildRecord,
    seq: u64,
    mut steps: Vec<&'static str>,
    reason: &'static str,
) -> Result<Retired, InstallFailure> {
    let stage = "retire";
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    if ledger
        .get(&rec.id)
        .is_some_and(|r| r.state != BuildState::Retired)
    {
        ledger
            .transition(&rec.id, BuildState::Retired)
            .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
        ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    }
    ctx.lock.complete_intent(seq).map_err(st(stage))?;
    // Artifacts are Ruki's own copies; a failure to remove them never undoes the retirement.
    if ctx.lock.remove_artifacts(&rec.id).unwrap_or(false) {
        steps.push("artifacts_removed");
    }
    Ok(Retired {
        build: rec.id,
        kver: rec.kver.clone(),
        from: rec.state,
        reason,
        steps,
    })
}

/// Retires one build: removes its index from `BootOrder`, deletes its boot entry and
/// its ESP file — each only while it still has the bytes the ledger recorded — then removes its
/// artifacts and records it as `retired`. A `Retire` intent makes the sequence roll forward after
/// a crash. The caller decides *which* builds may be retired ([`crate::lifecycle::gc_plan`],
/// `ruki disable --purge`); this function refuses only what can never be retired (a staged or
/// trying build) or what is not provably Ruki's.
pub(crate) fn retire_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    build: &BuildId,
    reason: &'static str,
) -> Result<Retired, InstallFailure> {
    let stage = "retire";
    let rec = record(ctx, build, stage)?;
    if rec.state == BuildState::Retired {
        return Ok(Retired {
            build: rec.id,
            kver: rec.kver.clone(),
            from: rec.state,
            reason,
            steps: Vec::new(),
        });
    }
    if !rec.state.can_transition_to(BuildState::Retired) {
        return Err(refuse(
            "invalid_state",
            stage,
            format!("build {} cannot be removed ({})", short(build), rec.state),
        ));
    }
    let steps = plan_for(ctx, esp, &rec)?;
    let seq = ctx
        .lock
        .record_intent(&Intent::Retire {
            build: *build,
            index: rec.entry,
            file: rec.esp_path.clone(),
        })
        .map_err(st(stage))?;
    match run_retire_steps(ctx, esp, &rec, &steps) {
        Ok(done) => finish_retire(ctx, &rec, seq, done, reason),
        Err(f) => Err(abandon_retire(ctx, seq, f)),
    }
}

/// After a failed retirement step: if the failure left nothing undetermined, the intent is
/// completed (the build keeps its state and is retried by a later run); otherwise it is kept,
/// and the next locked run rolls it forward.
fn abandon_retire(ctx: &Ctx<'_>, seq: u64, mut f: InstallFailure) -> InstallFailure {
    if f.status == ExitStatus::Refused {
        match ctx.lock.complete_intent(seq) {
            Ok(()) => f
                .reconciled
                .push("the removal was cancelled and is tried again later".to_owned()),
            Err(e) => f
                .reconciled
                .push(format!("the removal could not be closed: {e}")),
        }
    } else {
        f.reconciled
            .push("the next Ruki command finishes the removal".to_owned());
    }
    f
}

/// Rolls every pending `Retire` intent forward (crash recovery). The decision to retire was
/// made and recorded; only objects that still have the recorded bytes are removed.
pub(crate) fn reconcile_retire(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
) -> Result<Vec<String>, InstallFailure> {
    let stage = "reconcile";
    let mut notes = Vec::new();
    for p in pending_intents_locked(ctx.lock).map_err(st(stage))? {
        let (seq, intent) = p.content.map_err(st(stage))?;
        let Intent::Retire { build, .. } = intent else {
            continue;
        };
        let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
        let Some(rec) = ledger.get(&build).cloned() else {
            ctx.lock.complete_intent(seq).map_err(st(stage))?;
            notes.push(format!(
                "dropped an interrupted removal: build {} is not recorded",
                short(&build)
            ));
            continue;
        };
        if rec.state == BuildState::Retired || !rec.state.can_transition_to(BuildState::Retired) {
            ctx.lock.complete_intent(seq).map_err(st(stage))?;
            notes.push(format!(
                "dropped an interrupted removal: build {} is {}",
                short(&build),
                rec.state
            ));
            continue;
        }
        match plan_for(ctx, esp, &rec) {
            Ok(steps) => {
                let done = run_retire_steps(ctx, esp, &rec, &steps)
                    .map_err(|f| abandon_retire(ctx, seq, f))?;
                finish_retire(ctx, &rec, seq, done, "interrupted_retirement")?;
                notes.push(format!(
                    "completed the interrupted removal of build {}",
                    short(&build)
                ));
            }
            Err(f) if f.code == "retire_undetermined" => return Err(f),
            Err(f) => {
                ctx.lock.complete_intent(seq).map_err(st(stage))?;
                notes.push(format!(
                    "build {} was not removed: {}",
                    short(&build),
                    f.message
                ));
            }
        }
    }
    Ok(notes)
}

/// What `ruki disable` did.
#[derive(Debug, Clone, Default)]
pub(crate) struct Disabled {
    /// Builds whose `BootNext` was cleared.
    pub(crate) unstaged: Vec<BuildId>,
    /// Builds whose trial in this boot will not be confirmed.
    pub(crate) trial_cancelled: Vec<BuildId>,
    /// Owned entries removed from `BootOrder`.
    pub(crate) removed_from_order: Vec<u16>,
    /// `--purge`: retired builds, and builds that could not be retired `(build, code, message)`.
    pub(crate) retired: Vec<Retired>,
    pub(crate) not_retired: Vec<(BuildId, &'static str, String)>,
    /// The ledger was already disabled.
    pub(crate) already: bool,
}

/// `ruki disable [--purge]`: returns the firmware to the boot path it had before
/// Ruki. Every Ruki-owned entry is removed from `BootOrder` (the other entries keep their
/// order, so Fedora's entry is first again), Ruki's own `BootNext` is cleared, a trial running in
/// this boot is never confirmed, and the ledger records `disabled`, so that no hook, observation,
/// confirmation or collection acts until `ruki enable`. Nothing is deleted unless `purge`; then
/// every build is retired (entry, ESP file, artifacts). Entries whose bytes are no longer Ruki's
/// are left untouched. Refuses, changing nothing, when no other entry would remain in
/// `BootOrder`.
pub(crate) fn disable_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    purge: bool,
) -> Result<Disabled, InstallFailure> {
    let stage = "disable";
    let mut out = Disabled::default();
    let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    out.already = ledger.disabled;
    let order = boot_order_or_empty(ctx.store).ok_or_else(|| {
        refuse(
            "firmware_state_unknown",
            stage,
            "BootOrder could not be read",
        )
    })?;
    let owned: Vec<u16> = ledger
        .records()
        .filter_map(|r| {
            let (i, b) = (r.entry?, r.entry_bytes.as_ref()?);
            (order.contains(&i) && entry_fact(ctx.store, i) == EntryFact::Bytes(b.clone()))
                .then_some(i)
        })
        .collect();
    if !owned.is_empty() && order.iter().all(|i| owned.contains(i)) {
        return Err(refuse(
            "no_other_boot_path",
            stage,
            "BootOrder has no entry other than Ruki's. Add the Fedora entry with efibootmgr first",
        ));
    }
    let staged: Vec<BuildId> = ledger
        .records()
        .filter(|r| r.state == BuildState::Staged)
        .map(|r| r.id)
        .collect();
    drop(ledger);
    for b in staged {
        unstage_core(ctx, &b)?;
        out.unstaged.push(b);
    }
    for i in owned {
        if remove_own_from_order(ctx, stage, i)? {
            out.removed_from_order.push(i);
        }
    }
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    let trying: Vec<BuildId> = ledger
        .records()
        .filter(|r| r.state == BuildState::Trying)
        .map(|r| r.id)
        .collect();
    for b in &trying {
        ledger
            .transition(b, BuildState::NotConfirmed)
            .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
    }
    out.trial_cancelled = trying;
    ledger.disabled = true;
    ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    if purge {
        let all: Vec<BuildId> = ledger
            .records()
            .filter(|r| {
                r.state != BuildState::Retired && r.state.can_transition_to(BuildState::Retired)
            })
            .map(|r| r.id)
            .collect();
        for b in all {
            match retire_core(ctx, esp, &b, "purged") {
                Ok(r) => out.retired.push(r),
                Err(f) => out.not_retired.push((b, f.code, f.message)),
            }
        }
    }
    Ok(out)
}

/// `ruki enable`: clears `disabled` and moves the good build's entry back to the front of
/// `BootOrder` (if it still exists with Ruki's bytes and its file is intact). Returns the
/// re-promoted build, if any.
pub(crate) fn enable_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
) -> Result<Option<BootDone>, InstallFailure> {
    let stage = "enable";
    let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let base = ledger.generation;
    if ledger.disabled {
        ledger.disabled = false;
        ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
    }
    let good = ledger
        .records()
        .find(|r| r.state == BuildState::Good && r.entry.is_some())
        .map(|r| r.id);
    let Some(g) = good else {
        return Ok(None);
    };
    // The previous Ruki order: the good build first, the rollback target (the superseded build
    // garbage collection keeps) second.
    let mut notes = Vec::new();
    if let Some(prev) = crate::lifecycle::rollback_target(&ledger) {
        match reposition_core(ctx, &prev, stage) {
            Ok(_) => notes.push(format!(
                "the previous default (build {}) is back in the boot order",
                short(&prev)
            )),
            Err(f) => notes.push(format!(
                "the previous default (build {}) was not put back in the boot order: {}",
                short(&prev),
                f.message
            )),
        }
    }
    let mut d = promote_core(ctx, esp, &g, "re_enabled", None)?;
    d.reconciled.extend(notes);
    Ok(Some(d))
}

/// Removes an owned build's entry from `BootOrder` without deleting anything (a rejected build
/// after a rollback, `ruki disable`). Returns whether `BootOrder` changed.
pub(crate) fn demote_core(
    ctx: &Ctx<'_>,
    build: &BuildId,
    stage: &'static str,
) -> Result<bool, InstallFailure> {
    let rec = record(ctx, build, stage)?;
    let (index, _) = owned_entry(ctx, &rec, stage)?;
    remove_own_from_order(ctx, stage, index)
}

/// The JSON body of a boot command.
pub(crate) fn json_body(o: &BootResult) -> Vec<(&'static str, Json)> {
    let notes = |n: &[String]| Json::Array(n.iter().map(|s| Json::str(s.clone())).collect());
    match o {
        BootResult::Done(d) => vec![
            ("action", Json::str(d.action)),
            ("build_id", Json::str(d.build.to_string())),
            ("kver", Json::str(d.kver.as_str())),
            ("state", Json::str(d.state.as_str())),
            ("entry", Json::opt(d.index.map(idx), Json::Str)),
            (
                "deferral",
                d.deferral.as_ref().map_or(Json::Null, |(code, text)| {
                    Json::Object(vec![
                        ("code", Json::str(*code)),
                        ("message", Json::str(text.clone())),
                    ])
                }),
            ),
            ("firmware_changed", Json::Bool(d.firmware_changed)),
            ("ledger_generation", Json::int(d.generation)),
            ("reconciled", notes(&d.reconciled)),
            ("error", Json::Null),
        ],
        BootResult::Failed(f) => vec![
            ("action", Json::Null),
            ("build_id", Json::Null),
            ("kver", Json::Null),
            ("state", Json::Null),
            ("entry", Json::Null),
            ("deferral", Json::Null),
            (
                "firmware_changed",
                // After a failed write the variable was re-read and reconciled; whether it
                // changed is in the message and the reconciliation notes, not asserted here.
                if f.status == ExitStatus::FirmwareFailed {
                    Json::Null
                } else {
                    Json::Bool(false)
                },
            ),
            ("ledger_generation", Json::Null),
            ("reconciled", notes(&f.reconciled)),
            (
                "error",
                Json::Object(vec![
                    ("code", Json::str(f.code)),
                    ("stage", Json::str(f.stage)),
                    ("message", Json::str(f.message.clone())),
                ]),
            ),
        ],
    }
}

/// The human-readable report of a boot command.
pub(crate) fn human(o: &BootResult) -> String {
    let mut out: Vec<Line> = Vec::new();
    let reconciled = match o {
        BootResult::Done(d) => {
            let what = format!("kernel {} (build {})", d.kver, short(&d.build));
            let entry = d.index.map(idx).unwrap_or_default();
            out.push(match (&d.deferral, d.action) {
                (Some((_, why)), _) => (
                    Level::Warning,
                    format!("The trial boot of {what} is postponed: {why}."),
                ),
                (None, "registered") => (
                    Level::Info,
                    format!("Created Boot{entry} for {what}. It is not in the boot order."),
                ),
                (None, "already_registered") => (
                    Level::Info,
                    format!("Boot{entry} already exists for {what}."),
                ),
                (None, "staged" | "already_staged") => (
                    Level::Info,
                    format!(
                        "The next boot tries {what} once. It becomes the default after it has run \
                         for {} without problems.",
                        crate::workflow::TRIAL_TIME
                    ),
                ),
                (None, "unstaged") => (
                    Level::Info,
                    format!("The trial boot of {what} is cancelled."),
                ),
                (None, _) => (
                    Level::Info,
                    format!("No trial boot of {what} was scheduled."),
                ),
            });
            &d.reconciled
        }
        BootResult::Failed(f) => {
            out.push((Level::Error, sentence(&f.message)));
            if f.status == ExitStatus::FirmwareFailed {
                out.push((
                    Level::Note,
                    "The firmware may have changed. Check `sudo ruki boot list`.".into(),
                ));
            }
            &f.reconciled
        }
    };
    out.extend(crate::workflow::notes(reconciled));
    output::lines(&out)
}

/// Finds the build a user named by its id or the first digits of it.
pub(crate) fn find_build(ledger: &Ledger, prefix: &str) -> Result<BuildId, InstallFailure> {
    let mut found = ledger
        .records()
        .map(|r| r.id)
        .filter(|id| id.to_string().starts_with(prefix));
    match (found.next(), found.next()) {
        (Some(id), None) => Ok(id),
        (None, _) => Err(refuse(
            "unknown_build",
            "ledger",
            format!("there is no build {prefix}. `sudo ruki state` lists the builds"),
        )),
        _ => Err(refuse(
            "ambiguous_build",
            "ledger",
            format!("several builds start with {prefix}. Give more digits"),
        )),
    }
}

#[cfg(test)]
#[path = "../tests/unit/boot.rs"]
pub(crate) mod tests;
