//! Ruki's report model of the boot inspection, and its diagnostics. Firmware data is decoded
//! only by `rukibootmgr`.

use std::io;

use rukibootmgr::Observation;
use rukibootmgr::devpath::{DevicePathNode, PartitionSignature};
use rukibootmgr::firmware::{EfiBoot, EfivarfsMount, FirmwareFlag, FirmwareStatus};
use rukibootmgr::loadopt::BootIndex;
use rukibootmgr::resolve::{Resolution, SectorCheck, TargetKind, resolve};
use rukibootmgr::snapshot::{BootEntryRecord, BootSnapshot};
use rukibootmgr::stub::BootIdentity;
use rukibootmgr::system::{FileStatus, MountEntry};

use crate::Environment;

/// Where Ruki's state ledger lives.
pub(crate) const STATE_LEDGER_PATH: &str = "/var/lib/ruki/ledger";

/// Diagnostic severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Severity {
    /// An observation worth knowing; inspection is complete.
    Info,
    /// Inspection is incomplete, or an anomaly was observed.
    Warning,
    /// The EFI environment is unavailable.
    Error,
}

impl Severity {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// What a diagnostic is about. Commands select scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// EFI boot mode, efivarfs, mount table.
    Environment,
    /// `BootCurrent`, `BootNext`, `BootOrder`, variable listing.
    BootVariables,
    Entry(BootIndex),
    /// Secure Boot and systemd-stub / boot-loader identity variables.
    Identity,
    /// Ruki's own management state.
    Management,
}

/// One structured diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Diagnostic {
    pub(crate) severity: Severity,
    pub(crate) code: &'static str,
    pub(crate) scope: Scope,
    pub(crate) message: String,
}

/// Whether the EFI variable interface can be inspected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Availability {
    Available,
    Unavailable(String),
}

/// A tri-state relation that may be unknown when the underlying variable is unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    Yes,
    No,
    Unknown,
}

impl Relation {
    fn from_index(obs: &Observation<BootIndex>, index: BootIndex) -> Self {
        match obs {
            Observation::Present(i) if *i == index => Self::Yes,
            Observation::Present(_) | Observation::Missing => Self::No,
            _ => Self::Unknown,
        }
    }

    pub(crate) fn as_bool(self) -> Option<bool> {
        match self {
            Self::Yes => Some(true),
            Self::No => Some(false),
            Self::Unknown => None,
        }
    }
}

/// One boot entry together with its relations and resolution.
#[derive(Debug, Clone)]
pub(crate) struct EntryView {
    pub(crate) record: BootEntryRecord,
    pub(crate) is_current: Relation,
    pub(crate) is_next: Relation,
    pub(crate) in_order: Relation,
    /// Zero-based position in `BootOrder`, if listed.
    pub(crate) order_position: Option<usize>,
    /// `None` if the entry could not be read or decoded.
    pub(crate) resolution: Option<Resolution>,
}

impl EntryView {
    pub(crate) fn index(&self) -> BootIndex {
        self.record.index
    }

    pub(crate) fn is_active(&self) -> Option<bool> {
        match &self.record.load_option {
            Some(Ok(lo)) => Some(lo.attributes.is_active()),
            _ => None,
        }
    }
}

/// State of Ruki's own management, from its ledger (read-only; never inferred from
/// firmware state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LedgerState {
    /// No ledger exists: Ruki does not manage this system.
    NotInitialized,
    /// A valid ledger.
    Present {
        generation: u64,
        /// Number of recorded builds.
        builds: usize,
    },
    /// The ledger or its directory is unsafe, corrupt or unreadable (code, detail).
    Unusable(&'static str, String),
}

/// One Ruki build with a boot entry, as it stands in the firmware right now (`ruki status`). Read-only: the ledger says what Ruki did, these fields say what is observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LifecycleRow {
    pub(crate) build: String,
    pub(crate) kver: String,
    /// The ledger state.
    pub(crate) state: &'static str,
    pub(crate) entry: u16,
    /// Whether the live entry still has the recorded bytes (`None`: could not be read).
    pub(crate) entry_owned: Option<bool>,
    /// Position in `BootOrder`, 0-based (`None`: not listed, or `BootOrder` unreadable).
    pub(crate) boot_order_position: Option<usize>,
    /// `BootNext` points at the entry.
    pub(crate) boot_next: bool,
    /// `BootCurrent` is the entry. This alone does not prove the build is running.
    pub(crate) boot_current: bool,
}

pub(crate) fn lifecycle_rows(
    ledger: &crate::state::Ledger,
    snapshot: Option<&BootSnapshot>,
) -> Vec<LifecycleRow> {
    ledger
        .records()
        .filter_map(|r| {
            let entry = r.entry?;
            let index = rukibootmgr::loadopt::BootIndex(entry);
            let live = snapshot.and_then(|s| s.entries.get(&index));
            let entry_owned = match (live.map(|e| &e.raw), &r.entry_bytes) {
                (Some(Observation::Present((_, data))), Some(bytes)) => Some(data == bytes),
                (Some(Observation::Missing), _) => Some(false),
                // Not found by listing or by reference: the variable does not exist.
                (None, _) if snapshot.is_some_and(|s| s.listing.present().is_some()) => Some(false),
                _ => None,
            };
            Some(LifecycleRow {
                build: r.id.to_string(),
                kver: r.kver.to_string(),
                state: r.state.as_str(),
                entry,
                entry_owned,
                boot_order_position: snapshot
                    .and_then(|s| s.boot_order.present())
                    .and_then(|o| o.0.iter().position(|i| *i == index)),
                boot_next: snapshot.and_then(|s| s.boot_next.present()) == Some(&index),
                boot_current: snapshot.and_then(|s| s.boot_current.present()) == Some(&index),
            })
        })
        .collect()
}

/// A build named in a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BuildRef {
    pub(crate) build: String,
    pub(crate) kver: String,
    pub(crate) state: &'static str,
    pub(crate) entry: u16,
}

impl BuildRef {
    fn of(r: &LifecycleRow) -> Self {
        Self {
            build: r.build.clone(),
            kver: r.kver.clone(),
            state: r.state,
            entry: r.entry,
        }
    }

    /// The first eight characters of the build id.
    pub(crate) fn short(&self) -> &str {
        self.build.get(..8).unwrap_or(&self.build)
    }
}

/// The firmware reports the entry of a Ruki build that is not the `good` one as the booted entry
/// (reporting only: nothing in the lifecycle depends on this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NonPreferred {
    /// The build whose entry `BootCurrent` names.
    pub(crate) running: BuildRef,
    /// The one `good` build, when its entry is intact and first in `BootOrder`.
    pub(crate) preferred: Option<BuildRef>,
}

/// Whether `BootCurrent` names the entry of a Ruki build that is not `good`, and which build is
/// the preferred one. Fails closed: `None` unless exactly one build has the booted entry and
/// that entry still has the recorded bytes; no preferred build unless exactly one build is
/// `good`, it is another build, and its entry is intact, unshared and first in `BootOrder`.
pub(crate) fn non_preferred(rows: &[LifecycleRow]) -> Option<NonPreferred> {
    let shared = |r: &LifecycleRow| rows.iter().filter(|o| o.entry == r.entry).count() > 1;
    let mut current = rows.iter().filter(|r| r.boot_current);
    let running = current.next()?;
    if current.next().is_some()
        || shared(running)
        || running.entry_owned != Some(true)
        || running.state == "good"
    {
        return None;
    }
    let mut good = rows.iter().filter(|r| r.state == "good");
    let preferred = match (good.next(), good.next()) {
        (Some(g), None)
            if g.build != running.build
                && !shared(g)
                && g.entry_owned == Some(true)
                && g.boot_order_position == Some(0) =>
        {
            Some(BuildRef::of(g))
        }
        _ => None,
    };
    Some(NonPreferred {
        running: BuildRef::of(running),
        preferred,
    })
}

/// Where a set `BootNext` comes from, as far as the ledger and the live entry show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BootNextOrigin {
    /// It names the intact entry of the one build the ledger records as `staged`.
    Ruki(BuildRef),
    /// The ledger is readable and records no build with that entry.
    NotRuki,
    /// Anything else: nothing is claimed.
    Unknown,
}

/// See [`BootNextOrigin`]. `ledger_readable`: the ledger was read, or does not exist.
pub(crate) fn boot_next_origin(rows: &[LifecycleRow], ledger_readable: bool) -> BootNextOrigin {
    if !ledger_readable {
        return BootNextOrigin::Unknown;
    }
    if !rows.iter().any(|r| r.boot_next) {
        return BootNextOrigin::NotRuki;
    }
    // Entry indexes are reused: only a row whose live entry is still its own (bytes equal to the
    // ledger's) can be the origin. Retired builds keep their old index with a changed entry.
    let mut owned = rows
        .iter()
        .filter(|r| r.boot_next && r.entry_owned == Some(true));
    match (owned.next(), owned.next()) {
        (Some(r), None) if r.state == "staged" => BootNextOrigin::Ruki(BuildRef::of(r)),
        _ => BootNextOrigin::Unknown,
    }
}

/// The text of `running_non_preferred_build`; `None` without an identified preferred build
/// (the status diagnostic never names a preferred build it could not establish).
pub(crate) fn non_preferred_message(n: &NonPreferred) -> Option<String> {
    let (running, preferred) = (&n.running, n.preferred.as_ref()?);
    Some(format!(
        "This boot uses Boot{:04X}, kernel {} (build {}). The default is Boot{:04X}, kernel {} \
         (build {})",
        running.entry,
        running.kver,
        running.short(),
        preferred.entry,
        preferred.kver,
        preferred.short()
    ))
}

pub(crate) fn boot_next_message(index: u16, origin: &BootNextOrigin) -> String {
    let origin = match origin {
        BootNextOrigin::Ruki(b) => format!(
            "scheduled by Ruki to try kernel {} (build {})",
            b.kver,
            b.short()
        ),
        BootNextOrigin::NotRuki => "not scheduled by Ruki".to_owned(),
        BootNextOrigin::Unknown => "it is not known who scheduled it".to_owned(),
    };
    format!("The next boot uses Boot{index:04X} once ({origin})")
}

/// The complete read-only inspection used by all commands.
#[derive(Debug, Clone)]
pub(crate) struct Inspection {
    pub(crate) firmware: FirmwareStatus,
    pub(crate) availability: Availability,
    pub(crate) mounts: Observation<Vec<MountEntry>>,
    /// `None` when the EFI environment is unavailable.
    pub(crate) snapshot: Option<BootSnapshot>,
    pub(crate) identity: Option<BootIdentity>,
    pub(crate) entries: Vec<EntryView>,
    pub(crate) ledger: LedgerState,
    /// Ruki builds that have a boot entry (empty without a usable ledger).
    pub(crate) lifecycle: Vec<LifecycleRow>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    /// `ruki status` only: the overall verdict about Ruki ([`crate::attention`]).
    pub(crate) verdict: Option<crate::attention::Verdict>,
}

impl Inspection {
    /// Collects everything. Read-only: only `rukibootmgr` read APIs and a metadata lookup of
    /// Ruki's state ledger (read without the lock) are used.
    pub(crate) fn collect(env: &Environment) -> Self {
        let firmware = FirmwareStatus::probe(&env.system, env.vars.as_ref());
        let mounts = match env.system.mounts() {
            Ok(m) => Observation::Present(m),
            Err(e) => io_observation(&e, "/proc/self/mountinfo"),
        };
        let availability = availability(&firmware);
        let (snapshot, identity) = match availability {
            Availability::Available => (
                Some(BootSnapshot::read(env.vars.as_ref())),
                Some(BootIdentity::read(env.vars.as_ref())),
            ),
            Availability::Unavailable(_) => (None, None),
        };
        let entries = snapshot
            .as_ref()
            .map(|s| entry_views(s, env, &mounts))
            .unwrap_or_default();
        let mut lifecycle = Vec::new();
        let ledger = match crate::state::StateView::collect(&env.state).ledger {
            crate::state::LedgerLoad::Absent => LedgerState::NotInitialized,
            crate::state::LedgerLoad::Present(l) => {
                lifecycle = lifecycle_rows(&l, snapshot.as_ref());
                LedgerState::Present {
                    generation: l.generation,
                    builds: l.records().count(),
                }
            }
            crate::state::LedgerLoad::Failed(e) => LedgerState::Unusable(e.code(), e.to_string()),
        };
        let mut inspection = Self {
            firmware,
            availability,
            mounts,
            snapshot,
            identity,
            entries,
            ledger,
            lifecycle,
            diagnostics: Vec::new(),
            verdict: None,
        };
        inspection.diagnostics = diagnose(&inspection);
        inspection
    }

    /// The entry with `index`, if it was found by listing or by reference.
    pub(crate) fn entry(&self, index: BootIndex) -> Option<&EntryView> {
        self.entries.iter().find(|e| e.index() == index)
    }

    /// Diagnostics whose scope is accepted by `filter`.
    pub(crate) fn diagnostics_for(&self, filter: impl Fn(Scope) -> bool) -> Vec<&Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| filter(d.scope))
            .collect()
    }
}

fn io_observation<T>(err: &io::Error, context: &str) -> Observation<T> {
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            Observation::Inaccessible(rukibootmgr::AccessError::from_io(err, context))
        }
        _ => Observation::Unknown(format!("{context}: {err}")),
    }
}

fn availability(fw: &FirmwareStatus) -> Availability {
    match (&fw.efi_boot, &fw.efivarfs) {
        (EfiBoot::NotUefi, _) => Availability::Unavailable(
            "the system was not booted in UEFI mode (/sys/firmware/efi is absent)".into(),
        ),
        (_, EfivarfsMount::NotMounted) => {
            Availability::Unavailable("efivarfs is not mounted at /sys/firmware/efi/efivars".into())
        }
        // Uefi/Unknown boot mode with a mounted (or undeterminable) efivarfs: try to read.
        _ => Availability::Available,
    }
}

fn entry_views(
    snapshot: &BootSnapshot,
    env: &Environment,
    mounts: &Observation<Vec<MountEntry>>,
) -> Vec<EntryView> {
    snapshot
        .entries
        .values()
        .map(|record| {
            let index = record.index;
            let (in_order, order_position) = match &snapshot.boot_order {
                Observation::Present(order) => {
                    let pos = order.0.iter().position(|i| *i == index);
                    (
                        if pos.is_some() {
                            Relation::Yes
                        } else {
                            Relation::No
                        },
                        pos,
                    )
                }
                Observation::Missing => (Relation::No, None),
                _ => (Relation::Unknown, None),
            };
            let resolution = match &record.load_option {
                Some(Ok(lo)) => Some(resolve(lo, &env.system, mounts)),
                _ => None,
            };
            EntryView {
                record: record.clone(),
                is_current: Relation::from_index(&snapshot.boot_current, index),
                is_next: Relation::from_index(&snapshot.boot_next, index),
                in_order,
                order_position,
                resolution,
            }
        })
        .collect()
}

struct Sink(Vec<Diagnostic>);

impl Sink {
    fn push(&mut self, severity: Severity, code: &'static str, scope: Scope, message: String) {
        self.0.push(Diagnostic {
            severity,
            code,
            scope,
            message,
        });
    }

    /// Reports a non-present, non-missing observation as a warning.
    fn unreadable<T>(&mut self, scope: Scope, what: &str, obs: &Observation<T>) {
        let (code, detail) = match obs {
            Observation::Present(_) | Observation::Missing => return,
            Observation::Inaccessible(e) => ("variable_inaccessible", e.detail.clone()),
            Observation::Invalid(r) => ("variable_invalid", r.clone()),
            Observation::Unsupported(r) => ("variable_unsupported", r.clone()),
            Observation::Unknown(r) => ("variable_unknown", r.clone()),
        };
        self.push(
            Severity::Warning,
            code,
            scope,
            format!("{what} is {}: {detail}", obs.state()),
        );
    }
}

fn diagnose(i: &Inspection) -> Vec<Diagnostic> {
    let mut s = Sink(Vec::new());
    diagnose_environment(i, &mut s);
    if let Some(snap) = &i.snapshot {
        diagnose_boot_variables(snap, i, &mut s);
    }
    for e in &i.entries {
        diagnose_entry(e, &mut s);
    }
    diagnose_identity(i, &mut s);
    diagnose_running_build(i, &mut s);
    match &i.ledger {
        LedgerState::NotInitialized | LedgerState::Present { .. } => {}
        LedgerState::Unusable(_, detail) => s.push(
            Severity::Warning,
            "state_ledger_unusable",
            Scope::Management,
            format!("The state of Ruki could not be read, so updates are blocked: {detail}"),
        ),
    }
    s.0
}

fn diagnose_environment(i: &Inspection, s: &mut Sink) {
    let env = Scope::Environment;
    if let Availability::Unavailable(reason) = &i.availability {
        s.push(
            Severity::Error,
            "efi_unavailable",
            env,
            format!("The EFI variables are not available: {reason}"),
        );
    }
    if let EfiBoot::Unknown(r) = &i.firmware.efi_boot {
        s.push(
            Severity::Warning,
            "efi_mode_unknown",
            env,
            format!("could not determine the boot mode: {r}"),
        );
    }
    match &i.firmware.efivarfs {
        EfivarfsMount::Mounted {
            read_only: true, ..
        } => s.push(
            Severity::Info,
            "efivarfs_read_only",
            env,
            "efivarfs is mounted read-only".into(),
        ),
        EfivarfsMount::Unknown(r) => s.push(
            Severity::Warning,
            "efivarfs_mount_unknown",
            env,
            format!("could not determine the efivarfs mount state: {r}"),
        ),
        _ => {}
    }
    if !matches!(i.mounts, Observation::Present(_)) {
        s.push(
            Severity::Warning,
            "mount_table_unreadable",
            env,
            format!(
                "The mount table is {}, so mount points are unknown",
                i.mounts.state()
            ),
        );
    }
}

fn diagnose_boot_variables(snap: &BootSnapshot, i: &Inspection, s: &mut Sink) {
    let sc = Scope::BootVariables;
    s.unreadable(sc, "the EFI variable directory listing", &snap.listing);
    if !matches!(snap.listing, Observation::Present(_)) {
        s.push(
            Severity::Warning,
            "entries_incomplete",
            sc,
            "Only the boot entries in BootOrder, BootNext and BootCurrent could be read".into(),
        );
    }
    match &snap.boot_order {
        Observation::Missing => s.push(
            Severity::Warning,
            "boot_order_missing",
            sc,
            "BootOrder is not set, so the firmware chooses what to boot".into(),
        ),
        Observation::Present(o) if o.0.is_empty() => s.push(
            Severity::Warning,
            "boot_order_empty",
            sc,
            "BootOrder is empty, so the firmware chooses what to boot".into(),
        ),
        other => s.unreadable(sc, "BootOrder", other),
    }
    match &snap.boot_current {
        Observation::Missing => s.push(
            Severity::Warning,
            "boot_current_missing",
            sc,
            "BootCurrent is not set, so the entry of this boot is unknown".into(),
        ),
        other => s.unreadable(sc, "BootCurrent", other),
    }
    match &snap.boot_next {
        Observation::Present(n) => {
            let readable = !matches!(i.ledger, LedgerState::Unusable(..));
            s.push(
                Severity::Info,
                "boot_next_set",
                sc,
                boot_next_message(n.0, &boot_next_origin(&i.lifecycle, readable)),
            );
        }
        other => s.unreadable(sc, "BootNext", other),
    }
    for idx in snap.entries_not_in_order() {
        s.push(
            Severity::Info,
            "entry_not_in_boot_order",
            Scope::Entry(idx),
            format!("Boot{idx} exists but is not listed in BootOrder"),
        );
    }
}

/// `running_non_preferred_build`: only when both the booted build and the preferred build are
/// identified without ambiguity (see [`non_preferred`]).
fn diagnose_running_build(i: &Inspection, s: &mut Sink) {
    if let Some(message) = non_preferred(&i.lifecycle).and_then(|n| non_preferred_message(&n)) {
        s.push(
            Severity::Info,
            "running_non_preferred_build",
            Scope::Management,
            message,
        );
    }
}

fn diagnose_entry(e: &EntryView, s: &mut Sink) {
    let idx = e.index();
    let sc = Scope::Entry(idx);
    match &e.record.raw {
        Observation::Present(_) => {}
        Observation::Missing => {
            let mut refs = Vec::new();
            if e.in_order == Relation::Yes {
                refs.push("BootOrder");
            }
            if e.is_next == Relation::Yes {
                refs.push("BootNext");
            }
            if e.is_current == Relation::Yes {
                refs.push("BootCurrent");
            }
            s.push(
                Severity::Warning,
                "dangling_reference",
                sc,
                format!(
                    "Boot{idx} is referenced by {} but the variable does not exist",
                    if refs.is_empty() {
                        "a boot variable".to_owned()
                    } else {
                        refs.join(", ")
                    }
                ),
            );
        }
        other => s.unreadable(sc, &format!("Boot{idx}"), other),
    }
    if let Some(Err(err)) = &e.record.load_option {
        s.push(
            Severity::Warning,
            "entry_undecodable",
            sc,
            format!(
                "Boot{idx} could not be decoded: {} at byte offset {}",
                err.kind, err.offset
            ),
        );
    }
    let Some(Ok(lo)) = &e.record.load_option else {
        return;
    };
    for node in &lo.device_path.nodes {
        if let DevicePathNode::Unknown {
            node_type,
            sub_type,
            data,
        } = node
        {
            s.push(
                Severity::Info,
                "unsupported_device_path_node",
                sc,
                format!(
                    "Boot{idx} contains a device path node this version does not interpret \
                     (type {node_type:#04x}, subtype {sub_type:#04x}, {} bytes)",
                    data.len()
                ),
            );
        }
    }
    if !lo.device_path.trailing.is_empty() || !lo.device_path.end_data.is_empty() {
        s.push(
            Severity::Info,
            "device_path_extra_bytes",
            sc,
            format!(
                "Boot{idx} has extra data in or after the end node ({} + {} bytes)",
                lo.device_path.end_data.len(),
                lo.device_path.trailing.len()
            ),
        );
    }
    if let Some(r) = &e.resolution {
        diagnose_resolution(idx, r, s);
    }
}

fn diagnose_resolution(idx: BootIndex, r: &Resolution, s: &mut Sink) {
    let sc = Scope::Entry(idx);
    if let TargetKind::Unsupported(why) = &r.kind {
        s.push(
            Severity::Info,
            "unsupported_target",
            sc,
            format!("Boot{idx}: target not resolved ({why})"),
        );
    }
    if let Some(p) = &r.partition {
        match &p.partition {
            Observation::Present(_) => match &p.sector_check {
                SectorCheck::Mismatch(m) => s.push(
                    Severity::Warning,
                    "partition_geometry_mismatch",
                    sc,
                    format!(
                        "Boot{idx}: the Hard Drive node does not match the partition table: {m}"
                    ),
                ),
                SectorCheck::Encoded512OnLargerBlocks { logical_block_size } => s.push(
                    Severity::Warning,
                    "partition_geometry_512_units",
                    sc,
                    format!(
                        "Boot{idx}: the Hard Drive node stores 512-byte sector values on a disk \
                         with {logical_block_size}-byte logical blocks"
                    ),
                ),
                SectorCheck::Unknown(m) => s.push(
                    Severity::Info,
                    "partition_geometry_unchecked",
                    sc,
                    format!("Boot{idx}: partition geometry not checked: {m}"),
                ),
                _ => {}
            },
            Observation::Missing => s.push(
                Severity::Warning,
                "partition_not_found",
                sc,
                format!(
                    "Boot{idx}: no partition with {} exists on this system",
                    signature_text(&p.signature)
                ),
            ),
            Observation::Unsupported(r) => s.push(
                Severity::Info,
                "partition_unsupported",
                sc,
                format!("Boot{idx}: partition not resolved: {r}"),
            ),
            other => s.push(
                Severity::Warning,
                "partition_unresolved",
                sc,
                format!(
                    "Boot{idx}: partition is {}: {}",
                    other.state(),
                    observation_detail(other)
                ),
            ),
        }
    }
    if let Some(f) = &r.file {
        diagnose_file(idx, "loader file", &f.efi_path, &f.status, s);
    }
    if let Some(c) = &r.chain {
        diagnose_file(
            idx,
            "second-stage file",
            &c.second_stage.efi_path,
            &c.second_stage.status,
            s,
        );
    }
}

fn diagnose_file(idx: BootIndex, what: &str, path: &str, status: &FileStatus, s: &mut Sink) {
    let sc = Scope::Entry(idx);
    let path = crate::text::clean(path);
    match status {
        FileStatus::Present => {}
        FileStatus::Missing => s.push(
            Severity::Warning,
            "file_missing",
            sc,
            format!("Boot{idx}: {what} {path} does not exist on the partition"),
        ),
        FileStatus::Inaccessible(e) => s.push(
            Severity::Warning,
            "file_inaccessible",
            sc,
            format!(
                "Boot{idx}: {what} {path} could not be checked without root: {}",
                e.detail
            ),
        ),
        FileStatus::Unsupported(r) => s.push(
            Severity::Info,
            "file_unsupported",
            sc,
            format!("Boot{idx}: {what} {path} cannot be checked: {r}"),
        ),
        FileStatus::Unknown(r) => s.push(
            Severity::Warning,
            "file_unknown",
            sc,
            format!("Boot{idx}: {what} {path} could not be checked: {r}"),
        ),
        _ => s.push(
            Severity::Warning,
            "file_unknown",
            sc,
            format!("Boot{idx}: {what} {path}: unrecognised status"),
        ),
    }
}

fn diagnose_identity(i: &Inspection, s: &mut Sink) {
    let sc = Scope::Identity;
    if matches!(i.availability, Availability::Unavailable(_)) {
        return;
    }
    let fw = &i.firmware;
    match &fw.secure_boot {
        Observation::Present(FirmwareFlag::Other(v)) => s.push(
            Severity::Warning,
            "secure_boot_unexpected_value",
            sc,
            format!("The Secure Boot state is unknown (value {v})"),
        ),
        Observation::Present(_) => {}
        Observation::Missing => s.push(
            Severity::Warning,
            "secure_boot_unavailable",
            sc,
            "The firmware does not report a Secure Boot state".into(),
        ),
        other => s.unreadable(sc, "SecureBoot", other),
    }
    s.unreadable(sc, "SetupMode", &fw.setup_mode);
    let Some(id) = &i.identity else {
        return;
    };
    s.unreadable(sc, "StubInfo", &id.stub_info);
    s.unreadable(sc, "StubImageIdentifier", &id.stub_image_identifier);
    s.unreadable(sc, "StubDevicePartUUID", &id.stub_device_part_uuid);
    s.unreadable(sc, "LoaderInfo", &id.loader_info);
    s.unreadable(sc, "LoaderImageIdentifier", &id.loader_image_identifier);
    s.unreadable(sc, "LoaderDevicePartUUID", &id.loader_device_part_uuid);
    if id.stub_info.is_missing() {
        s.push(
            Severity::Info,
            "stub_not_recorded",
            sc,
            "This boot did not use a UKI (StubInfo is not set)".into(),
        );
    }
}

pub(crate) fn signature_text(sig: &PartitionSignature) -> String {
    match sig {
        PartitionSignature::Gpt(g) => format!("PARTUUID {g}"),
        PartitionSignature::Mbr(m) => format!("MBR signature {m:#010x}"),
        PartitionSignature::None => "no partition signature".into(),
        PartitionSignature::Other(t) => format!("signature type {t:#04x}"),
    }
}

pub(crate) fn observation_detail<T>(obs: &Observation<T>) -> String {
    match obs {
        Observation::Present(_) | Observation::Missing => String::new(),
        Observation::Inaccessible(e) => e.detail.clone(),
        Observation::Invalid(r) | Observation::Unsupported(r) | Observation::Unknown(r) => {
            r.clone()
        }
    }
}
