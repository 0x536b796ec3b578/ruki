//! `ruki boot reconcile|confirm|health|rollback|gc`: the rules of the trial lifecycle. Firmware
//! writes are the `boot` module's.
//!
//! Observation classifies a staged or trying build from `BootCurrent`, `BootNext`, the live
//! entry bytes, the stub identity, the command line, the kernel release and the ESP file;
//! `BootCurrent` alone is never enough. Confirmation promotes only the build trying in this boot,
//! only if every health check passes; boot completion is the service manager's own record
//! ([`HEALTH_QUERIES`]), never a unit the confirmation could activate itself.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rukibldr::exec::{CommandRunner, CommandSpec, ExitKind};
use rukibldr::place::{self, EspFile};
use rukibldr::{BuildId, KernelRelease};
use rukibootmgr::Observation;
use rukibootmgr::guid::EFI_GLOBAL_VARIABLE;
use rukibootmgr::snapshot::BootSnapshot;
use rukibootmgr::stub::BootIdentity;
use rukibootmgr::system::SystemRoot;
use rukibootmgr::trust::SHIM_LOCK;
use rukibootmgr::vars::{VarId, VarReader};

use crate::boot::{self, BootDone, Ctx, refuse, st};
use crate::config::HealthPolicy;
use crate::install::{EspTarget, InstallFailure};
use crate::json::Json;
use crate::model::{BuildRef, NonPreferred, lifecycle_rows, non_preferred};
use crate::output::{self, Level, Line, sentence, short, stop};
use crate::state::intent::{BootNextFact, EntryFact};
use crate::state::model::FailureRecord;
use crate::state::{BuildRecord, BuildState};
use crate::workflow::notes;
use crate::{Environment, ExitStatus};

/// How long ago the service manager must have finished starting the system before a trial is
/// confirmed.
pub const SETTLE_SECONDS: u64 = 120;
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// The exact `systemctl` argument lists `boot confirm` uses, and nothing else. Both read state
/// of the service manager itself; neither names a unit, starts anything or waits.
///
/// Boot completion is the manager's own record that its startup transaction ended
/// (`FinishTimestampMonotonic`, logged as "Startup finished in …") together with its
/// `SystemState`. `boot-complete.target` is deliberately **not** asked: it is a synchronisation
/// point that any unit requiring it activates, so a confirmation service that requires it would
/// make that check pass merely by starting (a self-fulfilling check).
pub const HEALTH_QUERIES: [&[&str]; 2] = [
    &[
        "show",
        "--property=SystemState",
        "--property=FinishTimestampMonotonic",
    ],
    &[
        "list-units",
        "--state=failed",
        "--no-legend",
        "--plain",
        "--no-pager",
    ],
];

/// What happened to a staged trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Classification {
    /// Staged in this boot: no reboot has happened yet.
    Pending,
    /// The running system is the trial, by every identity check.
    Trying,
    /// The firmware did not consume `BootNext`: it still points at the entry after a reboot.
    NotTried,
    /// Another component took the next boot (a foreign `BootNext`, or a firmware update).
    Preempted,
    /// `BootNext` was consumed, but the running system is not the trial.
    FellBack,
    /// `BootCurrent` is the trial entry, but an identity check failed.
    Mismatch,
    /// The trial ran in an earlier boot and was never confirmed.
    NotConfirmed,
}

impl Classification {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Trying => "trying",
            Self::NotTried => "not_tried",
            Self::Preempted => "preempted",
            Self::FellBack => "fell_back",
            Self::Mismatch => "mismatch",
            Self::NotConfirmed => "not_confirmed",
        }
    }

    /// The ledger state the build moves to, if it changes.
    fn target(self) -> Option<BuildState> {
        match self {
            Self::Pending | Self::NotTried => None,
            Self::Trying => Some(BuildState::Trying),
            Self::Preempted => Some(BuildState::Preempted),
            Self::FellBack => Some(BuildState::FellBack),
            Self::Mismatch => Some(BuildState::Mismatch),
            Self::NotConfirmed => Some(BuildState::NotConfirmed),
        }
    }

    /// Whether the outcome needs the user's attention (exit 3).
    fn needs_attention(self) -> bool {
        matches!(
            self,
            Self::Preempted | Self::FellBack | Self::Mismatch | Self::NotConfirmed | Self::NotTried
        )
    }
}

/// The observed facts a classification is made from. All of them are determined: an
/// unreadable variable never reaches this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrialFacts {
    /// The record's boot id is this boot's.
    pub(crate) same_boot: bool,
    /// `BootCurrent` (`None`: the variable does not exist).
    pub(crate) boot_current: Option<u16>,
    /// `BootNext` (`None`: not set).
    pub(crate) boot_next: Option<u16>,
    /// The identity checks that failed (meaningful when `BootCurrent` is the entry).
    pub(crate) identity_failures: Vec<&'static str>,
    /// A firmware update appears to be pending or to have used this boot.
    pub(crate) update_marker: bool,
}

/// Classifies a `staged` or `trying` build whose entry is `index`. `None` for other states.
pub(crate) fn classify(state: BuildState, index: u16, f: &TrialFacts) -> Option<Classification> {
    match state {
        BuildState::Trying if f.same_boot => Some(Classification::Trying),
        BuildState::Trying => Some(Classification::NotConfirmed),
        BuildState::Staged if f.same_boot => Some(Classification::Pending),
        BuildState::Staged => Some(if f.boot_current == Some(index) {
            if f.identity_failures.is_empty() {
                Classification::Trying
            } else {
                Classification::Mismatch
            }
        } else {
            match f.boot_next {
                Some(n) if n == index => Classification::NotTried,
                Some(_) => Classification::Preempted,
                None if f.update_marker => Classification::Preempted,
                None => Classification::FellBack,
            }
        }),
        _ => None,
    }
}

/// Facts about the running system that do not come from EFI variables.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Running {
    /// `/proc/cmdline`.
    pub(crate) cmdline: Option<String>,
    /// `/proc/sys/kernel/osrelease`.
    pub(crate) osrelease: Option<String>,
}

impl Running {
    pub(crate) fn read(system: &SystemRoot) -> Self {
        let read = |p: &str| {
            std::fs::read_to_string(system.path(Path::new(p)))
                .ok()
                .map(|s| s.trim().to_owned())
        };
        Self {
            cmdline: read("/proc/cmdline"),
            osrelease: read("/proc/sys/kernel/osrelease"),
        }
    }
}

/// The executed-image identity checks for a build whose entry is `BootCurrent`.
/// Returns the codes of the checks that failed or could not be made; empty means the running
/// system is this build.
pub(crate) fn identity_failures(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    rec: &BuildRecord,
    running: &Running,
) -> Vec<&'static str> {
    let mut failed = Vec::new();
    let (Some(index), Some(bytes), Some(esp_path), Some(sha)) = (
        rec.entry,
        rec.entry_bytes.as_ref(),
        rec.esp_path.as_ref(),
        rec.sha256,
    ) else {
        return vec!["record_incomplete"];
    };
    match boot::entry_fact(ctx.store, index) {
        EntryFact::Bytes(live) if &live == bytes => {}
        _ => failed.push("entry_changed"),
    }
    let vars: &dyn VarReader = ctx.store;
    match BootIdentity::read(vars).stub_image_identifier {
        Observation::Present(id) if id.eq_ignore_ascii_case(esp_path.as_str()) => {}
        Observation::Present(_) => failed.push("stub_image_mismatch"),
        _ => failed.push("stub_image_unknown"),
    }
    let token = format!("ruki.uki={}", rec.id);
    match &running.cmdline {
        Some(c) if c.split_whitespace().any(|t| t == token) => {}
        Some(_) => failed.push("cmdline_token_missing"),
        None => failed.push("cmdline_unreadable"),
    }
    match &running.osrelease {
        Some(r) if r == rec.kver.as_str() => {}
        Some(_) => failed.push("kernel_release_mismatch"),
        None => failed.push("kernel_release_unreadable"),
    }
    match place::observe(&esp.mount, esp.device, esp_path.file_name()) {
        EspFile::Present { sha256, .. } if sha256 == sha => {}
        EspFile::Present { .. } => failed.push("esp_file_mismatch"),
        _ => failed.push("esp_file_unverified"),
    }
    failed
}

fn boot_current(ctx: &Ctx<'_>, stage: &'static str) -> Result<Option<u16>, InstallFailure> {
    let vars: &dyn VarReader = ctx.store;
    match BootSnapshot::read(vars).boot_current {
        Observation::Present(i) => Ok(Some(i.0)),
        Observation::Missing => Ok(None),
        other => Err(refuse(
            "firmware_state_unknown",
            stage,
            format!("BootCurrent is {}", other.state()),
        )),
    }
}

fn boot_next(ctx: &Ctx<'_>, stage: &'static str) -> Result<Option<u16>, InstallFailure> {
    match boot::boot_next_fact(ctx.store) {
        BootNextFact::Value(v) => Ok(Some(v)),
        BootNextFact::Absent => Ok(None),
        BootNextFact::Unknown => Err(refuse(
            "firmware_state_unknown",
            stage,
            "BootNext could not be read",
        )),
    }
}

/// One classified build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrialResult {
    pub(crate) build: BuildId,
    pub(crate) kver: KernelRelease,
    pub(crate) index: u16,
    pub(crate) classification: Classification,
    pub(crate) before: BuildState,
    pub(crate) after: BuildState,
    /// Failed identity checks (for `mismatch`).
    pub(crate) details: Vec<&'static str>,
    /// For `preempted`: what the automatic re-staging did (`staged`, `deferred`, or a refusal).
    pub(crate) restage: Option<String>,
}

/// `ruki boot reconcile`: classify every `staged` or `trying` build. Only a preempted trial is
/// re-staged, and only through `boot::stage_core`, which defers rather than overwrite.
pub(crate) fn reconcile_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    running: &Running,
) -> Result<Vec<TrialResult>, InstallFailure> {
    let stage = "reconcile";
    let records: Vec<BuildRecord> = ctx
        .lock
        .open_ledger()
        .map_err(st(stage))?
        .records()
        .filter(|r| {
            matches!(
                r.state,
                BuildState::Staged | BuildState::Trying | BuildState::Preempted
            )
        })
        .cloned()
        .collect();
    let mut out = Vec::new();
    for rec in records {
        let Some(index) = rec.entry else {
            return Err(refuse(
                "ledger_inconsistent",
                stage,
                format!(
                    "build {} is recorded as {} without a boot entry",
                    rec.id, rec.state
                ),
            ));
        };
        let current_boot = ctx.boot_id.as_ref().ok_or_else(|| {
            refuse(
                "boot_id_unavailable",
                stage,
                "this boot's id could not be read",
            )
        })?;
        let current = boot_current(ctx, stage)?;
        let facts = TrialFacts {
            same_boot: rec.boot_id.as_ref() == Some(current_boot),
            boot_current: current,
            boot_next: boot_next(ctx, stage)?,
            identity_failures: if current == Some(index) {
                identity_failures(ctx, esp, &rec, running)
            } else {
                Vec::new()
            },
            update_marker: boot::firmware_update_marker(ctx.store)?.is_some(),
        };
        // A build already recorded as preempted (an earlier boot could not stage it again) is
        // not classified anew: only the re-staging below is attempted.
        let classification = if rec.state == BuildState::Preempted {
            Classification::Preempted
        } else {
            match classify(rec.state, index, &facts) {
                Some(c) => c,
                None => continue,
            }
        };
        let mut after = rec.state;
        if let Some(target) = classification.target()
            && target != rec.state
        {
            let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
            let base = ledger.generation;
            let r = ledger
                .transition(&rec.id, target)
                .map_err(|e| refuse(e.code(), stage, e.to_string()))?;
            if target == BuildState::Trying {
                r.boot_id = Some(current_boot.clone());
            }
            ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
            after = target;
        }
        let mut restage = None;
        if classification == Classification::Preempted {
            match boot::stage_candidate(ctx, esp, &rec.id) {
                Ok(d) => {
                    after = d.state;
                    restage = Some(match &d.deferral {
                        Some((code, _)) => format!("deferred ({code})"),
                        None => d.action.to_owned(),
                    });
                }
                Err(e) if e.status == ExitStatus::Refused => {
                    restage = Some(format!("refused ({})", e.code));
                }
                Err(e) => return Err(e),
            }
        }
        out.push(TrialResult {
            build: rec.id,
            kver: rec.kver.clone(),
            index,
            classification,
            before: rec.state,
            after,
            details: if classification == Classification::Mismatch {
                facts.identity_failures
            } else {
                Vec::new()
            },
            restage,
        });
    }
    Ok(out)
}

/// What `confirm` asks systemd. The host implementation runs `systemctl`; it never waits.
pub(crate) trait SystemdProbe {
    /// The service manager's own view of the boot.
    fn startup(&self) -> Result<Startup, String>;
    /// The names of failed units.
    fn failed_units(&self) -> Result<Vec<String>, String>;
    /// Which failed units count (`health.*` in `/etc/ruki/ruki.conf`; default: boot-critical).
    fn policy(&self) -> HealthPolicy {
        HealthPolicy::default()
    }
    /// With `tpm.unlock = tpm2`, why this boot does not have the TPM2 profile's
    /// protection (root selected by its decrypted device, root volume key measured into PCR 15
    /// and verified by replay). Empty when the profile is off or everything holds.
    fn tpm_reasons(&self) -> Vec<Reason> {
        Vec::new()
    }
}

/// The TPM2 profile checks of a trial (see [`SystemdProbe::tpm_reasons`]).
pub(crate) fn tpm_profile_reasons(system: &SystemRoot, uuid: &str) -> Vec<Reason> {
    use crate::tpm::{measure, profile};
    let root = match profile::root_facts(system) {
        Ok(r) => r,
        Err(e) => return vec![("tpm_root_unknown", e.message)],
    };
    let mut out = Vec::new();
    if root.luks_uuid != uuid {
        out.push((
            "tpm_root_mismatch",
            format!(
                "the root volume is {}, but tpm.root_luks_uuid is {uuid}",
                root.luks_uuid
            ),
        ));
    }
    let cmdline =
        std::fs::read_to_string(system.path(Path::new("/proc/cmdline"))).unwrap_or_default();
    if !profile::cmdline_has_profile(&cmdline, &root.mapper_path(), &root.luks_uuid) {
        out.push((
            "tpm_profile_missing",
            "the kernel command line of this boot lacks the TPM2 settings".into(),
        ));
    }
    let ev = measure::Evidence::read(system);
    match measure::root_verdict(&ev, &root.mapper_name, &root.luks_uuid) {
        measure::Verdict::Verified { .. } => {}
        measure::Verdict::Missing => out.push((
            "tpm_measurement_missing",
            "the TPM did not record the unlocking of the root volume in this boot".into(),
        )),
        measure::Verdict::Unknown(why) => out.push(("tpm_measurement_unknown", why)),
    }
    out
}

/// What the service manager says about its startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Startup {
    /// `SystemState`: `initializing`, `starting`, `running`, `degraded`, `maintenance`,
    /// `stopping`, …
    pub(crate) state: String,
    /// Seconds since the manager finished its startup transaction (`None`: it has not).
    pub(crate) finished_for: Option<u64>,
}

/// A failed health check: a stable code and what was found.
pub(crate) type Reason = (&'static str, String);

fn read_var(ctx: &Ctx<'_>, name: &str, guid: rukibootmgr::guid::Guid) -> Observation<Vec<u8>> {
    match VarId::new(name, guid) {
        Ok(id) => ctx.store.read(&id).map(|v| v.data),
        Err(e) => Observation::Unknown(e.to_string()),
    }
}

/// Secure Boot must be enforcing and shim's validation must not be disabled.
fn secure_boot_reasons(ctx: &Ctx<'_>, out: &mut Vec<Reason>) {
    match read_var(ctx, "SecureBoot", EFI_GLOBAL_VARIABLE) {
        Observation::Present(d) if d == [1] => {}
        Observation::Present(_) | Observation::Missing => {
            out.push(("secure_boot_off", "Secure Boot is off".into()));
        }
        other => out.push((
            "secure_boot_unknown",
            format!("SecureBoot is {}", other.state()),
        )),
    }
    match read_var(ctx, "MokSBStateRT", SHIM_LOCK) {
        Observation::Missing => {}
        Observation::Present(d) if d.iter().all(|b| *b == 0) => {}
        Observation::Present(_) => out.push((
            "shim_validation_disabled",
            "shim does not verify boot images (MokSBStateRT is set)".into(),
        )),
        other => out.push((
            "secure_boot_unknown",
            format!("MokSBStateRT is {}", other.state()),
        )),
    }
}

fn canonical(system: &SystemRoot, absolute: &str) -> Option<PathBuf> {
    std::fs::canonicalize(system.path(Path::new(absolute))).ok()
}

/// The root file system must be mounted read-write from the device (subvolume) named by
/// `/etc/kernel/cmdline`.
fn root_reasons(system: &SystemRoot, out: &mut Vec<Reason>) {
    let mut fail = |code, msg: String| out.push((code, msg));
    let Ok(cmdline) = std::fs::read_to_string(system.path(Path::new("/etc/kernel/cmdline"))) else {
        return fail(
            "root_unverified",
            "/etc/kernel/cmdline is unreadable".into(),
        );
    };
    let value = |key: &str| {
        cmdline
            .split_whitespace()
            .rev()
            .find_map(|t| t.strip_prefix(key))
    };
    let Some(root) = value("root=") else {
        return fail("root_unverified", "/etc/kernel/cmdline has no root=".into());
    };
    let named = if let Some(u) = root.strip_prefix("UUID=") {
        format!("/dev/disk/by-uuid/{u}")
    } else if let Some(u) = root.strip_prefix("PARTUUID=") {
        format!("/dev/disk/by-partuuid/{u}")
    } else if let Some(l) = root.strip_prefix("LABEL=") {
        format!("/dev/disk/by-label/{l}")
    } else if root.starts_with("/dev/") {
        root.to_owned()
    } else {
        return fail("root_unverified", "the root= form is not supported".into());
    };
    let Ok(mounts) = system.mounts() else {
        return fail(
            "root_unverified",
            "/proc/self/mountinfo is unreadable".into(),
        );
    };
    let Some(m) = mounts
        .iter()
        .rev()
        .find(|m| m.mount_point == Path::new("/"))
    else {
        return fail("root_unverified", "no mount at /".into());
    };
    match (canonical(system, &named), canonical(system, &m.source)) {
        (Some(a), Some(b)) if a == b => {}
        (Some(_), Some(_)) => {
            return fail(
                "root_device_mismatch",
                "/ is not mounted from the device set in /etc/kernel/cmdline".into(),
            );
        }
        _ => {
            return fail(
                "root_unverified",
                "the root device could not be resolved".into(),
            );
        }
    }
    if let Some(flags) = value("rootflags=") {
        let subvol = flags.split(',').find_map(|f| f.strip_prefix("subvol="));
        match subvol {
            Some(s) => {
                let want = Path::new("/").join(s.trim_start_matches('/'));
                if m.root != want {
                    return fail(
                        "root_subvolume_mismatch",
                        "/ is not mounted from the subvolume set in /etc/kernel/cmdline".into(),
                    );
                }
            }
            None if flags.contains("subvolid=") => {
                return fail(
                    "root_unverified",
                    "rootflags=subvolid= cannot be compared".into(),
                );
            }
            None => {}
        }
    }
    if m.is_read_only() {
        fail("root_read_only", "/ is mounted read-only".into());
    }
}

/// Every `/etc/crypttab` entry marked `x-initrd.attach` must be active.
fn crypttab_reasons(system: &SystemRoot, out: &mut Vec<Reason>) {
    match crate::discover::crypttab(system) {
        Observation::Missing => {}
        Observation::Present(entries) => {
            for e in entries
                .iter()
                .filter(|e| e.options.iter().any(|o| o == "x-initrd.attach"))
            {
                let active = !e.name.is_empty()
                    && !e.name.contains('/')
                    && system.path(Path::new("/dev/mapper")).join(&e.name).exists();
                if !active {
                    out.push((
                        "crypttab_volume_inactive",
                        format!("crypttab volume {} is not active", e.name),
                    ));
                }
            }
        }
        other => out.push((
            "crypttab_unreadable",
            format!("/etc/crypttab is {}", other.state()),
        )),
    }
}

/// Boot completion, from the service manager itself. The manager records the end of its startup
/// transaction once, when its job queue first becomes empty; a confirmation job that is part of
/// an unfinished startup keeps that queue non-empty, and nothing a later job does changes the
/// record. So this cannot be satisfied by starting the confirmation.
///
/// Failed units count according to the [`HealthPolicy`]: by default only boot-critical units
/// prevent promotion; the others are reported as `failed_units_tolerated` (not a failure). A
/// `degraded` system state is caused by failed units, so it is judged by them, not by itself.
fn systemd_reasons(probe: &dyn SystemdProbe, out: &mut Vec<Reason>) {
    let startup = probe.startup();
    let failed = probe.failed_units();
    let policy = probe.policy();
    match startup {
        Err(e) => out.push(("systemd_unknown", e)),
        Ok(st) => {
            match (st.state.as_str(), st.finished_for) {
                ("initializing" | "starting", _) | (_, None) => out.push((
                    "startup_not_finished",
                    format!("the system has not finished starting (state {})", st.state),
                )),
                ("running", Some(_)) => {}
                ("degraded", Some(_)) if matches!(&failed, Ok(u) if !u.is_empty()) => {}
                ("degraded", Some(_)) => {
                    out.push(("system_degraded", "the system is degraded".into()))
                }
                (other, Some(_)) => {
                    out.push(("system_not_running", format!("the system state is {other}")))
                }
            }
            if let Some(s) = st.finished_for
                && s < SETTLE_SECONDS
            {
                out.push((
                    "not_settled",
                    format!(
                        "the system finished starting {s} s ago, {SETTLE_SECONDS} s are required"
                    ),
                ));
            }
        }
    }
    match failed {
        Ok(units) => {
            let (blocking, tolerated): (Vec<String>, Vec<String>) =
                units.into_iter().partition(|u| policy.blocks(u));
            if !blocking.is_empty() {
                out.push((
                    "failed_units",
                    format!("failed units: {}", blocking.join(", ")),
                ));
            }
            if !tolerated.is_empty() {
                out.push((
                    TOLERATED,
                    format!(
                        "these failed units are not needed to boot and were ignored: {}",
                        tolerated.join(", ")
                    ),
                ));
            }
        }
        Err(e) => out.push(("systemd_unknown", e)),
    }
}

/// The code of a health observation that is reported but never prevents promotion.
pub(crate) const TOLERATED: &str = "failed_units_tolerated";

/// Every health check except the trial identity. Empty = healthy.
pub(crate) fn health(ctx: &Ctx<'_>, system: &SystemRoot, probe: &dyn SystemdProbe) -> Vec<Reason> {
    let mut out = Vec::new();
    secure_boot_reasons(ctx, &mut out);
    root_reasons(system, &mut out);
    crypttab_reasons(system, &mut out);
    systemd_reasons(probe, &mut out);
    out
}

/// [`SystemdProbe`] through `/usr/bin/systemctl`. Each query is one short, non-waiting call
/// whose output goes to a new file in Ruki's scratch directory (`/run/ruki/scratch`, a tmpfs).
pub(crate) struct SystemctlProbe<'a> {
    pub(crate) runner: &'a dyn CommandRunner,
    pub(crate) scratch: PathBuf,
    pub(crate) system: &'a SystemRoot,
    pub(crate) calls: Cell<u32>,
    pub(crate) policy: HealthPolicy,
    /// `tpm.root_luks_uuid` when `tpm.unlock = tpm2`.
    pub(crate) tpm_uuid: Option<String>,
}

impl SystemctlProbe<'_> {
    fn systemctl(&self, args: &[&str]) -> Result<(ExitKind, String), String> {
        let program = PathBuf::from(SYSTEMCTL);
        if !self.runner.program_exists(&program) {
            return Err(format!("{SYSTEMCTL} is not installed"));
        }
        let n = self.calls.get();
        self.calls.set(n.saturating_add(1));
        let base = format!("systemctl-{}-{n}", std::process::id());
        let spec = CommandSpec {
            program,
            args: args.iter().map(Into::into).collect(),
            env: vec![("PATH".into(), "/usr/bin:/usr/sbin".into())],
            stdout: self.scratch.join(format!("{base}.out")),
            stderr: self.scratch.join(format!("{base}.err")),
            timeout: Some(Duration::from_secs(30)),
            new_process_group: true,
        };
        let outcome = self
            .runner
            .run(&spec)
            .map_err(|e| format!("systemctl {}: {e}", args.join(" ")))?;
        if outcome.timed_out {
            return Err(format!("systemctl {} timed out", args.join(" ")));
        }
        let text = std::fs::read_to_string(&spec.stdout)
            .map_err(|e| format!("systemctl {}: output unreadable: {e}", args.join(" ")))?;
        Ok((outcome.status, text))
    }
}

impl SystemdProbe for SystemctlProbe<'_> {
    fn policy(&self) -> HealthPolicy {
        self.policy.clone()
    }

    fn tpm_reasons(&self) -> Vec<Reason> {
        self.tpm_uuid
            .as_deref()
            .map(|u| tpm_profile_reasons(self.system, u))
            .unwrap_or_default()
    }

    fn startup(&self) -> Result<Startup, String> {
        let [query, _] = HEALTH_QUERIES;
        let (status, text) = self.systemctl(query)?;
        if status != ExitKind::Code(0) {
            return Err(format!("systemctl show ended with {status}"));
        }
        let value = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .map(str::trim)
        };
        let state = value("SystemState")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "the service manager did not report SystemState".to_owned())?;
        let finished_us: u64 = value("FinishTimestampMonotonic")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| {
                "the service manager did not report FinishTimestampMonotonic".to_owned()
            })?;
        let finished_for = if finished_us == 0 {
            None
        } else {
            let uptime = std::fs::read_to_string(self.system.path(Path::new("/proc/uptime")))
                .map_err(|e| format!("/proc/uptime: {e}"))?;
            let now_s: u64 = uptime
                .split(['.', ' '])
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| "unexpected /proc/uptime".to_owned())?;
            let finished_s = finished_us / 1_000_000;
            // A finish time after "now" is not a fact to build on.
            Some(now_s.checked_sub(finished_s).ok_or_else(|| {
                "the startup finish time is later than the current uptime".to_owned()
            })?)
        };
        Ok(Startup {
            state: state.to_owned(),
            finished_for,
        })
    }

    fn failed_units(&self) -> Result<Vec<String>, String> {
        let [_, query] = HEALTH_QUERIES;
        let (status, text) = self.systemctl(query)?;
        if status != ExitKind::Code(0) {
            return Err(format!("systemctl list-units ended with {status}"));
        }
        Ok(text
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .map(str::to_owned)
            .collect())
    }
}

/// Whether `confirm_core` may act on its evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmMode {
    /// `ruki boot confirm`: record a failure, or promote.
    Promote,
    /// `ruki boot health`: evaluate and report only.
    CheckOnly,
}

/// The result of `ruki boot confirm` or `ruki boot health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Confirmed {
    /// `promoted`, `not_promoted`, `nothing_to_confirm`; for `boot health`: `healthy`,
    /// `unhealthy`, `nothing_to_confirm`.
    pub(crate) action: &'static str,
    pub(crate) build: Option<BuildId>,
    /// Why the build was not promoted.
    pub(crate) reasons: Vec<Reason>,
    /// Observations that did not prevent promotion (tolerated failed units).
    pub(crate) notes: Vec<Reason>,
    /// The promotion, if it happened.
    pub(crate) promoted: Option<BootDone>,
}

/// `ruki boot confirm`: promote the build that is `trying` in this boot if, and only if, its
/// identity still holds and every health check passes.
pub(crate) fn confirm_core(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    system: &SystemRoot,
    running: &Running,
    probe: &dyn SystemdProbe,
    mode: ConfirmMode,
) -> Result<Confirmed, InstallFailure> {
    let stage = "confirm";
    let trying: Vec<BuildRecord> = ctx
        .lock
        .open_ledger()
        .map_err(st(stage))?
        .records()
        .filter(|r| r.state == BuildState::Trying)
        .cloned()
        .collect();
    let rec = match trying.as_slice() {
        [] => {
            return Ok(Confirmed {
                action: "nothing_to_confirm",
                build: None,
                reasons: Vec::new(),
                notes: Vec::new(),
                promoted: None,
            });
        }
        [one] => one,
        _ => {
            return Err(refuse(
                "ledger_inconsistent",
                stage,
                "more than one trial boot is recorded",
            ));
        }
    };
    if ctx.boot_id.is_none() || rec.boot_id != ctx.boot_id {
        return Err(refuse(
            "trial_not_in_this_boot",
            stage,
            format!(
                "the trial boot of build {} was an earlier boot. Run `sudo ruki boot reconcile`",
                short(&rec.id)
            ),
        ));
    }
    let mut reasons: Vec<Reason> = Vec::new();
    if boot_current(ctx, stage)? != rec.entry {
        reasons.push((
            "not_running_trial",
            "this boot did not use the boot entry of the trial".into(),
        ));
    }
    for code in identity_failures(ctx, esp, rec, running) {
        reasons.push((
            code,
            format!("the running system could not be identified as this build ({code})"),
        ));
    }
    let (notes, blocking): (Vec<Reason>, Vec<Reason>) = health(ctx, system, probe)
        .into_iter()
        .partition(|(code, _)| *code == TOLERATED);
    reasons.extend(blocking);
    reasons.extend(probe.tpm_reasons());
    if mode == ConfirmMode::CheckOnly {
        // `ruki boot health`: the same evaluation, and nothing else. No ledger record, no
        // intent, no firmware write, whatever the result.
        return Ok(Confirmed {
            action: if reasons.is_empty() {
                "healthy"
            } else {
                "unhealthy"
            },
            build: Some(rec.id),
            reasons,
            notes,
            promoted: None,
        });
    }
    if let Some((code, _)) = reasons.first() {
        // Durable and inspectable: the unit's exit status is not the only record.
        let mut ledger = ctx.lock.open_ledger().map_err(st(stage))?;
        let base = ledger.generation;
        let parse = |s: &str| {
            s.parse().map_err(|e: String| {
                InstallFailure::new("internal_error", stage, e, ExitStatus::Fatal)
            })
        };
        let failure = FailureRecord {
            kver: rec.kver.clone(),
            stage: parse("health")?,
            code: parse(code)?,
            build: Some(rec.id),
            inputs: rec.inputs,
        };
        // `--wait` asks again later: an unchanged reason is not committed again.
        if ledger.failure(&rec.kver) != Some(&failure) {
            ledger.set_failure(failure);
            ctx.lock.commit(base, &mut ledger).map_err(st(stage))?;
        }
        return Ok(Confirmed {
            action: "not_promoted",
            build: Some(rec.id),
            reasons,
            notes,
            promoted: None,
        });
    }
    let done = boot::promote_core(ctx, esp, &rec.id, "promoted", None)?;
    Ok(Confirmed {
        action: "promoted",
        build: Some(rec.id),
        reasons,
        notes,
        promoted: Some(done),
    })
}

/// Whether `ruki boot confirm --wait` has a trial to wait for: a build `trying` in this boot,
/// which `ruki boot reconcile` (ordered before the confirmation service) recorded. Read without
/// the lock from the committed ledger. Without such a build, every attempt would end the same way
/// whenever it ran ("nothing to confirm", or a refusal), so the settle delay is skipped. Anything
/// uncertain (an unreadable ledger, an unknown boot id) keeps the full schedule.
pub(crate) fn trial_awaits_confirmation(
    ledger: &crate::state::LedgerLoad,
    boot: Option<&crate::state::BootId>,
) -> bool {
    match (ledger, boot) {
        (crate::state::LedgerLoad::Absent, _) => false,
        (crate::state::LedgerLoad::Present(l), Some(b)) => l
            .records()
            .any(|r| r.state == BuildState::Trying && r.boot_id.as_ref() == Some(b)),
        _ => true,
    }
}

/// `ruki boot rollback`: move the previous good build's entry back to the front of `BootOrder`.
/// The previous good build is the superseded build whose own entry comes first in `BootOrder`
/// (promotion always prepends, so that is the most recently superseded one).
pub(crate) fn rollback_core(ctx: &Ctx<'_>, esp: &EspTarget) -> Result<BootDone, InstallFailure> {
    let stage = "rollback";
    let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let Some(current) = ledger
        .records()
        .find(|r| r.state == BuildState::Good)
        .map(|r| r.id)
    else {
        return Err(refuse(
            "no_good_build",
            stage,
            "there is no default UKI to roll back from",
        ));
    };
    let order =
        boot::boot_order(ctx.store).map_err(|e| refuse("boot_order_unavailable", stage, e))?;
    // A build whose kernel package was removed has no modules any more: never a rollback
    // target. A rejected build is never one either (it is not `superseded`). The superseded
    // build that comes first in BootOrder is preferred; if none is in BootOrder (for example
    // after `ruki disable`/`enable` or a firmware that dropped it), the one garbage collection
    // keeps.
    let previous = rollback_choice(&ledger, &order);
    let Some(build) = previous else {
        return Err(refuse(
            "no_previous_good",
            stage,
            "there is no earlier UKI whose kernel is still installed",
        ));
    };
    let mut done = boot::promote_core(ctx, esp, &build, "rolled_back", Some(&current))?;
    if let Some(note) = tpm_rollback_note(&ledger, &build) {
        done.reconciled.push(note);
    }
    // The rejected build must not stay a fallback of the firmware. Its entry and file are kept
    // (it may be the running system); garbage collection retires them later.
    match boot::demote_core(ctx, &current, stage) {
        Ok(true) => done.reconciled.push(format!(
            "build {} was removed from the boot order and will not be used again",
            short(&current)
        )),
        Ok(false) => done
            .reconciled
            .push(format!("build {} will not be used again", short(&current))),
        Err(f) => done.reconciled.push(format!(
            "build {} is still in the boot order: {}",
            short(&current),
            f.message
        )),
    }
    Ok(done)
}

/// A rollback to a build signed with another key than the active one cannot use the
/// TPM2 slot (PCR 7 records the certificate that verified the UKI): say so, never silently.
pub(crate) fn tpm_rollback_note(ledger: &crate::state::Ledger, target: &BuildId) -> Option<String> {
    let slot = ledger.tpm.as_ref()?.tpm_slot?;
    let active = ledger
        .signers()
        .find(|s| s.phase == crate::state::SignerPhase::Active)?
        .cert;
    let cert = ledger.get(target)?.cert;
    (cert != Some(active)).then(|| {
        format!(
            "build {} is signed with a previous key, so the TPM2 (keyslot {slot}) cannot unlock the \
             root volume and every boot asks for the passphrase",
            short(target)
        )
    })
}

/// The rollback target `ruki boot rollback` uses and garbage collection keeps: the superseded
/// build (kernel installed) that comes first in `BootOrder` (promotion prepends, so that is the
/// most recently superseded one); if none is in `BootOrder`, [`rollback_target`]. Using one rule
/// for both means collection never retires the build a rollback would choose (entry indexes
/// are reused, so they say nothing about recency).
#[must_use]
pub(crate) fn rollback_choice(ledger: &crate::state::Ledger, order: &[u16]) -> Option<BuildId> {
    ledger
        .records()
        .filter(|r| r.state == BuildState::Superseded && !r.kernel_removed)
        .filter_map(|r| {
            let pos = order.iter().position(|i| Some(*i) == r.entry)?;
            Some((pos, r.id))
        })
        .min_by_key(|(pos, _)| *pos)
        .map(|(_, id)| id)
        .or_else(|| rollback_target(ledger))
}

/// The superseded build kept as the rollback target when none is in `BootOrder`: the newest (rpm
/// order) whose kernel is installed and which has a boot entry.
#[must_use]
pub(crate) fn rollback_target(ledger: &crate::state::Ledger) -> Option<BuildId> {
    ledger
        .records()
        .filter(|r| r.state == BuildState::Superseded && !r.kernel_removed && r.entry.is_some())
        .max_by(|a, b| {
            crate::vercmp::cmp_kver(&a.kver, &b.kver).then_with(|| a.entry.cmp(&b.entry))
        })
        .map(|r| r.id)
}

/// A build that is installed but has not had its trial yet.
pub(crate) fn untried(s: BuildState) -> bool {
    matches!(
        s,
        BuildState::Installed
            | BuildState::Registered
            | BuildState::Deferred
            | BuildState::Preempted
    )
}

/// The build that should have the next trial: the build of the **newest** kernel
/// release (rpm order) that has not been tried yet or is staged or trying, whose kernel is
/// installed, and which is not older than the `good` build (a rebuild of the good kernel counts).
/// Ties prefer a trying, then a staged build, then the most recently registered entry.
#[must_use]
pub(crate) fn pick_candidate(ledger: &crate::state::Ledger) -> Option<BuildId> {
    use crate::vercmp::cmp_kver;
    let good = ledger.records().find(|r| r.state == BuildState::Good);
    let rank = |r: &BuildRecord| match r.state {
        BuildState::Trying => 2,
        BuildState::Staged => 1,
        _ => 0,
    };
    ledger
        .records()
        .filter(|r| {
            (untried(r.state) || matches!(r.state, BuildState::Staged | BuildState::Trying))
                && !r.kernel_removed
        })
        .filter(|r| good.is_none_or(|g| cmp_kver(&r.kver, &g.kver) != std::cmp::Ordering::Less))
        .max_by(|a, b| {
            cmp_kver(&a.kver, &b.kver)
                .then_with(|| rank(a).cmp(&rank(b)))
                .then_with(|| a.entry.cmp(&b.entry))
        })
        .map(|r| r.id)
}

/// Stages the next candidate at boot, if no trial is pending (a deferred or replaced candidate,
/// or one whose staging failed earlier). Nothing is written when `BootNext` is taken or a
/// firmware update is pending: the build is deferred again.
pub(crate) fn stage_pending_candidate(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
) -> Result<Option<BootDone>, InstallFailure> {
    let ledger = ctx.lock.open_ledger().map_err(st("stage"))?;
    if ledger
        .records()
        .any(|r| matches!(r.state, BuildState::Staged | BuildState::Trying))
    {
        return Ok(None);
    }
    let Some(c) = pick_candidate(&ledger) else {
        return Ok(None);
    };
    if !ledger
        .get(&c)
        .is_some_and(|r| matches!(r.state, BuildState::Registered | BuildState::Deferred))
    {
        return Ok(None);
    }
    boot::stage_candidate(ctx, esp, &c).map(Some)
}

/// Which builds garbage collection retires, and why. Pure: the ledger and `BootCurrent` only.
///
/// **Never retired:** the `good` build; the build whose entry is `BootCurrent` (the running
/// system); a `staged` or `trying` build (a trial is pending); a `built` build (in progress).
///
/// **Retired:**
/// - `kernel_removed`: the kernel package is gone, so the UKI would boot without its modules;
/// - `superseded` builds except the newest one (by kernel release) whose kernel is installed,
///   which stays the rollback target;
/// - builds that were never tried and are not the next candidate ([`pick_candidate`]): older
///   than the good build, or replaced by a candidate of a newer (or the same) kernel;
/// - builds that are not newer than the `good` build and did not become good: failed or
///   rejected trials, `signed` and `quarantined` builds. A failed or rejected build of a
///   *newer* kernel is kept: it records that the kernel already had its trial (no automatic
///   retry) and is retired once its kernel is removed or a newer build is good.
#[must_use]
pub(crate) fn gc_plan(
    ledger: &crate::state::Ledger,
    boot_current: Option<u16>,
    boot_order: &[u16],
) -> Vec<(BuildId, &'static str)> {
    use crate::vercmp::cmp_kver;
    use std::cmp::Ordering;
    let good = ledger.records().find(|r| r.state == BuildState::Good);
    let protected = |r: &BuildRecord| {
        matches!(
            r.state,
            BuildState::Good
                | BuildState::Staged
                | BuildState::Trying
                | BuildState::Built
                | BuildState::Retired
        ) || (r.entry.is_some() && r.entry == boot_current)
    };
    // The rollback target: exactly the build `ruki boot rollback` would choose.
    let keep_superseded = rollback_choice(ledger, boot_order).or_else(|| {
        ledger
            .records()
            .filter(|r| r.state == BuildState::Superseded && !r.kernel_removed)
            .max_by(|a, b| cmp_kver(&a.kver, &b.kver).then_with(|| a.entry.cmp(&b.entry)))
            .map(|r| r.id)
    });
    let candidate = pick_candidate(ledger);
    let mut out = Vec::new();
    for r in ledger.records().filter(|r| !protected(r)) {
        let not_newer = |g: &BuildRecord| cmp_kver(&r.kver, &g.kver) != Ordering::Greater;
        let reason = if r.kernel_removed {
            Some("kernel_removed")
        } else if r.state == BuildState::Superseded {
            (Some(r.id) != keep_superseded).then_some("superseded")
        } else if untried(r.state) {
            if Some(r.id) == candidate {
                None
            } else if good.is_some_and(not_newer) {
                Some("not_newer_than_good")
            } else {
                Some("replaced_candidate")
            }
        } else if let Some(g) = good
            && cmp_kver(&r.kver, &g.kver) != Ordering::Greater
        {
            Some(match r.state {
                BuildState::FellBack
                | BuildState::Mismatch
                | BuildState::NotConfirmed
                | BuildState::Rejected
                | BuildState::Quarantined => "failed_trial",
                _ => "not_newer_than_good",
            })
        } else {
            None
        };
        if let Some(reason) = reason {
            out.push((r.id, reason));
        }
    }
    out
}

/// The result of a garbage collection.
#[derive(Debug, Clone, Default)]
pub(crate) struct GcDone {
    pub(crate) retired: Vec<boot::Retired>,
    /// What could not be retired: `(build, code, message)`; no build when the collection as a
    /// whole could not run.
    pub(crate) skipped: Vec<(Option<BuildId>, &'static str, String)>,
}

/// Retires every build [`gc_plan`] selects. A build that cannot be retired (its entry or file
/// is no longer provably Ruki's, or a write fails) is skipped and reported; the others proceed.
/// An unreadable `BootCurrent` refuses the whole collection (the running build must be known).
pub(crate) fn gc_core(ctx: &Ctx<'_>, esp: &EspTarget) -> Result<GcDone, InstallFailure> {
    let stage = "gc";
    let ledger = ctx.lock.open_ledger().map_err(st(stage))?;
    let mut done = GcDone::default();
    if ledger.disabled {
        return Ok(done);
    }
    let current = boot_current(ctx, stage)?;
    // An unreadable BootOrder only loses the recency signal: the fallback rule still keeps one.
    let order = boot::boot_order(ctx.store).unwrap_or_default();
    for (build, reason) in gc_plan(&ledger, current, &order) {
        match boot::retire_core(ctx, esp, &build, reason) {
            Ok(r) => done.retired.push(r),
            Err(f) => done.skipped.push((Some(build), f.code, f.message)),
        }
    }
    Ok(done)
}

/// Which lifecycle command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Reconcile,
    Confirm,
    Health,
    Rollback,
    Gc,
}

impl Verb {
    fn name(self) -> &'static str {
        match self {
            Self::Reconcile => "reconcile",
            Self::Confirm => "confirm",
            Self::Health => "health",
            Self::Rollback => "rollback",
            Self::Gc => "gc",
        }
    }
}

/// What a lifecycle command did.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The classified builds, the booted Ruki build when it is none of them and not `good`, and
    /// a pending candidate staged after the classification.
    Reconciled(
        Vec<TrialResult>,
        Option<NonPreferred>,
        Option<Box<BootDone>>,
    ),
    Confirmed(Confirmed),
    RolledBack(BootDone),
    /// `ruki boot gc`: the collection is the result's cleanup.
    Collected,
    /// `ruki disable` is in effect: nothing was done.
    Disabled,
}

/// The result of a lifecycle command.
#[derive(Debug)]
pub(crate) enum LifecycleResult {
    /// The outcome, the reconciliation notes and the garbage collection that followed it.
    Done(Outcome, Vec<String>, Box<GcDone>),
    Failed(InstallFailure),
}

impl LifecycleResult {
    pub(crate) fn status(&self) -> ExitStatus {
        match self {
            Self::Failed(f) => f.status,
            Self::Done(Outcome::Reconciled(list, _, _), _, _) => {
                // A preempted trial that was staged again needs no attention.
                if list.iter().any(|o| {
                    o.classification.needs_attention() && o.restage.as_deref() != Some("staged")
                }) {
                    ExitStatus::Warnings
                } else {
                    ExitStatus::Success
                }
            }
            Self::Done(Outcome::Confirmed(c), _, _)
                if matches!(c.action, "not_promoted" | "unhealthy") =>
            {
                ExitStatus::Warnings
            }
            Self::Done(_, _, gc) if !gc.skipped.is_empty() => ExitStatus::Warnings,
            Self::Done(..) => ExitStatus::Success,
        }
    }
}

/// Runs `ruki boot reconcile|confirm|rollback`.
pub(crate) fn run(verb: Verb, esp_arg: Option<&Path>, env: &Environment) -> LifecycleResult {
    let command = format!("boot {}", verb.name());
    let result = boot::session(env, &command, true, esp_arg, |ctx, esp| {
        let esp = esp.ok_or_else(|| refuse("esp_not_identified", "esp", "no ESP selected"))?;
        let running = Running::read(&env.system);
        if ctx.lock.open_ledger().map_err(st("ledger"))?.disabled && verb != Verb::Health {
            if verb == Verb::Rollback {
                return Err(refuse(
                    "ruki_disabled",
                    "disabled",
                    crate::workflow::DISABLED_TEXT,
                ));
            }
            return Ok((Outcome::Disabled, GcDone::default()));
        }
        match verb {
            Verb::Reconcile => reconcile_core(ctx, esp, &running).and_then(|list| {
                let note = running_note(ctx, &list);
                let staged = stage_pending_candidate(ctx, esp)?.map(Box::new);
                Ok(Outcome::Reconciled(list, note, staged))
            }),
            Verb::Confirm | Verb::Health => {
                let scratch = ctx
                    .lock
                    .scratch_dir()
                    .map_err(|e| InstallFailure::state("confirm", &e))?;
                // A missing configuration means the defaults; an unusable one the strictest policy.
                let loaded = crate::config::load(&env.setup.config, env.setup.owner);
                let tpm_uuid = loaded.as_ref().ok().and_then(|c| {
                    (c.tpm.unlock == crate::config::TpmUnlock::Tpm2)
                        .then(|| c.tpm.root_luks_uuid.clone())
                        .flatten()
                });
                let policy = match loaded {
                    Ok(c) => c.health,
                    Err(crate::config::ConfigError::Missing(_)) => HealthPolicy::default(),
                    Err(_) => HealthPolicy {
                        failed_units: crate::config::FailedUnits::Any,
                        ignore_units: Vec::new(),
                    },
                };
                let probe = SystemctlProbe {
                    runner: env.sign.runner.as_ref(),
                    scratch,
                    system: &env.system,
                    calls: Cell::new(0),
                    policy,
                    tpm_uuid,
                };
                let mode = if verb == Verb::Health {
                    ConfirmMode::CheckOnly
                } else {
                    ConfirmMode::Promote
                };
                confirm_core(ctx, esp, &env.system, &running, &probe, mode).map(Outcome::Confirmed)
            }
            Verb::Rollback => rollback_core(ctx, esp).map(Outcome::RolledBack),
            Verb::Gc => Ok(Outcome::Collected),
        }
        .map(|o| {
            // Garbage collection follows every lifecycle command except a pure evaluation and a
            // rollback (whose rejected build is usually the running one). A failure to collect
            // never fails the command: it is reported, and the next run tries again.
            let gc = match (verb, &o) {
                (Verb::Health | Verb::Rollback, _) => GcDone::default(),
                (Verb::Confirm, Outcome::Confirmed(c)) if c.action == "not_promoted" => {
                    GcDone::default()
                }
                _ => gc_core(ctx, esp).unwrap_or_else(|f| GcDone {
                    retired: Vec::new(),
                    skipped: vec![(None, f.code, f.message)],
                }),
            };
            (o, gc)
        })
    });
    match result {
        Ok(((o, gc), notes)) => LifecycleResult::Done(o, notes, Box::new(gc)),
        Err(e) => LifecycleResult::Failed(e),
    }
}

/// The booted Ruki build when it is not `good` and not one of the builds just classified
/// (those have their own line). Reporting only: reads the ledger and the firmware, and says
/// nothing when either cannot be read or the identification is ambiguous.
fn running_note(ctx: &Ctx<'_>, observed: &[TrialResult]) -> Option<NonPreferred> {
    let ledger = ctx.lock.open_ledger().ok()?;
    let vars: &dyn VarReader = ctx.store;
    let rows = lifecycle_rows(&ledger, Some(&BootSnapshot::read(vars)));
    let note = non_preferred(&rows)?;
    (!observed.iter().any(|o| o.index == note.running.entry)).then_some(note)
}

fn build_ref_json(b: &BuildRef) -> Json {
    Json::Object(vec![
        ("build_id", Json::str(b.build.clone())),
        ("kver", Json::str(b.kver.clone())),
        ("state", Json::str(b.state)),
        ("entry", Json::Str(entry_text(b.entry))),
    ])
}

fn entry_text(i: u16) -> String {
    boot::idx(i)
}

fn done_json(d: &BootDone) -> Json {
    Json::Object(vec![
        ("action", Json::str(d.action)),
        ("build_id", Json::str(d.build.to_string())),
        ("kver", Json::str(d.kver.as_str())),
        ("state", Json::str(d.state.as_str())),
        ("entry", Json::opt(d.index.map(entry_text), Json::Str)),
        ("firmware_changed", Json::Bool(d.firmware_changed)),
        ("ledger_generation", Json::int(d.generation)),
    ])
}

/// The JSON body of a lifecycle command.
pub(crate) fn json_body(o: &LifecycleResult) -> Vec<(&'static str, Json)> {
    let notes = |n: &[String]| Json::Array(n.iter().map(|s| Json::str(s.clone())).collect());
    let codes = |c: &[&'static str]| Json::Array(c.iter().map(|s| Json::str(*s)).collect());
    match o {
        LifecycleResult::Done(Outcome::Reconciled(list, note, staged), n, gc) => vec![
            ("candidate_staged", Json::opt(staged.as_deref(), done_json)),
            (
                "running_non_preferred",
                Json::opt(note.as_ref(), |np| {
                    Json::Object(vec![
                        ("build", build_ref_json(&np.running)),
                        (
                            "preferred",
                            Json::opt(np.preferred.as_ref(), build_ref_json),
                        ),
                    ])
                }),
            ),
            (
                "observations",
                Json::Array(
                    list.iter()
                        .map(|o| {
                            Json::Object(vec![
                                ("build_id", Json::str(o.build.to_string())),
                                ("kver", Json::str(o.kver.as_str())),
                                ("entry", Json::str(entry_text(o.index))),
                                ("classification", Json::str(o.classification.name())),
                                ("state_before", Json::str(o.before.as_str())),
                                ("state_after", Json::str(o.after.as_str())),
                                ("failed_identity_checks", codes(&o.details)),
                                ("restage", Json::opt(o.restage.clone(), Json::Str)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("cleanup", gc_json(gc)),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        LifecycleResult::Done(Outcome::Confirmed(c), n, gc) => vec![
            ("action", Json::str(c.action)),
            (
                "build_id",
                Json::opt(c.build.map(|b| b.to_string()), Json::Str),
            ),
            (
                "reasons",
                Json::Array(
                    c.reasons
                        .iter()
                        .map(|(code, text)| {
                            Json::Object(vec![
                                ("code", Json::str(*code)),
                                ("message", Json::str(text.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "notes",
                Json::Array(
                    c.notes
                        .iter()
                        .map(|(code, text)| {
                            Json::Object(vec![
                                ("code", Json::str(*code)),
                                ("message", Json::str(text.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("promotion", Json::opt(c.promoted.as_ref(), done_json)),
            ("cleanup", gc_json(gc)),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        LifecycleResult::Done(Outcome::RolledBack(d), n, gc) => vec![
            ("rollback", done_json(d)),
            ("verified", Json::Bool(false)),
            ("cleanup", gc_json(gc)),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        LifecycleResult::Done(Outcome::Collected, n, gc) => vec![
            ("cleanup", gc_json(gc)),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        LifecycleResult::Done(Outcome::Disabled, n, _) => vec![
            ("disabled", Json::Bool(true)),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        LifecycleResult::Failed(f) => vec![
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

/// The human-readable report of a lifecycle command.
pub(crate) fn human(verb: Verb, o: &LifecycleResult) -> String {
    output::lines(&report(verb, o))
}

fn report(verb: Verb, o: &LifecycleResult) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    let mut info = |text: String| out.push((Level::Info, text));
    let reconciled: &[String] = match o {
        LifecycleResult::Done(Outcome::Reconciled(list, running, staged), n, _) => {
            if list.is_empty() && staged.is_none() {
                info("No trial boot is pending.".into());
            }
            if let Some(np) = running {
                let preferred = np.preferred.as_ref().map_or_else(String::new, |p| {
                    format!(" The default is kernel {} (build {}).", p.kver, p.short())
                });
                info(format!(
                    "This boot uses kernel {} (build {}), which is not the default.{preferred}",
                    np.running.kver,
                    np.running.short()
                ));
            }
            for t in list {
                out.push(trial_line(t));
            }
            if let Some(d) = staged {
                out.push(match &d.deferral {
                    Some((_, why)) => (
                        Level::Warning,
                        format!("The trial boot of kernel {} is postponed: {why}.", d.kver),
                    ),
                    None => (
                        Level::Info,
                        format!(
                            "The next boot tries kernel {} (build {}).",
                            d.kver,
                            short(&d.build)
                        ),
                    ),
                });
            }
            n
        }
        LifecycleResult::Done(Outcome::Confirmed(c), n, _) => {
            let id = c.build.as_ref().map(short).unwrap_or_default();
            match c.action {
                "healthy" => info(format!("The trial boot is healthy (build {id}).")),
                "unhealthy" => info(format!("The trial boot is not ready (build {id}):")),
                "promoted" => info(format!("Build {id} is now the default.")),
                "not_promoted" => info(format!("Build {id} is not the default yet:")),
                _ => info("No trial boot is running.".into()),
            }
            for (_, text) in &c.reasons {
                info(format!("  {}", sentence(text)));
            }
            out.extend(c.notes.iter().map(|(_, t)| (Level::Note, sentence(t))));
            n
        }
        LifecycleResult::Done(Outcome::RolledBack(d), n, _) => {
            info(format!(
                "The next boot uses the previous default, kernel {} (build {}).",
                d.kver,
                short(&d.build)
            ));
            out.extend(notes(&d.reconciled));
            n
        }
        LifecycleResult::Done(Outcome::Disabled, n, _) => {
            info(sentence(crate::workflow::DISABLED_TEXT));
            n
        }
        LifecycleResult::Done(Outcome::Collected, n, gc) => {
            if gc.retired.is_empty() && gc.skipped.is_empty() {
                info("There are no old builds to remove.".into());
            }
            n
        }
        LifecycleResult::Failed(f) => {
            let what = match verb {
                Verb::Reconcile => "The boot state was not updated",
                Verb::Confirm => "The trial boot was not confirmed",
                Verb::Health => "The trial boot was not checked",
                Verb::Rollback => "The rollback was not done",
                Verb::Gc => "Old builds were not removed",
            };
            out.push((Level::Error, format!("{what}: {}", stop(&f.message))));
            &f.reconciled
        }
    };
    out.extend(notes(reconciled));
    if let LifecycleResult::Done(_, _, gc) = o {
        out.extend(gc_lines(gc));
    }
    out
}

/// What became of one trial.
fn trial_line(t: &TrialResult) -> Line {
    let what = format!("kernel {} (build {})", t.kver, short(&t.build));
    let retry = format!(
        "To try it again, run `sudo ruki boot stage {}` and reboot.",
        short(&t.build)
    );
    match t.classification {
        Classification::Pending => (Level::Info, format!("The next boot tries {what}.")),
        Classification::Trying => (
            Level::Info,
            format!("The trial boot of {what} is running. It is not confirmed yet."),
        ),
        Classification::NotTried => (
            Level::Warning,
            format!("The firmware did not start the trial boot of {what}."),
        ),
        Classification::Preempted => (
            Level::Warning,
            format!(
                "Another boot request replaced the trial boot of {what}. {}",
                match t.restage.as_deref() {
                    Some("staged") => "It is scheduled again for the next boot.".to_owned(),
                    Some(why) => format!("It could not be scheduled again: {why}."),
                    None => String::new(),
                }
            )
            .trim_end()
            .to_owned(),
        ),
        Classification::FellBack => (
            Level::Warning,
            format!(
                "The trial boot of {what} did not start, and the firmware used another entry. {retry}"
            ),
        ),
        Classification::Mismatch => (
            Level::Warning,
            format!(
                "The trial boot of {what} started a different image ({}).",
                t.details.join(", ")
            ),
        ),
        Classification::NotConfirmed => (
            Level::Warning,
            format!(
                "The trial boot of {what} was not confirmed before the system restarted. {retry}"
            ),
        ),
    }
}

/// The JSON of a garbage collection.
pub(crate) fn gc_json(gc: &GcDone) -> Json {
    Json::Object(vec![
        (
            "retired",
            Json::Array(
                gc.retired
                    .iter()
                    .map(|r| {
                        Json::Object(vec![
                            ("build_id", Json::str(r.build.to_string())),
                            ("kver", Json::str(r.kver.as_str())),
                            ("state_before", Json::str(r.from.as_str())),
                            ("reason", Json::str(r.reason)),
                            (
                                "steps",
                                Json::Array(r.steps.iter().map(|s| Json::str(*s)).collect()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "skipped",
            Json::Array(
                gc.skipped
                    .iter()
                    .map(|(b, code, msg)| {
                        Json::Object(vec![
                            ("build_id", Json::opt(b.map(|b| b.to_string()), Json::Str)),
                            ("code", Json::str(*code)),
                            ("message", Json::str(msg.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// The lines of a garbage collection (empty when nothing happened).
pub(crate) fn gc_lines(gc: &GcDone) -> Vec<Line> {
    let mut out: Vec<Line> = gc
        .retired
        .iter()
        .map(|r| {
            (
                Level::Info,
                format!(
                    "Removed the {} UKI of kernel {} (build {}).",
                    if r.reason == "purged" {
                        "installed"
                    } else {
                        "old"
                    },
                    r.kver,
                    short(&r.build)
                ),
            )
        })
        .collect();
    out.extend(gc.skipped.iter().map(|(b, _, msg)| {
        (
            Level::Warning,
            match b {
                Some(b) => format!("Build {} was not removed: {}", short(b), stop(msg)),
                None => format!("Old builds were not removed: {}", stop(msg)),
            },
        )
    }));
    out
}

#[cfg(test)]
#[path = "../tests/unit/lifecycle.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/gc.rs"]
mod gc_tests;
