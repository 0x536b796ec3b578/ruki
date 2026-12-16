//! TPM2 unlocking of the LUKS2 root volume.
//!
//! `systemd-cryptenroll` and `cryptsetup` run attached to the terminal and are never captured:
//! they handle the recovery key and passphrases. Every result is verified from the LUKS2 header.
//! Ruki never handles a secret, writes TPM state or wipes a passphrase or recovery slot.
//!
//! Policy: PCR 7 (Secure Boot policy and the certificate that verified the UKI) and PCR 15 = 0,
//! so the key unseals only in the initrd before the root volume is measured. Never PCR 1 (Ruki
//! changes boot variables) and never PCR 4 or 11 (every build changes them).

pub(crate) mod jsonin;
pub(crate) mod luks;
pub(crate) mod measure;
pub(crate) mod profile;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rukibldr::Sha256Digest;
use rukibldr::exec::{CommandRunner, CommandSpec, ExitKind};
use rukibootmgr::Observation;
use rukibootmgr::firmware::{FirmwareFlag, FirmwareStatus};

use crate::config::{self, RukiConfig, TpmUnlock};
use crate::install::LOCK_TIMEOUT;
use crate::json::Json;
use crate::output::{self, Fields, Level, count, sentence, short, state_name};
use crate::state::{BootId, BuildRecord, BuildState, Ledger, StateLock, TpmPending, TpmRecord};
use crate::{Environment, ExitStatus};

use luks::{Metadata, TOKEN_RECOVERY, TOKEN_TPM2};
use measure::{Evidence, PcrCheck, Verdict};
use profile::RootFacts;

/// `cryptsetup` (Fedora merged `/usr/sbin` into `/usr/bin`).
pub(crate) const CRYPTSETUP: &str = "/usr/bin/cryptsetup";
/// `systemd-cryptenroll` (package `systemd-udev`).
pub(crate) const CRYPTENROLL: &str = "/usr/bin/systemd-cryptenroll";
/// `tpm2_getcap` (package `tpm2-tools`; optional, lockout read-out only).
pub(crate) const TPM2_GETCAP: &str = "/usr/bin/tpm2_getcap";
/// The only PCR binding Ruki enrolls.
pub(crate) const POLICY: &str = "7+15";
/// The `--tpm2-pcrs` argument for [`POLICY`].
pub(crate) const PCRS_ARG: &str =
    "--tpm2-pcrs=7+15:sha256=0000000000000000000000000000000000000000000000000000000000000000";
/// systemd-stub's measured-boot marker (vendor GUID 4a67b082-…).
const STUB_PCR_VAR: &str =
    "/sys/firmware/efi/efivars/StubPcrKernelImage-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
/// The public area of the storage root key systemd-tpm2-setup created or found at boot.
pub(crate) const SRK_PUBLIC: &str = "/run/systemd/tpm2-srk-public-key.tpm2b_public";
/// The persistent handle systemd uses for the SRK.
pub(crate) const SRK_HANDLE: &str = "0x81000001";
/// Header backups taken before every header change.
pub(crate) const BACKUP_DIR: &str = "luks";
/// coreutils `sync`: with file arguments it fsyncs exactly those files (header backups).
const SYNC: &str = "/usr/bin/sync";
/// Reminder interval for re-proving the recovery key.
pub(crate) const RECOVERY_REMINDER_DAYS: usize = 180;

/// The subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmVerb {
    /// `ruki tpm status`.
    Status,
    /// `ruki tpm recovery-key`.
    RecoveryKey,
    /// `ruki tpm test-recovery`.
    TestRecovery,
    /// `ruki tpm enroll [--pin]`.
    Enroll { pin: bool },
    /// `ruki tpm reseal [--pin]`.
    Reseal { pin: bool },
    /// `ruki tpm remove`.
    Remove,
}

impl TpmVerb {
    /// The command name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Status => "tpm status",
            Self::RecoveryKey => "tpm recovery-key",
            Self::TestRecovery => "tpm test-recovery",
            Self::Enroll { .. } => "tpm enroll",
            Self::Reseal { .. } => "tpm reseal",
            Self::Remove => "tpm remove",
        }
    }
}

/// Lockout (dictionary-attack) state from `tpm2_getcap properties-variable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lockout {
    pub(crate) in_lockout: bool,
    pub(crate) counter: u32,
    pub(crate) max_tries: Option<u32>,
}

/// Parses `tpm2_getcap properties-variable` output (YAML-like `key: value` lines).
pub(crate) fn parse_lockout(text: &str) -> Option<Lockout> {
    let value = |key: &str| {
        text.lines()
            .map(str::trim)
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(':')))
            .map(str::trim)
    };
    let num = |v: &str| {
        v.strip_prefix("0x")
            .map_or_else(|| v.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
    };
    Some(Lockout {
        in_lockout: match value("inLockout")? {
            "1" => true,
            "0" => false,
            _ => return None,
        },
        counter: num(value("TPM2_PT_LOCKOUT_COUNTER")?)?,
        max_tries: value("TPM2_PT_MAX_AUTH_FAIL").and_then(num),
    })
}

/// What the host offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capability {
    /// `tpm_version_major` (None: no TPM device).
    pub(crate) version_major: Option<u32>,
    /// `/dev/tpmrm0` exists (the kernel resource manager systemd uses).
    pub(crate) resource_manager: bool,
    /// The SHA-256 PCR bank is exposed.
    pub(crate) sha256_bank: bool,
    pub(crate) secure_boot: Option<bool>,
    pub(crate) setup_mode: Option<bool>,
    /// The running image is a measured UKI (systemd-stub set `StubPcrKernelImage`).
    pub(crate) measured_uki: bool,
    pub(crate) lockout: Option<Lockout>,
    /// Whether the TPM holds the SRK persistent handle now (`tpm2_getcap handles-persistent`;
    /// `None` without tpm2-tools). `Some(false)`: the TPM was cleared since boot.
    pub(crate) srk_handle: Option<bool>,
    /// SHA-256 of [`SRK_PUBLIC`] (the SRK at boot).
    pub(crate) srk_public: Option<Sha256Digest>,
}

impl Capability {
    /// Reasons TPM2 unlock is not possible here (empty: supported).
    pub(crate) fn blockers(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        match self.version_major {
            None => out.push(("tpm_absent", "no TPM was found".to_owned())),
            Some(2) => {}
            Some(v) => out.push((
                "tpm_incompatible",
                format!("the TPM has version {v}, but TPM 2.0 is required"),
            )),
        }
        if self.version_major.is_some() && !self.resource_manager {
            out.push((
                "tpm_no_resource_manager",
                "/dev/tpmrm0 is missing".to_owned(),
            ));
        }
        if self.version_major.is_some() && !self.sha256_bank {
            out.push((
                "tpm_no_sha256_bank",
                "the TPM has no active SHA-256 PCR bank".to_owned(),
            ));
        }
        if self.secure_boot != Some(true) {
            out.push(("secure_boot_off", "Secure Boot is not enabled".to_owned()));
        }
        if self.setup_mode != Some(false) {
            out.push(("setup_mode", "the firmware is in Setup Mode".to_owned()));
        }
        out
    }
}

fn flag(o: &Observation<FirmwareFlag>) -> Option<bool> {
    match o {
        Observation::Present(FirmwareFlag::Enabled) => Some(true),
        Observation::Present(FirmwareFlag::Disabled) => Some(false),
        _ => None,
    }
}

pub(crate) fn detect(env: &Environment, scratch: Option<&Path>) -> Capability {
    let sys = &env.system;
    let p = |s: &str| sys.path(Path::new(s));
    let version_major = std::fs::read_to_string(p("/sys/class/tpm/tpm0/tpm_version_major"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let fw = FirmwareStatus::probe(sys, env.vars.as_ref());
    let getcap = |args: &[&str]| {
        scratch.and_then(|dir| {
            let getcap = Path::new(TPM2_GETCAP);
            if !env.sign.runner.program_exists(getcap) {
                return None;
            }
            capture(env.sign.runner.as_ref(), dir, getcap, args).ok()
        })
    };
    let lockout = getcap(&["properties-variable"]).and_then(|out| parse_lockout(&out));
    let srk_handle = getcap(&["handles-persistent"]).map(|out| {
        out.lines()
            .any(|l| l.trim().trim_start_matches("- ") == SRK_HANDLE)
    });
    let srk_public = std::fs::read(p(SRK_PUBLIC))
        .ok()
        .map(|b| Sha256Digest::of_bytes(&b));
    Capability {
        version_major,
        resource_manager: std::fs::symlink_metadata(p("/dev/tpmrm0")).is_ok(),
        sha256_bank: p(measure::PCR_DIR).join("7").exists(),
        secure_boot: flag(&fw.secure_boot),
        setup_mode: flag(&fw.setup_mode),
        measured_uki: std::fs::symlink_metadata(p(STUB_PCR_VAR)).is_ok(),
        lockout,
        srk_handle,
        srk_public,
    }
}

fn tool_env() -> Vec<(OsString, OsString)> {
    vec![
        ("PATH".into(), "/usr/bin:/usr/sbin".into()),
        ("LANG".into(), "C".into()),
    ]
}

fn unique(dir: &Path, stem: &str) -> Result<(PathBuf, PathBuf), String> {
    let tag = rukibldr::BuildId::generate().map_err(|e| e.to_string())?;
    Ok((
        dir.join(format!("{stem}-{tag}.out")),
        dir.join(format!("{stem}-{tag}.err")),
    ))
}

/// Runs a non-secret command with output captured in `dir` (the scratch directory), reads stdout
/// (bounded), and returns it. The capture files are left for the caller's cleanup only when the
/// lock is held ([`capture_locked`]).
fn capture(
    runner: &dyn CommandRunner,
    dir: &Path,
    program: &Path,
    args: &[&str],
) -> Result<String, String> {
    let (out, err) = unique(dir, "tpm")?;
    let spec = CommandSpec {
        program: program.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
        env: tool_env(),
        stdout: out.clone(),
        stderr: err.clone(),
        timeout: Some(Duration::from_secs(60)),
        new_process_group: true,
    };
    let outcome = runner
        .run(&spec)
        .map_err(|e| format!("{}: {e}", program.display()))?;
    let text = rukibldr::exec::read_capture(&out, jsonin::MAX_INPUT)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let stderr = rukibldr::exec::file_tail(&err, 2048);
    if outcome.timed_out {
        return Err(format!("{} timed out", program.display()));
    }
    if !outcome.status.success() {
        return Err(format!(
            "{} failed ({}): {}",
            program.display(),
            outcome.status,
            stderr.trim()
        ));
    }
    if text.truncated {
        return Err(format!("{} printed too much output", program.display()));
    }
    String::from_utf8(text.bytes).map_err(|_| format!("{}: output is not UTF-8", program.display()))
}

/// [`capture`] under the lock, removing the capture files afterwards (LUKS2 metadata contains
/// salts and digests; it must not linger in `/run`).
fn capture_locked(
    env: &Environment,
    lock: &StateLock,
    program: &Path,
    args: &[&str],
) -> Result<String, String> {
    let dir = lock.scratch_dir().map_err(|e| e.to_string())?;
    let before: Vec<PathBuf> = list_dir(&dir);
    let result = capture(env.sign.runner.as_ref(), &dir, program, args);
    for p in list_dir(&dir).into_iter().filter(|p| !before.contains(p)) {
        let _ = lock.remove_scratch_file(&p);
    }
    result
}

fn list_dir(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default()
}

/// Reads the LUKS2 header of `dev`.
pub(crate) fn read_header(
    env: &Environment,
    lock: &StateLock,
    dev: &Path,
) -> Result<Metadata, String> {
    let dev = dev.to_str().ok_or("device path is not UTF-8")?;
    let text = capture_locked(
        env,
        lock,
        Path::new(CRYPTSETUP),
        &["luksDump", "--dump-json-metadata", dev],
    )?;
    luks::parse(&text)
}

/// The running boot as far as the TPM profile is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunningBoot {
    /// The Ruki build that is running (its `ruki.uki=` token), if any.
    pub(crate) build: Option<BuildRecord>,
    /// `/proc/cmdline` has the profile's root selection, measurement and emergency options.
    pub(crate) profile_cmdline: bool,
    pub(crate) boot_id: Option<BootId>,
}

/// How the root volume was unlocked in this boot (the NvPCR `cryptsetup` keyslot record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unlock {
    Tpm2,
    Other(String),
    Unknown,
}

/// The state of the TPM2 unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// TPM2 unlock cannot work on this system.
    Unsupported,
    /// `tpm.unlock = off` and no TPM2 slot.
    Off,
    /// The profile is configured; no verified hardened boot yet.
    ProfilePending,
    /// A hardened boot with a verified measurement is running; ready to enroll.
    ProfileVerified,
    /// As `ProfileVerified`, with an optional recovery key that is not proven.
    RecoveryUnproven,
    /// As `ProfileVerified`, with an optional recovery key that is proven.
    RecoveryProven,
    /// A TPM2 slot is enrolled; automatic unlock not yet observed.
    Enrolled,
    /// This boot was unlocked by the TPM with a verified root measurement.
    Active,
    /// The TPM2 slot exists but did not unlock this boot (PCR change, TPM cleared, …).
    NeedsReseal,
    /// The TPM2 slot is intact, but the TPM refused it because of its dictionary-attack
    /// lockout (wrong PINs). It recovers by itself; resealing does not help.
    Lockout,
    /// TPM2 unlock is enrolled but the protection is not verified in this boot.
    Degraded,
    /// TPM2 unlock is enrolled, and this boot is not a Ruki UKI (for example the GRUB recovery
    /// tier): the TPM is not expected to unlock it (PCR 7 differs).
    FallbackBoot,
    /// An operation did not finish; run any `ruki tpm` command as root to reconcile.
    Pending,
    /// The header holds TPM2 tokens Ruki did not record, or the ledger disagrees with it.
    Inconsistent,
}

impl State {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Off => "off",
            Self::ProfilePending => "profile_pending",
            Self::ProfileVerified => "profile_verified",
            Self::RecoveryUnproven => "recovery_unproven",
            Self::RecoveryProven => "recovery_proven",
            Self::Enrolled => "enrolled",
            Self::Active => "active",
            Self::NeedsReseal => "needs_reseal",
            Self::Lockout => "lockout",
            Self::Degraded => "degraded",
            Self::FallbackBoot => "fallback_boot",
            Self::Pending => "pending",
            Self::Inconsistent => "inconsistent",
        }
    }
}

/// Everything known about the TPM2 unlock.
#[derive(Debug, Clone)]
pub(crate) struct View {
    pub(crate) is_root: bool,
    pub(crate) config: Result<RukiConfig, config::ConfigError>,
    pub(crate) capability: Capability,
    pub(crate) root: Result<RootFacts, profile::ProfileError>,
    pub(crate) header: Result<Metadata, String>,
    pub(crate) ledger: Result<Ledger, String>,
    pub(crate) running: RunningBoot,
    pub(crate) evidence: Evidence,
    pub(crate) verdict: Verdict,
    pub(crate) unlock: Unlock,
    pub(crate) now: u64,
}

impl View {
    pub(crate) fn unlock_mode(&self) -> TpmUnlock {
        self.config
            .as_ref()
            .map_or(TpmUnlock::Off, |c| c.tpm.unlock)
    }

    pub(crate) fn record(&self) -> Option<&TpmRecord> {
        self.ledger.as_ref().ok().and_then(|l| l.tpm.as_deref())
    }

    /// The root LUKS device (`/dev/<slave>`).
    pub(crate) fn device(&self) -> Option<PathBuf> {
        let r = self.root.as_ref().ok()?;
        match r.slaves.as_slice() {
            [one] => Some(PathBuf::from(format!("/dev/{one}"))),
            _ => None,
        }
    }

    /// The certificate pin of the configuration.
    pub(crate) fn current_cert(&self) -> Option<Sha256Digest> {
        self.config.as_ref().ok().map(|c| c.signing_cert_sha256)
    }

    /// Whether the current signing key has only ever signed hardened UKIs.
    pub(crate) fn epoch_clean(&self) -> bool {
        match (self.ledger.as_ref(), self.current_cert()) {
            (Ok(l), Some(c)) => l.signer(&c).is_some_and(|s| s.hardened),
            _ => false,
        }
    }

    /// The running build is good, hardened, signed with the current key, and booted with the
    /// profile's command line.
    pub(crate) fn running_hardened(&self) -> bool {
        let Some(b) = &self.running.build else {
            return false;
        };
        b.state == BuildState::Good
            && b.tpm_profile
            && b.cert.is_some()
            && b.cert == self.current_cert()
            && self.running.profile_cmdline
    }

    fn tpm_tokens(&self) -> Vec<&luks::Token> {
        self.header
            .as_ref()
            .map(|h| h.tokens_of(TOKEN_TPM2).collect())
            .unwrap_or_default()
    }

    /// The recorded recovery slot, if it still exists with its token.
    pub(crate) fn recovery_slot(&self) -> Option<u32> {
        let slot = self.record()?.recovery_slot?;
        let h = self.header.as_ref().ok()?;
        h.token_for_slot(slot)
            .filter(|t| t.kind == TOKEN_RECOVERY)
            .map(|_| slot)
    }

    pub(crate) fn recovery_proven(&self) -> bool {
        self.recovery_slot().is_some() && self.record().is_some_and(|r| r.recovery_proven.is_some())
    }

    /// PCR 7 components that differ from the enrollment record.
    pub(crate) fn pcr7_drift(&self) -> Option<Vec<String>> {
        let rec = self.record()?;
        if rec.pcr7_events.is_empty() {
            return None;
        }
        let now = self.evidence.pcr7_components().ok()?;
        let mut out = Vec::new();
        for (c, d) in &now {
            match rec.pcr7_events.iter().find(|(rc, _)| rc == c) {
                Some((_, rd)) if rd == d => {}
                Some(_) => out.push(format!("{c} changed")),
                None => out.push(format!("{c} is new")),
            }
        }
        for (c, _) in &rec.pcr7_events {
            if !now.iter().any(|(nc, _)| nc == c) {
                out.push(format!("{c} is gone"));
            }
        }
        Some(out)
    }

    /// Why the enrolled slot can no longer unseal because the TPM's storage root key is gone or
    /// different (TPM cleared or replaced), if that is known.
    pub(crate) fn srk_problem(&self) -> Option<&'static str> {
        if self.capability.srk_handle == Some(false) {
            return Some("the TPM was cleared after this boot started");
        }
        let recorded = self.record()?.srk?;
        match self.capability.srk_public {
            Some(live) if live != recorded => Some("the TPM was cleared or replaced"),
            _ => None,
        }
    }

    pub(crate) fn state(&self) -> State {
        if self.record().is_some_and(|r| r.pending.is_some()) {
            return State::Pending;
        }
        let tokens = self.tpm_tokens();
        let recorded = self.record().and_then(|r| r.tpm_slot);
        if !tokens.is_empty() {
            let Some(slot) = recorded else {
                return State::Inconsistent;
            };
            if tokens.len() != 1 || !tokens.iter().any(|t| t.keyslots.contains(&slot)) {
                return State::Inconsistent;
            }
            if self.running.build.is_none() {
                return State::FallbackBoot;
            }
            // A PCR 7 that differs from the enrolled one, or a storage root key that is gone,
            // cannot unseal: whatever the journal says, the slot needs resealing.
            if self.srk_problem().is_some() || self.pcr7_drift().is_some_and(|d| !d.is_empty()) {
                return State::NeedsReseal;
            }
            let this_boot = self.record().and_then(|r| r.boot_id.clone());
            let enrolled_this_boot = this_boot.is_some() && this_boot == self.running.boot_id;
            // A slot enrolled in this boot has not unlocked anything yet: whatever unlocked this
            // boot was another (older) slot or a passphrase.
            if enrolled_this_boot {
                return State::Enrolled;
            }
            return match (&self.unlock, &self.verdict) {
                (_, Verdict::Missing | Verdict::Unknown(_)) => State::Degraded,
                (Unlock::Tpm2, Verdict::Verified { .. }) if self.running.profile_cmdline => {
                    State::Active
                }
                (Unlock::Tpm2, _) => State::Degraded,
                (_, _) if enrolled_this_boot => State::Enrolled,
                (Unlock::Other(m), _)
                    if m.contains(LOCKOUT_NOTE)
                        || self.capability.lockout.is_some_and(|l| l.in_lockout) =>
                {
                    State::Lockout
                }
                (Unlock::Other(_), _) => State::NeedsReseal,
                (Unlock::Unknown, _) => State::Degraded,
            };
        }
        if recorded.is_some() {
            return State::Inconsistent;
        }
        if !self.capability.blockers().is_empty() {
            return State::Unsupported;
        }
        if self.unlock_mode() == TpmUnlock::Off {
            return State::Off;
        }
        if !(self.running_hardened() && matches!(self.verdict, Verdict::Verified { .. })) {
            return State::ProfilePending;
        }
        match (self.recovery_slot(), self.recovery_proven()) {
            (None, _) => State::ProfileVerified,
            (Some(_), false) => State::RecoveryUnproven,
            (Some(_), true) => State::RecoveryProven,
        }
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The `systemd-cryptsetup@` unit name of a volume (`systemd-escape`: `-` becomes `\x2d`).
pub(crate) fn cryptsetup_unit(name: &str) -> String {
    let mut out = String::from("systemd-cryptsetup@");
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':') {
            out.push(c);
        } else {
            for b in c.to_string().bytes() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        }
    }
    out.push_str(".service");
    out
}

/// How this boot unlocked the volume, from the volume's `systemd-cryptsetup@` journal messages
/// of this boot (initrd messages are kept in the journal). The NvPCR keyslot record
/// (`tpm2-measure-keyslot-nvpcr=`) would be the measured answer, but it cannot be written in
/// Fedora 45's initrd (NvPCRs are not initialised there), so Ruki does not request it.
///
/// systemd-cryptsetup prints "Automatically discovered security TPM2 token unlocks volume."
/// when it **finds** the token, before trying it: the same line precedes "TPM policy does not
/// match current system state". So TPM2 is reported only if that line is
/// present and no failure line follows it; anything else is never reported as a TPM unlock.
/// What [`unlock_from_journal`] says when the TPM refused because of its dictionary-attack
/// lockout (systemd-cryptsetup: "TPM is in dictionary attack lock-out mode").
pub(crate) const LOCKOUT_NOTE: &str = "the TPM was in dictionary-attack lockout";

pub(crate) fn unlock_from_journal(text: &str) -> Unlock {
    const FAILURES: [&str; 6] = [
        "policy does not match",
        "Failed to unseal",
        "Failed to unlock",
        "failed to unlock",
        "falling back",
        "TPM2 support not available",
    ];
    let lines: Vec<&str> = text.lines().collect();
    let found = lines
        .iter()
        .rposition(|l| l.contains("TPM2 token unlocks volume"));
    let failed_after = |i: usize| {
        lines
            .iter()
            .skip(i)
            .any(|l| FAILURES.iter().any(|f| l.contains(f)))
    };
    if let Some(i) = found {
        // A volume setup after the token attempt means the passphrase fallback ran ("Set cipher
        // …" again after the policy mismatch). A wrong-then-right PIN logs
        // "Bad password." and no second setup: still a TPM2 unlock.
        let fallback_setup = lines.iter().skip(i).any(|l| l.starts_with("Set cipher"));
        if !failed_after(i) && !fallback_setup {
            return Unlock::Tpm2;
        }
        if lines
            .iter()
            .skip(i)
            .any(|l| l.contains("dictionary attack lock-out"))
        {
            return Unlock::Other(format!("passphrase or recovery key ({LOCKOUT_NOTE})"));
        }
        return Unlock::Other("passphrase or recovery key (the TPM2 refused)".into());
    }
    if lines.iter().any(|l| l.starts_with("Set cipher")) {
        Unlock::Other("passphrase or recovery key".into())
    } else {
        Unlock::Unknown
    }
}

fn journal_unlock(env: &Environment, lock: Option<&StateLock>, name: &str) -> Unlock {
    let Some(lock) = lock else {
        return Unlock::Unknown;
    };
    let journalctl = Path::new("/usr/bin/journalctl");
    if !env.sign.runner.program_exists(journalctl) {
        return Unlock::Unknown;
    }
    let unit = cryptsetup_unit(name);
    capture_locked(
        env,
        lock,
        journalctl,
        &["-b", "-o", "cat", "--no-pager", "-u", &unit],
    )
    .map_or(Unlock::Unknown, |t| unlock_from_journal(&t))
}

/// Collects the view. With `lock` (root), the LUKS2 header and lockout state are read.
pub(crate) fn collect(env: &Environment, lock: Option<&StateLock>, is_root: bool) -> View {
    let config = config::load(&env.setup.config, env.setup.owner);
    let scratch = lock.and_then(|l| l.scratch_dir().ok());
    let capability = detect(env, scratch.as_deref());
    let root = profile::root_facts(&env.system);
    let ledger = match lock {
        Some(l) => l.open_ledger().map_err(|e| e.to_string()),
        None => Err("it can only be read as root".to_owned()),
    };
    let header = match (lock, root.as_ref()) {
        (Some(l), Ok(r)) => match r.slaves.as_slice() {
            [one] => read_header(env, l, &PathBuf::from(format!("/dev/{one}"))),
            _ => Err("the root mapping does not have exactly one backing device".into()),
        },
        (None, _) if !is_root => Err("it can only be read as root".into()),
        (None, _) => Err("another ruki command is running. Try again".into()),
        (_, Err(e)) => Err(e.message.clone()),
    };
    let running_cmdline =
        std::fs::read_to_string(env.system.path(Path::new("/proc/cmdline"))).unwrap_or_default();
    let build = running_cmdline
        .split_whitespace()
        .find_map(|t| t.strip_prefix("ruki.uki="))
        .and_then(|id| id.parse::<rukibldr::BuildId>().ok())
        .and_then(|id| ledger.as_ref().ok().and_then(|l| l.get(&id).cloned()));
    let profile_cmdline = root.as_ref().is_ok_and(|r| {
        profile::cmdline_has_profile(&running_cmdline, &r.mapper_path(), &r.luks_uuid)
    });
    let boot_id = std::fs::read_to_string(env.system.path(Path::new(BOOT_ID_PATH)))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let evidence = Evidence::read(&env.system);
    let (verdict, unlock) = match root.as_ref() {
        Ok(r) => (
            measure::root_verdict(&evidence, &r.mapper_name, &r.luks_uuid),
            journal_unlock(env, lock, &r.mapper_name),
        ),
        Err(e) => (Verdict::Unknown(e.message.clone()), Unlock::Unknown),
    };
    View {
        is_root,
        config,
        capability,
        root,
        header,
        ledger,
        running: RunningBoot {
            build,
            profile_cmdline,
            boot_id,
        },
        evidence,
        verdict,
        unlock,
        now: now_unix(),
    }
}

/// A refusal or failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) status: ExitStatus,
}

fn refuse(code: &'static str, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
        status: ExitStatus::Refused,
    }
}

fn failed(code: &'static str, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
        status: ExitStatus::TpmFailed,
    }
}

/// The result of a command.
#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    pub(crate) verb: TpmVerb,
    pub(crate) view: Option<View>,
    pub(crate) result: Result<Vec<String>, Failure>,
    /// Reconciliation notes from an interrupted earlier operation.
    pub(crate) reconciled: Vec<String>,
}

impl Outcome {
    pub(crate) fn status(&self) -> ExitStatus {
        match &self.result {
            Err(f) => f.status,
            Ok(_) if self.verb == TpmVerb::Status => match self.view.as_ref().map(View::state) {
                Some(
                    State::Degraded
                    | State::NeedsReseal
                    | State::Lockout
                    | State::Inconsistent
                    | State::Pending,
                ) => ExitStatus::Warnings,
                _ => ExitStatus::Success,
            },
            Ok(_) => ExitStatus::Success,
        }
    }
}

/// Why this boot is not the confirmed, hardened Ruki boot that enrollment needs, and what to do
/// about it. `None` when it is.
pub(crate) fn boot_problem(v: &View) -> Option<String> {
    if v.running_hardened() {
        return None;
    }
    let Some(b) = &v.running.build else {
        return Some(format!(
            "the system was not started from a Ruki UKI. {}",
            way_to_a_ruki_boot(v)
        ));
    };
    Some(if b.state == BuildState::Trying {
        format!(
            "the trial boot of this UKI is not confirmed yet. Wait until `sudo ruki status` reports \
             `Ruki: OK`, {} after startup. Do not restart the system before then",
            crate::workflow::TRIAL_TIME
        )
    } else if b.state != BuildState::Good {
        format!(
            "this UKI is not the default ({}). {}",
            state_name(b.state),
            way_to_a_ruki_boot(v)
        )
    } else if b.cert != v.current_cert() || b.cert.is_none() {
        "this UKI is signed with a previous key. Run `sudo ruki update`, reboot and wait until \
         `sudo ruki status` reports `Ruki: OK`"
            .to_owned()
    } else {
        "this UKI was built without TPM2 unlocking. Run `sudo ruki update`, reboot and wait until \
         `sudo ruki status` reports `Ruki: OK`"
            .to_owned()
    })
}

/// How to get from a boot that is not a confirmed Ruki boot to one that is.
fn way_to_a_ruki_boot(v: &View) -> String {
    let Ok(ledger) = &v.ledger else {
        return "Run `sudo ruki status` to see what to do".to_owned();
    };
    let has = |s: BuildState| ledger.records().any(|r| r.state == s);
    if let Some(c) = ledger
        .records()
        .filter(|r| crate::workflow::trial_failed(r.state) && !r.kernel_removed)
        .max_by(|a, b| crate::vercmp::cmp_kver(&a.kver, &b.kver))
        && !has(BuildState::Good)
        && !has(BuildState::Staged)
    {
        return format!(
            "The last trial boot did not complete. Run `sudo ruki boot stage {}`, reboot and wait \
             until `sudo ruki status` reports `Ruki: OK`",
            short(&c.id)
        );
    }
    if has(BuildState::Staged) {
        "Reboot to start the trial boot, then wait until `sudo ruki status` reports `Ruki: OK`"
            .to_owned()
    } else if has(BuildState::Good) {
        "Reboot into the Ruki entry".to_owned()
    } else {
        "Run `sudo ruki update`, reboot and wait until `sudo ruki status` reports `Ruki: OK`"
            .to_owned()
    }
}

/// The refusals that apply to enrolling from the current boot (`enroll`/`reseal`).
pub(crate) fn enroll_blockers(v: &View, pin: bool, reseal: bool) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = v.capability.blockers();
    if v.capability.lockout.is_some_and(|l| l.in_lockout) {
        out.push((
            "tpm_lockout",
            "the TPM is locked after too many wrong PINs. It unlocks by itself after a while"
                .into(),
        ));
    }
    if v.unlock_mode() != TpmUnlock::Tpm2 {
        out.push((
            "profile_off",
            "TPM2 unlocking is off. Set tpm.unlock and tpm.root_luks_uuid in /etc/ruki/ruki.conf"
                .into(),
        ));
    }
    if let Err(e) = &v.root {
        out.push((e.code, e.message.clone()));
    }
    if let (Ok(c), Ok(r)) = (&v.config, &v.root)
        && c.tpm.root_luks_uuid.as_deref() != Some(r.luks_uuid.as_str())
    {
        out.push((
            "tpm_root_mismatch",
            "tpm.root_luks_uuid in /etc/ruki/ruki.conf is not the root volume".into(),
        ));
    }
    if let Err(e) = &v.header {
        out.push(("header_unreadable", e.clone()));
    }
    let tokens = v.tpm_tokens();
    let recorded = v.record().and_then(|r| r.tpm_slot);
    if reseal {
        match recorded {
            Some(s) if tokens.len() == 1 && tokens.iter().any(|t| t.keyslots.contains(&s)) => {}
            Some(_) => out.push((
                "tpm_slot_inconsistent",
                "the TPM2 keyslots of the volume do not match Ruki's record".into(),
            )),
            None => out.push((
                "not_enrolled",
                "TPM2 unlocking is not enrolled. Run `sudo ruki tpm enroll`".into(),
            )),
        }
    } else if !tokens.is_empty() {
        out.push((
            "tpm_token_exists",
            format!(
                "the volume already has {}. Run `sudo ruki tpm reseal` to replace the enrollment",
                count(tokens.len(), "TPM2 keyslot")
            ),
        ));
    }
    // The fallback is any keyslot that needs no TPM: the installer's passphrase or a recovery
    // key. systemd-cryptenroll unlocks the volume with one of them to add the TPM2 slot, so the
    // user proves holding one at enrollment; a separate recovery key is optional.
    if let Ok(h) = &v.header
        && h.tpm_independent_slots().is_empty()
    {
        out.push((
            "no_passphrase_slot",
            "the volume has no passphrase or recovery key to fall back on".into(),
        ));
    }
    if let Some(why) = boot_problem(v) {
        out.push(("boot_not_hardened", why));
    }
    match &v.verdict {
        Verdict::Verified { .. } => {}
        Verdict::Missing => out.push((
            "measurement_unverified",
            "the TPM did not record the unlocking of the root volume in this boot".into(),
        )),
        Verdict::Unknown(why) => out.push((
            "measurement_unverified",
            format!("the TPM measurements of this boot could not be verified: {why}"),
        )),
    }
    if !pin && !v.epoch_clean() {
        out.push((
            "signing_key_not_fresh",
            "the signing key was used before TPM2 unlocking was enabled. Run `sudo ruki key rotate`, or enroll with --pin".into(),
        ));
    }
    if !v.capability.measured_uki {
        out.push((
            "not_measured",
            "the TPM did not measure the UKI of this boot".into(),
        ));
    }
    out
}

/// Reconciles an interrupted operation from the header (under the lock).
fn reconcile(lock: &StateLock, header: &Metadata) -> Result<Vec<String>, Failure> {
    let state_err = |e: crate::state::StateError| failed("state_error", e.to_string());
    let mut ledger = lock.open_ledger().map_err(state_err)?;
    let base = ledger.generation;
    let Some(rec) = ledger.tpm.as_mut() else {
        return Ok(Vec::new());
    };
    let Some(op) = rec.pending else {
        return Ok(Vec::new());
    };
    let new: Vec<u32> = header
        .keyslots
        .keys()
        .copied()
        .filter(|s| !rec.pre_slots.contains(s))
        .collect();
    let new_of = |kind: &str| -> Vec<u32> {
        new.iter()
            .copied()
            .filter(|s| header.token_for_slot(*s).is_some_and(|t| t.kind == kind))
            .collect()
    };
    let mut notes = vec![format!(
        "an earlier `ruki tpm` command was interrupted ({})",
        op.as_str()
    )];
    match op {
        TpmPending::Recovery => match new_of(TOKEN_RECOVERY).as_slice() {
            [s] => {
                rec.recovery_slot = Some(*s);
                rec.recovery_proven = None;
                notes.push(format!(
                    "the recovery key in keyslot {s} was added but not tested"
                ));
            }
            _ => notes.push("no recovery key was added".into()),
        },
        TpmPending::Enroll | TpmPending::Reseal => match new_of(TOKEN_TPM2).as_slice() {
            [s] => {
                rec.tpm_slot = Some(*s);
                rec.pcr7 = None;
                rec.pcr7_events.clear();
                notes.push(format!(
                    "keyslot {s} was enrolled, but its Secure Boot state was not recorded. Run `sudo ruki tpm reseal`"
                ));
            }
            _ => {
                notes.push("no TPM2 keyslot was added".into());
                // The wipe-first reseal may have removed the old slot before failing.
                if rec
                    .tpm_slot
                    .is_some_and(|s| !header.keyslots.contains_key(&s))
                {
                    notes.push(
                        "the previous TPM2 keyslot is gone. Run `sudo ruki tpm enroll`".into(),
                    );
                    rec.tpm_slot = None;
                    rec.pcr7 = None;
                    rec.pcr7_events.clear();
                    rec.pcrs = None;
                    rec.pin = false;
                    rec.srk = None;
                }
            }
        },
        TpmPending::Remove => {
            if rec
                .tpm_slot
                .is_some_and(|s| !header.keyslots.contains_key(&s))
            {
                notes.push("the TPM2 keyslot was removed".into());
                rec.tpm_slot = None;
                rec.pcr7 = None;
                rec.pcr7_events.clear();
                rec.pin = false;
                rec.pcrs = None;
            } else {
                notes.push("the TPM2 keyslot still exists".into());
            }
        }
    }
    rec.pending = None;
    rec.pre_slots.clear();
    lock.commit(base, &mut ledger).map_err(state_err)?;
    Ok(notes)
}

/// Marks `op` pending with the current slots.
fn begin(lock: &StateLock, uuid: &str, header: &Metadata, op: TpmPending) -> Result<(), Failure> {
    let state_err = |e: crate::state::StateError| failed("state_error", e.to_string());
    let mut ledger = lock.open_ledger().map_err(state_err)?;
    let base = ledger.generation;
    let rec = ledger.tpm.get_or_insert_with(|| {
        Box::new(TpmRecord {
            luks_uuid: uuid.to_owned(),
            ..TpmRecord::default()
        })
    });
    rec.luks_uuid = uuid.to_owned();
    rec.pending = Some(op);
    rec.pre_slots = header.keyslots.keys().copied().collect();
    lock.commit(base, &mut ledger).map_err(state_err)
}

/// Finishes an operation: applies `f` to the record and clears the pending marker.
fn finish(lock: &StateLock, f: impl FnOnce(&mut TpmRecord)) -> Result<(), Failure> {
    let state_err = |e: crate::state::StateError| failed("state_error", e.to_string());
    let mut ledger = lock.open_ledger().map_err(state_err)?;
    let base = ledger.generation;
    let rec = ledger
        .tpm
        .as_mut()
        .ok_or_else(|| failed("state_error", "the TPM2 record disappeared"))?;
    f(rec);
    rec.pending = None;
    rec.pre_slots.clear();
    lock.commit(base, &mut ledger).map_err(state_err)
}

/// Saves the LUKS2 header before a change: `cryptsetup luksHeaderBackup` into the root-only
/// backup directory, then `sync` of the file and the directory (cryptsetup does not fsync it),
/// then `luksDump` of the copy, whose metadata must equal `header` (what the caller decided
/// from). Any failure refuses the operation before the header is touched. An interrupted
/// backup can leave a partial file behind; it was never verified, so no change followed it.
fn backup_header(
    env: &Environment,
    lock: &StateLock,
    dev: &Path,
    header: &Metadata,
    op: &str,
    now: u64,
) -> Result<PathBuf, Failure> {
    let dir = lock
        .private_dir(BACKUP_DIR)
        .map_err(|e| failed("backup_failed", e.to_string()))?;
    let file = dir.join(format!("header-{now}-{op}.img"));
    let dev_s = dev
        .to_str()
        .ok_or_else(|| failed("backup_failed", "device path is not UTF-8"))?;
    let file_s = file
        .to_str()
        .ok_or_else(|| failed("backup_failed", "backup path is not UTF-8"))?;
    capture_locked(
        env,
        lock,
        Path::new(CRYPTSETUP),
        &["luksHeaderBackup", dev_s, "--header-backup-file", file_s],
    )
    .map_err(|e| failed("backup_failed", e))?;
    let dir_s = dir
        .to_str()
        .ok_or_else(|| failed("backup_failed", "backup directory is not UTF-8"))?;
    capture_locked(env, lock, Path::new(SYNC), &[file_s, dir_s])
        .map_err(|e| failed("backup_failed", format!("sync {file_s}: {e}")))?;
    let copy = read_header(env, lock, &file)
        .map_err(|e| failed("backup_unverified", format!("{file_s}: {e}")))?;
    if copy != *header {
        return Err(failed(
            "backup_unverified",
            format!("the LUKS2 header backup {file_s} is not correct. Nothing was changed"),
        ));
    }
    Ok(file)
}

/// A reseal that succeeded but added no keyslot: `systemd-cryptenroll` skipped it because
/// the policy equals the old token's ("This PCR set is already enrolled, executing no
/// operation"), also with `--wipe-slot`. That happens when the PCRs are unchanged but the old slot
/// cannot unseal (TPM cleared or replaced). The old slot must then be wiped first.
fn needs_wipe_first(reseal: bool, succeeded: bool, before: &Metadata, after: &Metadata) -> bool {
    reseal && succeeded && luks::new_slots(before, after).is_empty()
}

/// Whether every keyslot of `before` except `replaced` is still in `after` with the same token
/// kind (a passphrase slot stays a token-less slot, a recovery slot keeps its token).
fn keyslots_kept(before: &Metadata, after: &Metadata, replaced: Option<u32>) -> bool {
    let kind = |m: &Metadata, s: u32| m.token_for_slot(s).map(|t| t.kind.clone());
    before
        .keyslots
        .keys()
        .filter(|s| Some(**s) != replaced)
        .all(|s| after.keyslots.contains_key(s) && kind(before, *s) == kind(after, *s))
}

/// The keyslots that unlock the volume without the TPM, by kind.
fn keyslots_text(h: &Metadata) -> String {
    h.tpm_independent_slots()
        .iter()
        .map(|s| {
            let kind = match h.token_for_slot(*s) {
                Some(t) if t.kind == TOKEN_RECOVERY => "recovery key",
                _ => "passphrase",
            };
            format!("{kind} in keyslot {s}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn backup_note(file: &Path) -> String {
    format!("LUKS2 header backup: {}", file.display())
}

fn join_notes(notes: &[String]) -> String {
    notes
        .iter()
        .map(|n| sentence(n))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What the next boot does after a successful enrollment.
fn reboot_hint(pin: bool) -> &'static str {
    if pin {
        "Reboot and enter the PIN. Then check that `sudo ruki tpm status` reports `TPM2 unlock: Active`."
    } else {
        "Reboot, then check that `sudo ruki tpm status` reports `TPM2 unlock: Active`."
    }
}

fn interactive(env: &Environment, program: &str, args: &[String]) -> Result<ExitKind, Failure> {
    let mut e = tool_env();
    e.push(("LANG".into(), "C.UTF-8".into()));
    e.retain(|(k, v)| !(k == "LANG" && v == "C"));
    if let Some(term) = &env.term {
        e.push(("TERM".into(), term.into()));
    }
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    env.sign
        .runner
        .run_interactive(Path::new(program), &args, &e)
        .map_err(|err| failed("tool_unavailable", err.to_string()))
}

fn common_preconditions(env: &Environment, verb: TpmVerb) -> Result<(), Failure> {
    if crate::install::check_root(env).is_err() {
        return Err(refuse(
            "not_root",
            format!("`ruki {}` must be run as root", verb.name()),
        ));
    }
    if !env.interactive {
        return Err(refuse(
            "not_interactive",
            format!(
                "`ruki {}` asks for a passphrase and needs a terminal",
                verb.name()
            ),
        ));
    }
    for tool in [CRYPTSETUP, CRYPTENROLL] {
        if !env.sign.runner.program_exists(Path::new(tool)) {
            return Err(refuse("tool_missing", format!("{tool} is not installed")));
        }
    }
    Ok(())
}

/// Runs `ruki tpm <verb>`.
pub(crate) fn run(verb: TpmVerb, env: &Environment) -> Outcome {
    let is_root = crate::install::check_root(env).is_ok();
    if verb == TpmVerb::Status {
        // Read-only; with root the lock is taken briefly to read the header in the scratch dir.
        let lock = if is_root {
            StateLock::acquire(&env.state, LOCK_TIMEOUT).ok()
        } else {
            None
        };
        let view = collect(env, lock.as_ref(), is_root);
        return Outcome {
            verb,
            view: Some(view),
            result: Ok(Vec::new()),
            reconciled: Vec::new(),
        };
    }
    if let Err(f) = common_preconditions(env, verb) {
        return Outcome {
            verb,
            view: None,
            result: Err(f),
            reconciled: Vec::new(),
        };
    }
    let lock = match StateLock::acquire(&env.state, LOCK_TIMEOUT) {
        Ok(l) => l,
        Err(e) => {
            return Outcome {
                verb,
                view: None,
                result: Err(failed("lock_unavailable", e.to_string())),
                reconciled: Vec::new(),
            };
        }
    };
    let mut reconciled = Vec::new();
    let first = collect(env, Some(&lock), true);
    if let Ok(h) = &first.header {
        match reconcile(&lock, h) {
            Ok(n) => reconciled = n,
            Err(f) => {
                return Outcome {
                    verb,
                    view: Some(first),
                    result: Err(f),
                    reconciled,
                };
            }
        }
    }
    let view = if reconciled.is_empty() {
        first
    } else {
        collect(env, Some(&lock), true)
    };
    let result = execute(verb, env, &lock, &view);
    let after = collect(env, Some(&lock), true);
    Outcome {
        verb,
        view: Some(after),
        result,
        reconciled,
    }
}

fn execute(
    verb: TpmVerb,
    env: &Environment,
    lock: &StateLock,
    v: &View,
) -> Result<Vec<String>, Failure> {
    let header = v
        .header
        .as_ref()
        .map_err(|e| refuse("header_unreadable", e.clone()))?;
    let dev = v
        .device()
        .ok_or_else(|| refuse("root_unknown", "the root LUKS device was not found"))?;
    let root = v
        .root
        .as_ref()
        .map_err(|e| refuse(e.code, e.message.clone()))?;
    if root.luks_version != "LUKS2" {
        return Err(refuse("root_not_luks2", "the root volume is not LUKS2"));
    }
    let uuid = root.luks_uuid.clone();
    if let Ok(c) = &v.config
        && let Some(u) = &c.tpm.root_luks_uuid
        && *u != uuid
    {
        return Err(refuse(
            "tpm_root_mismatch",
            format!("tpm.root_luks_uuid is {u}, but the root volume is {uuid}"),
        ));
    }
    let dev_s = dev.display().to_string();
    match verb {
        TpmVerb::Status => Ok(Vec::new()),
        TpmVerb::RecoveryKey => {
            if let Some(s) = v.recovery_slot() {
                return Err(refuse(
                    "recovery_exists",
                    format!(
                        "keyslot {s} already has a recovery key. Test it with `sudo ruki tpm test-recovery`"
                    ),
                ));
            }
            let existing: Vec<u32> = header
                .tokens_of(TOKEN_RECOVERY)
                .flat_map(|t| t.keyslots.clone())
                .collect();
            if let [s] = existing.as_slice() {
                // Adopt a recovery key enrolled outside Ruki: never trusted until proven.
                let s = *s;
                begin(lock, &uuid, header, TpmPending::Recovery)?;
                finish(lock, |r| {
                    r.recovery_slot = Some(s);
                    r.recovery_proven = None;
                })?;
                return Ok(vec![format!(
                    "Keyslot {s} already has a recovery key, which Ruki now uses. Test it with `sudo ruki tpm test-recovery`."
                )]);
            }
            if existing.len() > 1 {
                return Err(refuse(
                    "recovery_ambiguous",
                    "the volume has several recovery keys. Remove the extra ones with systemd-cryptenroll first",
                ));
            }
            let backup = backup_header(env, lock, &dev, header, "recovery", v.now)?;
            begin(lock, &uuid, header, TpmPending::Recovery)?;
            let status = interactive(env, CRYPTENROLL, &["--recovery-key".into(), dev_s])?;
            let after = read_header(env, lock, &dev).map_err(|e| failed("header_unreadable", e))?;
            let new: Vec<u32> = luks::new_slots(header, &after)
                .into_iter()
                .filter(|s| {
                    after
                        .token_for_slot(*s)
                        .is_some_and(|t| t.kind == TOKEN_RECOVERY)
                })
                .collect();
            match (status.success(), new.as_slice()) {
                (true, [s]) => {
                    let s = *s;
                    finish(lock, |r| {
                        r.recovery_slot = Some(s);
                        r.recovery_proven = None;
                    })?;
                    Ok(vec![
                        format!("Added a recovery key in keyslot {s}."),
                        "Store the key away from this computer, then test it with `sudo ruki tpm test-recovery`.".into(),
                        backup_note(&backup),
                    ])
                }
                _ => {
                    let _ = finish(lock, |_| {});
                    Err(failed(
                        "enroll_failed",
                        format!(
                            "the recovery key was not added (systemd-cryptenroll: {status}, new keyslots: {})",
                            new.len()
                        ),
                    ))
                }
            }
        }
        TpmVerb::TestRecovery => {
            let slot = v.recovery_slot().ok_or_else(|| {
                refuse(
                    "no_recovery_key",
                    "there is no recovery key. Run `sudo ruki tpm recovery-key` to add one",
                )
            })?;
            let status = interactive(
                env,
                CRYPTSETUP,
                &[
                    "open".into(),
                    "--test-passphrase".into(),
                    "--key-slot".into(),
                    slot.to_string(),
                    dev_s,
                ],
            )?;
            if status.success() {
                let now = v.now;
                let mut ledger = lock
                    .open_ledger()
                    .map_err(|e| failed("state_error", e.to_string()))?;
                let base = ledger.generation;
                if let Some(r) = ledger.tpm.as_mut() {
                    r.recovery_proven = Some(now);
                }
                lock.commit(base, &mut ledger)
                    .map_err(|e| failed("state_error", e.to_string()))?;
                Ok(vec![format!("The recovery key works (keyslot {slot}).")])
            } else {
                Err(Failure {
                    code: "recovery_wrong",
                    message: format!("the recovery key does not unlock keyslot {slot} ({status})"),
                    status: ExitStatus::Refused,
                })
            }
        }
        TpmVerb::Enroll { pin } | TpmVerb::Reseal { pin } => {
            let reseal = matches!(verb, TpmVerb::Reseal { .. });
            let blockers = enroll_blockers(v, pin, reseal);
            // The first one names the step to take. The later ones often follow from it: a boot
            // without a Ruki UKI also has no measurement, for example.
            if let Some((code, msg)) = blockers.first() {
                return Err(refuse(code, msg.clone()));
            }
            let old = v.record().and_then(|r| r.tpm_slot);
            let op = if reseal {
                TpmPending::Reseal
            } else {
                TpmPending::Enroll
            };
            let backup = backup_header(env, lock, &dev, header, op.as_str(), v.now)?;
            begin(lock, &uuid, header, op)?;
            let mut args = vec!["--tpm2-device=auto".to_owned(), PCRS_ARG.to_owned()];
            if pin {
                args.push("--tpm2-with-pin=yes".into());
            }
            if let (true, Some(o)) = (reseal, old) {
                args.push(format!("--wipe-slot={o}"));
            }
            args.push(dev_s.clone());
            let mut status = interactive(env, CRYPTENROLL, &args)?;
            let mut after =
                read_header(env, lock, &dev).map_err(|e| failed("header_unreadable", e))?;
            // What "new" is measured against; the wipe-first fallback may reuse the slot number.
            let mut baseline = header.clone();
            let mut wiped_first = false;
            // Wipe the old slot first (independent passphrase/recovery slots remain, checked
            // here) and enroll again.
            if needs_wipe_first(reseal, status.success(), header, &after) {
                let Some(o) = old else {
                    return Err(failed(
                        "enroll_failed",
                        "there is no TPM2 keyslot to replace",
                    ));
                };
                if !after.tpm_independent_slots().iter().any(|s| *s != o) {
                    return Err(refuse(
                        "last_unlock_method",
                        "no passphrase or recovery key would remain. Nothing was changed",
                    ));
                }
                let wipe = interactive(
                    env,
                    CRYPTENROLL,
                    &[format!("--wipe-slot={o}"), dev_s.clone()],
                )?;
                let wiped =
                    read_header(env, lock, &dev).map_err(|e| failed("header_unreadable", e))?;
                if !wipe.success() || wiped.keyslots.contains_key(&o) {
                    let notes = reconcile(lock, &wiped).unwrap_or_default();
                    return Err(failed(
                        "enroll_failed",
                        format!(
                            "the old TPM2 keyslot {o} could not be removed ({wipe}). {}",
                            join_notes(&notes)
                        ),
                    ));
                }
                let fresh: Vec<String> = args
                    .iter()
                    .filter(|a| !a.starts_with("--wipe-slot="))
                    .cloned()
                    .collect();
                status = interactive(env, CRYPTENROLL, &fresh)?;
                after = read_header(env, lock, &dev).map_err(|e| failed("header_unreadable", e))?;
                baseline = wiped;
                wiped_first = true;
            }
            let new: Vec<u32> = luks::new_slots(&baseline, &after)
                .into_iter()
                .filter(|s| {
                    after
                        .token_for_slot(*s)
                        .is_some_and(|t| t.kind == TOKEN_TPM2)
                })
                .collect();
            let token_ok = |s: u32| {
                after.token_for_slot(s).is_some_and(|t| {
                    t.tpm2_pcrs == [7, 15]
                        && t.tpm2_pubkey_pcrs.is_empty()
                        && !t.tpm2_pcrlock
                        && t.tpm2_pin == pin
                })
            };
            let old_gone =
                wiped_first || old.is_none_or(|o| !reseal || !after.keyslots.contains_key(&o));
            // Every keyslot but the replaced TPM2 slot must survive unchanged in kind.
            let kept = keyslots_kept(header, &after, if reseal { old } else { None });
            match (status.success(), new.as_slice()) {
                (true, [s]) if token_ok(*s) && old_gone && kept => {
                    let s = *s;
                    let pcr7 = match v.evidence.check(7) {
                        PcrCheck::Consistent(d) => Some(d),
                        _ => None,
                    };
                    let events = v.evidence.pcr7_components().unwrap_or_default();
                    let boot = v.running.boot_id.clone();
                    let srk = v.capability.srk_public;
                    finish(lock, |r| {
                        r.srk = srk;
                        r.tpm_slot = Some(s);
                        r.pcrs = Some(POLICY.into());
                        r.pin = pin;
                        r.pcr7 = pcr7;
                        r.pcr7_events = events;
                        r.boot_id = boot;
                    })?;
                    Ok(vec![
                        format!(
                            "TPM2 unlocking is {} in keyslot {s}{}.",
                            if reseal { "resealed" } else { "enrolled" },
                            if pin { " with a PIN" } else { "" }
                        ),
                        reboot_hint(pin).into(),
                        format!(
                            "The volume can still be unlocked without the TPM2 ({}).",
                            keyslots_text(&after)
                        ),
                        backup_note(&backup),
                    ])
                }
                _ => {
                    let notes = reconcile(lock, &after).unwrap_or_default();
                    Err(failed(
                        "enroll_failed",
                        format!(
                            "TPM2 unlocking was not enrolled (systemd-cryptenroll: {status}, new TPM2 keyslots: {new:?}, previous keyslot removed: {old_gone}, other keyslots intact: {kept}). {}",
                            join_notes(&notes)
                        ),
                    ))
                }
            }
        }
        TpmVerb::Remove => {
            let slot = v
                .record()
                .and_then(|r| r.tpm_slot)
                .ok_or_else(|| refuse("not_enrolled", "TPM2 unlocking is not enrolled"))?;
            match header.token_for_slot(slot) {
                Some(t) if t.kind == TOKEN_TPM2 => {}
                _ => {
                    return Err(refuse(
                        "tpm_slot_inconsistent",
                        format!("keyslot {slot} is not a TPM2 keyslot. Nothing was changed"),
                    ));
                }
            }
            let others: Vec<u32> = header
                .tpm_independent_slots()
                .into_iter()
                .filter(|s| *s != slot)
                .collect();
            if others.is_empty() {
                return Err(refuse(
                    "last_unlock_method",
                    "no passphrase or recovery key would remain. Nothing was changed",
                ));
            }
            let backup = backup_header(env, lock, &dev, header, "remove", v.now)?;
            begin(lock, &uuid, header, TpmPending::Remove)?;
            let status = interactive(env, CRYPTENROLL, &[format!("--wipe-slot={slot}"), dev_s])?;
            let after = read_header(env, lock, &dev).map_err(|e| failed("header_unreadable", e))?;
            if status.success() && !after.keyslots.contains_key(&slot) {
                finish(lock, |r| {
                    r.tpm_slot = None;
                    r.pcrs = None;
                    r.pin = false;
                    r.pcr7 = None;
                    r.pcr7_events.clear();
                    r.boot_id = None;
                    r.srk = None;
                })?;
                Ok(vec![
                    format!("Removed TPM2 unlocking (keyslot {slot})."),
                    format!(
                        "Every boot now asks for the passphrase or recovery key ({}).",
                        keyslots_text(&after)
                    ),
                    backup_note(&backup),
                ])
            } else {
                let notes = reconcile(lock, &after).unwrap_or_default();
                Err(failed(
                    "remove_failed",
                    format!(
                        "the TPM2 keyslot was not removed (systemd-cryptenroll: {status}). {}",
                        join_notes(&notes)
                    ),
                ))
            }
        }
    }
}

/// The state as shown to the user.
fn state_text(s: State) -> &'static str {
    match s {
        State::Unsupported => "Not available",
        State::Off => "Off",
        State::ProfilePending => "Not enrolled",
        State::ProfileVerified | State::RecoveryUnproven | State::RecoveryProven => {
            "Ready to enroll"
        }
        State::Enrolled => "Enrolled, not used yet",
        State::Active => "Active",
        State::NeedsReseal => "Not working",
        State::Lockout => "Locked",
        State::Degraded => "Not verified",
        State::FallbackBoot => "Enrolled, not used in this boot",
        State::Pending => "Interrupted",
        State::Inconsistent => "Inconsistent",
    }
}

/// What the state means and what to do, unless nothing is to be done.
fn next_step(v: &View) -> Option<String> {
    let old_key_boot = v
        .running
        .build
        .as_ref()
        .is_some_and(|b| b.cert.is_some() && b.cert != v.current_cert());
    Some(match v.state() {
        State::Active => return None,
        State::NeedsReseal if old_key_boot => {
            "this boot uses a UKI signed with a previous key. Run `sudo ruki update` and reboot. If \
             the passphrase is still needed then, run `sudo ruki tpm reseal`"
                .into()
        }
        State::Unsupported => v
            .capability
            .blockers()
            .into_iter()
            .map(|(_, m)| sentence(&m))
            .collect::<Vec<_>>()
            .join(" "),
        State::Off => {
            "to use it, set tpm.unlock and tpm.root_luks_uuid in /etc/ruki/ruki.conf".into()
        }
        State::ProfilePending => match enroll_blockers(v, false, false).into_iter().next() {
            Some((_, why)) => why,
            None => "run `sudo ruki tpm enroll`".into(),
        },
        State::ProfileVerified | State::RecoveryProven | State::RecoveryUnproven => {
            if v.epoch_clean() {
                "run `sudo ruki tpm enroll`".into()
            } else {
                "the signing key was used before TPM2 unlocking was enabled. Run \
                 `sudo ruki key rotate` first, or `sudo ruki tpm enroll --pin`"
                    .into()
            }
        }
        State::Enrolled => "reboot to use it".into(),
        State::NeedsReseal
            if v.srk_problem().is_none() && v.pcr7_drift().is_none_or(|d| d.is_empty()) =>
        {
            "the TPM2 refused to unlock the root volume in this boot, although the Secure Boot \
             state is unchanged. If it happens again, run `sudo ruki tpm reseal`"
                .into()
        }
        State::NeedsReseal => format!(
            "{}. Run `sudo ruki tpm reseal`",
            v.srk_problem()
                .unwrap_or("the Secure Boot state changed since the enrollment")
        ),
        State::Lockout if !v.capability.lockout.is_some_and(|l| l.in_lockout) => {
            "too many wrong PINs locked the TPM during this boot. It has recovered, so the next boot \
             accepts the PIN again. You do not need to reseal"
                .into()
        }
        State::Lockout => {
            "too many wrong PINs locked the TPM. It unlocks by itself after a while. Until then, use \
             the passphrase. You do not need to reseal"
                .into()
        }
        State::Degraded => match &v.verdict {
            Verdict::Verified { .. } => {
                "Ruki could not verify how the root volume was unlocked in this boot".into()
            }
            Verdict::Missing => {
                "the TPM did not record the unlocking of the root volume in this boot".into()
            }
            Verdict::Unknown(why) => {
                format!("the TPM measurements of this boot could not be verified: {why}")
            }
        },
        State::FallbackBoot => {
            "this boot did not use a Ruki UKI, so it needed the passphrase. Reboot into the Ruki entry"
                .into()
        }
        State::Pending => {
            "an earlier `ruki tpm` command was interrupted. Run it again to finish it".into()
        }
        State::Inconsistent => {
            "the TPM2 keyslots of the volume do not match Ruki's record. Check them with \
             `sudo cryptsetup luksDump`"
                .into()
        }
    })
}

/// How the root volume was unlocked in this boot, as shown to the user.
fn unlock_text(u: &Unlock) -> Option<&str> {
    match u {
        Unlock::Tpm2 => Some("TPM2"),
        Unlock::Other(_) => Some("Passphrase or recovery key"),
        Unlock::Unknown => None,
    }
}

pub(crate) fn human(o: &Outcome) -> String {
    if o.verb != TpmVerb::Status {
        let mut out = match &o.result {
            Ok(notes) => notes.iter().map(|n| (Level::Info, n.clone())).collect(),
            Err(f) => vec![(Level::Error, sentence(&f.message))],
        };
        out.extend(crate::workflow::notes(&o.reconciled));
        return output::lines(&out);
    }
    let Some(v) = &o.view else {
        return String::new();
    };
    let mut f = Fields::default();
    if let Some(u) = unlock_text(&v.unlock) {
        f.add("Unlocked by", u);
    }
    f.add(
        "Current boot",
        match (&v.running.build, v.is_root) {
            (Some(b), _) => format!("Ruki build {} ({})", short(&b.id), state_name(b.state)),
            (None, true) => "Not a Ruki UKI".to_owned(),
            (None, false) => "Unknown, needs root".to_owned(),
        },
    );
    match &v.root {
        Ok(r) => f.add(
            "Root volume",
            format!(
                "/dev/{} ({} {})",
                r.slaves.join(", "),
                r.luks_version,
                r.luks_uuid
            ),
        ),
        Err(e) => f.add("Root volume", format!("Unknown: {}", e.message)),
    };
    match &v.header {
        Ok(h) => {
            if let Some(t) = v.record().and_then(|r| r.tpm_slot) {
                f.add(
                    "TPM2 keyslot",
                    format!(
                        "{t}{}",
                        if v.record().is_some_and(|r| r.pin) {
                            ", with a PIN"
                        } else {
                            ""
                        }
                    ),
                );
            }
            let fallback = keyslots_text(h);
            f.add(
                "Fallback",
                if fallback.is_empty() {
                    "None".to_owned()
                } else {
                    let mut c = fallback.chars();
                    c.next()
                        .map(|x| x.to_uppercase().collect::<String>() + c.as_str())
                        .unwrap_or_default()
                },
            );
        }
        Err(_) if !v.is_root => {}
        Err(e) => {
            f.add("Keyslots", format!("Unknown: {e}"));
        }
    }
    if let (Some(_), Some(r)) = (v.recovery_slot(), v.record()) {
        f.add(
            "Recovery key",
            match r.recovery_proven {
                None => "Not tested, run `sudo ruki tpm test-recovery`".to_owned(),
                Some(t) => {
                    let days = usize::try_from(v.now.saturating_sub(t) / 86_400).unwrap_or(0);
                    let again = if days >= RECOVERY_REMINDER_DAYS {
                        ", test it again with `sudo ruki tpm test-recovery`"
                    } else {
                        ""
                    };
                    match days {
                        0 => "Tested today".to_owned(),
                        _ => format!("Tested {} ago{again}", count(days, "day")),
                    }
                }
            },
        );
    }
    if let Some(l) = v.capability.lockout
        && (l.in_lockout || l.counter > 0)
    {
        f.add(
            "Wrong PINs",
            format!(
                "{}{}",
                l.counter,
                l.max_tries.map(|m| format!(" of {m}")).unwrap_or_default()
            ),
        );
    }
    let mut lines = Vec::new();
    for p in measure::REPLAYED {
        if let PcrCheck::Mismatch { .. } = v.evidence.check(p) {
            lines.push((
                Level::Warning,
                format!("PCR {p} does not match the boot log."),
            ));
        }
    }
    if let Some(d) = v.pcr7_drift().filter(|d| !d.is_empty()) {
        lines.push((
            Level::Warning,
            format!("The Secure Boot state changed: {}.", d.join(", ")),
        ));
    }
    // Without root the LUKS2 header was not read, so nothing is said about the enrollment.
    let (state, next) = match v.state() {
        State::Off | State::ProfilePending if !v.is_root => (
            "Unknown",
            Some("run `sudo ruki tpm status` to check the enrollment".to_owned()),
        ),
        s => (state_text(s), next_step(v)),
    };
    format!(
        "TPM2 unlock: {state}\n{}\n{}{}",
        next.map_or_else(String::new, |n| format!("{}\n", sentence(&n))),
        f.render(),
        if lines.is_empty() {
            String::new()
        } else {
            format!("\n{}", output::lines(&lines))
        }
    )
}

pub(crate) fn json_body(o: &Outcome) -> Vec<(&'static str, Json)> {
    let mut body = vec![(
        "result",
        match &o.result {
            Ok(notes) => Json::Object(vec![
                ("ok", Json::Bool(true)),
                (
                    "notes",
                    Json::Array(notes.iter().map(|n| Json::str(n.clone())).collect()),
                ),
            ]),
            Err(f) => Json::Object(vec![
                ("ok", Json::Bool(false)),
                ("code", Json::str(f.code)),
                ("message", Json::str(f.message.clone())),
            ]),
        },
    )];
    body.push((
        "reconciled",
        Json::Array(o.reconciled.iter().map(|n| Json::str(n.clone())).collect()),
    ));
    if let Some(v) = &o.view {
        let c = &v.capability;
        body.push(("state", Json::str(v.state().code())));
        body.push((
            "capability",
            Json::Object(vec![
                ("tpm_version_major", Json::opt(c.version_major, Json::int)),
                ("resource_manager", Json::Bool(c.resource_manager)),
                ("sha256_bank", Json::Bool(c.sha256_bank)),
                ("secure_boot", Json::opt(c.secure_boot, Json::Bool)),
                ("setup_mode", Json::opt(c.setup_mode, Json::Bool)),
                ("measured_uki", Json::Bool(c.measured_uki)),
                (
                    "lockout",
                    Json::opt(c.lockout, |l| {
                        Json::Object(vec![
                            ("in_lockout", Json::Bool(l.in_lockout)),
                            ("counter", Json::int(l.counter)),
                            ("max_tries", Json::opt(l.max_tries, Json::int)),
                        ])
                    }),
                ),
                (
                    "blockers",
                    Json::Array(
                        c.blockers()
                            .into_iter()
                            .map(|(code, _)| Json::str(code))
                            .collect(),
                    ),
                ),
            ]),
        ));
        body.push(("profile", Json::str(v.unlock_mode().as_str())));
        body.push(("boot_uses_profile", Json::Bool(v.running.profile_cmdline)));
        body.push(("measurement", Json::str(v.verdict.code())));
        body.push((
            "pcrs",
            Json::Array(
                measure::REPLAYED
                    .iter()
                    .map(|p| {
                        Json::Object(vec![
                            ("pcr", Json::int(*p)),
                            (
                                "replay",
                                Json::str(match v.evidence.check(*p) {
                                    PcrCheck::Consistent(_) => "consistent",
                                    PcrCheck::Mismatch { .. } => "mismatch",
                                    PcrCheck::Unreadable(_) => "unknown",
                                }),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ));
        body.push((
            "unlocked_by",
            Json::str(match &v.unlock {
                Unlock::Tpm2 => "tpm2".to_owned(),
                Unlock::Other(m) => m.clone(),
                Unlock::Unknown => "unknown".to_owned(),
            }),
        ));
        body.push((
            "record",
            Json::opt(v.record(), |r| {
                Json::Object(vec![
                    ("recovery_slot", Json::opt(r.recovery_slot, Json::int)),
                    ("recovery_proven", Json::opt(r.recovery_proven, Json::int)),
                    ("tpm_slot", Json::opt(r.tpm_slot, Json::int)),
                    ("pcrs", Json::opt(r.pcrs.clone(), Json::str)),
                    ("pin", Json::Bool(r.pin)),
                ])
            }),
        ));
        body.push((
            "pcr7_drift",
            Json::opt(v.pcr7_drift(), |d| {
                Json::Array(d.into_iter().map(Json::str).collect())
            }),
        ));
    }
    body
}

#[cfg(test)]
#[path = "../../tests/unit/tpm.rs"]
mod tests;
