//! Signed Unified Kernel Images for Fedora: build, boot entry, trial boot, promotion, rollback
//! and optional TPM2 unlocking of the root volume.
//!
//! Side effects are confined: Ruki's state files to `state/store.rs`, the key and configuration
//! to `setup_store.rs`, ESP files and processes to `rukibldr`, EFI variables to the `boot`
//! module through `rukibootmgr`'s writer. [`Environment::new`] has no writable variable store,
//! so a fixture environment cannot write firmware.

#![forbid(unsafe_code)]

mod attention;
mod boot;
mod build;
mod cli;
mod config;
mod disable;
mod discover;
mod human;
mod install;
mod json;
mod kernel_install;
mod keys;
mod lifecycle;
mod model;
mod output;
mod report;
mod setup_store;
mod sign;
mod state;
mod state_report;
mod text;
mod tpm;
mod uki;
mod update;
mod vercmp;
mod workflow;

use std::io::{self, Write};
use std::path::PathBuf;

use rukibldr::{BuildId, KernelRelease};
use rukibootmgr::loadopt::BootIndex;
use rukibootmgr::system::SystemRoot;
use rukibootmgr::vars::{EfivarfsReader, VarReader};

use crate::model::{Availability, Inspection, Scope, Severity};

pub use build::BuildHost;
pub use keys::SetupHost;
pub use lifecycle::{HEALTH_QUERIES, SETTLE_SECONDS};
pub use sign::SignHost;

pub(crate) use boot::BootArgs;
pub(crate) use update::UpdateArgs;

/// When `boot confirm --wait` asks: the boot service runs it once per boot, so a trial that is
/// not healthy yet is asked about again instead of failing the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmSchedule {
    /// Before the first attempt.
    pub first: std::time::Duration,
    /// Between attempts.
    pub retry: std::time::Duration,
    /// At most this many attempts.
    pub attempts: u32,
}

impl ConfirmSchedule {
    /// 3 minutes, then every 2 minutes, 15 attempts (about half an hour).
    pub const SERVICE: Self = Self {
        first: std::time::Duration::from_secs(180),
        retry: std::time::Duration::from_secs(120),
        attempts: 15,
    };
}

/// Where `ruki` reads system state from.
///
/// [`Environment::host`] reads the running system. Tests use [`Environment::new`] with a
/// fixture [`SystemRoot`] and a fixture or in-memory [`VarReader`].
pub struct Environment {
    system: SystemRoot,
    vars: Box<dyn VarReader>,
    build: BuildHost,
    sign: SignHost,
    state: state::StatePaths,
    setup: SetupHost,
    firmware: Option<Box<dyn rukibootmgr::write::BootVarStore>>,
    /// `KERNEL_INSTALL_*` variables of the process (the kernel-install hook).
    hook_env: std::collections::BTreeMap<String, String>,
    /// The journal's syslog socket (`None`: do not log to the journal).
    journal: Option<PathBuf>,
    /// stdin is a terminal (`ruki tpm` commands that run secret-bearing tools require it).
    interactive: bool,
    /// The caller's `TERM`, passed to those tools only.
    term: Option<String>,
    confirm_schedule: ConfirmSchedule,
}

impl Environment {
    /// The running system: `/` and the efivarfs at `/sys/firmware/efi/efivars`.
    #[must_use]
    pub fn host() -> Self {
        let hook_env = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .filter(|(k, _)| k.starts_with("KERNEL_INSTALL_"))
            .collect();
        let term = std::env::var("TERM").ok().filter(|t| {
            !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
        });
        let mut env = Self::new(SystemRoot::host(), Box::new(EfivarfsReader::new()));
        env.interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
        env.term = term;
        env.with_firmware_store(Box::new(rukibootmgr::write::EfivarfsStore::system()))
            .with_hook_environment(
                hook_env,
                Some(PathBuf::from(kernel_install::JOURNAL_SOCKET)),
            )
    }

    /// A custom environment (fixtures). Builds use the real system's tools
    /// ([`BuildHost::host`]) unless [`Environment::with_build_host`] replaces them.
    #[must_use]
    pub fn new(system: SystemRoot, vars: Box<dyn VarReader>) -> Self {
        Self {
            vars,
            firmware: None,
            hook_env: std::collections::BTreeMap::new(),
            journal: None,
            interactive: false,
            term: None,
            confirm_schedule: ConfirmSchedule::SERVICE,
            build: BuildHost::host(),
            sign: SignHost::host(),
            setup: SetupHost {
                config: system.path(std::path::Path::new(config::CONFIG_PATH)),
                key_dir: system.path(std::path::Path::new(keys::KEY_DIR)),
                ..SetupHost::host()
            },
            state: state::StatePaths {
                dir: system.path(std::path::Path::new(state::store::STATE_DIR)),
                lock_dir: system.path(std::path::Path::new(state::store::LOCK_DIR)),
            },
            system,
        }
    }

    /// Replaces the `boot confirm --wait` schedule (tests).
    #[must_use]
    pub fn with_confirm_schedule(mut self, schedule: ConfirmSchedule) -> Self {
        self.confirm_schedule = schedule;
        self
    }

    /// Whether stdin counts as an interactive terminal (tests; the host detects it).
    #[must_use]
    pub fn with_interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }

    /// Replaces where Ruki's state (ledger, journal, lock) is read from (tests).
    #[must_use]
    pub fn with_state_paths(mut self, paths: state::StatePaths) -> Self {
        self.state = paths;
        self
    }

    /// Replaces where builds find their tools and system facts (tests).
    #[must_use]
    pub fn with_build_host(mut self, build: BuildHost) -> Self {
        self.build = build;
        self
    }

    /// Replaces how `ruki uki sign`/`verify-signature` run their tools (tests).
    #[must_use]
    pub fn with_sign_host(mut self, sign: SignHost) -> Self {
        self.sign = sign;
        self
    }

    /// Sets the writable boot-variable store used by `ruki boot register|stage|unstage`.
    /// [`Environment::new`] has none, so fixture environments can never write firmware unless a
    /// test supplies a store (an in-memory one, or a temporary directory).
    #[must_use]
    pub fn with_firmware_store(mut self, store: Box<dyn rukibootmgr::write::BootVarStore>) -> Self {
        self.firmware = Some(store);
        self
    }

    /// Sets what `ruki kernel-install` sees of its caller: the `KERNEL_INSTALL_*` variables, and
    /// the syslog socket it logs to (`None`: no journal). [`Environment::new`] has neither.
    #[must_use]
    pub fn with_hook_environment(
        mut self,
        variables: std::collections::BTreeMap<String, String>,
        journal: Option<PathBuf>,
    ) -> Self {
        self.hook_env = variables;
        self.journal = journal;
        self
    }

    /// Replaces where `ruki key init`, `ruki key status` and `ruki update` find the
    /// configuration and key material, and their required owner (tests).
    #[must_use]
    pub fn with_setup_host(mut self, setup: SetupHost) -> Self {
        self.setup = setup;
        self
    }
}

/// A parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `ruki boot list`.
    BootList { json: bool },
    /// `ruki boot inspect <NNNN>`.
    BootInspect {
        /// The entry to inspect.
        index: BootIndex,
        json: bool,
    },
    /// `ruki status`.
    Status { json: bool },
    /// `ruki discover` (read-only).
    Discover { json: bool },
    /// `ruki state` (read-only view of the ledger, journal and lock).
    State { json: bool },
    /// `ruki uki inspect <PATH>` (read-only; never touches EFI variables).
    UkiInspect {
        /// The file to inspect.
        path: PathBuf,
        /// Expected kernel release (`--kver`).
        kver: Option<KernelRelease>,
        /// Expected build id (`--build-id`).
        build_id: Option<BuildId>,
        json: bool,
    },
    /// `ruki update` (root only): the kernel-update workflow (cleanup, build, sign, verify,
    /// install, boot entry and one trial boot); see `workflow`.
    Update {
        /// `--kver`; `None`: the newest installed kernel.
        kver: Option<KernelRelease>,
        esp: Option<PathBuf>,
        /// `--no-boot`: stop after the installation.
        no_boot: bool,
        json: bool,
    },
    /// `ruki key init` (root only; `openssl`; creates `/etc/ruki/keys` and `/etc/ruki/ruki.conf`,
    /// never replacing anything).
    KeyInit { json: bool },
    /// `ruki boot register` (root only; creates one Ruki-owned `Boot####`).
    BootRegister {
        /// The request.
        args: BootArgs,
        json: bool,
    },
    /// `ruki boot stage` (root only; sets `BootNext` to the build's own entry, or
    /// defers).
    BootStage {
        /// The request.
        args: BootArgs,
        json: bool,
    },
    /// `ruki boot unstage` (root only; deletes `BootNext` if it is the build's entry).
    BootUnstage {
        /// The request.
        args: BootArgs,
        json: bool,
    },
    /// `ruki boot reconcile` (root only; classifies staged trials; may re-stage a
    /// preempted one).
    BootReconcile { esp: Option<PathBuf>, json: bool },
    /// `ruki boot confirm` (root only; promotes a healthy trial: `BootOrder` prepend).
    BootConfirm {
        esp: Option<PathBuf>,
        json: bool,
        /// `--wait`: [`ConfirmSchedule`].
        wait: bool,
    },
    /// `ruki boot health` (root only): the evaluation `boot confirm` would make, and
    /// nothing else. It never promotes, records a failure or writes firmware.
    BootHealth { esp: Option<PathBuf>, json: bool },
    /// `ruki boot rollback` (root only; moves the previous good entry to the front of
    /// `BootOrder`).
    BootRollback { esp: Option<PathBuf>, json: bool },
    /// `ruki boot gc` (root only; retires the Ruki builds that are no longer needed).
    BootGc { esp: Option<PathBuf>, json: bool },
    /// `ruki disable [--purge]` (root only; Ruki's entries leave `BootOrder`; `--purge` retires
    /// every build).
    Disable {
        purge: bool,
        esp: Option<PathBuf>,
        json: bool,
    },
    /// `ruki enable` (root only; resumes after `ruki disable`).
    Enable { esp: Option<PathBuf>, json: bool },
    /// `ruki kernel-install …`: the backend of the kernel-install plugin. It always
    /// ends with status 0; failures are printed, sent to the journal and recorded in the ledger.
    KernelInstall {
        /// kernel-install's plugin arguments, verbatim.
        args: Vec<String>,
    },
    /// `ruki key rotate`: stage a new signing key, then activate it once enrolled.
    KeyRotate {
        /// JSON output.
        json: bool,
    },
    /// `ruki tpm …`.
    Tpm {
        /// The subcommand.
        verb: tpm::TpmVerb,
        /// JSON output.
        json: bool,
    },
    /// `ruki key status` (read-only: configuration, key material, MOK enrollment).
    KeyStatus { json: bool },
}

impl Command {
    /// The command name used in JSON documents (`boot list`, `boot inspect`, `status`,
    /// `uki inspect`, `uki build`).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::BootList { .. } => "boot list",
            Self::BootInspect { .. } => "boot inspect",
            Self::Status { .. } => "status",
            Self::Discover { .. } => "discover",
            Self::State { .. } => "state",
            Self::UkiInspect { .. } => "uki inspect",
            Self::Update { .. } => "update",
            Self::KeyInit { .. } => "key init",
            Self::KeyStatus { .. } => "key status",
            Self::KeyRotate { .. } => "key rotate",
            Self::Tpm { verb, .. } => verb.name(),
            Self::BootRegister { .. } => "boot register",
            Self::BootStage { .. } => "boot stage",
            Self::BootUnstage { .. } => "boot unstage",
            Self::BootReconcile { .. } => "boot reconcile",
            Self::BootConfirm { .. } => "boot confirm",
            Self::BootHealth { .. } => "boot health",
            Self::BootRollback { .. } => "boot rollback",
            Self::BootGc { .. } => "boot gc",
            Self::Disable { .. } => "disable",
            Self::Enable { .. } => "enable",
            Self::KernelInstall { .. } => "kernel-install",
        }
    }

    /// Whether the command is read-only (all except `uki build`, `uki sign`,
    /// `uki verify-signature`, which writes its work directory, and `uki build-signed`).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        !matches!(
            self,
            Self::Update { .. }
                | Self::KeyInit { .. }
                | Self::KeyRotate { .. }
                | Self::BootRegister { .. }
                | Self::BootStage { .. }
                | Self::BootUnstage { .. }
                | Self::BootReconcile { .. }
                | Self::BootConfirm { .. }
                | Self::BootHealth { .. }
                | Self::BootRollback { .. }
                | Self::BootGc { .. }
                | Self::Disable { .. }
                | Self::Enable { .. }
                | Self::KernelInstall { .. }
        ) && !matches!(self, Self::Tpm { verb, .. } if *verb != tpm::TpmVerb::Status)
    }

    fn json(&self) -> bool {
        match self {
            Self::BootList { json }
            | Self::BootInspect { json, .. }
            | Self::Status { json }
            | Self::Discover { json }
            | Self::State { json }
            | Self::UkiInspect { json, .. }
            | Self::Update { json, .. }
            | Self::KeyInit { json }
            | Self::KeyStatus { json }
            | Self::KeyRotate { json }
            | Self::Tpm { json, .. }
            | Self::BootRegister { json, .. }
            | Self::BootStage { json, .. }
            | Self::BootUnstage { json, .. }
            | Self::BootReconcile { json, .. }
            | Self::BootConfirm { json, .. }
            | Self::BootHealth { json, .. }
            | Self::BootRollback { json, .. }
            | Self::BootGc { json, .. }
            | Self::Disable { json, .. }
            | Self::Enable { json, .. } => *json,
            Self::KernelInstall { .. } => false,
        }
    }
}

/// The exit statuses of `ruki`, a stable interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExitStatus {
    /// 0: inspection completed without warnings.
    Success,
    /// 1: fatal internal or I/O error (for example, writing the output failed).
    Fatal,
    /// 2: invalid command line or invalid argument (for example, a malformed entry id).
    InvalidInput,
    /// 3: inspection completed, but with warnings: some information could not be read,
    /// decoded or resolved, or an anomaly was observed. Details are in the diagnostics.
    Warnings,
    /// 4: the EFI environment is unavailable (not booted in UEFI mode, or efivarfs not mounted).
    EfiUnavailable,
    /// 5: `boot inspect` was asked for an entry that is neither listed nor referenced.
    EntryNotFound,
    /// 6: `uki inspect`: the file could not be read (missing, permission denied, not a regular
    /// file, I/O error).
    FileUnreadable,
    /// 7: `uki inspect`: the file is not an inspectable PE32+ image (malformed, truncated,
    /// PE32, larger than the inspection limit).
    InvalidPe,
    /// 8: `uki inspect`: the file is a PE32+ image, but the UKI structure check found
    /// problems. `uki build`: the built UKI failed verification (structure or exact
    /// `.cmdline`). Details are in the diagnostics.
    UkiInvalid,
    /// 9: `uki build`: a precondition failed; the dracut build was not started.
    BuildRefused,
    /// 10: `uki build`: dracut could not be run or failed, produced no output, or its output is
    /// not an inspectable PE32+ image.
    BuildFailed,
    /// 11: `uki sign`, `uki verify-signature`: a precondition failed; no tool was started
    /// (or the tool is not installed).
    Refused,
    /// 12: `uki sign`: `sbsign` failed or its output is unusable; nothing was published.
    SignFailed,
    /// 13: `uki sign`, `uki verify-signature`: the signature is missing, malformed, or did not
    /// verify against the pinned certificate.
    SignatureInvalid,
    /// 14: `uki build-signed`: the UKI was built and is valid, but dracut's output needs
    /// attention (unexplained or truncated stderr, or an unexplained logfile); it was **not
    /// signed** and nothing was published.
    BuildNeedsAttention,
    /// 15: `uki install`: placement on the ESP failed after it started; everything the attempt
    /// created was removed or is recorded as a pending intent (see the diagnostics).
    InstallFailed,
    /// 16: `boot register|stage|unstage`: a firmware variable write was attempted and failed, or
    /// could not be verified by reading it back. The variable was re-read and the ledger
    /// reconciled from what was found (see the diagnostics).
    FirmwareFailed,
    /// 17: `tpm`: a LUKS2/TPM2 tool ran and failed, or its result could not be verified from the
    /// LUKS2 header (the header and Ruki's record were reconciled; see the output).
    TpmFailed,
}

impl ExitStatus {
    /// The numeric process exit code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Fatal => 1,
            Self::InvalidInput => 2,
            Self::Warnings => 3,
            Self::EfiUnavailable => 4,
            Self::EntryNotFound => 5,
            Self::FileUnreadable => 6,
            Self::InvalidPe => 7,
            Self::UkiInvalid => 8,
            Self::BuildRefused => 9,
            Self::BuildFailed => 10,
            Self::Refused => 11,
            Self::SignFailed => 12,
            Self::SignatureInvalid => 13,
            Self::BuildNeedsAttention => 14,
            Self::InstallFailed => 15,
            Self::FirmwareFailed => 16,
            Self::TpmFailed => 17,
        }
    }

    /// The `outcome` string used in JSON documents.
    #[must_use]
    pub fn outcome(self) -> &'static str {
        match self {
            Self::Success => "complete",
            Self::Fatal => "fatal_error",
            Self::InvalidInput => "invalid_input",
            Self::Warnings => "complete_with_warnings",
            Self::EfiUnavailable => "efi_unavailable",
            Self::EntryNotFound => "entry_not_found",
            Self::FileUnreadable => "file_unreadable",
            Self::InvalidPe => "invalid_pe",
            Self::UkiInvalid => "uki_invalid",
            Self::BuildRefused => "build_refused",
            Self::BuildFailed => "build_failed",
            Self::Refused => "refused",
            Self::SignFailed => "sign_failed",
            Self::SignatureInvalid => "signature_invalid",
            Self::BuildNeedsAttention => "build_needs_attention",
            Self::InstallFailed => "install_failed",
            Self::FirmwareFailed => "firmware_write_failed",
            Self::TpmFailed => "tpm_operation_failed",
        }
    }
}

impl From<ExitStatus> for std::process::ExitCode {
    fn from(s: ExitStatus) -> Self {
        Self::from(s.code())
    }
}

/// Diagnostic scopes reported by `boot list`.
pub(crate) fn list_scopes(s: Scope) -> bool {
    matches!(
        s,
        Scope::Environment | Scope::BootVariables | Scope::Entry(_)
    )
}

/// Diagnostic scopes reported by `boot inspect`.
pub(crate) fn inspect_scopes(s: Scope, target: BootIndex) -> bool {
    match s {
        Scope::Environment | Scope::BootVariables => true,
        Scope::Entry(i) => i == target,
        Scope::Identity | Scope::Management => false,
    }
}

fn exit_status(i: &Inspection, cmd: &Command) -> ExitStatus {
    if let Availability::Unavailable(_) = i.availability {
        return ExitStatus::EfiUnavailable;
    }
    let diags = match cmd {
        Command::BootList { .. } => i.diagnostics_for(list_scopes),
        Command::BootInspect { index, .. } => {
            if i.entry(*index).is_none() {
                return ExitStatus::EntryNotFound;
            }
            i.diagnostics_for(|s| inspect_scopes(s, *index))
        }
        Command::Status { .. }
        | Command::Discover { .. }
        | Command::State { .. }
        | Command::UkiInspect { .. }
        | Command::Update { .. }
        | Command::KeyInit { .. }
        | Command::KeyStatus { .. }
        | Command::KeyRotate { .. }
        | Command::Tpm { .. }
        | Command::BootRegister { .. }
        | Command::BootStage { .. }
        | Command::BootUnstage { .. }
        | Command::BootReconcile { .. }
        | Command::BootConfirm { .. }
        | Command::BootHealth { .. }
        | Command::BootRollback { .. }
        | Command::BootGc { .. }
        | Command::Disable { .. }
        | Command::Enable { .. }
        | Command::KernelInstall { .. } => i.diagnostics_for(|_| true),
    };
    if diags.iter().any(|d| d.severity >= Severity::Warning) {
        ExitStatus::Warnings
    } else {
        ExitStatus::Success
    }
}

/// Executes a parsed command against `env`. Read-only except `uki build`.
fn execute(cmd: &Command, env: &Environment) -> (String, ExitStatus) {
    if let Command::UkiInspect {
        path,
        kver,
        build_id,
        json,
    } = cmd
    {
        let outcome = uki::inspect_file(path, kver.as_ref(), build_id.as_ref());
        let status = outcome.status();
        let text = if *json {
            report::uki_inspect(
                &outcome,
                cmd,
                status,
                path,
                kver.as_ref(),
                build_id.as_ref(),
            )
            .to_pretty_string()
        } else {
            human::uki_inspect(&outcome, path)
        };
        return (text, status);
    }
    if let Command::State { json } = cmd {
        let view = state::StateView::collect(&env.state);
        let status = state_report::status(&view);
        let text = if *json {
            report::envelope(cmd, status, state_report::json_body(&view)).to_pretty_string()
        } else {
            state_report::human(&view)
        };
        return (text, status);
    }
    if let Command::Discover { json } = cmd {
        let d = discover::Discovery::collect(env, &env.state);
        let status = if d.findings.iter().any(|f| f.severity >= Severity::Warning) {
            ExitStatus::Warnings
        } else {
            ExitStatus::Success
        };
        let text = if *json {
            report::envelope(cmd, status, discover::json_body(&d)).to_pretty_string()
        } else {
            discover::human(&d)
        };
        return (text, status);
    }
    if let Command::Update {
        kver,
        esp,
        no_boot,
        json,
    } = cmd
    {
        let kver = match kver
            .clone()
            .map_or_else(|| workflow::newest_kernel(env), Ok)
        {
            Ok(k) => k,
            Err(f) => {
                let status = f.status;
                let text = if *json {
                    report::envelope(
                        cmd,
                        status,
                        vec![
                            ("updated", json::Json::Bool(false)),
                            ("firmware_changed", json::Json::Bool(false)),
                            (
                                "error",
                                json::Json::Object(vec![
                                    ("code", json::Json::str(f.code)),
                                    ("stage", json::Json::str(f.stage)),
                                    ("message", json::Json::str(f.message.clone())),
                                ]),
                            ),
                        ],
                    )
                    .to_pretty_string()
                } else {
                    output::error(&f.message)
                };
                return (text, status);
            }
        };
        let args = UpdateArgs {
            kver,
            esp: esp.clone(),
            entry_token: None,
        };
        let outcome = workflow::run(&args, env, !*no_boot);
        let status = outcome.status();
        let text = if *json {
            report::envelope(cmd, status, workflow::json_body(&outcome)).to_pretty_string()
        } else {
            workflow::human(&outcome)
        };
        return (text, status);
    }
    let toggled = match cmd {
        Command::Disable { purge, esp, .. } => Some(disable::disable(env, esp.as_deref(), *purge)),
        Command::Enable { esp, .. } => Some(disable::enable(env, esp.as_deref())),
        _ => None,
    };
    if let Some(outcome) = toggled {
        let status = outcome.status();
        let text = if cmd.json() {
            report::envelope(cmd, status, disable::json_body(&outcome)).to_pretty_string()
        } else {
            disable::human(&outcome)
        };
        return (text, status);
    }
    let boot_write = match cmd {
        Command::BootRegister { args, json } => Some((boot::Verb::Register, args, json)),
        Command::BootStage { args, json } => Some((boot::Verb::Stage, args, json)),
        Command::BootUnstage { args, json } => Some((boot::Verb::Unstage, args, json)),
        _ => None,
    };
    if let Some((verb, args, json)) = boot_write {
        let outcome = boot::run(verb, args, env);
        let status = outcome.status();
        let text = if *json {
            report::envelope(cmd, status, boot::json_body(&outcome)).to_pretty_string()
        } else {
            boot::human(&outcome)
        };
        return (text, status);
    }
    // `kernel-install`: never a failure status, whatever happens inside.
    if let Command::KernelInstall { args } = cmd {
        let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            kernel_install::run(args, env)
        }))
        .unwrap_or_else(|_| output::error("ruki stopped because of an internal error"));
        return (text, ExitStatus::Success);
    }
    let lifecycle_cmd = match cmd {
        Command::BootReconcile { esp, json } => Some((lifecycle::Verb::Reconcile, esp, json)),
        Command::BootConfirm { esp, json, .. } => Some((lifecycle::Verb::Confirm, esp, json)),
        Command::BootHealth { esp, json } => Some((lifecycle::Verb::Health, esp, json)),
        Command::BootRollback { esp, json } => Some((lifecycle::Verb::Rollback, esp, json)),
        Command::BootGc { esp, json } => Some((lifecycle::Verb::Gc, esp, json)),
        _ => None,
    };
    if let Some((verb, esp, json)) = lifecycle_cmd {
        let outcome = lifecycle::run(verb, esp.as_deref(), env);
        let status = outcome.status();
        let text = if *json {
            report::envelope(cmd, status, lifecycle::json_body(&outcome)).to_pretty_string()
        } else {
            lifecycle::human(verb, &outcome)
        };
        return (text, status);
    }
    if let Command::KeyInit { json } = cmd {
        let is_root = install::check_root(env).is_ok();
        let outcome = keys::init(&env.setup, &env.state, env.sign.runner.as_ref(), is_root);
        let status = outcome
            .as_ref()
            .map_or_else(|f| f.status, |_| ExitStatus::Success);
        let text = if *json {
            report::envelope(cmd, status, keys::init_json(&outcome)).to_pretty_string()
        } else {
            keys::init_human(&outcome)
        };
        return (text, status);
    }
    if let Command::Tpm { verb, json } = cmd {
        let outcome = tpm::run(*verb, env);
        let status = outcome.status();
        let text = if *json {
            report::envelope(cmd, status, tpm::json_body(&outcome)).to_pretty_string()
        } else {
            tpm::human(&outcome)
        };
        return (text, status);
    }
    if let Command::KeyRotate { json } = cmd {
        let outcome = keys::rotate(env);
        let status = outcome
            .as_ref()
            .map_or_else(|f| f.status, |_| ExitStatus::Success);
        let text = if *json {
            report::envelope(cmd, status, keys::rotate_json(&outcome)).to_pretty_string()
        } else {
            keys::rotate_human(&outcome)
        };
        return (text, status);
    }
    if let Command::KeyStatus { json } = cmd {
        let st = keys::status(&env.setup, env.vars.as_ref());
        let status = st.status();
        let text = if *json {
            report::envelope(cmd, status, keys::status_json(&st)).to_pretty_string()
        } else {
            keys::status_human(&st)
        };
        return (text, status);
    }
    let mut inspection = Inspection::collect(env);
    if let Command::Status { .. } = cmd {
        let a = attention::collect(env, &inspection);
        inspection.diagnostics.extend(a.diagnostics);
        inspection.verdict = Some(a.verdict);
    }
    let status = exit_status(&inspection, cmd);
    let text = match (cmd, cmd.json()) {
        (Command::BootList { .. }, true) => {
            report::boot_list(&inspection, cmd, status).to_pretty_string()
        }
        (Command::BootList { .. }, false) => human::boot_list(&inspection),
        (Command::BootInspect { index, .. }, true) => {
            report::boot_inspect(&inspection, cmd, status, *index).to_pretty_string()
        }
        (Command::BootInspect { index, .. }, false) => human::boot_inspect(&inspection, *index),
        (Command::Status { .. }, true) => {
            report::status(&inspection, cmd, status).to_pretty_string()
        }
        (Command::Status { .. }, false) => human::status(&inspection),
        (
            Command::Discover { .. }
            | Command::State { .. }
            | Command::UkiInspect { .. }
            | Command::Update { .. }
            | Command::KeyInit { .. }
            | Command::KeyStatus { .. }
            | Command::KeyRotate { .. }
            | Command::Tpm { .. }
            | Command::BootRegister { .. }
            | Command::BootStage { .. }
            | Command::BootUnstage { .. }
            | Command::BootReconcile { .. }
            | Command::BootConfirm { .. }
            | Command::BootHealth { .. }
            | Command::BootRollback { .. }
            | Command::BootGc { .. }
            | Command::Disable { .. }
            | Command::Enable { .. }
            | Command::KernelInstall { .. },
            _,
        ) => String::new(),
    };
    (text, status)
}

/// Whether the text of a finished command is an error message for stderr. JSON documents and
/// reports are the requested output, whatever they say, and so is the hook's log.
fn is_error_output(cmd: &Command, status: ExitStatus) -> bool {
    let report = match cmd {
        Command::Status { .. }
        | Command::Discover { .. }
        | Command::State { .. }
        | Command::KernelInstall { .. } => true,
        Command::UkiInspect { .. } => status == ExitStatus::UkiInvalid,
        _ => false,
    };
    !cmd.json() && !report && !matches!(status, ExitStatus::Success | ExitStatus::Warnings)
}

/// Runs `ruki` with `args` (including the program name) against `env`.
///
/// Normal output goes to `out`; usage errors and the message of a failed command go to `err`. Returns the exit status. A closed
/// output pipe ends output silently and keeps the inspection's exit status; any other write
/// error yields [`ExitStatus::Fatal`].
pub fn run<I, T>(args: I, env: &Environment, out: &mut dyn Write, err: &mut dyn Write) -> ExitStatus
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let parsed = cli::parse(args);
    // The kernel-install hook must never fail a kernel transaction, not even when its output
    // cannot be written.
    let always_succeeds =
        matches!(&parsed, cli::Parsed::Command(c) if matches!(**c, Command::KernelInstall { .. }));
    if let cli::Parsed::Command(cmd) = &parsed
        && let Command::BootConfirm { wait: true, .. } = **cmd
    {
        return confirm_until_settled(cmd, env, out, err);
    }
    let (text, to_err, status) = match parsed {
        cli::Parsed::Command(cmd) => {
            let (text, status) = execute(&cmd, env);
            (text, is_error_output(&cmd, status), status)
        }
        cli::Parsed::Info(text) => (text, false, ExitStatus::Success),
        cli::Parsed::Usage(text) => (text, true, ExitStatus::InvalidInput),
    };
    let written = {
        let sink: &mut dyn Write = if to_err { &mut *err } else { &mut *out };
        sink.write_all(text.as_bytes()).and_then(|()| sink.flush())
    };
    match written {
        Ok(()) => status,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => status,
        Err(_) if always_succeeds => ExitStatus::Success,
        Err(e) => {
            // Best effort: if stderr is unusable too there is nowhere left to report it.
            let _ = writeln!(err, "ruki: cannot write output: {e}");
            ExitStatus::Fatal
        }
    }
}

/// `ruki boot confirm --wait`.
fn confirm_until_settled(
    cmd: &Command,
    env: &Environment,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitStatus {
    let ledger = state::store::load_ledger(&env.state, state::store::Policy::PRODUCTION);
    let settle = lifecycle::trial_awaits_confirmation(&ledger, boot::read_boot_id(env).as_ref());
    ask_until_final(
        cmd,
        env.confirm_schedule,
        settle,
        || execute(cmd, env),
        out,
        err,
        std::thread::sleep,
    )
}

/// Runs `attempt` on `schedule` until its status is final for this boot: success, refusals (11),
/// firmware failures (16), fatal errors, usage errors and a missing EFI. Anything else, normally
/// "not healthy yet" (3), is asked again. Each report is written as soon as it is known.
/// Without a trial to `settle`, one attempt runs at once: its result cannot change by waiting.
fn ask_until_final(
    cmd: &Command,
    schedule: ConfirmSchedule,
    settle: bool,
    mut attempt: impl FnMut() -> (String, ExitStatus),
    out: &mut dyn Write,
    err: &mut dyn Write,
    mut sleep: impl FnMut(std::time::Duration),
) -> ExitStatus {
    let attempts = if settle {
        sleep(schedule.first);
        schedule.attempts
    } else {
        1
    };
    let mut status = ExitStatus::Warnings;
    for n in 1..=attempts {
        if n > 1 {
            sleep(schedule.retry);
        }
        let (text, s) = attempt();
        status = s;
        let sink: &mut dyn Write = if is_error_output(cmd, s) {
            &mut *err
        } else {
            &mut *out
        };
        if let Err(e) = sink.write_all(text.as_bytes()).and_then(|()| sink.flush())
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            let _ = writeln!(err, "ruki: cannot write output: {e}");
            return ExitStatus::Fatal;
        }
        if matches!(
            status,
            ExitStatus::Success
                | ExitStatus::Fatal
                | ExitStatus::InvalidInput
                | ExitStatus::EfiUnavailable
                | ExitStatus::Refused
                | ExitStatus::FirmwareFailed
        ) {
            break;
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::ExitStatus as S;
    use super::{ConfirmSchedule, ask_until_final};
    use std::time::Duration;

    /// Runs the `--wait` loop over scripted statuses; returns the final status, the number of
    /// attempts, the sleeps and the output.
    fn waited(statuses: &[S]) -> (S, usize, Vec<Duration>, String) {
        waited_with(true, statuses)
    }

    fn waited_with(settle: bool, statuses: &[S]) -> (S, usize, Vec<Duration>, String) {
        let schedule = ConfirmSchedule {
            first: Duration::from_secs(180),
            retry: Duration::from_secs(120),
            attempts: 4,
        };
        let mut calls = 0;
        let mut sleeps = Vec::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let st = ask_until_final(
            &super::Command::BootConfirm {
                esp: None,
                json: true,
                wait: true,
            },
            schedule,
            settle,
            || {
                let s = statuses.get(calls).or(statuses.last()).copied().unwrap();
                calls = calls.saturating_add(1);
                (format!("attempt {calls}\n"), s)
            },
            &mut out,
            &mut err,
            |d| sleeps.push(d),
        );
        (st, calls, sleeps, String::from_utf8(out).unwrap())
    }

    /// A boot without a trial of its own: one attempt, at once, whatever it reports; the service
    /// is not kept active for the settle delay.
    #[test]
    fn without_a_trial_the_confirmation_runs_once_without_waiting() {
        for s in [S::Success, S::Warnings, S::Refused] {
            let (st, n, sleeps, out) = waited_with(false, &[s, S::Success]);
            assert_eq!((st, n), (s, 1));
            assert!(sleeps.is_empty());
            assert_eq!(out, "attempt 1\n");
        }
    }

    /// The service's schedule for an actual trial is unchanged: 3 minutes, then every 2, 15 times.
    #[test]
    fn the_trial_schedule_is_three_minutes_then_every_two_fifteen_times() {
        assert_eq!(ConfirmSchedule::SERVICE.first, Duration::from_secs(180));
        assert_eq!(ConfirmSchedule::SERVICE.retry, Duration::from_secs(120));
        assert_eq!(ConfirmSchedule::SERVICE.attempts, 15);
    }

    #[test]
    fn the_confirmation_waits_then_retries_only_until_a_final_status() {
        let (first, retry) = (Duration::from_secs(180), Duration::from_secs(120));
        // Not healthy yet twice, then promoted: three reports, written as they happen.
        let (st, n, sleeps, out) = waited(&[S::Warnings, S::Warnings, S::Success]);
        assert_eq!((st, n), (S::Success, 3));
        assert_eq!(sleeps, [first, retry, retry]);
        assert_eq!(out, "attempt 1\nattempt 2\nattempt 3\n");
        // Never healthy: bounded, and the last status is the unit's result.
        let (st, n, _, _) = waited(&[S::Warnings]);
        assert_eq!((st, n), (S::Warnings, 4));
        // Final for this boot after one attempt.
        for s in [
            S::Success,
            S::Refused,
            S::FirmwareFailed,
            S::Fatal,
            S::EfiUnavailable,
        ] {
            assert_eq!(waited(&[s]).1, 1, "{s:?}");
        }
        // Other failures are asked again, as the unit's Restart= policy did.
        assert_eq!(waited(&[S::UkiInvalid, S::Success]).1, 2);
    }

    /// Exit codes are an interface (scripts, the confirmation unit's `SuccessExitStatus`).
    #[test]
    fn exit_codes_are_stable() {
        let table = [
            (S::Success, 0, "complete"),
            (S::Fatal, 1, "fatal_error"),
            (S::InvalidInput, 2, "invalid_input"),
            (S::Warnings, 3, "complete_with_warnings"),
            (S::EfiUnavailable, 4, "efi_unavailable"),
            (S::EntryNotFound, 5, "entry_not_found"),
            (S::FileUnreadable, 6, "file_unreadable"),
            (S::InvalidPe, 7, "invalid_pe"),
            (S::UkiInvalid, 8, "uki_invalid"),
            (S::BuildRefused, 9, "build_refused"),
            (S::BuildFailed, 10, "build_failed"),
            (S::Refused, 11, "refused"),
            (S::SignFailed, 12, "sign_failed"),
            (S::SignatureInvalid, 13, "signature_invalid"),
            (S::BuildNeedsAttention, 14, "build_needs_attention"),
        ];
        for (status, code, outcome) in table {
            assert_eq!(status.code(), code);
            assert_eq!(status.outcome(), outcome);
        }
    }
}
