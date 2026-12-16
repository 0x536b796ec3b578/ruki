//! `ruki update`: build, sign, verify and publish the UKI for one kernel as one locked,
//! journaled, idempotent operation. A build from the same inputs that is still installed is
//! `up_to_date`. No EFI variable is touched here.

use std::path::{Path, PathBuf};

use rukibldr::{BuildId, EntryToken, KernelRelease, Sha256Digest};
use rukibootmgr::trust::TrustState;

use crate::ExitStatus;
use crate::config::{self, RukiConfig};
use crate::install::{
    EspTarget, InstallFailure, Installed, LOCK_TIMEOUT, VerifiedArtifact, install_core,
    reconcile_pending,
};
use crate::keys::{self, Enrollment};
use crate::output::short;
use crate::state::intent::Intent;
use crate::state::model::{BuildRecord, BuildState, EspPath, FailureRecord, Ledger};
use crate::state::store::{ArtifactDirs, StateError, StateLock};
use crate::{Environment, json::Json};

/// The file name of the signed UKI inside a build's artifact `out/` directory.
pub const ARTIFACT_NAME: &str = "uki.efi";

/// The arguments of `ruki update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateArgs {
    pub kver: KernelRelease,
    /// `--esp` (otherwise the ESP identified by its GPT type).
    pub esp: Option<PathBuf>,
    /// The kernel-install entry token, when the caller already knows it
    /// (`KERNEL_INSTALL_ENTRY_TOKEN` in the kernel-install hook). `None`: read it as
    /// kernel-install would (`/etc/kernel/entry-token`, else the machine id).
    pub entry_token: Option<EntryToken>,
}

/// Inputs that change the UKI but are **not** in the fingerprint. The fingerprint therefore
/// proves that the *recorded* inputs are unchanged, never that the UKI is current; `ruki update`
/// and its reports say so.
pub const NOT_COVERED: &[&str] = &[
    "dracut modules (/usr/lib/dracut/modules.d) and the tools they copy",
    "firmware and microcode files (/usr/lib/firmware) copied into the initramfs",
    "binaries, libraries and other /etc files copied into the host-only initramfs",
];

/// Version of the fingerprint recipe (part of the digest).
pub const INPUTS_FORMAT: &str = "ruki-update-inputs 2";

/// One fingerprint item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputItem {
    /// Stable name.
    pub name: String,
    /// The file, if the item is a file.
    pub path: Option<PathBuf>,
    /// The file's SHA-256, `None` if it does not exist (an absent optional file is an input
    /// too), or the item's text value hashed.
    pub digest: Option<Sha256Digest>,
}

/// The input fingerprint of one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    /// The items, in canonical order.
    pub items: Vec<InputItem>,
    /// SHA-256 of the canonical description of every item.
    pub digest: Sha256Digest,
    /// The TPM2 profile the build uses, also fingerprinted as the item `tpm_profile`.
    pub(crate) profile: Option<crate::tpm::profile::Profile>,
}

impl Inputs {
    /// Builds the fingerprint from items.
    #[must_use]
    pub fn from_items(items: Vec<InputItem>) -> Self {
        let mut text = format!("{INPUTS_FORMAT}\n");
        for i in &items {
            text.push_str(&i.name);
            text.push('\t');
            text.push_str(
                &i.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            );
            text.push('\t');
            text.push_str(
                &i.digest
                    .map_or_else(|| "absent".to_owned(), |d| d.to_string()),
            );
            text.push('\n');
        }
        Self {
            digest: Sha256Digest::of_bytes(text.as_bytes()),
            items,
            profile: None,
        }
    }
}

fn value_item(name: &str, value: &str) -> InputItem {
    InputItem {
        name: name.to_owned(),
        path: None,
        digest: Some(Sha256Digest::of_bytes(value.as_bytes())),
    }
}

fn file_item(name: &str, path: PathBuf, required: bool) -> Result<InputItem, UpdateFailure> {
    let digest = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => None,
        Err(e) => {
            return Err(UpdateFailure::new(
                if e.kind() == std::io::ErrorKind::NotFound {
                    "input_missing"
                } else {
                    "input_unreadable"
                },
                "inputs",
                format!("{name}: {}: {e}", path.display()),
                ExitStatus::Refused,
            ));
        }
        Ok(_) => Some(Sha256Digest::of_file(&path).map_err(|e| {
            UpdateFailure::new(
                "input_unreadable",
                "inputs",
                format!("{name}: {}: {e}", path.display()),
                ExitStatus::Refused,
            )
        })?),
    };
    Ok(InputItem {
        name: name.to_owned(),
        path: Some(path),
        digest,
    })
}

/// The `*.conf` files of a dracut configuration directory, sorted; an absent directory has none.
fn conf_files(dir: &Path) -> Result<Vec<PathBuf>, UpdateFailure> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(UpdateFailure::new(
                "input_unreadable",
                "inputs",
                format!("{}: {e}", dir.display()),
                ExitStatus::Refused,
            ));
        }
    };
    let mut files = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| {
            UpdateFailure::new(
                "input_unreadable",
                "inputs",
                format!("{}: {e}", dir.display()),
                ExitStatus::Refused,
            )
        })?;
        let p = entry.path();
        if p.extension().is_some_and(|x| x == "conf") {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

/// Computes the fingerprint for `kver` (see [`NOT_COVERED`] for what it does not include).
///
/// # Errors
///
/// A required input (kernel image, stub, dracut) is missing or any input is unreadable.
pub(crate) fn collect_inputs(
    env: &Environment,
    kver: &KernelRelease,
    cfg: &RukiConfig,
    profile: Option<crate::tpm::profile::Profile>,
) -> Result<Inputs, UpdateFailure> {
    let b = &env.build;
    let sys = |p: &str| env.system.path(Path::new(p));
    let kdir = b.modules_dir.join(kver.as_str());
    // Ruki's own version is deliberately not an input: upgrading the package must not make every
    // build look stale. A change of what is fingerprinted changes `INPUTS_FORMAT` instead.
    let mut items = vec![
        value_item("kver", kver.as_str()),
        file_item("kernel_image", kdir.join("vmlinuz"), true)?,
        file_item("kernel_modules_dep", kdir.join("modules.dep"), false)?,
        file_item("stub", b.stub.clone(), true)?,
        file_item("dracut", b.dracut.clone(), true)?,
        file_item("kernel_cmdline", b.etc_kernel_cmdline.clone(), false)?,
        file_item("crypttab", sys("/etc/crypttab"), false)?,
        file_item("dracut_conf", sys("/etc/dracut.conf"), false)?,
    ];
    for dir in ["/usr/lib/dracut/dracut.conf.d", "/etc/dracut.conf.d"] {
        for f in conf_files(&sys(dir))? {
            items.push(file_item("dracut_conf_d", f, true)?);
        }
    }
    items.push(value_item(
        "signing_cert_sha256",
        &cfg.signing_cert_sha256.to_string(),
    ));
    // Only with the TPM2 profile: without it the fingerprint is unchanged, so an upgrade
    // rebuilds nothing.
    if let Some(p) = &profile {
        items.push(value_item("tpm_profile", &p.fingerprint_text()));
        let module = sys(crate::tpm::profile::RUKI_DRACUT_MODULE);
        for f in crate::tpm::profile::RUKI_DRACUT_MODULE_FILES {
            items.push(file_item("tpm_dracut_module", module.join(f), true)?);
        }
    }
    let mut inputs = Inputs::from_items(items);
    inputs.profile = profile;
    Ok(inputs)
}

/// [`FailureAux::recorded`] of a failure from before Ruki's state was locked.
pub(crate) const NOT_ATTEMPTED: &str = "not recorded (before the lock)";

/// Why `ruki update` stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateFailure {
    pub(crate) code: &'static str,
    pub(crate) stage: &'static str,
    pub(crate) message: String,
    pub(crate) status: ExitStatus,
    pub(crate) build: Option<BuildId>,
    pub(crate) inputs: Option<Sha256Digest>,
    /// Bookkeeping (boxed: keeps `Result<_, UpdateFailure>` small).
    pub(crate) aux: Box<FailureAux>,
}

/// Bookkeeping of an [`UpdateFailure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FailureAux {
    /// Reconciliation notes.
    pub(crate) reconciled: Vec<String>,
    /// Whether the failure was recorded in the ledger (or why not).
    pub(crate) recorded: Result<(), String>,
    /// A `build` intent still pending: completed only after the failure is recorded, so a crash
    /// in between is reconciled as "recorded".
    pub(crate) intent: Option<u64>,
}

impl UpdateFailure {
    pub(crate) fn new(
        code: &'static str,
        stage: &'static str,
        message: impl Into<String>,
        status: ExitStatus,
    ) -> Self {
        Self {
            code,
            stage,
            message: message.into(),
            status,
            build: None,
            inputs: None,
            aux: Box::new(FailureAux {
                reconciled: Vec::new(),
                recorded: Err(NOT_ATTEMPTED.into()),
                intent: None,
            }),
        }
    }

    fn state(stage: &'static str, e: &StateError) -> Self {
        let f = InstallFailure::state(stage, e);
        Self::new(f.code, f.stage, f.message, f.status)
    }

    fn with_build(mut self, build: BuildId, inputs: Sha256Digest) -> Self {
        self.build = Some(build);
        self.inputs = Some(inputs);
        self
    }
}

impl From<InstallFailure> for UpdateFailure {
    fn from(f: InstallFailure) -> Self {
        let mut u = Self::new(f.code, f.stage, f.message, f.status);
        u.aux.reconciled = f.reconciled;
        u
    }
}

/// What `ruki update` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// A build from the same inputs is installed and its ESP file is intact: nothing done.
    UpToDate,
    /// A signed, verified build from the same inputs existed but was not installed: installed.
    Resumed,
    /// Built, signed, verified and installed.
    Built,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::Resumed => "resumed",
            Self::Built => "built",
        }
    }
}

/// A successful `ruki update`.
#[derive(Debug, Clone)]
pub(crate) struct Updated {
    pub(crate) action: Action,
    pub(crate) kver: KernelRelease,
    pub(crate) build: BuildId,
    /// The build's state after this step.
    pub(crate) state: BuildState,
    pub(crate) inputs: Inputs,
    pub(crate) esp: EspTarget,
    pub(crate) esp_path: EspPath,
    pub(crate) sha256: Option<Sha256Digest>,
    /// The placement, when this run installed.
    pub(crate) installed: Option<Box<Installed>>,
    pub(crate) enrollment: &'static str,
    pub(crate) reconciled: Vec<String>,
}

/// The outcome of `ruki update`.
#[derive(Debug)]
pub(crate) enum UpdateResult {
    Done(Box<Updated>),
    Failed(Box<UpdateFailure>),
}

impl UpdateResult {
    pub(crate) fn status(&self) -> ExitStatus {
        match self {
            Self::Done(u) if u.installed.as_ref().is_some_and(|i| !i.durable) => {
                ExitStatus::Warnings
            }
            Self::Done(_) => ExitStatus::Success,
            Self::Failed(f) => f.status,
        }
    }
}

/// Builds and verifies one artifact. The host implementation runs dracut, `sbsign` and
/// `sbverify`; tests substitute it.
pub(crate) trait Producer {
    /// Builds, signs and verifies into `dirs`; returns the published signed UKI.
    fn build_signed(
        &self,
        kver: &KernelRelease,
        build: BuildId,
        dirs: &ArtifactDirs,
        cfg: &RukiConfig,
        profile: Option<&crate::tpm::profile::Profile>,
    ) -> Result<PathBuf, UpdateFailure>;

    /// Verifies a published artifact again (signature on a private snapshot, then structure),
    /// exactly as installation does.
    fn verify(
        &self,
        lock: &StateLock,
        image: &Path,
        kver: &KernelRelease,
        build: BuildId,
        cfg: &RukiConfig,
    ) -> Result<VerifiedArtifact, UpdateFailure>;
}

/// States from which a build counts as installed for idempotency.
fn installed_or_later(s: BuildState) -> bool {
    matches!(
        s,
        BuildState::Installed
            | BuildState::Registered
            | BuildState::Deferred
            | BuildState::Staged
            | BuildState::Trying
            | BuildState::Preempted
            | BuildState::FellBack
            | BuildState::Mismatch
            | BuildState::NotConfirmed
            | BuildState::Good
            | BuildState::Superseded
            // A rolled-back build: never rebuilt and tried again automatically.
            | BuildState::Rejected
    )
}

fn ledger_err(e: &crate::state::model::LedgerError) -> UpdateFailure {
    UpdateFailure::new(e.code(), "ledger", e.to_string(), ExitStatus::Refused)
}

/// What [`update_core`] did.
#[derive(Debug, Clone)]
pub(crate) struct CoreResult {
    pub(crate) action: Action,
    pub(crate) build: BuildId,
    pub(crate) state: BuildState,
    pub(crate) esp_path: EspPath,
    pub(crate) sha256: Option<Sha256Digest>,
    /// The placement, when this run installed.
    pub(crate) installed: Option<Installed>,
}

/// Steps 6–7 under a held lock, after reconciliation and all checks.
pub(crate) fn update_core(
    lock: &StateLock,
    esp: &EspTarget,
    token: &EntryToken,
    kver: &KernelRelease,
    inputs: &Inputs,
    cfg: &RukiConfig,
    producer: &dyn Producer,
) -> Result<CoreResult, UpdateFailure> {
    let st = |e: StateError| UpdateFailure::state("ledger", &e);
    let ledger: Ledger = lock.open_ledger().map_err(st)?;
    let same: Vec<&BuildRecord> = ledger
        .records()
        .filter(|r| &r.kver == kver && r.inputs == Some(inputs.digest))
        .collect();
    if let Some(r) = same.iter().find(|r| installed_or_later(r.state)) {
        let id = r.id;
        let Some(path) = r.esp_path.clone() else {
            return Err(UpdateFailure::new(
                "ledger_incomplete",
                "idempotency",
                format!("build {id} is recorded as {} without an ESP path", r.state),
                ExitStatus::Refused,
            )
            .with_build(id, inputs.digest));
        };
        return match rukibldr::place::observe(&esp.mount, esp.device, path.file_name()) {
            rukibldr::place::EspFile::Present { sha256, .. } if Some(sha256) == r.sha256 => {
                Ok(CoreResult {
                    action: Action::UpToDate,
                    build: id,
                    state: r.state,
                    esp_path: path,
                    sha256: r.sha256,
                    installed: None,
                })
            }
            rukibldr::place::EspFile::Absent => Err(UpdateFailure::new(
                "installed_file_missing",
                "idempotency",
                format!(
                    "the UKI of build {} ({path}) is missing from the ESP. Ruki does not replace it \
                     automatically",
                    short(&id)
                ),
                ExitStatus::Refused,
            )
            .with_build(id, inputs.digest)),
            other => Err(UpdateFailure::new(
                "installed_file_mismatch",
                "idempotency",
                format!(
                    "{path} on the ESP is not the file Ruki installed for build {} ({other:?}). It \
                     was not changed",
                    short(&id)
                ),
                ExitStatus::Refused,
            )
            .with_build(id, inputs.digest)),
        };
    }
    if let Some(r) = same.iter().find(|r| r.state == BuildState::Signed) {
        let id = r.id;
        let image = lock
            .artifact_dirs(&id)
            .map_err(|e| UpdateFailure::state("artifact", &e).with_build(id, inputs.digest))?
            .out
            .join(ARTIFACT_NAME);
        let art = producer
            .verify(lock, &image, kver, id, cfg)
            .map_err(|f| f.with_build(id, inputs.digest))?;
        if Some(art.sha256) != r.sha256 {
            return Err(UpdateFailure::new(
                "artifact_changed",
                "verification",
                format!("the saved UKI of build {id} has changed since it was signed"),
                ExitStatus::Refused,
            )
            .with_build(id, inputs.digest));
        }
        let i = install_core(lock, esp, &art, token, None)
            .map_err(|f| UpdateFailure::from(f).with_build(id, inputs.digest))?;
        return Ok(CoreResult {
            action: Action::Resumed,
            build: id,
            state: BuildState::Installed,
            esp_path: i.esp_path.clone(),
            sha256: Some(art.sha256),
            installed: Some(i),
        });
    }
    let id = BuildId::generate().map_err(|e| {
        UpdateFailure::new(
            "random_unavailable",
            "build",
            e.to_string(),
            ExitStatus::Fatal,
        )
    })?;
    let fail = |f: UpdateFailure| f.with_build(id, inputs.digest);
    let seq = lock
        .record_intent(&Intent::Build {
            build: id,
            kver: kver.clone(),
            inputs: inputs.digest,
        })
        .map_err(|e| fail(UpdateFailure::state("journal", &e)))?;
    let built = (|| {
        let dirs = lock
            .artifact_dirs(&id)
            .map_err(|e| UpdateFailure::state("artifact", &e))?;
        let image = producer.build_signed(kver, id, &dirs, cfg, inputs.profile.as_ref())?;
        let art = producer.verify(lock, &image, kver, id, cfg)?;
        let mut ledger = lock.open_ledger().map_err(st)?;
        let base = ledger.generation;
        let mut rec = BuildRecord::new(id, kver.clone(), BuildState::Signed);
        rec.sha256 = Some(art.sha256);
        rec.size = Some(art.size);
        rec.inputs = Some(inputs.digest);
        rec.cert = Some(cfg.signing_cert_sha256);
        rec.tpm_profile = inputs.profile.is_some();
        // The signing-key epoch: one unhardened UKI taints the key for good.
        if let Some(s) = ledger.signer(&cfg.signing_cert_sha256).cloned()
            && s.hardened
            && inputs.profile.is_none()
        {
            ledger.set_signer(crate::state::SignerRecord {
                hardened: false,
                ..s
            });
        }
        ledger.insert(rec).map_err(|e| ledger_err(&e))?;
        lock.commit(base, &mut ledger).map_err(st)?;
        Ok(art)
    })()
    .map_err(fail);
    let art = match built {
        Ok(art) => {
            lock.complete_intent(seq)
                .map_err(|e| fail(UpdateFailure::state("journal", &e)))?;
            art
        }
        Err(f) => {
            // The caller records the failure (naming this build) and then the intent is
            // completed, in that order: a crash in between is reconciled as recorded.
            return Err(f.with_intent(seq));
        }
    };
    let i = install_core(lock, esp, &art, token, None).map_err(|f| fail(UpdateFailure::from(f)))?;
    Ok(CoreResult {
        action: Action::Built,
        build: id,
        state: BuildState::Installed,
        esp_path: i.esp_path.clone(),
        sha256: Some(art.sha256),
        installed: Some(i),
    })
}

impl UpdateFailure {
    fn with_intent(mut self, seq: u64) -> Self {
        self.aux.intent = Some(seq);
        self
    }
}

/// Records `f` as the last failure for `kver` and completes its pending `build` intent, if any.
pub(crate) fn record_failure(lock: &StateLock, kver: &KernelRelease, f: &mut UpdateFailure) {
    let result = (|| -> Result<(), String> {
        let stage = f.stage.parse().map_err(|e: String| e)?;
        let code = f.code.parse().map_err(|e: String| e)?;
        let mut ledger = lock.open_ledger().map_err(|e| e.to_string())?;
        let base = ledger.generation;
        let failure = FailureRecord {
            kver: kver.clone(),
            stage,
            code,
            build: f.build,
            inputs: f.inputs,
        };
        // The same failure again (a repeated hook run) is already on record: no new commit.
        if ledger.failure(kver) != Some(&failure) {
            ledger.set_failure(failure);
            lock.commit(base, &mut ledger).map_err(|e| e.to_string())?;
        }
        if let Some(seq) = f.aux.intent {
            lock.complete_intent(seq).map_err(|e| e.to_string())?;
            f.aux.reconciled.push(format!(
                "build operation {seq} closed after recording the failure"
            ));
        }
        Ok(())
    })();
    f.aux.recorded = result;
}

/// Clears the failure record of `kver` after a success; returns whether one was cleared.
fn clear_failure(lock: &StateLock, kver: &KernelRelease) -> Result<bool, StateError> {
    let mut ledger = lock.open_ledger()?;
    if ledger.failure(kver).is_none() {
        return Ok(false);
    }
    let base = ledger.generation;
    ledger.clear_failure(kver);
    lock.commit(base, &mut ledger)?;
    Ok(true)
}

/// The host producer: `uki build-signed` and `uki install` verification.
struct HostProducer<'a> {
    env: &'a Environment,
}

impl Producer for HostProducer<'_> {
    fn build_signed(
        &self,
        kver: &KernelRelease,
        build: BuildId,
        dirs: &ArtifactDirs,
        cfg: &RukiConfig,
        profile: Option<&crate::tpm::profile::Profile>,
    ) -> Result<PathBuf, UpdateFailure> {
        use crate::build::{BuildFailure, BuildSignedArgs, run, status_for};
        let output = dirs.out.join(ARTIFACT_NAME);
        let args = BuildSignedArgs {
            kver: kver.clone(),
            staging: dirs.staging.clone(),
            output: output.clone(),
            key: cfg.signing_key.clone(),
            cert: cfg.signing_cert.clone(),
            cert_sha256: cfg.signing_cert_sha256,
            build_id: Some(build),
            cmdline: profile.map_or(crate::build::CmdlineSource::EtcKernelCmdline, |p| {
                crate::build::CmdlineSource::Given(p.cmdline.clone())
            }),
            add_modules: profile.map_or(&[], |p| p.add_modules()),
        };
        match run(&args, &self.env.build) {
            Ok(()) => Ok(output),
            Err(BuildFailure::Refused(failure)) => Err(UpdateFailure::new(
                failure.code,
                "build",
                failure.message,
                ExitStatus::BuildRefused,
            )),
            Err(BuildFailure::Failed(error)) => Err(UpdateFailure::new(
                error.code(),
                error.phase().name(),
                format!("{error}. The build files are in {}", dirs.dir.display()),
                status_for(&error),
            )),
        }
    }

    fn verify(
        &self,
        lock: &StateLock,
        image: &Path,
        kver: &KernelRelease,
        build: BuildId,
        cfg: &RukiConfig,
    ) -> Result<VerifiedArtifact, UpdateFailure> {
        let args = crate::install::InstallArgs {
            image: image.to_path_buf(),
            kver: kver.clone(),
            build_id: build,
            cert: cfg.signing_cert.clone(),
            cert_sha256: cfg.signing_cert_sha256,
            esp: None,
        };
        crate::install::verify_artifact(lock, self.env, &args).map_err(UpdateFailure::from)
    }
}

/// The checks between the lock and the core: configuration, key material, kernel, enrollment,
/// fingerprint.
fn prepare(
    env: &Environment,
    kver: &KernelRelease,
) -> Result<(RukiConfig, Inputs, &'static str), UpdateFailure> {
    let owner = env.setup.owner;
    match crate::discover::uki_direct_active(&env.system) {
        Ok(false) => {}
        Ok(true) => {
            return Err(UpdateFailure::new(
                "uki_direct_active",
                "conflict",
                format!(
                    "the uki-direct plugin {} conflicts with Ruki. Disable it with \
                     `sudo ln -s /dev/null /etc/kernel/install.d/{}`",
                    crate::discover::UKI_DIRECT_PLUGIN,
                    crate::discover::UKI_DIRECT_PLUGIN
                ),
                ExitStatus::Refused,
            ));
        }
        Err(why) => {
            return Err(UpdateFailure::new(
                "conflict_check_failed",
                "conflict",
                format!("the kernel-install plugins could not be read: {why}"),
                ExitStatus::Refused,
            ));
        }
    }
    let cfg = config::load(&env.setup.config, owner)
        .map_err(|e| UpdateFailure::new(e.code(), "config", e.to_string(), ExitStatus::Refused))?;
    let cert = keys::check_material(&cfg, owner)
        .map_err(|e| UpdateFailure::new(e.code, "key", e.message, ExitStatus::Refused))?;
    let image = env.build.modules_dir.join(kver.as_str()).join("vmlinuz");
    match std::fs::symlink_metadata(&image) {
        Ok(m) if m.file_type().is_file() => {}
        _ => {
            return Err(UpdateFailure::new(
                "kernel_missing",
                "kernel",
                format!(
                    "kernel {kver} is not installed: {} was not found",
                    image.display()
                ),
                ExitStatus::Refused,
            ));
        }
    }
    let enrollment = keys::enrollment(
        &cert.der,
        &TrustState::read(env.vars.as_ref()),
        &keys::read_mok_new(env.vars.as_ref()),
    );
    if let Some(code) = enrollment.refusal() {
        let detail = match &enrollment {
            Enrollment::Pending => {
                "the signing certificate is waiting for confirmation. Reboot and confirm it in \
                 MokManager"
                    .to_owned()
            }
            Enrollment::Revoked { list } => format!(
                "the signing certificate is revoked ({list}). Create a new key with \
                 `sudo ruki key rotate`"
            ),
            Enrollment::Unknown(why) => format!("the Secure Boot keys could not be read: {why}"),
            _ => format!(
                "the signing certificate is not enrolled. Run `sudo mokutil --import {}`, reboot and \
                 confirm it in MokManager",
                cfg.signing_cert
                    .with_file_name(keys::CERT_DER_FILE)
                    .display()
            ),
        };
        return Err(UpdateFailure::new(
            code,
            "trust",
            detail,
            ExitStatus::Refused,
        ));
    }
    let profile = tpm_profile(env, &cfg)?;
    let inputs = collect_inputs(env, kver, &cfg, profile)?;
    Ok((cfg, inputs, enrollment.name()))
}

/// The TPM2 profile of the next build (`tpm.unlock = tpm2`), or `None`.
pub(crate) fn tpm_profile(
    env: &Environment,
    cfg: &RukiConfig,
) -> Result<Option<crate::tpm::profile::Profile>, UpdateFailure> {
    let (config::TpmUnlock::Tpm2, Some(uuid)) = (cfg.tpm.unlock, cfg.tpm.root_luks_uuid.as_deref())
    else {
        return Ok(None);
    };
    let refuse = |e: crate::tpm::profile::ProfileError| {
        UpdateFailure::new(e.code, "tpm_profile", e.message, ExitStatus::Refused)
    };
    let read = |p: &Path| {
        std::fs::read_to_string(p).map_err(|e| {
            UpdateFailure::new(
                "tpm_profile_input",
                "tpm_profile",
                format!("{}: {e}", p.display()),
                ExitStatus::Refused,
            )
        })
    };
    // dracut's tpm2-tss module (added by the profile) requires the `tpm2` binary (tpm2-tools);
    // without it dracut would fail the build. Refuse first, with the reason.
    if !env.system.path(Path::new("/usr/bin/tpm2")).exists() {
        return Err(UpdateFailure::new(
            "tpm_tools_missing",
            "tpm_profile",
            "TPM2 unlocking needs the tpm2-tools package. Run `sudo dnf install tpm2-tools`"
                .to_owned(),
            ExitStatus::Refused,
        ));
    }
    let cmdline = read(&env.build.etc_kernel_cmdline)?;
    let crypttab = read(&env.system.path(Path::new("/etc/crypttab")))?;
    let root = crate::tpm::profile::root_facts(&env.system).map_err(refuse)?;
    crate::tpm::profile::compose(&cmdline, &crypttab, uuid, &root)
        .map(Some)
        .map_err(refuse)
}

/// Runs `ruki update`.
pub(crate) fn run(args: &UpdateArgs, env: &Environment) -> UpdateResult {
    run_with(args, env, &HostProducer { env })
}

pub(crate) fn run_with(
    args: &UpdateArgs,
    env: &Environment,
    producer: &dyn Producer,
) -> UpdateResult {
    let kver = &args.kver;
    let pre = (|| {
        crate::install::check_root(env)?;
        let esp = crate::install::select_esp(env, args.esp.as_deref())?;
        let token = match &args.entry_token {
            Some(t) => t.clone(),
            None => crate::install::entry_token(env)?,
        };
        let lock = StateLock::acquire(&env.state, LOCK_TIMEOUT)
            .map_err(|e| InstallFailure::state("lock", &e))?;
        Ok::<_, InstallFailure>((esp, token, lock))
    })();
    let (esp, token, lock) = match pre {
        Ok(v) => v,
        Err(f) => return UpdateResult::Failed(Box::new(f.into())),
    };
    let mut reconciled = Vec::new();
    let result = (|| {
        reconciled = crate::boot::reconcile_for(&lock, env, &esp)?;
        reconciled.extend(reconcile_pending(&lock, &esp)?);
        let (cfg, inputs, enrollment) = prepare(env, kver)?;
        // The kernel image exists (checked by `prepare`): a build marked `kernel_removed` by an
        // earlier removal of this kernel has its kernel again.
        let mut ledger = lock
            .open_ledger()
            .map_err(|e| UpdateFailure::state("ledger", &e))?;
        let base = ledger.generation;
        // Invariant: while a TPM2 slot is enrolled, never build a UKI without the TPM2
        // profile: such a UKI could unseal the volume without measuring it into PCR 15.
        if inputs.profile.is_none() && ledger.tpm.as_ref().is_some_and(|t| t.tpm_slot.is_some()) {
            return Err(UpdateFailure::new(
                "tpm_profile_required",
                "tpm_profile",
                "TPM2 unlocking is enrolled, but tpm.unlock is off in /etc/ruki/ruki.conf. Set it to \
                 `tpm2`, or run `sudo ruki tpm remove` first"
                    .to_owned(),
                ExitStatus::Refused,
            ));
        }
        let present = ledger.mark_kernel_present(kver);
        if !present.is_empty() {
            lock.commit(base, &mut ledger)
                .map_err(|e| UpdateFailure::state("ledger", &e))?;
            reconciled.push(format!(
                "kernel {kver} is installed again, and {} can be used again",
                crate::output::count(present.len(), "build")
            ));
        }
        let c = update_core(&lock, &esp, &token, kver, &inputs, &cfg, producer)?;
        Ok::<_, UpdateFailure>(Updated {
            action: c.action,
            kver: kver.clone(),
            build: c.build,
            state: c.state,
            inputs,
            esp: esp.clone(),
            esp_path: c.esp_path,
            sha256: c.sha256,
            installed: c.installed.map(Box::new),
            enrollment,
            reconciled: Vec::new(),
        })
    })();
    match result {
        Ok(mut u) => {
            u.reconciled = reconciled;
            if let Err(e) = clear_failure(&lock, kver) {
                u.reconciled.push(format!(
                    "the record of the previous failure could not be cleared: {e}"
                ));
            }
            UpdateResult::Done(Box::new(u))
        }
        Err(mut f) => {
            record_failure(&lock, kver, &mut f);
            let mut notes = reconciled;
            notes.append(&mut f.aux.reconciled);
            f.aux.reconciled = notes;
            UpdateResult::Failed(Box::new(f))
        }
    }
}

fn inputs_json(i: &Inputs) -> Json {
    Json::Object(vec![
        ("fingerprint", Json::str(i.digest.to_string())),
        ("format", Json::str(INPUTS_FORMAT)),
        (
            "items",
            Json::Array(
                i.items
                    .iter()
                    .map(|it| {
                        Json::Object(vec![
                            ("name", Json::str(it.name.clone())),
                            (
                                "path",
                                it.path
                                    .as_ref()
                                    .map_or(Json::Null, |p| Json::str(p.display().to_string())),
                            ),
                            (
                                "sha256",
                                it.digest.map_or(Json::Null, |d| Json::str(d.to_string())),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "not_covered",
            Json::Array(NOT_COVERED.iter().map(|s| Json::str(*s)).collect()),
        ),
    ])
}

pub(crate) fn json_body(o: &UpdateResult) -> Vec<(&'static str, Json)> {
    let notes = |n: &[String]| Json::Array(n.iter().map(|s| Json::str(s.clone())).collect());
    match o {
        UpdateResult::Done(u) => vec![
            ("updated", Json::Bool(true)),
            ("action", Json::str(u.action.name())),
            ("kver", Json::str(u.kver.as_str())),
            ("build_id", Json::str(u.build.to_string())),
            ("inputs", inputs_json(&u.inputs)),
            ("certificate_enrollment", Json::str(u.enrollment)),
            (
                "esp",
                Json::Object(vec![
                    ("mount", Json::str(u.esp.mount.display().to_string())),
                    (
                        "device",
                        Json::str(format!("{}:{}", u.esp.device.0, u.esp.device.1)),
                    ),
                    ("esp_path", Json::str(u.esp_path.to_string())),
                    (
                        "sha256",
                        u.sha256.map_or(Json::Null, |d| Json::str(d.to_string())),
                    ),
                    (
                        "durable",
                        u.installed
                            .as_ref()
                            .map_or(Json::Null, |i| Json::Bool(i.durable)),
                    ),
                ]),
            ),
            ("firmware_changed", Json::Bool(false)),
            ("reconciled", notes(&u.reconciled)),
            ("error", Json::Null),
        ],
        UpdateResult::Failed(f) => vec![
            ("updated", Json::Bool(false)),
            ("action", Json::Null),
            ("kver", Json::Null),
            (
                "build_id",
                f.build.map_or(Json::Null, |b| Json::str(b.to_string())),
            ),
            (
                "inputs",
                f.inputs.map_or(Json::Null, |d| {
                    Json::Object(vec![("fingerprint", Json::str(d.to_string()))])
                }),
            ),
            ("certificate_enrollment", Json::Null),
            ("esp", Json::Null),
            ("firmware_changed", Json::Bool(false)),
            ("reconciled", notes(&f.aux.reconciled)),
            (
                "error",
                Json::Object(vec![
                    ("code", Json::str(f.code)),
                    ("stage", Json::str(f.stage)),
                    ("message", Json::str(f.message.clone())),
                    (
                        "recorded",
                        match &f.aux.recorded {
                            Ok(()) => Json::Bool(true),
                            Err(why) => Json::str(why.clone()),
                        },
                    ),
                ]),
            ),
        ],
    }
}

#[cfg(test)]
#[path = "../tests/unit/update.rs"]
pub(crate) mod tests;
