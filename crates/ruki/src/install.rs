//! Publishing one verified, signed UKI to the ESP and recording it as Ruki's.
//!
//! The ESP is identified by GPT type and device, never by its mount point. The artifact is
//! verified on a private snapshot, recorded, placed under an intent and re-hashed. A placement
//! failure that cannot be reconciled leaves the intent pending, which blocks automatic writes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rukibldr::place::{self, EspFile, PlaceRequest, PlaceStep};
use rukibldr::verify::SignatureExpectation;
use rukibldr::{
    BuildId, EntryToken, Expectations, KernelRelease, LeafCertificate, Sha256Digest, UkiImage,
    VerifyRequest,
};
use rukibootmgr::Observation;

use crate::discover;
use crate::model::Inspection;
use crate::sign::{SignFailure, effective_uid};
use crate::state::intent::{FileFact, InstallOutcome, Intent, reconcile_install};
use crate::state::model::ESP_DIR;
use crate::state::{BuildRecord, BuildState, EspPath, Ledger, StateError, StateLock};
use crate::{Environment, ExitStatus};

/// How long a writing command waits for the lock.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// Free space that must remain on the ESP after placement (room for fwupd capsules).
pub const ESP_RESERVE: u64 = 64 * 1024 * 1024;

/// One installation request (`ruki update`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallArgs {
    /// The signed UKI (the build's output).
    pub image: PathBuf,
    pub kver: KernelRelease,
    pub build_id: BuildId,
    /// `--cert`: the pinned leaf certificate.
    pub cert: PathBuf,
    /// `--cert-sha256`: its pin.
    pub cert_sha256: Sha256Digest,
    /// `--esp`: the ESP mount point, if several ESPs exist (identity is still checked).
    pub esp: Option<PathBuf>,
}

/// The selected ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EspTarget {
    pub(crate) mount: PathBuf,
    pub(crate) device: (u32, u32),
    pub(crate) partuuid: Option<String>,
}

/// An artifact that passed signature and structure verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedArtifact {
    pub(crate) source: PathBuf,
    pub(crate) sha256: Sha256Digest,
    pub(crate) size: u64,
    pub(crate) kver: KernelRelease,
    pub(crate) build: BuildId,
}

/// A successful installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Installed {
    pub(crate) esp: EspTarget,
    pub(crate) artifact: VerifiedArtifact,
    pub(crate) esp_path: EspPath,
    pub(crate) file: PathBuf,
    pub(crate) durable: bool,
    pub(crate) generation: u64,
    pub(crate) reconciled: Vec<String>,
}

/// A failure: code, stage, message, exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstallFailure {
    pub(crate) code: &'static str,
    pub(crate) stage: &'static str,
    pub(crate) message: String,
    pub(crate) status: ExitStatus,
    pub(crate) reconciled: Vec<String>,
}

impl InstallFailure {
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
            reconciled: Vec::new(),
        }
    }

    pub(crate) fn state(stage: &'static str, e: &StateError) -> Self {
        let status = match e {
            StateError::Io { .. } => ExitStatus::Fatal,
            _ => ExitStatus::Refused,
        };
        Self::new(e.code(), stage, e.to_string(), status)
    }

    pub(crate) fn place(e: &place::PlaceError) -> Self {
        let status = if e.is_refusal() {
            ExitStatus::Refused
        } else {
            ExitStatus::InstallFailed
        };
        Self::new(e.code(), "placement", e.to_string(), status)
    }
}

fn parse_device(dev: &str) -> Option<(u32, u32)> {
    let (a, b) = dev.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// Selects the ESP: mounted read-write, GPT type positively the ESP type. With `--esp`, the
/// candidate mounted exactly there; otherwise the single candidate (preferring the one holding
/// the Fedora shim entry if several).
pub(crate) fn select_esp(
    env: &Environment,
    requested: Option<&Path>,
) -> Result<EspTarget, InstallFailure> {
    let refuse = |code, msg: String| InstallFailure::new(code, "esp", msg, ExitStatus::Refused);
    let inspection = Inspection::collect(env);
    let mounts = match &inspection.mounts {
        Observation::Present(m) => m.clone(),
        _ => {
            return Err(refuse(
                "esp_not_identified",
                "/proc/self/mountinfo is unreadable".into(),
            ));
        }
    };
    let candidates: Vec<_> = discover::esps(&env.system, &inspection, &mounts)
        .into_iter()
        .filter(|e| e.type_is_esp.present() == Some(&true))
        .filter_map(|e| e.mount.clone().map(|m| (e, m)))
        .collect();
    let chosen = match requested {
        Some(p) => candidates
            .iter()
            .find(|(_, m)| m.mount_point == p)
            .ok_or_else(|| {
                refuse(
                    "esp_not_identified",
                    format!("{} is not a mounted ESP", p.display()),
                )
            })?,
        None => match candidates.as_slice() {
            [] => {
                return Err(refuse(
                    "esp_not_identified",
                    "no mounted ESP was found".into(),
                ));
            }
            [one] => one,
            many => {
                let anchored: Vec<_> = many
                    .iter()
                    .filter(|(e, _)| e.holds_fedora_shim_entry)
                    .collect();
                match anchored.as_slice() {
                    [one] => *one,
                    _ => {
                        return Err(refuse(
                            "esp_ambiguous",
                            format!("{} ESPs are mounted. Choose one with --esp", many.len()),
                        ));
                    }
                }
            }
        },
    };
    let (esp, m) = chosen;
    if m.is_read_only() {
        return Err(refuse(
            "esp_read_only",
            format!("{} is mounted read-only", m.mount_point.display()),
        ));
    }
    let device = parse_device(&m.device).ok_or_else(|| {
        refuse(
            "esp_not_identified",
            format!("unusable device number {}", m.device),
        )
    })?;
    Ok(EspTarget {
        mount: m.mount_point.clone(),
        device,
        partuuid: esp.partuuid.map(|g| g.to_string()),
    })
}

/// The kernel-install entry token: `/etc/kernel/entry-token`, else the machine id.
pub(crate) fn entry_token(env: &Environment) -> Result<EntryToken, InstallFailure> {
    let read = |abs: &str| std::fs::read_to_string(env.system.path(Path::new(abs)));
    let text = read("/etc/kernel/entry-token")
        .or_else(|_| read("/etc/machine-id"))
        .map_err(|e| {
            InstallFailure::new(
                "entry_token_unavailable",
                "naming",
                format!("neither /etc/kernel/entry-token nor /etc/machine-id is readable: {e}"),
                ExitStatus::Refused,
            )
        })?;
    let token = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    token.parse::<EntryToken>().map_err(|e| {
        InstallFailure::new(
            "entry_token_invalid",
            "naming",
            e.to_string(),
            ExitStatus::Refused,
        )
    })
}

/// The ESP-relative names of a build.
fn names(token: &EntryToken, art: &VerifiedArtifact) -> Result<(EspPath, EspPath), InstallFailure> {
    let final_name = rukibldr::ids::uki_file_name(token, &art.kver, &art.build);
    let tmp_name = format!(".tmp-{}", art.build);
    let parse = |n: &str| {
        format!("{ESP_DIR}{n}")
            .parse::<EspPath>()
            .map_err(|e| InstallFailure::new("invalid_name", "naming", e, ExitStatus::Refused))
    };
    Ok((parse(&final_name)?, parse(&tmp_name)?))
}

pub(crate) fn fact(f: EspFile) -> FileFact {
    match f {
        EspFile::Absent => FileFact::Absent,
        EspFile::Present { sha256, .. } => FileFact::Present(sha256),
        EspFile::NotRegular | EspFile::Unknown(_) => FileFact::Unknown,
    }
}

/// Reconciles every pending `install` and `build` intent. Firmware intents (`create_entry`,
/// `stage_next`) are reconciled before this by `boot::reconcile_firmware`; any that
/// remain, and any other kind, are refused. Returns human-readable notes of what was done.
pub(crate) fn reconcile_pending(
    lock: &StateLock,
    esp: &EspTarget,
) -> Result<Vec<String>, InstallFailure> {
    let mut notes = Vec::new();
    let pending = crate::state::store::pending_intents_locked(lock)
        .map_err(|e| InstallFailure::state("reconcile", &e))?;
    for p in pending {
        let (seq, intent) = p
            .content
            .map_err(|e| InstallFailure::state("reconcile", &e))?;
        if let Intent::Build {
            build,
            kver,
            inputs,
        } = &intent
        {
            notes.push(reconcile_build_intent(lock, seq, build, kver, inputs)?);
            continue;
        }
        let Intent::Install {
            build,
            tmp,
            final_path,
            sha256,
        } = &intent
        else {
            return Err(InstallFailure::new(
                "unsupported_pending_intent",
                "reconcile",
                format!(
                    "this version of Ruki cannot finish the interrupted operation {seq} ({})",
                    intent.kind()
                ),
                ExitStatus::Refused,
            ));
        };
        let tmp_fact = fact(place::observe(&esp.mount, esp.device, tmp.file_name()));
        let final_fact = fact(place::observe(
            &esp.mount,
            esp.device,
            final_path.file_name(),
        ));
        let res = reconcile_install(sha256, &tmp_fact, &final_fact);
        if res.delete_tmp {
            place::discard_tmp(&esp.mount, esp.device, tmp.file_name())
                .map_err(|e| InstallFailure::place(&e))?;
            notes.push(format!(
                "removed the temporary file {tmp} of an interrupted installation"
            ));
        }
        match res.outcome {
            InstallOutcome::AdoptInstalled => {
                let mut ledger = lock
                    .open_ledger()
                    .map_err(|e| InstallFailure::state("reconcile", &e))?;
                let base = ledger.generation;
                let rec = ledger
                    .transition(build, BuildState::Installed)
                    .map_err(|e| {
                        InstallFailure::new(
                            e.code(),
                            "reconcile",
                            e.to_string(),
                            ExitStatus::Refused,
                        )
                    })?;
                rec.esp_path = Some(final_path.clone());
                rec.sha256 = Some(*sha256);
                lock.commit(base, &mut ledger)
                    .map_err(|e| InstallFailure::state("reconcile", &e))?;
                lock.complete_intent(seq)
                    .map_err(|e| InstallFailure::state("reconcile", &e))?;
                notes.push(format!(
                    "finished an interrupted installation: {final_path} is complete"
                ));
            }
            InstallOutcome::NotInstalled => {
                lock.complete_intent(seq)
                    .map_err(|e| InstallFailure::state("reconcile", &e))?;
                notes
                    .push("dropped an interrupted installation: nothing was installed".to_string());
            }
            InstallOutcome::ForeignOrCorrupt => {
                return Err(InstallFailure::new(
                    "foreign_or_corrupt_file",
                    "reconcile",
                    format!(
                        "{final_path} is not the file Ruki was installing. Check it and remove it by hand"
                    ),
                    ExitStatus::Refused,
                ));
            }
            InstallOutcome::Undetermined => {
                return Err(InstallFailure::new(
                    "reconciliation_undetermined",
                    "reconcile",
                    "the ESP could not be read, so an interrupted installation was not finished",
                    ExitStatus::Refused,
                ));
            }
        }
    }
    Ok(notes)
}

/// Reconciles a `Build` intent (`ruki update`): a build that reached the ledger, or whose failure
/// was already recorded, is complete; otherwise it was interrupted, so the failure
/// `build_interrupted` is recorded for its kernel (keeping a more specific one already recorded
/// for the same build). The artifact directory is Ruki's own and is kept as evidence.
fn reconcile_build_intent(
    lock: &StateLock,
    seq: u64,
    build: &rukibldr::BuildId,
    kver: &rukibldr::KernelRelease,
    inputs: &rukibldr::Sha256Digest,
) -> Result<String, InstallFailure> {
    use crate::state::intent::{BuildOutcome, reconcile_build};
    use crate::state::model::FailureRecord;
    let st = |e: StateError| InstallFailure::state("reconcile", &e);
    let mut ledger = lock.open_ledger().map_err(st)?;
    let failure_recorded = ledger
        .failure(kver)
        .is_some_and(|f| f.build.as_ref() == Some(build));
    let note = match reconcile_build(ledger.get(build).is_some() || failure_recorded) {
        BuildOutcome::Recorded => {
            format!("build {} was already recorded", crate::output::short(build))
        }
        BuildOutcome::Abandoned => {
            let base = ledger.generation;
            ledger.set_failure(FailureRecord {
                kver: kver.clone(),
                stage: "build".parse().map_err(|e: String| {
                    InstallFailure::new("internal_error", "reconcile", e, ExitStatus::Fatal)
                })?,
                code: "build_interrupted".parse().map_err(|e: String| {
                    InstallFailure::new("internal_error", "reconcile", e, ExitStatus::Fatal)
                })?,
                build: Some(*build),
                inputs: Some(*inputs),
            });
            lock.commit(base, &mut ledger).map_err(st)?;
            format!("an earlier build for kernel {kver} was interrupted")
        }
    };
    lock.complete_intent(seq).map_err(st)?;
    Ok(note)
}

/// Steps 4–6 under a held lock, after reconciliation and artifact verification. `stop` simulates
/// a crash inside placement (validation only).
pub(crate) fn install_core(
    lock: &StateLock,
    esp: &EspTarget,
    art: &VerifiedArtifact,
    token: &EntryToken,
    stop: Option<PlaceStep>,
) -> Result<Installed, InstallFailure> {
    let st = |e: StateError| InstallFailure::state("ledger", &e);
    let mut ledger: Ledger = lock.open_ledger().map_err(st)?;
    match ledger.get(&art.build) {
        None => {
            let mut rec = BuildRecord::new(art.build, art.kver.clone(), BuildState::Signed);
            rec.sha256 = Some(art.sha256);
            rec.size = Some(art.size);
            let base = ledger.generation;
            ledger.insert(rec).map_err(|e| {
                InstallFailure::new(e.code(), "ledger", e.to_string(), ExitStatus::Refused)
            })?;
            lock.commit(base, &mut ledger).map_err(st)?;
        }
        Some(r)
            if r.state == BuildState::Signed
                && r.sha256 == Some(art.sha256)
                && r.kver == art.kver => {}
        Some(r) => {
            return Err(InstallFailure::new(
                if r.state == BuildState::Signed {
                    "build_id_conflict"
                } else {
                    "already_recorded"
                },
                "ledger",
                format!("build {} is already recorded as {}", r.id, r.state),
                ExitStatus::Refused,
            ));
        }
    }
    let (final_path, tmp_path) = names(token, art)?;
    let req = PlaceRequest {
        esp_mount: &esp.mount,
        esp_device: esp.device,
        source: &art.source,
        final_name: final_path.file_name(),
        tmp_name: tmp_path.file_name(),
        expected_sha256: art.sha256,
        reserve_bytes: ESP_RESERVE,
    };
    place::preflight(&req).map_err(|e| InstallFailure::place(&e))?;
    let seq = lock
        .record_intent(&Intent::Install {
            build: art.build,
            tmp: tmp_path.clone(),
            final_path: final_path.clone(),
            sha256: art.sha256,
        })
        .map_err(st)?;
    match place::place_until(&req, stop) {
        Ok(placed) => {
            let mut ledger = lock.open_ledger().map_err(st)?;
            let base = ledger.generation;
            let rec = ledger
                .transition(&art.build, BuildState::Installed)
                .map_err(|e| {
                    InstallFailure::new(
                        e.code(),
                        "ledger",
                        e.to_string(),
                        ExitStatus::InstallFailed,
                    )
                })?;
            rec.esp_path = Some(final_path.clone());
            lock.commit(base, &mut ledger).map_err(st)?;
            lock.complete_intent(seq).map_err(st)?;
            Ok(Installed {
                esp: esp.clone(),
                artifact: art.clone(),
                esp_path: final_path,
                file: placed.path,
                durable: placed.durable,
                generation: ledger.generation,
                reconciled: Vec::new(),
            })
        }
        Err(e @ place::PlaceError::Interrupted(_)) => Err(InstallFailure::place(&e)),
        Err(e) => {
            let mut failure = InstallFailure::place(&e);
            match reconcile_pending(lock, esp) {
                Ok(notes) => failure.reconciled = notes,
                Err(r) => {
                    failure.reconciled = vec![format!("reconciliation: {} ({})", r.message, r.code)]
                }
            }
            Err(failure)
        }
    }
}

pub(crate) fn check_root(env: &Environment) -> Result<(), InstallFailure> {
    let uid = std::fs::read_to_string(&env.sign.proc_status)
        .ok()
        .and_then(|s| effective_uid(&s));
    match uid {
        Some(0) => Ok(()),
        _ => Err(InstallFailure::new(
            "not_root",
            "precondition",
            "this command must be run as root",
            ExitStatus::Refused,
        )),
    }
}

/// Verifies the artifact: signature on a private snapshot, then the structure of that snapshot.
pub(crate) fn verify_artifact(
    lock: &StateLock,
    env: &Environment,
    args: &InstallArgs,
) -> Result<VerifiedArtifact, InstallFailure> {
    let scratch = lock
        .scratch_dir()
        .map_err(|e| InstallFailure::state("verification", &e))?;
    let cert = LeafCertificate::new(args.cert.clone(), args.cert_sha256);
    let req = VerifyRequest {
        image: &args.image,
        certificate: &cert,
        work_parent: &scratch,
    };
    let ok = rukibldr::verify_signature(&req, env.sign.runner.as_ref()).map_err(|e| {
        let f = SignFailure::from_error(&e);
        InstallFailure::new(f.code, "verification", f.message, f.status)
    })?;
    let img = UkiImage::read(&ok.snapshot).map_err(|e| {
        InstallFailure::new(
            "artifact_unreadable",
            "verification",
            e.to_string(),
            ExitStatus::UkiInvalid,
        )
    })?;
    let exp = Expectations {
        signature: SignatureExpectation::ExactlyOne,
        ..Expectations::new(&args.kver, &args.build_id)
    };
    rukibldr::verify_structure(&img, &exp).map_err(|e| {
        InstallFailure::new(
            "uki_invalid",
            "verification",
            e.to_string(),
            ExitStatus::UkiInvalid,
        )
    })?;
    Ok(VerifiedArtifact {
        source: args.image.clone(),
        sha256: ok.snapshot_sha256,
        size: img.size(),
        kver: args.kver.clone(),
        build: args.build_id,
    })
}

#[cfg(test)]
#[path = "../tests/unit/install.rs"]
mod tests;
