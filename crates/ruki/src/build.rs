//! Building one signed UKI for `ruki update` and the kernel-install hook through `rukibldr`.
//! The command line is never printed; the key is only a path.

use crate::sign::effective_uid;
use std::io::Read;
use std::path::{Path, PathBuf};

use rukibldr::build::STUB;
use rukibldr::build::UkiBuildRequest;
use rukibldr::cmdline::KernelCmdline;
use rukibldr::dracut::DRACUT;
use rukibldr::exec::{BUILD_PATH_DIRS, CommandRunner, SystemRunner};
use rukibldr::{
    BuildId, BuildSignError, BuildSignRequest, KernelRelease, KeyRef, LeafCertificate, Sha256Digest,
};

use crate::ExitStatus;

/// The default base command line, as kernel-install uses it.
pub const ETC_KERNEL_CMDLINE: &str = "/etc/kernel/cmdline";

/// Base command-line sources larger than this are refused without being parsed. The kernel limit
/// is 2048 bytes; the margin allows for comments and whitespace.
pub const MAX_CMDLINE_SOURCE_BYTES: u64 = 64 * 1024;

/// Where a build finds its tools and system facts. [`BuildHost::host`] is the real
/// system; tests substitute fixture paths and a fake runner.
pub struct BuildHost {
    /// Starts dracut ([`SystemRunner`] on the host).
    pub runner: Box<dyn CommandRunner>,
    /// The dracut executable ([`DRACUT`]).
    pub dracut: PathBuf,
    /// The EFI stub ([`STUB`]).
    pub stub: PathBuf,
    /// Kernel module trees: the kernel image is `<modules_dir>/<KVER>/vmlinuz`.
    pub modules_dir: PathBuf,
    /// The default base command line (`/etc/kernel/cmdline`).
    pub etc_kernel_cmdline: PathBuf,
    /// Directories searched for `ukify` ([`BUILD_PATH_DIRS`], the build `PATH`).
    pub ukify_dirs: Vec<PathBuf>,
    /// Source of the effective uid (`/proc/self/status`).
    pub proc_status: PathBuf,
    /// The uid of the user who invoked `sudo`, if any (`SUDO_UID`). A staging parent owned by
    /// this user is accepted, in addition to one owned by root.
    pub invoking_uid: Option<u32>,
}

impl BuildHost {
    /// The running system.
    #[must_use]
    pub fn host() -> Self {
        Self {
            runner: Box::new(SystemRunner),
            dracut: PathBuf::from(DRACUT),
            stub: PathBuf::from(STUB),
            modules_dir: PathBuf::from("/usr/lib/modules"),
            etc_kernel_cmdline: PathBuf::from(ETC_KERNEL_CMDLINE),
            ukify_dirs: BUILD_PATH_DIRS.iter().map(PathBuf::from).collect(),
            proc_status: PathBuf::from("/proc/self/status"),
            invoking_uid: std::env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()),
        }
    }
}

/// Where the base command line comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineSource {
    /// `/etc/kernel/cmdline` (the default).
    EtcKernelCmdline,
    /// A command line already composed from `/etc/kernel/cmdline` (the TPM2 profile).
    Given(String),
}

/// One build request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildArgs {
    pub kver: KernelRelease,
    pub staging: PathBuf,
    /// `--build-id` (generated if absent).
    pub build_id: Option<BuildId>,
    /// `--cmdline-file` / `--cmdline` / default.
    pub cmdline: CmdlineSource,
}

/// A stable code and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// The composed command line, described without its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Composed {
    pub(crate) cmdline: KernelCmdline,
    pub(crate) build_id: BuildId,
    pub(crate) build_id_generated: bool,
    pub(crate) sha256: Sha256Digest,
}

/// A build needs an effective uid of 0.
///
/// dracut reads root-only files (modules, firmware, configuration) and, unprivileged, can
/// silently produce an incomplete initramfs. Only root builds have been observed. The
/// command therefore refuses to run without root, instead of building something that may not
/// boot.
pub(crate) fn check_privileges(host: &BuildHost, command: &str) -> Result<(), Failure> {
    let status = std::fs::read_to_string(&host.proc_status).map_err(|e| {
        Failure::new(
            "privileges_unknown",
            format!("{} could not be read: {e}", host.proc_status.display()),
        )
    })?;
    match effective_uid(&status) {
        Some(0) => Ok(()),
        Some(uid) => Err(Failure::new(
            "not_root",
            format!("a UKI can only be built as root ({command}, uid {uid})"),
        )),
        None => Err(Failure::new(
            "privileges_unknown",
            format!("no effective uid in {}", host.proc_status.display()),
        )),
    }
}

/// Reads at most [`MAX_CMDLINE_SOURCE_BYTES`] of the base command line.
fn read_source(path: &Path) -> Result<Vec<u8>, Failure> {
    let unreadable = |e: std::io::Error| {
        Failure::new(
            "cmdline_source_unreadable",
            format!("{} could not be read: {e}", path.display()),
        )
    };
    let file = std::fs::File::open(path).map_err(unreadable)?;
    let mut bytes = Vec::new();
    file.take(MAX_CMDLINE_SOURCE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CMDLINE_SOURCE_BYTES {
        return Err(Failure::new(
            "cmdline_source_too_large",
            format!(
                "{} is larger than {MAX_CMDLINE_SOURCE_BYTES} bytes",
                path.display()
            ),
        ));
    }
    Ok(bytes)
}

pub(crate) fn compose(args: &BuildArgs, host: &BuildHost) -> Result<Composed, Failure> {
    let (build_id, build_id_generated) = match args.build_id {
        Some(id) => (id, false),
        None => {
            let id = BuildId::generate().map_err(|e| {
                Failure::new(
                    "build_id_generation_failed",
                    format!("cannot generate a build id: {e}"),
                )
            })?;
            (id, true)
        }
    };
    let bytes = match &args.cmdline {
        CmdlineSource::EtcKernelCmdline => read_source(&host.etc_kernel_cmdline)?,
        CmdlineSource::Given(t) => t.clone().into_bytes(),
    };
    let cmdline = KernelCmdline::from_etc_kernel_cmdline_bytes(&bytes)
        .and_then(|base| base.with_build(&build_id, &[]))
        .map_err(|e| {
            Failure::new(
                "cmdline_invalid",
                format!("the kernel command line is not valid: {e}"),
            )
        })?;
    let sha256 = Sha256Digest::of_bytes(cmdline.as_str().as_bytes());
    Ok(Composed {
        cmdline,
        build_id,
        build_id_generated,
        sha256,
    })
}

/// One build-and-sign request (`ruki update`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSignedArgs {
    pub kver: KernelRelease,
    /// `--staging`: the new staging directory (must not exist; root-owned safe parent).
    pub staging: PathBuf,
    /// `--output`: the signed UKI to publish (`.efi`, must not exist, separate safe directory).
    pub output: PathBuf,
    /// `--key`: the unencrypted PEM key file (path only; never read by `ruki`).
    pub key: PathBuf,
    /// `--cert`: the PEM certificate.
    pub cert: PathBuf,
    /// `--cert-sha256`: the certificate pin.
    pub cert_sha256: Sha256Digest,
    /// `--build-id` (generated if absent).
    pub build_id: Option<BuildId>,
    /// `--cmdline-file` / `--cmdline` / default.
    pub cmdline: CmdlineSource,
    /// dracut modules to add (`--add`; the TPM2 profile).
    pub add_modules: &'static [&'static str],
}

/// Why a build did not produce a signed UKI.
#[derive(Debug)]
pub(crate) enum BuildFailure {
    /// Refused by `ruki` itself before calling the library (privileges, build id, command line).
    /// Nothing was created and no process was started.
    Refused(Failure),
    /// The library stopped (preflight, build, gate or sign). Nothing was published.
    Failed(Box<BuildSignError>),
}

/// The exit status of a library error:
///
/// | Error | Exit |
/// |---|---|
/// | preflight refusal, `staging_parent_unsafe`, `dracut_missing` | 9 `build_refused` |
/// | `output_forbidden`, a signing precondition refusal (preflight) | 11 `refused` |
/// | build refusal after staging was created (`staging_tmp_unsafe`, `dracut_probe_failed`, `ukify_would_run`) | 9 |
/// | build failure (`dracut_not_run`, `dracut_failed`, `dracut_no_output`, `output_not_inspectable`, `io_error`) | 10 `build_failed` |
/// | `build_invalid` | 8 `uki_invalid` |
/// | `build_needs_attention` | 14 `build_needs_attention` |
/// | signing phase: by failure class (refused 11; signing failed 12, including `intermediate_changed`; signature invalid 13; Ruki's own I/O 1) | 11/12/13/1 |
pub(crate) fn status_for(error: &BuildSignError) -> ExitStatus {
    match error {
        BuildSignError::BuildRefused(_)
        | BuildSignError::StagingParentUnsafe { .. }
        | BuildSignError::DracutMissing(_) => ExitStatus::BuildRefused,
        BuildSignError::OutputForbidden(_) => ExitStatus::Refused,
        BuildSignError::SignRefused(e) => crate::sign::class_status(e.class()),
        BuildSignError::Build(e) if e.is_refusal() => ExitStatus::BuildRefused,
        BuildSignError::Build(_) => ExitStatus::BuildFailed,
        BuildSignError::BuildInvalid { .. } => ExitStatus::UkiInvalid,
        BuildSignError::BuildNeedsAttention { .. } => ExitStatus::BuildNeedsAttention,
        BuildSignError::Sign { error, .. } => crate::sign::class_status(error.class()),
        _ => ExitStatus::Fatal,
    }
}

/// Builds, signs, verifies and publishes one UKI (`ruki update`). Uses [`BuildHost`] (dracut, stub, modules, the base command
/// line, the runner that also starts `sbsign`/`sbverify`, and the effective uid source).
pub(crate) fn run(args: &BuildSignedArgs, host: &BuildHost) -> Result<(), BuildFailure> {
    if let Err(failure) = crate::build::check_privileges(host, "build-signed") {
        return Err(BuildFailure::Refused(failure));
    }
    let build_args = BuildArgs {
        kver: args.kver.clone(),
        staging: args.staging.clone(),
        build_id: args.build_id,
        cmdline: args.cmdline.clone(),
    };
    let composed = match crate::build::compose(&build_args, host) {
        Ok(c) => c,
        Err(failure) => {
            return Err(BuildFailure::Refused(failure));
        }
    };
    let kernel_image = host.modules_dir.join(args.kver.as_str()).join("vmlinuz");
    let key = KeyRef::File(args.key.clone());
    let cert = LeafCertificate::new(args.cert.clone(), args.cert_sha256);
    let req = BuildSignRequest {
        build: UkiBuildRequest {
            release: &args.kver,
            kernel_image: &kernel_image,
            stub: &host.stub,
            cmdline: &composed.cmdline,
            build: &composed.build_id,
            staging: &args.staging,
            add_modules: args.add_modules,
        },
        signed_out: &args.output,
        key: &key,
        certificate: &cert,
    };
    let ukify_dirs: Vec<&Path> = host.ukify_dirs.iter().map(PathBuf::as_path).collect();
    rukibldr::build_and_sign(&req, &host.dracut, &ukify_dirs, host.runner.as_ref())
        .map(|_| ())
        .map_err(|e| BuildFailure::Failed(Box::new(e)))
}

#[cfg(test)]
#[path = "../tests/unit/build.rs"]
mod outcomes;
