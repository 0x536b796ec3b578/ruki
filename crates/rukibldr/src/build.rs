//! An unsigned UKI built by `dracut --uefi` (never ukify) inside a new 0700 staging directory:
//! `cmdline.txt`, `tmp/`, dracut's log and captured output, and `uki.efi`. The only file ever
//! deleted is its own partial `uki.efi` after a failed dracut run.

use std::ffi::OsString;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::cmdline::{KernelCmdline, MAX_CMDLINE_LEN, build_token_values};
use crate::dracut::{
    DracutCapabilities, DracutStderr, LogfileExpectation, LogfileState, LogfileVerdict,
    assess_logfile, classify_stderr,
};
use crate::exec::{CommandRunner, CommandSpec, ExecError, ExitKind, dracut_env, file_tail};
use crate::ids::{BuildId, KernelRelease};
use crate::pe::{PeError, UkiImage};
use crate::sbat::{self, SbatError, SbatRecord};
use crate::verify::{
    InspectOptions, SignatureExpectation, UkiReport, apply_exact_cmdline, apply_sbat_provenance,
    inspect,
};

/// The systemd EFI stub (package `systemd-boot-unsigned`).
pub const STUB: &str = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub";

/// Ruki's maximum length, in bytes, for the command line `E` of a UKI it builds. This is a
/// deliberately conservative **implementation limit**, not the
/// kernel's limit.
///
/// - The kernel limit on x86 is `COMMAND_LINE_SIZE` = 2048 bytes including the NUL, so 2047 bytes
///   of text ([`MAX_CMDLINE_LEN`], also the composition limit of [`KernelCmdline`]).
/// - dracut frames the `.cmdline` section as `" " + E + " \0"`. systemd-stub v259/v262 strips the
///   two spaces before the kernel sees the line, so the framing does not count against the kernel
///   limit.
/// - The unchanged structural check in [`crate::verify`] trims only trailing whitespace and NULs,
///   so it counts dracut's leading space. A framed 2047-byte `E` would therefore be reported as
///   2048 bytes, too long. Refusing anything above 2046 bytes before dracut runs keeps every Ruki
///   build within what its own verification accepts.
///
pub const MAX_BUILD_CMDLINE_LEN: usize = MAX_CMDLINE_LEN - 1;

/// At most this many bytes of `dracut.stderr` are classified ([`DracutStderr::truncated`]
/// reports a larger file).
pub const MAX_STDERR_BYTES: u64 = 1024 * 1024;

/// Staging directories are refused at or below these paths.
pub const FORBIDDEN_STAGING_ROOTS: [&str; 3] = ["/boot", "/efi", "/boot/efi"];

/// The kernel image of a release: `/usr/lib/modules/<KVER>/vmlinuz`.
#[must_use]
pub fn kernel_image_path(release: &KernelRelease) -> PathBuf {
    Path::new("/usr/lib/modules")
        .join(release.as_str())
        .join("vmlinuz")
}

/// The files of a staging directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingLayout {
    /// The staging directory.
    pub dir: PathBuf,
    /// `cmdline.txt`.
    pub cmdline: PathBuf,
    /// `tmp/`: dracut's `--tmpdir` and the `TMPDIR` of every dracut process
    /// ([`crate::exec::dracut_env`]).
    pub tmp: PathBuf,
    /// `dracut-file.log` (dracut `--logfile`).
    pub logfile: PathBuf,
    /// `dracut.stdout`.
    pub stdout: PathBuf,
    /// `dracut.stderr`.
    pub stderr: PathBuf,
    /// `uki.efi`.
    pub output: PathBuf,
}

impl StagingLayout {
    /// The layout under `dir`.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            cmdline: dir.join("cmdline.txt"),
            tmp: dir.join("tmp"),
            logfile: dir.join("dracut-file.log"),
            stdout: dir.join("dracut.stdout"),
            stderr: dir.join("dracut.stderr"),
            output: dir.join("uki.efi"),
        }
    }
}

/// What to build.
#[derive(Debug, Clone, Copy)]
pub struct UkiBuildRequest<'a> {
    pub release: &'a KernelRelease,
    /// The kernel image (normally [`kernel_image_path`]).
    pub kernel_image: &'a Path,
    /// The EFI stub (normally [`STUB`]).
    pub stub: &'a Path,
    /// The complete command line. It must already contain exactly one `ruki.uki=<build>` token
    /// ([`KernelCmdline::with_build`]). It is passed to dracut **byte for byte**.
    pub cmdline: &'a KernelCmdline,
    /// The build id in the command line.
    pub build: &'a BuildId,
    /// The staging directory (must not exist).
    pub staging: &'a Path,
    /// dracut modules that must be included (`--add`; for example `tpm2-tss` for the TPM2 unlock
    /// profile). Empty without the profile, which then adds no `--add`. Each name must
    /// be a plain dracut module name ([`valid_module_name`]); dracut fails the build if a
    /// requested module cannot be installed.
    pub add_modules: &'a [&'a str],
}

/// Whether `name` is a plain dracut module name: 1–64 characters of `[a-z0-9-]`, not starting
/// with `-` (so that it can never be read as an option).
#[must_use]
pub fn valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A completed dracut run and the inspection of its output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltUki {
    pub layout: StagingLayout,
    /// The dracut arguments used.
    pub argv: Vec<OsString>,
    /// The complete environment the dracut build process was started with
    /// ([`crate::exec::dracut_env`] of [`StagingLayout::tmp`]).
    pub env: Vec<(OsString, OsString)>,
    /// dracut's run time.
    pub elapsed: Duration,
    /// The inspection of `uki.efi` against the requested release and build (signature state:
    /// unsigned), plus the exact `.cmdline` check against the bytes passed to dracut
    /// ([`crate::verify::check_exact_cmdline`]). Problems are reported here, not hidden.
    pub report: UkiReport,
    /// The state of `dracut-file.log` after dracut exited.
    pub logfile: LogfileState,
    /// What this dracut may leave in its logfile, from the probed version
    /// ([`DracutCapabilities::logfile_expectation`]).
    pub logfile_expectation: LogfileExpectation,
    /// dracut's stderr, classified line by line ([`classify_stderr`]). Nothing is filtered out.
    pub stderr: DracutStderr,
    /// The `.sbat` records of the kernel image and the stub, read before dracut ran. The
    /// report's `.sbat` records were compared with [`InputSbat::expected_uki_records`]
    /// ([`crate::verify::check_sbat_provenance`]).
    pub input_sbat: InputSbat,
}

/// The `.sbat` records of the build inputs, read and strictly validated by [`preflight`] before
/// any dracut process starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputSbat {
    /// The kernel image's records (empty if it has no `.sbat` section).
    pub kernel: Vec<SbatRecord>,
    /// The stub's records (always containing a [`sbat::STUB_COMPONENT`] record).
    pub stub: Vec<SbatRecord>,
}

impl InputSbat {
    /// The records dracut must write into the UKI ([`sbat::expected_uki_records`]).
    #[must_use]
    pub fn expected_uki_records(&self) -> Vec<SbatRecord> {
        sbat::expected_uki_records(&self.kernel, &self.stub)
    }
}

/// Why the `.sbat` of a build input was refused ([`BuildError::InputSbatInvalid`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputSbatProblem {
    /// The file is not an inspectable PE32+ image.
    NotPe(String),
    /// The file has more than one `.sbat` section.
    DuplicateSection(usize),
    /// The stub has no `.sbat` section.
    Missing,
    /// The `.sbat` section fails the strict validation.
    Invalid(SbatError),
}

impl InputSbatProblem {
    /// A stable machine-readable kind (snake case).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NotPe(_) => "not_pe",
            Self::DuplicateSection(_) => "duplicate_section",
            Self::Missing => "missing",
            Self::Invalid(e) => e.kind(),
        }
    }
}

impl std::fmt::Display for InputSbatProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPe(e) => write!(f, "is not an inspectable PE32+ image: {e}"),
            Self::DuplicateSection(n) => write!(f, "has {n} .sbat sections"),
            Self::Missing => write!(f, "has no .sbat section"),
            Self::Invalid(e) => write!(f, "has an invalid .sbat section: {e}"),
        }
    }
}

impl BuiltUki {
    /// The single verdict on the logfile ([`assess_logfile`]), used for the exit status and for
    /// every report.
    #[must_use]
    pub fn logfile_verdict(&self) -> LogfileVerdict {
        assess_logfile(self.logfile, self.logfile_expectation, &self.stderr)
    }

    /// Whether dracut's output needs attention: an unexplained or truncated stderr, or a logfile
    /// that is not explained ([`LogfileVerdict::Unexplained`]). The structural validity of the
    /// UKI is separate ([`UkiReport::is_valid`]).
    #[must_use]
    pub fn dracut_output_needs_attention(&self) -> bool {
        self.stderr.needs_attention() || !self.logfile_verdict().is_explained()
    }
}

/// The build could not be done, or its output could not be inspected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    #[error("invalid dracut module name {0:?}")]
    InvalidModuleName(String),
    #[error("staging path {0} must be absolute and normalised")]
    StagingNotAbsolute(PathBuf),
    #[error("refusing to build in {0}: staging may not be under /boot, /efi or /boot/efi")]
    StagingForbidden(PathBuf),
    #[error("staging path {0} already exists")]
    StagingExists(PathBuf),
    #[error("{op} {path}: {source}")]
    Io {
        /// What was attempted.
        op: &'static str,
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    #[error("kernel image {0} not found")]
    KernelImageMissing(PathBuf),
    #[error("EFI stub {0} not found")]
    StubMissing(PathBuf),
    #[error("the command line must contain exactly one ruki.uki={0} token")]
    CmdlineBuildMismatch(BuildId),
    /// The command line is longer than Ruki's build limit [`MAX_BUILD_CMDLINE_LEN`] (2046 bytes).
    /// It may still be within the kernel's limit; the limit is Ruki's own, conservative one.
    #[error("the kernel command line is {len} bytes long, but Ruki's limit is {max}")]
    CmdlineTooLongForBuild {
        /// Length of the command line in bytes.
        len: usize,
        /// [`MAX_BUILD_CMDLINE_LEN`].
        max: usize,
    },
    /// The staging `tmp/` directory is not safe to hand to dracut as `--tmpdir` and `TMPDIR`
    /// ([`check_staging_tmp`]). Checked immediately before each dracut process is started; the
    /// process is then not started. There is no fallback to `/tmp`.
    #[error("refusing to start dracut: staging temporary directory {path} {problem}")]
    StagingTmpUnsafe {
        /// The directory (`<staging>/tmp`).
        path: PathBuf,
        /// What is wrong with it.
        problem: StagingTmpProblem,
    },
    #[error("dracut would build the UKI with {ukify}, which Ruki does not support. Remove ukify")]
    UkifyWouldRun { ukify: PathBuf },
    #[error("dracut --help failed ({status}): {stderr_tail}")]
    ProbeFailed {
        /// How it ended.
        status: ExitKind,
        /// The end of its stderr.
        stderr_tail: String,
    },
    /// dracut could not be run.
    #[error(transparent)]
    Exec(ExecError),
    #[error("dracut failed ({status}): {stderr_tail}")]
    DracutFailed {
        /// How it ended.
        status: ExitKind,
        /// The end of its stderr.
        stderr_tail: String,
    },
    #[error("dracut did not create {0}")]
    NoOutput(PathBuf),
    #[error("cannot inspect the built UKI: {0}")]
    Inspect(PeError),
    /// The kernel image's or the stub's `.sbat` section is unusable: refused before any
    /// dracut process starts.
    #[error("refusing to build: {input} {path} {problem}")]
    InputSbatInvalid {
        /// `"kernel image"` or `"stub"`.
        input: &'static str,
        /// The file.
        path: PathBuf,
        /// What is wrong.
        problem: InputSbatProblem,
    },
}

impl BuildError {
    /// A stable machine-readable code (snake case) for reports. Codes never change meaning; new
    /// errors get new codes.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::StagingNotAbsolute(_) => "staging_not_absolute",
            Self::StagingForbidden(_) => "staging_forbidden",
            Self::StagingExists(_) => "staging_exists",
            Self::Io { .. } => "io_error",
            Self::KernelImageMissing(_) => "kernel_image_missing",
            Self::StubMissing(_) => "stub_missing",
            Self::InvalidModuleName(_) => "invalid_module_name",
            Self::CmdlineBuildMismatch(_) => "cmdline_build_mismatch",
            Self::CmdlineTooLongForBuild { .. } => "cmdline_too_long_for_build",
            Self::StagingTmpUnsafe { .. } => "staging_tmp_unsafe",
            Self::UkifyWouldRun { .. } => "ukify_would_run",
            Self::ProbeFailed { .. } => "dracut_probe_failed",
            Self::Exec(_) => "dracut_not_run",
            Self::DracutFailed { .. } => "dracut_failed",
            Self::NoOutput(_) => "dracut_no_output",
            Self::Inspect(_) => "output_not_inspectable",
            Self::InputSbatInvalid { .. } => "input_sbat_invalid",
        }
    }

    /// Whether the error happened before the dracut **build** process could have been started:
    /// a refused precondition (including the ukify gate and a failed `dracut --help` probe).
    /// `false` means dracut was started or could not be started, or its output is unusable.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::InvalidModuleName(_)
                | Self::StagingNotAbsolute(_)
                | Self::StagingForbidden(_)
                | Self::StagingExists(_)
                | Self::KernelImageMissing(_)
                | Self::StubMissing(_)
                | Self::CmdlineBuildMismatch(_)
                | Self::CmdlineTooLongForBuild { .. }
                | Self::StagingTmpUnsafe { .. }
                | Self::UkifyWouldRun { .. }
                | Self::ProbeFailed { .. }
                | Self::InputSbatInvalid { .. }
        )
    }
}

/// Why the staging `tmp/` directory was refused ([`BuildError::StagingTmpUnsafe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StagingTmpProblem {
    /// It does not exist.
    Missing,
    /// Its metadata could not be read (other than "not found").
    Inaccessible,
    /// It is a symbolic link (never followed).
    Symlink,
    /// It is not a directory.
    NotDirectory,
    /// It is not owned by the effective user of this process.
    WrongOwner {
        owner: u32,
        /// The effective uid of this process.
        expected: u32,
    },
    /// Its permission bits (including set-id and sticky bits) are not exactly 0700.
    WrongMode {
        /// The bits found (`mode & 0o7777`).
        mode: u32,
    },
    /// The effective uid of this process could not be determined from `/proc/self/status`.
    OwnerUnknown,
}

impl std::fmt::Display for StagingTmpProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "does not exist"),
            Self::Inaccessible => write!(f, "cannot be examined"),
            Self::Symlink => write!(f, "is a symbolic link"),
            Self::NotDirectory => write!(f, "is not a directory"),
            Self::WrongOwner { owner, expected } => {
                write!(
                    f,
                    "is owned by uid {owner}, not by the effective uid {expected}"
                )
            }
            Self::WrongMode { mode } => write!(f, "has mode {mode:04o}, not 0700"),
            Self::OwnerUnknown => write!(
                f,
                "cannot be checked: the effective uid is unknown (/proc/self/status)"
            ),
        }
    }
}

/// The required permission bits of the staging `tmp/` directory.
pub const STAGING_TMP_MODE: u32 = 0o700;

/// Checks that `path` is safe to pass to dracut as `--tmpdir` and `TMPDIR`: it is a real
/// directory (examined with `symlink_metadata`, so a symbolic link is refused, never followed),
/// owned by the **effective uid** of this process, with permission bits exactly
/// [`STAGING_TMP_MODE`] (0700, no set-id or sticky bit).
///
/// The effective uid is read from `/proc/self/status`. Called immediately before each dracut
/// process is started.
pub fn check_staging_tmp(path: &Path) -> Result<(), BuildError> {
    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| effective_uid(&s));
    match euid {
        Some(uid) => check_staging_tmp_for(path, uid),
        None => Err(BuildError::StagingTmpUnsafe {
            path: path.to_path_buf(),
            problem: StagingTmpProblem::OwnerUnknown,
        }),
    }
}

/// [`check_staging_tmp`] with the expected owner given explicitly (pure apart from one
/// `symlink_metadata`; lets tests check the ownership rule without root).
pub fn check_staging_tmp_for(path: &Path, expected_uid: u32) -> Result<(), BuildError> {
    let problem = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(StagingTmpProblem::Missing),
        Err(_) => Some(StagingTmpProblem::Inaccessible),
        Ok(m) if m.file_type().is_symlink() => Some(StagingTmpProblem::Symlink),
        Ok(m) if !m.file_type().is_dir() => Some(StagingTmpProblem::NotDirectory),
        Ok(m) if m.uid() != expected_uid => Some(StagingTmpProblem::WrongOwner {
            owner: m.uid(),
            expected: expected_uid,
        }),
        Ok(m) if m.mode() & 0o7777 != STAGING_TMP_MODE => Some(StagingTmpProblem::WrongMode {
            mode: m.mode() & 0o7777,
        }),
        Ok(_) => None,
    };
    problem.map_or(Ok(()), |problem| {
        Err(BuildError::StagingTmpUnsafe {
            path: path.to_path_buf(),
            problem,
        })
    })
}

/// The effective uid from the text of `/proc/<pid>/status`: the second field of the `Uid:` line
/// (real, effective, saved, file-system). `ruki` has its own copy for its root check; the two
/// crates share no code on purpose.
fn effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

/// Checks that `path` is absolute, normalised and outside [`FORBIDDEN_STAGING_ROOTS`].
///
/// # Errors
///
/// [`BuildError::StagingNotAbsolute`] or [`BuildError::StagingForbidden`].
pub fn check_staging_path(path: &Path) -> Result<(), BuildError> {
    let normalised = path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    if !normalised {
        return Err(BuildError::StagingNotAbsolute(path.to_path_buf()));
    }
    // Component-wise: "/bootx" is allowed, "/boot" and "/boot/…" are not.
    if FORBIDDEN_STAGING_ROOTS
        .iter()
        .any(|root| path.starts_with(root))
    {
        return Err(BuildError::StagingForbidden(path.to_path_buf()));
    }
    Ok(())
}

/// The dracut arguments for `req` (pure; no file-system access):
///
/// ```text
/// --kver <KVER> --tmpdir <staging>/tmp --logfile <staging>/dracut-file.log
/// --uefi --uefi-stub <stub> --kernel-image <kernel> --kernel-cmdline <cmdline>
/// [--no-ukify] <staging>/uki.efi
/// ```
///
/// `--force` is never passed. `ukify` is the result of
/// [`ukify_on_path`](crate::dracut::ukify_on_path) for the build `PATH`.
///
/// # Errors
///
/// [`BuildError::CmdlineBuildMismatch`]; [`BuildError::CmdlineTooLongForBuild`] above
/// [`MAX_BUILD_CMDLINE_LEN`]; [`BuildError::UkifyWouldRun`] if dracut lacks `--no-ukify` and
/// `ukify` is reachable.
pub fn dracut_argv(
    req: &UkiBuildRequest<'_>,
    caps: &DracutCapabilities,
    ukify: Option<&Path>,
) -> Result<Vec<OsString>, BuildError> {
    check_build_cmdline(req)?;
    if let (false, Some(u)) = (caps.has_no_ukify, ukify) {
        return Err(BuildError::UkifyWouldRun {
            ukify: u.to_path_buf(),
        });
    }
    let l = StagingLayout::new(req.staging);
    let mut argv: Vec<OsString> = vec![
        "--kver".into(),
        req.release.as_str().into(),
        "--tmpdir".into(),
        l.tmp.into(),
        "--logfile".into(),
        l.logfile.into(),
        "--uefi".into(),
        "--uefi-stub".into(),
        req.stub.into(),
        "--kernel-image".into(),
        req.kernel_image.into(),
        "--kernel-cmdline".into(),
        req.cmdline.as_str().into(),
    ];
    if caps.has_no_ukify {
        argv.push("--no-ukify".into());
    }
    if !req.add_modules.is_empty() {
        if let Some(bad) = req.add_modules.iter().find(|m| !valid_module_name(m)) {
            return Err(BuildError::InvalidModuleName((*bad).to_owned()));
        }
        argv.push("--add".into());
        argv.push(req.add_modules.join(" ").into());
    }
    argv.push(l.output.into());
    Ok(argv)
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> BuildError + 'a {
    move |source| BuildError::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

/// Builds an unsigned UKI with dracut and inspects it.
///
/// Steps:
///
/// 1. validate the staging path, the kernel image and the stub, and compute the argv, which
///    includes the build-token check and the [`MAX_BUILD_CMDLINE_LEN`] limit. Nothing is created
///    and dracut is not run if any of this fails;
/// 2. create `<staging>` and `<staging>/tmp` (0700, non-recursive: the parent must exist);
/// 3. write `cmdline.txt` with exactly `req.cmdline` (the same bytes as the dracut argument);
/// 4. [`check_staging_tmp`], then run dracut through `runner` with exactly
///    [`dracut_env`]`(<staging>/tmp)`: `PATH`, `LANG` and `TMPDIR` equal to the `--tmpdir`
///    argument. If the check fails, dracut is not started ([`BuildError::StagingTmpUnsafe`]);
/// 5. on an unsuccessful exit, delete a partial `uki.efi` (only that file) and return
///    [`BuildError::DracutFailed`];
/// 6. read and [`inspect`] `uki.efi` against the release and build, and check that `.cmdline` is
///    exactly `" " + req.cmdline + " \0"` ([`crate::verify::check_exact_cmdline`]);
/// 7. examine `dracut-file.log` ([`LogfileState`], without following symbolic links, after
///    dracut exited) and classify `dracut.stderr` ([`classify_stderr`]) with the logfile
///    expectation of `caps` ([`DracutCapabilities::logfile_expectation`]).
///
/// # Errors
///
/// See [`BuildError`]. A structurally invalid but parseable UKI is **not** an error: its problems
/// are in [`BuiltUki::report`].
pub fn build_uki(
    req: &UkiBuildRequest<'_>,
    caps: &DracutCapabilities,
    ukify: Option<&Path>,
    dracut: &Path,
    runner: &dyn CommandRunner,
) -> Result<BuiltUki, BuildError> {
    let input_sbat = preflight(req)?;
    let argv = dracut_argv(req, caps, ukify)?;
    let layout = create_staging(req.staging)?;
    run_and_inspect(
        req,
        &layout,
        argv,
        dracut,
        runner,
        caps.logfile_expectation(),
        input_sbat,
    )
}

/// The result of [`probe_and_build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedBuild {
    /// What `dracut --help` reported.
    pub capabilities: DracutCapabilities,
    /// The complete environment the `dracut --help` probe was started with.
    pub probe_env: Vec<(OsString, OsString)>,
    /// The `ukify` found in the build `PATH`, if any (allowed only with `--no-ukify`).
    pub ukify: Option<PathBuf>,
    /// The build.
    pub built: BuiltUki,
}

/// The complete build pipeline used by `ruki update`: validate, probe dracut, apply
/// the ukify gate, build, inspect.
///
/// Steps:
///
/// 1. [`preflight`]: staging path rules, staging must not exist, kernel image and stub are
///    regular files, exactly one matching build token, [`MAX_BUILD_CMDLINE_LEN`]. **No file is
///    created and no process is started** if any of this fails;
/// 2. create `<staging>` and `<staging>/tmp` (0700);
/// 3. [`probe`](crate::dracut::probe): [`check_staging_tmp`], then `dracut --help` once with
///    [`dracut_env`]`(<staging>/tmp)`, its output in `<staging>/dracut-help.stdout` and
///    `<staging>/dracut-help.stderr`. `tmp/` exists at this point: it is created in step 2;
/// 4. [`ukify_on_path`](crate::dracut::ukify_on_path) over `ukify_dirs` and [`dracut_argv`]: if
///    dracut lacks `--no-ukify` and `ukify` is reachable, refuse. The dracut build is **not**
///    started; the staging directory keeps the probe output as evidence;
/// 5. steps 3–7 of [`build_uki`]: `cmdline.txt`, the `tmp/` check again (it may have changed
///    while the probe ran), dracut, output checks, inspection, exact `.cmdline` check, logfile
///    and stderr classification.
///
/// `ukify_dirs` is normally [`crate::exec::BUILD_PATH_DIRS`].
///
/// # Errors
///
/// See [`BuildError`]. After step 2, the staging directory exists whatever the outcome, and
/// nothing in it is deleted except a partial `uki.efi` after a failed dracut run.
pub fn probe_and_build(
    req: &UkiBuildRequest<'_>,
    dracut: &Path,
    ukify_dirs: &[&Path],
    runner: &dyn CommandRunner,
) -> Result<ProbedBuild, BuildError> {
    let input_sbat = preflight(req)?;
    let layout = create_staging(req.staging)?;
    let probe = crate::dracut::probe(runner, dracut, &layout.dir, &layout.tmp)?;
    let ukify = crate::dracut::ukify_on_path(ukify_dirs);
    let argv = dracut_argv(req, &probe.capabilities, ukify.as_deref())?;
    let built = run_and_inspect(
        req,
        &layout,
        argv,
        dracut,
        runner,
        probe.capabilities.logfile_expectation(),
        input_sbat,
    )?;
    Ok(ProbedBuild {
        capabilities: probe.capabilities,
        probe_env: probe.env,
        ukify,
        built,
    })
}

/// Every check that needs neither dracut nor a write: [`check_staging_path`], the staging path
/// does not exist (not even as a dangling symbolic link), the kernel image and the stub are
/// regular files, [`check_build_cmdline`], and the strict `.sbat` validation of the kernel image
/// and the stub ([`read_input_sbat`]). Returns the input records: the snapshot taken before
/// dracut runs, against which the built UKI is compared.
pub fn preflight(req: &UkiBuildRequest<'_>) -> Result<InputSbat, BuildError> {
    check_staging_path(req.staging)?;
    if std::fs::symlink_metadata(req.staging).is_ok() {
        return Err(BuildError::StagingExists(req.staging.to_path_buf()));
    }
    if !req.kernel_image.is_file() {
        return Err(BuildError::KernelImageMissing(
            req.kernel_image.to_path_buf(),
        ));
    }
    if !req.stub.is_file() {
        return Err(BuildError::StubMissing(req.stub.to_path_buf()));
    }
    check_build_cmdline(req)?;
    read_input_sbat(req.kernel_image, req.stub)
}

/// Reads and strictly validates the `.sbat` sections of the kernel image and the stub:
///
/// - each must be an inspectable PE32+ image with at most one `.sbat` section;
/// - the kernel image may have no `.sbat` section (it then contributes no record);
/// - the stub must have one, containing a [`sbat::STUB_COMPONENT`] record;
/// - each `.sbat` must pass [`sbat::check_section`]. Its NUL padding is legitimate; a NUL run
///   followed by more data is not.
pub fn read_input_sbat(kernel_image: &Path, stub: &Path) -> Result<InputSbat, BuildError> {
    let kernel = input_records(kernel_image, "kernel image", false)?;
    let stub_records = input_records(stub, "stub", true)?;
    Ok(InputSbat {
        kernel,
        stub: stub_records,
    })
}

fn input_records(
    path: &Path,
    input: &'static str,
    is_stub: bool,
) -> Result<Vec<SbatRecord>, BuildError> {
    let refuse = |problem: InputSbatProblem| BuildError::InputSbatInvalid {
        input,
        path: path.to_path_buf(),
        problem,
    };
    let image = UkiImage::read(path).map_err(|e| refuse(InputSbatProblem::NotPe(e.to_string())))?;
    let found: Vec<_> = image.sections_named(".sbat").collect();
    let records = match found.as_slice() {
        [] if is_stub => return Err(refuse(InputSbatProblem::Missing)),
        [] => Vec::new(),
        [s] => sbat::check_section(s, image.section_raw(s))
            .map_err(|e| refuse(InputSbatProblem::Invalid(e)))?,
        many => return Err(refuse(InputSbatProblem::DuplicateSection(many.len()))),
    };
    if is_stub {
        sbat::check_uki_records(&records).map_err(|e| refuse(InputSbatProblem::Invalid(e)))?;
    }
    Ok(records)
}

/// The command line carries exactly one `ruki.uki=` token equal to the build id, and is at most
/// [`MAX_BUILD_CMDLINE_LEN`] bytes.
///
/// # Errors
///
/// [`BuildError::CmdlineBuildMismatch`] or [`BuildError::CmdlineTooLongForBuild`].
pub fn check_build_cmdline(req: &UkiBuildRequest<'_>) -> Result<(), BuildError> {
    let tokens = build_token_values(req.cmdline.as_str()).unwrap_or_default();
    if tokens != [req.build.to_string().as_str()] {
        return Err(BuildError::CmdlineBuildMismatch(*req.build));
    }
    let len = req.cmdline.as_str().len();
    if len > MAX_BUILD_CMDLINE_LEN {
        return Err(BuildError::CmdlineTooLongForBuild {
            len,
            max: MAX_BUILD_CMDLINE_LEN,
        });
    }
    Ok(())
}

/// Creates `<staging>` and `<staging>/tmp` with mode 0700, non-recursively.
fn create_staging(staging: &Path) -> Result<StagingLayout, BuildError> {
    let layout = StagingLayout::new(staging);
    let mut dirs = DirBuilder::new();
    dirs.mode(0o700);
    dirs.create(&layout.dir).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            BuildError::StagingExists(layout.dir.clone())
        } else {
            BuildError::Io {
                op: "create staging directory",
                path: layout.dir.clone(),
                source: e,
            }
        }
    })?;
    dirs.create(&layout.tmp)
        .map_err(io_err("create", &layout.tmp))?;
    Ok(layout)
}

/// Writes `cmdline.txt`, runs dracut, and inspects the result (steps 3–7 of [`build_uki`]).
fn run_and_inspect(
    req: &UkiBuildRequest<'_>,
    layout: &StagingLayout,
    argv: Vec<OsString>,
    dracut: &Path,
    runner: &dyn CommandRunner,
    logfile_expectation: LogfileExpectation,
    input_sbat: InputSbat,
) -> Result<BuiltUki, BuildError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&layout.cmdline)
        .and_then(|mut f| f.write_all(req.cmdline.as_str().as_bytes()))
        .map_err(io_err("write", &layout.cmdline))?;

    // Immediately before the process start: never hand dracut a tmp/ that is not ours.
    check_staging_tmp(&layout.tmp)?;
    let spec = CommandSpec {
        program: dracut.to_path_buf(),
        args: argv.clone(),
        env: dracut_env(&layout.tmp),
        stdout: layout.stdout.clone(),
        stderr: layout.stderr.clone(),
        timeout: None,
        new_process_group: false,
    };
    let outcome = runner.run(&spec).map_err(BuildError::Exec)?;
    if !outcome.status.success() {
        // Remove only our own partial output; everything else stays as evidence.
        if layout.output.exists() {
            std::fs::remove_file(&layout.output).map_err(io_err("remove", &layout.output))?;
        }
        return Err(BuildError::DracutFailed {
            status: outcome.status,
            stderr_tail: file_tail(&layout.stderr, 4096),
        });
    }
    if !layout.output.is_file() {
        return Err(BuildError::NoOutput(layout.output.clone()));
    }
    let image = UkiImage::read(&layout.output).map_err(BuildError::Inspect)?;
    let mut report = inspect(
        &image,
        &InspectOptions {
            release: Some(req.release),
            build: Some(req.build),
            max_size: None,
            signature: SignatureExpectation::Unsigned,
        },
    );
    apply_exact_cmdline(&mut report, &image, req.cmdline);
    apply_sbat_provenance(&mut report, &input_sbat.expected_uki_records());
    let logfile = LogfileState::of(&layout.logfile);
    let (stderr_bytes, truncated) = read_bounded(&layout.stderr, MAX_STDERR_BYTES)?;
    let stderr = classify_stderr(
        &stderr_bytes,
        truncated,
        &layout.logfile,
        logfile,
        logfile_expectation,
    );
    Ok(BuiltUki {
        layout: layout.clone(),
        argv,
        env: spec.env,
        elapsed: outcome.elapsed,
        report,
        logfile,
        logfile_expectation,
        stderr,
        input_sbat,
    })
}

/// Reads at most `max` bytes of `path`; the flag is set if the file is longer.
fn read_bounded(path: &Path, max: u64) -> Result<(Vec<u8>, bool), BuildError> {
    let file = std::fs::File::open(path).map_err(io_err("open", path))?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err("read", path))?;
    let limit = usize::try_from(max).unwrap_or(usize::MAX);
    let truncated = bytes.len() > limit;
    bytes.truncate(limit);
    Ok((bytes, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_path_rules() {
        for ok in [
            "/home/u/ruki/run",
            "/bootx/run",
            "/var/lib/ruki/staging/1",
            "/efiz",
        ] {
            assert!(check_staging_path(Path::new(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "/boot",
            "/boot/x",
            "/boot/efi",
            "/boot/efi/EFI/ruki",
            "/efi",
            "/efi/EFI",
        ] {
            assert!(
                matches!(
                    check_staging_path(Path::new(bad)),
                    Err(BuildError::StagingForbidden(_))
                ),
                "{bad}"
            );
        }
        // ("/home/./x" is accepted: Rust drops inner "." components, so it is the same path.)
        for bad in ["relative/x", "/home/../boot/x", "./x", ""] {
            assert!(
                matches!(
                    check_staging_path(Path::new(bad)),
                    Err(BuildError::StagingNotAbsolute(_))
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn effective_uid_is_the_second_uid_field() {
        let status = "Name:\truki\nUmask:\t0022\nUid:\t1000\t0\t0\t0\nGid:\t1000\t0\t0\t0\n";
        assert_eq!(effective_uid(status), Some(0));
        assert_eq!(effective_uid("Uid:\t1000\t1001\t0\t0\n"), Some(1001));
        assert_eq!(effective_uid("Uid:\t1000\n"), None);
        assert_eq!(effective_uid("Uid:\t1000\tx\t0\t0\n"), None);
        assert_eq!(effective_uid("Gid:\t0\t0\t0\t0\n"), None);
    }

    #[test]
    fn kernel_image_location() {
        let k: KernelRelease = "7.3.6-200.fc44.x86_64".parse().unwrap();
        assert_eq!(
            kernel_image_path(&k),
            Path::new("/usr/lib/modules/7.3.6-200.fc44.x86_64/vmlinuz")
        );
    }
}
