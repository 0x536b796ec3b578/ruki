//! One unsigned UKI built by dracut, then signed, verified and published into a separate
//! root-owned output directory.
//!
//! Every check of the output side, the key, the certificate and the tools runs before dracut
//! starts, and runs again in the signing core. The unsigned UKI must still hash to what was
//! built before anything is signed, and it is signed only if it is structurally valid and
//! dracut's output is fully explained. The root check is the caller's.

use std::path::{Path, PathBuf};

use crate::build::{
    BuildError, FORBIDDEN_STAGING_ROOTS, ProbedBuild, UkiBuildRequest, preflight, probe_and_build,
};
use crate::exec::CommandRunner;
use crate::sign::{
    KeyRef, LeafCertificate, Placement, Platform, Policy, SignError, SignRequest, SignedUki,
    check_directory, output_preflight, sign_placed,
};
use crate::verify::Expectations;

#[derive(Debug, Clone, Copy)]
pub struct BuildSignRequest<'a> {
    /// The build request. Its `staging` directory must not exist; its parent must be safe
    /// under the root ownership policy.
    pub build: UkiBuildRequest<'a>,
    /// The final signed UKI: an absolute path ending in `.efi` that does not exist, in a safe
    /// directory separate from the staging directory (neither inside the other).
    pub signed_out: &'a Path,
    /// The signing key (as for [`sign`](fn@crate::sign::sign)).
    pub key: &'a KeyRef,
    /// The pinned leaf certificate (as for [`sign`](fn@crate::sign::sign)).
    pub certificate: &'a LeafCertificate,
}

/// A completed build-and-sign: the published signed UKI and how it was built.
#[derive(Debug)]
pub struct BuiltAndSigned {
    /// The build (probe, environments, the inspection of the unsigned UKI, logfile, stderr).
    /// The unsigned UKI stays in the staging directory as evidence; it is not a boot artifact.
    pub build: ProbedBuild,
    /// The signing result for the published file (path, hash, mode, the hash of the unsigned input
    /// it was made from, verification, durability, work directory).
    /// [`SignedUki::durability`] may be `Unconfirmed`: published, but the output directory could
    /// not be flushed (the caller reports that as a warning; nothing is rolled back).
    pub signed: SignedUki,
}

/// Where a build-and-sign stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildSignPhase {
    /// Before anything was created or started.
    Preflight,
    /// During the build (the staging directory may exist).
    Build,
    /// After a completed build, before signing: the build was not acceptable.
    Gate,
    /// In the signing core (including the intermediate check, verification and
    /// publication).
    Sign,
}

impl BuildSignPhase {
    /// A stable lower-case name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Build => "build",
            Self::Gate => "gate",
            Self::Sign => "sign",
        }
    }
}

/// Why a build-and-sign stopped. Build and signing errors are carried unchanged, with their codes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildSignError {
    /// The build preflight refused (nothing created, nothing started).
    #[error(transparent)]
    BuildRefused(Box<BuildError>),
    /// The staging directory's parent is not safe under the root ownership policy (nothing
    /// created, nothing started).
    #[error("staging parent {path} is unsafe: {detail}")]
    StagingParentUnsafe {
        /// The parent directory.
        path: PathBuf,
        /// Why (the directory rule that failed).
        detail: String,
    },
    /// An output, certificate, key or signing-tool precondition failed, with its signing code
    /// (nothing created, nothing started).
    #[error(transparent)]
    SignRefused(Box<SignError>),
    /// The output is under `/boot`, `/efi` or `/boot/efi` ([`FORBIDDEN_STAGING_ROOTS`]):
    /// never writes into the ESP or the boot partition (nothing created, nothing started).
    #[error(
        "output {0} is on the boot or EFI system partition, where Ruki does not write signed UKIs"
    )]
    OutputForbidden(PathBuf),
    #[error("dracut is not installed at {0}")]
    DracutMissing(PathBuf),
    /// The build refused or failed after the staging directory was created.
    #[error(transparent)]
    Build(Box<BuildError>),
    /// Built, but the UKI is not valid for the requested kernel release and build id: not
    /// signed.
    #[error("the new UKI is not valid and was not signed ({})", problem_codes(build).join(", "))]
    BuildInvalid {
        /// The build (the invalid unsigned UKI is kept in staging).
        build: Box<ProbedBuild>,
    },
    /// Built and valid, but dracut's output needs attention (unexplained or truncated stderr,
    /// or an unexplained logfile): not signed.
    #[error("dracut reported a problem, so the UKI was not signed")]
    BuildNeedsAttention {
        /// The build (the unsigned UKI is kept in staging).
        build: Box<ProbedBuild>,
    },
    /// The signing core refused or failed after a completed, accepted build. `error` has the
    /// Signing code, class and stage (`intermediate_changed`, a re-checked precondition, signing,
    /// structure, cryptographic verification, integrity or publication); nothing was published.
    #[error("{error}")]
    Sign {
        build: Box<ProbedBuild>,
        /// The signing error (with its work directory, if one was created).
        error: Box<SignError>,
    },
}

fn problem_codes(build: &ProbedBuild) -> Vec<&'static str> {
    build
        .built
        .report
        .problems
        .iter()
        .map(|p| p.code())
        .collect()
}

impl BuildSignError {
    /// The stable machine-readable code: the build or signing code where one applies, otherwise
    /// `staging_parent_unsafe`, `output_forbidden`, `dracut_missing`, `build_invalid` or
    /// `build_needs_attention`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::BuildRefused(e) | Self::Build(e) => e.code(),
            Self::StagingParentUnsafe { .. } => "staging_parent_unsafe",
            Self::SignRefused(e) | Self::Sign { error: e, .. } => e.code(),
            Self::DracutMissing(_) => "dracut_missing",
            Self::OutputForbidden(_) => "output_forbidden",
            Self::BuildInvalid { .. } => "build_invalid",
            Self::BuildNeedsAttention { .. } => "build_needs_attention",
        }
    }

    /// Where it stopped.
    #[must_use]
    pub fn phase(&self) -> BuildSignPhase {
        match self {
            Self::BuildRefused(_)
            | Self::StagingParentUnsafe { .. }
            | Self::SignRefused(_)
            | Self::OutputForbidden(_)
            | Self::DracutMissing(_) => BuildSignPhase::Preflight,
            Self::Build(_) => BuildSignPhase::Build,
            Self::BuildInvalid { .. } | Self::BuildNeedsAttention { .. } => BuildSignPhase::Gate,
            Self::Sign { .. } => BuildSignPhase::Sign,
        }
    }

    /// The completed build, when the failure came after it.
    #[must_use]
    pub fn build(&self) -> Option<&ProbedBuild> {
        match self {
            Self::BuildInvalid { build }
            | Self::BuildNeedsAttention { build }
            | Self::Sign { build, .. } => Some(build),
            _ => None,
        }
    }

    /// The signing error, for preflight refusals of the output side and signing-phase failures.
    #[must_use]
    pub fn sign_error(&self) -> Option<&SignError> {
        match self {
            Self::SignRefused(e) | Self::Sign { error: e, .. } => Some(e),
            _ => None,
        }
    }
}

/// Builds one unsigned UKI into `req.build.staging`, then signs, verifies and publishes it as
/// `req.signed_out` (see the [module documentation](self) for the complete sequence).
///
/// `dracut` and `ukify_dirs` are as for [`probe_and_build`]. Ownership policy: root.
///
/// **Side effects:**
///
/// - the staging directory (build layout, including the unsigned `uki.efi`), kept in every case
///   once created;
/// - a work directory `sign.<random>/` in the output directory (the certificate snapshot, the
///   tool captures, `RESULT`), kept in every case once created;
/// - on success only, the published `req.signed_out`, which is the verified file itself.
///
/// Nothing that existed before is replaced or deleted. No ESP, boot entry or firmware state is
/// touched.
///
/// # Errors
///
/// [`BuildSignError`], with [`BuildSignError::phase`] and [`BuildSignError::code`]. No error
/// leaves a file at `req.signed_out`.
pub fn build_and_sign(
    req: &BuildSignRequest<'_>,
    dracut: &Path,
    ukify_dirs: &[&Path],
    runner: &dyn CommandRunner,
) -> Result<BuiltAndSigned, BuildSignError> {
    build_and_sign_with(
        req,
        dracut,
        ukify_dirs,
        runner,
        Policy::PRODUCTION,
        Platform::REAL,
        &|_| {},
    )
}

/// [`build_and_sign`] with an explicit policy, platform, and a hook run between the build and
/// the signing core (tests use it to change files at exactly that point).
pub(crate) fn build_and_sign_with(
    req: &BuildSignRequest<'_>,
    dracut: &Path,
    ukify_dirs: &[&Path],
    runner: &dyn CommandRunner,
    policy: Policy,
    platform: Platform,
    after_build: &dyn Fn(&ProbedBuild),
) -> Result<BuiltAndSigned, BuildSignError> {
    preflight(&req.build).map_err(|e| BuildSignError::BuildRefused(Box::new(e)))?;
    let staging = req.build.staging;
    let parent = staging
        .parent()
        .ok_or_else(|| BuildSignError::StagingParentUnsafe {
            path: staging.to_path_buf(),
            detail: "has no parent directory".into(),
        })?;
    check_directory(parent, policy).map_err(|e| BuildSignError::StagingParentUnsafe {
        path: parent.to_path_buf(),
        detail: e.to_string(),
    })?;
    // Component-wise, as the staging rule: "/bootx" is allowed, "/boot" and "/boot/…" are not.
    if FORBIDDEN_STAGING_ROOTS
        .iter()
        .any(|root| req.signed_out.starts_with(root))
    {
        return Err(BuildSignError::OutputForbidden(
            req.signed_out.to_path_buf(),
        ));
    }
    output_preflight(
        req.signed_out,
        staging,
        req.certificate,
        req.key,
        runner,
        policy,
    )
    .map_err(|k| BuildSignError::SignRefused(Box::new(SignError::new(k))))?;
    if !runner.program_exists(dracut) {
        return Err(BuildSignError::DracutMissing(dracut.to_path_buf()));
    }

    let build = probe_and_build(&req.build, dracut, ukify_dirs, runner)
        .map_err(|e| BuildSignError::Build(Box::new(e)))?;

    if !build.built.report.is_valid() {
        return Err(BuildSignError::BuildInvalid {
            build: Box::new(build),
        });
    }
    if build.built.dracut_output_needs_attention() {
        return Err(BuildSignError::BuildNeedsAttention {
            build: Box::new(build),
        });
    }
    after_build(&build);

    let sign_req = SignRequest {
        unsigned: &build.built.layout.output,
        signed_out: req.signed_out,
        key: req.key,
        certificate: req.certificate,
        expectations: Expectations::new(req.build.release, req.build.build),
    };
    let placement = Placement::OutputDirectory {
        expected_input_sha256: build.built.report.sha256,
    };
    match sign_placed(&sign_req, runner, policy, platform, placement) {
        Ok(signed) => Ok(BuiltAndSigned { build, signed }),
        Err(error) => Err(BuildSignError::Sign {
            build: Box::new(build),
            error: Box::new(error),
        }),
    }
}

#[cfg(test)]
#[path = "../tests/unit/build_sign.rs"]
mod scenarios;
