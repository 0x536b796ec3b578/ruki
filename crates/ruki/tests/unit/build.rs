//! The exit-code mapping of every build and sign outcome. The builds are real (`probe_and_build`
//! with a fake dracut); the signing results are constructed, because the public signing path
//! requires root-owned files.

#[path = "../../../rukibldr/tests/common/pe_builder.rs"]
mod bldr;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rukibldr::build::{BuildError, UkiBuildRequest};
use rukibldr::cmdline::{KernelCmdline, dracut_cmdline_section};
use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind};
use rukibldr::sign::{FailureClass, SignError};
use rukibldr::{
    BuildSignError, BuildSignPhase, KeyRef, LeafCertificate, ProbedBuild, Sha256Digest, SignRequest,
};

use super::{BuildSignedArgs, status_for};
use crate::ExitStatus as S;
use crate::build::{BuildArgs, BuildHost, CmdlineSource, Composed};

/// Never printed anywhere: it is part of the base command line.
const CMDLINE_MARKER: &str = "CMDLINE-SECRET-MARKER-91f2";
const HELP_111: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 111-5.fc45\n\n  --no-ukify            Disables ukify.\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dracut {
    /// A valid UKI, explained output.
    Clean,
    /// A valid UKI, one unexplained stderr line.
    Unexplained,
    /// A UKI for another kernel release.
    WrongKernel,
}

struct FakeDracut(Dracut);

fn done(code: i32) -> Result<CommandOutcome, ExecError> {
    Ok(CommandOutcome {
        status: ExitKind::Code(code),
        elapsed: Duration::from_millis(1500),
        timed_out: false,
    })
}

impl CommandRunner for FakeDracut {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        fs::write(&spec.stdout, "").unwrap();
        fs::write(&spec.stderr, "").unwrap();
        if spec.args == [OsString::from("--help")] {
            fs::write(&spec.stdout, HELP_111).unwrap();
            return done(0);
        }
        let arg = |name: &str| {
            let i = spec.args.iter().position(|a| a == name).unwrap();
            spec.args[i + 1].to_str().unwrap().to_owned()
        };
        let cmdline = KernelCmdline::parse(&arg("--kernel-cmdline")).unwrap();
        let kver = if self.0 == Dracut::WrongKernel {
            "6.1.0-1.other.x86_64"
        } else {
            bldr::FIXTURE_KVER
        };
        let mut b = bldr::PeBuilder::uki(kver, bldr::FIXTURE_BUILD);
        b.sections
            .iter_mut()
            .find(|s| s.is(".cmdline"))
            .unwrap()
            .data = dracut_cmdline_section(&cmdline);
        fs::write(PathBuf::from(spec.args.last().unwrap()), b.build()).unwrap();
        fs::write(arg("--logfile"), "I: Executing: dracut\n").unwrap();
        if self.0 == Dracut::Unexplained {
            fs::write(&spec.stderr, "dracut[W]: something unexpected\n").unwrap();
        }
        done(0)
    }
}

fn args() -> BuildSignedArgs {
    BuildSignedArgs {
        kver: bldr::FIXTURE_KVER.parse().unwrap(),
        staging: "/var/lib/ruki/build/run-1".into(),
        output: "/var/lib/ruki/signed/ruki-test.efi".into(),
        key: "/etc/ruki/keys/signing.key".into(),
        cert: "/etc/ruki/keys/signing.crt".into(),
        cert_sha256: Sha256Digest::of_bytes(b"cert"),
        build_id: Some(bldr::FIXTURE_BUILD.parse().unwrap()),
        cmdline: CmdlineSource::Given(format!("root=UUID={CMDLINE_MARKER} ro")),
        add_modules: &[],
    }
}

/// The composed command line, exactly as `run` composes it (argument source: no file read).
fn composed(a: &BuildSignedArgs) -> Composed {
    let build_args = BuildArgs {
        kver: a.kver.clone(),
        staging: a.staging.clone(),
        build_id: a.build_id,
        cmdline: a.cmdline.clone(),
    };
    crate::build::compose(&build_args, &BuildHost::host()).unwrap()
}

/// A real build in a temporary directory (fake dracut).
fn probed(d: Dracut) -> (tempfile::TempDir, ProbedBuild) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::write(root.join("vmlinuz"), bldr::fake_kernel()).unwrap();
    fs::write(root.join("stub.efi"), bldr::fake_stub()).unwrap();
    let a = args();
    let c = composed(&a);
    let staging = root.join("run-1");
    let req = UkiBuildRequest {
        release: &a.kver,
        kernel_image: &root.join("vmlinuz"),
        stub: &root.join("stub.efi"),
        cmdline: &c.cmdline,
        build: &c.build_id,
        staging: &staging,
        add_modules: &[],
    };
    let p =
        rukibldr::probe_and_build(&req, Path::new("/usr/bin/dracut"), &[], &FakeDracut(d)).unwrap();
    (dir, p)
}

/// A real signing refusal (`directory_unsafe`: the test user's files are not root's).
fn sign_refusal() -> SignError {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let key = KeyRef::File(root.join("k.pem"));
    let cert = LeafCertificate::new(root.join("c.pem"), Sha256Digest::of_bytes(b"cert"));
    let a = args();
    let req = SignRequest {
        unsigned: &root.join("uki.efi"),
        signed_out: &root.join("out.efi"),
        key: &key,
        certificate: &cert,
        expectations: rukibldr::Expectations::new(&a.kver, a.build_id.as_ref().unwrap()),
    };
    rukibldr::sign(&req, &FakeDracut(Dracut::Clean)).unwrap_err()
}

#[test]
fn every_library_error_maps_to_its_documented_exit_code_phase_and_code() {
    let (_d1, invalid) = probed(Dracut::WrongKernel);
    let (_d2, attention) = probed(Dracut::Unexplained);
    let (_d3, clean) = probed(Dracut::Clean);
    let cases: Vec<(BuildSignError, S, BuildSignPhase, &str)> = vec![
        (
            BuildSignError::BuildRefused(Box::new(BuildError::StagingExists("/s".into()))),
            S::BuildRefused,
            BuildSignPhase::Preflight,
            "staging_exists",
        ),
        (
            BuildSignError::BuildRefused(Box::new(BuildError::KernelImageMissing("/k".into()))),
            S::BuildRefused,
            BuildSignPhase::Preflight,
            "kernel_image_missing",
        ),
        (
            // A malformed kernel or stub .sbat is a preflight refusal (exit 9).
            BuildSignError::BuildRefused(Box::new(BuildError::InputSbatInvalid {
                input: "kernel image",
                path: "/k".into(),
                problem: rukibldr::build::InputSbatProblem::Invalid(
                    rukibldr::sbat::SbatError::DataAfterNul { nul: 1, offset: 2 },
                ),
            })),
            S::BuildRefused,
            BuildSignPhase::Preflight,
            "input_sbat_invalid",
        ),
        (
            BuildSignError::StagingParentUnsafe {
                path: "/var/lib/ruki/build".into(),
                detail: "owned by uid 1000, not 0".into(),
            },
            S::BuildRefused,
            BuildSignPhase::Preflight,
            "staging_parent_unsafe",
        ),
        (
            BuildSignError::DracutMissing("/usr/bin/dracut".into()),
            S::BuildRefused,
            BuildSignPhase::Preflight,
            "dracut_missing",
        ),
        (
            BuildSignError::OutputForbidden("/boot/efi/EFI/ruki/x.efi".into()),
            S::Refused,
            BuildSignPhase::Preflight,
            "output_forbidden",
        ),
        (
            BuildSignError::SignRefused(Box::new(sign_refusal())),
            S::Refused,
            BuildSignPhase::Preflight,
            "directory_unsafe",
        ),
        (
            // A build refusal after the staging directory was created stays a refusal (9).
            BuildSignError::Build(Box::new(BuildError::StagingExists("/s".into()))),
            S::BuildRefused,
            BuildSignPhase::Build,
            "staging_exists",
        ),
        (
            BuildSignError::Build(Box::new(BuildError::NoOutput("/s/uki.efi".into()))),
            S::BuildFailed,
            BuildSignPhase::Build,
            "dracut_no_output",
        ),
        (
            BuildSignError::Build(Box::new(BuildError::Io {
                op: "create",
                path: "/s/tmp".into(),
                source: std::io::Error::other("disk full"),
            })),
            S::BuildFailed,
            BuildSignPhase::Build,
            "io_error",
        ),
        (
            BuildSignError::BuildInvalid {
                build: Box::new(invalid),
            },
            S::UkiInvalid,
            BuildSignPhase::Gate,
            "build_invalid",
        ),
        (
            BuildSignError::BuildNeedsAttention {
                build: Box::new(attention),
            },
            S::BuildNeedsAttention,
            BuildSignPhase::Gate,
            "build_needs_attention",
        ),
        (
            BuildSignError::Sign {
                build: Box::new(clean),
                error: Box::new(sign_refusal()),
            },
            S::Refused,
            BuildSignPhase::Sign,
            "directory_unsafe",
        ),
    ];
    for (error, status, phase, code) in cases {
        assert_eq!(status_for(&error), status, "{code}");
        assert_eq!(error.phase(), phase, "{code}");
        assert_eq!(error.code(), code);
        assert_ne!(status, S::Success, "{code}");
        assert_ne!(status, S::Warnings, "{code}");
    }
    // Signing-phase errors keep the class mapping (intermediate_changed is SignFailed).
    for (class, status) in [
        (FailureClass::Refused, S::Refused),
        (FailureClass::SignFailed, S::SignFailed),
        (FailureClass::SignatureInvalid, S::SignatureInvalid),
        (FailureClass::Io, S::Fatal),
    ] {
        assert_eq!(crate::sign::class_status(class), status);
    }
}
