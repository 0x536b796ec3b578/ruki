//! `build_and_sign` with a fake dracut and fake signing tools, under the test ownership policy.

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::build::{ProbedBuild, UkiBuildRequest};
use crate::build_sign::{
    BuildSignError, BuildSignPhase, BuildSignRequest, BuiltAndSigned, build_and_sign,
    build_and_sign_with,
};
use crate::cmdline::{KernelCmdline, dracut_cmdline_section};
use crate::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind};
use crate::sign::scenarios::common::{self, FIXTURE_BUILD, FIXTURE_KVER, PeBuilder};
use crate::sign::scenarios::{CERT_PEM, Fake, KEY_PEM, Sign, Verify, my_uid, signed_bytes};
use crate::sign::{
    Durability, KeyRef, LeafCertificate, Platform, Policy, RESULT_MARKER, SBSIGN, SBVERIFY,
    UNVERIFIED_OUTPUT,
};
use crate::{BuildId, KernelRelease, Sha256Digest, UkiImage};

const DRACUT: &str = "/usr/bin/dracut";
const HELP_108: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 108-8.fc44\n\n  --uefi   Create an UEFI executable.\n";
const HELP_111: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 111-5.fc45\n\n  --no-ukify            Disables ukify.\n";

/// What the fake dracut does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dracut {
    /// dracut 111: a valid UKI, a written logfile, empty stderr.
    Clean,
    /// dracut 108: the same.
    Clean108,
    /// A valid UKI, but an unexplained stderr line.
    UnexplainedStderr,
    /// dracut 108 with an empty logfile (unexplained for 108).
    EmptyLog108,
    /// dracut 111 with an empty logfile and the known touch line (explained).
    EmptyLog111Touch,
    /// A UKI for another kernel release.
    WrongKernel,
    /// A UKI whose `.cmdline` carries another build id.
    WrongBuildToken,
    /// Exit 1.
    Fail,
    /// Exit 0 without an output.
    NoOutput,
    /// Exit 0 with a file that is not a PE image.
    Garbage,
    /// A UKI whose `.sbat` has dracut 108's merge defect.
    F44Sbat,
}

struct Tools<'a> {
    dracut: Dracut,
    dracut_missing: bool,
    sign: Fake,
    /// Every program run, in order (`dracut --help`, `dracut`, `sbsign`, `sbverify`).
    programs: RefCell<Vec<String>>,
    /// Runs inside the dracut build, after the output was written (path replacement tests).
    during_build: Option<Box<dyn Fn() + 'a>>,
}

fn done(code: i32) -> Result<CommandOutcome, ExecError> {
    Ok(CommandOutcome {
        status: ExitKind::Code(code),
        elapsed: Duration::from_millis(2),
        timed_out: false,
    })
}

fn arg(spec: &CommandSpec, name: &str) -> String {
    let i = spec.args.iter().position(|a| a == name).unwrap();
    spec.args[i + 1].to_str().unwrap().to_owned()
}

/// A valid fixture UKI for `kver`, whose `.cmdline` section is exactly what dracut would embed.
fn uki_bytes(kver: &str, cmdline: &KernelCmdline) -> Vec<u8> {
    let mut b = PeBuilder::uki(kver, FIXTURE_BUILD);
    b.sections
        .iter_mut()
        .find(|s| s.is(".cmdline"))
        .unwrap()
        .data = dracut_cmdline_section(cmdline);
    b.build()
}

impl Tools<'_> {
    fn new(dracut: Dracut, sign: Sign, verify: Verify) -> Self {
        Self {
            dracut,
            dracut_missing: false,
            sign: Fake::new(sign, verify),
            programs: RefCell::new(Vec::new()),
            during_build: None,
        }
    }

    fn programs(&self) -> Vec<String> {
        self.programs.borrow().clone()
    }

    fn run_dracut(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        fs::write(&spec.stdout, "").unwrap();
        fs::write(&spec.stderr, "").unwrap();
        if spec.args.iter().any(|a| a == "--help") {
            self.programs.borrow_mut().push("dracut --help".into());
            let help = match self.dracut {
                Dracut::Clean108 | Dracut::EmptyLog108 => HELP_108,
                _ => HELP_111,
            };
            fs::write(&spec.stdout, help).unwrap();
            return done(0);
        }
        self.programs.borrow_mut().push("dracut".into());
        let output = PathBuf::from(spec.args.last().unwrap());
        let logfile = PathBuf::from(arg(spec, "--logfile"));
        let cmdline = KernelCmdline::parse(&arg(spec, "--kernel-cmdline")).unwrap();
        let mut log = "I: Executing: dracut\n";
        let mut stderr = String::new();
        let code = match self.dracut {
            Dracut::Clean | Dracut::Clean108 => {
                fs::write(&output, uki_bytes(FIXTURE_KVER, &cmdline)).unwrap();
                0
            }
            Dracut::UnexplainedStderr => {
                fs::write(&output, uki_bytes(FIXTURE_KVER, &cmdline)).unwrap();
                stderr = "dracut[W]: something else\n".into();
                0
            }
            Dracut::EmptyLog108 => {
                fs::write(&output, uki_bytes(FIXTURE_KVER, &cmdline)).unwrap();
                log = "";
                0
            }
            Dracut::EmptyLog111Touch => {
                fs::write(&output, uki_bytes(FIXTURE_KVER, &cmdline)).unwrap();
                log = "";
                stderr = format!("dracut[W]: touch {} failed.\n", logfile.display());
                0
            }
            Dracut::WrongKernel => {
                fs::write(&output, uki_bytes("6.1.0-1.other.x86_64", &cmdline)).unwrap();
                0
            }
            Dracut::WrongBuildToken => {
                let other: BuildId = "fedcba9876543210fedcba9876543210".parse().unwrap();
                let base = KernelCmdline::parse("root=/dev/sda1 ro").unwrap();
                let wrong = base.with_build(&other, &[]).unwrap();
                fs::write(&output, uki_bytes(FIXTURE_KVER, &wrong)).unwrap();
                0
            }
            Dracut::Fail => {
                stderr = "dracut: something went wrong\n".into();
                1
            }
            Dracut::NoOutput => 0,
            Dracut::Garbage => {
                fs::write(&output, b"not a PE image").unwrap();
                0
            }
            Dracut::F44Sbat => {
                let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
                    .with_sbat(&common::f44_shaped_sbat());
                b.sections
                    .iter_mut()
                    .find(|s| s.is(".cmdline"))
                    .unwrap()
                    .data = dracut_cmdline_section(&cmdline);
                fs::write(&output, b.build()).unwrap();
                0
            }
        };
        fs::write(&logfile, log).unwrap();
        fs::write(&spec.stderr, stderr).unwrap();
        if let Some(hook) = &self.during_build {
            hook();
        }
        done(code)
    }
}

impl CommandRunner for Tools<'_> {
    fn program_exists(&self, program: &Path) -> bool {
        if program == Path::new(DRACUT) {
            !self.dracut_missing
        } else {
            self.sign.program_exists(program)
        }
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        if spec.program == Path::new(DRACUT) {
            return self.run_dracut(spec);
        }
        let name = if spec.program == Path::new(SBSIGN) {
            "sbsign"
        } else if spec.program == Path::new(SBVERIFY) {
            "sbverify"
        } else {
            "other"
        };
        self.programs.borrow_mut().push(name.into());
        self.sign.run(spec)
    }
}

struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    staging_parent: PathBuf,
    staging: PathBuf,
    out_dir: PathBuf,
    out: PathBuf,
    kernel: PathBuf,
    stub: PathBuf,
    key: KeyRef,
    key_path: PathBuf,
    cert: LeafCertificate,
    release: KernelRelease,
    build: BuildId,
    cmdline: KernelCmdline,
}

fn private_dir(p: &Path) {
    fs::create_dir(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for d in ["work", "signed", "keys", "certs", "boot"] {
            private_dir(&root.join(d));
        }
        let key_path = root.join("keys/signing.key");
        fs::write(&key_path, KEY_PEM).unwrap();
        chmod(&key_path, 0o600);
        let cert_path = root.join("certs/signing.crt");
        fs::write(&cert_path, CERT_PEM).unwrap();
        chmod(&cert_path, 0o644);
        let kernel = root.join("boot/vmlinuz");
        let stub = root.join("boot/linuxx64.efi.stub");
        fs::write(&kernel, common::fake_kernel()).unwrap();
        fs::write(&stub, common::fake_stub()).unwrap();
        let build: BuildId = FIXTURE_BUILD.parse().unwrap();
        let cmdline = KernelCmdline::parse("root=/dev/sda1 ro")
            .unwrap()
            .with_build(&build, &[])
            .unwrap();
        Self {
            staging_parent: root.join("work"),
            staging: root.join("work/build-1"),
            out_dir: root.join("signed"),
            out: root.join("signed/ruki-test.efi"),
            kernel,
            stub,
            key: KeyRef::File(key_path.clone()),
            key_path,
            cert: LeafCertificate::new(cert_path, Sha256Digest::of_bytes(CERT_PEM.as_bytes())),
            release: FIXTURE_KVER.parse().unwrap(),
            build,
            cmdline,
            root,
            _dir: dir,
        }
    }

    fn tools(&self, d: Dracut, s: Sign, v: Verify) -> Tools<'static> {
        let mut t = Tools::new(d, s, v);
        t.sign.destination = Some(self.out.clone());
        t.sign.cert = Some(self.cert.path().to_path_buf());
        t
    }

    fn request(&self) -> BuildSignRequest<'_> {
        BuildSignRequest {
            build: UkiBuildRequest {
                release: &self.release,
                kernel_image: &self.kernel,
                stub: &self.stub,
                cmdline: &self.cmdline,
                build: &self.build,
                staging: &self.staging,
                add_modules: &[],
            },
            signed_out: &self.out,
            key: &self.key,
            certificate: &self.cert,
        }
    }

    fn run_with(
        &self,
        tools: &Tools<'_>,
        platform: Platform,
        hook: &dyn Fn(&ProbedBuild),
    ) -> Result<BuiltAndSigned, BuildSignError> {
        build_and_sign_with(
            &self.request(),
            Path::new(DRACUT),
            &[],
            tools,
            Policy::test_owner(my_uid()),
            platform,
            hook,
        )
    }

    fn run(&self, tools: &Tools<'_>) -> Result<BuiltAndSigned, BuildSignError> {
        self.run_with(tools, Platform::REAL, &|_| {})
    }

    fn unsigned(&self) -> PathBuf {
        self.staging.join("uki.efi")
    }

    /// Nothing about a sign attempt in the output directory: no work directory, no output.
    fn output_dir_untouched(&self) -> bool {
        names(&self.out_dir).is_empty()
    }
}

#[test]
fn success_builds_signs_verifies_and_publishes_only_the_verified_file() {
    let w = World::new();
    let t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
    let r = w.run(&t).unwrap();
    assert_eq!(
        t.programs(),
        ["dracut --help", "dracut", "sbsign", "sbverify"]
    );
    // The unsigned intermediate stays in staging, unsigned, and is what was signed.
    let unsigned = fs::read(w.unsigned()).unwrap();
    assert!(
        UkiImage::parse(unsigned.clone())
            .unwrap()
            .certificate_table()
            .is_none()
    );
    let built = Sha256Digest::of_bytes(&unsigned);
    assert_eq!(r.build.built.report.sha256, built);
    assert_eq!(r.signed.input_sha256, built);
    assert!(r.build.built.report.is_valid());
    // The published file is the signed, verified one: exact bytes, one link, its hash.
    assert_eq!(r.signed.path, w.out);
    let published = fs::read(&w.out).unwrap();
    assert_eq!(published, signed_bytes(&unsigned, 1));
    assert_eq!(r.signed.sha256, Sha256Digest::of_bytes(&published));
    assert_eq!(r.signed.verification.snapshot_sha256, r.signed.sha256);
    assert_eq!(fs::symlink_metadata(&w.out).unwrap().nlink(), 1);
    assert!(r.signed.work_link_removed);
    assert!(matches!(r.signed.durability, Durability::Confirmed));
    // Placement: the work directory is in the output directory, on its filesystem; the
    // output directory holds only the final name and that work directory.
    assert_eq!(r.signed.work_dir.parent(), Some(w.out_dir.as_path()));
    assert_eq!(
        fs::metadata(&r.signed.work_dir).unwrap().dev(),
        fs::metadata(&w.out_dir).unwrap().dev()
    );
    let work = r
        .signed
        .work_dir
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let mut expected = vec!["ruki-test.efi".to_owned(), work];
    expected.sort();
    assert_eq!(names(&w.out_dir), expected);
    // No signed or work file in staging.
    assert!(
        names(&w.staging)
            .iter()
            .all(|n| !n.starts_with("sign.") && n != "ruki-test.efi")
    );
    let result = fs::read_to_string(r.signed.work_dir.join(RESULT_MARKER)).unwrap();
    assert!(result.starts_with(&format!("published {} sha256 ", w.out.display())));
    assert!(result.trim_end().ends_with("durability confirmed"));
    // sbsign read the staged intermediate and wrote into the work directory.
    let calls = t.sign.calls.borrow();
    let sbsign = calls
        .iter()
        .find(|c| c.program == Path::new(SBSIGN))
        .unwrap();
    assert_eq!(sbsign.args.last().unwrap(), w.unsigned().as_os_str());
}

#[test]
fn explained_dracut_111_empty_logfile_and_dracut_108_proceed() {
    for d in [Dracut::EmptyLog111Touch, Dracut::Clean108] {
        let w = World::new();
        let t = w.tools(d, Sign::Normal, Verify::Ok);
        let r = w.run(&t).unwrap_or_else(|e| panic!("{d:?}: {e}"));
        assert!(!r.build.built.dracut_output_needs_attention(), "{d:?}");
        assert!(w.out.exists(), "{d:?}");
    }
}

type Mutation = fn(&mut World, &mut Tools<'static>);

#[test]
fn preflight_refusals_start_no_process_and_create_nothing() {
    let cases: Vec<(&str, &str, Mutation)> = vec![
        ("staging exists", "staging_exists", |w, _| {
            private_dir(&w.staging)
        }),
        ("kernel missing", "kernel_image_missing", |w, _| {
            fs::remove_file(&w.kernel).unwrap()
        }),
        ("stub missing", "stub_missing", |w, _| {
            fs::remove_file(&w.stub).unwrap()
        }),
        // The kernel's own .sbat with records after a NUL run; a stub without .sbat.
        ("kernel .sbat malformed", "input_sbat_invalid", |w, _| {
            let mut bad =
                b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n\0"
                    .to_vec();
            bad.extend_from_slice(b"kernel.test,1,R,k,1,u\n");
            fs::write(&w.kernel, common::fake_kernel_with_sbat(&bad)).unwrap();
        }),
        ("stub without .sbat", "input_sbat_invalid", |w, _| {
            fs::write(&w.stub, common::fake_kernel()).unwrap();
        }),
        ("build id mismatch", "cmdline_build_mismatch", |w, _| {
            w.build = "fedcba9876543210fedcba9876543210".parse().unwrap();
        }),
        (
            "command line too long",
            "cmdline_too_long_for_build",
            |w, _| {
                // Exactly 2047 bytes: accepted as a kernel command line, one byte over the build limit.
                w.cmdline = (1900..2100)
                    .filter_map(|n| {
                        KernelCmdline::parse(&format!("root=/dev/sda1 x={}", "a".repeat(n)))
                            .ok()?
                            .with_build(&w.build, &[])
                            .ok()
                    })
                    .find(|c| c.as_str().len() == 2047)
                    .unwrap();
            },
        ),
        (
            "staging parent writable",
            "staging_parent_unsafe",
            |w, _| chmod(&w.staging_parent, 0o770),
        ),
        (
            "staging parent via symlink",
            "staging_parent_unsafe",
            |w, _| {
                symlink(&w.staging_parent, w.root.join("work-link")).unwrap();
                w.staging = w.root.join("work-link/build-1");
            },
        ),
        ("output in the ESP", "output_forbidden", |w, _| {
            w.out = PathBuf::from("/boot/efi/EFI/ruki/ruki-test.efi");
        }),
        ("output under /efi", "output_forbidden", |w, _| {
            w.out = PathBuf::from("/efi/EFI/ruki/ruki-test.efi");
        }),
        ("output under /boot", "output_forbidden", |w, _| {
            w.out = PathBuf::from("/boot/ruki-test.efi");
        }),
        ("output not .efi", "invalid_path", |w, _| {
            w.out = w.out_dir.join("ruki-test.img");
        }),
        ("output beside staging", "invalid_path", |w, _| {
            w.out = w.staging_parent.join("ruki-test.efi");
        }),
        ("output directory writable", "directory_unsafe", |w, _| {
            chmod(&w.out_dir, 0o770)
        }),
        ("output directory missing", "directory_unsafe", |w, _| {
            w.out = w.root.join("absent/ruki-test.efi");
        }),
        ("output exists", "output_exists", |w, _| {
            fs::write(&w.out, "foreign").unwrap()
        }),
        ("dangling output link", "output_exists", |w, _| {
            symlink(w.root.join("nowhere"), &w.out).unwrap()
        }),
        ("certificate pin", "certificate_pin_mismatch", |w, _| {
            w.cert = LeafCertificate::new(
                w.cert.path().to_path_buf(),
                Sha256Digest::of_bytes(b"another certificate"),
            );
        }),
        ("certificate directory", "certificate_unsafe", |w, _| {
            chmod(&w.root.join("certs"), 0o770)
        }),
        ("encrypted key", "key_encrypted_unsupported", |w, _| {
            fs::write(
                &w.key_path,
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nQQ==\n-----END ENCRYPTED PRIVATE KEY-----\n",
            )
            .unwrap()
        }),
        ("key mode", "key_unsafe", |w, _| chmod(&w.key_path, 0o644)),
        ("sbsign missing", "sign_tool_missing", |_, t| {
            t.sign.missing = Some(SBSIGN)
        }),
        ("sbverify missing", "verify_tool_missing", |_, t| {
            t.sign.missing = Some(SBVERIFY)
        }),
        ("dracut missing", "dracut_missing", |_, t| {
            t.dracut_missing = true
        }),
    ];
    for (name, code, mutate) in cases {
        let mut w = World::new();
        let mut t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
        mutate(&mut w, &mut t);
        let staging_existed = w.staging.exists();
        let out_dir_before = fs::read_dir(&w.out_dir).map(|d| d.count()).ok();
        let err = w.run(&t).unwrap_err();
        assert_eq!(err.code(), code, "{name}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Preflight, "{name}");
        assert!(t.programs().is_empty(), "{name}: {:?}", t.programs());
        assert!(t.sign.calls.borrow().is_empty(), "{name}");
        if !staging_existed {
            assert!(!w.staging.exists(), "{name}: staging created");
        }
        assert_eq!(
            fs::read_dir(&w.out_dir).map(|d| d.count()).ok(),
            out_dir_before,
            "{name}: output directory changed"
        );
        assert!(err.build().is_none(), "{name}");
    }
}

#[test]
fn build_failures_stop_before_signing() {
    for (d, code) in [
        (Dracut::Fail, "dracut_failed"),
        (Dracut::NoOutput, "dracut_no_output"),
        (Dracut::Garbage, "output_not_inspectable"),
    ] {
        let w = World::new();
        let t = w.tools(d, Sign::Normal, Verify::Ok);
        let err = w.run(&t).unwrap_err();
        assert_eq!(err.code(), code, "{d:?}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Build, "{d:?}");
        assert_eq!(t.programs(), ["dracut --help", "dracut"], "{d:?}");
        assert!(w.staging.is_dir(), "{d:?}: staging kept as evidence");
        assert!(w.output_dir_untouched(), "{d:?}");
    }
}

#[test]
fn the_gate_stops_unexplained_or_invalid_builds_before_signing() {
    for (d, code) in [
        (Dracut::UnexplainedStderr, "build_needs_attention"),
        (Dracut::EmptyLog108, "build_needs_attention"),
        (Dracut::WrongKernel, "build_invalid"),
        (Dracut::WrongBuildToken, "build_invalid"),
        // A malformed .sbat (therefore no provenance) stops the build before signing.
        (Dracut::F44Sbat, "build_invalid"),
    ] {
        let w = World::new();
        let t = w.tools(d, Sign::Normal, Verify::Ok);
        let err = w.run(&t).unwrap_err();
        assert_eq!(err.code(), code, "{d:?}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Gate, "{d:?}");
        assert_eq!(t.programs(), ["dracut --help", "dracut"], "{d:?}");
        // The unsigned intermediate is kept in staging, unsigned; nothing in the output dir.
        let b = err.build().unwrap();
        assert_eq!(b.built.layout.output, w.unsigned());
        assert_eq!(
            Sha256Digest::of_file(&w.unsigned()).unwrap(),
            b.built.report.sha256
        );
        assert!(
            UkiImage::read(&w.unsigned())
                .unwrap()
                .certificate_table()
                .is_none()
        );
        assert!(w.output_dir_untouched(), "{d:?}");
    }
}

#[test]
fn a_changed_intermediate_is_refused_before_any_work_file_or_tool() {
    let w = World::new();
    let t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
    let cmdline = w.cmdline.clone();
    let unsigned = w.unsigned();
    // Replace the intermediate with another *valid* UKI for the same kernel and build (only the
    // initrd differs), so only the hash binding can notice.
    let err = w
        .run_with(&t, Platform::REAL, &move |_| {
            let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
            b.sections
                .iter_mut()
                .find(|s| s.is(".cmdline"))
                .unwrap()
                .data = dracut_cmdline_section(&cmdline);
            let initrd = b.sections.iter_mut().find(|s| s.is(".initrd")).unwrap();
            let last = initrd.data.len() - 1;
            initrd.data[last] ^= 0xff;
            fs::write(&unsigned, b.build()).unwrap();
        })
        .unwrap_err();
    assert_eq!(err.code(), "intermediate_changed", "{err}");
    assert_eq!(err.phase(), BuildSignPhase::Sign);
    let se = err.sign_error().unwrap();
    assert_eq!(se.class(), crate::sign::FailureClass::SignFailed);
    assert_eq!(se.stage().name(), "integrity");
    assert!(se.work_dir().is_none());
    assert_eq!(t.programs(), ["dracut --help", "dracut"]);
    assert!(w.output_dir_untouched());
}

#[test]
fn paths_replaced_during_the_build_are_refused_at_signing() {
    type During = fn(&World) -> Box<dyn Fn()>;
    let cases: Vec<(&str, &str, During)> = vec![
        ("output directory made writable", "directory_unsafe", |w| {
            let d = w.out_dir.clone();
            Box::new(move || chmod(&d, 0o770))
        }),
        ("staging parent made writable", "directory_unsafe", |w| {
            let d = w.staging_parent.clone();
            Box::new(move || chmod(&d, 0o770))
        }),
        ("output name taken", "output_exists", |w| {
            let o = w.out.clone();
            Box::new(move || fs::write(&o, "foreign").unwrap())
        }),
        ("certificate replaced", "certificate_pin_mismatch", |w| {
            let c = w.cert.path().to_path_buf();
            Box::new(move || fs::write(&c, CERT_PEM.replace("Q0V", "XXX")).unwrap())
        }),
        (
            "key replaced by an encrypted key",
            "key_encrypted_unsupported",
            |w| {
                let k = w.key_path.clone();
                Box::new(move || {
                    fs::write(
                    &k,
                    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nQQ==\n-----END ENCRYPTED PRIVATE KEY-----\n",
                )
                .unwrap()
                })
            },
        ),
    ];
    for (name, code, during) in cases {
        let w = World::new();
        let mut t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
        t.during_build = Some(during(&w));
        let out_existed_after = |w: &World| fs::read(&w.out).ok();
        let err = w.run(&t).unwrap_err();
        assert_eq!(err.code(), code, "{name}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Sign, "{name}");
        assert_eq!(t.programs(), ["dracut --help", "dracut"], "{name}");
        assert!(err.sign_error().unwrap().work_dir().is_none(), "{name}");
        // Nothing of ours in the output directory (a name taken by someone else stays theirs).
        assert!(
            names(&w.out_dir).iter().all(|n| !n.starts_with("sign.")),
            "{name}"
        );
        if let Some(b) = out_existed_after(&w) {
            assert_eq!(b, b"foreign", "{name}");
        }
    }
}

#[test]
fn signing_and_verification_failures_publish_nothing_and_keep_evidence() {
    for (s, v, code) in [
        (Sign::Normal, Verify::Rejected, "signature_rejected"),
        (Sign::TwoEntries, Verify::Ok, "output_signature_count"),
        (Sign::ModifySectionByte, Verify::Ok, "output_bytes_changed"),
        (Sign::ExtraStderr, Verify::Ok, "sign_output_unexplained"),
        (Sign::Normal, Verify::OkAndModifyImage, "image_changed"),
        (Sign::Normal, Verify::Exit2, "verify_tool_failed"),
        (Sign::Normal, Verify::TimedOut, "verify_tool_timed_out"),
    ] {
        let w = World::new();
        let t = w.tools(Dracut::Clean, s, v);
        let err = w.run(&t).unwrap_err();
        assert_eq!(err.code(), code, "{s:?}/{v:?}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Sign);
        assert!(!w.out.exists(), "{code}: published");
        let work = err.sign_error().unwrap().work_dir().unwrap().to_path_buf();
        assert_eq!(work.parent(), Some(w.out_dir.as_path()), "{code}");
        assert_eq!(
            fs::read_to_string(work.join(RESULT_MARKER)).unwrap().trim(),
            format!("failed {code}")
        );
        assert_eq!(
            names(&w.out_dir).len(),
            1,
            "{code}: only the work directory"
        );
        // The unsigned intermediate is kept in staging, unchanged.
        assert_eq!(
            Sha256Digest::of_file(&w.unsigned()).unwrap(),
            err.build().unwrap().built.report.sha256,
            "{code}"
        );
    }
}

#[test]
fn a_name_that_appears_before_publication_is_never_replaced() {
    let w = World::new();
    let t = w.tools(Dracut::Clean, Sign::Normal, Verify::OkAndCreateDestination);
    let err = w.run(&t).unwrap_err();
    assert_eq!(err.code(), "promotion_failed");
    assert_eq!(err.phase(), BuildSignPhase::Sign);
    assert_eq!(fs::read(&w.out).unwrap(), b"foreign");
    let work = err.sign_error().unwrap().work_dir().unwrap();
    assert!(
        work.join(UNVERIFIED_OUTPUT).exists(),
        "verified file kept as evidence"
    );
}

#[test]
fn a_failed_output_directory_flush_is_published_but_not_durable() {
    fn failing_sync(dir: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(format!(
            "simulated fsync failure of {}",
            dir.display()
        )))
    }
    let w = World::new();
    let t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
    let r = w
        .run_with(
            &t,
            Platform {
                sync_dir: failing_sync,
            },
            &|_| {},
        )
        .unwrap();
    match &r.signed.durability {
        Durability::Unconfirmed { detail } => assert!(
            detail.contains(&format!(
                "simulated fsync failure of {}",
                w.out_dir.display()
            )),
            "{detail}"
        ),
        other => panic!("expected unconfirmed durability, got {other:?}"),
    }
    assert!(w.out.exists(), "published, not rolled back");
    let result = fs::read_to_string(r.signed.work_dir.join(RESULT_MARKER)).unwrap();
    assert!(result.trim_end().ends_with("durability unconfirmed"));
}

/// The public `build_and_sign` always uses the root policy: an unprivileged test's files are
/// refused in preflight, before any process.
#[test]
fn public_build_and_sign_requires_root_ownership() {
    let w = World::new();
    if fs::metadata(&w.root).unwrap().uid() == 0 {
        eprintln!("skipped: running as root, the fixture files are root-owned");
        return;
    }
    let t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
    let err = build_and_sign(&w.request(), Path::new(DRACUT), &[], &t).unwrap_err();
    assert_eq!(err.code(), "staging_parent_unsafe", "{err}");
    assert_eq!(err.phase(), BuildSignPhase::Preflight);
    assert!(err.to_string().contains("not 0"), "{err}");
    assert!(t.programs().is_empty());
    assert!(!w.staging.exists());
}

#[test]
fn phases_have_stable_names() {
    let names: Vec<&str> = [
        BuildSignPhase::Preflight,
        BuildSignPhase::Build,
        BuildSignPhase::Gate,
        BuildSignPhase::Sign,
    ]
    .iter()
    .map(|p| p.name())
    .collect();
    assert_eq!(names, ["preflight", "build", "gate", "sign"]);
}

/// The intermediate is changed between the build and signing. Anything that changes its bytes
/// or its file type is refused before any tool; a same-content replacement or an extra hard
/// link is accepted, because the bytes that are signed and published are compared with the
/// bytes that were built, not the inode.
#[test]
fn the_intermediate_changed_at_the_build_sign_boundary_is_refused_by_content() {
    type Change = fn(&Path);
    let refused: Vec<(&str, &str, Change)> = vec![
        ("truncated", "input_invalid", |p| {
            let b = fs::read(p).unwrap();
            fs::write(p, &b[..b.len() / 2]).unwrap();
        }),
        ("emptied", "input_invalid", |p| fs::write(p, b"").unwrap()),
        ("replaced by a symbolic link", "input_invalid", |p| {
            let copy = p.with_extension("copy");
            fs::copy(p, &copy).unwrap();
            fs::remove_file(p).unwrap();
            symlink(&copy, p).unwrap();
        }),
        ("one byte appended", "input_layout_unsupported", |p| {
            let mut b = fs::read(p).unwrap();
            b.push(0);
            fs::write(p, b).unwrap();
        }),
    ];
    for (name, code, change) in refused {
        let w = World::new();
        let t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
        let unsigned = w.unsigned();
        let err = w
            .run_with(&t, Platform::REAL, &move |_| change(&unsigned))
            .unwrap_err();
        assert_eq!(err.code(), code, "{name}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Sign, "{name}");
        assert_eq!(t.programs(), ["dracut --help", "dracut"], "{name}");
        assert!(err.sign_error().unwrap().work_dir().is_none(), "{name}");
        assert!(w.output_dir_untouched(), "{name}");
    }
    let accepted: Vec<(&str, Change)> = vec![
        ("replaced by an identical copy (new inode)", |p| {
            let b = fs::read(p).unwrap();
            fs::remove_file(p).unwrap();
            fs::write(p, b).unwrap();
        }),
        ("given a second hard link", |p| {
            fs::hard_link(p, p.with_extension("second")).unwrap();
        }),
    ];
    for (name, change) in accepted {
        let w = World::new();
        let t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
        let unsigned = w.unsigned();
        let r = w
            .run_with(&t, Platform::REAL, &move |_| change(&unsigned))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // What was signed and published is byte-for-byte what was built.
        assert_eq!(r.signed.input_sha256, r.build.built.report.sha256, "{name}");
        let built = fs::read(w.unsigned()).unwrap();
        assert_eq!(fs::read(&w.out).unwrap(), signed_bytes(&built, 1), "{name}");
    }
}

/// The post-`sbsign` re-hash also guards the output-directory placement: an intermediate
/// changed while `sbsign` runs is never published.
#[test]
fn the_intermediate_changed_while_sbsign_runs_is_never_published() {
    let w = World::new();
    let t = w.tools(Dracut::Clean, Sign::ModifyInputDuringRun, Verify::Ok);
    let err = w.run(&t).unwrap_err();
    assert_eq!(err.code(), "input_modified", "{err}");
    assert_eq!(err.phase(), BuildSignPhase::Sign);
    assert!(!w.out.exists());
    let work = err.sign_error().unwrap().work_dir().unwrap().to_path_buf();
    assert_eq!(work.parent(), Some(w.out_dir.as_path()));
    assert_eq!(
        fs::read_to_string(work.join(RESULT_MARKER)).unwrap().trim(),
        "failed input_modified"
    );
    assert!(!t.programs().contains(&"sbverify".to_owned()));
}

/// A directory swapped for a symbolic link to an otherwise safe copy during the build is
/// refused at signing: every check requires a canonical path.
#[test]
fn directories_swapped_for_symbolic_links_during_the_build_are_refused() {
    type Swap = fn(&World) -> Box<dyn Fn()>;
    let cases: Vec<(&str, Swap)> = vec![
        ("output directory", |w| {
            let d = w.out_dir.clone();
            Box::new(move || {
                let real = d.with_extension("real");
                fs::rename(&d, &real).unwrap();
                symlink(&real, &d).unwrap();
            })
        }),
        ("staging parent", |w| {
            let d = w.staging_parent.clone();
            Box::new(move || {
                let real = d.with_extension("real");
                fs::rename(&d, &real).unwrap();
                symlink(&real, &d).unwrap();
            })
        }),
    ];
    for (name, swap) in cases {
        let w = World::new();
        let mut t = w.tools(Dracut::Clean, Sign::Normal, Verify::Ok);
        t.during_build = Some(swap(&w));
        let err = w.run(&t).unwrap_err();
        assert_eq!(err.code(), "directory_unsafe", "{name}: {err}");
        assert_eq!(err.phase(), BuildSignPhase::Sign, "{name}");
        assert_eq!(t.programs(), ["dracut --help", "dracut"], "{name}");
        assert!(err.sign_error().unwrap().work_dir().is_none(), "{name}");
        let real_out = if name == "output directory" {
            w.out_dir.with_extension("real")
        } else {
            w.out_dir.clone()
        };
        assert!(names(&real_out).is_empty(), "{name}: something was written");
    }
}
