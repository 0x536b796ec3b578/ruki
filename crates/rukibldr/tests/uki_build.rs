//! dracut capability probe and UKI builds with a fake dracut; no test executes dracut.

mod common;

use std::cell::RefCell;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{
    FIXTURE_BUILD, FIXTURE_KVER, PeBuilder, UKI_MISSING_SBAT, UKI_VALID, fake_kernel, fake_stub,
};
use rukibldr::build::{
    BuildError, StagingLayout, StagingTmpProblem, UkiBuildRequest, build_uki, check_staging_tmp,
    check_staging_tmp_for, dracut_argv, kernel_image_path, preflight, probe_and_build,
};
use rukibldr::cmdline::{KernelCmdline, dracut_cmdline_section};
use rukibldr::dracut::{
    DracutCapabilities, LogfileExpectation, LogfileState, StderrLine, probe, ukify_on_path,
};
use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind, dracut_env};
use rukibldr::sbat::SbatError;
use rukibldr::verify::Problem;
use rukibldr::{BuildId, KernelRelease};

// ---------------------------------------------------------------------------------------------
// Fake dracut
// ---------------------------------------------------------------------------------------------

/// What the fake writes to `--logfile`.
#[derive(Clone, Copy, Debug)]
enum Log {
    Written,
    Empty,
    Absent,
    Directory,
    /// A symbolic link to a non-empty regular file.
    SymlinkToWritten,
    /// A symbolic link to an empty regular file.
    SymlinkToEmpty,
    /// A Unix socket (another non-regular file type).
    Socket,
}

/// What the fake writes to stderr.
#[derive(Clone, Copy, Debug)]
enum ErrOut {
    Nothing,
    /// dracut 108's `dracut[W]: touch <logfile> failed.` for the real `--logfile`.
    TouchWarning,
    /// The same message for another path.
    TouchWarningOtherPath,
    /// The touch warning followed by another warning.
    TouchWarningAndAnother,
    /// The exact touch warning twice.
    TouchWarningTwice,
}

#[derive(Clone, Copy)]
enum Behaviour {
    /// Like dracut 108: write a UKI whose `.cmdline` is dracut's framing of the
    /// `--kernel-cmdline` argument, a logfile and stderr as given, and exit 0.
    Dracut(Log, ErrOut),
    /// Write these bytes to the output path and exit 0.
    Output(&'static [u8]),
    /// Optionally write partial output, write stderr, and end with this status.
    Fail(ExitKind, bool),
    /// Exit 0 without output.
    Silent,
    /// The runner itself fails.
    RunnerError,
    /// Print help text (for `probe`).
    Help(&'static str, ExitKind),
}

/// What the fake does to `TMPDIR` (the staging `tmp/`) while answering `--help`: it simulates
/// the directory changing between the probe and the build.
#[derive(Clone, Copy, Debug)]
enum Tamper {
    /// Replace it with a symbolic link to another 0700 directory.
    Symlink,
    /// chmod 0755.
    Mode0755,
    /// Remove it.
    Remove,
    /// Replace it with a regular file.
    RegularFile,
}

/// Creates `<dir>/tmp` with mode 0700, as `create_staging` does.
fn staging_tmp(dir: &Path) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let tmp = dir.join("tmp");
    fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    tmp
}

struct FakeDracut {
    behaviour: Behaviour,
    tamper: Option<Tamper>,
    /// Answer to `--help` (for `probe_and_build`); `None` falls through to `behaviour`.
    help: Option<(&'static str, ExitKind)>,
    /// `.sbat` contents written by [`Behaviour::Dracut`] instead of the default.
    sbat: Option<Vec<u8>>,
    calls: RefCell<Vec<CommandSpec>>,
}

impl FakeDracut {
    fn new(behaviour: Behaviour) -> Self {
        Self {
            behaviour,
            tamper: None,
            help: None,
            sbat: None,
            calls: RefCell::new(Vec::new()),
        }
    }

    /// Like dracut 108, but the UKI's `.sbat` is exactly `sbat` (provenance tests).
    fn with_sbat(sbat: &[u8]) -> Self {
        Self {
            sbat: Some(sbat.to_vec()),
            ..Self::new(Behaviour::Dracut(Log::Written, ErrOut::TouchWarning))
        }
    }

    fn with_help(behaviour: Behaviour, help: &'static str, status: ExitKind) -> Self {
        Self {
            help: Some((help, status)),
            ..Self::new(behaviour)
        }
    }
}

impl CommandRunner for FakeDracut {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        self.calls.borrow_mut().push(spec.clone());
        if let Behaviour::RunnerError = self.behaviour {
            return Err(ExecError::Spawn {
                program: spec.program.clone(),
                source: std::io::Error::other("injected"),
            });
        }
        // Like the real runner: create the output files exclusively.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&spec.stdout)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&spec.stderr)
            .unwrap();
        let is_help = spec.args == [OsString::from("--help")];
        if let (Some(t), true) = (self.tamper, is_help) {
            let (_, tmp) = spec.env.iter().find(|(k, _)| k == "TMPDIR").unwrap();
            let tmp = PathBuf::from(tmp);
            match t {
                Tamper::Symlink => {
                    let elsewhere = tmp.with_file_name("elsewhere");
                    fs::rename(&tmp, &elsewhere).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, &tmp).unwrap();
                }
                Tamper::Mode0755 => {
                    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
                }
                Tamper::Remove => fs::remove_dir(&tmp).unwrap(),
                Tamper::RegularFile => {
                    fs::remove_dir(&tmp).unwrap();
                    fs::write(&tmp, "").unwrap();
                }
            }
        }
        if let (Some((text, status)), true) = (self.help, is_help) {
            fs::write(&spec.stdout, text).unwrap();
            return Ok(CommandOutcome {
                status,
                elapsed: Duration::from_millis(1),
                timed_out: false,
            });
        }
        let output = PathBuf::from(spec.args.last().unwrap());
        let status = match self.behaviour {
            Behaviour::Dracut(log, err) => {
                let arg = |name: &str| {
                    let i = spec.args.iter().position(|a| a == name).unwrap();
                    spec.args[i + 1].clone()
                };
                let cmdline =
                    KernelCmdline::parse(arg("--kernel-cmdline").to_str().unwrap()).unwrap();
                assert_eq!(cmdline.as_str(), arg("--kernel-cmdline").to_str().unwrap());
                let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
                b.sections
                    .iter_mut()
                    .find(|s| s.is(".cmdline"))
                    .unwrap()
                    .data = dracut_cmdline_section(&cmdline);
                if let Some(sbat) = &self.sbat {
                    b.sections.iter_mut().find(|s| s.is(".sbat")).unwrap().data = sbat.clone();
                }
                fs::write(&output, b.build()).unwrap();
                let logfile = PathBuf::from(arg("--logfile"));
                match log {
                    Log::Written => fs::write(&logfile, "I: Executing: dracut\n").unwrap(),
                    Log::Empty => fs::write(&logfile, "").unwrap(),
                    Log::Absent => {}
                    Log::Directory => fs::create_dir(&logfile).unwrap(),
                    Log::SymlinkToWritten | Log::SymlinkToEmpty => {
                        let target = logfile.with_file_name("elsewhere.log");
                        let text = if matches!(log, Log::SymlinkToWritten) {
                            "I: Executing: dracut\n"
                        } else {
                            ""
                        };
                        fs::write(&target, text).unwrap();
                        std::os::unix::fs::symlink(&target, &logfile).unwrap();
                    }
                    Log::Socket => {
                        std::os::unix::net::UnixListener::bind(&logfile).unwrap();
                    }
                }
                let touch = |p: &Path| format!("dracut[W]: touch {} failed.\n", p.display());
                let text = match err {
                    ErrOut::Nothing => String::new(),
                    ErrOut::TouchWarning => touch(&logfile),
                    ErrOut::TouchWarningOtherPath => touch(Path::new("/var/log/dracut.log")),
                    ErrOut::TouchWarningAndAnother => {
                        touch(&logfile) + "dracut[W]: something else\n"
                    }
                    ErrOut::TouchWarningTwice => touch(&logfile) + &touch(&logfile),
                };
                fs::write(&spec.stderr, text).unwrap();
                ExitKind::Code(0)
            }
            Behaviour::Output(bytes) => {
                fs::write(&output, bytes).unwrap();
                ExitKind::Code(0)
            }
            Behaviour::Fail(status, partial) => {
                if partial {
                    fs::write(&output, b"partial").unwrap();
                }
                fs::write(&spec.stderr, "dracut: something went wrong\n").unwrap();
                status
            }
            Behaviour::Silent => ExitKind::Code(0),
            Behaviour::Help(text, status) => {
                fs::write(&spec.stdout, text).unwrap();
                status
            }
            Behaviour::RunnerError => unreachable!(),
        };
        Ok(CommandOutcome {
            status,
            elapsed: Duration::from_millis(5),
            timed_out: false,
        })
    }
}

const CAPS_108: DracutCapabilities = DracutCapabilities {
    version: None,
    has_no_ukify: false,
};
const CAPS_111: DracutCapabilities = DracutCapabilities {
    version: None,
    has_no_ukify: true,
};

// ---------------------------------------------------------------------------------------------
// probe / ukify gate
// ---------------------------------------------------------------------------------------------

#[test]
fn probe_runs_help_with_the_build_environment() {
    let d = tempfile::tempdir().unwrap();
    let fake = FakeDracut::new(Behaviour::Help(
        "Usage: dracut [OPTION]...\n\nVersion: 111-5.fc45\n\n  --no-ukify            Disables ukify.\n",
        ExitKind::Code(0),
    ));
    let tmp = staging_tmp(d.path());
    let p = probe(&fake, Path::new("/usr/bin/dracut"), d.path(), &tmp).unwrap();
    let caps = &p.capabilities;
    assert!(caps.has_no_ukify);
    assert_eq!(caps.version.as_deref(), Some("111-5.fc45"));
    let calls = fake.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, Path::new("/usr/bin/dracut"));
    assert_eq!(calls[0].args, [OsString::from("--help")]);
    // Exactly PATH, LANG and TMPDIR=<tmp>, and the result reports what was passed.
    assert_eq!(calls[0].env, dracut_env(&tmp));
    assert_eq!(p.env, calls[0].env);
    assert!(calls[0].stdout.starts_with(d.path()) && calls[0].stderr.starts_with(d.path()));
}

#[test]
fn probe_failures() {
    let d = tempfile::tempdir().unwrap();
    let fake = FakeDracut::new(Behaviour::Help("Usage: dracut\n", ExitKind::Code(1)));
    assert!(matches!(
        probe(
            &fake,
            Path::new("/usr/bin/dracut"),
            d.path(),
            &staging_tmp(d.path())
        ),
        Err(BuildError::ProbeFailed {
            status: ExitKind::Code(1),
            ..
        })
    ));
    let e = tempfile::tempdir().unwrap();
    let fake = FakeDracut::new(Behaviour::Help("not help text\n", ExitKind::Code(0)));
    assert!(matches!(
        probe(
            &fake,
            Path::new("/usr/bin/dracut"),
            e.path(),
            &staging_tmp(e.path())
        ),
        Err(BuildError::ProbeFailed { .. })
    ));
}

#[test]
fn ukify_on_path_finds_only_executable_files() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    assert_eq!(ukify_on_path(&[a.path(), b.path()]), None);
    fs::create_dir(a.path().join("ukify")).unwrap(); // a directory named ukify
    let plain = b.path().join("ukify");
    fs::write(&plain, "#!/usr/bin/python3\n").unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(ukify_on_path(&[a.path(), b.path()]), None, "not executable");
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(ukify_on_path(&[a.path(), b.path()]), Some(plain));
}

// ---------------------------------------------------------------------------------------------
// dracut_argv (golden) and build_uki
// ---------------------------------------------------------------------------------------------

struct Inputs {
    _dir: tempfile::TempDir,
    kernel: PathBuf,
    stub: PathBuf,
    staging: PathBuf,
    release: KernelRelease,
    build: BuildId,
    cmdline: KernelCmdline,
}

fn inputs() -> Inputs {
    let dir = tempfile::tempdir().unwrap();
    let kernel = dir.path().join("vmlinuz");
    let stub = dir.path().join("linuxx64.efi.stub");
    fs::write(&kernel, fake_kernel()).unwrap();
    fs::write(&stub, fake_stub()).unwrap();
    let build: BuildId = FIXTURE_BUILD.parse().unwrap();
    let cmdline = KernelCmdline::from_etc_kernel_cmdline("root=UUID=0000 ro rhgb quiet\n")
        .unwrap()
        .with_build(&build, &[])
        .unwrap();
    Inputs {
        staging: dir.path().join("staging"),
        _dir: dir,
        kernel,
        stub,
        release: FIXTURE_KVER.parse().unwrap(),
        build,
        cmdline,
    }
}

fn request(i: &Inputs) -> UkiBuildRequest<'_> {
    UkiBuildRequest {
        release: &i.release,
        kernel_image: &i.kernel,
        stub: &i.stub,
        cmdline: &i.cmdline,
        build: &i.build,
        staging: &i.staging,
        add_modules: &[],
    }
}

#[test]
fn dracut_argv_matches_the_command_validated_on_fedora() {
    // The command validated on Fedora, with fixed paths.
    let release: KernelRelease = "7.3.6-200.fc44.x86_64".parse().unwrap();
    let build: BuildId = FIXTURE_BUILD.parse().unwrap();
    let cmdline = KernelCmdline::from_etc_kernel_cmdline("root=UUID=x ro rhgb quiet")
        .unwrap()
        .with_build(&build, &[])
        .unwrap();
    let kernel = kernel_image_path(&release);
    let staging = PathBuf::from("/var/tmp/ruki-build/RUN");
    let req = UkiBuildRequest {
        release: &release,
        kernel_image: &kernel,
        stub: Path::new(rukibldr::build::STUB),
        cmdline: &cmdline,
        build: &build,
        staging: &staging,
        add_modules: &[],
    };
    let want_108: Vec<OsString> = [
        "--kver",
        "7.3.6-200.fc44.x86_64",
        "--tmpdir",
        "/var/tmp/ruki-build/RUN/tmp",
        "--logfile",
        "/var/tmp/ruki-build/RUN/dracut-file.log",
        "--uefi",
        "--uefi-stub",
        "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
        "--kernel-image",
        "/usr/lib/modules/7.3.6-200.fc44.x86_64/vmlinuz",
        "--kernel-cmdline",
        "root=UUID=x ro rhgb quiet ruki.uki=0123456789abcdef0123456789abcdef",
        "/var/tmp/ruki-build/RUN/uki.efi",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    assert_eq!(dracut_argv(&req, &CAPS_108, None).unwrap(), want_108);
    let mut want_111 = want_108.clone();
    want_111.insert(want_111.len() - 1, "--no-ukify".into());
    assert_eq!(dracut_argv(&req, &CAPS_111, None).unwrap(), want_111);
    // Never --force.
    assert!(!want_111.iter().any(|a| a == "--force" || a == "-f"));
}

#[test]
fn ukify_gate() {
    let i = inputs();
    let ukify = Path::new("/usr/bin/ukify");
    assert!(matches!(
        dracut_argv(&request(&i), &CAPS_108, Some(ukify)),
        Err(BuildError::UkifyWouldRun { .. })
    ));
    // dracut 111 with ukify installed: allowed, because --no-ukify is passed.
    let argv = dracut_argv(&request(&i), &CAPS_111, Some(ukify)).unwrap();
    assert!(argv.iter().any(|a| a == "--no-ukify"));
    // build_uki refuses before creating anything.
    let fake = FakeDracut::new(Behaviour::Output(UKI_VALID));
    let r = build_uki(
        &request(&i),
        &CAPS_108,
        Some(ukify),
        Path::new("/usr/bin/dracut"),
        &fake,
    );
    assert!(matches!(r, Err(BuildError::UkifyWouldRun { .. })));
    assert!(!i.staging.exists());
    assert!(fake.calls.borrow().is_empty());
}

#[test]
fn cmdline_must_carry_exactly_the_build_token() {
    let i = inputs();
    let other: BuildId = "ffffffffffffffffffffffffffffffff".parse().unwrap();
    let mut req = request(&i);
    req.build = &other;
    assert!(matches!(
        dracut_argv(&req, &CAPS_111, None),
        Err(BuildError::CmdlineBuildMismatch(_))
    ));
    let two = KernelCmdline::parse(&format!(
        "ro ruki.uki={FIXTURE_BUILD} ruki.uki={FIXTURE_BUILD}"
    ))
    .unwrap();
    let mut req = request(&i);
    req.cmdline = &two;
    assert!(matches!(
        dracut_argv(&req, &CAPS_111, None),
        Err(BuildError::CmdlineBuildMismatch(_))
    ));
}

/// A Ruki command line of exactly `len` bytes.
fn cmdline_of_len(len: usize) -> Result<KernelCmdline, rukibldr::cmdline::CmdlineError> {
    let build: BuildId = FIXTURE_BUILD.parse().unwrap();
    let fixed = "root=UUID=1 x=".len() + " ruki.uki=".len() + FIXTURE_BUILD.len();
    KernelCmdline::from_etc_kernel_cmdline(&format!("root=UUID=1 x={}", "a".repeat(len - fixed)))?
        .with_build(&build, &[])
}

#[test]
fn build_cmdline_limit_is_2046_bytes_and_checked_before_dracut() {
    use rukibldr::build::MAX_BUILD_CMDLINE_LEN;
    use rukibldr::cmdline::{CmdlineError, MAX_CMDLINE_LEN};
    // Ruki's conservative build limit sits one byte below the composition/kernel text limit.
    assert_eq!(MAX_BUILD_CMDLINE_LEN, 2046);
    assert_eq!(MAX_CMDLINE_LEN, 2047);

    // 2046 bytes: accepted by the build-specific check, built and verified (framing included).
    let i = inputs();
    let c2046 = cmdline_of_len(2046).unwrap();
    assert_eq!(c2046.as_str().len(), 2046);
    let mut req = request(&i);
    req.cmdline = &c2046;
    assert!(dracut_argv(&req, &CAPS_108, None).is_ok());
    let fake = FakeDracut::new(Behaviour::Dracut(Log::Written, ErrOut::TouchWarning));
    let built = build_uki(&req, &CAPS_108, None, Path::new("/usr/bin/dracut"), &fake).unwrap();
    assert!(built.report.is_valid(), "{:?}", built.report.problems);
    assert_eq!(fake.calls.borrow().len(), 1);

    // 2047 bytes: a valid KernelCmdline, but refused before dracut and before any file is created.
    let j = inputs();
    let c2047 = cmdline_of_len(2047).unwrap();
    assert_eq!(c2047.as_str().len(), 2047);
    let mut req = request(&j);
    req.cmdline = &c2047;
    let err = dracut_argv(&req, &CAPS_111, None).unwrap_err();
    assert!(matches!(
        err,
        BuildError::CmdlineTooLongForBuild {
            len: 2047,
            max: 2046
        }
    ));
    assert!(err.to_string().contains("Ruki's limit is 2046"), "{err}");
    let fake = FakeDracut::new(Behaviour::Dracut(Log::Written, ErrOut::Nothing));
    let r = build_uki(&req, &CAPS_108, None, Path::new("/usr/bin/dracut"), &fake);
    assert!(matches!(
        r,
        Err(BuildError::CmdlineTooLongForBuild {
            len: 2047,
            max: 2046
        })
    ));
    assert!(fake.calls.borrow().is_empty(), "dracut was not invoked");
    assert!(!j.staging.exists(), "nothing was created");

    // Larger values cannot even be composed (the existing 2047-byte composition limit).
    for len in [2048_usize, 2049, 4096] {
        assert!(
            matches!(
                cmdline_of_len(len),
                Err(CmdlineError::TooLong { max: 2047, .. })
            ),
            "{len}"
        );
        assert!(matches!(
            KernelCmdline::parse(&"a".repeat(len)),
            Err(CmdlineError::TooLong { .. })
        ));
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn build_success_records_cmdline_and_inspects_output() {
    let i = inputs();
    let fake = FakeDracut::new(Behaviour::Dracut(Log::Written, ErrOut::TouchWarning));
    let dracut = Path::new("/usr/bin/dracut");
    let built = build_uki(&request(&i), &CAPS_108, None, dracut, &fake).unwrap();
    let l = StagingLayout::new(&i.staging);
    assert_eq!(built.layout, l);
    assert!(built.report.is_valid(), "{:?}", built.report.problems);
    assert_eq!(built.report.kernel_release.as_deref(), Some(FIXTURE_KVER));
    assert_eq!(built.report.build_tokens, [FIXTURE_BUILD]);
    // dracut 108's logfile warning, with a non-empty regular logfile: the known false positive.
    assert_eq!(built.logfile, LogfileState::Regular { len: 21 });
    assert_eq!(
        built.stderr.lines,
        [StderrLine::KnownLogfileTouchFalsePositive]
    );
    assert!(!built.stderr.needs_attention());
    // cmdline.txt holds exactly the bytes passed to dracut.
    let recorded = fs::read(&l.cmdline).unwrap();
    assert_eq!(recorded, i.cmdline.as_str().as_bytes());
    let calls = fake.calls.borrow();
    assert_eq!(calls.len(), 1);
    let c = &calls[0];
    assert_eq!(c.program, dracut);
    assert_eq!(c.env, dracut_env(&l.tmp));
    assert_eq!(
        built.env, c.env,
        "the reported environment is the one passed"
    );
    assert_eq!(c.args, built.argv);
    assert_eq!(c.args, dracut_argv(&request(&i), &CAPS_108, None).unwrap());
    let pos = c.args.iter().position(|a| a == "--kernel-cmdline").unwrap();
    assert_eq!(c.args[pos + 1].as_encoded_bytes(), recorded.as_slice());
    assert_eq!(
        (c.stdout.clone(), c.stderr.clone()),
        (l.stdout.clone(), l.stderr.clone())
    );
    // Permissions and confinement.
    assert_eq!(
        fs::metadata(&l.dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&l.tmp).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&l.cmdline).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        entries(&l.dir),
        [
            "cmdline.txt",
            "dracut-file.log",
            "dracut.stderr",
            "dracut.stdout",
            "tmp",
            "uki.efi"
        ]
    );
    assert_eq!(
        entries(i.staging.parent().unwrap()),
        ["linuxx64.efi.stub", "staging", "vmlinuz"],
        "nothing written outside the staging directory"
    );
}

#[test]
fn build_reports_structural_problems_instead_of_hiding_them() {
    let i = inputs();
    let fake = FakeDracut::new(Behaviour::Output(UKI_MISSING_SBAT));
    let built = build_uki(
        &request(&i),
        &CAPS_111,
        None,
        Path::new("/usr/bin/dracut"),
        &fake,
    )
    .unwrap();
    // The fixture's .cmdline is not dracut-framed: that is reported too.
    assert!(matches!(
        built.report.problems.as_slice(),
        [
            Problem::MissingSection { name: ".sbat" },
            Problem::CmdlineFramingMismatch(_)
        ]
    ));

    // Output built for another build id: the mismatch is reported.
    let j = inputs();
    let other: BuildId = "ffffffffffffffffffffffffffffffff".parse().unwrap();
    let cmd = KernelCmdline::from_etc_kernel_cmdline("ro")
        .unwrap()
        .with_build(&other, &[])
        .unwrap();
    let mut req = request(&j);
    req.build = &other;
    req.cmdline = &cmd;
    let fake = FakeDracut::new(Behaviour::Output(UKI_VALID));
    let built = build_uki(&req, &CAPS_111, None, Path::new("/usr/bin/dracut"), &fake).unwrap();
    assert!(matches!(
        built.report.problems.as_slice(),
        [
            Problem::BuildTokenMismatch { .. },
            Problem::CmdlineFramingMismatch(_)
        ]
    ));
}

#[test]
fn build_rejects_an_unframed_cmdline_even_when_the_tokens_match() {
    // UKI_VALID carries the same tokens as this request's command line but without dracut's
    // framing: the structural checks pass, the exact check does not.
    let i = inputs();
    let c = KernelCmdline::parse(&format!(
        "root=UUID=00000000-0000-0000-0000-000000000000 ro rhgb quiet ruki.uki={FIXTURE_BUILD}"
    ))
    .unwrap();
    let mut req = request(&i);
    req.cmdline = &c;
    let fake = FakeDracut::new(Behaviour::Output(UKI_VALID));
    let built = build_uki(&req, &CAPS_111, None, Path::new("/usr/bin/dracut"), &fake).unwrap();
    assert_eq!(built.report.build_tokens, [FIXTURE_BUILD]);
    assert_eq!(built.report.problems.len(), 1);
    assert_eq!(built.report.problems[0].code(), "cmdline_framing_mismatch");
    // No logfile and no stderr from this fake.
    assert_eq!(built.logfile, LogfileState::Missing);
    assert!(built.stderr.lines.is_empty());
}

#[test]
fn build_classifies_only_the_exact_logfile_warning() {
    let cases = [
        (Log::Written, ErrOut::Nothing, 0, false),
        (Log::Written, ErrOut::TouchWarning, 0, false),
        (Log::Written, ErrOut::TouchWarningOtherPath, 1, true),
        (Log::Written, ErrOut::TouchWarningAndAnother, 1, true),
        (Log::Empty, ErrOut::TouchWarning, 1, true),
        (Log::Absent, ErrOut::TouchWarning, 1, true),
        (Log::Directory, ErrOut::TouchWarning, 1, true),
    ];
    for (log, err, unexplained, attention) in cases {
        let i = inputs();
        let fake = FakeDracut::new(Behaviour::Dracut(log, err));
        let built = build_uki(
            &request(&i),
            &CAPS_108,
            None,
            Path::new("/usr/bin/dracut"),
            &fake,
        )
        .unwrap();
        assert!(
            built.report.is_valid(),
            "{log:?} {err:?}: {:?}",
            built.report.problems
        );
        assert_eq!(
            built.stderr.unexplained().count(),
            unexplained,
            "{log:?} {err:?}"
        );
        assert_eq!(built.stderr.needs_attention(), attention, "{log:?} {err:?}");
        // Nothing is dropped: one classified entry per stderr line.
        let raw = fs::read_to_string(StagingLayout::new(&i.staging).stderr).unwrap();
        assert_eq!(
            built.stderr.lines.len(),
            raw.lines().count(),
            "{log:?} {err:?}"
        );
    }
}

#[test]
fn logfile_state_does_not_follow_symlinks() {
    let d = tempfile::tempdir().unwrap();
    let p = |n: &str| d.path().join(n);
    assert_eq!(LogfileState::of(&p("absent")), LogfileState::Missing);
    assert_eq!(LogfileState::of(d.path()), LogfileState::NotRegular);
    fs::write(p("empty"), "").unwrap();
    assert_eq!(LogfileState::of(&p("empty")), LogfileState::Empty);
    fs::write(p("log"), "I: x\n").unwrap();
    assert_eq!(
        LogfileState::of(&p("log")),
        LogfileState::Regular { len: 5 }
    );
    std::os::unix::fs::symlink(p("log"), p("link")).unwrap();
    assert_eq!(LogfileState::of(&p("link")), LogfileState::NotRegular);
}

#[test]
fn dracut_failure_removes_only_its_partial_output() {
    let i = inputs();
    let fake = FakeDracut::new(Behaviour::Fail(ExitKind::Code(2), true));
    let err = build_uki(
        &request(&i),
        &CAPS_108,
        None,
        Path::new("/usr/bin/dracut"),
        &fake,
    )
    .unwrap_err();
    match err {
        BuildError::DracutFailed {
            status,
            stderr_tail,
        } => {
            assert_eq!(status, ExitKind::Code(2));
            assert!(stderr_tail.contains("something went wrong"));
        }
        other => panic!("unexpected {other:?}"),
    }
    let l = StagingLayout::new(&i.staging);
    assert!(!l.output.exists(), "partial uki.efi removed");
    assert_eq!(
        entries(&l.dir),
        ["cmdline.txt", "dracut.stderr", "dracut.stdout", "tmp"],
        "evidence kept"
    );

    let j = inputs();
    let fake = FakeDracut::new(Behaviour::Fail(ExitKind::Signal(9), false));
    assert!(matches!(
        build_uki(
            &request(&j),
            &CAPS_108,
            None,
            Path::new("/usr/bin/dracut"),
            &fake
        ),
        Err(BuildError::DracutFailed {
            status: ExitKind::Signal(9),
            ..
        })
    ));
}

#[test]
fn no_output_invalid_output_and_runner_errors() {
    let i = inputs();
    let fake = FakeDracut::new(Behaviour::Silent);
    assert!(matches!(
        build_uki(
            &request(&i),
            &CAPS_108,
            None,
            Path::new("/usr/bin/dracut"),
            &fake
        ),
        Err(BuildError::NoOutput(_))
    ));
    let j = inputs();
    let fake = FakeDracut::new(Behaviour::Output(b"not a PE image"));
    assert!(matches!(
        build_uki(
            &request(&j),
            &CAPS_108,
            None,
            Path::new("/usr/bin/dracut"),
            &fake
        ),
        Err(BuildError::Inspect(_))
    ));
    assert!(
        StagingLayout::new(&j.staging).output.exists(),
        "invalid output kept as evidence"
    );
    let k = inputs();
    let fake = FakeDracut::new(Behaviour::RunnerError);
    assert!(matches!(
        build_uki(
            &request(&k),
            &CAPS_108,
            None,
            Path::new("/usr/bin/dracut"),
            &fake
        ),
        Err(BuildError::Exec(_))
    ));
}

#[test]
fn preconditions_are_checked_before_anything_is_created() {
    let dracut = Path::new("/usr/bin/dracut");
    // Staging exists: untouched.
    let i = inputs();
    fs::create_dir(&i.staging).unwrap();
    fs::write(i.staging.join("keep"), "x").unwrap();
    let fake = FakeDracut::new(Behaviour::Output(UKI_VALID));
    assert!(matches!(
        build_uki(&request(&i), &CAPS_108, None, dracut, &fake),
        Err(BuildError::StagingExists(_))
    ));
    assert_eq!(entries(&i.staging), ["keep"]);
    // Forbidden and relative staging paths.
    for (path, forbidden) in [
        ("/boot/ruki-test", true),
        ("/boot/efi/EFI/ruki", true),
        ("rel/x", false),
    ] {
        let j = inputs();
        let p = PathBuf::from(path);
        let mut req = request(&j);
        req.staging = &p;
        let r = build_uki(&req, &CAPS_108, None, dracut, &fake);
        if forbidden {
            assert!(matches!(r, Err(BuildError::StagingForbidden(_))), "{path}");
        } else {
            assert!(
                matches!(r, Err(BuildError::StagingNotAbsolute(_))),
                "{path}"
            );
        }
    }
    // Missing kernel image or stub.
    let k = inputs();
    let missing = k.kernel.with_file_name("absent");
    let mut req = request(&k);
    req.kernel_image = &missing;
    assert!(matches!(
        build_uki(&req, &CAPS_108, None, dracut, &fake),
        Err(BuildError::KernelImageMissing(_))
    ));
    let mut req = request(&k);
    req.stub = &missing;
    assert!(matches!(
        build_uki(&req, &CAPS_108, None, dracut, &fake),
        Err(BuildError::StubMissing(_))
    ));
    assert!(!k.staging.exists());
    // Parent of the staging directory missing: not created recursively.
    let deep = k.staging.join("a/b");
    let mut req = request(&k);
    req.staging = &deep;
    assert!(matches!(
        build_uki(&req, &CAPS_108, None, dracut, &fake),
        Err(BuildError::Io { .. })
    ));
    assert!(!k.staging.exists());
    assert!(fake.calls.borrow().is_empty(), "dracut never ran");
}

// ---------------------------------------------------------------------------------------------
// probe_and_build (the pipeline used by `ruki update`)
// ---------------------------------------------------------------------------------------------

const HELP_108_TEXT: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 108-8.fc44\n\n  --uefi   Create an UEFI executable.\n";
const HELP_111_TEXT: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 111-5.fc45\n\n  --no-ukify            Disables ukify.\n";

#[test]
fn probe_and_build_probes_then_builds_once() {
    let i = inputs();
    let no_ukify = tempfile::tempdir().unwrap();
    let fake = FakeDracut::with_help(
        Behaviour::Dracut(Log::Written, ErrOut::TouchWarning),
        HELP_108_TEXT,
        ExitKind::Code(0),
    );
    let dracut = Path::new("/usr/bin/dracut");
    let p = probe_and_build(&request(&i), dracut, &[no_ukify.path()], &fake).unwrap();
    assert_eq!(p.capabilities.version.as_deref(), Some("108-8.fc44"));
    assert!(!p.capabilities.has_no_ukify);
    assert_eq!(p.ukify, None);
    assert!(p.built.report.is_valid(), "{:?}", p.built.report.problems);
    assert_eq!(
        p.built.stderr.lines,
        [StderrLine::KnownLogfileTouchFalsePositive]
    );
    let calls = fake.calls.borrow();
    assert_eq!(calls.len(), 2, "exactly one probe and one build");
    assert_eq!(calls[0].args, [OsString::from("--help")]);
    assert_eq!(
        calls[1].args,
        dracut_argv(&request(&i), &CAPS_108, None).unwrap()
    );
    assert_eq!(calls[1].args, p.built.argv);
    // The probe output lives inside the staging directory.
    let l = StagingLayout::new(&i.staging);
    assert!(
        calls
            .iter()
            .all(|c| c.env == dracut_env(&l.tmp) && c.program == dracut)
    );
    assert_eq!(p.probe_env, calls[0].env);
    assert_eq!(p.built.env, calls[1].env);
    assert_eq!(calls[0].stdout, l.dir.join("dracut-help.stdout"));
    assert_eq!(
        entries(&l.dir),
        [
            "cmdline.txt",
            "dracut-file.log",
            "dracut-help.stderr",
            "dracut-help.stdout",
            "dracut.stderr",
            "dracut.stdout",
            "tmp",
            "uki.efi"
        ]
    );
}

#[test]
fn probe_and_build_preconditions_start_no_process_and_create_nothing() {
    let dracut = Path::new("/usr/bin/dracut");
    let none: [&Path; 0] = [];
    let check = |i: &Inputs, req: UkiBuildRequest<'_>, code: &str| {
        let fake = FakeDracut::with_help(
            Behaviour::Dracut(Log::Written, ErrOut::Nothing),
            HELP_111_TEXT,
            ExitKind::Code(0),
        );
        let existed = req.staging.exists();
        let err = probe_and_build(&req, dracut, &none, &fake).unwrap_err();
        assert_eq!(err.code(), code);
        assert!(err.is_refusal(), "{code}");
        assert!(fake.calls.borrow().is_empty(), "{code}: no process started");
        assert_eq!(req.staging.exists(), existed, "{code}: nothing created");
        let _ = i;
    };
    // Staging exists (also as a dangling symlink).
    let i = inputs();
    fs::create_dir(&i.staging).unwrap();
    check(&i, request(&i), "staging_exists");
    let i = inputs();
    std::os::unix::fs::symlink("/nonexistent/target", &i.staging).unwrap();
    check(&i, request(&i), "staging_exists");
    // Forbidden and relative staging paths.
    let i = inputs();
    let mut r = request(&i);
    r.staging = Path::new("/boot/efi/EFI/ruki/x");
    check(&i, r, "staging_forbidden");
    let mut r = request(&i);
    r.staging = Path::new("relative/x");
    check(&i, r, "staging_not_absolute");
    // Kernel image and stub.
    let mut r = request(&i);
    let absent = i.staging.with_file_name("absent");
    r.kernel_image = &absent;
    check(&i, r, "kernel_image_missing");
    let mut r = request(&i);
    r.stub = &absent;
    check(&i, r, "stub_missing");
    // Command line: wrong token, too long for a build.
    let other: BuildId = "ffffffffffffffffffffffffffffffff".parse().unwrap();
    let mut r = request(&i);
    r.build = &other;
    check(&i, r, "cmdline_build_mismatch");
    let long = cmdline_of_len(2047).unwrap();
    let mut r = request(&i);
    r.cmdline = &long;
    check(&i, r, "cmdline_too_long_for_build");
}

#[test]
fn probe_and_build_ukify_gate_and_probe_failure_stop_before_the_build() {
    let dracut = Path::new("/usr/bin/dracut");
    let bin = tempfile::tempdir().unwrap();
    let ukify = bin.path().join("ukify");
    fs::write(&ukify, "#!/usr/bin/python3\n").unwrap();
    fs::set_permissions(&ukify, fs::Permissions::from_mode(0o755)).unwrap();

    // dracut 108 (no --no-ukify) + ukify reachable: refused after the probe, before the build.
    let i = inputs();
    let fake = FakeDracut::with_help(
        Behaviour::Dracut(Log::Written, ErrOut::Nothing),
        HELP_108_TEXT,
        ExitKind::Code(0),
    );
    let err = probe_and_build(&request(&i), dracut, &[bin.path()], &fake).unwrap_err();
    assert_eq!(err.code(), "ukify_would_run");
    assert!(err.is_refusal());
    assert_eq!(fake.calls.borrow().len(), 1, "only the --help probe ran");
    let l = StagingLayout::new(&i.staging);
    assert!(!l.output.exists() && !l.cmdline.exists());
    assert_eq!(
        entries(&l.dir),
        ["dracut-help.stderr", "dracut-help.stdout", "tmp"],
        "probe output kept as evidence"
    );

    // dracut 111 (--no-ukify) + ukify reachable: allowed, --no-ukify is passed.
    let j = inputs();
    let fake = FakeDracut::with_help(
        Behaviour::Dracut(Log::Written, ErrOut::TouchWarning),
        HELP_111_TEXT,
        ExitKind::Code(0),
    );
    let p = probe_and_build(&request(&j), dracut, &[bin.path()], &fake).unwrap();
    assert_eq!(p.ukify.as_deref(), Some(ukify.as_path()));
    assert!(p.built.argv.iter().any(|a| a == "--no-ukify"));

    // A failing probe: refused, the build never runs.
    let k = inputs();
    let fake = FakeDracut::with_help(
        Behaviour::Dracut(Log::Written, ErrOut::Nothing),
        "Usage: dracut\n",
        ExitKind::Code(1),
    );
    let none: [&Path; 0] = [];
    let err = probe_and_build(&request(&k), dracut, &none, &fake).unwrap_err();
    assert_eq!(err.code(), "dracut_probe_failed");
    assert_eq!(fake.calls.borrow().len(), 1);
}

#[test]
fn probe_and_build_reports_dracut_failure_as_non_refusal() {
    let i = inputs();
    let fake = FakeDracut::with_help(
        Behaviour::Fail(ExitKind::Code(1), true),
        HELP_111_TEXT,
        ExitKind::Code(0),
    );
    let none: [&Path; 0] = [];
    let err =
        probe_and_build(&request(&i), Path::new("/usr/bin/dracut"), &none, &fake).unwrap_err();
    assert_eq!(err.code(), "dracut_failed");
    assert!(!err.is_refusal());
    assert!(
        !StagingLayout::new(&i.staging).output.exists(),
        "partial output removed"
    );
}

// ---------------------------------------------------------------------------------------------
// TMPDIR=<staging>/tmp for every dracut process, checked before each start
// ---------------------------------------------------------------------------------------------

fn tmpdir_of(c: &CommandSpec) -> Option<&OsString> {
    c.env.iter().find(|(k, _)| k == "TMPDIR").map(|(_, v)| v)
}

#[test]
fn dracut_child_env_is_exact_for_probe_and_build() {
    for help in [HELP_108_TEXT, HELP_111_TEXT] {
        let i = inputs();
        let none = tempfile::tempdir().unwrap();
        let fake = FakeDracut::with_help(
            Behaviour::Dracut(Log::Written, ErrOut::Nothing),
            help,
            ExitKind::Code(0),
        );
        probe_and_build(
            &request(&i),
            Path::new("/usr/bin/dracut"),
            &[none.path()],
            &fake,
        )
        .unwrap();
        let tmp = i.staging.join("tmp");
        let want: Vec<(OsString, OsString)> = vec![
            ("PATH".into(), "/usr/sbin:/usr/bin".into()),
            ("LANG".into(), "C".into()),
            ("TMPDIR".into(), tmp.into()),
        ];
        let calls = fake.calls.borrow();
        assert_eq!(calls.len(), 2);
        for c in calls.iter() {
            assert_eq!(c.env, want, "exactly three variables, in this order");
        }
    }
}

#[test]
fn tmpdir_equals_the_tmpdir_argument_byte_for_byte() {
    let i = inputs();
    let none = tempfile::tempdir().unwrap();
    let fake = FakeDracut::with_help(
        Behaviour::Dracut(Log::Written, ErrOut::Nothing),
        HELP_108_TEXT,
        ExitKind::Code(0),
    );
    let p = probe_and_build(
        &request(&i),
        Path::new("/usr/bin/dracut"),
        &[none.path()],
        &fake,
    )
    .unwrap();
    let calls = fake.calls.borrow();
    let build = &calls[1];
    let pos = build.args.iter().position(|a| a == "--tmpdir").unwrap();
    let arg = &build.args[pos + 1];
    for c in calls.iter() {
        assert_eq!(
            tmpdir_of(c).unwrap().as_encoded_bytes(),
            arg.as_encoded_bytes()
        );
    }
    assert!(Path::new(arg).starts_with(&i.staging));
    assert_eq!(Path::new(arg), p.built.layout.tmp);
}

#[test]
fn build_uki_passes_tmpdir_too() {
    let i = inputs();
    let fake = FakeDracut::new(Behaviour::Dracut(Log::Written, ErrOut::Nothing));
    let built = build_uki(
        &request(&i),
        &CAPS_111,
        None,
        Path::new("/usr/bin/dracut"),
        &fake,
    )
    .unwrap();
    assert_eq!(
        fake.calls.borrow()[0].env,
        dracut_env(&i.staging.join("tmp"))
    );
    assert_eq!(built.env, fake.calls.borrow()[0].env);
}

#[test]
fn staging_tmp_changed_after_the_probe_is_refused_before_the_build() {
    let cases = [
        (Tamper::Symlink, StagingTmpProblem::Symlink),
        (
            Tamper::Mode0755,
            StagingTmpProblem::WrongMode { mode: 0o755 },
        ),
        (Tamper::Remove, StagingTmpProblem::Missing),
        (Tamper::RegularFile, StagingTmpProblem::NotDirectory),
    ];
    for (tamper, want) in cases {
        let i = inputs();
        let none = tempfile::tempdir().unwrap();
        let mut fake = FakeDracut::with_help(
            Behaviour::Dracut(Log::Written, ErrOut::Nothing),
            HELP_108_TEXT,
            ExitKind::Code(0),
        );
        fake.tamper = Some(tamper);
        let e = probe_and_build(
            &request(&i),
            Path::new("/usr/bin/dracut"),
            &[none.path()],
            &fake,
        )
        .unwrap_err();
        match &e {
            BuildError::StagingTmpUnsafe { path, problem } => {
                assert_eq!(*problem, want, "{tamper:?}");
                assert_eq!(*path, i.staging.join("tmp"));
            }
            other => panic!("{tamper:?}: {other:?}"),
        }
        assert_eq!(e.code(), "staging_tmp_unsafe");
        assert!(e.is_refusal(), "maps to exit 9 in ruki");
        assert_eq!(
            fake.calls.borrow().len(),
            1,
            "{tamper:?}: dracut build not started"
        );
        // Lifecycle: cmdline.txt was written, nothing of the build exists, nothing was deleted.
        let l = StagingLayout::new(&i.staging);
        assert!(l.cmdline.is_file());
        for f in [&l.stdout, &l.stderr, &l.output, &l.logfile] {
            assert!(
                fs::symlink_metadata(f).is_err(),
                "{tamper:?}: {}",
                f.display()
            );
        }
        assert!(l.dir.join("dracut-help.stdout").is_file());
    }
}

#[test]
fn probe_refuses_an_unsafe_tmpdir_without_starting_dracut() {
    let d = tempfile::tempdir().unwrap();
    let fake = FakeDracut::new(Behaviour::Help(HELP_108_TEXT, ExitKind::Code(0)));
    // Missing.
    let e = probe(
        &fake,
        Path::new("/usr/bin/dracut"),
        d.path(),
        &d.path().join("tmp"),
    )
    .unwrap_err();
    assert!(matches!(
        e,
        BuildError::StagingTmpUnsafe {
            problem: StagingTmpProblem::Missing,
            ..
        }
    ));
    // Group-readable.
    let tmp = staging_tmp(d.path());
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o750)).unwrap();
    let e = probe(&fake, Path::new("/usr/bin/dracut"), d.path(), &tmp).unwrap_err();
    assert!(matches!(
        e,
        BuildError::StagingTmpUnsafe {
            problem: StagingTmpProblem::WrongMode { mode: 0o750 },
            ..
        }
    ));
    assert!(
        fake.calls.borrow().is_empty(),
        "no fallback run without TMPDIR"
    );
    assert!(!d.path().join("dracut-help.stdout").exists());
}

#[test]
fn check_staging_tmp_rules() {
    let d = tempfile::tempdir().unwrap();
    let tmp = staging_tmp(d.path());
    let me = fs::metadata(&tmp).unwrap().uid();
    assert!(check_staging_tmp(&tmp).is_ok(), "own 0700 directory");
    assert!(check_staging_tmp_for(&tmp, me).is_ok());
    let problem = |p: &Path, uid: u32| match check_staging_tmp_for(p, uid) {
        Err(BuildError::StagingTmpUnsafe { problem, .. }) => problem,
        other => panic!("{other:?}"),
    };
    // Wrong owner (checked through the explicit uid: changing the owner would need root).
    assert_eq!(
        problem(&tmp, me.wrapping_add(1)),
        StagingTmpProblem::WrongOwner {
            owner: me,
            expected: me.wrapping_add(1)
        }
    );
    // Permission bits must be exactly 0700, including set-id and sticky bits.
    for mode in [0o755, 0o750, 0o701, 0o710, 0o500, 0o1700, 0o2700] {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            problem(&tmp, me),
            StagingTmpProblem::WrongMode { mode },
            "{mode:o}"
        );
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    // A symbolic link to a perfect directory is still refused (never followed).
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&tmp, &link).unwrap();
    assert_eq!(problem(&link, me), StagingTmpProblem::Symlink);
    let dangling = d.path().join("dangling");
    std::os::unix::fs::symlink(d.path().join("nowhere"), &dangling).unwrap();
    assert_eq!(problem(&dangling, me), StagingTmpProblem::Symlink);
    let file = d.path().join("file");
    fs::write(&file, "").unwrap();
    assert_eq!(problem(&file, me), StagingTmpProblem::NotDirectory);
    assert_eq!(
        problem(&d.path().join("missing"), me),
        StagingTmpProblem::Missing
    );
}

#[test]
fn no_dracut_process_ever_gets_tmp_or_no_tmpdir() {
    // Every call recorded across successful and failing pipelines carries TMPDIR inside its
    // staging directory: never absent, never /tmp, never /var/tmp.
    let behaviours = [
        Behaviour::Dracut(Log::Written, ErrOut::TouchWarning),
        Behaviour::Fail(ExitKind::Code(1), true),
        Behaviour::Silent,
        Behaviour::Output(UKI_MISSING_SBAT),
    ];
    for b in behaviours {
        let i = inputs();
        let none = tempfile::tempdir().unwrap();
        let fake = FakeDracut::with_help(b, HELP_108_TEXT, ExitKind::Code(0));
        let _ = probe_and_build(
            &request(&i),
            Path::new("/usr/bin/dracut"),
            &[none.path()],
            &fake,
        );
        let calls = fake.calls.borrow();
        assert_eq!(calls.len(), 2);
        for c in calls.iter() {
            let t = Path::new(tmpdir_of(c).expect("TMPDIR always present"));
            assert_eq!(t, i.staging.join("tmp"));
            assert_ne!(t, Path::new("/tmp"));
            assert_ne!(t, Path::new("/var/tmp"));
            assert!(c.env.iter().all(|(k, _)| k != "TMP" && k != "TEMP"));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// dracut 111 empty-logfile rule, through the real
// probe → build pipeline with each version's `--help` text. No host dracut is used.
// ---------------------------------------------------------------------------------------------

const HELP_112_TEXT: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 112-1.fc46\n\n  --no-ukify            Disables ukify.\n";
const HELP_NO_VERSION_TEXT: &str =
    "Usage: dracut [OPTION]...\n\n  --no-ukify            Disables ukify.\n";
const HELP_V111_TEXT: &str =
    "Usage: dracut [OPTION]...\n\nVersion: v111\n\n  --no-ukify            Disables ukify.\n";
const HELP_111_JUNK_TEXT: &str =
    "Usage: dracut [OPTION]...\n\nVersion: 111abc\n\n  --no-ukify            Disables ukify.\n";

/// `probe_and_build` with `help` and a fake dracut writing `log` and `err`.
fn probed(help: &'static str, log: Log, err: ErrOut) -> rukibldr::ProbedBuild {
    let i = inputs();
    let none = tempfile::tempdir().unwrap();
    let fake = FakeDracut::with_help(Behaviour::Dracut(log, err), help, ExitKind::Code(0));
    let p = probe_and_build(
        &request(&i),
        Path::new("/usr/bin/dracut"),
        &[none.path()],
        &fake,
    )
    .unwrap();
    // The verdict is computed from the state recorded after dracut exited.
    assert!(p.built.report.is_valid(), "{:?}", p.built.report.problems);
    p
}

#[test]
fn dracut_111_empty_logfile_rule_matrix() {
    use LogfileVerdict::{EmptyKnownDracut111, Unexplained, Written};
    use rukibldr::dracut::LogfileVerdict;
    let e111 = LogfileExpectation::EmptyAllowedWithTouchLine;
    let ne = LogfileExpectation::NonEmpty;
    // (id, help, log, stderr, expectation, verdict, needs attention)
    let cases = [
        (
            "T1 108 written",
            HELP_108_TEXT,
            Log::Written,
            ErrOut::TouchWarning,
            ne,
            Written,
            false,
        ),
        (
            "T1 111 written",
            HELP_111_TEXT,
            Log::Written,
            ErrOut::TouchWarning,
            e111,
            Written,
            false,
        ),
        (
            "T2 111 empty",
            HELP_111_TEXT,
            Log::Empty,
            ErrOut::TouchWarning,
            e111,
            EmptyKnownDracut111,
            false,
        ),
        (
            "T3 108 empty",
            HELP_108_TEXT,
            Log::Empty,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T4 112 empty",
            HELP_112_TEXT,
            Log::Empty,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T4 no version",
            HELP_NO_VERSION_TEXT,
            Log::Empty,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T4 v111",
            HELP_V111_TEXT,
            Log::Empty,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T4 111abc",
            HELP_111_JUNK_TEXT,
            Log::Empty,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T5 111 empty, no stderr",
            HELP_111_TEXT,
            Log::Empty,
            ErrOut::Nothing,
            e111,
            Unexplained,
            true,
        ),
        (
            "T6 111 missing",
            HELP_111_TEXT,
            Log::Absent,
            ErrOut::TouchWarning,
            e111,
            Unexplained,
            true,
        ),
        (
            "T6 108 missing",
            HELP_108_TEXT,
            Log::Absent,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T7 111 directory",
            HELP_111_TEXT,
            Log::Directory,
            ErrOut::TouchWarning,
            e111,
            Unexplained,
            true,
        ),
        (
            "T7 111 symlink to written",
            HELP_111_TEXT,
            Log::SymlinkToWritten,
            ErrOut::TouchWarning,
            e111,
            Unexplained,
            true,
        ),
        (
            "T7 111 symlink to empty",
            HELP_111_TEXT,
            Log::SymlinkToEmpty,
            ErrOut::TouchWarning,
            e111,
            Unexplained,
            true,
        ),
        (
            "T7 108 symlink to written",
            HELP_108_TEXT,
            Log::SymlinkToWritten,
            ErrOut::TouchWarning,
            ne,
            Unexplained,
            true,
        ),
        (
            "T7 111 socket",
            HELP_111_TEXT,
            Log::Socket,
            ErrOut::TouchWarning,
            e111,
            Unexplained,
            true,
        ),
        (
            "T9 111 extra line",
            HELP_111_TEXT,
            Log::Empty,
            ErrOut::TouchWarningAndAnother,
            e111,
            EmptyKnownDracut111,
            true,
        ),
        (
            "T10 111 duplicate",
            HELP_111_TEXT,
            Log::Empty,
            ErrOut::TouchWarningTwice,
            e111,
            EmptyKnownDracut111,
            true,
        ),
        (
            "T11 111 other path",
            HELP_111_TEXT,
            Log::Empty,
            ErrOut::TouchWarningOtherPath,
            e111,
            Unexplained,
            true,
        ),
        (
            "T16 111 written, no stderr",
            HELP_111_TEXT,
            Log::Written,
            ErrOut::Nothing,
            e111,
            Written,
            false,
        ),
    ];
    for (id, help, log, err, expectation, verdict, attention) in cases {
        let b = probed(help, log, err).built;
        assert_eq!(b.logfile_expectation, expectation, "{id}");
        assert_eq!(b.logfile_verdict(), verdict, "{id}");
        assert_eq!(b.dracut_output_needs_attention(), attention, "{id}");
    }
}

#[test]
fn records_the_empty_logfile_and_the_known_line() {
    let b = probed(HELP_111_TEXT, Log::Empty, ErrOut::TouchWarning).built;
    assert_eq!(b.logfile, LogfileState::Empty);
    assert_eq!(b.stderr.lines, [StderrLine::KnownLogfileTouchFalsePositive]);
    // T9: an extra line is still reported even though the logfile is explained.
    let b = probed(HELP_111_TEXT, Log::Empty, ErrOut::TouchWarningAndAnother).built;
    assert_eq!(
        b.stderr.unexplained().collect::<Vec<_>>(),
        ["dracut[W]: something else"]
    );
}

#[test]
fn dracut_failure_or_no_output_is_never_classified() {
    let caps = DracutCapabilities {
        version: Some("111-5.fc45".into()),
        has_no_ukify: true,
    };
    for (id, behaviour, want) in [
        (
            "exit 1",
            Behaviour::Fail(ExitKind::Code(1), true),
            "dracut_failed",
        ),
        (
            "signal 9",
            Behaviour::Fail(ExitKind::Signal(9), false),
            "dracut_failed",
        ),
        ("no output", Behaviour::Silent, "dracut_no_output"),
    ] {
        let i = inputs();
        let fake = FakeDracut::new(behaviour);
        let e = build_uki(
            &request(&i),
            &caps,
            None,
            Path::new("/usr/bin/dracut"),
            &fake,
        )
        .unwrap_err();
        assert_eq!(e.code(), want, "{id}");
        assert!(!e.is_refusal());
    }
}

#[test]
fn invalid_uki_is_reported_even_with_an_explained_empty_logfile() {
    // build_uki with dracut 111 capabilities; the fake writes an invalid UKI and no logfile.
    let caps = DracutCapabilities {
        version: Some("111-5.fc45".into()),
        has_no_ukify: true,
    };
    let i = inputs();
    let fake = FakeDracut::new(Behaviour::Output(UKI_MISSING_SBAT));
    let b = build_uki(
        &request(&i),
        &caps,
        None,
        Path::new("/usr/bin/dracut"),
        &fake,
    )
    .unwrap();
    assert!(!b.report.is_valid());
    assert_eq!(
        b.logfile_expectation,
        LogfileExpectation::EmptyAllowedWithTouchLine
    );
}

// ---------------------------------------------------------------------------------------------
// Strict .sbat of the inputs (preflight) and provenance of the built UKI
// ---------------------------------------------------------------------------------------------

const DEFAULT_LINE: &str =
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n";
const KERNEL_LINE: &str = "kernel.test,1,Ruki,kernel-core,6.99.0,https://example.invalid/\n";
const STUB_LINE: &str = "systemd-stub,1,The systemd Developers,systemd,259,https://systemd.io/\n";

fn cat(parts: &[&str]) -> Vec<u8> {
    parts.concat().into_bytes()
}

/// Inputs whose kernel image carries `sbat,1` and a `kernel.test` record.
fn inputs_with_kernel_record() -> Inputs {
    let i = inputs();
    fs::write(
        &i.kernel,
        common::fake_kernel_with_sbat(&cat(&[DEFAULT_LINE, KERNEL_LINE])),
    )
    .unwrap();
    i
}

/// One build from fresh `i` whose dracut writes `sbat` as the UKI's `.sbat`.
fn build_with(i: &Inputs, sbat: &[u8]) -> rukibldr::BuiltUki {
    let fake = FakeDracut::with_sbat(sbat);
    build_uki(
        &request(i),
        &CAPS_108,
        None,
        Path::new("/usr/bin/dracut"),
        &fake,
    )
    .unwrap()
}

fn codes(r: &rukibldr::UkiReport) -> Vec<&'static str> {
    r.problems.iter().map(Problem::code).collect()
}

#[test]
fn provenance_exact_when_the_uki_holds_default_kernel_and_stub_records_in_order() {
    let i = inputs_with_kernel_record();
    let built = build_with(&i, &cat(&[DEFAULT_LINE, KERNEL_LINE, STUB_LINE]));
    assert!(built.report.is_valid(), "{:?}", built.report.problems);
    let names: Vec<&str> = built
        .report
        .sbat
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.component_name.as_str())
        .collect();
    assert_eq!(names, ["sbat", "kernel.test", "systemd-stub"]);
    assert_eq!(built.input_sbat.kernel.len(), 2);
    assert_eq!(built.input_sbat.stub.len(), 2);
    // The default inputs: a kernel image without .sbat contributes nothing.
    let i = inputs();
    let built = build_with(&i, common::TEST_STUB_SBAT);
    assert!(built.report.is_valid(), "{:?}", built.report.problems);
    assert!(built.input_sbat.kernel.is_empty());
}

#[test]
fn provenance_mismatch_fails_closed() {
    let mismatch = |sbat: Vec<u8>, record: usize| {
        let built = build_with(&inputs_with_kernel_record(), &sbat);
        assert!(!built.report.is_valid());
        assert_eq!(codes(&built.report), ["sbat_provenance_mismatch"]);
        match &built.report.problems[0] {
            Problem::SbatProvenanceMismatch { record: r, .. } => assert_eq!(*r, record),
            other => panic!("{other:?}"),
        }
    };
    // Reordered: stub before kernel.
    mismatch(cat(&[DEFAULT_LINE, STUB_LINE, KERNEL_LINE]), 2);
    // An extra record dracut would not have written.
    mismatch(
        cat(&[
            DEFAULT_LINE,
            KERNEL_LINE,
            STUB_LINE,
            "extra.vendor,1,X,x,1,https://example.invalid/\n",
        ]),
        4,
    );
    // The kernel's record is missing.
    mismatch(cat(&[DEFAULT_LINE, STUB_LINE]), 2);
    // A changed generation.
    mismatch(
        cat(&[
            DEFAULT_LINE,
            "kernel.test,2,Ruki,kernel-core,6.99.0,https://example.invalid/\n",
            STUB_LINE,
        ]),
        2,
    );
}

#[test]
fn malformed_output_sbat_is_invalid_and_not_compared() {
    // The dracut 108 merge defect: the kernel's NUL padding between its records and the stub's.
    let mut f44 = cat(&[DEFAULT_LINE, KERNEL_LINE]);
    f44.extend(std::iter::repeat_n(0_u8, 64));
    f44.extend(STUB_LINE.as_bytes());
    let built = build_with(&inputs_with_kernel_record(), &f44);
    assert_eq!(codes(&built.report), ["sbat_invalid"]);
    assert!(matches!(
        built.report.problems[0],
        Problem::SbatInvalid(SbatError::DataAfterNul { .. })
    ));
    assert_eq!(built.report.sbat, None);
    // Five fields in a record.
    let built = build_with(
        &inputs_with_kernel_record(),
        &cat(&[DEFAULT_LINE, "systemd-stub,1,a,b,c\n"]),
    );
    assert!(matches!(
        built.report.problems.as_slice(),
        [Problem::SbatInvalid(SbatError::FieldCount { found: 5, .. })]
    ));
}

#[test]
fn malformed_input_sbat_is_refused_before_anything_is_created_or_started() {
    let check = |setup: &dyn Fn(&Inputs), input: &str, kind: &str| {
        let i = inputs();
        setup(&i);
        let fake = FakeDracut::new(Behaviour::Dracut(Log::Written, ErrOut::TouchWarning));
        let e =
            probe_and_build(&request(&i), Path::new("/usr/bin/dracut"), &[], &fake).unwrap_err();
        assert_eq!(e.code(), "input_sbat_invalid", "{e}");
        assert!(e.is_refusal());
        match &e {
            BuildError::InputSbatInvalid {
                input: which,
                problem,
                ..
            } => {
                assert_eq!(*which, input);
                assert_eq!(problem.kind(), kind, "{problem}");
            }
            other => panic!("{other:?}"),
        }
        assert!(fake.calls.borrow().is_empty(), "no process may start");
        assert!(!i.staging.exists(), "nothing may be created");
        // The same refusal from preflight alone.
        assert_eq!(
            preflight(&request(&i)).unwrap_err().code(),
            "input_sbat_invalid"
        );
    };
    // The kernel's own .sbat with a NUL run inside the records.
    let mut bad = cat(&[DEFAULT_LINE]);
    bad.push(0);
    bad.extend(KERNEL_LINE.as_bytes());
    check(
        &|i: &Inputs| fs::write(&i.kernel, common::fake_kernel_with_sbat(&bad)).unwrap(),
        "kernel image",
        "data_after_nul",
    );
    // Not a PE image at all.
    check(
        &|i: &Inputs| fs::write(&i.kernel, b"kernel").unwrap(),
        "kernel image",
        "not_pe",
    );
    check(
        &|i: &Inputs| fs::write(&i.stub, b"stub").unwrap(),
        "stub",
        "not_pe",
    );
    // A stub without .sbat, or without its systemd-stub record.
    check(
        &|i: &Inputs| fs::write(&i.stub, common::fake_kernel()).unwrap(),
        "stub",
        "missing",
    );
    check(
        &|i: &Inputs| {
            fs::write(
                &i.stub,
                common::fake_kernel_with_sbat(DEFAULT_LINE.as_bytes()),
            )
            .unwrap();
        },
        "stub",
        "missing_stub_record",
    );
    // Two .sbat sections in the stub.
    check(
        &|i: &Inputs| {
            let mut b = PeBuilder::new();
            b.sections = vec![
                common::Sec::new(".sbat", common::TEST_STUB_SBAT),
                common::Sec::new(".sbat", common::TEST_STUB_SBAT),
            ];
            fs::write(&i.stub, b.build()).unwrap();
        },
        "stub",
        "duplicate_section",
    );
}
