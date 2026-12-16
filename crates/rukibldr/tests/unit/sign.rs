//! `sign` and `verify_signature` with scripted fake sbsigntools. Only this in-crate module can
//! select the test ownership policy; public callers always get root (`tests/uki_sign.rs`).

pub(crate) use crate::testing as common;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind, build_env};
use crate::sign::{
    CERTIFICATE_SNAPSHOT, FailureClass, KeyRef, LeafCertificate, Policy, RESULT_MARKER, SBSIGN,
    SBSIGN_EXPECTED_STDERR, SBVERIFY, SBVERIFY_FAILED_STDOUT, SBVERIFY_OK_STDOUT, SOURCE_SNAPSHOT,
    SignError, SignErrorKind, SignRequest, SignatureOk, SignedUki, TOOL_TIMEOUT, UNVERIFIED_OUTPUT,
    VerifyRequest, open_source, sign_with, snapshot_source, verify_with,
};
use crate::{BuildId, Expectations, KernelRelease, Sha256Digest, UkiImage};
use common::{FIXTURE_BUILD, FIXTURE_KVER, PeBuilder};

/// The test user's uid (the owner of everything a test creates).
pub(crate) fn my_uid() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

/// `sign` under the test ownership policy (the test user instead of root).
fn sign(req: &SignRequest<'_>, runner: &dyn CommandRunner) -> Result<SignedUki, SignError> {
    sign_with(req, runner, Policy::test_owner(my_uid()))
}

/// `verify_signature` under the test ownership policy.
fn verify_signature(
    req: &VerifyRequest<'_>,
    runner: &dyn CommandRunner,
) -> Result<SignatureOk, SignError> {
    verify_with(req, runner, Policy::test_owner(my_uid()))
}

const MARKER: &str = "KEY-MATERIAL-MARKER-7f3a";
pub(crate) const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nS0VZLU1BVEVSSUFMLU1BUktFUi03ZjNh\nKEY-MATERIAL-MARKER-7f3a\n-----END PRIVATE KEY-----\n";
pub(crate) const CERT_PEM: &str =
    "-----BEGIN CERTIFICATE-----\nQ0VSVElGSUNBVEU=\n-----END CERTIFICATE-----\n";

/// What the fake `sbsign` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sign {
    /// Writes a correctly signed output, the exact stderr, exit 0.
    Normal,
    ExtraStderr,
    StdoutNoise,
    EmptyStderr,
    HugeStderr,
    Exit(i32),
    Signal(i32),
    TimedOut,
    NotFound,
    StartError,
    NoOutput,
    OutputSymlink,
    OutputDirectory,
    OutputHardlinked,
    OutputGroupWritable,
    /// Creates the output as `sbsign` does, with mode 0666 minus this umask (observed with sbsigntools 0.9.5).
    OutputUnderUmask(u32),
    /// Creates the output with a setuid bit (never done by `sbsign`; defence in depth).
    OutputSetuid,
    TwoEntries,
    TableAfterGap,
    BadRevision,
    NonZeroPadding,
    ModifySectionByte,
    ModifyInputDuringRun,
    /// Replaces the certificate at its original path (the tools use the snapshot: no effect).
    ChangeCertDuringRun,
    /// Tampers with the certificate snapshot the tools were given.
    ChangeCertSnapshotDuringRun,
    /// Replaces the key file with another file under the same name.
    ReplaceKeyDuringRun,
    NotPe,
}

/// What the fake `sbverify` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verify {
    Ok,
    Rejected,
    Exit0WithStderr,
    Exit0WrongStdout,
    Exit1WrongStdout,
    Exit2,
    Signal,
    TimedOut,
    NotFound,
    /// Succeeds, but creates the signing destination first (publication race).
    OkAndCreateDestination,
    /// Succeeds, but modifies the image it was given.
    OkAndModifyImage,
}

pub(crate) struct Fake {
    sign: Sign,
    verify: Verify,
    /// A program the fake reports as not installed (`program_exists`).
    pub(crate) missing: Option<&'static str>,
    /// The signing destination (for the race behaviour).
    pub(crate) destination: Option<PathBuf>,
    pub(crate) cert: Option<PathBuf>,
    pub(crate) calls: RefCell<Vec<CommandSpec>>,
}

impl Fake {
    pub(crate) fn new(sign: Sign, verify: Verify) -> Self {
        Self {
            sign,
            verify,
            missing: None,
            destination: None,
            cert: None,
            calls: RefCell::new(Vec::new()),
        }
    }
}

fn arg(spec: &CommandSpec, name: &str) -> PathBuf {
    let i = spec.args.iter().position(|a| a == name).unwrap();
    PathBuf::from(&spec.args[i + 1])
}

/// What a correct `sbsign` does to a canonical unsigned image: change `CheckSum`, point the
/// certificate-table directory entry at the old end of file, append one 8-aligned entry.
pub(crate) fn signed_bytes(input: &[u8], entries: usize) -> Vec<u8> {
    let img = UkiImage::parse(input.to_vec()).unwrap();
    let h = img.headers();
    let mut out = input.to_vec();
    out[h.checksum_offset..h.checksum_offset + 4].copy_from_slice(&0xdead_beef_u32.to_le_bytes());
    let mut table = Vec::new();
    for _ in 0..entries {
        // dwLength 21 (8 header + 13 bytes of "PKCS#7"), padded to 24.
        table.extend_from_slice(&21_u32.to_le_bytes());
        table.extend_from_slice(&0x0200_u16.to_le_bytes());
        table.extend_from_slice(&0x0002_u16.to_le_bytes());
        table.extend_from_slice(&[0x30; 13]);
        table.extend_from_slice(&[0; 3]);
    }
    let s = h.security_entry_offset.unwrap();
    out[s..s + 4].copy_from_slice(&(input.len() as u32).to_le_bytes());
    out[s + 4..s + 8].copy_from_slice(&(table.len() as u32).to_le_bytes());
    out.extend_from_slice(&table);
    out
}

fn done(code: i32) -> Result<CommandOutcome, ExecError> {
    Ok(CommandOutcome {
        status: ExitKind::Code(code),
        elapsed: Duration::from_millis(3),
        timed_out: false,
    })
}

impl CommandRunner for Fake {
    fn program_exists(&self, program: &Path) -> bool {
        self.missing.is_none_or(|m| program != Path::new(m))
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        self.calls.borrow_mut().push(spec.clone());
        let not_found = || {
            Err(ExecError::Spawn {
                program: spec.program.clone(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            })
        };
        if spec.program == Path::new(SBSIGN) {
            let (out, input) = (
                arg(spec, "--output"),
                PathBuf::from(spec.args.last().unwrap()),
            );
            match self.sign {
                Sign::NotFound => return not_found(),
                Sign::StartError => {
                    return Err(ExecError::Spawn {
                        program: spec.program.clone(),
                        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                    });
                }
                _ => {}
            }
            let stderr: Vec<u8> = match self.sign {
                Sign::ExtraStderr => {
                    [SBSIGN_EXPECTED_STDERR, b"warning: gap in section table:\n"].concat()
                }
                Sign::EmptyStderr => Vec::new(),
                Sign::HugeStderr => vec![b'x'; 70 * 1024],
                _ => SBSIGN_EXPECTED_STDERR.to_vec(),
            };
            fs::write(&spec.stderr, stderr).unwrap();
            let stdout: &[u8] = if self.sign == Sign::StdoutNoise {
                b"x\n"
            } else {
                b""
            };
            fs::write(&spec.stdout, stdout).unwrap();
            let bytes = fs::read(&input).unwrap();
            // sbsign creates its output 0644 under root's umask 022; pin the mode so the test
            // does not depend on the test user's umask.
            let write = |b: &[u8]| {
                fs::write(&out, b).unwrap();
                fs::set_permissions(&out, fs::Permissions::from_mode(0o644)).unwrap();
            };
            match self.sign {
                Sign::NoOutput => {}
                Sign::OutputSymlink => symlink(&input, &out).unwrap(),
                Sign::OutputDirectory => fs::create_dir(&out).unwrap(),
                Sign::OutputHardlinked => {
                    write(&signed_bytes(&bytes, 1));
                    fs::hard_link(&out, out.with_extension("extra")).unwrap();
                }
                Sign::OutputGroupWritable => {
                    write(&signed_bytes(&bytes, 1));
                    fs::set_permissions(&out, fs::Permissions::from_mode(0o664)).unwrap();
                }
                Sign::OutputUnderUmask(umask) => {
                    write(&signed_bytes(&bytes, 1));
                    fs::set_permissions(&out, fs::Permissions::from_mode(0o666 & !umask)).unwrap();
                }
                Sign::OutputSetuid => {
                    write(&signed_bytes(&bytes, 1));
                    fs::set_permissions(&out, fs::Permissions::from_mode(0o4644)).unwrap();
                }
                Sign::TwoEntries => write(&signed_bytes(&bytes, 2)),
                Sign::TableAfterGap => {
                    let mut b = signed_bytes(&bytes, 1);
                    let n = bytes.len();
                    b.splice(n..n, [0_u8; 8]);
                    let s = UkiImage::parse(bytes.clone())
                        .unwrap()
                        .headers()
                        .security_entry_offset
                        .unwrap();
                    b[s..s + 4].copy_from_slice(&((n + 8) as u32).to_le_bytes());
                    write(&b);
                }
                Sign::BadRevision => {
                    let mut b = signed_bytes(&bytes, 1);
                    let n = bytes.len();
                    b[n + 4] = 0x01;
                    write(&b);
                }
                Sign::NonZeroPadding => {
                    let mut b = signed_bytes(&bytes, 1);
                    *b.last_mut().unwrap() = 1;
                    write(&b);
                }
                Sign::ModifySectionByte => {
                    let mut b = signed_bytes(&bytes, 1);
                    let img = UkiImage::parse(bytes.clone()).unwrap();
                    let osrel = img.sections_named(".osrel").next().unwrap().file_offset as usize;
                    b[osrel + 3] ^= 0x20;
                    write(&b);
                }
                Sign::ModifyInputDuringRun => {
                    write(&signed_bytes(&bytes, 1));
                    let mut changed = bytes.clone();
                    changed.push(0);
                    fs::write(&input, changed).unwrap();
                }
                Sign::ChangeCertDuringRun => {
                    write(&signed_bytes(&bytes, 1));
                    fs::write(self.cert.as_ref().unwrap(), "changed").unwrap();
                }
                Sign::ChangeCertSnapshotDuringRun => {
                    write(&signed_bytes(&bytes, 1));
                    fs::write(arg(spec, "--cert"), "changed").unwrap();
                }
                Sign::ReplaceKeyDuringRun => {
                    write(&signed_bytes(&bytes, 1));
                    let key = arg(spec, "--key");
                    let other = key.with_extension("other");
                    fs::write(&other, KEY_PEM).unwrap();
                    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
                    fs::rename(&other, &key).unwrap();
                }
                Sign::NotPe => write(b"not a PE image"),
                _ => write(&signed_bytes(&bytes, 1)),
            }
            return match self.sign {
                Sign::Exit(c) => done(c),
                Sign::Signal(s) => Ok(CommandOutcome {
                    status: ExitKind::Signal(s),
                    elapsed: Duration::from_millis(3),
                    timed_out: false,
                }),
                Sign::TimedOut => Ok(CommandOutcome {
                    status: ExitKind::Signal(9),
                    elapsed: TOOL_TIMEOUT,
                    timed_out: true,
                }),
                _ => done(0),
            };
        }
        assert_eq!(spec.program, Path::new(SBVERIFY), "unexpected program");
        let image = PathBuf::from(spec.args.last().unwrap());
        let (stdout, stderr, result): (&[u8], &[u8], Result<CommandOutcome, ExecError>) =
            match self.verify {
                Verify::Ok | Verify::OkAndCreateDestination | Verify::OkAndModifyImage => {
                    (SBVERIFY_OK_STDOUT, b"", done(0))
                }
                Verify::Rejected => (SBVERIFY_FAILED_STDOUT, b"Image fails hash check\n", done(1)),
                Verify::Exit0WithStderr => (SBVERIFY_OK_STDOUT, b"warning\n", done(0)),
                Verify::Exit0WrongStdout => (b"OK\n", b"", done(0)),
                Verify::Exit1WrongStdout => (b"", b"Can't open image\n", done(1)),
                Verify::Exit2 => (b"", b"", done(2)),
                Verify::Signal => (
                    b"",
                    b"",
                    Ok(CommandOutcome {
                        status: ExitKind::Signal(11),
                        elapsed: Duration::from_millis(3),
                        timed_out: false,
                    }),
                ),
                Verify::TimedOut => (
                    b"",
                    b"",
                    Ok(CommandOutcome {
                        status: ExitKind::Signal(9),
                        elapsed: TOOL_TIMEOUT,
                        timed_out: true,
                    }),
                ),
                Verify::NotFound => return not_found(),
            };
        fs::write(&spec.stdout, stdout).unwrap();
        fs::write(&spec.stderr, stderr).unwrap();
        match self.verify {
            Verify::OkAndCreateDestination => {
                fs::write(self.destination.as_ref().unwrap(), "foreign").unwrap();
            }
            Verify::OkAndModifyImage => {
                let mut b = fs::read(&image).unwrap();
                b.push(0);
                fs::write(&image, b).unwrap();
            }
            _ => {}
        }
        result
    }
}

struct Env {
    dir: tempfile::TempDir,
    staging: PathBuf,
    input: PathBuf,
    output: PathBuf,
    key: KeyRef,
    key_path: PathBuf,
    cert: LeafCertificate,
    release: KernelRelease,
    build: BuildId,
    uid: u32,
}

impl Env {
    fn new() -> Self {
        Self::with_input(&PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build())
    }

    fn with_input(bytes: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let staging = root.join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let input = staging.join("uki.efi");
        fs::write(&input, bytes).unwrap();
        let keys = root.join("keys");
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = keys.join("signing.key");
        fs::write(&key_path, KEY_PEM).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        // The certificate has its own directory, so key- and certificate-directory rules can be
        // tested separately.
        let certs = root.join("certs");
        fs::create_dir(&certs).unwrap();
        fs::set_permissions(&certs, fs::Permissions::from_mode(0o700)).unwrap();
        let cert_path = certs.join("signing.crt");
        fs::write(&cert_path, CERT_PEM).unwrap();
        fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644)).unwrap();
        let uid = fs::metadata(&staging).unwrap().uid();
        Self {
            output: staging.join("uki.signed.efi"),
            key: KeyRef::File(key_path.clone()),
            key_path,
            cert: LeafCertificate::new(cert_path, Sha256Digest::of_bytes(CERT_PEM.as_bytes())),
            release: FIXTURE_KVER.parse().unwrap(),
            build: FIXTURE_BUILD.parse().unwrap(),
            dir,
            staging,
            input,
            uid,
        }
    }

    fn request(&self) -> SignRequest<'_> {
        SignRequest {
            unsigned: &self.input,
            signed_out: &self.output,
            key: &self.key,
            certificate: &self.cert,
            expectations: Expectations::new(&self.release, &self.build),
        }
    }

    fn sign_with(&self, fake: &Fake) -> Result<SignedUki, SignError> {
        sign(&self.request(), fake)
    }

    fn run(&self, s: Sign, v: Verify) -> (Result<SignedUki, SignError>, Fake) {
        let mut fake = Fake::new(s, v);
        fake.destination = Some(self.output.clone());
        fake.cert = Some(self.cert.path().to_path_buf());
        (self.sign_with(&fake), fake)
    }

    fn code(&self, s: Sign, v: Verify) -> &'static str {
        let (r, _) = self.run(s, v);
        r.err().map_or("ok", |e| e.code())
    }

    fn entries(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.staging)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn sign_success_runs_both_tools_exactly_and_publishes_without_replacing() {
    let e = Env::new();
    let input_bytes = fs::read(&e.input).unwrap();
    let (r, fake) = e.run(Sign::Normal, Verify::Ok);
    let s = r.unwrap();

    // Exact commands.
    let calls = fake.calls.borrow();
    assert_eq!(calls.len(), 2);
    let work = s.work_dir.clone();
    assert_eq!(work.parent(), Some(e.staging.as_path()));
    let name = work.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("sign.") && name.len() == 5 + 32, "{name}");
    let work_out = work.join(UNVERIFIED_OUTPUT);
    let cert_snapshot = work.join(CERTIFICATE_SNAPSHOT);
    let expected_sign: Vec<OsString> = [
        "--key".into(),
        e.key_path.clone().into_os_string(),
        "--cert".into(),
        cert_snapshot.clone().into_os_string(),
        "--output".into(),
        work_out.clone().into_os_string(),
        e.input.clone().into_os_string(),
    ]
    .to_vec();
    assert_eq!(calls[0].program, Path::new("/usr/bin/sbsign"));
    assert_eq!(calls[0].args, expected_sign);
    assert_eq!(calls[0].env, build_env());
    assert_eq!(calls[0].timeout, Some(Duration::from_secs(120)));
    assert_eq!(calls[0].stdout, work.join("sbsign.stdout"));
    assert_eq!(calls[0].stderr, work.join("sbsign.stderr"));
    assert_eq!(calls[1].program, Path::new("/usr/bin/sbverify"));
    assert_eq!(
        calls[1].args,
        [
            OsString::from("--cert"),
            cert_snapshot.clone().into_os_string(),
            work_out.clone().into_os_string()
        ]
    );
    assert_eq!(calls[1].env, build_env());
    // The certificate snapshot is the pinned bytes, private to the work directory.
    assert_eq!(fs::read(&cert_snapshot).unwrap(), CERT_PEM.as_bytes());
    assert_eq!(fs::metadata(&cert_snapshot).unwrap().mode() & 0o777, 0o600);
    assert_eq!(calls[1].timeout, Some(TOOL_TIMEOUT));
    assert_eq!(calls[1].stdout, work.join("sbverify.stdout"));

    // The published file: the signed bytes, one link, same inode the checks examined.
    let published = fs::read(&e.output).unwrap();
    assert_eq!(published, signed_bytes(&input_bytes, 1));
    assert_eq!(s.path, e.output);
    assert_eq!(s.sha256, Sha256Digest::of_bytes(&published));
    assert_eq!(s.size, published.len() as u64);
    assert_eq!(s.input_sha256, Sha256Digest::of_bytes(&input_bytes));
    assert_eq!(s.certificate_sha256, *e.cert.sha256());
    assert!(s.work_link_removed);
    assert_eq!(s.durability, crate::sign::Durability::Confirmed);
    assert_eq!(fs::metadata(&e.output).unwrap().nlink(), 1);
    assert_eq!(s.mode & 0o022, 0);
    assert_eq!(s.verification.table.file_offset as usize, input_bytes.len());
    assert_eq!(s.verification.table.size, 24);
    assert_eq!(s.verification.entry.length, 21);
    assert_eq!(s.sbsign.status, ExitKind::Code(0));
    assert_eq!(s.verification.sbverify.status, ExitKind::Code(0));

    // The verification names the private file that was then published (same inode).
    assert_eq!(s.verification.snapshot, work_out);
    assert_eq!(s.verification.snapshot_sha256, s.sha256);
    assert_eq!(s.verification.certificate_snapshot, cert_snapshot);
    // The input is untouched; the work directory keeps the evidence, no unverified output, and
    // a RESULT marker naming the published file.
    assert_eq!(fs::read(&e.input).unwrap(), input_bytes);
    let mut kept: Vec<String> = fs::read_dir(&work)
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    kept.sort();
    assert_eq!(
        kept,
        [
            "RESULT",
            "certificate.pem",
            "sbsign.stderr",
            "sbsign.stdout",
            "sbverify.stderr",
            "sbverify.stdout"
        ]
    );
    let marker = fs::read_to_string(work.join(RESULT_MARKER)).unwrap();
    assert_eq!(
        marker,
        format!(
            "published {} sha256 {} durability confirmed\n",
            e.output.display(),
            s.sha256
        )
    );
    assert_eq!(fs::metadata(&work).unwrap().mode() & 0o777, 0o700);

    // A second signing to the same output is refused before anything runs.
    let fake2 = Fake::new(Sign::Normal, Verify::Ok);
    let err = e.sign_with(&fake2).unwrap_err();
    assert_eq!(err.code(), "output_exists");
    assert!(fake2.calls.borrow().is_empty());
    assert_eq!(fs::read(&e.output).unwrap(), published);
}

#[test]
fn signed_output_verifies_with_verify_signature() {
    let e = Env::new();
    let (r, _) = e.run(Sign::Normal, Verify::Ok);
    let _signed = r.unwrap();
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let ok = verify_signature(
        &VerifyRequest {
            image: &e.output,
            certificate: &e.cert,
            work_parent: &e.staging,
        },
        &fake,
    )
    .unwrap();
    assert_eq!(ok.entry.length, 21);
    assert!(
        ok.work_dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("verify.")
    );
    // sbverify saw only the private snapshots, never the source path or the original
    // certificate path; the result names the snapshot and its source separately.
    assert_eq!(ok.source, e.output);
    assert_eq!(ok.snapshot, ok.work_dir.join(SOURCE_SNAPSHOT));
    assert_eq!(
        fs::read(&ok.snapshot).unwrap(),
        fs::read(&e.output).unwrap()
    );
    assert_eq!(fs::metadata(&ok.snapshot).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::read_to_string(ok.work_dir.join(RESULT_MARKER)).unwrap(),
        "verified\n"
    );
    let calls = fake.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        [
            OsString::from("--cert"),
            ok.certificate_snapshot.clone().into_os_string(),
            ok.snapshot.clone().into_os_string()
        ]
    );
}

fn refused(e: &Env, expect: &str) {
    let before = e.entries();
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let err = e.sign_with(&fake).unwrap_err();
    assert_eq!(err.code(), expect, "{err}");
    assert_eq!(err.class(), FailureClass::Refused, "{expect}");
    assert!(
        fake.calls.borrow().is_empty(),
        "{expect}: a tool was started"
    );
    assert!(err.work_dir().is_none());
    assert_eq!(e.entries(), before, "{expect}: something was created");
}

#[test]
fn input_refusals() {
    // Already signed.
    refused(
        &Env::with_input(
            &PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
                .signed(1)
                .build(),
        ),
        "input_already_signed",
    );
    // Trailing data (8 bytes keeps the size 8-aligned) and an unaligned size.
    for extra in [8_usize, 1] {
        let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
        b.extend(std::iter::repeat_n(0_u8, extra));
        refused(&Env::with_input(&b), "input_layout_unsupported");
    }
    // Not a PE image; a structurally invalid UKI (wrong build id); a symbolic link.
    refused(&Env::with_input(b"garbage"), "input_invalid");
    refused(
        &Env::with_input(&PeBuilder::uki(FIXTURE_KVER, &"1".repeat(32)).build()),
        "input_invalid",
    );
    let e = Env::new();
    let real = e.staging.join("real.efi");
    fs::rename(&e.input, &real).unwrap();
    symlink(&real, &e.input).unwrap();
    refused(&e, "input_invalid");
}

#[test]
fn output_and_directory_refusals() {
    let e = Env::new();
    fs::write(&e.output, "x").unwrap();
    refused(&e, "output_exists");
    let e = Env::new();
    symlink("/nonexistent/target", &e.output).unwrap();
    refused(&e, "output_exists");

    // Output in another directory.
    let e = Env::new();
    let other = e.dir.path().canonicalize().unwrap().join("other.efi");
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let req = SignRequest {
        signed_out: &other,
        ..e.request()
    };
    assert_eq!(sign(&req, &fake).unwrap_err().code(), "invalid_path");
    // Relative and non-normalised paths.
    for bad in ["relative.efi", "/a/../b.efi"] {
        let p = PathBuf::from(bad);
        let req = SignRequest {
            signed_out: &p,
            ..e.request()
        };
        assert_eq!(sign(&req, &fake).unwrap_err().code(), "invalid_path");
    }
    assert!(fake.calls.borrow().is_empty());

    // Group-writable staging directory; a different trusted uid (ownership rule).
    let e = Env::new();
    chmod(&e.staging, 0o770);
    refused(&e, "directory_unsafe");
    // Everything owned by the test user, but the policy owner is another uid: refused.
    let e = Env::new();
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let other = Policy::test_owner(e.uid.wrapping_add(1));
    assert_eq!(
        sign_with(&e.request(), &fake, other).unwrap_err().code(),
        "directory_unsafe"
    );
    assert!(fake.calls.borrow().is_empty());
}

#[test]
fn certificate_refusals() {
    let e = Env::new();
    fs::write(e.cert.path(), CERT_PEM.replace("Q0V", "XXX")).unwrap();
    refused(&e, "certificate_pin_mismatch");

    let bad_certs = [
        format!("{CERT_PEM}{CERT_PEM}"),
        format!("{CERT_PEM}-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----\n"),
        "-----END CERTIFICATE-----\nQQ==\n-----BEGIN CERTIFICATE-----\n".to_owned(),
        "QQ==\n".to_owned(),
        "-----BEGIN CERTIFICATE-----\n\u{e9}\n-----END CERTIFICATE-----\n".to_owned(),
    ];
    for text in bad_certs {
        let mut e = Env::new();
        fs::write(e.cert.path(), &text).unwrap();
        e.cert = LeafCertificate::new(
            e.cert.path().to_path_buf(),
            Sha256Digest::of_bytes(text.as_bytes()),
        );
        refused(&e, "certificate_unsafe");
    }
    // Too large.
    let mut e = Env::new();
    let big = format!("{CERT_PEM}{}", " ".repeat(70 * 1024));
    fs::write(e.cert.path(), &big).unwrap();
    e.cert = LeafCertificate::new(
        e.cert.path().to_path_buf(),
        Sha256Digest::of_bytes(big.as_bytes()),
    );
    refused(&e, "certificate_unsafe");
    // Group-writable, symbolic link, missing.
    let e = Env::new();
    chmod(e.cert.path(), 0o664);
    refused(&e, "certificate_unsafe");
    let e = Env::new();
    let real = e.cert.path().with_extension("real");
    fs::rename(e.cert.path(), &real).unwrap();
    symlink(&real, e.cert.path()).unwrap();
    refused(&e, "certificate_unsafe");
    let e = Env::new();
    fs::remove_file(e.cert.path()).unwrap();
    refused(&e, "certificate_unsafe");
}

#[test]
fn key_refusals() {
    for mode in [0o640, 0o644, 0o400, 0o700, 0o4600] {
        let e = Env::new();
        chmod(&e.key_path, mode);
        refused(&e, "key_unsafe");
    }
    let e = Env::new();
    chmod(e.key_path.parent().unwrap(), 0o720);
    refused(&e, "key_unsafe");
    let e = Env::new();
    let real = e.key_path.with_extension("real");
    fs::rename(&e.key_path, &real).unwrap();
    symlink(&real, &e.key_path).unwrap();
    refused(&e, "key_unsafe");
    let e = Env::new();
    fs::remove_file(&e.key_path).unwrap();
    refused(&e, "key_unsafe");
    // A key directory reached through a symbolic link.
    let mut e = Env::new();
    let root = e.dir.path().canonicalize().unwrap();
    symlink(root.join("keys"), root.join("keylink")).unwrap();
    e.key = KeyRef::File(root.join("keylink/signing.key"));
    refused(&e, "key_unsafe");

    let encrypted = [
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nQQ==\n-----END ENCRYPTED PRIVATE KEY-----\n",
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nQQ==\n-----END RSA PRIVATE KEY-----\n",
        // Legacy encryption headers under a PKCS#8 label, and malformed spellings.
        "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nQQ==\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nproc-type:4,encrypted\nQQ==\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\n DEK-Info : AES-128-CBC,00\nQQ==\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nProc-Type 4,ENCRYPTED\nQQ==\n-----END PRIVATE KEY-----\n",
    ];
    for text in encrypted {
        let e = Env::new();
        fs::write(&e.key_path, format!("{text}KEY-MATERIAL-MARKER-7f3a\n")).unwrap();
        refused(&e, "key_encrypted_unsupported");
        // Only the path is reported, never the key's text (no tool ran, so no prompt either).
        let err = e
            .sign_with(&Fake::new(Sign::Normal, Verify::Ok))
            .unwrap_err();
        assert!(!err.to_string().contains("MARKER"), "{err}");
        assert!(!err.to_string().contains("QQ=="), "{err}");
    }
    let unsupported = [
        "-----BEGIN EC PRIVATE KEY-----\nQQ==\n-----END EC PRIVATE KEY-----\n".to_owned(),
        format!("{KEY_PEM}{KEY_PEM}"),
        "not pem".to_owned(),
        "-----BEGIN PRIVATE KEY-----\nComment: x\nQQ==\n-----END PRIVATE KEY-----\n".to_owned(),
    ];
    for text in unsupported {
        let e = Env::new();
        fs::write(&e.key_path, text).unwrap();
        refused(&e, "key_format_unsupported");
    }
    // Unencrypted RSA PRIVATE KEY is accepted.
    let e = Env::new();
    fs::write(
        &e.key_path,
        "-----BEGIN RSA PRIVATE KEY-----\nQQ==\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    assert_eq!(e.code(Sign::Normal, Verify::Ok), "ok");
}

fn failed(s: Sign, v: Verify, expect: &str, class: FailureClass) {
    let e = Env::new();
    let input = fs::read(&e.input).unwrap();
    let (r, _) = e.run(s, v);
    let err = r.unwrap_err();
    assert_eq!(err.code(), expect, "{s:?}/{v:?}: {err}");
    assert_eq!(err.class(), class, "{s:?}/{v:?}");
    let work = err.work_dir().expect("work directory reported");
    assert!(work.is_dir(), "work directory kept");
    if !matches!(v, Verify::OkAndCreateDestination) {
        assert!(
            fs::symlink_metadata(&e.output).is_err(),
            "{s:?}/{v:?}: output published"
        );
    }
    if s != Sign::ModifyInputDuringRun {
        assert_eq!(fs::read(&e.input).unwrap(), input, "input untouched");
    }
    assert_unambiguous_failure(&e, work, expect);
}

/// After a failure, nothing anywhere can be mistaken for the signed UKI: the final name does
/// not exist (except a foreign file in the publication race), the work directory has no file of
/// that name, its only `.efi` is `unverified.efi`, and `RESULT` says `failed <code>`.
fn assert_unambiguous_failure(e: &Env, work: &Path, code: &str) {
    let final_name = e.output.file_name().unwrap();
    for entry in fs::read_dir(work).unwrap() {
        let name = entry.unwrap().file_name();
        assert_ne!(name, final_name, "work directory holds the final name");
        let n = name.to_string_lossy();
        if n.ends_with(".efi") {
            assert_eq!(n, UNVERIFIED_OUTPUT, "unexpected artifact {n}");
        }
    }
    assert_eq!(
        fs::read_to_string(work.join(RESULT_MARKER)).unwrap(),
        format!("failed {code}\n")
    );
    // The staging directory gained only the work directory (and, in the publication race, the
    // foreign file that was not replaced).
    let extra: Vec<String> = e
        .entries()
        .into_iter()
        .filter(|n| n != "uki.efi" && !n.starts_with("sign."))
        .collect();
    assert!(
        extra.is_empty() || (code == "promotion_failed" && extra == ["uki.signed.efi"]),
        "{extra:?}"
    );
}

#[test]
fn sbsign_failures() {
    use FailureClass::SignFailed;
    let cases = [
        (Sign::Exit(1), "sign_tool_failed", SignFailed),
        (Sign::Signal(9), "sign_tool_failed", SignFailed),
        (Sign::StartError, "sign_tool_failed", SignFailed),
        (Sign::NotFound, "sign_tool_failed", SignFailed),
        (Sign::TimedOut, "sign_tool_timed_out", SignFailed),
        (Sign::ExtraStderr, "sign_output_unexplained", SignFailed),
        (Sign::StdoutNoise, "sign_output_unexplained", SignFailed),
        (Sign::EmptyStderr, "sign_output_unexplained", SignFailed),
        (Sign::HugeStderr, "sign_output_unexplained", SignFailed),
        (Sign::ModifyInputDuringRun, "input_modified", SignFailed),
        (Sign::NoOutput, "output_missing", SignFailed),
        (Sign::OutputSymlink, "output_not_regular", SignFailed),
        (Sign::OutputDirectory, "output_not_regular", SignFailed),
        (Sign::OutputHardlinked, "output_not_regular", SignFailed),
        (Sign::OutputGroupWritable, "output_not_regular", SignFailed),
        (Sign::OutputSetuid, "output_not_regular", SignFailed),
        (Sign::NotPe, "output_invalid_pe", SignFailed),
        (Sign::TwoEntries, "output_signature_count", SignFailed),
        (Sign::TableAfterGap, "output_table_misplaced", SignFailed),
        (Sign::BadRevision, "output_entry_invalid", SignFailed),
        (Sign::NonZeroPadding, "output_entry_invalid", SignFailed),
        (Sign::ModifySectionByte, "output_bytes_changed", SignFailed),
    ];
    for (s, code, class) in cases {
        failed(s, Verify::Ok, code, class);
    }
}

#[test]
fn exit_zero_without_the_exact_output_is_never_success() {
    // sbsign exits 0 but wrote nothing (seen in its source).
    failed(
        Sign::NoOutput,
        Verify::Ok,
        "output_missing",
        FailureClass::SignFailed,
    );
}

#[test]
fn sbverify_failures_during_sign() {
    use FailureClass::{SignFailed, SignatureInvalid};
    let cases = [
        (Verify::Rejected, "signature_rejected", SignatureInvalid),
        (
            Verify::Exit0WithStderr,
            "verify_output_unexplained",
            SignatureInvalid,
        ),
        (
            Verify::Exit0WrongStdout,
            "verify_output_unexplained",
            SignatureInvalid,
        ),
        (
            Verify::Exit1WrongStdout,
            "verify_output_unexplained",
            SignatureInvalid,
        ),
        (Verify::Exit2, "verify_tool_failed", SignatureInvalid),
        (Verify::Signal, "verify_tool_failed", SignatureInvalid),
        (Verify::TimedOut, "verify_tool_timed_out", SignatureInvalid),
        (Verify::NotFound, "verify_tool_failed", SignatureInvalid),
        (Verify::OkAndModifyImage, "image_changed", SignatureInvalid),
        (
            Verify::OkAndCreateDestination,
            "promotion_failed",
            SignFailed,
        ),
    ];
    for (v, code, class) in cases {
        failed(Sign::Normal, v, code, class);
    }
    failed(
        Sign::ChangeCertSnapshotDuringRun,
        Verify::Ok,
        "certificate_changed",
        SignatureInvalid,
    );
    failed(
        Sign::ReplaceKeyDuringRun,
        Verify::Ok,
        "key_changed",
        SignFailed,
    );
}

#[test]
fn publication_race_never_replaces_the_destination() {
    let e = Env::new();
    let (r, _) = e.run(Sign::Normal, Verify::OkAndCreateDestination);
    assert_eq!(r.unwrap_err().code(), "promotion_failed");
    assert_eq!(fs::read_to_string(&e.output).unwrap(), "foreign");
}

#[test]
fn byte_preservation_allows_only_checksum_and_directory_entry() {
    // The normal fake changes CheckSum and the directory entry: accepted (success test).
    // Any other header byte is a change.
    let e = Env::new();
    let input = fs::read(&e.input).unwrap();
    let h = UkiImage::parse(input.clone()).unwrap().headers();
    struct Hdr(usize);
    impl CommandRunner for Hdr {
        fn program_exists(&self, _: &Path) -> bool {
            true
        }
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
            if spec.program == Path::new(SBVERIFY) {
                fs::write(&spec.stdout, SBVERIFY_OK_STDOUT).unwrap();
                fs::write(&spec.stderr, "").unwrap();
                return done(0);
            }
            let input = fs::read(spec.args.last().unwrap()).unwrap();
            let mut b = signed_bytes(&input, 1);
            b[self.0] ^= 1;
            fs::write(arg(spec, "--output"), b).unwrap();
            fs::write(&spec.stdout, "").unwrap();
            fs::write(&spec.stderr, SBSIGN_EXPECTED_STDERR).unwrap();
            done(0)
        }
    }
    // A byte just after CheckSum, just before and after the directory entry, and the file
    // header's timestamp.
    let s = h.security_entry_offset.unwrap();
    for at in [h.checksum_offset + 4, s - 1, s + 8, 0x48] {
        let e = Env::with_input(&input);
        let err = sign(&e.request(), &Hdr(at)).unwrap_err();
        assert_eq!(err.code(), "output_bytes_changed", "offset {at:#x}");
        assert!(fs::symlink_metadata(&e.output).is_err());
    }
    // CheckSum bytes themselves are allowed.
    for at in h.checksum_offset..h.checksum_offset + 4 {
        let e = Env::with_input(&input);
        let _signed = sign(&e.request(), &Hdr(at)).unwrap();
    }
    drop(e);
}

fn verify_code(image: &[u8], v: Verify) -> (&'static str, usize) {
    let e = Env::new();
    let path = e.staging.join("signed.efi");
    fs::write(&path, image).unwrap();
    let fake = Fake::new(Sign::Normal, v);
    let r = verify_signature(
        &VerifyRequest {
            image: &path,
            certificate: &e.cert,
            work_parent: &e.staging,
        },
        &fake,
    );
    let calls = fake.calls.borrow().len();
    (r.err().map_or("ok", |e| e.code()), calls)
}

#[test]
fn verify_signature_cases() {
    let unsigned = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    let one = signed_bytes(&unsigned, 1);
    assert_eq!(verify_code(&one, Verify::Ok), ("ok", 1));
    // Native checks first: no sbverify run.
    assert_eq!(verify_code(&unsigned, Verify::Ok), ("signature_missing", 0));
    assert_eq!(
        verify_code(&signed_bytes(&unsigned, 2), Verify::Ok),
        ("signature_count", 0)
    );
    let mut trailing = one.clone();
    trailing.extend_from_slice(&[0; 8]);
    assert_eq!(
        verify_code(&trailing, Verify::Ok),
        ("signature_structure_invalid", 0)
    );
    let mut bad_rev = one.clone();
    bad_rev[unsigned.len() + 4] = 1;
    assert_eq!(
        verify_code(&bad_rev, Verify::Ok),
        ("signature_structure_invalid", 0)
    );
    assert_eq!(
        verify_code(b"MZ garbage", Verify::Ok),
        ("signature_structure_invalid", 0)
    );
    // The tool's verdicts.
    assert_eq!(
        verify_code(&one, Verify::Rejected),
        ("signature_rejected", 1)
    );
    assert_eq!(
        verify_code(&one, Verify::Exit0WithStderr),
        ("verify_output_unexplained", 1)
    );
    assert_eq!(verify_code(&one, Verify::Exit2), ("verify_tool_failed", 1));
    assert_eq!(
        verify_code(&one, Verify::TimedOut),
        ("verify_tool_timed_out", 1)
    );
    assert_eq!(
        verify_code(&one, Verify::NotFound),
        ("verify_tool_failed", 1)
    );
    assert_eq!(
        verify_code(&one, Verify::OkAndModifyImage),
        ("image_changed", 1)
    );
}

#[test]
fn verify_signature_refusals() {
    let e = Env::new();
    let path = e.staging.join("signed.efi");
    fs::write(&path, signed_bytes(&fs::read(&e.input).unwrap(), 1)).unwrap();
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let req = |image: &Path, cert: &LeafCertificate, parent: &Path| {
        verify_signature(
            &VerifyRequest {
                image,
                certificate: cert,
                work_parent: parent,
            },
            &fake,
        )
        .unwrap_err()
        .code()
    };
    let wrong_pin = LeafCertificate::new(e.cert.path().to_path_buf(), Sha256Digest::of_bytes(b"x"));
    assert_eq!(
        req(&path, &wrong_pin, &e.staging),
        "certificate_pin_mismatch"
    );
    assert_eq!(
        req(&e.staging.join("missing.efi"), &e.cert, &e.staging),
        "image_unreadable"
    );
    let link = e.staging.join("link.efi");
    symlink(&path, &link).unwrap();
    assert_eq!(req(&link, &e.cert, &e.staging), "image_unreadable");
    let open = e.dir.path().canonicalize().unwrap().join("open");
    fs::create_dir(&open).unwrap();
    chmod(&open, 0o777);
    assert_eq!(req(&path, &e.cert, &open), "directory_unsafe");
    assert_eq!(
        req(Path::new("rel.efi"), &e.cert, &e.staging),
        "invalid_path"
    );
    assert!(fake.calls.borrow().is_empty());
}

#[test]
fn key_material_never_appears_in_results_or_errors() {
    let e = Env::new();
    let (r, fake) = e.run(Sign::Normal, Verify::Ok);
    let ok = r.unwrap();
    assert!(!format!("{ok:?}").contains(MARKER));
    for c in fake.calls.borrow().iter() {
        assert!(!format!("{c:?}").contains(MARKER));
    }
    let mut texts = Vec::new();
    for s in [
        Sign::Exit(1),
        Sign::ExtraStderr,
        Sign::NoOutput,
        Sign::TwoEntries,
    ] {
        let e = Env::new();
        let err = e.run(s, Verify::Ok).0.unwrap_err();
        texts.push(format!("{err} {err:?}"));
    }
    for (mode, text) in [
        (0o644, KEY_PEM.to_owned()),
        (
            0o600,
            KEY_PEM.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
        ),
        (0o600, KEY_PEM.replace("PRIVATE KEY", "EC PRIVATE KEY")),
    ] {
        let e = Env::new();
        fs::write(&e.key_path, text).unwrap();
        chmod(&e.key_path, mode);
        let err = e.run(Sign::Normal, Verify::Ok).0.unwrap_err();
        texts.push(format!("{err} {err:?}"));
    }
    for t in texts {
        assert!(!t.contains(MARKER), "{t}");
        assert!(!t.contains("S0VZ"), "{t}");
    }
}

#[test]
fn every_stable_code_is_produced_by_some_scenario_or_is_documented_as_untestable() {
    let mut seen = BTreeSet::new();
    let all_sign = [
        Sign::Normal,
        Sign::ExtraStderr,
        Sign::Exit(1),
        Sign::TimedOut,
        Sign::NotFound,
        Sign::NoOutput,
        Sign::OutputSymlink,
        Sign::NotPe,
        Sign::TwoEntries,
        Sign::TableAfterGap,
        Sign::BadRevision,
        Sign::ModifySectionByte,
        Sign::ModifyInputDuringRun,
        Sign::ChangeCertSnapshotDuringRun,
        Sign::ReplaceKeyDuringRun,
    ];
    for s in all_sign {
        seen.insert(Env::new().code(s, Verify::Ok));
    }
    for v in [
        Verify::Rejected,
        Verify::Exit0WrongStdout,
        Verify::Exit2,
        Verify::TimedOut,
        Verify::NotFound,
        Verify::OkAndModifyImage,
        Verify::OkAndCreateDestination,
    ] {
        seen.insert(Env::new().code(Sign::Normal, v));
    }
    let unsigned = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    for (img, v) in [
        (unsigned.clone(), Verify::Ok),
        (signed_bytes(&unsigned, 2), Verify::Ok),
        (b"MZ".to_vec(), Verify::Ok),
    ] {
        seen.insert(verify_code(&img, v).0);
    }
    // Refusal scenarios.
    let refusal = |e: &Env| e.code(Sign::Normal, Verify::Ok);
    seen.insert(refusal(&Env::with_input(
        &PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
            .signed(1)
            .build(),
    )));
    let mut b = unsigned.clone();
    b.push(0);
    seen.insert(refusal(&Env::with_input(&b)));
    seen.insert(refusal(&Env::with_input(b"x")));
    let e = Env::new();
    fs::write(&e.output, "").unwrap();
    seen.insert(refusal(&e));
    let e = Env::new();
    chmod(&e.staging, 0o777);
    seen.insert(refusal(&e));
    let e = Env::new();
    chmod(e.cert.path(), 0o666);
    seen.insert(refusal(&e));
    let e = Env::new();
    fs::write(e.cert.path(), "x").unwrap();
    seen.insert(refusal(&e));
    let e = Env::new();
    fs::write(e.cert.path(), CERT_PEM.replace("Q0V", "XXX")).unwrap();
    seen.insert(refusal(&e));
    // The signed output exceeds a size limit the input met: the post-sign structure check.
    let e = Env::new();
    let limit = fs::metadata(&e.input).unwrap().len() + 8;
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let req = SignRequest {
        expectations: Expectations::new(&e.release, &e.build).with_max_size(limit),
        ..e.request()
    };
    seen.insert(sign(&req, &fake).unwrap_err().code());
    let e = Env::new();
    chmod(&e.key_path, 0o644);
    seen.insert(refusal(&e));
    let e = Env::new();
    fs::write(
        &e.key_path,
        KEY_PEM.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
    )
    .unwrap();
    seen.insert(refusal(&e));
    let e = Env::new();
    fs::write(&e.key_path, "x").unwrap();
    seen.insert(refusal(&e));
    let e = Env::new();
    let rel = PathBuf::from("rel.efi");
    seen.insert(
        sign(
            &SignRequest {
                signed_out: &rel,
                ..e.request()
            },
            &Fake::new(Sign::Normal, Verify::Ok),
        )
        .unwrap_err()
        .code(),
    );
    let e = Env::new();
    let missing = e.staging.join("missing.efi");
    seen.insert(
        verify_signature(
            &VerifyRequest {
                image: &missing,
                certificate: &e.cert,
                work_parent: &e.staging,
            },
            &Fake::new(Sign::Normal, Verify::Ok),
        )
        .unwrap_err()
        .code(),
    );
    seen.remove("ok");
    // `io_error` needs a failing file system (work directory creation, capture reads); it is
    // covered by the classification test below.
    // `work_directory_unsafe` needs a directory Ruki just created to have another owner or mode:
    // not producible without root or a hostile file system; covered by the classification test.
    for missing in [SBSIGN, SBVERIFY] {
        let e = Env::new();
        let mut fake = Fake::new(Sign::Normal, Verify::Ok);
        fake.missing = Some(missing);
        seen.insert(e.sign_with(&fake).unwrap_err().code());
    }
    // A non-canonical signed layout and a signed non-UKI.
    let mut trailing = unsigned.clone();
    trailing.extend_from_slice(&[0xee; 0x200]);
    seen.insert(verify_code(&signed_bytes(&trailing, 1), Verify::Ok).0);
    let no_sbat = common::rename_section(&unsigned, ".sbat", ".xbat");
    seen.insert(verify_code(&signed_bytes(&no_sbat, 1), Verify::Ok).0);
    // The output-directory placement's input binding.
    let e = Env::new();
    seen.insert(
        e.placed(
            &e.out_dir().join("final.efi"),
            Sha256Digest::of_bytes(b"another build"),
            &Fake::new(Sign::Normal, Verify::Ok),
            crate::sign::Platform::REAL,
        )
        .unwrap_err()
        .code(),
    );
    let untestable = ["io_error", "work_directory_unsafe"];
    for code in SignErrorKind::CODES {
        assert!(
            seen.contains(code) || untestable.contains(&code),
            "no scenario produces {code}"
        );
    }
    for code in &seen {
        assert!(
            SignErrorKind::CODES.contains(code),
            "undocumented code {code}"
        );
    }
}

#[test]
fn failure_classes_map_to_the_documented_exit_groups() {
    // A tool reported missing before anything is created: a refusal. The same tool vanishing
    // after the work directory exists: a tool failure.
    let e = Env::new();
    let mut fake = Fake::new(Sign::Normal, Verify::Ok);
    fake.missing = Some(SBVERIFY);
    assert_eq!(
        e.sign_with(&fake).unwrap_err().class(),
        FailureClass::Refused
    );
    assert_eq!(
        e.run(Sign::Normal, Verify::NotFound).0.unwrap_err().class(),
        FailureClass::SignatureInvalid
    );
    let io = SignErrorKind::Io {
        op: "create work directory",
        path: PathBuf::from("/x"),
        source: std::io::Error::other("x"),
    };
    assert_eq!(io.code(), "io_error");
    assert_eq!(io.class(), FailureClass::Io);
}

#[test]
fn header_offsets_are_checksum_and_security_entry() {
    let b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    let h = UkiImage::parse(b.clone()).unwrap().headers();
    assert_eq!(h.checksum_offset, common::OPT_HDR_OFFSET + 64);
    assert_eq!(h.security_entry_offset, Some(common::OPT_HDR_OFFSET + 144));
    assert!(UkiImage::parse(b).unwrap().has_canonical_layout());
}

#[test]
fn a_directory_entry_with_address_zero_but_a_size_is_not_canonical() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    let s = common::OPT_HDR_OFFSET + 144;
    b[s + 4..s + 8].copy_from_slice(&24_u32.to_le_bytes());
    let img = UkiImage::parse(b.clone()).unwrap();
    assert!(
        img.certificate_table().is_none(),
        "object ignores address 0"
    );
    assert!(!img.has_canonical_layout());
    refused(&Env::with_input(&b), "input_layout_unsupported");
}

#[test]
fn fewer_than_five_data_directories_is_not_canonical() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    let n = common::OPT_HDR_OFFSET + 108;
    b[n..n + 4].copy_from_slice(&4_u32.to_le_bytes());
    if let Ok(img) = UkiImage::parse(b) {
        assert_eq!(img.headers().security_entry_offset, None);
        assert!(!img.has_canonical_layout());
    }
}

/// Checks that a real UKI built by Ruki has the canonical layout Ruki requires. Read-only; it needs
/// a real artifact, so it is opt-in:
/// `RUKI_TEST_UKI=/path/to/uki.efi cargo test -p rukibldr --test unit real_uki -- --ignored`.
#[test]
#[ignore = "needs a real UKI: set RUKI_TEST_UKI and run with --ignored"]
fn real_uki_has_the_canonical_layout() {
    let path = std::env::var_os("RUKI_TEST_UKI").expect("RUKI_TEST_UKI must name a real UKI");
    let img = UkiImage::read(Path::new(&path)).unwrap();
    let h = img.headers();
    let lfanew = u32::from_le_bytes(img.bytes()[0x3c..0x40].try_into().unwrap()) as usize;
    assert_eq!(h.checksum_offset, lfanew + 24 + 64);
    assert_eq!(h.security_entry_offset, Some(lfanew + 24 + 144));
    assert!(img.has_canonical_layout());
}

/// A missing tool is a refusal before anything is created, for both functions.
#[test]
fn missing_tools_are_refused_before_anything_is_created() {
    for (missing, code) in [
        (SBSIGN, "sign_tool_missing"),
        (SBVERIFY, "verify_tool_missing"),
    ] {
        let e = Env::new();
        let before = e.entries();
        let mut fake = Fake::new(Sign::Normal, Verify::Ok);
        fake.missing = Some(missing);
        let err = e.sign_with(&fake).unwrap_err();
        assert_eq!(err.code(), code);
        assert_eq!(err.class(), FailureClass::Refused);
        assert!(err.work_dir().is_none());
        assert!(fake.calls.borrow().is_empty());
        assert_eq!(e.entries(), before, "{code}: something was created");
    }
    let e = Env::new();
    let signed = e.staging.join("signed.efi");
    fs::write(&signed, signed_bytes(&fs::read(&e.input).unwrap(), 1)).unwrap();
    let before = e.entries();
    let mut fake = Fake::new(Sign::Normal, Verify::Ok);
    fake.missing = Some(SBVERIFY);
    let err = verify_signature(
        &VerifyRequest {
            image: &signed,
            certificate: &e.cert,
            work_parent: &e.staging,
        },
        &fake,
    )
    .unwrap_err();
    assert_eq!(err.code(), "verify_tool_missing");
    assert!(err.work_dir().is_none());
    assert_eq!(e.entries(), before);
}

/// Invariant: a refusal never names (or leaves) a work directory; every other failure after
/// the work directory exists names it.
#[test]
fn refusals_never_have_a_work_directory_and_later_failures_always_do() {
    let mut cases = Vec::new();
    let mut keep = Vec::new(); // keep the temporary directories alive
    for (s, v) in [
        (Sign::Normal, Verify::NotFound),
        (Sign::NotFound, Verify::Ok),
        (Sign::Exit(1), Verify::Ok),
        (Sign::NoOutput, Verify::Ok),
        (Sign::Normal, Verify::Rejected),
    ] {
        let e = Env::new();
        cases.push(e.run(s, v).0.unwrap_err());
        keep.push(e);
    }
    let e = Env::new();
    fs::write(&e.output, "x").unwrap();
    cases.push(e.run(Sign::Normal, Verify::Ok).0.unwrap_err());
    keep.push(e);
    for err in cases {
        match err.class() {
            FailureClass::Refused => assert!(err.work_dir().is_none(), "{err}"),
            _ => assert!(err.work_dir().is_some_and(Path::is_dir), "{err}"),
        }
    }
}

/// Every ancestor of the staging directory is checked.
#[test]
fn unsafe_or_foreign_ancestors_are_refused() {
    // The temporary root (an ancestor of staging, keys and certs) made writable by group,
    // writable by everyone, or sticky but not owned by root.
    for mode in [0o770, 0o777, 0o1777, 0o1770] {
        let e = Env::new();
        let root = e.staging.parent().unwrap().to_path_buf();
        chmod(&root, mode);
        let fake = Fake::new(Sign::Normal, Verify::Ok);
        let err = e.sign_with(&fake).unwrap_err();
        assert_eq!(err.code(), "directory_unsafe", "{mode:o}: {err}");
        assert!(err.to_string().contains("ancestor"), "{err}");
        assert!(fake.calls.borrow().is_empty());
        chmod(&root, 0o700);
    }
    // The real temporary directory's ancestors (`/tmp`: root-owned and sticky, or a private
    // directory) are accepted: the success test runs under them.
    let tmp = std::env::temp_dir();
    if let Ok(m) = fs::symlink_metadata(&tmp)
        && m.mode() & 0o022 != 0
    {
        assert!(
            m.mode() & 0o1000 != 0 && m.uid() == 0,
            "test setup: {tmp:?}"
        );
    }
}

/// A symbolic link anywhere on the path (staging, key or certificate) is refused.
#[test]
fn symlinked_ancestors_are_refused() {
    let e = Env::new();
    let root = e.staging.parent().unwrap().to_path_buf();
    symlink(&root, root.join("link")).unwrap();
    // Staging reached through the link.
    let (input, output) = (
        root.join("link/staging/uki.efi"),
        root.join("link/staging/out.efi"),
    );
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let req = SignRequest {
        unsigned: &input,
        signed_out: &output,
        ..e.request()
    };
    let err = sign(&req, &fake).unwrap_err();
    assert_eq!(err.code(), "directory_unsafe", "{err}");
    // Key reached through the link.
    let mut e2 = Env::new();
    let root2 = e2.staging.parent().unwrap().to_path_buf();
    symlink(&root2, root2.join("link")).unwrap();
    e2.key = KeyRef::File(root2.join("link/keys/signing.key"));
    refused(&e2, "key_unsafe");
    // Certificate reached through the link.
    let mut e3 = Env::new();
    let root3 = e3.staging.parent().unwrap().to_path_buf();
    symlink(&root3, root3.join("link")).unwrap();
    e3.cert = LeafCertificate::new(root3.join("link/certs/signing.crt"), *e3.cert.sha256());
    refused(&e3, "certificate_unsafe");
    assert!(fake.calls.borrow().is_empty());
}

/// The certificate's own directory is checked, not only the file.
#[test]
fn unsafe_certificate_directory_is_refused() {
    for mode in [0o770, 0o777, 0o1777] {
        let e = Env::new();
        chmod(e.cert.path().parent().unwrap(), mode);
        refused(&e, "certificate_unsafe");
    }
    // The key's directory too (with all ancestors).
    let e = Env::new();
    chmod(e.key_path.parent().unwrap(), 0o730);
    refused(&e, "key_unsafe");
}

/// A certificate replaced at its original path while the tools run has no effect (they use
/// the snapshot); a tampered snapshot is detected; a replaced key file is detected.
#[test]
fn certificate_and_key_substitution_during_signing() {
    let e = Env::new();
    let (r, fake) = e.run(Sign::ChangeCertDuringRun, Verify::Ok);
    let s = r.unwrap();
    let calls = fake.calls.borrow();
    for c in calls.iter() {
        let cert = arg(c, "--cert");
        assert_eq!(cert, s.work_dir.join(CERTIFICATE_SNAPSHOT));
        assert_ne!(cert, e.cert.path());
    }
    assert_eq!(
        fs::read(s.verification.certificate_snapshot).unwrap(),
        CERT_PEM.as_bytes()
    );
    failed(
        Sign::ChangeCertSnapshotDuringRun,
        Verify::Ok,
        "certificate_changed",
        FailureClass::SignatureInvalid,
    );
    failed(
        Sign::ReplaceKeyDuringRun,
        Verify::Ok,
        "key_changed",
        FailureClass::SignFailed,
    );
}

/// `sbverify` sees only the private snapshot; swapping the source while it runs changes
/// nothing about what was verified, and the result names the snapshot.
#[test]
fn verify_checks_only_the_snapshot_even_if_the_source_is_swapped() {
    let e = Env::new();
    let unsigned = fs::read(&e.input).unwrap();
    let genuine = signed_bytes(&unsigned, 1);
    let source = e.staging.join("candidate.efi");
    fs::write(&source, &genuine).unwrap();
    struct Swapper {
        source: PathBuf,
        seen: RefCell<Vec<PathBuf>>,
    }
    impl CommandRunner for Swapper {
        fn program_exists(&self, _: &Path) -> bool {
            true
        }
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
            let image = PathBuf::from(spec.args.last().unwrap());
            self.seen.borrow_mut().push(image);
            // An attacker swaps the source path for something else while sbverify runs.
            fs::write(&self.source, b"forged").unwrap();
            fs::write(&spec.stdout, SBVERIFY_OK_STDOUT).unwrap();
            fs::write(&spec.stderr, "").unwrap();
            done(0)
        }
    }
    let runner = Swapper {
        source: source.clone(),
        seen: RefCell::new(Vec::new()),
    };
    let ok = verify_signature(
        &VerifyRequest {
            image: &source,
            certificate: &e.cert,
            work_parent: &e.staging,
        },
        &runner,
    )
    .unwrap();
    assert_eq!(
        runner.seen.borrow().as_slice(),
        std::slice::from_ref(&ok.snapshot)
    );
    assert_ne!(ok.snapshot, source);
    assert_eq!(ok.source, source);
    assert_eq!(fs::read(&ok.snapshot).unwrap(), genuine);
    assert_eq!(ok.snapshot_sha256, Sha256Digest::of_bytes(&genuine));
    // The source changed afterwards: the result does not (cannot) vouch for it.
    assert_eq!(fs::read(&source).unwrap(), b"forged");
}

/// The source is opened once; growing, rewriting or replacing it while it is copied is
/// detected (descriptor size/mtime/ctime, path device/inode).
#[test]
fn source_changes_during_the_snapshot_are_detected() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src.efi");
    let original = vec![7_u8; 100_000];
    type Change = (&'static str, fn(&Path));
    let changes: [Change; 3] = [
        ("append", |p: &Path| {
            let mut f = fs::OpenOptions::new().append(true).open(p).unwrap();
            std::io::Write::write_all(&mut f, b"more").unwrap();
        }),
        ("rewrite in place", |p: &Path| {
            std::thread::sleep(Duration::from_millis(20));
            let mut f = fs::OpenOptions::new().write(true).open(p).unwrap();
            std::io::Write::write_all(&mut f, &[9_u8; 10]).unwrap();
        }),
        ("replace the name", |p: &Path| {
            let other = p.with_extension("other");
            fs::write(&other, vec![7_u8; 100_000]).unwrap();
            fs::rename(&other, p).unwrap();
        }),
    ];
    for (i, (what, change)) in changes.iter().enumerate() {
        fs::write(&src, &original).unwrap();
        let opened = open_source(&src).unwrap();
        change(&src);
        let dest = d.path().join(format!("snap{i}"));
        let err = snapshot_source(&opened, &src, &dest).unwrap_err();
        assert_eq!(err.code(), "image_changed", "{what}");
    }
    // Unchanged: the snapshot equals the source.
    fs::write(&src, &original).unwrap();
    let opened = open_source(&src).unwrap();
    let dest = d.path().join("snap-ok");
    let h = snapshot_source(&opened, &src, &dest).unwrap();
    assert_eq!(h, Sha256Digest::of_bytes(&original));
    assert_eq!(fs::read(&dest).unwrap(), original);
    assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
    // A snapshot never overwrites anything.
    let opened = open_source(&src).unwrap();
    assert_eq!(
        snapshot_source(&opened, &src, &dest).unwrap_err().code(),
        "io_error"
    );
    // Sources that are not regular files are refused when opened.
    symlink(&src, d.path().join("link")).unwrap();
    for p in [d.path().join("link"), d.path().to_path_buf()] {
        assert_eq!(
            open_source(&p).err().map(|e| e.code()),
            Some("image_unreadable")
        );
    }
}

/// A source that is not a regular file is refused before anything is created.
#[test]
fn verify_refuses_non_regular_sources_without_creating_anything() {
    let e = Env::new();
    let link = e.staging.join("link.efi");
    symlink(&e.input, &link).unwrap();
    let before = e.entries();
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    for image in [link.as_path(), e.staging.as_path()] {
        let err = verify_signature(
            &VerifyRequest {
                image,
                certificate: &e.cert,
                work_parent: &e.staging,
            },
            &fake,
        )
        .unwrap_err();
        assert_eq!(err.code(), "image_unreadable");
        assert!(err.work_dir().is_none());
    }
    assert_eq!(e.entries(), before);
}

/// Section header `i` of a `PeBuilder` image: offset of its `PointerToRawData`.
fn section_ptr_field(i: usize) -> usize {
    common::OPT_HDR_OFFSET + 240 + 40 * i + 20
}

/// Inserts `gap` zero bytes before the last section's data and moves its `PointerToRawData`.
fn with_gap_before_last_section(unsigned: &[u8], gap: usize) -> Vec<u8> {
    let img = UkiImage::parse(unsigned.to_vec()).unwrap();
    let last = img.sections().len() - 1;
    let ptr = img.sections()[last].file_offset as usize;
    let mut b = unsigned.to_vec();
    b.splice(ptr..ptr, std::iter::repeat_n(0_u8, gap));
    let f = section_ptr_field(last);
    b[f..f + 4].copy_from_slice(&((ptr + gap) as u32).to_le_bytes());
    b
}

/// A signed image must have the canonical layout and pass the UKI structure check before
/// `sbverify` sees it; each adversarial layout is rejected without running the tool.
#[test]
fn verify_rejects_noncanonical_or_malformed_signed_images_before_sbverify() {
    let unsigned = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    // Canonical: accepted (the tool runs once).
    assert_eq!(
        verify_code(&signed_bytes(&unsigned, 1), Verify::Ok),
        ("ok", 1)
    );

    let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();
    // A gap between sections (data the sections do not cover).
    cases.push((
        "gap before the last section",
        signed_bytes(&with_gap_before_last_section(&unsigned, 0x200), 1),
        "image_layout_unsupported",
    ));
    // Trailing data between the last section and the table.
    let mut trailing = unsigned.clone();
    trailing.extend_from_slice(&[0xee; 0x200]);
    cases.push((
        "data between the sections and the table",
        signed_bytes(&trailing, 1),
        "image_layout_unsupported",
    ));
    // Overlapping sections: the last section starts inside the previous one.
    let mut overlap = unsigned.clone();
    let img = UkiImage::parse(unsigned.clone()).unwrap();
    let last = img.sections().len() - 1;
    let f = section_ptr_field(last);
    let p = img.sections()[last].file_offset - 0x200;
    overlap[f..f + 4].copy_from_slice(&p.to_le_bytes());
    cases.push((
        "overlapping sections",
        signed_bytes(&overlap, 1),
        "image_layout_unsupported",
    ));
    // Inconsistent headers: FileAlignment not a power of two.
    let mut bad_fa = unsigned.clone();
    let fa = common::OPT_HDR_OFFSET + 36;
    bad_fa[fa..fa + 4].copy_from_slice(&0x300_u32.to_le_bytes());
    cases.push((
        "FileAlignment 0x300",
        signed_bytes(&bad_fa, 1),
        "image_layout_unsupported",
    ));
    // SizeOfHeaders larger than the real headers (sections no longer start there).
    let mut big_soh = unsigned.clone();
    let soh = common::OPT_HDR_OFFSET + 60;
    let cur = u32::from_le_bytes(big_soh[soh..soh + 4].try_into().unwrap());
    big_soh[soh..soh + 4].copy_from_slice(&(cur + 0x200).to_le_bytes());
    cases.push((
        "SizeOfHeaders beyond the first section",
        signed_bytes(&big_soh, 1),
        "image_layout_unsupported",
    ));
    // A canonical, signed PE that is not a valid UKI (no .sbat).
    let no_sbat = common::rename_section(&unsigned, ".sbat", ".xbat");
    cases.push((
        "signed PE without .sbat",
        signed_bytes(&no_sbat, 1),
        "image_structure_invalid",
    ));
    // Signature table placement: not 8-aligned, not at the end, empty table.
    let one = signed_bytes(&unsigned, 1);
    let mut unaligned = one.clone();
    let s = UkiImage::parse(unsigned.clone())
        .unwrap()
        .headers()
        .security_entry_offset
        .unwrap();
    let off = u32::from_le_bytes(unaligned[s..s + 4].try_into().unwrap());
    unaligned[s..s + 4].copy_from_slice(&(off + 4).to_le_bytes());
    unaligned[s + 4..s + 8].copy_from_slice(&20_u32.to_le_bytes());
    cases.push((
        "table offset not 8-aligned",
        unaligned,
        "signature_structure_invalid",
    ));
    let mut tail = one.clone();
    tail.extend_from_slice(&[0; 8]);
    cases.push(("data after the table", tail, "signature_structure_invalid"));
    for (what, image, code) in cases {
        assert_eq!(verify_code(&image, Verify::Ok), (code, 0), "{what}");
    }
}

/// Structural, cryptographic and integrity failures carry different stages.
#[test]
fn stages_separate_structure_from_cryptography() {
    use crate::sign::Stage;
    let unsigned = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    let e = Env::new();
    let run = |image: &[u8], v: Verify| {
        let path = e.staging.join(format!(
            "img-{}.efi",
            fs::read_dir(&e.staging).unwrap().count()
        ));
        fs::write(&path, image).unwrap();
        verify_signature(
            &VerifyRequest {
                image: &path,
                certificate: &e.cert,
                work_parent: &e.staging,
            },
            &Fake::new(Sign::Normal, v),
        )
        .unwrap_err()
        .stage()
    };
    let mut trailing = unsigned.clone();
    trailing.extend_from_slice(&[0xee; 0x200]);
    assert_eq!(
        run(&signed_bytes(&trailing, 1), Verify::Ok),
        Stage::Structure
    );
    assert_eq!(run(&unsigned, Verify::Ok), Stage::Structure);
    let one = signed_bytes(&unsigned, 1);
    assert_eq!(run(&one, Verify::Rejected), Stage::Cryptographic);
    assert_eq!(run(&one, Verify::Exit0WithStderr), Stage::Cryptographic);
    assert_eq!(run(&one, Verify::OkAndModifyImage), Stage::Integrity);
    let mut fake = Fake::new(Sign::Normal, Verify::Ok);
    fake.missing = Some(SBVERIFY);
    assert_eq!(e.sign_with(&fake).unwrap_err().stage(), Stage::Precondition);
    assert_eq!(
        Env::new()
            .run(Sign::ExtraStderr, Verify::Ok)
            .0
            .unwrap_err()
            .stage(),
        Stage::Signing
    );
    assert_eq!(
        Env::new()
            .run(Sign::Normal, Verify::OkAndCreateDestination)
            .0
            .unwrap_err()
            .stage(),
        Stage::Publication
    );
    // A successful verification lists the structural checks apart from the cryptographic one.
    let path = e.staging.join("good.efi");
    fs::write(&path, &one).unwrap();
    let ok = verify_signature(
        &VerifyRequest {
            image: &path,
            certificate: &e.cert,
            work_parent: &e.staging,
        },
        &Fake::new(Sign::Normal, Verify::Ok),
    )
    .unwrap();
    assert_eq!(
        ok.structural_checks,
        [
            "canonical_layout",
            "single_signature_entry",
            "uki_structure"
        ]
    );
    assert!(ok.cryptographic_check.starts_with("sbverify"));
}

/// A failed directory flush after publication is reported as published but not durable;
/// nothing is rolled back.
#[test]
fn a_failed_directory_flush_is_published_but_not_durable() {
    use crate::sign::{Durability, Platform, sign_with_platform};
    fn failing_sync(_: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other("simulated fsync failure"))
    }
    let e = Env::new();
    let mut fake = Fake::new(Sign::Normal, Verify::Ok);
    fake.destination = Some(e.output.clone());
    let s = sign_with_platform(
        &e.request(),
        &fake,
        Policy::test_owner(my_uid()),
        Platform {
            sync_dir: failing_sync,
        },
    )
    .unwrap();
    match &s.durability {
        Durability::Unconfirmed { detail } => assert!(detail.contains("simulated fsync failure")),
        other => panic!("expected unconfirmed durability, got {other:?}"),
    }
    // Published (not rolled back), with the exact signed bytes.
    assert_eq!(
        fs::read(&e.output).unwrap(),
        signed_bytes(&fs::read(&e.input).unwrap(), 1)
    );
    assert_eq!(
        fs::read_to_string(s.work_dir.join(RESULT_MARKER)).unwrap(),
        format!(
            "published {} sha256 {} durability unconfirmed\n",
            e.output.display(),
            s.sha256
        )
    );
}

/// The key buffer has the file's exact size; a file that shrinks or grows while it is read
/// is refused; the wipe zeroes the buffer.
#[test]
fn key_buffer_reads_exactly_and_is_wiped() {
    use crate::sign::{read_secret_for_test, wipe_for_test};
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k.pem");
    fs::write(&p, KEY_PEM).unwrap();
    let lstat = fs::symlink_metadata(&p).unwrap();
    assert_eq!(
        read_secret_for_test(&p, &lstat).unwrap(),
        KEY_PEM.as_bytes()
    );
    // Grew after the metadata was taken.
    fs::write(&p, format!("{KEY_PEM}extra")).unwrap();
    assert!(read_secret_for_test(&p, &lstat).is_err());
    // Shrank after the metadata was taken.
    fs::write(&p, "short").unwrap();
    assert!(read_secret_for_test(&p, &lstat).is_err());
    // Replaced by another file under the same name.
    let lstat2 = fs::symlink_metadata(&p).unwrap();
    let other = d.path().join("other");
    fs::write(&other, "short").unwrap();
    fs::rename(&other, &p).unwrap();
    assert!(read_secret_for_test(&p, &lstat2).is_err());
    let mut buf = KEY_PEM.as_bytes().to_vec();
    wipe_for_test(&mut buf);
    assert!(buf.iter().all(|&b| b == 0));
    assert_eq!(buf.len(), KEY_PEM.len());
}

/// The published mode is the one `sbsign` created under the caller's umask (Ruki never
/// changes modes). Restrictive and ordinary umasks publish 0600/0640/0644; a permissive umask
/// that would make the UKI group- or world-writable is refused before publication.
#[test]
fn output_mode_follows_the_umask_and_unsafe_modes_are_never_published() {
    for (umask, mode) in [(0o077, 0o600), (0o027, 0o640), (0o022, 0o644)] {
        let e = Env::new();
        let (r, _) = e.run(Sign::OutputUnderUmask(umask), Verify::Ok);
        let signed = r.unwrap_or_else(|err| panic!("umask {umask:03o}: {err}"));
        assert_eq!(signed.mode, mode, "umask {umask:03o}");
        let published = fs::symlink_metadata(&e.output).unwrap();
        assert_eq!(published.mode() & 0o7777, mode, "umask {umask:03o}");
    }
    for umask in [0o002, 0o000, 0o020] {
        let e = Env::new();
        let (r, _) = e.run(Sign::OutputUnderUmask(umask), Verify::Ok);
        let err = r.expect_err("a group- or world-writable output must not be published");
        assert_eq!(err.code(), "output_not_regular", "umask {umask:03o}: {err}");
        assert_eq!(err.class(), FailureClass::SignFailed);
        assert!(
            err.to_string().contains("writable by group or others"),
            "{err}"
        );
        assert!(!e.output.exists(), "umask {umask:03o}: published");
        let work = err.work_dir().unwrap();
        let result = fs::read_to_string(work.join("RESULT")).unwrap();
        assert_eq!(result.trim(), "failed output_not_regular");
    }
}

impl Env {
    /// A separate, safe output directory next to the staging directory.
    fn out_dir(&self) -> PathBuf {
        let d = self.dir.path().canonicalize().unwrap().join("signed");
        if !d.exists() {
            fs::create_dir(&d).unwrap();
            chmod(&d, 0o700);
        }
        d
    }

    fn input_sha256(&self) -> Sha256Digest {
        Sha256Digest::of_bytes(&fs::read(&self.input).unwrap())
    }

    /// The signing core with `Placement::OutputDirectory` under the test policy.
    fn placed(
        &self,
        out: &Path,
        expected: Sha256Digest,
        fake: &Fake,
        platform: crate::sign::Platform,
    ) -> Result<SignedUki, SignError> {
        let req = SignRequest {
            signed_out: out,
            ..self.request()
        };
        crate::sign::sign_placed(
            &req,
            fake,
            Policy::test_owner(my_uid()),
            platform,
            crate::sign::Placement::OutputDirectory {
                expected_input_sha256: expected,
            },
        )
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn output_directory_placement_publishes_only_in_the_output_directory() {
    let e = Env::new();
    let out_dir = e.out_dir();
    let out = out_dir.join("final.efi");
    let staging_before = e.entries();
    let input_before = fs::read(&e.input).unwrap();
    let mut fake = Fake::new(Sign::Normal, Verify::Ok);
    fake.destination = Some(out.clone());
    let s = e
        .placed(&out, e.input_sha256(), &fake, crate::sign::Platform::REAL)
        .unwrap();
    // The published file is the verified one: same bytes as the signed work file, one link.
    assert_eq!(s.path, out);
    assert_eq!(fs::read(&out).unwrap(), signed_bytes(&input_before, 1));
    assert_eq!(s.sha256, Sha256Digest::of_bytes(&fs::read(&out).unwrap()));
    assert_eq!(fs::symlink_metadata(&out).unwrap().nlink(), 1);
    assert!(s.work_link_removed);
    assert_eq!(s.input_sha256, e.input_sha256());
    assert!(matches!(s.durability, crate::sign::Durability::Confirmed));
    // The work directory is in the output directory, on its filesystem; sbsign wrote there.
    assert_eq!(s.work_dir.parent(), Some(out_dir.as_path()));
    assert_eq!(
        fs::metadata(&s.work_dir).unwrap().dev(),
        fs::metadata(&out_dir).unwrap().dev()
    );
    let calls = fake.calls.borrow();
    let sbsign = calls
        .iter()
        .find(|c| c.program == Path::new(SBSIGN))
        .unwrap();
    let pos = sbsign.args.iter().position(|a| a == "--output").unwrap();
    assert!(Path::new(&sbsign.args[pos + 1]).starts_with(&s.work_dir));
    assert_eq!(sbsign.args.last().unwrap(), e.input.as_os_str());
    drop(calls);
    // The staging directory (input) is untouched: no work directory, no signed file there.
    assert_eq!(e.entries(), staging_before);
    assert_eq!(fs::read(&e.input).unwrap(), input_before);
    // The output directory holds exactly the final name and the work directory.
    let work_name = s.work_dir.file_name().unwrap().to_str().unwrap().to_owned();
    let mut expected = vec!["final.efi".to_owned(), work_name];
    expected.sort();
    assert_eq!(names(&out_dir), expected);
    let result = fs::read_to_string(s.work_dir.join(RESULT_MARKER)).unwrap();
    assert!(result.starts_with(&format!("published {} sha256 ", out.display())));
    assert!(result.trim_end().ends_with("durability confirmed"));
}

#[test]
fn output_directory_placement_refuses_before_creating_anything() {
    let check = |e: &Env, out: &Path, expected: Sha256Digest, code: &str| {
        let staging_before = e.entries();
        let dir_before = e.dir.path().read_dir().unwrap().count();
        let out_dir = e.out_dir();
        let out_before = names(&out_dir);
        let fake = Fake::new(Sign::Normal, Verify::Ok);
        let err = e
            .placed(out, expected, &fake, crate::sign::Platform::REAL)
            .unwrap_err();
        assert_eq!(err.code(), code, "{}: {err}", out.display());
        assert!(err.work_dir().is_none(), "{code}");
        assert!(fake.calls.borrow().is_empty(), "{code}: a tool was started");
        assert_eq!(e.entries(), staging_before, "{code}");
        assert_eq!(names(&out_dir), out_before, "{code}");
        assert!(e.dir.path().read_dir().unwrap().count() <= dir_before + 1);
        err
    };
    let e = Env::new();
    let good = e.input_sha256();
    let out_dir = e.out_dir();
    // The name must end in .efi.
    for name in ["final", "final.EFI", "final.efi.tmp"] {
        check(&e, &out_dir.join(name), good, "invalid_path");
    }
    // The output directory must be separate from the input's (neither inside the other).
    check(&e, &e.staging.join("final.efi"), good, "invalid_path");
    let inner = e.staging.join("inner");
    fs::create_dir(&inner).unwrap();
    chmod(&inner, 0o700);
    check(&e, &inner.join("final.efi"), good, "invalid_path");
    let root = e.dir.path().canonicalize().unwrap();
    check(&e, &root.join("final.efi"), good, "invalid_path");
    // The output directory must be safe under the same policy as the input's.
    chmod(&out_dir, 0o770);
    check(&e, &out_dir.join("final.efi"), good, "directory_unsafe");
    chmod(&out_dir, 0o700);
    symlink(&out_dir, root.join("signed-link")).unwrap();
    check(
        &e,
        &root.join("signed-link/final.efi"),
        good,
        "directory_unsafe",
    );
    check(&e, &root.join("absent/final.efi"), good, "directory_unsafe");
    // An existing destination (file or dangling link) is never replaced.
    fs::write(out_dir.join("taken.efi"), "foreign").unwrap();
    check(&e, &out_dir.join("taken.efi"), good, "output_exists");
    assert_eq!(fs::read(out_dir.join("taken.efi")).unwrap(), b"foreign");
    symlink(root.join("nowhere"), out_dir.join("dangling.efi")).unwrap();
    check(&e, &out_dir.join("dangling.efi"), good, "output_exists");
    // The input is not the recorded build output → intermediate_changed, exit class 12,
    // integrity stage, before any work directory or tool.
    let err = check(
        &e,
        &out_dir.join("final.efi"),
        Sha256Digest::of_bytes(b"another build"),
        "intermediate_changed",
    );
    assert_eq!(err.class(), FailureClass::SignFailed);
    assert_eq!(err.stage().name(), "integrity");
    assert!(
        err.to_string().contains("changed after it was recorded"),
        "{err}"
    );
}

#[test]
fn output_directory_placement_keeps_evidence_and_publishes_nothing_on_failure() {
    for (s, v, code) in [
        (Sign::ExtraStderr, Verify::Ok, "sign_output_unexplained"),
        (Sign::TwoEntries, Verify::Ok, "output_signature_count"),
        (Sign::Normal, Verify::Rejected, "signature_rejected"),
        (Sign::OutputGroupWritable, Verify::Ok, "output_not_regular"),
    ] {
        let e = Env::new();
        let out_dir = e.out_dir();
        let out = out_dir.join("final.efi");
        let staging_before = e.entries();
        let fake = Fake::new(s, v);
        let err = e
            .placed(&out, e.input_sha256(), &fake, crate::sign::Platform::REAL)
            .unwrap_err();
        assert_eq!(err.code(), code);
        assert!(!out.exists(), "{code}: published");
        let work = err.work_dir().unwrap();
        assert_eq!(work.parent(), Some(out_dir.as_path()), "{code}");
        assert_eq!(
            fs::read_to_string(work.join(RESULT_MARKER)).unwrap().trim(),
            format!("failed {code}")
        );
        // Only the work directory was added, in the output directory; staging unchanged.
        assert_eq!(names(&out_dir).len(), 1, "{code}");
        assert_eq!(e.entries(), staging_before, "{code}");
    }
}

#[test]
fn output_directory_publication_never_replaces_a_name_that_appears_meanwhile() {
    let e = Env::new();
    let out = e.out_dir().join("final.efi");
    let mut fake = Fake::new(Sign::Normal, Verify::OkAndCreateDestination);
    fake.destination = Some(out.clone());
    let err = e
        .placed(&out, e.input_sha256(), &fake, crate::sign::Platform::REAL)
        .unwrap_err();
    assert_eq!(err.code(), "promotion_failed");
    assert_eq!(fs::read(&out).unwrap(), b"foreign");
    let work = err.work_dir().unwrap();
    assert!(
        work.join(UNVERIFIED_OUTPUT).exists(),
        "verified file kept as evidence"
    );
    assert_eq!(
        fs::read_to_string(work.join(RESULT_MARKER)).unwrap().trim(),
        "failed promotion_failed"
    );
}

#[test]
fn output_directory_placement_flushes_the_output_directory() {
    fn failing_sync(dir: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(format!(
            "simulated fsync failure of {}",
            dir.display()
        )))
    }
    let e = Env::new();
    let out_dir = e.out_dir();
    let out = out_dir.join("final.efi");
    let mut fake = Fake::new(Sign::Normal, Verify::Ok);
    fake.destination = Some(out.clone());
    let s = e
        .placed(
            &out,
            e.input_sha256(),
            &fake,
            crate::sign::Platform {
                sync_dir: failing_sync,
            },
        )
        .unwrap();
    match &s.durability {
        crate::sign::Durability::Unconfirmed { detail } => {
            assert!(
                detail.contains(&format!("simulated fsync failure of {}", out_dir.display())),
                "{detail}"
            );
        }
        other => panic!("expected unconfirmed durability, got {other:?}"),
    }
    assert!(out.exists(), "published, not rolled back");
}

/// Regression: the public `sign` keeps its same-directory placement exactly.
#[test]
fn public_sign_keeps_the_same_directory_placement() {
    let e = Env::new();
    // Output in another directory: refused with the signing code and message, nothing created.
    let other = e.out_dir().join("final.efi");
    let req = SignRequest {
        signed_out: &other,
        ..e.request()
    };
    let before = e.entries();
    let fake = Fake::new(Sign::Normal, Verify::Ok);
    let err = sign(&req, &fake).unwrap_err();
    assert_eq!(err.code(), "invalid_path");
    assert!(
        err.to_string()
            .contains("the output must be in the same directory as the input"),
        "{err}"
    );
    assert!(fake.calls.borrow().is_empty());
    assert_eq!(e.entries(), before);
    assert!(names(&e.out_dir()).is_empty());
    // Success: work directory and output in the input's directory.
    let (r, _) = e.run(Sign::Normal, Verify::Ok);
    let s = r.unwrap();
    assert_eq!(s.work_dir.parent(), Some(e.staging.as_path()));
    assert_eq!(s.path, e.output);
    assert!(names(&e.out_dir()).is_empty());
}

/// `sign` and `verify_signature` use the same strict `.sbat` validation as `inspect`. An
/// image with the dracut 108 merge defect is refused before `sbsign` (input) and before `sbverify`
/// (structure stage).
#[test]
fn malformed_sbat_is_refused_by_sign_and_verify() {
    let f44 = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
        .with_sbat(&common::f44_shaped_sbat())
        .build();
    refused(&Env::with_input(&f44), "input_invalid");
    assert_eq!(
        verify_code(&signed_bytes(&f44, 1), Verify::Ok),
        ("image_structure_invalid", 0)
    );
    // A UKI without its systemd-stub record.
    let no_stub = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
        .with_sbat(b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n")
        .build();
    refused(&Env::with_input(&no_stub), "input_invalid");
    assert_eq!(
        verify_code(&signed_bytes(&no_stub, 1), Verify::Ok),
        ("image_structure_invalid", 0)
    );
}
