//! Public callers of `sign` and `verify_signature` cannot relax the root ownership policy: files
//! owned by the (unprivileged) test user are refused before any tool starts or anything is created.

mod common;

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use common::{FIXTURE_BUILD, FIXTURE_KVER, PeBuilder};
use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError};
use rukibldr::sign::{FailureClass, ROOT_UID};
use rukibldr::{
    BuildId, Expectations, KernelRelease, KeyRef, LeafCertificate, Sha256Digest, SignRequest,
    VerifyRequest, sign, verify_signature,
};

const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n";

/// A runner that claims every tool exists and records any attempt to run one.
#[derive(Default)]
struct Recorder {
    calls: RefCell<Vec<CommandSpec>>,
}

impl CommandRunner for Recorder {
    fn program_exists(&self, _program: &Path) -> bool {
        true
    }
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        self.calls.borrow_mut().push(spec.clone());
        panic!("a tool was started for a request the ownership policy must refuse");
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

/// A complete, otherwise valid setup owned by the (non-root) test user.
fn setup() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for d in ["staging", "keys"] {
        fs::create_dir(root.join(d)).unwrap();
        fs::set_permissions(root.join(d), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        root.join("staging/uki.efi"),
        PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build(),
    )
    .unwrap();
    fs::write(root.join("keys/k.pem"), KEY_PEM).unwrap();
    fs::set_permissions(root.join("keys/k.pem"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(root.join("keys/c.pem"), CERT_PEM).unwrap();
    (dir, root)
}

#[test]
fn public_sign_always_requires_root_ownership() {
    let (_d, root) = setup();
    if fs::metadata(&root).unwrap().uid() == ROOT_UID {
        eprintln!("skipped: running as root, files are root-owned");
        return;
    }
    let kver: KernelRelease = FIXTURE_KVER.parse().unwrap();
    let build: BuildId = FIXTURE_BUILD.parse().unwrap();
    let key = KeyRef::File(root.join("keys/k.pem"));
    let cert = LeafCertificate::new(
        root.join("keys/c.pem"),
        Sha256Digest::of_bytes(CERT_PEM.as_bytes()),
    );
    let (input, output) = (root.join("staging/uki.efi"), root.join("staging/out.efi"));
    let req = SignRequest {
        unsigned: &input,
        signed_out: &output,
        key: &key,
        certificate: &cert,
        expectations: Expectations::new(&kver, &build),
    };
    let before = entries(&root.join("staging"));
    let runner = Recorder::default();
    let err = sign(&req, &runner).unwrap_err();
    assert_eq!(err.code(), "directory_unsafe", "{err}");
    assert_eq!(err.class(), FailureClass::Refused);
    assert!(err.to_string().contains("not 0"), "{err}");
    assert!(err.work_dir().is_none());
    assert!(runner.calls.borrow().is_empty());
    assert_eq!(
        entries(&root.join("staging")),
        before,
        "nothing was created"
    );
}

#[test]
fn public_verify_always_requires_root_ownership() {
    let (_d, root) = setup();
    if fs::metadata(&root).unwrap().uid() == ROOT_UID {
        eprintln!("skipped: running as root, files are root-owned");
        return;
    }
    let cert = LeafCertificate::new(
        root.join("keys/c.pem"),
        Sha256Digest::of_bytes(CERT_PEM.as_bytes()),
    );
    let image = root.join("staging/uki.efi");
    let work = root.join("staging");
    let before = entries(&work);
    let runner = Recorder::default();
    let err = verify_signature(
        &VerifyRequest {
            image: &image,
            certificate: &cert,
            work_parent: &work,
        },
        &runner,
    )
    .unwrap_err();
    // The certificate's directory is the first thing checked: not root-owned.
    assert_eq!(err.code(), "certificate_unsafe", "{err}");
    assert_eq!(err.class(), FailureClass::Refused);
    assert!(err.work_dir().is_none());
    assert!(runner.calls.borrow().is_empty());
    assert_eq!(entries(&work), before, "nothing was created");
}
