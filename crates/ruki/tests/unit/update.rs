// `ruki update` with a fake build producer; the lock, ledger, journal, reconciliation and
// placement on a temporary ESP are real.

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::Duration;

use rukibldr::exec::SystemRunner;
use rukibootmgr::siglist::CERT_X509;
use rukibootmgr::system::SystemRoot;
use rukibootmgr::trust::{IMAGE_SECURITY_DATABASE, SHIM_LOCK};
use rukibootmgr::vars::{MemoryReader, VarId};

use super::*;
use crate::build::BuildHost;
use crate::keys::SetupHost;
use crate::state::StatePaths;
use crate::state::store::{Policy, pending_intents_locked};

pub(crate) struct Fake {
    pub(crate) builds: Cell<u32>,
    pub(crate) fail: Option<&'static str>,
    pub(crate) bytes: Vec<u8>,
}

impl Fake {
    pub(crate) fn new() -> Self {
        Self {
            builds: Cell::new(0),
            fail: None,
            bytes: (0..2_000_000u32).map(|i| (i % 251) as u8).collect(),
        }
    }
}

impl Producer for Fake {
    fn build_signed(
        &self,
        _kver: &KernelRelease,
        _build: BuildId,
        dirs: &ArtifactDirs,
        _cfg: &RukiConfig,
        _profile: Option<&crate::tpm::profile::Profile>,
    ) -> Result<PathBuf, UpdateFailure> {
        self.builds.set(self.builds.get() + 1);
        if let Some(code) = self.fail {
            return Err(UpdateFailure::new(
                code,
                "build",
                "dracut failed",
                ExitStatus::BuildFailed,
            ));
        }
        assert!(!dirs.staging.exists(), "staging must be left to the build");
        let out = dirs.out.join(ARTIFACT_NAME);
        fs::write(&out, &self.bytes).unwrap();
        Ok(out)
    }

    fn verify(
        &self,
        _lock: &StateLock,
        image: &Path,
        kver: &KernelRelease,
        build: BuildId,
        _cfg: &RukiConfig,
    ) -> Result<VerifiedArtifact, UpdateFailure> {
        let bytes = fs::read(image).map_err(|e| {
            UpdateFailure::new(
                "artifact_unreadable",
                "verification",
                e.to_string(),
                ExitStatus::UkiInvalid,
            )
        })?;
        Ok(VerifiedArtifact {
            source: image.to_path_buf(),
            sha256: Sha256Digest::of_bytes(&bytes),
            size: bytes.len() as u64,
            kver: kver.clone(),
            build,
        })
    }
}

pub(crate) struct World {
    pub(crate) _state: tempfile::TempDir,
    pub(crate) esp_dir: tempfile::TempDir,
    pub(crate) paths: StatePaths,
    pub(crate) policy: Policy,
    pub(crate) esp: EspTarget,
}

pub(crate) fn split_dev(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (u32::try_from(major).unwrap(), u32::try_from(minor).unwrap())
}

pub(crate) fn world() -> World {
    let state = tempfile::tempdir().unwrap();
    let uid = fs::metadata(state.path()).unwrap().uid();
    let esp_dir = match std::env::var_os("RUKI_PLACE_TEST_DIR") {
        Some(base) => tempfile::tempdir_in(base).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    fs::create_dir(esp_dir.path().join("EFI")).unwrap();
    let dev = fs::metadata(esp_dir.path()).unwrap().dev();
    World {
        paths: StatePaths {
            dir: state.path().join("lib"),
            lock_dir: state.path().join("run"),
        },
        policy: Policy::test_owner(uid),
        esp: EspTarget {
            mount: esp_dir.path().to_path_buf(),
            device: split_dev(dev),
            partuuid: None,
        },
        _state: state,
        esp_dir,
    }
}

pub(crate) fn lock(w: &World) -> StateLock {
    StateLock::acquire_with(&w.paths, w.policy, Duration::ZERO).unwrap()
}

pub(crate) fn kver() -> KernelRelease {
    "7.3.6-300.fc45.x86_64".parse().unwrap()
}

pub(crate) fn token() -> EntryToken {
    "fedcba9876543210fedcba9876543210".parse().unwrap()
}

pub(crate) fn cfg() -> RukiConfig {
    RukiConfig {
        signing_key: "/etc/ruki/keys/uki-signing.key".into(),
        signing_cert: "/etc/ruki/keys/uki-signing.crt".into(),
        signing_cert_sha256: Sha256Digest::of_bytes(b"cert"),
        health: crate::config::HealthPolicy::default(),
        tpm: crate::config::TpmConfig::default(),
    }
}

pub(crate) fn inputs(tag: &str) -> Inputs {
    Inputs::from_items(vec![
        value_item("kver", "7.3.6-300.fc45.x86_64"),
        value_item("t", tag),
    ])
}

pub(crate) fn core(
    w: &World,
    l: &StateLock,
    i: &Inputs,
    p: &Fake,
) -> Result<CoreResult, UpdateFailure> {
    update_core(l, &w.esp, &token(), &kver(), i, &cfg(), p)
}

pub(crate) fn ledger(l: &StateLock) -> Ledger {
    l.open_ledger().unwrap()
}

pub(crate) fn esp_file(w: &World, p: &EspPath) -> PathBuf {
    w.esp_dir.path().join("EFI/ruki").join(p.file_name())
}

#[test]
fn builds_installs_and_records_the_fingerprint() {
    let w = world();
    let l = lock(&w);
    let p = Fake::new();
    let i = inputs("a");
    let r = core(&w, &l, &i, &p).unwrap();
    assert_eq!(r.action, Action::Built);
    assert_eq!(p.builds.get(), 1);
    let rec = ledger(&l).get(&r.build).cloned().unwrap();
    assert_eq!(rec.state, BuildState::Installed);
    assert_eq!(rec.inputs, Some(i.digest));
    assert_eq!(rec.sha256, Some(Sha256Digest::of_bytes(&p.bytes)));
    assert_eq!(fs::read(esp_file(&w, &r.esp_path)).unwrap(), p.bytes);
    assert!(pending_intents_locked(&l).unwrap().is_empty());
    // The artifact stays in Ruki's own directory, and no staging directory was invented.
    let dirs = l.artifact_dirs(&r.build).unwrap();
    assert!(dirs.out.join(ARTIFACT_NAME).is_file());
    assert!(!dirs.staging.exists());
}

#[test]
fn unchanged_inputs_are_up_to_date_and_build_nothing() {
    let w = world();
    let l = lock(&w);
    let p = Fake::new();
    let first = core(&w, &l, &inputs("a"), &p).unwrap();
    let g = ledger(&l).generation;
    let again = core(&w, &l, &inputs("a"), &p).unwrap();
    assert_eq!(again.action, Action::UpToDate);
    assert_eq!(again.build, first.build);
    assert_eq!(p.builds.get(), 1, "no second build");
    assert_eq!(ledger(&l).records().count(), 1, "no duplicate record");
    assert_eq!(ledger(&l).generation, g, "nothing committed");
}

#[test]
fn a_rejected_or_failed_build_is_never_rebuilt_from_the_same_inputs() {
    for state in [
        BuildState::Rejected,
        BuildState::FellBack,
        BuildState::NotConfirmed,
        BuildState::Mismatch,
    ] {
        let w = world();
        let l = lock(&w);
        let p = Fake::new();
        let first = core(&w, &l, &inputs("a"), &p).unwrap();
        // Force the state the lifecycle would have reached (rollback or a failed trial).
        let mut led = ledger(&l);
        let base = led.generation;
        let mut rec = led.get(&first.build).cloned().unwrap();
        rec.state = state;
        let mut fresh = Ledger::new();
        fresh.generation = led.generation;
        for r in led.records().filter(|r| r.id != first.build) {
            fresh.insert(r.clone()).unwrap();
        }
        fresh.insert(rec).unwrap();
        led = fresh;
        l.commit(base, &mut led).unwrap();
        let again = core(&w, &l, &inputs("a"), &p).unwrap();
        assert_eq!(again.action, Action::UpToDate, "{state}");
        assert_eq!(p.builds.get(), 1, "{state}: no second build");
    }
}

#[test]
fn changed_inputs_are_never_treated_as_unchanged() {
    let w = world();
    let l = lock(&w);
    let p = Fake::new();
    let a = core(&w, &l, &inputs("a"), &p).unwrap();
    // Same artifact bytes, other inputs: a new build with its own id and ESP name.
    let b = core(&w, &l, &inputs("b"), &p).unwrap();
    assert_eq!(b.action, Action::Built);
    assert_ne!(a.build, b.build);
    assert_ne!(a.esp_path, b.esp_path);
    assert_eq!(p.builds.get(), 2);
    assert_eq!(ledger(&l).records().count(), 2);
}

#[test]
fn a_build_failure_is_recorded_durably_and_closes_the_intent() {
    let w = world();
    let l = lock(&w);
    let mut p = Fake::new();
    p.fail = Some("dracut_failed");
    let i = inputs("a");
    let mut f = core(&w, &l, &i, &p).unwrap_err();
    assert_eq!(f.code, "dracut_failed");
    assert!(f.build.is_some());
    assert_eq!(
        pending_intents_locked(&l).unwrap().len(),
        1,
        "until recorded"
    );
    record_failure(&l, &kver(), &mut f);
    assert_eq!(f.aux.recorded, Ok(()));
    assert!(pending_intents_locked(&l).unwrap().is_empty());
    let led = ledger(&l);
    let rec = led.failure(&kver()).unwrap();
    assert_eq!(rec.code.as_str(), "dracut_failed");
    assert_eq!(rec.stage.as_str(), "build");
    assert_eq!(rec.build, f.build);
    assert_eq!(rec.inputs, Some(i.digest));
    assert_eq!(
        led.records().count(),
        0,
        "a failed build is never a ledger build"
    );
    // A later success clears it.
    p.fail = None;
    core(&w, &l, &i, &p).unwrap();
    assert!(clear_failure(&l, &kver()).unwrap());
    assert!(ledger(&l).failure(&kver()).is_none());
}

#[test]
fn an_interrupted_build_is_reconciled_as_build_interrupted() {
    let w = world();
    let l = lock(&w);
    let id: BuildId = "0123456789abcdef0123456789abcdef".parse().unwrap();
    let i = inputs("a");
    l.open_ledger().unwrap();
    l.record_intent(&Intent::Build {
        build: id,
        kver: kver(),
        inputs: i.digest,
    })
    .unwrap();
    let dirs = l.artifact_dirs(&id).unwrap();
    fs::write(dirs.out.join("partial"), b"x").unwrap();
    // Next run: reconciliation.
    let notes = reconcile_pending(&l, &w.esp).unwrap();
    assert!(notes[0].contains("interrupted"), "{notes:?}");
    assert!(pending_intents_locked(&l).unwrap().is_empty());
    let f = ledger(&l).failure(&kver()).cloned().unwrap();
    assert_eq!(f.code.as_str(), "build_interrupted");
    assert_eq!(f.build, Some(id));
    assert!(dirs.out.join("partial").exists(), "evidence kept");
    // And a fresh build then succeeds with a new id.
    let r = core(&w, &l, &i, &Fake::new()).unwrap();
    assert_ne!(r.build, id);
}

#[test]
fn a_recorded_failure_is_not_overwritten_by_reconciliation() {
    let w = world();
    let l = lock(&w);
    let mut p = Fake::new();
    p.fail = Some("dracut_failed");
    let mut f = core(&w, &l, &inputs("a"), &p).unwrap_err();
    // Crash after recording the failure but before completing the intent.
    let seq = f.aux.intent.take().unwrap();
    record_failure(&l, &kver(), &mut f);
    assert_eq!(pending_intents_locked(&l).unwrap().len(), 1);
    let notes = reconcile_pending(&l, &w.esp).unwrap();
    assert!(
        notes[0].contains("already recorded"),
        "{notes:?} (intent #{seq})"
    );
    assert_eq!(
        ledger(&l).failure(&kver()).unwrap().code.as_str(),
        "dracut_failed"
    );
}

#[test]
fn a_signed_but_uninstalled_build_is_resumed_not_rebuilt() {
    let w = world();
    let l = lock(&w);
    let p = Fake::new();
    let i = inputs("a");
    // State after a crash between the `signed` commit and installation.
    let id: BuildId = "00112233445566778899aabbccddeeff".parse().unwrap();
    let dirs = l.artifact_dirs(&id).unwrap();
    fs::write(dirs.out.join(ARTIFACT_NAME), &p.bytes).unwrap();
    let mut led = l.open_ledger().unwrap();
    let base = led.generation;
    let mut rec = BuildRecord::new(id, kver(), BuildState::Signed);
    rec.sha256 = Some(Sha256Digest::of_bytes(&p.bytes));
    rec.size = Some(p.bytes.len() as u64);
    rec.inputs = Some(i.digest);
    led.insert(rec).unwrap();
    l.commit(base, &mut led).unwrap();
    let r = core(&w, &l, &i, &p).unwrap();
    assert_eq!(r.action, Action::Resumed);
    assert_eq!(r.build, id);
    assert_eq!(p.builds.get(), 0);
    assert_eq!(ledger(&l).get(&id).unwrap().state, BuildState::Installed);
    // A resumed artifact that changed is refused, never installed.
    let w2 = world();
    let l2 = lock(&w2);
    let dirs = l2.artifact_dirs(&id).unwrap();
    fs::write(dirs.out.join(ARTIFACT_NAME), b"tampered").unwrap();
    let mut led = l2.open_ledger().unwrap();
    let base = led.generation;
    let mut rec = BuildRecord::new(id, kver(), BuildState::Signed);
    rec.sha256 = Some(Sha256Digest::of_bytes(&p.bytes));
    rec.inputs = Some(i.digest);
    led.insert(rec).unwrap();
    l2.commit(base, &mut led).unwrap();
    assert_eq!(core(&w2, &l2, &i, &p).unwrap_err().code, "artifact_changed");
}

#[test]
fn a_missing_or_replaced_esp_file_is_refused_not_rebuilt() {
    let w = world();
    let l = lock(&w);
    let p = Fake::new();
    let r = core(&w, &l, &inputs("a"), &p).unwrap();
    let path = esp_file(&w, &r.esp_path);
    fs::write(path.with_extension("bak"), b"").unwrap();
    fs::remove_file(&path).unwrap();
    let e = core(&w, &l, &inputs("a"), &p).unwrap_err();
    assert_eq!(e.code, "installed_file_missing");
    fs::write(&path, b"someone else").unwrap();
    let e = core(&w, &l, &inputs("a"), &p).unwrap_err();
    assert_eq!(e.code, "installed_file_mismatch");
    assert_eq!(fs::read(&path).unwrap(), b"someone else", "left untouched");
    assert_eq!(p.builds.get(), 1);
}

#[test]
fn the_fingerprint_is_canonical_and_order_sensitive() {
    let a = Inputs::from_items(vec![value_item("x", "1"), value_item("y", "2")]);
    let b = Inputs::from_items(vec![value_item("x", "1"), value_item("y", "2")]);
    let c = Inputs::from_items(vec![value_item("x", "1"), value_item("y", "3")]);
    let absent = Inputs::from_items(vec![InputItem {
        name: "crypttab".into(),
        path: Some("/etc/crypttab".into()),
        digest: None,
    }]);
    let empty = Inputs::from_items(vec![InputItem {
        name: "crypttab".into(),
        path: Some("/etc/crypttab".into()),
        digest: Some(Sha256Digest::of_bytes(b"")),
    }]);
    assert_eq!(a.digest, b.digest);
    assert_ne!(a.digest, c.digest);
    assert_ne!(absent.digest, empty.digest, "absent and empty differ");
}

/// 0x30 + 18 bytes.
const DER_B64: &str = "MBEAAQIDBAUGBwgJCgsMDQ4PEA==";

fn der() -> Vec<u8> {
    crate::keys::base64_decode(DER_B64).unwrap()
}

fn x509_list(der: &[u8]) -> Vec<u8> {
    let size = 28 + 16 + der.len();
    let mut v = CERT_X509.as_bytes().to_vec();
    v.extend_from_slice(&(size as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&((16 + der.len()) as u32).to_le_bytes());
    v.extend_from_slice(&[0u8; 16]);
    v.extend_from_slice(der);
    v
}

struct Sys {
    root: tempfile::TempDir,
    uid: u32,
}

impl Sys {
    fn p(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel.trim_start_matches('/'))
    }

    fn write(&self, rel: &str, bytes: &[u8], mode: u32) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn cfg(&self) -> RukiConfig {
        let pem = fs::read(self.p("/etc/ruki/keys/uki-signing.crt")).unwrap();
        RukiConfig {
            signing_key: self.p("/etc/ruki/keys/uki-signing.key"),
            signing_cert: self.p("/etc/ruki/keys/uki-signing.crt"),
            signing_cert_sha256: Sha256Digest::of_bytes(&pem),
            health: crate::config::HealthPolicy::default(),
            tpm: crate::config::TpmConfig::default(),
        }
    }

    fn env(&self, vars: MemoryReader) -> Environment {
        Environment::new(SystemRoot::with_root(self.root.path()), Box::new(vars))
            .with_build_host(BuildHost {
                runner: Box::new(SystemRunner),
                dracut: self.p("/usr/bin/dracut"),
                stub: self.p("/usr/lib/systemd/boot/efi/linuxx64.efi.stub"),
                modules_dir: self.p("/usr/lib/modules"),
                etc_kernel_cmdline: self.p("/etc/kernel/cmdline"),
                ukify_dirs: vec![],
                proc_status: self.p("/proc-status"),
                invoking_uid: None,
            })
            .with_setup_host(SetupHost {
                config: self.p("/etc/ruki/ruki.conf"),
                key_dir: self.p("/etc/ruki/keys"),
                openssl: self.p("/usr/bin/openssl"),
                owner: self.uid,
            })
    }
}

fn sys() -> Sys {
    let root = tempfile::tempdir().unwrap();
    let uid = fs::metadata(root.path()).unwrap().uid();
    let s = Sys { root, uid };
    for d in ["/etc", "/etc/ruki"] {
        fs::create_dir_all(s.p(d)).unwrap();
        fs::set_permissions(s.p(d), fs::Permissions::from_mode(0o755)).unwrap();
    }
    s.write(
        "/etc/ruki/keys/uki-signing.key",
        b"PRIVATE (never read)",
        0o400,
    );
    fs::set_permissions(s.p("/etc/ruki/keys"), fs::Permissions::from_mode(0o700)).unwrap();
    let pem = format!("-----BEGIN CERTIFICATE-----\n{DER_B64}\n-----END CERTIFICATE-----\n");
    s.write("/etc/ruki/keys/uki-signing.crt", pem.as_bytes(), 0o644);
    let c = s.cfg();
    s.write(
        "/etc/ruki/ruki.conf",
        crate::config::render(&c).as_bytes(),
        0o644,
    );
    s.write(
        "/usr/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz",
        b"kernel",
        0o644,
    );
    s.write(
        "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
        b"stub",
        0o644,
    );
    s.write("/usr/bin/dracut", b"#!/bin/sh", 0o755);
    s.write("/etc/kernel/cmdline", b"root=UUID=x ro", 0o644);
    s.write("/usr/lib/dracut/dracut.conf.d/01-dist.conf", b"a", 0o644);
    s
}

fn enrolled() -> MemoryReader {
    MemoryReader::new()
        .with_var(
            VarId::new("MokListRT", SHIM_LOCK).unwrap(),
            6,
            &x509_list(&der()),
        )
        .with_var(
            VarId::new("db", IMAGE_SECURITY_DATABASE).unwrap(),
            7,
            &x509_list(b"0other-ca"),
        )
}

#[test]
fn prepare_accepts_a_complete_enrolled_setup() {
    let s = sys();
    let (cfg, inputs, enr) = prepare(&s.env(enrolled()), &kver()).unwrap();
    assert_eq!(cfg, s.cfg());
    assert_eq!(enr, "enrolled");
    let names: Vec<&str> = inputs.items.iter().map(|i| i.name.as_str()).collect();
    // Upgrading Ruki itself must not make every build look stale.
    assert!(!names.contains(&"ruki"), "{names:?}");
    for n in [
        "kernel_image",
        "kernel_modules_dep",
        "stub",
        "dracut",
        "kernel_cmdline",
        "crypttab",
        "dracut_conf",
        "dracut_conf_d",
        "signing_cert_sha256",
    ] {
        assert!(names.contains(&n), "{n} missing from {names:?}");
    }
}

#[test]
fn every_relevant_input_changes_the_fingerprint() {
    let s = sys();
    let base = prepare(&s.env(enrolled()), &kver()).unwrap().1.digest;
    for (rel, bytes) in [
        ("/etc/kernel/cmdline", b"root=UUID=y ro".as_slice()),
        ("/etc/crypttab", b"luks-x UUID=y none".as_slice()),
        (
            "/etc/dracut.conf.d/90-local.conf",
            b"add_drivers+=\" x \"".as_slice(),
        ),
        (
            "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
            b"stub2".as_slice(),
        ),
        (
            "/usr/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz",
            b"kernel2".as_slice(),
        ),
        (
            "/usr/lib/modules/7.3.6-300.fc45.x86_64/modules.dep",
            b"x.ko:".as_slice(),
        ),
    ] {
        let s = sys();
        s.write(rel, bytes, 0o644);
        let d = prepare(&s.env(enrolled()), &kver()).unwrap().1.digest;
        assert_ne!(d, base, "{rel}");
    }
}

#[test]
fn an_active_uki_direct_plugin_is_refused_and_a_masked_one_is_not() {
    let s = sys();
    s.write(
        "/usr/lib/kernel/install.d/99-uki-uefi-setup.install",
        b"#!/bin/sh\n",
        0o755,
    );
    let e = prepare(&s.env(enrolled()), &kver()).unwrap_err();
    assert_eq!((e.code, e.stage), ("uki_direct_active", "conflict"));
    assert!(e.message.contains("/dev/null"));
    std::fs::create_dir_all(s.p("/etc/kernel/install.d")).unwrap();
    std::os::unix::fs::symlink(
        "/dev/null",
        s.p("/etc/kernel/install.d/99-uki-uefi-setup.install"),
    )
    .unwrap();
    assert!(prepare(&s.env(enrolled()), &kver()).is_ok());
}

#[test]
fn prepare_fails_closed() {
    // Enrolled is someone else's certificate only.
    let s = sys();
    let other = MemoryReader::new().with_var(
        VarId::new("MokListRT", SHIM_LOCK).unwrap(),
        6,
        &x509_list(b"0vendor"),
    );
    assert_eq!(
        prepare(&s.env(other), &kver()).unwrap_err().code,
        "cert_not_enrolled"
    );
    // Not booted through shim: no MokListRT.
    let s = sys();
    assert_eq!(
        prepare(&s.env(MemoryReader::new()), &kver())
            .unwrap_err()
            .code,
        "cert_not_enrolled"
    );
    // Queued with mokutil but not confirmed.
    let s = sys();
    let pending = MemoryReader::new().with_var(
        VarId::new("MokNew", SHIM_LOCK).unwrap(),
        7,
        &x509_list(&der()),
    );
    assert_eq!(
        prepare(&s.env(pending), &kver()).unwrap_err().code,
        "cert_enrollment_pending"
    );
    // Revoked.
    let s = sys();
    let revoked = enrolled().with_var(
        VarId::new("MokListXRT", SHIM_LOCK).unwrap(),
        6,
        &x509_list(&der()),
    );
    assert_eq!(
        prepare(&s.env(revoked), &kver()).unwrap_err().code,
        "cert_revoked"
    );
    // Configuration and key material.
    let s = sys();
    fs::remove_file(s.p("/etc/ruki/ruki.conf")).unwrap();
    let e = prepare(&s.env(enrolled()), &kver()).unwrap_err();
    assert_eq!((e.code, e.stage), ("config_missing", "config"));
    let s = sys();
    fs::set_permissions(
        s.p("/etc/ruki/ruki.conf"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "config_unsafe"
    );
    let s = sys();
    fs::set_permissions(
        s.p("/etc/ruki/keys/uki-signing.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "key_unsafe"
    );
    let s = sys();
    fs::set_permissions(s.p("/etc/ruki/keys"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "key_unsafe"
    );
    let s = sys();
    fs::remove_file(s.p("/etc/ruki/keys/uki-signing.key")).unwrap();
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "key_missing"
    );
    let s = sys();
    s.write(
        "/etc/ruki/keys/uki-signing.crt",
        format!("-----BEGIN CERTIFICATE-----\n{DER_B64}\n-----END CERTIFICATE-----\n\n").as_bytes(),
        0o644,
    );
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "cert_pin_mismatch"
    );
    let s = sys();
    fs::remove_file(s.p("/usr/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz")).unwrap();
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "kernel_missing"
    );
    let s = sys();
    fs::remove_file(s.p("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")).unwrap();
    assert_eq!(
        prepare(&s.env(enrolled()), &kver()).unwrap_err().code,
        "input_missing"
    );
}

/// A signer stays "fresh" (TPM2 enrollment without a PIN) only while every UKI it signed used the
/// TPM2 profile: the first build without the profile clears the mark for good.
#[test]
fn the_first_build_without_the_tpm2_profile_ends_the_signing_keys_freshness() {
    use crate::state::{SignerPhase, SignerRecord};
    let w = world();
    let l = lock(&w);
    let p = Fake::new();
    let cert = cfg().signing_cert_sha256;
    let mut led = ledger(&l);
    let base = led.generation;
    led.set_signer(SignerRecord {
        cert,
        hardened: true,
        phase: SignerPhase::Active,
    });
    l.commit(base, &mut led).unwrap();
    let hardened = |l: &StateLock| ledger(l).signer(&cert).unwrap().hardened;
    let with_profile = |tag: &str| {
        let mut i = inputs(tag);
        i.profile = Some(crate::tpm::profile::Profile {
            cmdline: "root=/dev/mapper/luks-x ro".into(),
            volume_name: "luks-x".into(),
            luks_uuid: "cfaebddf-8541-4fd6-952c-b86bb1810cc7".into(),
        });
        i
    };
    core(&w, &l, &with_profile("a"), &p).unwrap();
    assert!(hardened(&l), "a profiled build keeps the key fresh");
    core(&w, &l, &inputs("b"), &p).unwrap();
    assert!(!hardened(&l), "an unprofiled build ends it");
    core(&w, &l, &with_profile("c"), &p).unwrap();
    assert!(!hardened(&l), "for good");
}

/// The paths Ruki looks for at run time are the ones the packages install
/// (`packaging/install.sh list`, the single list the RPM and `make install` use).
#[test]
fn runtime_paths_are_the_installed_paths() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/install.sh");
    let out = std::process::Command::new("bash")
        .args([script, "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let installed: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|p| format!("/{p}"))
        .collect();
    let plugin = format!("/usr/lib/kernel/install.d/{}", crate::discover::RUKI_PLUGIN);
    assert!(installed.contains(&plugin), "{plugin}");
    let module = crate::tpm::profile::RUKI_DRACUT_MODULE;
    let mut in_module: Vec<&str> = installed
        .iter()
        .filter_map(|p| p.strip_prefix(module)?.strip_prefix('/'))
        .collect();
    in_module.sort_unstable();
    let mut fingerprinted = crate::tpm::profile::RUKI_DRACUT_MODULE_FILES.to_vec();
    fingerprinted.sort_unstable();
    assert_eq!(
        in_module, fingerprinted,
        "every installed module file is fingerprinted"
    );
    // dracut names the module after its directory minus the two-digit order.
    let dir = module.rsplit('/').next().unwrap();
    assert!(dir.len() > 2 && dir.as_bytes()[..2].iter().all(u8::is_ascii_digit));
    assert!(
        crate::tpm::profile::ADD_MODULES.contains(&&dir[2..]),
        "{dir} is not the module Ruki adds"
    );
}
