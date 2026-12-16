// Installation: ledger, journal and reconciliation around real placement on a temporary ESP (or
// inside `RUKI_PLACE_TEST_DIR`).

use std::fs;
use std::os::unix::fs::MetadataExt;

use super::*;
use crate::state::store::{Policy, pending_intents_locked};
use crate::state::{LedgerLoad, StatePaths};

struct World {
    _state: tempfile::TempDir,
    esp_dir: tempfile::TempDir,
    _src: tempfile::TempDir,
    paths: StatePaths,
    policy: Policy,
    esp: EspTarget,
    art: VerifiedArtifact,
    bytes: Vec<u8>,
}

fn world() -> World {
    let state = tempfile::tempdir().unwrap();
    let uid = fs::metadata(state.path()).unwrap().uid();
    let paths = StatePaths {
        dir: state.path().join("lib"),
        lock_dir: state.path().join("run"),
    };
    let esp_dir = match std::env::var_os("RUKI_PLACE_TEST_DIR") {
        Some(base) => tempfile::tempdir_in(base).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    fs::create_dir(esp_dir.path().join("EFI")).unwrap();
    let dev = fs::metadata(esp_dir.path()).unwrap().dev();
    let esp = EspTarget {
        mount: esp_dir.path().to_path_buf(),
        device: split_dev(dev),
        partuuid: None,
    };
    let src = tempfile::tempdir().unwrap();
    let bytes: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    let source = src.path().join("signed.efi");
    fs::write(&source, &bytes).unwrap();
    let art = VerifiedArtifact {
        source,
        sha256: Sha256Digest::of_bytes(&bytes),
        size: bytes.len() as u64,
        kver: "7.3.6-300.fc45.x86_64".parse().unwrap(),
        build: "0123456789abcdef0123456789abcdef".parse().unwrap(),
    };
    World {
        _state: state,
        esp_dir,
        _src: src,
        paths,
        policy: Policy::test_owner(uid),
        esp,
        art,
        bytes,
    }
}

/// Linux `dev_t` → (major, minor), as glibc's `major()`/`minor()`.
fn split_dev(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (u32::try_from(major).unwrap(), u32::try_from(minor).unwrap())
}

fn token() -> EntryToken {
    "fedcba9876543210fedcba9876543210".parse().unwrap()
}

fn lock(w: &World) -> StateLock {
    StateLock::acquire_with(&w.paths, w.policy, Duration::ZERO).unwrap()
}

fn final_file(w: &World) -> PathBuf {
    w.esp_dir.path().join(format!(
        "EFI/ruki/{}-{}-{}.efi",
        token(),
        w.art.kver,
        w.art.build
    ))
}

fn tmp_file(w: &World) -> PathBuf {
    w.esp_dir
        .path()
        .join(format!("EFI/ruki/.tmp-{}", w.art.build))
}

fn ledger(w: &World) -> Ledger {
    match crate::state::store::load_ledger(&w.paths, w.policy) {
        LedgerLoad::Present(l) => l,
        other => panic!("{other:?}"),
    }
}

fn record(w: &World) -> BuildRecord {
    ledger(w).get(&w.art.build).cloned().unwrap()
}

#[test]
fn installs_records_and_closes_the_intent() {
    let w = world();
    let l = lock(&w);
    let i = install_core(&l, &w.esp, &w.art, &token(), None).unwrap();
    assert!(i.durable || cfg!(not(target_os = "linux")));
    assert_eq!(fs::read(final_file(&w)).unwrap(), w.bytes);
    assert!(!tmp_file(&w).exists());
    let r = record(&w);
    assert_eq!(r.state, BuildState::Installed);
    assert_eq!(r.sha256, Some(w.art.sha256));
    assert_eq!(r.size, Some(w.art.size));
    assert_eq!(r.esp_path.as_ref(), Some(&i.esp_path));
    assert!(i.esp_path.as_str().starts_with("\\EFI\\ruki\\"));
    assert_eq!(ledger(&w).generation, i.generation);
    assert!(pending_intents_locked(&l).unwrap().is_empty());
    // The same build again: refused, nothing touched.
    let e = install_core(&l, &w.esp, &w.art, &token(), None).unwrap_err();
    assert_eq!(e.code, "already_recorded");
    assert_eq!(fs::read(final_file(&w)).unwrap(), w.bytes);
}

#[test]
fn a_foreign_file_with_the_final_name_is_never_replaced() {
    let w = world();
    fs::create_dir(w.esp_dir.path().join("EFI/ruki")).unwrap();
    fs::write(final_file(&w), b"foreign").unwrap();
    let l = lock(&w);
    let e = install_core(&l, &w.esp, &w.art, &token(), None).unwrap_err();
    assert_eq!(e.code, "destination_exists");
    assert_eq!(e.status, ExitStatus::Refused);
    assert_eq!(fs::read(final_file(&w)).unwrap(), b"foreign");
    // Truthful state: the build is recorded as signed (verified, not installed), no intent.
    assert_eq!(record(&w).state, BuildState::Signed);
    assert!(pending_intents_locked(&l).unwrap().is_empty());
}

#[test]
fn a_source_that_is_not_the_verified_artifact_fails_and_is_reconciled() {
    let mut w = world();
    w.art.sha256 = Sha256Digest::of_bytes(b"something else");
    let l = lock(&w);
    let e = install_core(&l, &w.esp, &w.art, &token(), None).unwrap_err();
    assert_eq!(e.code, "source_changed");
    assert_eq!(e.status, ExitStatus::InstallFailed);
    assert!(!tmp_file(&w).exists() && !final_file(&w).exists());
    assert!(
        pending_intents_locked(&l).unwrap().is_empty(),
        "{:?}",
        e.reconciled
    );
    assert_eq!(record(&w).state, BuildState::Signed);
}

#[test]
fn a_crash_before_the_rename_is_recovered_by_removing_the_recorded_tmp() {
    for step in [PlaceStep::TmpPartial, PlaceStep::TmpWritten] {
        let w = world();
        let l = lock(&w);
        let e = install_core(&l, &w.esp, &w.art, &token(), Some(step)).unwrap_err();
        assert_eq!(e.code, "interrupted");
        assert!(tmp_file(&w).exists(), "{step:?}");
        assert_eq!(pending_intents_locked(&l).unwrap().len(), 1);
        // Next run: reconciliation removes exactly the recorded tmp and drops the intent.
        let notes = reconcile_pending(&l, &w.esp).unwrap();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(!tmp_file(&w).exists());
        assert!(pending_intents_locked(&l).unwrap().is_empty());
        assert_eq!(record(&w).state, BuildState::Signed);
        // A clean retry installs.
        install_core(&l, &w.esp, &w.art, &token(), None).unwrap();
        assert_eq!(record(&w).state, BuildState::Installed);
    }
}

#[test]
fn a_crash_after_the_rename_is_adopted_only_with_the_expected_hash() {
    let w = world();
    let l = lock(&w);
    let e = install_core(&l, &w.esp, &w.art, &token(), Some(PlaceStep::Renamed)).unwrap_err();
    assert_eq!(e.code, "interrupted");
    assert!(final_file(&w).exists());
    let notes = reconcile_pending(&l, &w.esp).unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("finished an interrupted installation")),
        "{notes:?}"
    );
    let r = record(&w);
    assert_eq!(r.state, BuildState::Installed);
    assert!(r.esp_path.is_some());
    assert!(pending_intents_locked(&l).unwrap().is_empty());
}

#[test]
fn a_replaced_final_file_is_left_untouched_and_blocks_writes() {
    let w = world();
    let l = lock(&w);
    install_core(&l, &w.esp, &w.art, &token(), Some(PlaceStep::Renamed)).unwrap_err();
    fs::remove_file(final_file(&w)).unwrap();
    fs::write(final_file(&w), b"replaced by someone").unwrap();
    let e = reconcile_pending(&l, &w.esp).unwrap_err();
    assert_eq!(e.code, "foreign_or_corrupt_file");
    assert_eq!(fs::read(final_file(&w)).unwrap(), b"replaced by someone");
    assert_eq!(pending_intents_locked(&l).unwrap().len(), 1, "intent kept");
    assert_eq!(record(&w).state, BuildState::Signed);
}

#[test]
fn unknown_pending_intents_are_never_guessed_at() {
    let w = world();
    let l = lock(&w);
    l.open_ledger().unwrap();
    l.record_intent(&Intent::CreateEntry {
        build: w.art.build,
        index: 5,
        bytes: vec![1],
    })
    .unwrap();
    let e = reconcile_pending(&l, &w.esp).unwrap_err();
    assert_eq!(e.code, "unsupported_pending_intent");
    assert_eq!(pending_intents_locked(&l).unwrap().len(), 1);
}
