// The state store: lock, ledger commits, intents and the safety of its directories.

use std::os::unix::fs::{PermissionsExt, symlink};

use rukibldr::{BuildId, KernelRelease};

use super::*;
use crate::state::intent::Intent;
use crate::state::model::{BuildRecord, BuildState};

struct Fixture {
    _dir: tempfile::TempDir,
    paths: StatePaths,
    policy: Policy,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let uid = fs::metadata(dir.path()).unwrap().uid();
    let paths = StatePaths {
        dir: dir.path().join("lib-ruki"),
        lock_dir: dir.path().join("run-ruki"),
    };
    Fixture {
        _dir: dir,
        paths,
        policy: Policy::test_owner(uid),
    }
}

fn lock(f: &Fixture) -> StateLock {
    StateLock::acquire_with(&f.paths, f.policy, Duration::ZERO).unwrap()
}

fn id(n: u8) -> BuildId {
    format!("{n:032x}").parse().unwrap()
}

fn kver() -> KernelRelease {
    "7.3.6-300.fc45.x86_64".parse().unwrap()
}

fn one_record_ledger(l: &mut Ledger) {
    l.insert(BuildRecord::new(id(1), kver(), BuildState::Built))
        .unwrap();
}

#[test]
fn lock_is_exclusive_and_released_on_drop() {
    let f = fixture();
    assert_eq!(lock_status(&f.paths), LockStatus::Absent);
    let held = lock(&f);
    assert_eq!(lock_status(&f.paths), LockStatus::Held);
    let busy = StateLock::acquire_with(&f.paths, f.policy, Duration::from_millis(120)).unwrap_err();
    assert_eq!(busy.code(), "lock_busy");
    drop(held);
    assert_eq!(lock_status(&f.paths), LockStatus::Free);
    let _again = lock(&f);
    let m = fs::metadata(&f.paths.lock_dir).unwrap();
    assert_eq!(m.mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(f.paths.lock_file()).unwrap().mode() & 0o777,
        0o600
    );
}

#[test]
fn open_commit_and_load_round_trip_with_generations() {
    let f = fixture();
    assert!(matches!(
        load_ledger(&f.paths, f.policy),
        LedgerLoad::Absent
    ));
    let l = lock(&f);
    let mut ledger = l.open_ledger().unwrap();
    assert_eq!(ledger.generation, 0);
    for d in [&f.paths.dir, &f.paths.journal()] {
        assert_eq!(fs::metadata(d).unwrap().mode() & 0o777, 0o700);
    }
    one_record_ledger(&mut ledger);
    l.commit(0, &mut ledger).unwrap();
    assert_eq!(ledger.generation, 1);
    assert_eq!(
        fs::metadata(f.paths.ledger()).unwrap().mode() & 0o777,
        0o600
    );
    let LedgerLoad::Present(read) = load_ledger(&f.paths, f.policy) else {
        panic!("ledger not present");
    };
    assert_eq!(read, ledger);
    // A change based on a stale generation is refused and changes nothing.
    let mut stale = read.clone();
    stale.transition(&id(1), BuildState::Signed).unwrap();
    assert_eq!(
        l.commit(0, &mut stale).unwrap_err().code(),
        "stale_generation"
    );
    let LedgerLoad::Present(again) = load_ledger(&f.paths, f.policy) else {
        panic!()
    };
    assert_eq!(again.get(&id(1)).unwrap().state, BuildState::Built);
    l.commit(1, &mut stale).unwrap();
    assert_eq!(stale.generation, 2);
}

#[test]
fn crash_before_rename_keeps_the_old_ledger_and_is_cleaned_up() {
    let f = fixture();
    let l = lock(&f);
    let mut ledger = l.open_ledger().unwrap();
    l.commit(0, &mut ledger).unwrap();
    one_record_ledger(&mut ledger);
    let crashing = l.with_fault(|s| s == Step::LedgerWritten);
    assert_eq!(
        crashing.commit(1, &mut ledger).unwrap_err().code(),
        "injected_fault"
    );
    assert!(f.paths.dir.join(LEDGER_NEW).exists());
    let LedgerLoad::Present(old) = load_ledger(&f.paths, f.policy) else {
        panic!()
    };
    assert_eq!(old.generation, 1);
    assert_eq!(old.records().count(), 0);
    drop(crashing);
    // The next locked open removes the stale temporary file.
    let l = lock(&f);
    let reopened = l.open_ledger().unwrap();
    assert!(!f.paths.dir.join(LEDGER_NEW).exists());
    assert_eq!(reopened.generation, 1);
}

#[test]
fn crash_after_rename_has_committed() {
    let f = fixture();
    let l = lock(&f).with_fault(|s| s == Step::LedgerRenamed);
    let mut ledger = l.open_ledger().unwrap();
    one_record_ledger(&mut ledger);
    assert!(l.commit(0, &mut ledger).is_err());
    let LedgerLoad::Present(now) = load_ledger(&f.paths, f.policy) else {
        panic!()
    };
    assert_eq!(now.generation, 1);
    assert_eq!(now.records().count(), 1);
}

#[test]
fn intents_are_sequenced_durable_and_completed() {
    let f = fixture();
    let l = lock(&f);
    l.open_ledger().unwrap();
    let a = Intent::CreateEntry {
        build: id(1),
        index: 5,
        bytes: vec![1, 2],
    };
    let b = Intent::Retire {
        build: id(1),
        index: Some(5),
        file: None,
    };
    assert_eq!(l.record_intent(&a).unwrap(), 1);
    assert_eq!(l.record_intent(&b).unwrap(), 2);
    let pending = pending_intents(&f.paths, f.policy).unwrap();
    let got: Vec<_> = pending.into_iter().map(|p| p.content.unwrap()).collect();
    assert_eq!(got, vec![(1, a.clone()), (2, b)]);
    l.complete_intent(1).unwrap();
    assert_eq!(pending_intents(&f.paths, f.policy).unwrap().len(), 1);
    assert_eq!(l.complete_intent(1).unwrap_err().code(), "state_io_error");
    // A crash right after writing the intent still leaves it durable and pending.
    let crashing = l.with_fault(|s| s == Step::IntentWritten);
    assert!(crashing.record_intent(&a).is_err());
    let seqs: Vec<u64> = pending_intents(&f.paths, f.policy)
        .unwrap()
        .into_iter()
        .map(|p| p.content.unwrap().0)
        .collect();
    assert_eq!(seqs, vec![2, 3]);
}

#[test]
fn corrupt_or_unsafe_state_is_refused() {
    let f = fixture();
    let l = lock(&f);
    let mut ledger = l.open_ledger().unwrap();
    l.commit(0, &mut ledger).unwrap();
    // Corruption.
    let path = f.paths.ledger();
    let mut text = fs::read_to_string(&path).unwrap();
    text = text.replace("generation 1", "generation 9");
    fs::remove_file(&path).unwrap();
    write_new(&path, &text).unwrap();
    assert!(matches!(
        load_ledger(&f.paths, f.policy),
        LedgerLoad::Failed(StateError::Corrupt { .. })
    ));
    assert_eq!(l.open_ledger().unwrap_err().code(), "state_corrupt");
    // A symbolic link in place of the ledger.
    fs::remove_file(&path).unwrap();
    symlink("/etc/hostname", &path).unwrap();
    assert_eq!(l.open_ledger().unwrap_err().code(), "state_unsafe");
    fs::remove_file(&path).unwrap();
    // Group/other access on the state directory.
    fs::set_permissions(&f.paths.dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(l.open_ledger().unwrap_err().code(), "state_unsafe");
    fs::set_permissions(&f.paths.dir, fs::Permissions::from_mode(0o700)).unwrap();
    // An unexpected file in the journal is reported, never interpreted.
    write_new(&f.paths.journal().join("note.txt"), "x").unwrap();
    let pending = pending_intents(&f.paths, f.policy).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].content.as_ref().unwrap_err().code(),
        "state_unsafe"
    );
}

#[test]
fn a_foreign_owner_is_refused() {
    let f = fixture();
    let l = lock(&f);
    l.open_ledger().unwrap();
    drop(l);
    // Production policy (root) against directories owned by the test user.
    if fs::metadata(&f.paths.dir).unwrap().uid() != 0 {
        assert!(matches!(
            load_ledger(&f.paths, Policy::PRODUCTION),
            LedgerLoad::Failed(StateError::Unsafe { .. })
        ));
        assert_eq!(
            StateLock::acquire(&f.paths, Duration::ZERO)
                .unwrap_err()
                .code(),
            "state_unsafe"
        );
    }
}

#[test]
fn a_renamed_intent_file_is_refused_not_interpreted() {
    let f = fixture();
    let l = lock(&f);
    l.open_ledger().unwrap();
    let a = Intent::Retire {
        build: id(1),
        index: None,
        file: None,
    };
    l.record_intent(&a).unwrap();
    let j = f.paths.journal();
    fs::rename(j.join(intent_file_name(1)), j.join(intent_file_name(9))).unwrap();
    let p = pending_intents(&f.paths, f.policy).unwrap();
    assert_eq!(p[0].content.as_ref().unwrap_err().code(), "state_unsafe");
    // Recording refuses to continue past an unreadable intent.
    assert_eq!(l.record_intent(&a).unwrap_err().code(), "state_unsafe");
}

#[test]
fn commit_refuses_a_ledger_not_derived_from_the_base() {
    let f = fixture();
    let l = lock(&f);
    let mut ledger = l.open_ledger().unwrap();
    l.commit(0, &mut ledger).unwrap();
    // Committed generation is 1; a fresh in-memory ledger (generation 0) claiming base 1 is refused.
    let mut unrelated = Ledger::new();
    assert_eq!(
        l.commit(1, &mut unrelated).unwrap_err().code(),
        "stale_generation"
    );
}
