// Retirement, rollback demotion and garbage collection, with an in-memory firmware store and
// temporary ESP and state directories.

use std::fs;

use rukibldr::{KernelRelease, Sha256Digest};
use rukibootmgr::write::{Fault, MemoryStore, Mutation, StoreError};

use super::*;
use crate::boot::tests::{
    BOOT_A, World, ctx, entry, esp_path, foreign, gid, id, lock, pending, rec, world,
};
use crate::boot::{reconcile_retire, retire_core};
use crate::state::intent::Intent;
use crate::state::{Ledger, StateLock};

fn kv(s: &str) -> KernelRelease {
    s.parse().unwrap()
}

/// Records build `n` for `kver` in `state`, with its file on the "ESP", its artifacts, and (if
/// `index` is given) its entry bytes.
fn put(w: &World, l: &StateLock, n: u8, kver: &str, state: BuildState, index: Option<u16>) {
    let content = vec![n; 1024];
    let path = esp_path(n);
    fs::write(
        w.esp_dir.path().join("EFI/ruki").join(path.file_name()),
        &content,
    )
    .unwrap();
    let dirs = l.artifact_dirs(&id(n)).unwrap();
    fs::write(dirs.out.join("uki.efi"), &content).unwrap();
    let mut ledger = l.open_ledger().unwrap();
    let base = ledger.generation;
    let mut r = BuildRecord::new(id(n), kv(kver), state);
    r.esp_path = Some(path);
    r.sha256 = Some(Sha256Digest::of_bytes(&content));
    r.size = Some(content.len() as u64);
    if let Some(i) = index {
        r.entry = Some(i);
        r.entry_bytes = Some(entry(n));
    }
    ledger.insert(r).unwrap();
    l.commit(base, &mut ledger).unwrap();
}

fn order_bytes(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|i| i.to_le_bytes()).collect()
}

/// Foreign Boot0004/Boot0000, BootCurrent `current`, BootOrder `order`, and every entry the
/// ledger records.
fn store(l: &StateLock, order: &[u16], current: u16) -> MemoryStore {
    let mut s = MemoryStore::new()
        .with_var(gid("BootOrder"), 7, &order_bytes(order))
        .with_var(gid("BootCurrent"), 6, &current.to_le_bytes())
        .with_var(gid("Boot0004"), 7, &foreign())
        .with_var(gid("Boot0000"), 7, &foreign());
    for r in l.open_ledger().unwrap().records() {
        if let (Some(i), Some(b)) = (r.entry, &r.entry_bytes) {
            s = s.with_var(gid(&format!("Boot{i:04X}")), 7, b);
        }
    }
    s
}

fn file_exists(w: &World, n: u8) -> bool {
    w.esp_dir
        .path()
        .join("EFI/ruki")
        .join(esp_path(n).file_name())
        .exists()
}

fn artifacts_exist(w: &World, n: u8) -> bool {
    w.paths
        .dir
        .join("artifacts")
        .join(id(n).to_string())
        .exists()
}

fn plan(l: &StateLock, current: Option<u16>) -> Vec<(u8, &'static str)> {
    let ledger: Ledger = l.open_ledger().unwrap();
    let mut v: Vec<(u8, &'static str)> = gc_plan(&ledger, current, &[])
        .into_iter()
        .map(|(b, r)| {
            let n = (1..=40u8).find(|n| id(*n) == b).unwrap();
            (n, r)
        })
        .collect();
    v.sort_unstable();
    v
}

#[test]
fn gc_keeps_the_good_build_the_running_build_trials_and_one_rollback_target() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Superseded, Some(0x11));
    put(&w, &l, 3, "7.2.11-300.fc45.x86_64", Superseded, Some(0x12));
    put(&w, &l, 4, "7.3.6-300.fc45.x86_64", FellBack, Some(0x13));
    put(&w, &l, 5, "7.4.0-300.fc45.x86_64", FellBack, Some(0x14));
    put(&w, &l, 6, "7.3.8-300.fc45.x86_64", Registered, Some(0x15));
    put(&w, &l, 8, "7.4.1-300.fc45.x86_64", Staged, Some(0x16));
    put(&w, &l, 9, "7.2.0-300.fc45.x86_64", Superseded, Some(0x17));
    put(&w, &l, 10, "7.2.0-300.fc45.x86_64", Retired, None);
    put(&w, &l, 11, "7.4.2-300.fc45.x86_64", Trying, Some(0x18));
    put(&w, &l, 12, "7.4.0-300.fc45.x86_64", Rejected, Some(0x19));
    put(&w, &l, 13, "7.3.0-300.fc45.x86_64", Rejected, Some(0x1a));
    // Build 7's kernel was removed: never a rollback target, and retired.
    put(&w, &l, 7, "7.3.7-300.fc45.x86_64", Superseded, Some(0x1b));
    let mut ledger = l.open_ledger().unwrap();
    let base = ledger.generation;
    ledger.mark_kernel_removed(&kv("7.3.7-300.fc45.x86_64"));
    l.commit(base, &mut ledger).unwrap();

    // Build 9 is running (BootCurrent): kept although it would otherwise be retired.
    assert_eq!(
        plan(&l, Some(0x17)),
        vec![
            (3, "superseded"),
            (4, "failed_trial"),
            (6, "not_newer_than_good"),
            (7, "kernel_removed"),
            (13, "failed_trial"),
        ]
    );
    // Not running any more: build 9 is an older superseded build too.
    assert!(plan(&l, Some(4)).contains(&(9, "superseded")));
    // Kept: 1 good, 2 newest superseded, 5 and 12 newer failures (no automatic retry), 8
    // staged, 11 trying, 10 already retired.
}

#[test]
fn gc_keeps_the_rollback_target_rollback_would_choose_not_the_highest_entry_index() {
    // Regression (found on Fedora 45): several builds of the same kernel; entry indexes are reused, so
    // the most recently superseded build can have the lower index. BootOrder records recency
    // (promotion prepends): 0x05 good, then 0x07 (superseded last), then 0x09 (older).
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.6-300.fc45.x86_64", Good, Some(0x05));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Superseded, Some(0x07));
    put(&w, &l, 3, "7.3.6-300.fc45.x86_64", Superseded, Some(0x09));
    let ledger: Ledger = l.open_ledger().unwrap();
    let names = |v: Vec<(BuildId, &'static str)>| -> Vec<(u8, &'static str)> {
        v.into_iter()
            .map(|(b, r)| ((1..=9u8).find(|n| id(*n) == b).unwrap(), r))
            .collect()
    };
    // With BootOrder: keep 2 (rollback's choice), retire 3, although 3 has the higher index.
    assert_eq!(
        names(gc_plan(&ledger, Some(0x05), &[0x05, 0x07, 0x09, 0x04])),
        vec![(3, "superseded")]
    );
    assert_eq!(
        crate::lifecycle::rollback_choice(&ledger, &[0x05, 0x07, 0x09, 0x04]),
        Some(id(2))
    );
    // Without BootOrder the previous rule applies (highest index among the newest kernel).
    assert_eq!(
        names(gc_plan(&ledger, Some(0x05), &[])),
        vec![(2, "superseded")]
    );
}

#[test]
fn a_rollback_to_a_build_signed_with_another_key_is_flagged_when_a_tpm_slot_exists() {
    use crate::state::{SignerPhase, SignerRecord, TpmRecord};
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.6-300.fc45.x86_64", Good, Some(0x05));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Superseded, Some(0x07));
    let mut ledger: Ledger = l.open_ledger().unwrap();
    let new_key = Sha256Digest::from_bytes([1; 32]);
    let old_key = Sha256Digest::from_bytes([2; 32]);
    ledger.set_signer(SignerRecord {
        cert: new_key,
        hardened: true,
        phase: SignerPhase::Active,
    });
    let base = ledger.generation;
    l.commit(base, &mut ledger).unwrap();
    // Build 2 signed with the old key: no TPM slot yet, so nothing to say.
    let ledger: Ledger = l.open_ledger().unwrap();
    let mut r2 = ledger.get(&id(2)).unwrap().clone();
    r2.cert = Some(old_key);
    let mut fresh = Ledger::new();
    fresh.generation = ledger.generation;
    for r in ledger.records() {
        fresh
            .insert(if r.id == id(2) { r2.clone() } else { r.clone() })
            .unwrap();
    }
    for s in ledger.signers() {
        fresh.set_signer(s.clone());
    }
    assert!(crate::lifecycle::tpm_rollback_note(&fresh, &id(2)).is_none());
    fresh.tpm = Some(Box::new(TpmRecord {
        tpm_slot: Some(3),
        ..TpmRecord::default()
    }));
    let note = crate::lifecycle::tpm_rollback_note(&fresh, &id(2)).unwrap();
    assert!(note.contains("previous key") && note.contains("keyslot 3"));
    // A build signed with the active key is not flagged.
    r2.cert = Some(new_key);
    let mut same = Ledger::new();
    same.insert(r2).unwrap();
    same.set_signer(SignerRecord {
        cert: new_key,
        hardened: true,
        phase: SignerPhase::Active,
    });
    same.tpm = Some(Box::new(TpmRecord {
        tpm_slot: Some(3),
        ..TpmRecord::default()
    }));
    assert!(crate::lifecycle::tpm_rollback_note(&same, &id(2)).is_none());
}

#[test]
fn gc_without_a_good_build_retires_only_removed_kernels() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", FellBack, Some(0x10));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Registered, Some(0x11));
    assert!(plan(&l, None).is_empty());
    let mut ledger = l.open_ledger().unwrap();
    let base = ledger.generation;
    ledger.mark_kernel_removed(&kv("7.3.6-300.fc45.x86_64"));
    l.commit(base, &mut ledger).unwrap();
    assert_eq!(plan(&l, None), vec![(2, "kernel_removed")]);
}

#[test]
fn retirement_removes_the_order_position_entry_file_and_artifacts_in_order() {
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.2.11-300.fc45.x86_64",
        BuildState::Superseded,
        Some(5),
    );
    let s = store(&l, &[5, 4, 0], 4);
    let r = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap();
    assert_eq!(
        r.steps,
        vec![
            "removed_from_boot_order",
            "entry_deleted",
            "file_deleted",
            "artifacts_removed"
        ]
    );
    assert_eq!(
        s.mutations(),
        vec![
            Mutation::Replace("BootOrder".into(), order_bytes(&[4, 0])),
            Mutation::DeleteEntry("Boot0005".into()),
        ]
    );
    assert!(s.data(&gid("Boot0005")).is_none());
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    assert_eq!(s.data(&gid("Boot0000")), Some(foreign()));
    assert!(!file_exists(&w, 2));
    assert!(!artifacts_exist(&w, 2));
    assert_eq!(rec(&l, 2).state, BuildState::Retired);
    assert_eq!(pending(&l), 0);
    // Repeating is a no-op.
    let again = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap();
    assert!(again.steps.is_empty());
    assert_eq!(s.mutations().len(), 2);
}

#[test]
fn an_entry_or_file_that_is_no_longer_rukis_is_never_removed() {
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.2.11-300.fc45.x86_64",
        BuildState::Superseded,
        Some(5),
    );
    // Another tool rewrote Boot0005.
    let s = store(&l, &[5, 4, 0], 4).with_var(gid("Boot0005"), 7, &foreign());
    let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap_err();
    assert_eq!(e.code, "entry_not_owned");
    assert!(s.mutations().is_empty());
    assert!(file_exists(&w, 2));
    assert_eq!(rec(&l, 2).state, BuildState::Superseded);
    assert_eq!(pending(&l), 0);
    // The file was replaced: same refusal for the file, firmware untouched.
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.2.11-300.fc45.x86_64",
        BuildState::Superseded,
        Some(5),
    );
    fs::write(
        w.esp_dir
            .path()
            .join("EFI/ruki")
            .join(esp_path(2).file_name()),
        b"someone else's",
    )
    .unwrap();
    let s = store(&l, &[5, 4, 0], 4);
    let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap_err();
    assert_eq!(e.code, "file_not_owned");
    assert!(s.mutations().is_empty());
}

#[test]
fn retirement_never_empties_boot_order_and_never_touches_a_pending_trial() {
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.2.11-300.fc45.x86_64",
        BuildState::Superseded,
        Some(5),
    );
    let s = store(&l, &[5], 4);
    let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap_err();
    assert_eq!(e.code, "boot_order_would_be_empty");
    assert!(s.mutations().is_empty());
    assert_eq!(rec(&l, 2).state, BuildState::Superseded);
    assert_eq!(pending(&l), 0);
    for (n, st) in [(3, BuildState::Staged), (4, BuildState::Trying)] {
        put(
            &w,
            &l,
            n,
            "7.4.0-300.fc45.x86_64",
            st,
            Some(u16::from(n) + 0x20),
        );
        let s = store(&l, &[4, 0], 4);
        let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(n), "x").unwrap_err();
        assert_eq!(e.code, "invalid_state");
        assert!(s.mutations().is_empty());
    }
}

#[test]
fn an_own_boot_next_on_a_retired_entry_is_cleared_first() {
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.3.6-300.fc45.x86_64",
        BuildState::FellBack,
        Some(5),
    );
    let s = store(&l, &[4, 0], 4).with_var(gid("BootNext"), 7, &[5, 0]);
    let r = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "failed_trial").unwrap();
    assert_eq!(
        s.mutations(),
        vec![
            Mutation::DeleteBootNext,
            Mutation::DeleteEntry("Boot0005".into())
        ]
    );
    assert!(r.steps.contains(&"boot_next_cleared"));
}

#[test]
fn a_failed_firmware_write_keeps_the_intent_and_the_next_run_rolls_forward() {
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.2.11-300.fc45.x86_64",
        BuildState::Superseded,
        Some(5),
    );
    let s = store(&l, &[5, 4, 0], 4);
    // BootOrder is written, then the entry deletion fails with an unknown outcome.
    s.inject(Fault::Ignore);
    let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap_err();
    assert_eq!(e.code, "firmware_readback_mismatch");
    // `Ignore` affected the BootOrder write: nothing changed, the build keeps its state.
    assert_eq!(rec(&l, 2).state, BuildState::Superseded);
    assert_eq!(pending(&l), 1);
    let notes = reconcile_retire(&ctx(&l, &s, BOOT_A), &w.esp).unwrap();
    assert!(notes.iter().any(|n| n.contains("completed")), "{notes:?}");
    assert_eq!(rec(&l, 2).state, BuildState::Retired);
    assert_eq!(s.data(&gid("BootOrder")), Some(order_bytes(&[4, 0])));
    assert!(s.data(&gid("Boot0005")).is_none());
    assert!(!file_exists(&w, 2));
    assert_eq!(pending(&l), 0);
}

#[test]
fn a_crash_after_each_step_rolls_forward_to_the_same_end_state() {
    // State after a crash: the intent is durable and some steps are done.
    for done in 0..=3 {
        let w = world();
        let l = lock(&w);
        put(
            &w,
            &l,
            2,
            "7.2.11-300.fc45.x86_64",
            BuildState::Superseded,
            Some(5),
        );
        let mut s = store(&l, if done >= 1 { &[4, 0] } else { &[5, 4, 0] }, 4);
        if done >= 2 {
            s = MemoryStore::new()
                .with_var(gid("BootOrder"), 7, &order_bytes(&[4, 0]))
                .with_var(gid("BootCurrent"), 6, &[4, 0])
                .with_var(gid("Boot0004"), 7, &foreign())
                .with_var(gid("Boot0000"), 7, &foreign());
        }
        if done >= 3 {
            fs::remove_file(
                w.esp_dir
                    .path()
                    .join("EFI/ruki")
                    .join(esp_path(2).file_name()),
            )
            .unwrap();
        }
        l.record_intent(&Intent::Retire {
            build: id(2),
            index: Some(5),
            file: Some(esp_path(2)),
        })
        .unwrap();
        reconcile_retire(&ctx(&l, &s, BOOT_A), &w.esp).unwrap();
        assert_eq!(rec(&l, 2).state, BuildState::Retired, "after step {done}");
        assert!(s.data(&gid("Boot0005")).is_none());
        assert_eq!(s.data(&gid("BootOrder")), Some(order_bytes(&[4, 0])));
        assert!(!file_exists(&w, 2));
        assert_eq!(pending(&l), 0);
    }
}

#[test]
fn gc_core_retires_the_plan_and_reports_what_it_could_not_retire() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Superseded, Some(0x11));
    put(&w, &l, 3, "7.2.11-300.fc45.x86_64", Superseded, Some(0x12));
    put(&w, &l, 4, "7.3.6-300.fc45.x86_64", FellBack, Some(0x13));
    let s = store(&l, &[0x10, 0x11, 0x12, 4, 0], 0x10)
        // Build 4's entry was overwritten by another tool: it is skipped, never deleted.
        .with_var(gid("Boot0013"), 7, &foreign());
    let done = gc_core(&ctx(&l, &s, BOOT_A), &w.esp).unwrap();
    let retired: Vec<BuildId> = done.retired.iter().map(|r| r.build).collect();
    assert_eq!(retired, vec![id(3)]);
    assert_eq!(done.skipped.len(), 1);
    assert_eq!(done.skipped[0].0, Some(id(4)));
    assert_eq!(done.skipped[0].1, "entry_not_owned");
    assert_eq!(
        s.data(&gid("BootOrder")),
        Some(order_bytes(&[0x10, 0x11, 4, 0]))
    );
    assert_eq!(s.data(&gid("Boot0013")), Some(foreign()));
    assert_eq!(rec(&l, 1).state, Good);
    assert_eq!(rec(&l, 2).state, Superseded);
    // An unreadable BootCurrent refuses the whole collection.
    let unknown = MemoryStore::unavailable();
    assert!(gc_core(&ctx(&l, &unknown, BOOT_A), &w.esp).is_err());
    let _ = StoreError::Io(String::new());
}

#[test]
fn the_candidate_is_the_newest_untried_kernel_not_older_than_good() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Registered, Some(0x11));
    assert_eq!(pick_candidate(&l.open_ledger().unwrap()), None);
    put(&w, &l, 3, "7.3.10-300.fc45.x86_64", Deferred, Some(0x12));
    put(&w, &l, 4, "7.3.9-300.fc45.x86_64", Registered, Some(0x13));
    assert_eq!(pick_candidate(&l.open_ledger().unwrap()), Some(id(3)));
    // A rebuild of the good kernel is a candidate too (changed inputs).
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.8-300.fc45.x86_64", Registered, Some(0x11));
    assert_eq!(pick_candidate(&l.open_ledger().unwrap()), Some(id(2)));
}

#[test]
fn observe_stages_a_deferred_candidate_once_the_next_boot_is_free() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.10-300.fc45.x86_64", Deferred, Some(0x11));
    // BootNext taken by another component: deferred again, nothing written.
    let busy = store(&l, &[0x10, 4, 0], 0x10).with_var(gid("BootNext"), 7, &[4, 0]);
    let d = stage_pending_candidate(&ctx(&l, &busy, BOOT_A), &w.esp)
        .unwrap()
        .unwrap();
    assert!(d.deferral.is_some());
    assert!(busy.mutations().is_empty());
    // Free: staged.
    let s = store(&l, &[0x10, 4, 0], 0x10);
    let d = stage_pending_candidate(&ctx(&l, &s, BOOT_A), &w.esp)
        .unwrap()
        .unwrap();
    assert_eq!(d.action, "staged");
    assert_eq!(s.data(&gid("BootNext")), Some(vec![0x11, 0]));
    assert_eq!(rec(&l, 2).state, Staged);
    // Nothing more while a trial is pending.
    assert!(
        stage_pending_candidate(&ctx(&l, &s, BOOT_A), &w.esp)
            .unwrap()
            .is_none()
    );
}

#[test]
fn newest_kernel_follows_rpm_order() {
    use crate::vercmp::cmp_kver;
    let mut v = [
        "7.3.9-300.fc45.x86_64",
        "7.3.10-300.fc45.x86_64",
        "7.3.10-200.fc45.x86_64",
    ]
    .map(kv);
    v.sort_by(cmp_kver);
    assert_eq!(v[2], kv("7.3.10-300.fc45.x86_64"));
}

use crate::boot::{disable_core, enable_core};

#[test]
fn disable_restores_the_previous_boot_order_and_keeps_everything() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Superseded, Some(0x11));
    put(&w, &l, 3, "7.3.10-300.fc45.x86_64", Staged, Some(0x12));
    let s = store(&l, &[0x10, 0x11, 4, 0], 4).with_var(gid("BootNext"), 7, &[0x12, 0]);
    let d = disable_core(&ctx(&l, &s, BOOT_A), &w.esp, false).unwrap();
    assert_eq!(d.unstaged, vec![id(3)]);
    assert_eq!(d.removed_from_order, vec![0x10, 0x11]);
    assert_eq!(s.data(&gid("BootOrder")), Some(order_bytes(&[4, 0])));
    assert!(s.data(&gid("BootNext")).is_none());
    // Entries, files and records are kept; the ledger says disabled.
    for (n, i) in [(1, 0x10u16), (2, 0x11), (3, 0x12)] {
        assert!(s.data(&gid(&format!("Boot{i:04X}"))).is_some());
        assert!(file_exists(&w, n));
    }
    assert!(l.open_ledger().unwrap().disabled);
    assert_eq!(rec(&l, 1).state, Good);
    assert_eq!(rec(&l, 3).state, Registered);
    // Nothing automatic happens while disabled: no candidate is staged, nothing is retired.
    let before = s.mutations().len();
    let d = stage_pending_candidate(&ctx(&l, &s, BOOT_A), &w.esp)
        .unwrap()
        .unwrap();
    assert_eq!(d.action, "disabled");
    assert!(
        gc_core(&ctx(&l, &s, BOOT_A), &w.esp)
            .unwrap()
            .retired
            .is_empty()
    );
    assert_eq!(s.mutations().len(), before);
    assert!(s.data(&gid("BootNext")).is_none());
    // enable: the Ruki order before `disable` is back: the good build first, the rollback
    // target second, then the others in their order.
    let e = enable_core(&ctx(&l, &s, BOOT_A), &w.esp).unwrap().unwrap();
    assert_eq!(e.build, id(1));
    assert_eq!(
        s.data(&gid("BootOrder")),
        Some(order_bytes(&[0x10, 0x11, 4, 0]))
    );
    assert_eq!(rec(&l, 2).state, Superseded);
    assert!(!l.open_ledger().unwrap().disabled);
    assert_eq!(rec(&l, 1).state, Good);
}

#[test]
fn rollback_finds_the_kept_superseded_build_even_outside_boot_order() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.6-300.fc45.x86_64", Superseded, Some(0x11));
    let s = store(&l, &[0x10, 4, 0], 0x10);
    let d = rollback_core(&ctx(&l, &s, BOOT_A), &w.esp).unwrap();
    assert_eq!(d.build, id(2));
    assert_eq!(s.data(&gid("BootOrder")), Some(order_bytes(&[0x11, 4, 0])));
    assert_eq!(rec(&l, 1).state, Rejected);
    assert_eq!(rec(&l, 2).state, Good);
}

#[test]
fn disable_never_leaves_an_empty_boot_order_and_skips_foreign_bytes() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    let s = store(&l, &[0x10], 0x10);
    let e = disable_core(&ctx(&l, &s, BOOT_A), &w.esp, false).unwrap_err();
    assert_eq!(e.code, "no_other_boot_path");
    assert!(s.mutations().is_empty());
    assert!(!l.open_ledger().unwrap().disabled);
    // An entry at a Ruki index whose bytes changed is not Ruki's: it stays in BootOrder.
    let s = store(&l, &[0x10, 4, 0], 4).with_var(gid("Boot0010"), 7, &foreign());
    let d = disable_core(&ctx(&l, &s, BOOT_A), &w.esp, false).unwrap();
    assert!(d.removed_from_order.is_empty());
    assert_eq!(s.data(&gid("BootOrder")), Some(order_bytes(&[0x10, 4, 0])));
}

#[test]
fn disable_purge_retires_every_build_and_cancels_a_running_trial() {
    use BuildState::*;
    let w = world();
    let l = lock(&w);
    put(&w, &l, 1, "7.3.8-300.fc45.x86_64", Good, Some(0x10));
    put(&w, &l, 2, "7.3.10-300.fc45.x86_64", Trying, Some(0x11));
    put(&w, &l, 3, "7.3.6-300.fc45.x86_64", FellBack, Some(0x12));
    let s = store(&l, &[0x10, 4, 0], 0x11);
    let d = disable_core(&ctx(&l, &s, BOOT_A), &w.esp, true).unwrap();
    assert_eq!(d.trial_cancelled, vec![id(2)]);
    assert_eq!(d.retired.len(), 3, "{:?}", d.not_retired);
    for (n, i) in [(1, 0x10u16), (2, 0x11), (3, 0x12)] {
        assert_eq!(rec(&l, n).state, Retired);
        assert!(s.data(&gid(&format!("Boot{i:04X}"))).is_none());
        assert!(!file_exists(&w, n));
        assert!(!artifacts_exist(&w, n));
    }
    assert_eq!(s.data(&gid("BootOrder")), Some(order_bytes(&[4, 0])));
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    assert_eq!(s.data(&gid("Boot0000")), Some(foreign()));
    // enable afterwards has nothing to restore.
    assert!(enable_core(&ctx(&l, &s, BOOT_A), &w.esp).unwrap().is_none());
}

#[test]
fn a_uki_referenced_by_a_foreign_entry_is_never_retired() {
    use crate::boot::tests::option_for;
    let w = world();
    let l = lock(&w);
    put(
        &w,
        &l,
        2,
        "7.2.11-300.fc45.x86_64",
        BuildState::Superseded,
        Some(5),
    );
    // Someone made their own entry (other description, so other bytes) for Ruki's UKI.
    let theirs = option_for(&esp_path(2), "my manual entry")
        .encode()
        .unwrap();
    let s = store(&l, &[5, 4, 0], 4).with_var(gid("Boot0009"), 7, &theirs);
    let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap_err();
    assert_eq!(e.code, "file_referenced");
    assert!(e.message.contains("Boot0009"), "{}", e.message);
    assert!(s.mutations().is_empty());
    assert!(file_exists(&w, 2));
    assert_eq!(rec(&l, 2).state, BuildState::Superseded);
    assert_eq!(pending(&l), 0);
    // An undecodable entry that contains the file name counts too.
    let mut raw = vec![0xff, 0xff, 0xff];
    raw.extend(
        esp_path(2)
            .file_name()
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    let s = store(&l, &[5, 4, 0], 4).with_var(gid("Boot000A"), 7, &raw);
    let e = retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").unwrap_err();
    assert_eq!(e.code, "file_referenced");
    assert!(s.mutations().is_empty());
    // Without such an entry the same build is retired.
    let s = store(&l, &[5, 4, 0], 4);
    assert!(retire_core(&ctx(&l, &s, BOOT_A), &w.esp, &id(2), "superseded").is_ok());
    assert!(!file_exists(&w, 2));
}
