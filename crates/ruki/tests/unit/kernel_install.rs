// The kernel-install hook's sequence (`ruki update`, then registering and staging) on the cores,
// with the fake build producer of the update tests and an in-memory firmware store.

use std::fs;
use std::os::unix::net::UnixDatagram;

use rukibldr::BuildId;
use rukibootmgr::Observation;
use rukibootmgr::vars::VarReader;
use rukibootmgr::write::{Fault, MemoryStore, Mutation, StoreError};

use super::*;
use crate::boot::tests::{BOOT_A, BOOT_B, boot_id, firmware, foreign, gid, option_for};
use crate::boot::{reconcile_firmware, unstage_core};
use crate::state::intent::Intent;
use crate::state::store::pending_intents_locked;
use crate::state::{BuildRecord, EspPath, Ledger};
use crate::update::tests::{Fake, World, cfg, inputs, lock, token, world};
use crate::update::{Action, UpdateFailure, update_core};

fn kver(n: u8) -> KernelRelease {
    format!("7.3.{n}-300.fc45.x86_64").parse().unwrap()
}

fn ctx<'a>(l: &'a StateLock, s: &'a MemoryStore, boot: &str) -> Ctx<'a> {
    Ctx {
        lock: l,
        store: s,
        boot_id: boot_id(boot),
    }
}

fn entry_for(rec: &BuildRecord, path: &EspPath) -> Vec<u8> {
    option_for(path, &format!("Ruki {}", rec.kver))
        .encode()
        .unwrap()
}

/// What the hook does for `add`: the update, then (only if it produced an installed build)
/// registration and staging.
fn hook(
    w: &World,
    l: &StateLock,
    s: &MemoryStore,
    boot: &str,
    k: &KernelRelease,
    tag: &str,
    producer: &Fake,
) -> Result<(BuildId, Action, Vec<BootDone>), String> {
    let core = update_core(l, &w.esp, &token(), k, &inputs(tag), &cfg(), producer)
        .map_err(|e: UpdateFailure| format!("update:{}", e.code))?;
    let steps = add_after_update(&ctx(l, s, boot), &w.esp, &core.build, &|rec, path| {
        Ok(entry_for(rec, path))
    })
    .map_err(|e| format!("{}:{}", e.stage, e.code))?;
    Ok((core.build, core.action, steps))
}

fn ledger(l: &StateLock) -> Ledger {
    l.open_ledger().unwrap()
}

fn rec(l: &StateLock, b: &BuildId) -> BuildRecord {
    ledger(l).get(b).cloned().unwrap()
}

fn pending(l: &StateLock) -> usize {
    pending_intents_locked(l).unwrap().len()
}

fn actions(steps: &[BootDone]) -> Vec<&'static str> {
    steps.iter().map(|d| d.action).collect()
}

fn set_state(l: &StateLock, b: &BuildId, path: &[BuildState]) {
    let mut led = ledger(l);
    let base = led.generation;
    for st in path {
        led.transition(b, *st).unwrap();
    }
    l.commit(base, &mut led).unwrap();
}

/// Firmware in which every entry the ledger records exists, plus `extra` variables.
fn firmware_with(l: &StateLock, extra: &[(&str, &[u8])]) -> MemoryStore {
    let mut s = firmware();
    for r in ledger(l).records() {
        if let (Some(i), Some(b)) = (r.entry, &r.entry_bytes) {
            s = s.with_var(gid(&format!("Boot{i:04X}")), 7, b);
        }
    }
    for (name, data) in extra {
        s = s.with_var(gid(name), 7, data);
    }
    s
}

#[test]
fn kernel_install_arguments_are_parsed_leniently_and_never_guessed() {
    let a = |v: &[&str]| parse(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    let k = "7.3.6-300.fc45.x86_64";
    assert_eq!(
        a(&[
            "add",
            k,
            "/boot/efi/tok/7.3.6",
            "/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz",
            "/x/initrd"
        ]),
        Ok(Hook::Add {
            kver: k.parse().unwrap(),
            image: Some("/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz".into())
        })
    );
    assert_eq!(
        a(&["add", k]),
        Ok(Hook::Add {
            kver: k.parse().unwrap(),
            image: None
        })
    );
    assert_eq!(
        a(&["remove", k, "/boot/efi/tok/7.3.6"]),
        Ok(Hook::Remove {
            kver: k.parse().unwrap()
        })
    );
    // Other verbs are none of this plugin's business.
    assert_eq!(a(&["inspect", k]), Ok(Hook::Ignored("inspect".into())));
    // Missing or unusable kernel versions are errors, never a default.
    for bad in [
        &[][..],
        &["add"][..],
        &["add", "../etc"][..],
        &["remove", ""][..],
        &["add", "a b"][..],
    ] {
        assert!(a(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_successful_update_is_registered_and_staged_without_touching_boot_order() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let (build, action, steps) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &Fake::new()).unwrap();
    assert_eq!(action, Action::Built);
    assert_eq!(actions(&steps), ["registered", "staged"]);
    let r = rec(&l, &build);
    assert_eq!(
        (r.state, r.entry, r.boot_id),
        (BuildState::Staged, Some(1), boot_id(BOOT_A))
    );
    // Exactly two firmware writes: the new entry and BootNext. Nothing else changed.
    let muts = s.mutations();
    assert_eq!(muts.len(), 2);
    assert!(matches!(&muts[0], Mutation::Create(n, _) if n == "Boot0001"));
    assert_eq!(muts[1], Mutation::Create("BootNext".into(), vec![1, 0]));
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    assert_eq!(pending(&l), 0);
}

#[test]
fn running_the_hook_again_is_a_no_op() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let fake = Fake::new();
    let (build, ..) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &fake).unwrap();
    let generation = ledger(&l).generation;
    // The same kernel and inputs again (dnf reinstall, a repeated kernel-install add).
    for boot in [BOOT_A, BOOT_B] {
        let (again, action, steps) = hook(&w, &l, &s, boot, &kver(6), "a", &fake).unwrap();
        assert_eq!((again, action), (build, Action::UpToDate));
        assert!(steps.is_empty(), "{boot}");
    }
    assert_eq!(fake.builds.get(), 1);
    assert_eq!(s.mutations().len(), 2);
    assert_eq!(ledger(&l).generation, generation);
    assert_eq!(ledger(&l).records().count(), 1);
}

#[test]
fn a_failed_build_registers_and_stages_nothing() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let mut fake = Fake::new();
    fake.fail = Some("dracut_failed");
    assert_eq!(
        hook(&w, &l, &s, BOOT_A, &kver(6), "a", &fake).unwrap_err(),
        "update:dracut_failed"
    );
    assert!(s.mutations().is_empty());
    assert_eq!(
        ledger(&l).records().filter(|r| r.entry.is_some()).count(),
        0
    );
    // The ESP has no file of that build.
    let ruki_dir = w.esp_dir.path().join("EFI/ruki");
    assert!(!ruki_dir.exists() || fs::read_dir(ruki_dir).unwrap().next().is_none());
}

/// Kernel 7.3.6 built, promoted and running by default: `BootOrder` = 0001, 0004, 0000.
fn with_good_build(w: &World, l: &StateLock) -> (BuildId, Vec<u8>) {
    let s = firmware();
    let (good, ..) = hook(w, l, &s, BOOT_A, &kver(6), "a", &Fake::new()).unwrap();
    set_state(l, &good, &[BuildState::Trying, BuildState::Good]);
    (good, vec![1, 0, 4, 0, 0, 0])
}

#[test]
fn a_failed_kernel_update_leaves_the_known_good_boot_path_untouched() {
    let w = world();
    let l = lock(&w);
    let (good, order) = with_good_build(&w, &l);
    let before = rec(&l, &good);
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    // The new kernel's build fails at each stage a producer can fail at.
    for code in [
        "dracut_failed",
        "sign_failed",
        "signature_invalid",
        "uki_invalid",
    ] {
        let mut fake = Fake::new();
        fake.fail = Some(code);
        assert_eq!(
            hook(&w, &l, &s, BOOT_B, &kver(7), code, &fake).unwrap_err(),
            format!("update:{code}")
        );
    }
    assert!(s.mutations().is_empty());
    assert_eq!(s.data(&gid("BootOrder")), Some(order));
    assert!(s.read(&gid("BootNext")).is_missing());
    assert_eq!(rec(&l, &good), before);
    // The good build's file is still on the ESP.
    let file = w
        .esp_dir
        .path()
        .join("EFI/ruki")
        .join(before.esp_path.unwrap().file_name());
    assert!(file.exists());
}

#[test]
fn a_new_kernel_is_only_staged_for_a_trial_and_the_good_build_stays_first() {
    let w = world();
    let l = lock(&w);
    let (good, order) = with_good_build(&w, &l);
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    let (new, _, steps) = hook(&w, &l, &s, BOOT_B, &kver(7), "b", &Fake::new()).unwrap();
    assert_eq!(actions(&steps), ["registered", "staged"]);
    // One-shot only: BootNext points at the new entry, BootOrder still starts with the good one.
    assert_eq!(rec(&l, &new).entry, Some(2));
    assert_eq!(s.data(&gid("BootNext")), Some(vec![2, 0]));
    assert_eq!(s.data(&gid("BootOrder")), Some(order));
    assert_eq!(rec(&l, &good).state, BuildState::Good);
    assert_eq!(rec(&l, &new).state, BuildState::Staged);
}

#[test]
fn staging_is_deferred_rather_than_taking_someone_elses_next_boot() {
    let w = world();
    let l = lock(&w);
    let s = firmware().with_var(gid("BootNext"), 7, &[4, 0]);
    let (build, _, steps) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &Fake::new()).unwrap();
    assert_eq!(actions(&steps), ["registered", "deferred"]);
    assert_eq!(
        steps[1].deferral.as_ref().map(|d| d.0),
        Some("boot_next_present")
    );
    assert_eq!(rec(&l, &build).state, BuildState::Deferred);
    assert_eq!(s.data(&gid("BootNext")), Some(vec![4, 0]));
    // The hook runs again later, when nothing holds BootNext: the same build is staged.
    let free = firmware_with(&l, &[]);
    let (again, action, steps) = hook(&w, &l, &free, BOOT_A, &kver(6), "a", &Fake::new()).unwrap();
    assert_eq!(
        (again, action, actions(&steps)),
        (build, Action::UpToDate, vec!["staged"])
    );
    assert_eq!(
        free.mutations(),
        vec![Mutation::Create("BootNext".into(), vec![1, 0])]
    );
}

#[test]
fn a_newer_kernel_in_the_same_boot_replaces_the_untried_staged_one() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let (first, ..) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &Fake::new()).unwrap();
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    // A second kernel update before any reboot: the next boot must try the newer kernel.
    let (second, _, steps) = hook(&w, &l, &s, BOOT_A, &kver(7), "b", &Fake::new()).unwrap();
    assert_eq!(actions(&steps), vec!["registered", "staged"]);
    assert!(
        steps[1]
            .reconciled
            .iter()
            .any(|n| n.contains("was cancelled")),
        "{:?}",
        steps[1].reconciled
    );
    assert_eq!(s.data(&gid("BootNext")), Some(vec![2, 0]));
    assert_eq!(rec(&l, &first).state, BuildState::Registered);
    assert_eq!(rec(&l, &second).state, BuildState::Staged);
    // BootOrder is never touched by the hook.
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    // The replaced build is no longer the candidate: garbage collection retires it.
    let plan = crate::lifecycle::gc_plan(&ledger(&l), Some(4), &[]);
    assert_eq!(plan, vec![(first, "replaced_candidate")]);
    // An older kernel added afterwards never displaces the newer staged one.
    let (third, _, steps) = hook(&w, &l, &s, BOOT_A, &kver(5), "c", &Fake::new()).unwrap();
    assert_eq!(actions(&steps), vec!["registered", "older_than_trial"]);
    assert_eq!(s.data(&gid("BootNext")), Some(vec![2, 0]));
    assert_eq!(rec(&l, &third).state, BuildState::Registered);
}

#[test]
fn hook_failure_records_are_durable_and_not_repeated() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let (second, ..) = hook(&w, &l, &s, BOOT_A, &kver(7), "b", &Fake::new()).unwrap();
    record_failure(&l, &kver(7), "stage", "another_build_staged", Some(second)).unwrap();
    let led = ledger(&l);
    let f = led.failure(&kver(7)).unwrap();
    assert_eq!(
        (f.stage.as_str(), f.code.as_str(), f.build),
        ("stage", "another_build_staged", Some(second))
    );
    assert!(led.failure(&kver(6)).is_none());
    // Recording the same failure again (the hook re-run) commits nothing new.
    let generation = led.generation;
    record_failure(&l, &kver(7), "stage", "another_build_staged", Some(second)).unwrap();
    assert_eq!(ledger(&l).generation, generation);
    // A different failure replaces it.
    record_failure(
        &l,
        &kver(7),
        "stage",
        "firmware_state_unknown",
        Some(second),
    )
    .unwrap();
    assert_eq!(ledger(&l).generation, generation + 1);
}

#[test]
fn a_build_that_already_had_its_trial_is_never_retried_by_the_hook() {
    use BuildState::{FellBack, Good, Mismatch, NotConfirmed, Preempted, Superseded, Trying};
    let after_trial: [&[BuildState]; 7] = [
        &[Trying],
        &[Trying, Good],
        &[Trying, Good, Superseded],
        &[Trying, NotConfirmed],
        &[FellBack],
        &[Mismatch],
        &[Preempted],
    ];
    for path in after_trial {
        let w = world();
        let l = lock(&w);
        let s = firmware();
        let (build, ..) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &Fake::new()).unwrap();
        set_state(&l, &build, path);
        // A later boot, BootNext consumed, the hook runs again for the same kernel.
        let later = firmware_with(&l, &[]);
        let (_, action, steps) = hook(&w, &l, &later, BOOT_B, &kver(6), "a", &Fake::new()).unwrap();
        assert_eq!(action, Action::UpToDate, "{path:?}");
        assert!(steps.is_empty(), "{path:?}");
        assert!(later.mutations().is_empty(), "{path:?}");
        assert_eq!(rec(&l, &build).state, *path.last().unwrap());
    }
}

#[test]
fn a_failed_firmware_write_is_reported_and_the_next_run_completes_the_work() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    s.inject(Fault::Fail(StoreError::NoSpace("Boot0001".into())));
    assert_eq!(
        hook(&w, &l, &s, BOOT_A, &kver(6), "a", &Fake::new()).unwrap_err(),
        "register:firmware_no_space"
    );
    let build = ledger(&l).records().next().unwrap().id;
    assert_eq!(
        (rec(&l, &build).state, pending(&l)),
        (BuildState::Installed, 0)
    );
    assert!(s.read(&gid("BootNext")).is_missing());
    // A write that reports success but stores nothing is not a registration either.
    let s2 = firmware();
    let (b2, action, _) = {
        s2.inject(Fault::Ignore); // the entry write "succeeds" but nothing is stored
        let e = hook(&w, &l, &s2, BOOT_A, &kver(6), "a", &Fake::new()).unwrap_err();
        assert_eq!(e, "register:firmware_readback_mismatch");
        assert_eq!(rec(&l, &build).state, BuildState::Installed);
        hook(&w, &l, &s2, BOOT_A, &kver(6), "a", &Fake::new())
            .map(|(b, a, st)| (b, a, actions(&st)))
            .unwrap()
    };
    assert_eq!((b2, action), (build, Action::UpToDate));
    assert_eq!(rec(&l, &build).state, BuildState::Staged);
    assert_eq!(s2.data(&gid("BootNext")), Some(vec![1, 0]));
    assert_eq!(pending(&l), 0);
}

#[test]
fn an_interrupted_hook_resumes_where_the_observed_state_says() {
    let w = world();
    let l = lock(&w);
    let fake = Fake::new();
    // Killed after the entry write, before the ledger knew: the intent is still pending.
    let core = update_core(&l, &w.esp, &token(), &kver(6), &inputs("a"), &cfg(), &fake).unwrap();
    let r = rec(&l, &core.build);
    let bytes = entry_for(&r, r.esp_path.as_ref().unwrap());
    l.record_intent(&Intent::CreateEntry {
        build: core.build,
        index: 1,
        bytes: bytes.clone(),
    })
    .unwrap();
    let s = firmware().with_var(gid("Boot0001"), 7, &bytes);
    // The next run reconciles first (as `boot::session` does), then only stages.
    let notes = reconcile_firmware(&l, Some(&s), boot_id(BOOT_A).as_ref()).unwrap();
    assert!(
        notes[0].contains("Boot0001 was already created"),
        "{notes:?}"
    );
    let (_, action, steps) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &fake).unwrap();
    assert_eq!(
        (action, actions(&steps)),
        (Action::UpToDate, vec!["staged"])
    );
    assert_eq!(
        s.mutations(),
        vec![Mutation::Create("BootNext".into(), vec![1, 0])]
    );
    assert_eq!((fake.builds.get(), pending(&l)), (1, 0));
    // Undetermined firmware state stops everything and writes nothing.
    let w = world();
    let l = lock(&w);
    let unknown = firmware().with_observation(gid("BootOrder"), Observation::Invalid("x".into()));
    let e = hook(&w, &l, &unknown, BOOT_A, &kver(6), "a", &Fake::new()).unwrap_err();
    assert_eq!(e, "register:firmware_state_unknown");
    assert!(unknown.mutations().is_empty());
}

#[test]
fn removing_a_kernel_marks_its_builds_and_deletes_nothing() {
    let w = world();
    let l = lock(&w);
    let (good, order) = with_good_build(&w, &l);
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    let (new, ..) = hook(&w, &l, &s, BOOT_B, &kver(7), "b", &Fake::new()).unwrap();
    let before = s.mutations().len();
    let files = |w: &World| {
        fs::read_dir(w.esp_dir.path().join("EFI/ruki"))
            .unwrap()
            .count()
    };
    let n_files = files(&w);

    // The good kernel's package is removed.
    let r = remove_core(&l, &kver(6)).unwrap();
    assert_eq!(r.marked, vec![good]);
    assert_eq!(r.still_bootable, vec![(good, BuildState::Good, Some(1))]);
    let g = rec(&l, &good);
    assert!(g.kernel_removed);
    // Its state, entry, file and BootOrder position are exactly as before: still a boot path.
    assert_eq!((g.state, g.entry), (BuildState::Good, Some(1)));
    assert_eq!(files(&w), n_files);
    assert_eq!(s.mutations().len(), before);
    assert_eq!(s.data(&gid("BootOrder")), Some(order));
    assert!(s.data(&gid("Boot0001")).is_some());
    // Other kernels are not touched.
    assert!(!rec(&l, &new).kernel_removed);

    // Repeating it changes nothing and commits nothing.
    let generation = ledger(&l).generation;
    let again = remove_core(&l, &kver(6)).unwrap();
    assert!(again.marked.is_empty());
    assert_eq!(again.still_bootable.len(), 1);
    assert_eq!(ledger(&l).generation, generation);
    // A kernel Ruki never built is not an error.
    let none = remove_core(&l, &kver(9)).unwrap();
    assert!(none.marked.is_empty() && none.still_bootable.is_empty());
    assert_eq!(ledger(&l).generation, generation);
}

#[test]
fn a_removed_kernels_build_can_still_be_unstaged_and_is_not_rebuilt_silently() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let fake = Fake::new();
    let (build, ..) = hook(&w, &l, &s, BOOT_A, &kver(6), "a", &fake).unwrap();
    remove_core(&l, &kver(6)).unwrap();
    // The staged trial of a removed kernel can be withdrawn explicitly; nothing does it
    // automatically.
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    let d = unstage_core(&ctx(&l, &s, BOOT_A), &build).unwrap();
    assert_eq!((d.action, d.state), ("unstaged", BuildState::Registered));
    assert!(rec(&l, &build).kernel_removed);
}

#[test]
fn every_line_goes_to_the_journal_with_its_severity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut log = Log::default();
    log.info("add 7.3.6");
    log.warn("staging deferred");
    log.error("no UKI was produced\n  second line");
    let text = log.finish(Some(&path));
    assert_eq!(
        text,
        "ruki: add 7.3.6\n\
         ruki: Warning: staging deferred\n\
         ruki: Error: no UKI was produced\n\
         ruki: Error:   second line\n"
    );
    let mut got = Vec::new();
    let mut buf = [0u8; 512];
    while let Ok(n) = socket.recv(&mut buf) {
        got.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    assert_eq!(got.len(), 4);
    assert!(got[0].starts_with("<30>ruki[") && got[0].ends_with("]: add 7.3.6"));
    assert!(got[1].starts_with("<28>ruki["));
    assert!(got[2].starts_with("<27>ruki[") && got[3].starts_with("<27>ruki["));
}

#[test]
fn a_missing_journal_is_reported_and_never_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut log = Log::default();
    log.error("no UKI was produced");
    let text = log.finish(Some(&dir.path().join("absent")));
    assert!(text.contains("Error: no UKI was produced"));
    assert!(text.contains("Warning: These messages were not written to the journal"));
    // No socket configured: nothing is attempted and nothing is added.
    let mut log = Log::default();
    log.info("x");
    assert_eq!(log.finish(None), "ruki: x\n");
}
