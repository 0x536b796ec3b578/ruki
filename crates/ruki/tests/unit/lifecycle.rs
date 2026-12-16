// `ruki boot reconcile|confirm|rollback`: real lock, ledger, journal and reconciliation; firmware
// is an in-memory store and systemd a fake probe. These tests prove the rules, not a real boot.

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::symlink;

use rukibldr::exec::{CommandOutcome, ExecError};
use rukibootmgr::guid::LOADER_INFO;
use rukibootmgr::ucs2;
use rukibootmgr::write::{Fault, MemoryStore, Mutation, StoreError};

use super::*;
use crate::boot::tests::{
    BOOT_A, BOOT_B, World, boot_id, ctx, entry, esp_path, firmware, foreign, gid, id, install,
    kver, ledger, lock, pending, rec, register, world,
};
use crate::boot::{reconcile_firmware, stage_core};
use crate::state::StateLock;
use crate::state::intent::Intent;

/// Build `n` installed, registered and staged in boot A. Its entry index is returned.
fn stage_trial(w: &World, l: &StateLock, n: u8) -> u16 {
    install(w, l, n);
    let s = firmware_with(l, &[]);
    let c = ctx(l, &s, BOOT_A);
    let index = register(&c, w, n).unwrap().index.unwrap();
    assert_eq!(stage_core(&c, &w.esp, &id(n)).unwrap().action, "staged");
    index
}

/// The base firmware plus every entry the ledger records, plus `extra` variables.
fn firmware_with(l: &StateLock, extra: &[(&str, &[u8])]) -> MemoryStore {
    let mut s = firmware().with_var(gid("SecureBoot"), 6, &[1]);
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

/// Firmware as it is while build `n` runs as the trial: `BootCurrent` is its entry, `BootNext`
/// was consumed, and systemd-stub reports its image.
fn running_trial(l: &StateLock, n: u8, index: u16) -> MemoryStore {
    firmware_with(l, &[("BootCurrent", &index.to_le_bytes())]).with_var(
        VarId::new("StubImageIdentifier", LOADER_INFO).unwrap(),
        6,
        &ucs2::encode_nul_terminated(esp_path(n).as_str()).unwrap(),
    )
}

fn running(n: u8) -> Running {
    Running {
        cmdline: Some(format!(
            "root=UUID=abcd ro rootflags=subvol=root ruki.uki={}",
            id(n)
        )),
        osrelease: Some(kver().to_string()),
    }
}

/// A system tree whose root is the btrfs subvolume `root` of a LUKS volume, as configured.
fn system_tree() -> (tempfile::TempDir, SystemRoot) {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    let w = |rel: &str, content: &str| {
        let p = r.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    };
    w(
        "etc/kernel/cmdline",
        "root=UUID=abcd ro rootflags=subvol=root rd.luks.uuid=x\n",
    );
    w("dev/dm-0", "");
    fs::create_dir_all(r.join("dev/disk/by-uuid")).unwrap();
    fs::create_dir_all(r.join("dev/mapper")).unwrap();
    symlink("../../dm-0", r.join("dev/disk/by-uuid/abcd")).unwrap();
    symlink("../dm-0", r.join("dev/mapper/luks-root")).unwrap();
    w(
        "proc/self/mountinfo",
        "22 1 0:30 /root / rw,relatime - btrfs /dev/mapper/luks-root rw,subvol=/root\n",
    );
    w(
        "etc/crypttab",
        "luks-root UUID=x none discard,x-initrd.attach\n",
    );
    let sys = SystemRoot::with_root(r);
    (dir, sys)
}

struct Probe {
    startup: Result<Startup, String>,
    failed: Result<Vec<String>, String>,
}

fn startup(state: &str, finished_for: Option<u64>) -> Result<Startup, String> {
    Ok(Startup {
        state: state.into(),
        finished_for,
    })
}

fn healthy_probe() -> Probe {
    Probe {
        startup: startup("running", Some(SETTLE_SECONDS)),
        failed: Ok(vec![]),
    }
}

impl SystemdProbe for Probe {
    fn startup(&self) -> Result<Startup, String> {
        self.startup.clone()
    }
    fn failed_units(&self) -> Result<Vec<String>, String> {
        self.failed.clone()
    }
}

/// Build 1 staged in boot A, then observed as the running trial in boot B.
fn trying(w: &World, l: &StateLock) -> (u16, MemoryStore) {
    let index = stage_trial(w, l, 1);
    let s = running_trial(l, 1, index);
    let o = reconcile_core(&ctx(l, &s, BOOT_B), &w.esp, &running(1)).unwrap();
    assert_eq!(o[0].classification, Classification::Trying);
    (index, s)
}

fn confirm(
    w: &World,
    l: &StateLock,
    s: &MemoryStore,
    sys: &SystemRoot,
    probe: &dyn SystemdProbe,
) -> Result<Confirmed, InstallFailure> {
    confirm_core(
        &ctx(l, s, BOOT_B),
        &w.esp,
        sys,
        &running(1),
        probe,
        ConfirmMode::Promote,
    )
}

fn codes(c: &Confirmed) -> Vec<&'static str> {
    c.reasons.iter().map(|r| r.0).collect()
}

#[test]
fn every_classification_follows_from_the_observed_facts() {
    let f = |same_boot, cur: Option<u16>, next: Option<u16>, bad: bool, marker| TrialFacts {
        same_boot,
        boot_current: cur,
        boot_next: next,
        identity_failures: if bad {
            vec!["cmdline_token_missing"]
        } else {
            vec![]
        },
        update_marker: marker,
    };
    use BuildState::{Good, Registered, Staged, Trying};
    use Classification as C;
    let cases = [
        (
            Staged,
            f(true, Some(4), Some(6), false, false),
            Some(C::Pending),
        ),
        (
            Staged,
            f(false, Some(6), None, false, false),
            Some(C::Trying),
        ),
        (
            Staged,
            f(false, Some(6), None, true, false),
            Some(C::Mismatch),
        ),
        (
            Staged,
            f(false, Some(4), Some(6), false, false),
            Some(C::NotTried),
        ),
        (
            Staged,
            f(false, Some(4), Some(9), false, false),
            Some(C::Preempted),
        ),
        (
            Staged,
            f(false, Some(4), None, false, true),
            Some(C::Preempted),
        ),
        (
            Staged,
            f(false, Some(4), None, false, false),
            Some(C::FellBack),
        ),
        // BootCurrent absent (not booted from a boot option) is not the trial.
        (
            Staged,
            f(false, None, None, false, false),
            Some(C::FellBack),
        ),
        (
            Trying,
            f(true, Some(6), None, false, false),
            Some(C::Trying),
        ),
        (
            Trying,
            f(false, Some(4), None, false, false),
            Some(C::NotConfirmed),
        ),
        // Still the same entry in a later boot is not a confirmation either.
        (
            Trying,
            f(false, Some(6), None, false, false),
            Some(C::NotConfirmed),
        ),
        (Registered, f(false, Some(6), None, false, false), None),
        (Good, f(false, Some(6), None, false, false), None),
    ];
    for (state, facts, expected) in cases {
        assert_eq!(classify(state, 6, &facts), expected, "{state} {facts:?}");
    }
}

#[test]
fn a_trial_staged_in_this_boot_is_pending_and_nothing_changes() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    let s = firmware_with(&l, &[("BootNext", &[1, 0])]);
    let generation = ledger(&l).generation;
    let o = reconcile_core(&ctx(&l, &s, BOOT_A), &w.esp, &running(1)).unwrap();
    assert_eq!(
        (o[0].classification, o[0].after),
        (Classification::Pending, BuildState::Staged)
    );
    assert_eq!(ledger(&l).generation, generation);
    assert!(s.mutations().is_empty());
}

#[test]
fn the_running_trial_is_recorded_as_trying_in_this_boot() {
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    let r = rec(&l, 1);
    assert_eq!((r.state, r.boot_id), (BuildState::Trying, boot_id(BOOT_B)));
    // Observing again in the same boot changes nothing.
    let generation = ledger(&l).generation;
    let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(1)).unwrap();
    assert_eq!(o[0].classification, Classification::Trying);
    assert_eq!(ledger(&l).generation, generation);
    assert!(s.mutations().is_empty());
}

#[test]
fn boot_current_alone_is_not_identity() {
    // Each case breaks exactly one identity check while BootCurrent is the trial entry.
    type Setup = Box<dyn Fn(&World, &StateLock, u16) -> (MemoryStore, Running)>;
    let cases: Vec<(&str, Setup)> = vec![
        (
            "stub_image_unknown",
            Box::new(|_, l, i| {
                (
                    firmware_with(l, &[("BootCurrent", &i.to_le_bytes())]),
                    running(1),
                )
            }),
        ),
        (
            "stub_image_mismatch",
            Box::new(|_, l, i| {
                let s = firmware_with(l, &[("BootCurrent", &i.to_le_bytes())]).with_var(
                    VarId::new("StubImageIdentifier", LOADER_INFO).unwrap(),
                    6,
                    &ucs2::encode_nul_terminated("\\EFI\\Linux\\other.efi").unwrap(),
                );
                (s, running(1))
            }),
        ),
        (
            "cmdline_token_missing",
            Box::new(|_, l, i| {
                let mut r = running(1);
                r.cmdline = Some(format!("root=UUID=abcd ruki.uki={}x", id(1)));
                (running_trial(l, 1, i), r)
            }),
        ),
        (
            "kernel_release_mismatch",
            Box::new(|_, l, i| {
                let mut r = running(1);
                r.osrelease = Some("7.3.5-300.fc45.x86_64".into());
                (running_trial(l, 1, i), r)
            }),
        ),
        (
            "esp_file_mismatch",
            Box::new(|w, l, i| {
                let f = w
                    .esp_dir
                    .path()
                    .join("EFI/ruki")
                    .join(esp_path(1).file_name());
                fs::write(f, b"replaced").unwrap();
                (running_trial(l, 1, i), running(1))
            }),
        ),
        (
            "entry_changed",
            Box::new(|_, l, i| {
                let s =
                    running_trial(l, 1, i).with_var(gid(&format!("Boot{i:04X}")), 7, &foreign());
                (s, running(1))
            }),
        ),
    ];
    for (code, make) in cases {
        let w = world();
        let l = lock(&w);
        let index = stage_trial(&w, &l, 1);
        let (s, r) = make(&w, &l, index);
        let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &r).unwrap();
        assert_eq!(o[0].classification, Classification::Mismatch, "{code}");
        assert_eq!(o[0].details, vec![code]);
        assert_eq!(rec(&l, 1).state, BuildState::Mismatch);
        assert!(s.mutations().is_empty());
    }
}

#[test]
fn a_consumed_boot_next_without_the_trial_running_is_fell_back() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    let s = firmware_with(&l, &[]); // BootCurrent 0004, no BootNext
    let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(9)).unwrap();
    assert_eq!(
        (o[0].classification, o[0].after),
        (Classification::FellBack, BuildState::FellBack)
    );
    assert_eq!(rec(&l, 1).state, BuildState::FellBack);
    // No automatic retry, BootOrder untouched.
    assert!(s.mutations().is_empty());
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    // A second observation has nothing left to classify.
    assert!(
        reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(9))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_unconsumed_boot_next_is_not_tried_and_left_in_place() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    let s = firmware_with(&l, &[("BootNext", &[1, 0])]);
    let generation = ledger(&l).generation;
    let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(9)).unwrap();
    assert_eq!(
        (o[0].classification, o[0].after),
        (Classification::NotTried, BuildState::Staged)
    );
    assert_eq!(ledger(&l).generation, generation);
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    assert!(s.mutations().is_empty());
}

#[test]
fn a_preempted_trial_is_never_staged_over_a_foreign_boot_next() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    // Another component owns BootNext now.
    let s = firmware_with(&l, &[("BootNext", &[4, 0])]);
    let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(9)).unwrap();
    assert_eq!(o[0].classification, Classification::Preempted);
    assert_eq!(
        o[0].restage.as_deref(),
        Some("deferred (boot_next_present)")
    );
    assert_eq!(rec(&l, 1).state, BuildState::Preempted);
    assert_eq!(s.data(&gid("BootNext")), Some(vec![4, 0]));
    assert!(s.mutations().is_empty());
    // A pending firmware update with BootNext already consumed is also a preemption.
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    let s = firmware_with(&l, &[("OsIndications", &4u64.to_le_bytes())]);
    let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(9)).unwrap();
    assert_eq!(o[0].classification, Classification::Preempted);
    assert_eq!(
        o[0].restage.as_deref(),
        Some("deferred (capsule_update_pending)")
    );
    assert!(s.mutations().is_empty());
}

#[test]
fn a_preempted_trial_is_staged_again_once_the_next_boot_is_free() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    let taken = firmware_with(&l, &[("BootNext", &[4, 0])]);
    reconcile_core(&ctx(&l, &taken, BOOT_B), &w.esp, &running(9)).unwrap();
    assert_eq!(rec(&l, 1).state, BuildState::Preempted);
    // The next boot: nothing holds BootNext any more.
    let free = firmware_with(&l, &[]);
    let o = reconcile_core(&ctx(&l, &free, BOOT_A), &w.esp, &running(9)).unwrap();
    assert_eq!(o[0].restage.as_deref(), Some("staged"));
    assert_eq!(o[0].after, BuildState::Staged);
    assert_eq!(
        free.mutations(),
        vec![Mutation::Create("BootNext".into(), vec![1, 0])]
    );
    let r = rec(&l, 1);
    assert_eq!((r.state, r.boot_id), (BuildState::Staged, boot_id(BOOT_A)));
    assert_eq!(pending(&l), 0);
}

#[test]
fn a_trial_from_an_earlier_boot_that_was_never_confirmed_is_not_confirmed() {
    let w = world();
    let l = lock(&w);
    let (index, _) = trying(&w, &l); // trying in boot B
    // Boot A again, even with the same entry running: it was never confirmed.
    let s = running_trial(&l, 1, index);
    let o = reconcile_core(&ctx(&l, &s, BOOT_A), &w.esp, &running(1)).unwrap();
    assert_eq!(o[0].classification, Classification::NotConfirmed);
    assert_eq!(rec(&l, 1).state, BuildState::NotConfirmed);
    assert!(s.mutations().is_empty());
}

#[test]
fn undetermined_facts_refuse_and_change_nothing() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    let generation = ledger(&l).generation;
    let invalid = || Observation::Invalid("x".into());
    for (name, store) in [
        (
            "BootCurrent",
            firmware_with(&l, &[]).with_observation(gid("BootCurrent"), invalid()),
        ),
        (
            "BootNext",
            firmware_with(&l, &[]).with_observation(gid("BootNext"), invalid()),
        ),
    ] {
        let e = reconcile_core(&ctx(&l, &store, BOOT_B), &w.esp, &running(1)).unwrap_err();
        assert_eq!(e.code, "firmware_state_unknown", "{name}");
        assert!(store.mutations().is_empty());
    }
    // Without this boot's id nothing can be said about "this boot".
    let s = firmware_with(&l, &[]);
    let no_boot = Ctx {
        lock: &l,
        store: &s,
        boot_id: None,
    };
    assert_eq!(
        reconcile_core(&no_boot, &w.esp, &running(1))
            .unwrap_err()
            .code,
        "boot_id_unavailable"
    );
    assert_eq!(ledger(&l).generation, generation);
    assert_eq!(rec(&l, 1).state, BuildState::Staged);
}

#[test]
fn a_healthy_trial_is_promoted_by_prepending_its_entry() {
    let w = world();
    let l = lock(&w);
    let (index, s) = trying(&w, &l);
    let (_d, sys) = system_tree();
    let c = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap();
    assert_eq!((c.action, c.build), ("promoted", Some(id(1))));
    assert!(c.reasons.is_empty());
    // Exactly one firmware write: BootOrder = [trial] + the old order, every index kept.
    let new = [index.to_le_bytes().to_vec(), vec![4, 0, 0, 0]].concat();
    assert_eq!(
        s.mutations(),
        vec![Mutation::Replace("BootOrder".into(), new.clone())]
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(new));
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    assert!(s.read(&gid("BootNext")).is_missing());
    assert_eq!(rec(&l, 1).state, BuildState::Good);
    assert_eq!(pending(&l), 0);
    // Confirming again: nothing is trying any more, nothing is written.
    let c = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap();
    assert_eq!(c.action, "nothing_to_confirm");
    assert_eq!(s.mutations().len(), 1);
}

#[test]
fn promotion_supersedes_the_previous_good_build_and_keeps_it_second() {
    let w = world();
    let l = lock(&w);
    let (i1, s1) = trying(&w, &l);
    let (_d, sys) = system_tree();
    confirm(&w, &l, &s1, &sys, &healthy_probe()).unwrap();
    // A second build is installed, registered, staged (boot A) and runs (boot B).
    install(&w, &l, 2);
    let order1 = s1.data(&gid("BootOrder")).unwrap();
    let s = firmware_with(&l, &[("BootOrder", &order1)]);
    let c = ctx(&l, &s, BOOT_A);
    let i2 = register(&c, &w, 2).unwrap().index.unwrap();
    stage_core(&c, &w.esp, &id(2)).unwrap();
    let s = running_trial(&l, 2, i2).with_var(gid("BootOrder"), 7, &order1);
    reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(2)).unwrap();
    let c = confirm_core(
        &ctx(&l, &s, BOOT_B),
        &w.esp,
        &sys,
        &running(2),
        &healthy_probe(),
        ConfirmMode::Promote,
    )
    .unwrap();
    assert_eq!(c.action, "promoted");
    let expected: Vec<u8> = [i2, i1, 4, 0]
        .iter()
        .flat_map(|i| i.to_le_bytes())
        .collect();
    assert_eq!(s.data(&gid("BootOrder")), Some(expected));
    assert_eq!(rec(&l, 2).state, BuildState::Good);
    assert_eq!(rec(&l, 1).state, BuildState::Superseded);
}

#[test]
fn every_failed_health_check_prevents_promotion_and_is_recorded() {
    type Case = (
        &'static str,
        Box<dyn Fn(&mut MemoryStore, &std::path::Path, &mut Probe)>,
    );
    let rewrite =
        |root: &std::path::Path, rel: &str, text: &str| fs::write(root.join(rel), text).unwrap();
    let cases: Vec<Case> = vec![
        (
            "secure_boot_off",
            Box::new(|s, _, _| *s = std::mem::take(s).with_var(gid("SecureBoot"), 6, &[0])),
        ),
        (
            "secure_boot_unknown",
            Box::new(|s, _, _| {
                *s = std::mem::take(s)
                    .with_observation(gid("SecureBoot"), Observation::Invalid("x".into()));
            }),
        ),
        (
            "shim_validation_disabled",
            Box::new(|s, _, _| {
                *s = std::mem::take(s).with_var(
                    VarId::new("MokSBStateRT", SHIM_LOCK).unwrap(),
                    6,
                    &[1],
                );
            }),
        ),
        (
            "root_device_mismatch",
            Box::new(move |_, r, _| {
                fs::write(r.join("dev/dm-1"), "").unwrap();
                symlink("../dm-1", r.join("dev/mapper/other")).unwrap();
                rewrite(
                    r,
                    "proc/self/mountinfo",
                    "22 1 0:30 /root / rw - btrfs /dev/mapper/other rw\n",
                );
            }),
        ),
        (
            "root_subvolume_mismatch",
            Box::new(move |_, r, _| {
                rewrite(
                    r,
                    "proc/self/mountinfo",
                    "22 1 0:30 /snapshot / rw - btrfs /dev/mapper/luks-root rw\n",
                );
            }),
        ),
        (
            "root_read_only",
            Box::new(move |_, r, _| {
                rewrite(
                    r,
                    "proc/self/mountinfo",
                    "22 1 0:30 /root / ro - btrfs /dev/mapper/luks-root ro\n",
                );
            }),
        ),
        (
            "root_unverified",
            Box::new(move |_, r, _| rewrite(r, "etc/kernel/cmdline", "quiet\n")),
        ),
        (
            "crypttab_volume_inactive",
            Box::new(move |_, r, _| {
                rewrite(r, "etc/crypttab", "luks-data UUID=y none x-initrd.attach\n")
            }),
        ),
        (
            "startup_not_finished",
            Box::new(|_, _, p| p.startup = startup("starting", None)),
        ),
        (
            "startup_not_finished",
            Box::new(|_, _, p| p.startup = startup("initializing", None)),
        ),
        (
            "system_degraded",
            Box::new(|_, _, p| p.startup = startup("degraded", Some(SETTLE_SECONDS))),
        ),
        (
            "system_not_running",
            Box::new(|_, _, p| p.startup = startup("maintenance", Some(SETTLE_SECONDS))),
        ),
        (
            "system_not_running",
            Box::new(|_, _, p| p.startup = startup("stopping", Some(SETTLE_SECONDS))),
        ),
        (
            "failed_units",
            Box::new(|_, _, p| p.failed = Ok(vec!["systemd-modules-load.service".into()])),
        ),
        (
            "failed_units",
            Box::new(|_, _, p| {
                p.startup = startup("degraded", Some(SETTLE_SECONDS));
                p.failed = Ok(vec!["home.mount".into(), "vendor.service".into()]);
            }),
        ),
        (
            "not_settled",
            Box::new(|_, _, p| p.startup = startup("running", Some(SETTLE_SECONDS - 1))),
        ),
        (
            "systemd_unknown",
            Box::new(|_, _, p| p.startup = Err("systemctl is not installed".into())),
        ),
        (
            "systemd_unknown",
            Box::new(|_, _, p| p.failed = Err("systemctl is not installed".into())),
        ),
    ];
    for (code, break_it) in cases {
        let w = world();
        let l = lock(&w);
        let (_, mut s) = trying(&w, &l);
        let (dir, sys) = system_tree();
        let mut probe = healthy_probe();
        break_it(&mut s, dir.path(), &mut probe);
        let c = confirm(&w, &l, &s, &sys, &probe).unwrap();
        assert_eq!(c.action, "not_promoted", "{code}");
        assert_eq!(codes(&c), vec![code]);
        assert!(c.promoted.is_none());
        // Nothing written to firmware; the build stays trying; the reason is durable.
        assert!(s.mutations().is_empty(), "{code}");
        assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
        assert_eq!(rec(&l, 1).state, BuildState::Trying);
        let led = ledger(&l);
        let f = led.failure(&kver()).unwrap();
        assert_eq!(
            (f.stage.as_str(), f.code.as_str(), f.build),
            ("health", code, Some(id(1)))
        );
        assert_eq!(pending(&l), 0);
    }
}

#[test]
fn a_failed_unit_outside_the_boot_is_reported_but_does_not_prevent_promotion() {
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    let (_dir, sys) = system_tree();
    let mut probe = healthy_probe();
    // A degraded system whose only failure is an application unit.
    probe.startup = startup("degraded", Some(SETTLE_SECONDS));
    probe.failed = Ok(vec!["vendor-agent.service".into()]);
    let c = confirm(&w, &l, &s, &sys, &probe).unwrap();
    assert_eq!(c.action, "promoted");
    assert!(c.reasons.is_empty());
    assert_eq!(c.notes.len(), 1);
    assert_eq!(c.notes[0].0, TOLERATED);
    assert!(c.notes[0].1.contains("vendor-agent.service"));
    assert_eq!(rec(&l, 1).state, BuildState::Good);
}

#[test]
fn the_strict_policy_and_the_ignore_list_are_honoured() {
    struct Strict(Probe, HealthPolicy);
    impl SystemdProbe for Strict {
        fn startup(&self) -> Result<Startup, String> {
            self.0.startup()
        }
        fn failed_units(&self) -> Result<Vec<String>, String> {
            self.0.failed_units()
        }
        fn policy(&self) -> HealthPolicy {
            self.1.clone()
        }
    }
    let any = HealthPolicy {
        failed_units: crate::config::FailedUnits::Any,
        ignore_units: vec!["flaky-*.service".into()],
    };
    for (units, promoted) in [
        (vec!["vendor-agent.service"], false),
        (vec!["flaky-1.service"], true),
        (vec!["flaky-1.service", "x.socket"], false),
    ] {
        let w = world();
        let l = lock(&w);
        let (_, s) = trying(&w, &l);
        let (_dir, sys) = system_tree();
        let mut p = healthy_probe();
        p.failed = Ok(units.iter().map(|u| (*u).to_owned()).collect());
        let c = confirm(&w, &l, &s, &sys, &Strict(p, any.clone())).unwrap();
        assert_eq!(c.action == "promoted", promoted, "{units:?}");
    }
}

#[test]
fn a_crypttab_volume_not_attached_in_the_initrd_is_not_required() {
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    let (dir, sys) = system_tree();
    fs::write(
        dir.path().join("etc/crypttab"),
        "luks-root UUID=x none x-initrd.attach\nluks-data UUID=y none discard\n",
    )
    .unwrap();
    assert_eq!(
        confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap().action,
        "promoted"
    );
}

#[test]
fn reaching_userspace_under_another_identity_is_never_health() {
    let w = world();
    let l = lock(&w);
    let (index, _) = trying(&w, &l);
    let (_d, sys) = system_tree();
    // The entry was replaced after the observation.
    let s = running_trial(&l, 1, index).with_var(gid(&format!("Boot{index:04X}")), 7, &foreign());
    let c = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap();
    assert_eq!(
        (c.action, codes(&c)),
        ("not_promoted", vec!["entry_changed"])
    );
    // BootCurrent is not the trial any more (a different firmware view).
    let s = firmware_with(&l, &[]);
    let c = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap();
    assert_eq!(c.action, "not_promoted");
    assert_eq!(codes(&c).first(), Some(&"not_running_trial"));
    assert!(s.mutations().is_empty());
}

#[test]
fn confirm_only_acts_on_a_trial_of_this_boot() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    // Nothing recorded, then only a staged build: nothing to confirm.
    let s = firmware_with(&l, &[]);
    assert_eq!(
        confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap().action,
        "nothing_to_confirm"
    );
    let (index, _) = trying(&w, &l); // trying in boot B
    let s = running_trial(&l, 1, index);
    let e = confirm_core(
        &ctx(&l, &s, BOOT_A),
        &w.esp,
        &sys,
        &running(1),
        &healthy_probe(),
        ConfirmMode::Promote,
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("trial_not_in_this_boot", ExitStatus::Refused)
    );
    assert!(s.mutations().is_empty());
    assert_eq!(rec(&l, 1).state, BuildState::Trying);
}

#[test]
fn promotion_fails_closed_on_boot_order_and_write_errors() {
    let (_d, sys) = system_tree();
    // BootOrder missing, malformed or empty: refused, nothing written.
    for bad in [None, Some(vec![4u8]), Some(vec![])] {
        let w = world();
        let l = lock(&w);
        let (index, _) = trying(&w, &l);
        let mut s = MemoryStore::new()
            .with_var(gid("SecureBoot"), 6, &[1])
            .with_var(gid("BootCurrent"), 6, &index.to_le_bytes())
            .with_var(gid(&format!("Boot{index:04X}")), 7, &entry(1))
            .with_var(
                VarId::new("StubImageIdentifier", LOADER_INFO).unwrap(),
                6,
                &ucs2::encode_nul_terminated(esp_path(1).as_str()).unwrap(),
            );
        if let Some(b) = &bad {
            s = s.with_var(gid("BootOrder"), 7, b);
        }
        let e = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap_err();
        assert_eq!(
            (e.code, e.status),
            ("boot_order_unavailable", ExitStatus::Refused),
            "{bad:?}"
        );
        assert!(s.mutations().is_empty());
        assert_eq!((rec(&l, 1).state, pending(&l)), (BuildState::Trying, 0));
    }
    // The write fails: reported, BootOrder as before, the build is not good.
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    s.inject(Fault::Fail(StoreError::Rejected("BootOrder".into())));
    let e = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("firmware_rejected_value", ExitStatus::FirmwareFailed)
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert_eq!((rec(&l, 1).state, pending(&l)), (BuildState::Trying, 0));
    // The store says OK but BootOrder was not changed: not a success.
    s.inject(Fault::Ignore);
    let e = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap_err();
    assert_eq!(e.code, "firmware_readback_mismatch");
    assert_eq!(rec(&l, 1).state, BuildState::Trying);
    // An error after the value landed: still an error, and the ledger follows the firmware.
    s.inject(Fault::ApplyThenFail(StoreError::Io("EIO".into())));
    let e = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap_err();
    assert_eq!(e.status, ExitStatus::FirmwareFailed);
    assert_eq!((rec(&l, 1).state, pending(&l)), (BuildState::Good, 0));
}

#[test]
fn an_entry_that_is_already_first_is_promoted_without_a_write() {
    let w = world();
    let l = lock(&w);
    let (index, s) = trying(&w, &l);
    let (_d, sys) = system_tree();
    let order: Vec<u8> = [index, 4, 0].iter().flat_map(|i| i.to_le_bytes()).collect();
    let s = s.with_var(gid("BootOrder"), 7, &order);
    let c = confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap();
    assert_eq!(c.action, "promoted");
    assert!(!c.promoted.unwrap().firmware_changed);
    assert!(s.mutations().is_empty());
    assert_eq!(rec(&l, 1).state, BuildState::Good);
}

#[test]
fn promotion_crash_points_reconcile_without_writing() {
    let w = world();
    let l = lock(&w);
    let (index, s) = trying(&w, &l);
    let old = vec![4u16, 0];
    let new = vec![index, 4, 0];
    let intent = || Intent::SetOrder {
        build: id(1),
        old: old.clone(),
        new: new.clone(),
        rejects: None,
    };
    let bytes = |v: &[u16]| v.iter().flat_map(|i| i.to_le_bytes()).collect::<Vec<u8>>();
    let b = boot_id(BOOT_B);

    // 1. Killed before the write: BootOrder is still the old one; the build is not promoted.
    l.record_intent(&intent()).unwrap();
    let notes = reconcile_firmware(&l, Some(&s), b.as_ref()).unwrap();
    assert!(notes[0].contains("was not changed"), "{notes:?}");
    assert_eq!((rec(&l, 1).state, pending(&l)), (BuildState::Trying, 0));

    // 2. Another writer changed BootOrder meanwhile: left untouched.
    l.record_intent(&intent()).unwrap();
    let other = running_trial(&l, 1, index).with_var(gid("BootOrder"), 7, &bytes(&[0, 4]));
    let notes = reconcile_firmware(&l, Some(&other), b.as_ref()).unwrap();
    assert!(notes[0].contains("another writer"), "{notes:?}");
    assert_eq!((rec(&l, 1).state, pending(&l)), (BuildState::Trying, 0));
    assert_eq!(other.data(&gid("BootOrder")), Some(bytes(&[0, 4])));

    // 3. BootOrder unreadable: the intent is kept and everything refuses.
    l.record_intent(&intent()).unwrap();
    let unknown = running_trial(&l, 1, index)
        .with_observation(gid("BootOrder"), Observation::Unknown("EIO".into()));
    let e = reconcile_firmware(&l, Some(&unknown), b.as_ref()).unwrap_err();
    assert_eq!(e.code, "reconciliation_undetermined");
    assert_eq!(pending(&l), 1);

    // 4. Killed after the write, before the ledger commit: adopted as good.
    let written = running_trial(&l, 1, index).with_var(gid("BootOrder"), 7, &bytes(&new));
    let notes = reconcile_firmware(&l, Some(&written), b.as_ref()).unwrap();
    assert!(notes[0].contains("recorded as the default"), "{notes:?}");
    assert_eq!((rec(&l, 1).state, pending(&l)), (BuildState::Good, 0));

    // 5. Killed after the commit, before the intent was completed: just completed.
    l.record_intent(&intent()).unwrap();
    let generation = ledger(&l).generation;
    reconcile_firmware(&l, Some(&written), b.as_ref()).unwrap();
    assert_eq!((pending(&l), ledger(&l).generation), (0, generation));
    for st in [s, other, unknown, written] {
        assert!(st.mutations().is_empty());
    }
}

/// Build 1 good then superseded by build 2 (good). Returns (index1, index2, BootOrder bytes).
fn two_generations(w: &World, l: &StateLock, sys: &SystemRoot) -> (u16, u16, Vec<u8>) {
    let (i1, s1) = trying(w, l);
    confirm(w, l, &s1, sys, &healthy_probe()).unwrap();
    install(w, l, 2);
    let order1 = s1.data(&gid("BootOrder")).unwrap();
    let s = firmware_with(l, &[("BootOrder", &order1)]);
    let c = ctx(l, &s, BOOT_A);
    let i2 = register(&c, w, 2).unwrap().index.unwrap();
    stage_core(&c, &w.esp, &id(2)).unwrap();
    let s = running_trial(l, 2, i2).with_var(gid("BootOrder"), 7, &order1);
    reconcile_core(&ctx(l, &s, BOOT_B), &w.esp, &running(2)).unwrap();
    confirm_core(
        &ctx(l, &s, BOOT_B),
        &w.esp,
        sys,
        &running(2),
        &healthy_probe(),
        ConfirmMode::Promote,
    )
    .unwrap();
    (i1, i2, s.data(&gid("BootOrder")).unwrap())
}

#[test]
fn rollback_moves_the_previous_good_entry_to_the_front() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, i2, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    let d = rollback_core(&ctx(&l, &s, BOOT_B), &w.esp).unwrap();
    assert_eq!(
        (d.action, d.build, d.index),
        ("rolled_back", id(1), Some(i1))
    );
    let bytes = |v: &[u16]| v.iter().flat_map(|i| i.to_le_bytes()).collect::<Vec<u8>>();
    // Prepend the previous good entry, then take the rejected entry out of BootOrder: the
    // firmware must not fall back to the build the user rolled away from.
    assert_eq!(
        s.mutations(),
        vec![
            Mutation::Replace("BootOrder".into(), bytes(&[i1, i2, 4, 0])),
            Mutation::Replace("BootOrder".into(), bytes(&[i1, 4, 0])),
        ]
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(bytes(&[i1, 4, 0])));
    assert_eq!(rec(&l, 1).state, BuildState::Good);
    assert_eq!(rec(&l, 2).state, BuildState::Rejected);
    // The rejected entry itself is kept (it may be the running system).
    assert!(s.data(&gid(&format!("Boot{i2:04X}"))).is_some());
    assert_eq!(pending(&l), 0);
    // A second rollback never returns to the rejected build.
    let before = s.mutations().len();
    assert_eq!(
        rollback_core(&ctx(&l, &s, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "no_previous_good"
    );
    assert_eq!(s.mutations().len(), before);
}

#[test]
fn rollback_never_targets_a_build_whose_kernel_was_removed() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (_i1, _i2, order) = two_generations(&w, &l, &sys);
    let mut ledger = l.open_ledger().unwrap();
    let base = ledger.generation;
    ledger.mark_kernel_removed(&rec(&l, 1).kver.clone());
    l.commit(base, &mut ledger).unwrap();
    // Both builds share the test kernel release, so the good build is marked too; only the
    // superseded one matters here.
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    assert_eq!(
        rollback_core(&ctx(&l, &s, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "no_previous_good"
    );
    assert!(s.mutations().is_empty());
}

#[test]
fn an_interrupted_rollback_reconciles_to_rejected() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, i2, order) = two_generations(&w, &l, &sys);
    let bytes = |v: &[u16]| v.iter().flat_map(|i| i.to_le_bytes()).collect::<Vec<u8>>();
    // The intent was recorded and BootOrder written, then the process died.
    let old: Vec<u16> = order
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let new: Vec<u16> = std::iter::once(i1)
        .chain(old.iter().copied().filter(|i| *i != i1))
        .collect();
    l.record_intent(&Intent::SetOrder {
        build: id(1),
        old,
        new: new.clone(),
        rejects: Some(id(2)),
    })
    .unwrap();
    let s = firmware_with(&l, &[("BootOrder", &bytes(&new))]);
    let notes = reconcile_firmware(&l, Some(&s), boot_id(BOOT_B).as_ref()).unwrap();
    assert!(
        notes.iter().any(|n| n.contains("recorded as the default")),
        "{notes:?}"
    );
    assert_eq!(rec(&l, 1).state, BuildState::Good);
    assert_eq!(rec(&l, 2).state, BuildState::Rejected);
    assert!(s.mutations().is_empty());
    let _ = i2;
}

#[test]
fn rollback_refusals_write_nothing() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let s = firmware_with(&l, &[]);
    assert_eq!(
        rollback_core(&ctx(&l, &s, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "no_good_build"
    );
    // One good build and nothing superseded.
    let (_, s1) = trying(&w, &l);
    confirm(&w, &l, &s1, &sys, &healthy_probe()).unwrap();
    let before = s1.mutations().len();
    assert_eq!(
        rollback_core(&ctx(&l, &s1, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "no_previous_good"
    );
    assert_eq!(s1.mutations().len(), before);

    // Two generations, but the previous good entry is no longer Ruki's, or its file changed.
    let w = world();
    let l = lock(&w);
    let (i1, _, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(&l, &[("BootOrder", &order)]).with_var(
        gid(&format!("Boot{i1:04X}")),
        7,
        &foreign(),
    );
    assert_eq!(
        rollback_core(&ctx(&l, &s, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "entry_not_owned"
    );
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    fs::write(
        w.esp_dir
            .path()
            .join("EFI/ruki")
            .join(esp_path(1).file_name()),
        b"x",
    )
    .unwrap();
    assert_eq!(
        rollback_core(&ctx(&l, &s, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "installed_file_mismatch"
    );
    // The previous good entry was dropped from BootOrder: the ledger still names the rollback
    // target, but its entry bytes and file are verified like any promotion (here the file was
    // replaced above, so nothing is written).
    let s = firmware_with(&l, &[("BootOrder", &[4, 0])]);
    assert_eq!(
        rollback_core(&ctx(&l, &s, BOOT_B), &w.esp)
            .unwrap_err()
            .code,
        "installed_file_mismatch"
    );
    assert!(s.mutations().is_empty());
    assert_eq!(rec(&l, 2).state, BuildState::Good);
}

/// A fake `systemctl`: answers by the first argument and records every argument list.
struct FakeSystemctl {
    exists: bool,
    show: (i32, &'static str),
    failed: &'static str,
    calls: RefCell<Vec<Vec<String>>>,
}

fn fake(show: &'static str, failed: &'static str) -> FakeSystemctl {
    FakeSystemctl {
        exists: true,
        show: (0, show),
        failed,
        calls: RefCell::new(vec![]),
    }
}

impl CommandRunner for FakeSystemctl {
    fn program_exists(&self, program: &Path) -> bool {
        self.exists && program == Path::new(SYSTEMCTL)
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let (code, out) = match args[0].as_str() {
            "show" => self.show,
            "list-units" => (0, self.failed),
            other => panic!("unexpected systemctl {other}"),
        };
        self.calls.borrow_mut().push(args);
        fs::write(&spec.stdout, out).unwrap();
        fs::write(&spec.stderr, "").unwrap();
        Ok(CommandOutcome {
            status: ExitKind::Code(code),
            elapsed: Duration::ZERO,
            timed_out: false,
        })
    }
}

/// Runs both probe questions against a fake `systemctl`, with `/proc/uptime` = 400 s.
fn ask(fake: &FakeSystemctl) -> (Result<Startup, String>, Result<Vec<String>, String>) {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("proc")).unwrap();
    fs::write(dir.path().join("proc/uptime"), "400.52 1200.00\n").unwrap();
    let sys = SystemRoot::with_root(dir.path());
    let scratch = dir.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    let p = SystemctlProbe {
        runner: fake,
        scratch,
        system: &sys,
        calls: Cell::new(0),
        policy: HealthPolicy::default(),
        tpm_uuid: None,
    };
    (p.startup(), p.failed_units())
}

#[test]
fn the_systemctl_probe_reads_the_managers_own_startup_record() {
    // As observed on Fedora 45 (systemd 262) after a finished boot.
    let ok = fake(
        "SystemState=running\nFinishTimestampMonotonic=100000000\n",
        "",
    );
    assert_eq!(ask(&ok), (startup("running", Some(300)), Ok(vec![])));
    // Property order does not matter.
    let swapped = fake(
        "FinishTimestampMonotonic=15262669\nSystemState=running\n",
        "",
    );
    assert_eq!(ask(&swapped).0, startup("running", Some(385)));
    // Still starting: no finish time.
    let starting = fake("SystemState=starting\nFinishTimestampMonotonic=0\n", "");
    assert_eq!(ask(&starting).0, startup("starting", None));
    let degraded = fake(
        "SystemState=degraded\nFinishTimestampMonotonic=100000000\n",
        "foo.service loaded failed failed Foo\nbar.mount loaded failed failed Bar\n",
    );
    assert_eq!(
        ask(&degraded),
        (
            startup("degraded", Some(300)),
            Ok(vec!["foo.service".into(), "bar.mount".into()])
        )
    );
    // Anything unexpected is an error, never "finished".
    for show in [
        "",
        "SystemState=running\n",
        "FinishTimestampMonotonic=100000000\n",
        "SystemState=\nFinishTimestampMonotonic=100000000\n",
        "SystemState=running\nFinishTimestampMonotonic=soon\n",
        // A finish time later than the uptime.
        "SystemState=running\nFinishTimestampMonotonic=900000000000\n",
    ] {
        assert!(ask(&fake(show, "")).0.is_err(), "{show:?}");
    }
    let failed = FakeSystemctl {
        show: (
            1,
            "SystemState=running\nFinishTimestampMonotonic=100000000\n",
        ),
        ..fake("", "")
    };
    assert!(ask(&failed).0.is_err());
    let missing = FakeSystemctl {
        exists: false,
        ..fake("", "")
    };
    let (a, b) = ask(&missing);
    assert!(a.is_err() && b.is_err());
}

// ---------------------------------------------------------------------------------------------
// Regression: the confirmation must not be able to satisfy its own boot-completion check
// (`boot-complete.target` was once checked, and requiring it activates it).
// ---------------------------------------------------------------------------------------------

#[test]
fn the_health_questions_only_read_manager_state_and_never_name_a_unit() {
    let ok = fake(
        "SystemState=running\nFinishTimestampMonotonic=100000000\n",
        "",
    );
    let _ = ask(&ok);
    let calls = ok.calls.borrow().clone();
    // Exactly the declared queries, in the declared form.
    let declared: Vec<Vec<String>> = HEALTH_QUERIES
        .iter()
        .map(|q| q.iter().map(|a| (*a).to_owned()).collect())
        .collect();
    assert_eq!(calls, declared);
    for args in &calls {
        for a in args {
            // No unit is named at all, so nothing the confirmation service requires, wants or
            // is ordered after can be the thing that is checked.
            for suffix in [
                ".target", ".service", ".timer", ".socket", ".mount", ".path",
            ] {
                assert!(!a.ends_with(suffix), "{a}");
            }
            assert!(!a.contains("boot-complete"), "{a}");
            // Nothing that changes or waits for state.
            for verb in [
                "start",
                "stop",
                "restart",
                "reload",
                "isolate",
                "enable",
                "is-active",
                "is-system-running",
                "--wait",
                "reset-failed",
                "set-property",
            ] {
                assert_ne!(a, verb);
            }
        }
        assert!(["show", "list-units"].contains(&args[0].as_str()));
    }
}

#[test]
fn a_confirmation_that_runs_before_startup_finished_cannot_promote() {
    // This is what the manager reports while the confirmation job is itself part of an
    // unfinished startup transaction: the state is "starting" and there is no finish time,
    // whatever targets the job has pulled in.
    for st in [
        startup("starting", None),
        startup("initializing", None),
        // Inconsistent answers are not accepted either way round.
        startup("running", None),
        startup("starting", Some(SETTLE_SECONDS)),
    ] {
        let w = world();
        let l = lock(&w);
        let (_, s) = trying(&w, &l);
        let (_d, sys) = system_tree();
        let probe = Probe {
            startup: st.clone(),
            failed: Ok(vec![]),
        };
        let c = confirm(&w, &l, &s, &sys, &probe).unwrap();
        assert_eq!(c.action, "not_promoted", "{st:?}");
        assert_eq!(codes(&c), vec!["startup_not_finished"], "{st:?}");
        assert!(s.mutations().is_empty());
        assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
        assert_eq!(rec(&l, 1).state, BuildState::Trying);
    }
}

#[test]
fn an_active_boot_complete_target_is_not_evidence_of_a_finished_boot() {
    // The probe has no way to report `boot-complete.target`: the health rules do not ask for
    // it. A system where that target is active (because the confirmation service pulled it
    // in) but the manager has not finished starting is refused like any other unfinished boot.
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    let (_d, sys) = system_tree();
    let reasons = health(
        &ctx(&l, &s, BOOT_B),
        &sys,
        &Probe {
            startup: startup("starting", None),
            failed: Ok(vec![]),
        },
    );
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0].0, "startup_not_finished");
    // And a finished, running, settled system is healthy without that target being mentioned.
    assert!(health(&ctx(&l, &s, BOOT_B), &sys, &healthy_probe()).is_empty());
}

#[test]
fn an_unchanged_health_failure_is_not_committed_again() {
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    let (_d, sys) = system_tree();
    let mut probe = healthy_probe();
    probe.startup = startup("running", Some(10));
    assert_eq!(
        confirm(&w, &l, &s, &sys, &probe).unwrap().action,
        "not_promoted"
    );
    let generation = ledger(&l).generation;
    assert_eq!(
        confirm(&w, &l, &s, &sys, &probe).unwrap().action,
        "not_promoted"
    );
    assert_eq!(ledger(&l).generation, generation);
    // Once settled, the same boot can still be confirmed, and the failure is cleared.
    assert_eq!(
        confirm(&w, &l, &s, &sys, &healthy_probe()).unwrap().action,
        "promoted"
    );
    assert!(ledger(&l).failure(&kver()).is_none());
}

#[test]
fn the_status_view_reports_what_is_observed_for_each_build() {
    use crate::model::lifecycle_rows;
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, i2, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(
        &l,
        &[
            ("BootOrder", &order),
            ("BootCurrent", &i2.to_le_bytes()),
            ("BootNext", &i1.to_le_bytes()),
        ],
    );
    let rows = lifecycle_rows(&ledger(&l), Some(&BootSnapshot::read(&s)));
    let row = |i: u16| rows.iter().find(|r| r.entry == i).unwrap().clone();
    let (good, old) = (row(i2), row(i1));
    assert_eq!(
        (
            good.state,
            good.boot_order_position,
            good.boot_current,
            good.boot_next
        ),
        ("good", Some(0), true, false)
    );
    assert_eq!(
        (
            old.state,
            old.boot_order_position,
            old.boot_current,
            old.boot_next
        ),
        ("superseded", Some(1), false, true)
    );
    assert_eq!(
        (good.entry_owned, old.entry_owned),
        (Some(true), Some(true))
    );
    // An entry that changed or vanished is reported, never assumed intact.
    let changed = firmware_with(&l, &[("BootOrder", &[4, 0])]).with_var(
        gid(&format!("Boot{i1:04X}")),
        7,
        &foreign(),
    );
    let rows = lifecycle_rows(&ledger(&l), Some(&BootSnapshot::read(&changed)));
    let old = rows.iter().find(|r| r.entry == i1).unwrap();
    assert_eq!(
        (old.entry_owned, old.boot_order_position),
        (Some(false), None)
    );
    let gone = firmware();
    let rows = lifecycle_rows(&ledger(&l), Some(&BootSnapshot::read(&gone)));
    assert!(rows.iter().all(|r| r.entry_owned == Some(false)));
    // Without firmware access nothing is claimed.
    let rows = lifecycle_rows(&ledger(&l), None);
    assert!(
        rows.iter()
            .all(|r| r.entry_owned.is_none() && r.boot_order_position.is_none())
    );
}

#[test]
fn boot_health_evaluates_and_changes_nothing_whatever_the_result() {
    let w = world();
    let l = lock(&w);
    let (_, s) = trying(&w, &l);
    let (_d, sys) = system_tree();
    let generation = ledger(&l).generation;
    let check = |probe: &Probe| {
        confirm_core(
            &ctx(&l, &s, BOOT_B),
            &w.esp,
            &sys,
            &running(1),
            probe,
            ConfirmMode::CheckOnly,
        )
        .unwrap()
    };
    // Healthy: reported, and not promoted.
    let c = check(&healthy_probe());
    assert_eq!((c.action, c.reasons.len()), ("healthy", 0));
    assert!(c.promoted.is_none());
    // Unhealthy: reported, and not recorded.
    let mut probe = healthy_probe();
    probe.startup = startup("starting", None);
    let c = check(&probe);
    assert_eq!(
        (c.action, codes(&c)),
        ("unhealthy", vec!["startup_not_finished"])
    );
    // Nothing at all changed: firmware, ledger generation, state, failure record, intents.
    assert!(s.mutations().is_empty());
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert_eq!(ledger(&l).generation, generation);
    assert_eq!(rec(&l, 1).state, BuildState::Trying);
    assert!(ledger(&l).failure(&kver()).is_none());
    assert_eq!(pending(&l), 0);
}

use crate::model::{
    BootNextOrigin, LifecycleRow, boot_next_message, boot_next_origin, lifecycle_rows,
    non_preferred, non_preferred_message,
};

fn rows_of(l: &StateLock, s: &MemoryStore) -> Vec<LifecycleRow> {
    lifecycle_rows(&ledger(l), Some(&BootSnapshot::read(s)))
}

fn observe_report(l: &StateLock, w: &World, s: &MemoryStore, n: u8) -> String {
    let c = ctx(l, s, BOOT_B);
    let list = reconcile_core(&c, &w.esp, &running(n)).unwrap();
    let note = running_note(&c, &list);
    human(
        Verb::Reconcile,
        &LifecycleResult::Done(
            Outcome::Reconciled(list, note, None),
            Vec::new(),
            Box::default(),
        ),
    )
}

#[test]
fn running_the_good_build_is_not_reported_as_non_preferred() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (_i1, i2, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(
        &l,
        &[("BootOrder", &order), ("BootCurrent", &i2.to_le_bytes())],
    );
    assert_eq!(non_preferred(&rows_of(&l, &s)), None);
    let text = observe_report(&l, &w, &s, 2);
    assert_eq!(text, "No trial boot is pending.\n");
}

#[test]
fn running_a_superseded_build_names_both_builds_and_claims_no_next_boot() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, i2, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(
        &l,
        &[("BootOrder", &order), ("BootCurrent", &i1.to_le_bytes())],
    );
    let n = non_preferred(&rows_of(&l, &s)).unwrap();
    assert_eq!(
        (n.running.build.clone(), n.running.state, n.running.entry),
        (id(1).to_string(), "superseded", i1)
    );
    let p = n.preferred.clone().unwrap();
    assert_eq!(
        (p.build.clone(), p.state, p.entry),
        (id(2).to_string(), "good", i2)
    );
    let msg = non_preferred_message(&n).unwrap();
    let (short1, short2) = (id(1).to_string(), id(2).to_string());
    for part in [
        format!(
            "This boot uses Boot{i1:04X}, kernel {} (build {}).",
            kver(),
            &short1[..8]
        ),
        format!(
            "The default is Boot{i2:04X}, kernel {} (build {})",
            kver(),
            &short2[..8]
        ),
    ] {
        assert!(msg.contains(&part), "{part}: {msg}");
    }
    // Firmware behaviour is not promised.
    for claim in ["will boot", "boots next", "next boot"] {
        assert!(!msg.contains(claim), "{claim}: {msg}");
    }
}

#[test]
fn a_non_good_build_without_a_preferred_one_gets_no_preferred_claim() {
    let w = world();
    let l = lock(&w);
    // The only build is a running trial: nothing is `good`.
    let (i1, s) = trying(&w, &l);
    let n = non_preferred(&rows_of(&l, &s)).unwrap();
    assert_eq!((n.running.state, n.running.entry), ("trying", i1));
    assert_eq!(n.preferred, None);
    // The status diagnostic is not emitted at all in that case.
    assert_eq!(non_preferred_message(&n), None);

    // A good build whose entry is not first in BootOrder, or was changed, is not "preferred".
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, i2, _order) = two_generations(&w, &l, &sys);
    let not_first: Vec<u8> = [4, i2, i1].iter().flat_map(|i| i.to_le_bytes()).collect();
    let s = firmware_with(
        &l,
        &[
            ("BootOrder", &not_first),
            ("BootCurrent", &i1.to_le_bytes()),
        ],
    );
    assert_eq!(non_preferred(&rows_of(&l, &s)).unwrap().preferred, None);
    let order: Vec<u8> = [i2, i1, 4].iter().flat_map(|i| i.to_le_bytes()).collect();
    let s = firmware_with(
        &l,
        &[("BootOrder", &order), ("BootCurrent", &i1.to_le_bytes())],
    )
    .with_var(gid(&format!("Boot{i2:04X}")), 7, &foreign());
    assert_eq!(non_preferred(&rows_of(&l, &s)).unwrap().preferred, None);
}

#[test]
fn a_foreign_or_unknown_booted_entry_is_never_claimed_as_a_ruki_build() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, _i2, order) = two_generations(&w, &l, &sys);
    // Fedora's own entry (no build has it).
    let s = firmware_with(&l, &[("BootOrder", &order), ("BootCurrent", &[4, 0])]);
    assert_eq!(non_preferred(&rows_of(&l, &s)), None);
    assert_eq!(observe_report(&l, &w, &s, 1), "No trial boot is pending.\n");
    // The recorded index, but the live entry is no longer Ruki's.
    let s = firmware_with(
        &l,
        &[("BootOrder", &order), ("BootCurrent", &i1.to_le_bytes())],
    )
    .with_var(gid(&format!("Boot{i1:04X}")), 7, &foreign());
    assert_eq!(non_preferred(&rows_of(&l, &s)), None);
    // No BootCurrent, and no firmware access at all.
    let s = firmware_with(&l, &[("BootOrder", &order)]);
    assert_eq!(non_preferred(&rows_of(&l, &s)), None);
    assert_eq!(non_preferred(&lifecycle_rows(&ledger(&l), None)), None);
}

#[test]
fn an_ambiguous_entry_to_build_mapping_reports_nothing() {
    let row = |build: &str, state: &'static str, entry: u16, pos: Option<usize>, current: bool| {
        LifecycleRow {
            build: build.to_owned(),
            kver: kver().to_string(),
            state,
            entry,
            entry_owned: Some(true),
            boot_order_position: pos,
            boot_next: false,
            boot_current: current,
        }
    };
    // Two builds recorded with the booted entry: which one runs is not known.
    let rows = [
        row("aa", "superseded", 5, Some(1), true),
        row("bb", "failed", 5, Some(1), true),
        row("cc", "good", 6, Some(0), false),
    ];
    assert_eq!(non_preferred(&rows), None);
    // Two good builds, or a good build sharing its entry: no preferred build is named.
    let rows = [
        row("aa", "superseded", 5, Some(2), true),
        row("bb", "good", 6, Some(0), false),
        row("cc", "good", 7, Some(1), false),
    ];
    let n = non_preferred(&rows).unwrap();
    assert_eq!(
        (n.preferred.clone(), non_preferred_message(&n)),
        (None, None)
    );
    let rows = [
        row("aa", "superseded", 5, Some(1), true),
        row("bb", "good", 6, Some(0), false),
        row("cc", "installed", 6, Some(0), false),
    ];
    assert_eq!(non_preferred(&rows).unwrap().preferred, None);
    // An entry whose ownership could not be read is not claimed either.
    let mut unknown = row("aa", "superseded", 5, Some(1), true);
    unknown.entry_owned = None;
    assert_eq!(
        non_preferred(&[unknown, row("bb", "good", 6, Some(0), false)]),
        None
    );
}

#[test]
fn observe_reports_a_superseded_running_build_and_changes_nothing() {
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (i1, _, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(
        &l,
        &[("BootOrder", &order), ("BootCurrent", &i1.to_le_bytes())],
    );
    let before = (ledger(&l).generation, rec(&l, 1).state, rec(&l, 2).state);
    let text = observe_report(&l, &w, &s, 1);
    let (short1, short2) = (id(1).to_string(), id(2).to_string());
    assert!(text.starts_with("No trial boot is pending.\n"), "{text}");
    assert!(
        text.contains(&format!(
            "This boot uses kernel {} (build {}), which is not the default.",
            kver(),
            &short1[..8]
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "The default is kernel {} (build {}).",
            kver(),
            &short2[..8]
        )),
        "{text}"
    );
    // Reporting only: no classification, no ledger commit, no firmware write, no intent.
    assert_eq!(
        (ledger(&l).generation, rec(&l, 1).state, rec(&l, 2).state),
        before
    );
    assert_eq!(before.1, BuildState::Superseded);
    assert!(s.mutations().is_empty());
    assert_eq!(pending(&l), 0);
    // The machine-readable form carries the same identities.
    let c = ctx(&l, &s, BOOT_B);
    let note = running_note(&c, &[]).unwrap();
    let v = Json::Object(json_body(&LifecycleResult::Done(
        Outcome::Reconciled(Vec::new(), Some(note), None),
        Vec::new(),
        Box::default(),
    )))
    .to_pretty_string();
    assert!(v.contains("\"running_non_preferred\""), "{v}");
    assert!(v.contains(&short1) && v.contains(&short2), "{v}");
}

#[test]
fn observe_does_not_repeat_a_build_it_has_just_classified() {
    let w = world();
    let l = lock(&w);
    let (i1, s) = trying(&w, &l);
    let c = ctx(&l, &s, BOOT_B);
    let list = reconcile_core(&c, &w.esp, &running(1)).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].index, i1);
    assert_eq!(running_note(&c, &list), None);
}

#[test]
fn boot_next_wording_follows_what_the_ledger_and_the_entry_show() {
    let w = world();
    let l = lock(&w);
    let i1 = stage_trial(&w, &l, 1);
    let short = id(1).to_string();
    // Staged by Ruki: the ledger says `staged`, the entry is intact, BootNext names it.
    let s = firmware_with(&l, &[("BootNext", &i1.to_le_bytes())]);
    let origin = boot_next_origin(&rows_of(&l, &s), true);
    assert!(matches!(&origin, BootNextOrigin::Ruki(b) if b.build == short && b.entry == i1));
    let msg = boot_next_message(i1, &origin);
    assert!(
        msg.contains(&format!(
            "scheduled by Ruki to try kernel {} (build {})",
            kver(),
            &short[..8]
        )),
        "{msg}"
    );
    // Foreign: no build has that entry.
    let s = firmware_with(&l, &[("BootNext", &[4, 0])]);
    let origin = boot_next_origin(&rows_of(&l, &s), true);
    assert_eq!(origin, BootNextOrigin::NotRuki);
    let msg = boot_next_message(4, &origin);
    assert_eq!(
        msg,
        "The next boot uses Boot0004 once (not scheduled by Ruki)"
    );
    // Without a ledger at all, the same: Ruki staged nothing.
    assert_eq!(boot_next_origin(&[], true), BootNextOrigin::NotRuki);
    // Unknown origin: an unreadable ledger, a changed entry, or a build that is not `staged`.
    assert_eq!(boot_next_origin(&[], false), BootNextOrigin::Unknown);
    let changed = firmware_with(&l, &[("BootNext", &i1.to_le_bytes())]).with_var(
        gid(&format!("Boot{i1:04X}")),
        7,
        &foreign(),
    );
    assert_eq!(
        boot_next_origin(&rows_of(&l, &changed), true),
        BootNextOrigin::Unknown
    );
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();
    let (old, _i2, order) = two_generations(&w, &l, &sys);
    let s = firmware_with(
        &l,
        &[("BootOrder", &order), ("BootNext", &old.to_le_bytes())],
    );
    let origin = boot_next_origin(&rows_of(&l, &s), true);
    assert_eq!(origin, BootNextOrigin::Unknown);
    let msg = boot_next_message(old, &origin);
    assert!(msg.contains("it is not known who scheduled it"), "{msg}");
    // No wording attributes BootNext to another tool or denies that Ruki sets it.
    for m in [
        boot_next_message(1, &BootNextOrigin::Unknown),
        boot_next_message(1, &BootNextOrigin::NotRuki),
    ] {
        assert!(
            !m.contains("another tool") && !m.contains("Ruki does not set"),
            "{m}"
        );
    }
}

/// Entry indexes are reused after retirement: a retired build that recorded the same index (its
/// entry deleted, the index now holding the staged build's entry) must not hide the origin.
/// Observed on Fedora 45: `boot_next_set` said "origin cannot be established" for Ruki's trial.
#[test]
fn a_retired_build_with_a_reused_entry_index_does_not_hide_the_staged_origin() {
    let row = |build: u8, state: &'static str, owned: Option<bool>| LifecycleRow {
        build: format!("{build:032x}"),
        kver: "7.3.6-300.fc45.x86_64".into(),
        state,
        entry: 7,
        entry_owned: owned,
        boot_order_position: None,
        boot_next: true,
        boot_current: false,
    };
    let staged = row(2, "staged", Some(true));
    let retired = row(1, "retired", Some(false));
    assert!(matches!(
        boot_next_origin(&[retired.clone(), staged.clone()], true),
        BootNextOrigin::Ruki(b) if b.build == format!("{:032x}", 2)
    ));
    // Only changed entries point there: nothing is claimed.
    assert_eq!(
        boot_next_origin(std::slice::from_ref(&retired), true),
        BootNextOrigin::Unknown
    );
    // Two intact Ruki entries at one index cannot happen; if it did, nothing is claimed.
    assert_eq!(
        boot_next_origin(&[staged, row(3, "staged", Some(true))], true),
        BootNextOrigin::Unknown
    );
    // An undetermined entry is never an origin.
    assert_eq!(
        boot_next_origin(&[row(2, "staged", None)], true),
        BootNextOrigin::Unknown
    );
}

/// `confirm --wait` settles only for a trial that reconciliation recorded as trying in this boot.
/// A normal boot, a trial of another boot (which confirm refuses) and an absent ledger run one
/// attempt at once; an unreadable ledger or an unknown boot keeps the full schedule.
#[test]
fn the_settle_delay_is_only_for_a_trial_of_this_boot() {
    use crate::state::LedgerLoad;
    let w = world();
    let l = lock(&w);
    // A normal boot: nothing staged or trying.
    let normal = LedgerLoad::Present(l.open_ledger().unwrap());
    assert!(!trial_awaits_confirmation(
        &normal,
        boot_id(BOOT_B).as_ref()
    ));
    // Reconciliation in boot B records the running trial as trying.
    let _ = trying(&w, &l);
    let after = LedgerLoad::Present(l.open_ledger().unwrap());
    assert!(trial_awaits_confirmation(&after, boot_id(BOOT_B).as_ref()));
    // The same record seen from another boot: confirm would refuse, so nothing to wait for.
    assert!(!trial_awaits_confirmation(&after, boot_id(BOOT_A).as_ref()));
    // Uncertain: keep waiting.
    assert!(trial_awaits_confirmation(&after, None));
    let broken = LedgerLoad::Failed(crate::state::StateError::Unsafe {
        path: "/var/lib/ruki".into(),
        detail: "test".into(),
    });
    assert!(trial_awaits_confirmation(&broken, boot_id(BOOT_B).as_ref()));
    assert!(!trial_awaits_confirmation(
        &LedgerLoad::Absent,
        boot_id(BOOT_B).as_ref()
    ));
}

fn verdict_in(l: &StateLock, boot: &str) -> crate::attention::Verdict {
    let ledger = ledger(l);
    let good = ledger
        .records()
        .find(|r| r.state == BuildState::Good)
        .cloned();
    crate::attention::working_verdict(&ledger, good.as_ref(), boot_id(boot).as_ref())
}

/// The README tells the user to enroll the TPM2 once `ruki status` reports `Ruki: OK`. Observed on
/// Fedora 45: it said so during the first trial boot, 10 seconds after startup. Enrollment was
/// refused, the user restarted, and that restart cancelled the trial.
///
/// This follows the README through that restart and the recovery from it: `OK` is reported only for
/// the confirmed default, and an interrupted trial can be tried again.
#[test]
fn the_documented_setup_reports_ok_only_after_the_trial_is_confirmed() {
    use crate::attention::Verdict;
    const BOOT_C: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const BOOT_D: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
    let w = world();
    let l = lock(&w);
    let (_d, sys) = system_tree();

    // `ruki update`: installed and staged, nothing confirmed.
    let index = stage_trial(&w, &l, 1);
    assert!(matches!(verdict_in(&l, BOOT_A), Verdict::TrialPending(_)));

    // The first boot of the UKI: the trial runs, and a restart now would cancel it.
    let s = running_trial(&l, 1, index);
    let o = reconcile_core(&ctx(&l, &s, BOOT_B), &w.esp, &running(1)).unwrap();
    assert_eq!(o[0].classification, Classification::Trying);
    let Verdict::TrialRunning(text) = verdict_in(&l, BOOT_B) else {
        panic!("{:?}", verdict_in(&l, BOOT_B));
    };
    assert!(text.contains("Restarting earlier cancels the trial"));

    // The user restarts after two minutes. The firmware uses Fedora's entry again.
    let s = firmware_with(&l, &[("BootCurrent", &[4, 0])]);
    let grub = Running {
        cmdline: Some("BOOT_IMAGE=/vmlinuz root=UUID=abcd".into()),
        ..running(1)
    };
    let o = reconcile_core(&ctx(&l, &s, BOOT_C), &w.esp, &grub).unwrap();
    assert_eq!(o[0].classification, Classification::NotConfirmed);
    assert!(!matches!(verdict_in(&l, BOOT_C), Verdict::Ok(_)));
    let (_, line) = trial_line(&o[0]);
    let retry = format!("`sudo ruki boot stage {}`", short(&id(1)));
    assert!(line.contains(&retry), "{line}");

    // That command schedules the trial again, by the short id it prints.
    let build = boot::find_build(&ledger(&l), &short(&id(1))).unwrap();
    let d = boot::stage_core(&ctx(&l, &s, BOOT_C), &w.esp, &build).unwrap();
    assert_eq!((d.action, d.state), ("staged", BuildState::Staged));

    // This time the trial is left alone until it is confirmed.
    let s = running_trial(&l, 1, index);
    reconcile_core(&ctx(&l, &s, BOOT_D), &w.esp, &running(1)).unwrap();
    assert!(matches!(verdict_in(&l, BOOT_D), Verdict::TrialRunning(_)));
    let c = confirm_core(
        &ctx(&l, &s, BOOT_D),
        &w.esp,
        &sys,
        &running(1),
        &healthy_probe(),
        ConfirmMode::Promote,
    )
    .unwrap();
    assert_eq!(c.action, "promoted", "{:?}", c.reasons);
    assert!(matches!(verdict_in(&l, BOOT_D), Verdict::Ok(_)));
}

/// The user is told how long a trial takes; the service must match.
#[test]
fn the_trial_time_shown_is_the_time_the_service_waits() {
    let minutes = crate::ConfirmSchedule::SERVICE.first.as_secs() / 60;
    assert_eq!(
        crate::workflow::TRIAL_TIME,
        format!("about {minutes} minutes")
    );
}

#[test]
fn a_short_build_id_must_name_exactly_one_build() {
    let w = world();
    let l = lock(&w);
    stage_trial(&w, &l, 1);
    install(&w, &l, 2);
    let l = ledger(&l);
    let (a, b) = (id(1).to_string(), id(2).to_string());
    assert_eq!(boot::find_build(&l, &a).unwrap(), id(1));
    let common: String = a
        .chars()
        .zip(b.chars())
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| x)
        .collect();
    let e = boot::find_build(&l, &common).unwrap_err();
    assert_eq!((e.code, e.status), ("ambiguous_build", ExitStatus::Refused));
    let e = boot::find_build(&l, "ffffffff").unwrap_err();
    assert_eq!(e.code, "unknown_build");
}
