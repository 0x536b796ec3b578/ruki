// `ruki boot register|stage|unstage`: real lock, ledger, journal and reconciliation;
// firmware is an in-memory store with fault injection, the ESP a temporary directory.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::time::Duration;

use rukibldr::Sha256Digest;
use rukibootmgr::vars::VarReader;
use rukibootmgr::write::{Fault, MemoryStore, Mutation, StoreError};

use super::*;
use crate::state::store::{Policy, Step};
use crate::state::{Ledger, StatePaths};

pub(crate) const ESP_UUID: &str = "11111111-2222-3333-4444-555555555555";
pub(crate) const BOOT_A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
pub(crate) const BOOT_B: &str = "bbbbbbbb-0000-4000-8000-000000000002";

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
    fs::create_dir_all(esp_dir.path().join("EFI/ruki")).unwrap();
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
            partuuid: Some(ESP_UUID.into()),
        },
        _state: state,
        esp_dir,
    }
}

pub(crate) fn lock(w: &World) -> StateLock {
    StateLock::acquire_with(&w.paths, w.policy, Duration::ZERO).unwrap()
}

pub(crate) fn id(n: u8) -> BuildId {
    format!("{n:032x}").parse().unwrap()
}

pub(crate) fn kver() -> KernelRelease {
    "7.3.6-300.fc45.x86_64".parse().unwrap()
}

pub(crate) fn gid(name: &str) -> VarId {
    VarId::new(name, EFI_GLOBAL_VARIABLE).unwrap()
}

pub(crate) fn boot_id(s: &str) -> Option<BootId> {
    Some(s.parse().unwrap())
}

pub(crate) fn esp_path(n: u8) -> EspPath {
    format!("\\EFI\\ruki\\tok-{}-{}.efi", kver(), id(n))
        .parse()
        .unwrap()
}

/// The bytes of a Ruki entry for build `n` (no system lookup: fixed geometry).
pub(crate) fn entry(n: u8) -> Vec<u8> {
    option_for(&esp_path(n), "Ruki test").encode().unwrap()
}

pub(crate) fn option_for(path: &EspPath, description: &str) -> LoadOption {
    LoadOption {
        attributes: LoadOptionAttributes(LoadOptionAttributes::ACTIVE),
        description: description.into(),
        device_path: DevicePath {
            nodes: vec![
                DevicePathNode::HardDrive(HardDriveNode {
                    partition_number: 1,
                    partition_start: 2048,
                    partition_size: 1_228_800,
                    signature: *ESP_UUID.parse::<Guid>().unwrap().as_bytes(),
                    mbr_type: 2,
                    signature_type: 2,
                }),
                DevicePathNode::FilePath(SHIM_PATH.into()),
            ],
            end_data: vec![],
            trailing: vec![],
        },
        optional_data: ucs2::encode_nul_terminated(path.as_str()).unwrap(),
    }
}

pub(crate) fn foreign() -> Vec<u8> {
    let mut o = option_for(&esp_path(99), "Fedora");
    o.optional_data.clear();
    o.encode().unwrap()
}

/// BootOrder 0004,0000 with two foreign entries; BootCurrent 0004.
pub(crate) fn firmware() -> MemoryStore {
    MemoryStore::new()
        .with_var(gid("BootOrder"), 7, &[4, 0, 0, 0])
        .with_var(gid("BootCurrent"), 6, &[4, 0])
        .with_var(gid("Boot0004"), 7, &foreign())
        .with_var(gid("Boot0000"), 7, &foreign())
}

/// Records build `n` as installed, with its file on the "ESP".
pub(crate) fn install(w: &World, l: &StateLock, n: u8) {
    let content = vec![n; 4096];
    let path = esp_path(n);
    fs::write(
        w.esp_dir.path().join("EFI/ruki").join(path.file_name()),
        &content,
    )
    .unwrap();
    let mut ledger = l.open_ledger().unwrap();
    let base = ledger.generation;
    let mut rec = BuildRecord::new(id(n), kver(), BuildState::Installed);
    rec.esp_path = Some(path);
    rec.sha256 = Some(Sha256Digest::of_bytes(&content));
    rec.size = Some(content.len() as u64);
    ledger.insert(rec).unwrap();
    l.commit(base, &mut ledger).unwrap();
}

pub(crate) fn ledger(l: &StateLock) -> Ledger {
    l.open_ledger().unwrap()
}

pub(crate) fn rec(l: &StateLock, n: u8) -> BuildRecord {
    ledger(l).get(&id(n)).cloned().unwrap()
}

pub(crate) fn ctx<'a>(l: &'a StateLock, s: &'a MemoryStore, boot: &str) -> Ctx<'a> {
    Ctx {
        lock: l,
        store: s,
        boot_id: boot_id(boot),
    }
}

pub(crate) fn register(c: &Ctx<'_>, w: &World, n: u8) -> Result<BootDone, InstallFailure> {
    register_core(c, &w.esp, &id(n), &|_, _| Ok(entry(n)))
}

pub(crate) fn pending(l: &StateLock) -> usize {
    pending_intents_locked(l).unwrap().len()
}

/// Installed → registered (Boot0001) → staged, in boot A.
pub(crate) fn staged(w: &World, l: &StateLock, s: &MemoryStore) {
    install(w, l, 1);
    let c = ctx(l, s, BOOT_A);
    register(&c, w, 1).unwrap();
    assert_eq!(stage_core(&c, &w.esp, &id(1)).unwrap().action, "staged");
}

#[test]
fn register_creates_one_entry_at_the_lowest_free_index_and_records_its_bytes() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    install(&w, &l, 1);
    let d = register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap();
    assert_eq!(
        (d.action, d.index, d.state),
        ("registered", Some(1), BuildState::Registered)
    );
    assert!(d.firmware_changed);
    // Exactly one firmware mutation; BootOrder, BootNext and foreign entries untouched.
    assert_eq!(
        s.mutations(),
        vec![Mutation::Create("Boot0001".into(), entry(1))]
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert!(s.read(&gid("BootNext")).is_missing());
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    let r = rec(&l, 1);
    assert_eq!((r.entry, r.entry_bytes), (Some(1), Some(entry(1))));
    assert_eq!(pending(&l), 0);
}

#[test]
fn register_is_idempotent_while_the_entry_is_still_ruki_s() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    install(&w, &l, 1);
    let c = ctx(&l, &s, BOOT_A);
    register(&c, &w, 1).unwrap();
    let generation = ledger(&l).generation;
    let d = register(&c, &w, 1).unwrap();
    assert_eq!(d.action, "already_registered");
    assert!(!d.firmware_changed);
    assert_eq!(s.mutations().len(), 1);
    assert_eq!(ledger(&l).generation, generation);
}

#[test]
fn register_skips_indices_that_exist_or_are_only_referenced() {
    let w = world();
    let l = lock(&w);
    // 0000 and 0004 exist; 0001 is a dangling BootOrder reference; 0002 is BootNext.
    let s = firmware()
        .with_var(gid("BootOrder"), 7, &[4, 0, 1, 0, 0, 0])
        .with_var(gid("BootNext"), 7, &[2, 0]);
    install(&w, &l, 1);
    let d = register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap();
    assert_eq!(d.index, Some(3));
}

#[test]
fn register_refusals_write_nothing() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    let c = ctx(&l, &s, BOOT_A);
    // Unknown build.
    assert_eq!(register(&c, &w, 9).unwrap_err().code, "unknown_build");
    // Not installed.
    let mut led = ledger(&l);
    let base = led.generation;
    led.insert(BuildRecord::new(id(2), kver(), BuildState::Signed))
        .unwrap();
    l.commit(base, &mut led).unwrap();
    assert_eq!(register(&c, &w, 2).unwrap_err().code, "not_installed");
    // The installed file is gone, then replaced.
    install(&w, &l, 1);
    let file = w
        .esp_dir
        .path()
        .join("EFI/ruki")
        .join(esp_path(1).file_name());
    fs::remove_file(&file).unwrap();
    assert_eq!(
        register(&c, &w, 1).unwrap_err().code,
        "installed_file_missing"
    );
    fs::write(&file, b"other").unwrap();
    assert_eq!(
        register(&c, &w, 1).unwrap_err().code,
        "installed_file_mismatch"
    );
    // An entry that is not the shape Ruki creates.
    install(&w, &l, 3);
    let e = register_core(&c, &w.esp, &id(3), &|_, _| Ok(vec![1, 2, 3])).unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("entry_not_constructible", ExitStatus::Refused)
    );
    // Undetermined firmware state.
    let unknown = firmware().with_observation(gid("BootOrder"), Observation::Invalid("x".into()));
    let e = register(&ctx(&l, &unknown, BOOT_A), &w, 3).unwrap_err();
    assert_eq!(e.code, "firmware_state_unknown");
    assert!(s.mutations().is_empty() && unknown.mutations().is_empty());
    assert_eq!(pending(&l), 0);
    assert_eq!(rec(&l, 3).state, BuildState::Installed);
}

#[test]
fn a_registered_entry_that_changed_is_no_longer_treated_as_ruki_s() {
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    let s = firmware();
    register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap();
    // The same ledger against firmware where Boot0001 has other bytes, or is gone.
    for other in [
        firmware().with_var(gid("Boot0001"), 7, &foreign()),
        firmware(),
    ] {
        let c = ctx(&l, &other, BOOT_A);
        assert_eq!(register(&c, &w, 1).unwrap_err().code, "entry_not_owned");
        assert_eq!(
            stage_core(&c, &w.esp, &id(1)).unwrap_err().code,
            "entry_not_owned"
        );
        assert_eq!(
            unstage_core(&c, &id(1)).unwrap_err().code,
            "entry_not_owned"
        );
        assert!(other.mutations().is_empty());
    }
}

#[test]
fn a_failed_entry_write_is_reported_and_leaves_a_truthful_ledger() {
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    // The write fails and nothing lands.
    let s = firmware();
    s.inject(Fault::Fail(StoreError::NoSpace("Boot0001".into())));
    let e = register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("firmware_no_space", ExitStatus::FirmwareFailed)
    );
    assert_eq!(rec(&l, 1).state, BuildState::Installed);
    assert_eq!(pending(&l), 0);
    assert!(
        e.reconciled
            .iter()
            .any(|n| n.contains("no entry was created"))
    );
    // The write reports an error but the value landed: still a failure, and the ledger adopts
    // the entry because its bytes are exactly the intended ones.
    let s = firmware();
    s.inject(Fault::ApplyThenFail(StoreError::Io("EIO".into())));
    let e = register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap_err();
    assert_eq!(e.status, ExitStatus::FirmwareFailed);
    assert_eq!(rec(&l, 1).state, BuildState::Registered);
    assert_eq!(pending(&l), 0);
    assert_eq!(
        register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap().action,
        "already_registered"
    );
}

#[test]
fn an_unverified_entry_write_is_not_reported_as_success() {
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    // The store says OK but stored other bytes: read-back fails, the index is another
    // writer's as far as Ruki can prove, and it is left alone.
    let s = firmware();
    s.inject(Fault::Corrupt(foreign()));
    let e = register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("firmware_readback_mismatch", ExitStatus::FirmwareFailed)
    );
    let r = rec(&l, 1);
    assert_eq!((r.state, r.entry), (BuildState::Installed, None));
    assert_eq!(s.data(&gid("Boot0001")), Some(foreign()));
    assert_eq!(pending(&l), 0);
}

#[test]
fn stage_sets_boot_next_and_unstage_deletes_it() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    staged(&w, &l, &s);
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    let r = rec(&l, 1);
    assert_eq!((r.state, r.boot_id), (BuildState::Staged, boot_id(BOOT_A)));
    // Idempotent in the same boot.
    let c = ctx(&l, &s, BOOT_A);
    let d = stage_core(&c, &w.esp, &id(1)).unwrap();
    assert_eq!((d.action, d.firmware_changed), ("already_staged", false));
    let d = unstage_core(&c, &id(1)).unwrap();
    assert_eq!((d.action, d.state), ("unstaged", BuildState::Registered));
    assert!(s.read(&gid("BootNext")).is_missing());
    assert_eq!(rec(&l, 1).boot_id, None);
    // Unstaging again writes nothing.
    let d = unstage_core(&c, &id(1)).unwrap();
    assert_eq!((d.action, d.firmware_changed), ("not_staged", false));
    assert_eq!(
        s.mutations(),
        vec![
            Mutation::Create("Boot0001".into(), entry(1)),
            Mutation::Create("BootNext".into(), vec![1, 0]),
            Mutation::DeleteBootNext,
        ]
    );
    // BootOrder was never touched.
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert_eq!(pending(&l), 0);
}

#[test]
fn a_foreign_boot_next_is_deferred_never_overwritten_or_deleted() {
    let w = world();
    let l = lock(&w);
    let s = firmware().with_var(gid("BootNext"), 7, &[4, 0]);
    install(&w, &l, 1);
    let c = ctx(&l, &s, BOOT_A);
    register(&c, &w, 1).unwrap();
    let d = stage_core(&c, &w.esp, &id(1)).unwrap();
    assert_eq!((d.action, d.state), ("deferred", BuildState::Deferred));
    assert_eq!(d.deferral.as_ref().map(|r| r.0), Some("boot_next_present"));
    assert_eq!(BootResult::Done(d).status(), ExitStatus::Warnings);
    assert_eq!(
        unstage_core(&c, &id(1)).unwrap_err().code,
        "foreign_boot_next"
    );
    assert_eq!(s.data(&gid("BootNext")), Some(vec![4, 0]));
    assert_eq!(s.mutations().len(), 1); // the entry creation only
    // Once the foreign BootNext is gone, a deferred build can be staged.
    let s2 = firmware().with_var(gid("Boot0001"), 7, &entry(1));
    let d = stage_core(&ctx(&l, &s2, BOOT_A), &w.esp, &id(1)).unwrap();
    assert_eq!((d.action, d.state), ("staged", BuildState::Staged));
}

#[test]
fn pending_firmware_updates_defer_staging() {
    let fwupd: Guid = FWUPD_GUID.parse().unwrap();
    let fwupd_entry = option_for(&esp_path(50), FWUPD_ENTRY).encode().unwrap();
    let cases: Vec<(MemoryStore, &str)> = vec![
        (
            firmware().with_var(VarId::new("fwupd-abc-0", fwupd).unwrap(), 7, &[0; 8]),
            "fwupd_update_pending",
        ),
        (
            firmware().with_var(gid("Boot0007"), 7, &fwupd_entry),
            "fwupd_entry_present",
        ),
        (
            firmware().with_var(gid("OsIndications"), 7, &4u64.to_le_bytes()),
            "capsule_update_pending",
        ),
        (
            firmware().with_var(gid("OsIndications"), 7, &[1]),
            "firmware_state_unknown",
        ),
    ];
    for (s, code) in cases {
        let w = world();
        let l = lock(&w);
        install(&w, &l, 1);
        let c = ctx(&l, &s, BOOT_A);
        register(&c, &w, 1).unwrap();
        let d = stage_core(&c, &w.esp, &id(1)).unwrap();
        assert_eq!(d.deferral.as_ref().map(|r| r.0), Some(code));
        assert!(s.read(&gid("BootNext")).is_missing(), "{code}");
        assert_eq!(rec(&l, 1).state, BuildState::Deferred);
    }
    // Other OsIndications bits (boot to firmware UI) are not a firmware update.
    let s = firmware().with_var(gid("OsIndications"), 7, &1u64.to_le_bytes());
    assert_eq!(firmware_update_marker(&s).unwrap(), None);
}

#[test]
fn stage_refusals_write_nothing() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    install(&w, &l, 1);
    install(&w, &l, 2);
    let c = ctx(&l, &s, BOOT_A);
    // Not registered.
    assert_eq!(
        stage_core(&c, &w.esp, &id(1)).unwrap_err().code,
        "not_registered"
    );
    assert_eq!(unstage_core(&c, &id(1)).unwrap_err().code, "not_registered");
    register(&c, &w, 1).unwrap();
    register(&c, &w, 2).unwrap();
    // The installed file changed since registration.
    let file = w
        .esp_dir
        .path()
        .join("EFI/ruki")
        .join(esp_path(1).file_name());
    let saved = fs::read(&file).unwrap();
    fs::write(&file, b"tampered").unwrap();
    assert_eq!(
        stage_core(&c, &w.esp, &id(1)).unwrap_err().code,
        "installed_file_mismatch"
    );
    fs::write(&file, saved).unwrap();
    // No boot id.
    let no_boot = Ctx {
        lock: &l,
        store: &s,
        boot_id: None,
    };
    assert_eq!(
        stage_core(&no_boot, &w.esp, &id(1)).unwrap_err().code,
        "boot_id_unavailable"
    );
    assert_eq!(s.mutations().len(), 2); // the two entry creations
    assert_eq!(pending(&l), 0);
    // Only one build can be staged.
    stage_core(&c, &w.esp, &id(1)).unwrap();
    assert_eq!(
        stage_core(&c, &w.esp, &id(2)).unwrap_err().code,
        "another_build_staged"
    );
    // BootNext unreadable.
    let unknown = firmware()
        .with_var(gid("Boot0001"), 7, &entry(1))
        .with_observation(gid("BootNext"), Observation::Invalid("x".into()));
    let cu = ctx(&l, &unknown, BOOT_A);
    assert_eq!(
        unstage_core(&cu, &id(1)).unwrap_err().code,
        "firmware_state_unknown"
    );
    assert!(unknown.mutations().is_empty());
}

#[test]
fn a_boot_next_from_an_earlier_boot_is_stale_and_only_unstage_removes_it() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    staged(&w, &l, &s);
    // A later boot: BootNext still points at Ruki's entry (the firmware did not consume it).
    let later = ctx(&l, &s, BOOT_B);
    let e = stage_core(&later, &w.esp, &id(1)).unwrap_err();
    assert_eq!(e.code, "stale_own_boot_next");
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    assert_eq!(unstage_core(&later, &id(1)).unwrap().action, "unstaged");
    assert_eq!(rec(&l, 1).state, BuildState::Registered);
}

#[test]
fn a_consumed_boot_next_makes_unstage_correct_the_ledger_without_writing() {
    let w = world();
    let l = lock(&w);
    let s = firmware();
    staged(&w, &l, &s);
    // The firmware consumed BootNext: the same ledger, firmware without it.
    let after = firmware().with_var(gid("Boot0001"), 7, &entry(1));
    let c = ctx(&l, &after, BOOT_B);
    // Staging again from `staged` is refused rather than guessed.
    assert_eq!(
        stage_core(&c, &w.esp, &id(1)).unwrap_err().code,
        "invalid_state"
    );
    let d = unstage_core(&c, &id(1)).unwrap();
    assert_eq!((d.action, d.state), ("not_staged", BuildState::Registered));
    assert!(after.mutations().is_empty());
}

#[test]
fn failed_and_unverified_boot_next_writes_are_errors() {
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    let s = firmware();
    let c = ctx(&l, &s, BOOT_A);
    register(&c, &w, 1).unwrap();
    // Permission denied (for example an LSM denial): nothing staged.
    s.inject(Fault::Fail(StoreError::PermissionDenied("BootNext".into())));
    let e = stage_core(&c, &w.esp, &id(1)).unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("firmware_permission_denied", ExitStatus::FirmwareFailed)
    );
    assert_eq!(rec(&l, 1).state, BuildState::Registered);
    assert_eq!(pending(&l), 0);
    // The store says OK but nothing was stored.
    s.inject(Fault::Ignore);
    let e = stage_core(&c, &w.esp, &id(1)).unwrap_err();
    assert_eq!(e.code, "firmware_readback_mismatch");
    assert_eq!(rec(&l, 1).state, BuildState::Registered);
    // The store reports an error but BootNext landed: an error, and the ledger says staged.
    s.inject(Fault::ApplyThenFail(StoreError::Io("EIO".into())));
    let e = stage_core(&c, &w.esp, &id(1)).unwrap_err();
    assert_eq!(e.status, ExitStatus::FirmwareFailed);
    assert_eq!(rec(&l, 1).state, BuildState::Staged);
    // A failed delete keeps BootNext and the staged state.
    s.inject(Fault::Fail(StoreError::Io("EIO".into())));
    let e = unstage_core(&c, &id(1)).unwrap_err();
    assert_eq!(e.status, ExitStatus::FirmwareFailed);
    assert_eq!(rec(&l, 1).state, BuildState::Staged);
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    assert_eq!(pending(&l), 0);
}

pub(crate) fn create_intent(n: u8, index: u16) -> Intent {
    Intent::CreateEntry {
        build: id(n),
        index,
        bytes: entry(n),
    }
}

#[test]
fn register_crash_points_reconcile() {
    // 1. Killed after the intent, before the write: nothing was created.
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    let s = firmware();
    l.record_intent(&create_intent(1, 1)).unwrap();
    let notes = reconcile_firmware(&l, Some(&s), None).unwrap();
    assert!(notes[0].contains("no entry was created"), "{notes:?}");
    assert_eq!((pending(&l), rec(&l, 1).state), (0, BuildState::Installed));

    // 2. Killed after the write, before the ledger commit: the entry is adopted.
    l.record_intent(&create_intent(1, 1)).unwrap();
    let s = firmware().with_var(gid("Boot0001"), 7, &entry(1));
    let notes = reconcile_firmware(&l, Some(&s), None).unwrap();
    assert!(
        notes[0].contains("Boot0001 was already created"),
        "{notes:?}"
    );
    let r = rec(&l, 1);
    assert_eq!(
        (r.state, r.entry, r.entry_bytes),
        (BuildState::Registered, Some(1), Some(entry(1)))
    );
    assert_eq!(pending(&l), 0);

    // 3. Killed after the commit, before the intent was completed: just completed.
    l.record_intent(&create_intent(1, 1)).unwrap();
    let generation = ledger(&l).generation;
    reconcile_firmware(&l, Some(&s), None).unwrap();
    assert_eq!((pending(&l), ledger(&l).generation), (0, generation));

    // 4. Another writer took the index meanwhile: left untouched, nothing adopted.
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    l.record_intent(&create_intent(1, 1)).unwrap();
    let s = firmware().with_var(gid("Boot0001"), 7, &foreign());
    let notes = reconcile_firmware(&l, Some(&s), None).unwrap();
    assert!(notes[0].contains("another writer"), "{notes:?}");
    assert_eq!((pending(&l), rec(&l, 1).entry), (0, None));

    // 5. Undetermined: the intent is kept and everything refuses.
    l.record_intent(&create_intent(1, 1)).unwrap();
    let s = firmware().with_observation(gid("Boot0001"), Observation::Unknown("EIO".into()));
    let e = reconcile_firmware(&l, Some(&s), None).unwrap_err();
    assert_eq!(e.code, "reconciliation_undetermined");
    assert_eq!(pending(&l), 1);
    // Without a variable store the intent cannot be judged at all.
    let e = reconcile_firmware(&l, None, None).unwrap_err();
    assert_eq!(
        (e.code, e.status),
        ("firmware_unavailable", ExitStatus::EfiUnavailable)
    );
    for s in [firmware(), s] {
        assert!(s.mutations().is_empty());
    }
}

#[test]
fn a_ledger_commit_failure_after_the_entry_write_is_recovered_by_the_next_run() {
    let w = world();
    let s = firmware();
    {
        let l = lock(&w);
        install(&w, &l, 1);
    }
    {
        let l = lock(&w).with_fault(|st| st == Step::LedgerWritten);
        let e = register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap_err();
        assert_eq!(e.stage, "register");
        // The entry exists, the ledger does not know it yet, the intent says why.
        assert_eq!(s.data(&gid("Boot0001")), Some(entry(1)));
        assert_eq!(pending(&l), 1);
    }
    let l = lock(&w);
    assert_eq!(rec(&l, 1).state, BuildState::Installed);
    reconcile_firmware(&l, Some(&s), boot_id(BOOT_A).as_ref()).unwrap();
    assert_eq!(rec(&l, 1).state, BuildState::Registered);
    assert_eq!(pending(&l), 0);
    assert_eq!(s.mutations().len(), 1);
}

#[test]
fn stage_crash_points_reconcile() {
    let stage_intent = || Intent::StageNext {
        build: id(1),
        index: 1,
        boot_id: boot_id(BOOT_A).unwrap(),
    };
    let w = world();
    let l = lock(&w);
    install(&w, &l, 1);
    let s = firmware();
    register(&ctx(&l, &s, BOOT_A), &w, 1).unwrap();
    let a = boot_id(BOOT_A);
    let b = boot_id(BOOT_B);

    // 1. Killed before the write: not staged.
    l.record_intent(&stage_intent()).unwrap();
    let notes = reconcile_firmware(&l, Some(&s), a.as_ref()).unwrap();
    assert!(notes[0].contains("was not staged"), "{notes:?}");
    assert_eq!((pending(&l), rec(&l, 1).state), (0, BuildState::Registered));

    // 2. A foreign BootNext appeared instead: not staged, untouched.
    l.record_intent(&stage_intent()).unwrap();
    let f =
        firmware()
            .with_var(gid("Boot0001"), 7, &entry(1))
            .with_var(gid("BootNext"), 7, &[4, 0]);
    reconcile_firmware(&l, Some(&f), a.as_ref()).unwrap();
    assert_eq!((pending(&l), rec(&l, 1).state), (0, BuildState::Registered));
    assert!(f.mutations().is_empty());

    // 3. BootNext is Ruki's but the boot id is unknown: undetermined, intent kept.
    let staged_fw = || {
        firmware()
            .with_var(gid("Boot0001"), 7, &entry(1))
            .with_var(gid("BootNext"), 7, &[1, 0])
    };
    l.record_intent(&stage_intent()).unwrap();
    let e = reconcile_firmware(&l, Some(&staged_fw()), None).unwrap_err();
    assert_eq!(e.code, "reconciliation_undetermined");
    assert_eq!(pending(&l), 1);

    // 4. Killed after the write, a later boot: stale, never deleted, never adopted.
    let f = staged_fw();
    let notes = reconcile_firmware(&l, Some(&f), b.as_ref()).unwrap();
    assert!(notes[0].contains("from an earlier boot"), "{notes:?}");
    assert_eq!((pending(&l), rec(&l, 1).state), (0, BuildState::Registered));
    assert_eq!(f.data(&gid("BootNext")), Some(vec![1, 0]));
    assert!(f.mutations().is_empty());

    // 5. Killed after the write, the same boot: adopted as staged.
    l.record_intent(&stage_intent()).unwrap();
    let notes = reconcile_firmware(&l, Some(&staged_fw()), a.as_ref()).unwrap();
    assert!(notes[0].contains("recorded as staged"), "{notes:?}");
    let r = rec(&l, 1);
    assert_eq!(
        (r.state, r.boot_id, pending(&l)),
        (BuildState::Staged, a, 0)
    );
}

/// A system tree with one ESP (`vda1`, 252:1, mounted at `/boot/efi`) holding shim and a UKI.
pub(crate) fn system(root: &Path, lbs: u32, start_512: u64) -> (SystemRoot, EspTarget) {
    let w = |rel: &str, content: &str| {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    };
    let link = |target: &str, rel: &str| {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        symlink(target, p).unwrap();
    };
    w(
        "sys/devices/virtual/block/vda/queue/logical_block_size",
        &format!("{lbs}\n"),
    );
    w("sys/devices/virtual/block/vda/vda1/dev", "252:1\n");
    w("sys/devices/virtual/block/vda/vda1/partition", "1\n");
    w(
        "sys/devices/virtual/block/vda/vda1/start",
        &format!("{start_512}\n"),
    );
    w("sys/devices/virtual/block/vda/vda1/size", "1228800\n");
    link("../../devices/virtual/block/vda", "sys/class/block/vda");
    link(
        "../../devices/virtual/block/vda/vda1",
        "sys/class/block/vda1",
    );
    link("../../vda1", &format!("dev/disk/by-partuuid/{ESP_UUID}"));
    w(
        "proc/self/mountinfo",
        "61 22 252:1 / /boot/efi rw,relatime - vfat /dev/vda1 rw\n",
    );
    w("boot/efi/EFI/fedora/shimx64.efi", "shim");
    w(
        &format!("boot/efi/EFI/ruki/{}", esp_path(1).file_name()),
        "uki",
    );
    (
        SystemRoot::with_root(root),
        EspTarget {
            mount: "/boot/efi".into(),
            device: (252, 1),
            partuuid: Some(ESP_UUID.into()),
        },
    )
}

#[test]
fn entry_bytes_are_shim_plus_the_uki_path_on_the_selected_esp() {
    let dir = tempfile::tempdir().unwrap();
    let (sys, esp) = system(dir.path(), 512, 2048);
    let bytes = entry_bytes(&sys, &esp, &kver(), &id(1), &esp_path(1)).unwrap();
    let opt = write::validate_entry(&bytes).unwrap();
    assert_eq!(opt.attributes.0, LoadOptionAttributes::ACTIVE);
    assert_eq!(opt.description, format!("Ruki {} {}", kver(), id(1)));
    let hd = opt.device_path.hard_drive().unwrap();
    assert_eq!(
        (hd.partition_number, hd.partition_start, hd.partition_size),
        (1, 2048, 1_228_800)
    );
    assert_eq!(hd.signature, *ESP_UUID.parse::<Guid>().unwrap().as_bytes());
    assert_eq!(opt.device_path.file_path().as_deref(), Some(SHIM_PATH));
    // Shim's argument: the UKI path in UTF-16LE with a terminating NUL (what shim expects).
    let mut expected: Vec<u8> = esp_path(1)
        .as_str()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    expected.extend_from_slice(&[0, 0]);
    assert_eq!(opt.optional_data, expected);
    // Deterministic: the same facts give the same bytes.
    assert_eq!(
        bytes,
        entry_bytes(&sys, &esp, &kver(), &id(1), &esp_path(1)).unwrap()
    );

    // A 4096-byte-sector disk: the node stores logical blocks, not 512-byte sectors.
    let dir = tempfile::tempdir().unwrap();
    let (sys, esp) = system(dir.path(), 4096, 2048);
    let bytes = entry_bytes(&sys, &esp, &kver(), &id(1), &esp_path(1)).unwrap();
    let opt = write::validate_entry(&bytes).unwrap();
    let hd = opt.device_path.hard_drive().unwrap();
    assert_eq!((hd.partition_start, hd.partition_size), (256, 153_600));
}

#[test]
fn entry_construction_fails_closed() {
    let code = |r: Result<Vec<u8>, InstallFailure>| r.unwrap_err().code;
    let dir = tempfile::tempdir().unwrap();
    let (sys, esp) = system(dir.path(), 512, 2048);
    // No partition GUID, a malformed one, one that is not on this system.
    for partuuid in [None, Some("nope".to_owned()), Some(BOOT_A.to_owned())] {
        let e = EspTarget {
            partuuid,
            ..esp.clone()
        };
        assert_eq!(
            code(entry_bytes(&sys, &e, &kver(), &id(1), &esp_path(1))),
            "entry_not_constructible"
        );
    }
    // The GUID resolves to another device than the selected ESP.
    let e = EspTarget {
        device: (8, 1),
        ..esp.clone()
    };
    assert_eq!(
        code(entry_bytes(&sys, &e, &kver(), &id(1), &esp_path(1))),
        "entry_not_constructible"
    );
    // The UKI is not on the ESP.
    assert_eq!(
        code(entry_bytes(&sys, &esp, &kver(), &id(2), &esp_path(2))),
        "entry_not_constructible"
    );
    // Shim is not on the ESP.
    fs::remove_file(dir.path().join("boot/efi/EFI/fedora/shimx64.efi")).unwrap();
    assert_eq!(
        code(entry_bytes(&sys, &esp, &kver(), &id(1), &esp_path(1))),
        "entry_not_constructible"
    );
    // Geometry that is not a whole number of logical blocks.
    let dir = tempfile::tempdir().unwrap();
    let (sys, esp) = system(dir.path(), 4096, 2049);
    assert_eq!(
        code(entry_bytes(&sys, &esp, &kver(), &id(1), &esp_path(1))),
        "entry_not_constructible"
    );
}
