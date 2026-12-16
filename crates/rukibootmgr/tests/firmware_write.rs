//! The minimal firmware writer (`rukibootmgr::write`) against an in-memory store with
//! fault injection and against efivarfs-format fixture directories.
//!
//! Nothing here touches the host's firmware: `EfivarfsStore` is only ever given a temporary
//! directory. These tests prove the writer's logic (validation, preconditions, read-back, error
//! handling); they do **not** prove that a real firmware accepts the writes.

#![cfg(feature = "firmware-write")]

mod common;

use common::*;
use rukibootmgr::Observation;
use rukibootmgr::devpath::DevicePathNode;
use rukibootmgr::guid::EFI_GLOBAL_VARIABLE;
use rukibootmgr::loadopt::{BootIndex, BootOrder, LoadOption, LoadOptionAttributes};
use rukibootmgr::observation::AccessError;
use rukibootmgr::vars::{VarId, VarReader};
use rukibootmgr::write::{
    Applied, ApplyError, BOOT_VAR_ATTRIBUTES, BootVarStore, EfivarfsStore, Fault, MemoryStore,
    Mutation, StoreError, Target, VarOp, WriteOutcome, WritePermit, apply, validate_entry,
};

fn gid(name: &str) -> VarId {
    VarId::new(name, EFI_GLOBAL_VARIABLE).unwrap()
}

fn ruki_option() -> LoadOption {
    option(
        "Ruki 7.3.6-300.fc45.x86_64",
        vec![
            hd(ESP_UUID, 1, 2048, 1_228_800),
            DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
        ],
        text("\\EFI\\ruki\\tok-7.3.6-300.fc45.x86_64-0123.efi"),
    )
}

fn entry() -> Vec<u8> {
    ruki_option().encode().unwrap()
}

fn foreign() -> Vec<u8> {
    option(
        "Fedora",
        vec![
            hd(ESP_UUID, 1, 2048, 1_228_800),
            DevicePathNode::FilePath("\\EFI\\fedora\\shimx64.efi".into()),
        ],
        vec![],
    )
    .encode()
    .unwrap()
}

/// BootOrder 0004,0000; Boot0004 (Fedora) and Boot0000; BootCurrent 0004.
fn base() -> MemoryStore {
    MemoryStore::new()
        .with_var(gid("BootOrder"), 7, &[4, 0, 0, 0])
        .with_var(gid("BootCurrent"), 6, &[4, 0])
        .with_var(gid("Boot0004"), 7, &foreign())
        .with_var(gid("Boot0000"), 7, &foreign())
}

fn permit() -> WritePermit {
    WritePermit::granted()
}

fn create(index: u16) -> VarOp {
    VarOp::CreateEntry {
        index: BootIndex(index),
        bytes: entry(),
    }
}

fn set_next(index: u16) -> VarOp {
    VarOp::SetNext {
        index: BootIndex(index),
        entry_bytes: entry(),
    }
}

fn prepend(index: u16, expected: &[u16]) -> VarOp {
    VarOp::PrependOrder {
        index: BootIndex(index),
        entry_bytes: entry(),
        expected: BootOrder(expected.iter().copied().map(BootIndex).collect()),
    }
}

fn pre_code(r: Result<Applied, ApplyError>) -> &'static str {
    match r {
        Err(ApplyError::Precondition { code, .. }) => code,
        other => panic!("expected a precondition failure, got {other:?}"),
    }
}

// --- success paths ------------------------------------------------------------------------------

#[test]
fn create_entry_writes_exactly_one_variable_and_reads_it_back() {
    let s = base();
    assert_eq!(apply(&permit(), &s, &create(1)), Ok(Applied::Written));
    assert_eq!(s.data(&gid("Boot0001")), Some(entry()));
    assert_eq!(
        s.read(&gid("Boot0001")).present().unwrap().attributes.0,
        BOOT_VAR_ATTRIBUTES
    );
    assert_eq!(
        s.mutations(),
        vec![Mutation::Create("Boot0001".into(), entry())]
    );
    // Nothing else changed.
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    assert!(s.read(&gid("BootNext")).is_missing());
}

#[test]
fn stage_and_unstage_set_and_delete_boot_next_only() {
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(apply(&permit(), &s, &set_next(1)), Ok(Applied::Written));
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
    let clear = VarOp::ClearNext {
        index: BootIndex(1),
    };
    assert_eq!(apply(&permit(), &s, &clear), Ok(Applied::Written));
    assert!(s.read(&gid("BootNext")).is_missing());
    assert_eq!(
        s.mutations(),
        vec![
            Mutation::Create("BootNext".into(), vec![1, 0]),
            Mutation::DeleteBootNext
        ]
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
}

#[test]
fn prepend_keeps_every_other_index_in_order_and_is_idempotent() {
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(
        apply(&permit(), &s, &prepend(1, &[4, 0])),
        Ok(Applied::Written)
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![1, 0, 4, 0, 0, 0]));
    // Already first: nothing is written.
    assert_eq!(
        apply(&permit(), &s, &prepend(1, &[1, 4, 0])),
        Ok(Applied::AlreadySatisfied)
    );
    assert_eq!(s.mutations().len(), 1);
    // An index already in the list is moved, not duplicated.
    let s = base()
        .with_var(gid("BootOrder"), 7, &[4, 0, 1, 0, 0, 0])
        .with_var(gid("Boot0001"), 7, &entry());
    apply(&permit(), &s, &prepend(1, &[4, 1, 0])).unwrap();
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![1, 0, 4, 0, 0, 0]));
}

// --- invalid input ------------------------------------------------------------------------------

#[test]
fn invalid_entries_are_rejected_before_any_read_or_write() {
    let good = ruki_option();
    let mut inactive = good.clone();
    inactive.attributes = LoadOptionAttributes(0);
    let mut hidden = good.clone();
    hidden.attributes = LoadOptionAttributes(LoadOptionAttributes::ACTIVE | 8);
    let mut no_desc = good.clone();
    no_desc.description = String::new();
    let mut trailing = good.clone();
    trailing.device_path.trailing = vec![0];
    let mut extra_node = good.clone();
    extra_node
        .device_path
        .nodes
        .push(DevicePathNode::FilePath("\\x".into()));
    let mut no_file = good.clone();
    no_file.device_path.nodes.pop();
    let mut relative = good.clone();
    relative.device_path.nodes[1] = DevicePathNode::FilePath("EFI\\x.efi".into());
    let mut mbr = good.clone();
    if let DevicePathNode::HardDrive(h) = &mut mbr.device_path.nodes[0] {
        h.signature_type = 1;
        h.mbr_type = 1;
    }
    let mut part0 = good.clone();
    if let DevicePathNode::HardDrive(h) = &mut part0.device_path.nodes[0] {
        h.partition_number = 0;
    }
    let mut huge = good.clone();
    huge.optional_data = vec![0; 4096];
    let cases: Vec<Vec<u8>> = [
        inactive, hidden, no_desc, trailing, extra_node, no_file, relative, mbr, part0, huge,
    ]
    .iter()
    .map(|o| o.encode().unwrap())
    .chain([vec![], vec![1, 0, 0], entry()[..20].to_vec()])
    .collect();
    for bytes in cases {
        assert!(validate_entry(&bytes).is_err());
        let s = base();
        let op = VarOp::CreateEntry {
            index: BootIndex(1),
            bytes,
        };
        let e = apply(&permit(), &s, &op).unwrap_err();
        assert!(matches!(e, ApplyError::Invalid(_)), "{e:?}");
        assert!(e.nothing_written());
        assert!(s.mutations().is_empty());
    }
    assert!(validate_entry(&entry()).is_ok());
}

#[test]
fn invalid_boot_orders_are_rejected() {
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    for expected in [&[][..], &[4, 4][..]] {
        let e = apply(&permit(), &s, &prepend(1, expected)).unwrap_err();
        assert!(matches!(e, ApplyError::Invalid(_)), "{e:?}");
    }
    assert!(s.mutations().is_empty());
}

// --- preconditions: existing firmware state is never overwritten --------------------------------

#[test]
fn create_refuses_an_existing_or_referenced_index() {
    assert_eq!(
        pre_code(apply(&permit(), &base(), &create(4))),
        "entry_exists"
    );
    // A lowercase spelling of the same index.
    let s = base().with_var(gid("Boot000a"), 7, &foreign());
    assert_eq!(pre_code(apply(&permit(), &s, &create(10))), "entry_exists");
    // Dangling references.
    let s = base().with_var(gid("BootOrder"), 7, &[4, 0, 7, 0]);
    assert_eq!(
        pre_code(apply(&permit(), &s, &create(7))),
        "index_referenced"
    );
    let s = base().with_var(gid("BootNext"), 7, &[7, 0]);
    assert_eq!(
        pre_code(apply(&permit(), &s, &create(7))),
        "index_referenced"
    );
    assert!(s.mutations().is_empty());
}

#[test]
fn a_present_boot_next_is_never_overwritten() {
    // Foreign value, the same value, and a malformed value: all refused.
    for value in [&[4u8, 0][..], &[1, 0][..], &[1][..]] {
        let s = base()
            .with_var(gid("Boot0001"), 7, &entry())
            .with_var(gid("BootNext"), 7, value);
        assert_eq!(
            pre_code(apply(&permit(), &s, &set_next(1))),
            "boot_next_present"
        );
        assert!(s.mutations().is_empty());
        assert_eq!(s.data(&gid("BootNext")), Some(value.to_vec()));
    }
}

#[test]
fn staging_requires_the_exact_entry_bytes() {
    let s = base();
    assert_eq!(
        pre_code(apply(&permit(), &s, &set_next(1))),
        "entry_missing"
    );
    let s = base().with_var(gid("Boot0001"), 7, &foreign());
    assert_eq!(
        pre_code(apply(&permit(), &s, &set_next(1))),
        "entry_changed"
    );
    assert_eq!(
        pre_code(apply(&permit(), &s, &prepend(1, &[4, 0]))),
        "entry_changed"
    );
    assert!(s.mutations().is_empty());
}

#[test]
fn clear_next_only_deletes_the_expected_value() {
    let clear = VarOp::ClearNext {
        index: BootIndex(1),
    };
    assert_eq!(
        pre_code(apply(&permit(), &base(), &clear)),
        "boot_next_absent"
    );
    let s = base().with_var(gid("BootNext"), 7, &[4, 0]);
    assert_eq!(pre_code(apply(&permit(), &s, &clear)), "boot_next_changed");
    assert_eq!(s.data(&gid("BootNext")), Some(vec![4, 0]));
    assert!(s.mutations().is_empty());
}

#[test]
fn prepend_refuses_a_boot_order_that_is_not_the_expected_one() {
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(
        pre_code(apply(&permit(), &s, &prepend(1, &[0, 4]))),
        "boot_order_changed"
    );
    let s = MemoryStore::new().with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(
        pre_code(apply(&permit(), &s, &prepend(1, &[4]))),
        "boot_order_changed"
    );
    // Unexpected attributes: fail closed.
    let s = base()
        .with_var(gid("BootOrder"), 0x27, &[4, 0, 0, 0])
        .with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(
        pre_code(apply(&permit(), &s, &prepend(1, &[4, 0]))),
        "firmware_state_unknown"
    );
    assert!(s.mutations().is_empty());
}

#[test]
fn undetermined_state_fails_closed_without_writing() {
    let denied = || {
        Observation::Inaccessible(AccessError {
            kind: std::io::ErrorKind::PermissionDenied,
            detail: "x".into(),
        })
    };
    // BootOrder unreadable while creating; BootNext unreadable while staging.
    let s = base().with_observation(gid("BootOrder"), denied());
    assert_eq!(
        pre_code(apply(&permit(), &s, &create(1))),
        "firmware_state_unknown"
    );
    let s = base()
        .with_var(gid("Boot0001"), 7, &entry())
        .with_observation(gid("BootNext"), Observation::Invalid("short".into()));
    assert_eq!(
        pre_code(apply(&permit(), &s, &set_next(1))),
        "firmware_state_unknown"
    );
    assert!(s.mutations().is_empty());
}

#[test]
fn an_unavailable_store_is_refused_before_any_write() {
    let s = MemoryStore::unavailable();
    for op in [create(1), set_next(1), prepend(1, &[4])] {
        assert_eq!(
            pre_code(apply(&permit(), &s, &op)),
            "firmware_state_unknown"
        );
    }
    assert!(s.mutations().is_empty());
    assert_eq!(
        s.create(Target::BootNext, &[1, 0]),
        Err(StoreError::Unavailable("memory store".into()))
    );
}

// --- write failures and read-back ---------------------------------------------------------------

#[test]
fn a_failed_write_is_an_error_and_reports_what_was_observed() {
    let errors = [
        StoreError::PermissionDenied("Boot0001: EACCES".into()),
        StoreError::ReadOnly("Boot0001: EROFS".into()),
        StoreError::Rejected("Boot0001: EINVAL".into()),
        StoreError::NoSpace("Boot0001: ENOSPC".into()),
        StoreError::ShortWrite {
            name: "Boot0001".into(),
            written: 4,
            expected: 100,
        },
    ];
    for error in errors {
        let s = base();
        s.inject(Fault::Fail(error.clone()));
        let e = apply(&permit(), &s, &create(1)).unwrap_err();
        assert_eq!(
            e,
            ApplyError::Write {
                error: error.clone(),
                observed: WriteOutcome::NotApplied
            }
        );
        assert_eq!(e.code(), error.code());
        assert!(!e.nothing_written());
        assert!(s.read(&gid("Boot0001")).is_missing());
    }
}

#[test]
fn an_error_after_the_value_landed_is_still_an_error() {
    let s = base();
    s.inject(Fault::ApplyThenFail(StoreError::Io("EIO".into())));
    assert_eq!(
        apply(&permit(), &s, &create(1)),
        Err(ApplyError::Write {
            error: StoreError::Io("EIO".into()),
            observed: WriteOutcome::Applied
        })
    );
    // The same for a delete and a replace.
    let s = base()
        .with_var(gid("Boot0001"), 7, &entry())
        .with_var(gid("BootNext"), 7, &[1, 0]);
    s.inject(Fault::Fail(StoreError::Io("EIO".into())));
    let clear = VarOp::ClearNext {
        index: BootIndex(1),
    };
    assert!(matches!(
        apply(&permit(), &s, &clear),
        Err(ApplyError::Write {
            observed: WriteOutcome::NotApplied,
            ..
        })
    ));
    assert_eq!(s.data(&gid("BootNext")), Some(vec![1, 0]));
}

#[test]
fn a_write_that_reports_success_is_not_trusted_without_read_back() {
    // Silently dropped.
    let s = base();
    s.inject(Fault::Ignore);
    let e = apply(&permit(), &s, &create(1)).unwrap_err();
    assert!(matches!(e, ApplyError::Verify(_)), "{e:?}");
    assert_eq!(e.code(), "firmware_readback_mismatch");
    // Stored with other bytes.
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    s.inject(Fault::Corrupt(vec![9, 0]));
    assert!(matches!(
        apply(&permit(), &s, &set_next(1)),
        Err(ApplyError::Verify(_))
    ));
    // A delete that did not delete.
    let s = base().with_var(gid("BootNext"), 7, &[1, 0]);
    s.inject(Fault::Ignore);
    let clear = VarOp::ClearNext {
        index: BootIndex(1),
    };
    assert!(matches!(
        apply(&permit(), &s, &clear),
        Err(ApplyError::Verify(_))
    ));
    // A BootOrder replace that stored something else.
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    s.inject(Fault::Corrupt(vec![1, 0]));
    assert!(matches!(
        apply(&permit(), &s, &prepend(1, &[4, 0])),
        Err(ApplyError::Verify(_))
    ));
}

#[test]
fn an_immutable_variable_is_refused_and_the_flag_is_not_touched() {
    let s = base()
        .with_var(gid("Boot0001"), 7, &entry())
        .with_immutable(gid("BootOrder"));
    let e = apply(&permit(), &s, &prepend(1, &[4, 0])).unwrap_err();
    assert_eq!(e.code(), "variable_immutable");
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    assert_eq!(s.immutable(&gid("BootOrder")), Observation::Present(true));
}

// --- the efivarfs-format store, in a temporary directory ----------------------------------------

fn fixture_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_var(dir.path(), "BootOrder", GLOBAL, 7, &[4, 0, 0, 0]);
    write_var(dir.path(), "Boot0004", GLOBAL, 7, &foreign());
    write_var(dir.path(), "Boot0000", GLOBAL, 7, &foreign());
    dir
}

fn listing(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn efivarfs_store_writes_attributes_and_data_in_the_efivarfs_format() {
    let dir = fixture_dir();
    let before = listing(dir.path());
    let s = EfivarfsStore::with_root(dir.path());
    apply(&permit(), &s, &create(1)).unwrap();
    apply(&permit(), &s, &set_next(1)).unwrap();
    apply(&permit(), &s, &prepend(1, &[4, 0])).unwrap();
    let file = |n: &str| std::fs::read(dir.path().join(format!("{n}-{GLOBAL}"))).unwrap();
    let mut expected = 7u32.to_le_bytes().to_vec();
    expected.extend_from_slice(&entry());
    assert_eq!(file("Boot0001"), expected);
    assert_eq!(file("BootNext"), vec![7, 0, 0, 0, 1, 0]);
    assert_eq!(file("BootOrder"), vec![7, 0, 0, 0, 1, 0, 4, 0, 0, 0]);
    apply(
        &permit(),
        &s,
        &VarOp::ClearNext {
            index: BootIndex(1),
        },
    )
    .unwrap();
    // Exactly one new file, BootOrder changed, everything else byte-identical.
    let after = listing(dir.path());
    assert_eq!(after.len(), before.len() + 1);
    for (name, bytes) in &before {
        if !name.starts_with("BootOrder-") {
            assert!(after.contains(&(name.clone(), bytes.clone())), "{name}");
        }
    }
}

#[test]
fn efivarfs_store_never_replaces_through_create_and_never_creates_through_replace() {
    let dir = fixture_dir();
    let s = EfivarfsStore::with_root(dir.path());
    assert_eq!(
        s.create(Target::Entry(BootIndex(4)), &entry()),
        Err(StoreError::AlreadyExists("Boot0004".into()))
    );
    assert_eq!(
        s.replace(Target::BootNext, &[1, 0]),
        Err(StoreError::NotFound("BootNext".into()))
    );
    assert_eq!(
        s.delete_boot_next(),
        Err(StoreError::NotFound("BootNext".into()))
    );
    assert_eq!(listing(dir.path()), listing(fixture_dir().path()));
}

#[test]
fn efivarfs_store_does_not_follow_a_symlink() {
    let dir = fixture_dir();
    let outside = dir.path().join("outside");
    std::fs::write(&outside, b"keep").unwrap();
    std::os::unix::fs::symlink(&outside, dir.path().join(format!("BootNext-{GLOBAL}"))).unwrap();
    let s = EfivarfsStore::with_root(dir.path());
    assert!(s.create(Target::BootNext, &[1, 0]).is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
}

#[test]
fn efivarfs_store_reports_a_missing_store_and_permission_errors() {
    let dir = tempfile::tempdir().unwrap();
    let s = EfivarfsStore::with_root(dir.path().join("absent"));
    assert!(matches!(
        s.create(Target::BootNext, &[1, 0]),
        Err(StoreError::Unavailable(_))
    ));
    assert_eq!(
        pre_code(apply(&permit(), &s, &create(1))),
        "firmware_state_unknown"
    );

    // A directory that cannot be written (skipped when running as root).
    let dir = fixture_dir();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o555),
    )
    .unwrap();
    let s = EfivarfsStore::with_root(dir.path());
    let r = apply(&permit(), &s, &create(1));
    restore_permissions(dir.path());
    if std::fs::metadata("/proc/self").is_ok() && !is_root() {
        let e = r.unwrap_err();
        assert_eq!(e.code(), "firmware_permission_denied");
        assert!(matches!(
            e,
            ApplyError::Write {
                observed: WriteOutcome::NotApplied,
                ..
            }
        ));
    }
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

// --- retirement: BootOrder removal and entry deletion --------------------------------

fn remove(index: u16, expected: &[u16]) -> VarOp {
    VarOp::RemoveFromOrder {
        index: BootIndex(index),
        expected: BootOrder(expected.iter().copied().map(BootIndex).collect()),
    }
}

fn delete(index: u16) -> VarOp {
    VarOp::DeleteEntry {
        index: BootIndex(index),
        entry_bytes: entry(),
    }
}

#[test]
fn remove_from_order_keeps_every_other_index_in_order() {
    let s = base()
        .with_var(gid("BootOrder"), 7, &[1, 0, 4, 0, 0, 0])
        .with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(
        apply(&permit(), &s, &remove(1, &[1, 4, 0])),
        Ok(Applied::Written)
    );
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
    // The entry itself is untouched by the order change.
    assert_eq!(s.data(&gid("Boot0001")), Some(entry()));
    assert_eq!(s.mutations().len(), 1);
}

#[test]
fn remove_from_order_never_empties_boot_order_and_needs_the_exact_list() {
    let s = base()
        .with_var(gid("BootOrder"), 7, &[1, 0])
        .with_var(gid("Boot0001"), 7, &entry());
    assert!(matches!(
        apply(&permit(), &s, &remove(1, &[1])),
        Err(ApplyError::Invalid(_))
    ));
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    // The index must be in the expected list.
    assert!(matches!(
        apply(&permit(), &s, &remove(1, &[4, 0])),
        Err(ApplyError::Invalid(_))
    ));
    // The live list differs from the expected one: nothing is written.
    assert_eq!(
        pre_code(apply(&permit(), &s, &remove(4, &[4, 1, 0]))),
        "boot_order_changed"
    );
    assert!(s.mutations().is_empty());
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
}

#[test]
fn delete_entry_requires_exact_bytes_and_no_reference() {
    // Referenced by BootOrder.
    let s = base()
        .with_var(gid("BootOrder"), 7, &[1, 0, 4, 0])
        .with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(
        pre_code(apply(&permit(), &s, &delete(1))),
        "index_referenced"
    );
    // Referenced by BootNext.
    let s = base()
        .with_var(gid("Boot0001"), 7, &entry())
        .with_var(gid("BootNext"), 7, &[1, 0]);
    assert_eq!(
        pre_code(apply(&permit(), &s, &delete(1))),
        "index_referenced"
    );
    // A foreign entry (other bytes) is never deleted.
    assert_eq!(
        pre_code(apply(&permit(), &base(), &delete(4))),
        "entry_changed"
    );
    // Absent.
    assert_eq!(
        pre_code(apply(&permit(), &base(), &delete(1))),
        "entry_missing"
    );
    // Empty expected bytes are invalid.
    assert!(matches!(
        apply(
            &permit(),
            &base(),
            &VarOp::DeleteEntry {
                index: BootIndex(4),
                entry_bytes: vec![]
            }
        ),
        Err(ApplyError::Invalid(_))
    ));
    // Unreferenced and exact: deleted, nothing else changes.
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    assert_eq!(apply(&permit(), &s, &delete(1)), Ok(Applied::Written));
    assert!(s.read(&gid("Boot0001")).is_missing());
    assert_eq!(
        s.mutations(),
        vec![Mutation::DeleteEntry("Boot0001".into())]
    );
    assert_eq!(s.data(&gid("Boot0004")), Some(foreign()));
    assert_eq!(s.data(&gid("BootOrder")), Some(vec![4, 0, 0, 0]));
}

#[test]
fn a_failed_delete_reports_what_was_observed() {
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    s.inject(Fault::Fail(StoreError::Io("boom".into())));
    match apply(&permit(), &s, &delete(1)) {
        Err(ApplyError::Write { observed, .. }) => assert_eq!(observed, WriteOutcome::NotApplied),
        other => panic!("{other:?}"),
    }
    let s = base().with_var(gid("Boot0001"), 7, &entry());
    s.inject(Fault::Ignore);
    assert!(matches!(
        apply(&permit(), &s, &delete(1)),
        Err(ApplyError::Verify(_))
    ));
}

#[test]
fn efivarfs_store_deletes_an_entry_with_one_unlink_and_never_boot_order() {
    let dir = fixture_dir();
    let s = EfivarfsStore::with_root(dir.path());
    apply(&permit(), &s, &create(1)).unwrap();
    let before = listing(dir.path());
    apply(&permit(), &s, &delete(1)).unwrap();
    let after = listing(dir.path());
    assert_eq!(after.len(), before.len() - 1);
    assert!(!dir.path().join(format!("Boot0001-{GLOBAL}")).exists());
    // Every other variable is byte-identical.
    for item in &after {
        assert!(before.contains(item));
    }
    assert_eq!(
        s.delete_entry(BootIndex(1)),
        Err(StoreError::NotFound("Boot0001".into()))
    );
}
