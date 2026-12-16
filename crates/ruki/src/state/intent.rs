//! Write-ahead intents and their reconciliation rules.
//!
//! An intent is made durable **before** the action it describes. After a crash, the next
//! locked Ruki run reconciles every pending intent from *observed facts only*. The functions
//! here are pure: callers (ESP placement, firmware writes) supply the observations and
//! perform the returned actions. Every rule obeys the same principle: Ruki never deletes or
//! modifies anything whose ownership it cannot prove, and an undetermined fact keeps the intent
//! pending and blocks automatic writes.

use rukibldr::{BuildId, KernelRelease, Sha256Digest};

use super::model::{BootId, EspPath};

/// One write-ahead intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    /// Build and sign a UKI for `kver` from inputs with fingerprint `inputs` into Ruki's
    /// artifact directory for `build` (`ruki update`). Recorded before the build starts;
    /// completed once the build is in the ledger or its failure is recorded. See
    /// [`reconcile_build`].
    Build {
        build: BuildId,
        kver: KernelRelease,
        /// The input fingerprint.
        inputs: Sha256Digest,
    },
    /// Copy a signed UKI to the ESP: `tmp` is written, then renamed to `final_path`.
    Install {
        build: BuildId,
        /// The temporary name (`\EFI\ruki\.tmp-<build>`).
        tmp: EspPath,
        final_path: EspPath,
        /// The expected SHA-256 of the file.
        sha256: Sha256Digest,
    },
    /// Create `Boot<index>` with exactly `bytes`.
    CreateEntry {
        build: BuildId,
        /// The entry index.
        index: u16,
        /// The encoded load option.
        bytes: Vec<u8>,
    },
    /// Set `BootNext` to `index` in boot session `boot_id`.
    StageNext {
        build: BuildId,
        /// The entry index.
        index: u16,
        /// The session that staged it.
        boot_id: BootId,
    },
    /// Replace `BootOrder` `old` with `new` (promotion).
    SetOrder {
        /// The build being promoted.
        build: BuildId,
        /// BootOrder before.
        old: Vec<u16>,
        /// BootOrder after.
        new: Vec<u16>,
        /// `ruki boot rollback`: the good build that becomes `rejected` (otherwise the previous
        /// good build becomes `superseded`).
        rejects: Option<BuildId>,
    },
    /// Retire a build: remove its index from BootOrder, delete its entry, delete its file.
    Retire {
        build: BuildId,
        /// Its entry, if it had one.
        index: Option<u16>,
        /// Its ESP file, if it had one.
        file: Option<EspPath>,
    },
}

impl Intent {
    /// The stable kind name used in intent files and JSON.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Install { .. } => "install",
            Self::CreateEntry { .. } => "create_entry",
            Self::StageNext { .. } => "stage_next",
            Self::SetOrder { .. } => "set_order",
            Self::Retire { .. } => "retire",
            Self::Build { .. } => "build",
        }
    }

    /// The build the intent belongs to.
    #[must_use]
    pub fn build(&self) -> &BuildId {
        match self {
            Self::Install { build, .. }
            | Self::CreateEntry { build, .. }
            | Self::StageNext { build, .. }
            | Self::SetOrder { build, .. }
            | Self::Retire { build, .. }
            | Self::Build { build, .. } => build,
        }
    }
}

/// Outcome of reconciling a `Build` intent. A build never touches the ESP, firmware or the
/// ledger before it is recorded, so an interrupted build only leaves Ruki's own artifact
/// directory (`/var/lib/ruki/artifacts/<build>`), which is kept as evidence and never reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildOutcome {
    /// The build reached the ledger: the intent is simply complete.
    Recorded,
    /// The build was interrupted before it was recorded: drop the intent, record the failure
    /// `build_interrupted` for its kernel, and keep the artifact directory as evidence.
    Abandoned,
}

/// Reconciles a `Build` intent from whether the ledger has the build.
#[must_use]
pub fn reconcile_build(recorded: bool) -> BuildOutcome {
    if recorded {
        BuildOutcome::Recorded
    } else {
        BuildOutcome::Abandoned
    }
}

/// An observed file on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileFact {
    /// No such file (the directory was listed successfully).
    Absent,
    /// The file exists with this SHA-256.
    Present(Sha256Digest),
    /// Could not be determined.
    Unknown,
}

/// What to do about an `Install` intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallResolution {
    /// Delete the recorded temporary file (never any other name).
    pub delete_tmp: bool,
    /// The outcome for the build.
    pub outcome: InstallOutcome,
}

/// Outcome of reconciling an `Install` intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// The final file is present with the expected hash: record the build as `Installed`.
    AdoptInstalled,
    /// Nothing was installed: drop the intent; the build stays `Signed`.
    NotInstalled,
    /// A file with another hash has the final name: leave it untouched and report
    /// `foreign_or_corrupt_file`.
    ForeignOrCorrupt,
    /// A fact could not be determined: keep the intent and refuse automatic writes.
    Undetermined,
}

/// Reconciles an `Install` intent.
#[must_use]
pub fn reconcile_install(
    expected: &Sha256Digest,
    tmp: &FileFact,
    final_file: &FileFact,
) -> InstallResolution {
    let outcome = match final_file {
        FileFact::Present(h) if h == expected => InstallOutcome::AdoptInstalled,
        FileFact::Present(_) => InstallOutcome::ForeignOrCorrupt,
        FileFact::Absent => InstallOutcome::NotInstalled,
        FileFact::Unknown => InstallOutcome::Undetermined,
    };
    // The temporary name is Ruki's by construction (unique per build, recorded before it was
    // created); it is deleted whatever its content, but only if positively present.
    let delete_tmp = matches!(tmp, FileFact::Present(_));
    let outcome = if matches!(tmp, FileFact::Unknown) && outcome != InstallOutcome::ForeignOrCorrupt
    {
        InstallOutcome::Undetermined
    } else {
        outcome
    };
    InstallResolution {
        delete_tmp,
        outcome,
    }
}

/// An observed boot entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryFact {
    /// `Boot<index>` does not exist.
    Absent,
    /// `Boot<index>` exists with these bytes.
    Bytes(Vec<u8>),
    /// Could not be read.
    Unknown,
}

/// Outcome of reconciling a `CreateEntry` intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateEntryOutcome {
    /// The entry exists with exactly the intended bytes: record `Registered`.
    AdoptRegistered,
    /// The entry was never written: drop the intent.
    NotCreated,
    /// Another writer owns the index: drop the intent, never touch the entry.
    Foreign,
    /// Keep the intent; refuse automatic writes.
    Undetermined,
}

/// Reconciles a `CreateEntry` intent.
#[must_use]
pub fn reconcile_create_entry(intended: &[u8], entry: &EntryFact) -> CreateEntryOutcome {
    match entry {
        EntryFact::Bytes(b) if b.as_slice() == intended => CreateEntryOutcome::AdoptRegistered,
        EntryFact::Bytes(_) => CreateEntryOutcome::Foreign,
        EntryFact::Absent => CreateEntryOutcome::NotCreated,
        EntryFact::Unknown => CreateEntryOutcome::Undetermined,
    }
}

/// An observed `BootNext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootNextFact {
    /// Not set.
    Absent,
    /// Set to this index.
    Value(u16),
    /// Could not be read.
    Unknown,
}

/// Outcome of reconciling a `StageNext` intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageNextOutcome {
    /// BootNext is Ruki's for this session: record `Staged`.
    AdoptStaged,
    /// BootNext points at Ruki's entry but was set in another boot session: report
    /// `stale_own_boot_next`; never delete it automatically (`ruki boot unstage`).
    StaleOwnBootNext,
    /// BootNext is absent or foreign: the build stays `Registered` (or `Deferred`).
    NotStaged,
    /// Keep the intent; refuse automatic writes.
    Undetermined,
}

/// Reconciles a `StageNext` intent. `entry_is_ours` is whether `Boot<index>` still has the
/// ledger's bytes.
#[must_use]
pub fn reconcile_stage_next(
    index: u16,
    staged_in: &BootId,
    current_boot: Option<&BootId>,
    boot_next: BootNextFact,
    entry_is_ours: Option<bool>,
) -> StageNextOutcome {
    match boot_next {
        BootNextFact::Unknown => StageNextOutcome::Undetermined,
        BootNextFact::Absent => StageNextOutcome::NotStaged,
        BootNextFact::Value(v) if v != index => StageNextOutcome::NotStaged,
        BootNextFact::Value(_) => match (entry_is_ours, current_boot) {
            (None, _) | (_, None) => StageNextOutcome::Undetermined,
            (Some(false), _) => StageNextOutcome::NotStaged,
            (Some(true), Some(b)) if b == staged_in => StageNextOutcome::AdoptStaged,
            (Some(true), Some(_)) => StageNextOutcome::StaleOwnBootNext,
        },
    }
}

/// Outcome of reconciling a `SetOrder` intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOrderOutcome {
    /// BootOrder is the new value: record `Good`.
    AdoptGood,
    /// BootOrder is still the old value: re-run the confirmation conditions.
    RerunConfirm,
    /// Someone else changed BootOrder: re-plan from a fresh snapshot, never overwrite.
    ForeignChange,
    /// Keep the intent; refuse automatic writes.
    Undetermined,
}

/// Reconciles a `SetOrder` intent; `current` is `None` if BootOrder could not be read.
#[must_use]
pub fn reconcile_set_order(old: &[u16], new: &[u16], current: Option<&[u16]>) -> SetOrderOutcome {
    match current {
        None => SetOrderOutcome::Undetermined,
        Some(c) if c == new => SetOrderOutcome::AdoptGood,
        Some(c) if c == old => SetOrderOutcome::RerunConfirm,
        Some(_) => SetOrderOutcome::ForeignChange,
    }
}

/// One remaining step of a `Retire` intent, in the order that never leaves a dangling
/// reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetireStep {
    /// Remove the index from BootOrder (keeping the relative order of the others).
    RemoveFromBootOrder(u16),
    /// Delete `Boot<index>` (it still has the ledger's bytes).
    DeleteEntry(u16),
    /// Delete the ESP file (it still has the ledger's hash).
    DeleteFile(EspPath),
}

/// Observations for a `Retire` intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetireFacts {
    /// Whether BootOrder contains the index (`None`: unreadable).
    pub in_boot_order: Option<bool>,
    pub entry: EntryFact,
    pub file: FileFact,
}

/// Result of planning the remainder of a `Retire` intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetirePlan {
    /// Perform these steps in order (possibly none: the retirement is complete).
    RollForward(Vec<RetireStep>),
    /// The entry or file is no longer provably Ruki's: stop, keep it, report
    /// `cleanup_blocked`.
    Blocked(&'static str),
    /// A fact could not be determined: keep the intent.
    Undetermined,
}

/// Plans the remaining steps of a `Retire` intent (roll forward, idempotent).
#[must_use]
pub fn plan_retire(
    index: Option<u16>,
    file: Option<&EspPath>,
    entry_bytes: Option<&[u8]>,
    file_sha256: Option<&Sha256Digest>,
    facts: &RetireFacts,
) -> RetirePlan {
    let mut steps = Vec::new();
    if let Some(i) = index {
        match facts.in_boot_order {
            None => return RetirePlan::Undetermined,
            Some(true) => steps.push(RetireStep::RemoveFromBootOrder(i)),
            Some(false) => {}
        }
        match &facts.entry {
            EntryFact::Unknown => return RetirePlan::Undetermined,
            EntryFact::Absent => {}
            EntryFact::Bytes(b) if Some(b.as_slice()) == entry_bytes => {
                steps.push(RetireStep::DeleteEntry(i));
            }
            EntryFact::Bytes(_) => return RetirePlan::Blocked("entry_not_owned"),
        }
    }
    if let Some(f) = file {
        match &facts.file {
            FileFact::Unknown => return RetirePlan::Undetermined,
            FileFact::Absent => {}
            FileFact::Present(h) if Some(h) == file_sha256 => {
                steps.push(RetireStep::DeleteFile(f.clone()));
            }
            FileFact::Present(_) => return RetirePlan::Blocked("file_not_owned"),
        }
    }
    RetirePlan::RollForward(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: &[u8]) -> Sha256Digest {
        Sha256Digest::of_bytes(b)
    }

    #[test]
    fn install_rules() {
        let e = h(b"uki");
        let r = reconcile_install(&e, &FileFact::Present(h(b"partial")), &FileFact::Absent);
        assert_eq!(
            r,
            InstallResolution {
                delete_tmp: true,
                outcome: InstallOutcome::NotInstalled
            }
        );
        let r = reconcile_install(&e, &FileFact::Absent, &FileFact::Present(e));
        assert_eq!(r.outcome, InstallOutcome::AdoptInstalled);
        assert!(!r.delete_tmp);
        let r = reconcile_install(&e, &FileFact::Present(e), &FileFact::Present(e));
        assert_eq!(
            r,
            InstallResolution {
                delete_tmp: true,
                outcome: InstallOutcome::AdoptInstalled
            }
        );
        let r = reconcile_install(&e, &FileFact::Absent, &FileFact::Present(h(b"other")));
        assert_eq!(r.outcome, InstallOutcome::ForeignOrCorrupt);
        assert_eq!(
            reconcile_install(&e, &FileFact::Absent, &FileFact::Unknown).outcome,
            InstallOutcome::Undetermined
        );
        assert_eq!(
            reconcile_install(&e, &FileFact::Unknown, &FileFact::Absent).outcome,
            InstallOutcome::Undetermined
        );
        assert!(!reconcile_install(&e, &FileFact::Unknown, &FileFact::Absent).delete_tmp);
    }

    #[test]
    fn create_entry_never_adopts_foreign_bytes() {
        assert_eq!(
            reconcile_create_entry(b"ab", &EntryFact::Bytes(b"ab".to_vec())),
            CreateEntryOutcome::AdoptRegistered
        );
        assert_eq!(
            reconcile_create_entry(b"ab", &EntryFact::Bytes(b"ac".to_vec())),
            CreateEntryOutcome::Foreign
        );
        assert_eq!(
            reconcile_create_entry(b"ab", &EntryFact::Absent),
            CreateEntryOutcome::NotCreated
        );
        assert_eq!(
            reconcile_create_entry(b"ab", &EntryFact::Unknown),
            CreateEntryOutcome::Undetermined
        );
    }

    #[test]
    fn stage_next_requires_same_session_and_owned_entry() {
        let a: BootId = "1fff0f3f-32fc-4732-a9a5-61d0abb96e33".parse().unwrap();
        let b: BootId = "8522a469-ab1d-47f7-ace5-65c74e0e1700".parse().unwrap();
        use StageNextOutcome::*;
        assert_eq!(
            reconcile_stage_next(5, &a, Some(&a), BootNextFact::Value(5), Some(true)),
            AdoptStaged
        );
        assert_eq!(
            reconcile_stage_next(5, &a, Some(&b), BootNextFact::Value(5), Some(true)),
            StaleOwnBootNext
        );
        assert_eq!(
            reconcile_stage_next(5, &a, Some(&a), BootNextFact::Value(4), Some(true)),
            NotStaged
        );
        assert_eq!(
            reconcile_stage_next(5, &a, Some(&a), BootNextFact::Absent, Some(true)),
            NotStaged
        );
        assert_eq!(
            reconcile_stage_next(5, &a, Some(&a), BootNextFact::Value(5), Some(false)),
            NotStaged
        );
        assert_eq!(
            reconcile_stage_next(5, &a, None, BootNextFact::Value(5), Some(true)),
            Undetermined
        );
        assert_eq!(
            reconcile_stage_next(5, &a, Some(&a), BootNextFact::Unknown, Some(true)),
            Undetermined
        );
    }

    #[test]
    fn set_order_distinguishes_new_old_and_foreign() {
        use SetOrderOutcome::*;
        assert_eq!(
            reconcile_set_order(&[4, 3], &[5, 4, 3], Some(&[5, 4, 3])),
            AdoptGood
        );
        assert_eq!(
            reconcile_set_order(&[4, 3], &[5, 4, 3], Some(&[4, 3])),
            RerunConfirm
        );
        assert_eq!(
            reconcile_set_order(&[4, 3], &[5, 4, 3], Some(&[3, 4])),
            ForeignChange
        );
        assert_eq!(reconcile_set_order(&[4, 3], &[5, 4, 3], None), Undetermined);
    }

    #[test]
    fn retire_rolls_forward_only_over_owned_objects() {
        let f: EspPath = "\\EFI\\ruki\\x.efi".parse().unwrap();
        let bytes = b"entry".as_slice();
        let hash = h(b"uki");
        let facts = |order, entry, file| RetireFacts {
            in_boot_order: order,
            entry,
            file,
        };
        // Nothing done yet: all three steps, in order.
        let p = plan_retire(
            Some(5),
            Some(&f),
            Some(bytes),
            Some(&hash),
            &facts(
                Some(true),
                EntryFact::Bytes(bytes.to_vec()),
                FileFact::Present(hash),
            ),
        );
        assert_eq!(
            p,
            RetirePlan::RollForward(vec![
                RetireStep::RemoveFromBootOrder(5),
                RetireStep::DeleteEntry(5),
                RetireStep::DeleteFile(f.clone())
            ])
        );
        // Crash after the entry deletion: only the file remains.
        let p = plan_retire(
            Some(5),
            Some(&f),
            Some(bytes),
            Some(&hash),
            &facts(Some(false), EntryFact::Absent, FileFact::Present(hash)),
        );
        assert_eq!(
            p,
            RetirePlan::RollForward(vec![RetireStep::DeleteFile(f.clone())])
        );
        // Complete.
        let p = plan_retire(
            Some(5),
            Some(&f),
            Some(bytes),
            Some(&hash),
            &facts(Some(false), EntryFact::Absent, FileFact::Absent),
        );
        assert_eq!(p, RetirePlan::RollForward(vec![]));
        // Someone else reused the index or replaced the file.
        assert_eq!(
            plan_retire(
                Some(5),
                Some(&f),
                Some(bytes),
                Some(&hash),
                &facts(
                    Some(false),
                    EntryFact::Bytes(b"other".to_vec()),
                    FileFact::Absent
                )
            ),
            RetirePlan::Blocked("entry_not_owned")
        );
        assert_eq!(
            plan_retire(
                Some(5),
                Some(&f),
                Some(bytes),
                Some(&hash),
                &facts(Some(false), EntryFact::Absent, FileFact::Present(h(b"x")))
            ),
            RetirePlan::Blocked("file_not_owned")
        );
        assert_eq!(
            plan_retire(
                Some(5),
                None,
                Some(bytes),
                None,
                &facts(None, EntryFact::Absent, FileFact::Absent)
            ),
            RetirePlan::Undetermined
        );
    }
}
