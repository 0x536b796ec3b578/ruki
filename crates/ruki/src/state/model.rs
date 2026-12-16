//! Ledger records and the per-build state machine.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use rukibldr::{BuildId, KernelRelease, Sha256Digest};

/// The persisted state of one build. `Building` is not persisted: an in-flight build is a
/// journal intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildState {
    /// Built and structurally valid (unsigned).
    Built,
    /// Signed and verified against the pinned certificate.
    Signed,
    /// A failed build, signature or installation, kept for evidence.
    Quarantined,
    /// Placed on the ESP and re-verified.
    Installed,
    /// A Ruki-owned boot entry exists (not in BootOrder).
    Registered,
    /// Staging was deferred (foreign BootNext or pending firmware update).
    Deferred,
    /// BootNext points at the entry (one-shot trial pending).
    Staged,
    /// The trial boot is running and being assessed.
    Trying,
    /// A foreign writer replaced Ruki's BootNext before the trial.
    Preempted,
    /// The firmware did not boot the candidate (for example shim refused it).
    FellBack,
    /// The executed image does not match the candidate.
    Mismatch,
    /// The trial boot happened but was not confirmed healthy.
    NotConfirmed,
    /// Confirmed healthy and promoted.
    Good,
    /// A newer build is Good.
    Superseded,
    /// It was good, and `ruki boot rollback` moved away from it: never promoted, staged or
    /// chosen by a rollback again.
    Rejected,
    /// Removed (entry and file); terminal.
    Retired,
}

const ALL_STATES: [BuildState; 16] = [
    BuildState::Built,
    BuildState::Signed,
    BuildState::Quarantined,
    BuildState::Installed,
    BuildState::Registered,
    BuildState::Deferred,
    BuildState::Staged,
    BuildState::Trying,
    BuildState::Preempted,
    BuildState::FellBack,
    BuildState::Mismatch,
    BuildState::NotConfirmed,
    BuildState::Good,
    BuildState::Superseded,
    BuildState::Rejected,
    BuildState::Retired,
];

impl BuildState {
    /// The stable snake_case name used in the ledger and in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Built => "built",
            Self::Signed => "signed",
            Self::Quarantined => "quarantined",
            Self::Installed => "installed",
            Self::Registered => "registered",
            Self::Deferred => "deferred",
            Self::Staged => "staged",
            Self::Trying => "trying",
            Self::Preempted => "preempted",
            Self::FellBack => "fell_back",
            Self::Mismatch => "mismatch",
            Self::NotConfirmed => "not_confirmed",
            Self::Good => "good",
            Self::Superseded => "superseded",
            Self::Rejected => "rejected",
            Self::Retired => "retired",
        }
    }

    /// Whether `self → to` is an allowed transition.
    ///
    /// The transition table. Explicit retries (`ruki boot retry`,
    /// operation O15) re-stage a candidate from `FellBack`, `Mismatch`, `NotConfirmed` or
    /// `Preempted`; unstaging returns `Staged → Registered`; an explicit re-promotion may return
    /// `Superseded → Good`. A rollback moves the good build to `Rejected`. Retirement
    /// is possible from every state that has no pending trial (`Staged` and `Trying` are never
    /// retired directly). `Retired` is terminal.
    #[must_use]
    pub fn can_transition_to(self, to: Self) -> bool {
        use BuildState::{
            Built, Deferred, FellBack, Good, Installed, Mismatch, NotConfirmed, Preempted,
            Quarantined, Registered, Rejected, Retired, Signed, Staged, Superseded, Trying,
        };
        matches!(
            (self, to),
            (Built, Signed | Quarantined)
                | (Signed, Installed | Quarantined | Retired)
                | (Installed, Registered | Quarantined | Retired)
                | (Registered, Staged | Deferred | Retired)
                | (Deferred, Staged | Retired)
                | (
                    Staged,
                    Trying | Preempted | FellBack | Mismatch | NotConfirmed | Registered
                )
                | (Trying, Good | NotConfirmed)
                | (
                    Preempted | FellBack | Mismatch | NotConfirmed,
                    Staged | Retired
                )
                | (Preempted, Registered)
                | (Good, Superseded | Rejected | Retired)
                | (Superseded, Good | Retired)
                | (Rejected | Quarantined, Retired)
        )
    }
}

impl fmt::Display for BuildState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BuildState {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        ALL_STATES
            .iter()
            .copied()
            .find(|st| st.as_str() == s)
            .ok_or(())
    }
}

/// The directory on the ESP that Ruki owns, as an EFI path.
pub const ESP_DIR: &str = "\\EFI\\ruki\\";

/// A validated EFI path of a Ruki-owned file on the ESP: `\EFI\ruki\<name>` with a single
/// component of `[A-Za-z0-9._+-]`, 1–200 characters, not `.`/`..`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EspPath(String);

impl EspPath {
    /// The path text (`\EFI\ruki\…`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The file name component.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0.get(ESP_DIR.len()..).unwrap_or_default()
    }
}

impl FromStr for EspPath {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let name = s
            .strip_prefix(ESP_DIR)
            .ok_or_else(|| format!("{s:?} is not under {ESP_DIR}"))?;
        let ok = !name.is_empty()
            && name.len() <= 200
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(format!("{s:?} is not a valid Ruki ESP file name"))
        }
    }
}

impl fmt::Display for EspPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A boot id (`/proc/sys/kernel/random/boot_id`): a lowercase UUID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootId(String);

impl BootId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for BootId {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let groups: Vec<&str> = s.split('-').collect();
        let lens = [8usize, 4, 4, 4, 12];
        let ok = groups.len() == lens.len()
            && groups.iter().zip(lens).all(|(g, n)| {
                g.len() == n
                    && g.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(format!("{s:?} is not a lowercase UUID"))
        }
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the ledger records about one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRecord {
    /// The build id (also the `ruki.uki=` token).
    pub id: BuildId,
    pub kver: KernelRelease,
    /// The current state.
    pub state: BuildState,
    /// The installed file, once placed.
    pub esp_path: Option<EspPath>,
    /// SHA-256 of the signed UKI.
    pub sha256: Option<Sha256Digest>,
    /// Size in bytes of the signed UKI.
    pub size: Option<u64>,
    /// The Ruki-owned boot entry index.
    pub entry: Option<u16>,
    /// The exact bytes of that entry (ownership = byte equality).
    pub entry_bytes: Option<Vec<u8>>,
    /// The boot id of the session that staged it.
    pub boot_id: Option<BootId>,
    /// The kernel package was removed while the build was protected.
    pub kernel_removed: bool,
    /// The input fingerprint the build was made from (`ruki update`).
    /// Absent for builds recorded by `ruki uki install`, which knows nothing of the inputs.
    pub inputs: Option<Sha256Digest>,
    /// The SHA-256 pin of the certificate the build was signed with (absent for older
    /// builds).
    pub cert: Option<Sha256Digest>,
    /// The build's UKI uses the hardened TPM2 profile (`tpm.unlock = tpm2`).
    pub tpm_profile: bool,
}

impl BuildRecord {
    /// A new record in `state` with no optional facts.
    #[must_use]
    pub fn new(id: BuildId, kver: KernelRelease, state: BuildState) -> Self {
        Self {
            id,
            kver,
            state,
            esp_path: None,
            sha256: None,
            size: None,
            entry: None,
            entry_bytes: None,
            boot_id: None,
            kernel_removed: false,
            inputs: None,
            cert: None,
            tpm_profile: false,
        }
    }
}

/// A TPM2 operation that was started and not yet recorded as finished. The LUKS2
/// header is re-read to find out what happened ([`TpmRecord::pre_slots`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmPending {
    /// `ruki tpm recovery-key`.
    Recovery,
    /// `ruki tpm enroll`.
    Enroll,
    /// `ruki tpm reseal`.
    Reseal,
    /// `ruki tpm remove`.
    Remove,
}

impl TpmPending {
    /// The ledger name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
            Self::Enroll => "enroll",
            Self::Reseal => "reseal",
            Self::Remove => "remove",
        }
    }
}

impl FromStr for TpmPending {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "recovery" => Ok(Self::Recovery),
            "enroll" => Ok(Self::Enroll),
            "reseal" => Ok(Self::Reseal),
            "remove" => Ok(Self::Remove),
            _ => Err(()),
        }
    }
}

/// What Ruki did and proved about the root volume's TPM2 unlock. The LUKS2 header is
/// the source of truth; this record says which of its slots Ruki created, which recovery slot
/// was **proven**, and the PCR 7 state at enrollment (drift diagnosis).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TpmRecord {
    /// The root volume's LUKS2 UUID.
    pub luks_uuid: String,
    /// The recovery-key slot Ruki enrolled (or adopted).
    pub recovery_slot: Option<u32>,
    /// When the user last proved the recovery key against exactly that slot (Unix seconds).
    pub recovery_proven: Option<u64>,
    /// The TPM2 slot Ruki enrolled.
    pub tpm_slot: Option<u32>,
    /// The PCR binding of that slot (`7+15`).
    pub pcrs: Option<String>,
    /// The slot requires a PIN.
    pub pin: bool,
    /// The live PCR 7 value at enrollment.
    pub pcr7: Option<Sha256Digest>,
    /// The PCR 7 events at enrollment (`component`, digest), in log order.
    pub pcr7_events: Vec<(String, Sha256Digest)>,
    /// An operation in progress.
    pub pending: Option<TpmPending>,
    /// The keyslots that existed before the pending operation started.
    pub pre_slots: Vec<u32>,
    /// The boot in which the TPM2 slot was enrolled (that boot was unlocked by a passphrase).
    pub boot_id: Option<BootId>,
    /// SHA-256 of the TPM's storage root key public area at enrollment
    /// (`/run/systemd/tpm2-srk-public-key.tpm2b_public`): the slot was sealed under it, so a
    /// different or missing SRK means the TPM was cleared or replaced.
    pub srk: Option<Sha256Digest>,
}

/// Where a signing key is in its life (`ruki key rotate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerPhase {
    /// Generated by `ruki key rotate`, waiting for MOK enrollment; not used yet.
    Staged,
    /// The key the configuration names.
    Active,
    /// Replaced by a rotation.
    Retired,
}

impl SignerPhase {
    /// The ledger name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }
}

impl FromStr for SignerPhase {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "staged" => Ok(Self::Staged),
            "active" => Ok(Self::Active),
            "retired" => Ok(Self::Retired),
            _ => Err(()),
        }
    }
}

/// The signing-key epoch of one certificate: `hardened` means every
/// UKI ever signed with it used the TPM2 profile. Only `ruki key rotate` creates a record, so
/// a certificate without one (every key created before version 1.1) has signed unhardened UKIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerRecord {
    /// The certificate pin.
    pub cert: Sha256Digest,
    /// Every UKI signed with it is hardened (vacuously true for a new key).
    pub hardened: bool,
    pub phase: SignerPhase,
}

/// Why a ledger change was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// The record's build id is already present.
    Duplicate(String),
    /// No record for the build id.
    Unknown(String),
    /// The state machine does not allow the transition.
    InvalidTransition {
        /// The build.
        id: String,
        /// Current state.
        from: BuildState,
        /// Requested state.
        to: BuildState,
    },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(id) => write!(f, "build {id} is already recorded"),
            Self::Unknown(id) => write!(f, "build {id} is not recorded"),
            Self::InvalidTransition { id, from, to } => {
                write!(f, "build {id}: transition {from} -> {to} is not allowed")
            }
        }
    }
}

impl std::error::Error for LedgerError {}

impl LedgerError {
    /// A stable snake_case code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Duplicate(_) => "duplicate_record",
            Self::Unknown(_) => "unknown_record",
            Self::InvalidTransition { .. } => "invalid_transition",
        }
    }
}

/// The last failed `ruki update` for one kernel release: a durable, inspectable record, so a
/// failure is never only an exit status (a kernel-install hook must exit 0). Replaced by the
/// next failure and removed by the next success for that kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureRecord {
    pub kver: KernelRelease,
    /// Where it stopped (`config`, `key`, `trust`, `inputs`, `build`, `verification`, …).
    pub stage: Code,
    /// The stable error code.
    pub code: Code,
    /// The build id, if one was allocated.
    pub build: Option<BuildId>,
    /// The input fingerprint, if it was computed.
    pub inputs: Option<Sha256Digest>,
}

/// A stable machine-readable code: `[a-z0-9_]{1,64}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Code(String);

impl Code {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Code {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let ok = !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(format!("invalid code {s:?}"))
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The ledger: Ruki's only source of truth for its own builds, files and entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ledger {
    /// Incremented by every commit; a commit must start from the current generation.
    pub generation: u64,
    /// `ruki disable`: Ruki's entries are out of `BootOrder` and no automatic action (hook,
    /// observation, confirmation, garbage collection) runs until `ruki enable`.
    pub disabled: bool,
    records: BTreeMap<String, BuildRecord>,
    failures: BTreeMap<String, FailureRecord>,
    /// The TPM2 record.
    pub tpm: Option<Box<TpmRecord>>,
    signers: BTreeMap<String, SignerRecord>,
}

impl Ledger {
    /// An empty ledger at generation 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// All records, ordered by build id.
    pub fn records(&self) -> impl Iterator<Item = &BuildRecord> {
        self.records.values()
    }

    #[must_use]
    pub fn get(&self, id: &BuildId) -> Option<&BuildRecord> {
        self.records.get(&id.to_string())
    }

    /// Adds a new record.
    ///
    /// # Errors
    ///
    /// [`LedgerError::Duplicate`] if the build id is already recorded.
    pub fn insert(&mut self, record: BuildRecord) -> Result<(), LedgerError> {
        let key = record.id.to_string();
        if self.records.contains_key(&key) {
            return Err(LedgerError::Duplicate(key));
        }
        self.records.insert(key, record);
        Ok(())
    }

    /// The last recorded failure of every kernel release, ordered by release.
    pub fn failures(&self) -> impl Iterator<Item = &FailureRecord> {
        self.failures.values()
    }

    /// The last recorded failure for `kver`.
    #[must_use]
    pub fn failure(&self, kver: &KernelRelease) -> Option<&FailureRecord> {
        self.failures.get(kver.as_str())
    }

    /// Records (replaces) the last failure for its kernel release.
    pub fn set_failure(&mut self, f: FailureRecord) {
        self.failures.insert(f.kver.as_str().to_owned(), f);
    }

    /// The signing-key epochs, ordered by pin.
    pub fn signers(&self) -> impl Iterator<Item = &SignerRecord> {
        self.signers.values()
    }

    /// The epoch of `cert`.
    #[must_use]
    pub fn signer(&self, cert: &Sha256Digest) -> Option<&SignerRecord> {
        self.signers.get(&cert.to_string())
    }

    /// Records (replaces) the epoch of a certificate.
    pub fn set_signer(&mut self, s: SignerRecord) {
        self.signers.insert(s.cert.to_string(), s);
    }

    /// Removes the failure record of `kver`; returns whether there was one.
    pub fn clear_failure(&mut self, kver: &KernelRelease) -> bool {
        self.failures.remove(kver.as_str()).is_some()
    }

    /// Clears `kernel_removed` on every non-retired build of `kver`: the kernel package is
    /// installed again. Returns the builds that changed.
    pub fn mark_kernel_present(&mut self, kver: &KernelRelease) -> Vec<BuildId> {
        self.records
            .values_mut()
            .filter(|r| r.kver == *kver && r.kernel_removed && r.state != BuildState::Retired)
            .map(|r| {
                r.kernel_removed = false;
                r.id
            })
            .collect()
    }

    /// Marks every build of `kver` as having lost its kernel package (`kernel-install remove`).
    /// Nothing else changes: the state, the ESP file and the boot entry stay as they are.
    /// Returns the builds that were newly marked.
    pub fn mark_kernel_removed(&mut self, kver: &KernelRelease) -> Vec<BuildId> {
        self.records
            .values_mut()
            .filter(|r| r.kver == *kver && !r.kernel_removed)
            .map(|r| {
                r.kernel_removed = true;
                r.id
            })
            .collect()
    }

    /// Moves `id` to `to`, enforcing [`BuildState::can_transition_to`], and returns the record
    /// for further updates.
    ///
    /// # Errors
    ///
    /// [`LedgerError::Unknown`] or [`LedgerError::InvalidTransition`].
    pub fn transition(
        &mut self,
        id: &BuildId,
        to: BuildState,
    ) -> Result<&mut BuildRecord, LedgerError> {
        let key = id.to_string();
        let rec = self
            .records
            .get_mut(&key)
            .ok_or_else(|| LedgerError::Unknown(key.clone()))?;
        if !rec.state.can_transition_to(to) {
            return Err(LedgerError::InvalidTransition {
                id: key,
                from: rec.state,
                to,
            });
        }
        rec.state = to;
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> BuildId {
        format!("{n:032x}").parse().unwrap()
    }

    fn kver() -> KernelRelease {
        "7.3.6-300.fc45.x86_64".parse().unwrap()
    }

    #[test]
    fn state_names_round_trip_and_are_unique() {
        let mut names: Vec<_> = ALL_STATES.iter().map(|s| s.as_str()).collect();
        for s in &ALL_STATES {
            assert_eq!(s.as_str().parse::<BuildState>(), Ok(*s));
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL_STATES.len());
        assert!("building".parse::<BuildState>().is_err());
    }

    #[test]
    fn the_happy_path_is_allowed() {
        use BuildState::*;
        let path = [
            Built, Signed, Installed, Registered, Staged, Trying, Good, Superseded, Retired,
        ];
        for w in path.windows(2) {
            assert!(w[0].can_transition_to(w[1]), "{} -> {}", w[0], w[1]);
        }
    }

    #[test]
    fn retired_is_terminal_and_nothing_skips_installation() {
        use BuildState::*;
        for s in &ALL_STATES {
            assert!(!Retired.can_transition_to(*s), "retired -> {s}");
            assert!(!s.can_transition_to(*s), "self loop {s}");
        }
        // A build can never become Registered/Staged/Good without being Installed first.
        for s in [Built, Signed, Quarantined] {
            for t in [Registered, Staged, Trying, Good] {
                assert!(!s.can_transition_to(t), "{s} -> {t}");
            }
        }
        // Good only through a trial.
        for s in &ALL_STATES {
            if s.can_transition_to(Good) {
                assert!(matches!(s, Trying | Superseded), "{s} -> good");
            }
        }
    }

    #[test]
    fn ledger_enforces_uniqueness_and_transitions() {
        let mut l = Ledger::new();
        l.insert(BuildRecord::new(id(1), kver(), BuildState::Built))
            .unwrap();
        assert_eq!(
            l.insert(BuildRecord::new(id(1), kver(), BuildState::Built))
                .unwrap_err()
                .code(),
            "duplicate_record"
        );
        l.transition(&id(1), BuildState::Signed).unwrap();
        let err = l.transition(&id(1), BuildState::Good).unwrap_err();
        assert_eq!(err.code(), "invalid_transition");
        assert_eq!(l.get(&id(1)).unwrap().state, BuildState::Signed);
        assert_eq!(
            l.transition(&id(2), BuildState::Signed).unwrap_err().code(),
            "unknown_record"
        );
    }

    #[test]
    fn kernel_removed_is_cleared_when_the_kernel_returns_but_never_on_retired_builds() {
        let mut l = Ledger::new();
        l.insert(BuildRecord::new(id(1), kver(), BuildState::Good))
            .unwrap();
        l.insert(BuildRecord::new(id(2), kver(), BuildState::Retired))
            .unwrap();
        assert_eq!(l.mark_kernel_removed(&kver()).len(), 2);
        assert_eq!(l.mark_kernel_present(&kver()), vec![id(1)]);
        assert!(!l.get(&id(1)).unwrap().kernel_removed);
        assert!(l.get(&id(2)).unwrap().kernel_removed);
        assert!(l.mark_kernel_present(&kver()).is_empty());
    }

    #[test]
    fn esp_paths_and_boot_ids_are_strict() {
        let p: EspPath = "\\EFI\\ruki\\abc-7.3.6-300.fc45.x86_64-0123.efi"
            .parse()
            .unwrap();
        assert_eq!(p.file_name(), "abc-7.3.6-300.fc45.x86_64-0123.efi");
        for bad in [
            "\\EFI\\fedora\\shimx64.efi",
            "\\EFI\\ruki\\",
            "\\EFI\\ruki\\..",
            "\\EFI\\ruki\\a\\b.efi",
            "\\EFI\\ruki\\a b.efi",
            "\\EFI\\ruki\\a=b",
            "/EFI/ruki/x.efi",
        ] {
            assert!(bad.parse::<EspPath>().is_err(), "{bad}");
        }
        assert!(
            "1fff0f3f-32fc-4732-a9a5-61d0abb96e33"
                .parse::<BootId>()
                .is_ok()
        );
        for bad in [
            "1FFF0F3F-32FC-4732-A9A5-61D0ABB96E33",
            "1fff0f3f32fc4732a9a561d0abb96e33",
            "",
        ] {
            assert!(bad.parse::<BootId>().is_err(), "{bad}");
        }
    }
}
