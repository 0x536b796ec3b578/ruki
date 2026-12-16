//! Ruki's durable state: ledger records and the build state machine (`model`), the text format
//! (`codec`), write-ahead intents (`intent`) and their storage (`store`).

pub mod codec;
pub mod intent;
pub mod model;
pub mod store;

pub use model::{
    BootId, BuildRecord, BuildState, EspPath, Ledger, LedgerError, SignerPhase, SignerRecord,
    TpmPending, TpmRecord,
};
pub use store::{LedgerLoad, LockStatus, PendingIntent, StateError, StateLock, StatePaths};

use store::Policy;

/// A read-only view of Ruki's state, for `ruki state` and `ruki status`.
#[derive(Debug)]
pub struct StateView {
    /// The locations inspected.
    pub paths: StatePaths,
    pub ledger: LedgerLoad,
    /// Pending intents (an error if the journal is unsafe or unreadable).
    pub intents: Result<Vec<PendingIntent>, StateError>,
    /// The lock, observed without taking it.
    pub lock: LockStatus,
}

impl StateView {
    /// Collects the view without taking the lock and without writing anything.
    #[must_use]
    pub fn collect(paths: &StatePaths) -> Self {
        Self::collect_with(paths, Policy::PRODUCTION)
    }

    pub(crate) fn collect_with(paths: &StatePaths, policy: Policy) -> Self {
        Self {
            paths: paths.clone(),
            ledger: store::load_ledger(paths, policy),
            intents: store::pending_intents(paths, policy),
            lock: store::lock_status(paths),
        }
    }

    /// Whether automatic writes would be allowed: a present or absent (uninitialised) ledger,
    /// a readable journal with no unreadable intent. Anything else blocks automatic writes.
    #[must_use]
    pub fn writes_allowed(&self) -> bool {
        let ledger_ok = matches!(self.ledger, LedgerLoad::Absent | LedgerLoad::Present(_));
        let journal_ok = self
            .intents
            .as_ref()
            .is_ok_and(|v| v.iter().all(|p| p.content.is_ok()));
        ledger_ok && journal_ok
    }
}
