//! Where signing and verification find their tools and system facts, and how their failures map
//! to exit statuses. The checks, the `sbsign`/`sbverify` processes and their work directories
//! are in `rukibldr` ([`rukibldr::sign`], [`rukibldr::verify_signature`]). Key contents are
//! never read here and never printed: reports carry the key path only.

use std::path::PathBuf;

use rukibldr::exec::{CommandRunner, SystemRunner};
use rukibldr::sign::{FailureClass, SignError};

use crate::ExitStatus;

/// Where `ruki uki sign`/`verify-signature` find their tools and system facts.
/// [`SignHost::host`] is the real system; tests substitute a fake runner. The ownership policy
/// (root) is `rukibldr`'s and cannot be changed here.
pub struct SignHost {
    /// Starts `sbsign`/`sbverify` ([`SystemRunner`] on the host).
    pub runner: Box<dyn CommandRunner>,
    /// Source of the effective uid (`/proc/self/status`).
    pub proc_status: PathBuf,
}

impl SignHost {
    /// The running system.
    #[must_use]
    pub fn host() -> Self {
        Self {
            runner: Box::new(SystemRunner),
            proc_status: PathBuf::from("/proc/self/status"),
        }
    }
}

/// A stable code, a message, and the kept work directory (if any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignFailure {
    pub(crate) code: &'static str,
    /// The stage at which it failed (`precondition`, `structure`, `cryptographic`, …).
    pub(crate) stage: &'static str,
    pub(crate) message: String,
    pub(crate) status: ExitStatus,
    pub(crate) work_dir: Option<PathBuf>,
}

impl SignFailure {
    pub(crate) fn from_error(e: &SignError) -> Self {
        let status = class_status(e.class());
        Self {
            code: e.code(),
            stage: e.stage().name(),
            message: e.to_string(),
            status,
            work_dir: e.work_dir().map(std::path::Path::to_path_buf),
        }
    }
}

/// The exit status of a signing failure class: refused 11, signing failed 12, signature invalid 13, Ruki's own I/O 1.
pub(crate) fn class_status(class: FailureClass) -> ExitStatus {
    match class {
        FailureClass::Refused => ExitStatus::Refused,
        FailureClass::SignFailed => ExitStatus::SignFailed,
        FailureClass::SignatureInvalid => ExitStatus::SignatureInvalid,
        _ => ExitStatus::Fatal,
    }
}

/// The effective uid from a `/proc/<pid>/status` text (`Uid:` real, effective, saved, fs).
pub(crate) fn effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::effective_uid;

    #[test]
    fn effective_uid_is_the_second_field() {
        assert_eq!(effective_uid("Uid:\t1000\t0\t0\t0\n"), Some(0));
        assert_eq!(effective_uid("Uid:\t0\t1000\t1000\t1000\n"), Some(1000));
        assert_eq!(effective_uid("Name: x\n"), None);
    }
}
