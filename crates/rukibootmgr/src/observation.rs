//! A multi-state result type for things observed on a live system.
//!
//! Inspecting firmware and file systems without privileges must never collapse "could not
//! look" into "does not exist". [`Observation`] keeps these outcomes distinct.

use std::fmt;
use std::io;

/// Why an object could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessError {
    /// The I/O error kind reported by the operating system.
    pub kind: io::ErrorKind,
    /// Human-readable detail, including the path where relevant.
    pub detail: String,
}

impl AccessError {
    /// Builds an access error from an I/O error and a context string (usually a path).
    #[must_use]
    pub fn from_io(err: &io::Error, context: &str) -> Self {
        Self {
            kind: err.kind(),
            detail: format!("{context}: {err}"),
        }
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

/// The outcome of observing a value on the running system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation<T> {
    /// The value exists and was read and decoded.
    Present(T),
    /// The value was positively determined not to exist.
    Missing,
    /// The value could not be read because of permissions. It may or may not exist.
    Inaccessible(AccessError),
    /// The value exists but its content is malformed.
    Invalid(String),
    /// The value exists but uses a format this implementation does not support.
    Unsupported(String),
    /// The state could not be determined for another reason (I/O error, not mounted, …).
    Unknown(String),
}

impl<T> Observation<T> {
    #[must_use]
    pub fn present(&self) -> Option<&T> {
        match self {
            Self::Present(v) => Some(v),
            _ => None,
        }
    }

    /// Returns `true` only if the value was positively determined to be absent.
    #[must_use]
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }

    /// Maps a present value, keeping every other state unchanged.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Observation<U> {
        match self {
            Self::Present(v) => Observation::Present(f(v)),
            Self::Missing => Observation::Missing,
            Self::Inaccessible(e) => Observation::Inaccessible(e),
            Self::Invalid(r) => Observation::Invalid(r),
            Self::Unsupported(r) => Observation::Unsupported(r),
            Self::Unknown(r) => Observation::Unknown(r),
        }
    }

    /// Chains a fallible interpretation of a present value.
    pub fn and_then<U>(self, f: impl FnOnce(T) -> Observation<U>) -> Observation<U> {
        match self {
            Self::Present(v) => f(v),
            Self::Missing => Observation::Missing,
            Self::Inaccessible(e) => Observation::Inaccessible(e),
            Self::Invalid(r) => Observation::Invalid(r),
            Self::Unsupported(r) => Observation::Unsupported(r),
            Self::Unknown(r) => Observation::Unknown(r),
        }
    }

    /// Short state label for diagnostics: `present`, `missing`, `inaccessible`, …
    #[must_use]
    pub fn state(&self) -> &'static str {
        match self {
            Self::Present(_) => "present",
            Self::Missing => "missing",
            Self::Inaccessible(_) => "inaccessible",
            Self::Invalid(_) => "invalid",
            Self::Unsupported(_) => "unsupported",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Classifies an I/O error from a *lookup* into an observation state.
///
/// `NotFound` maps to [`Observation::Missing`] only when the caller has established that the
/// containing directory was searchable. Callers that cannot guarantee this must not use this
/// function for `NotFound`.
pub(crate) fn classify_io<T>(err: &io::Error, context: &str) -> Observation<T> {
    match err.kind() {
        io::ErrorKind::NotFound => Observation::Missing,
        io::ErrorKind::PermissionDenied => {
            Observation::Inaccessible(AccessError::from_io(err, context))
        }
        _ => Observation::Unknown(format!("{context}: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_errors_are_inaccessible_not_missing() {
        let err = io::Error::from(io::ErrorKind::PermissionDenied);
        let obs: Observation<()> = classify_io(&err, "/x");
        assert!(matches!(obs, Observation::Inaccessible(_)));
        assert!(!obs.is_missing());
    }

    #[test]
    fn other_errors_are_unknown() {
        let err = io::Error::other("EIO");
        let obs: Observation<()> = classify_io(&err, "/x");
        assert_eq!(obs.state(), "unknown");
    }

    #[test]
    fn map_preserves_non_present_states() {
        let obs: Observation<u8> = Observation::Invalid("bad".into());
        assert_eq!(obs.map(u16::from), Observation::Invalid("bad".into()));
        assert_eq!(
            Observation::Present(2u8).map(u16::from),
            Observation::Present(2u16)
        );
    }
}
