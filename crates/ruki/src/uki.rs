//! `ruki uki inspect`: orchestration only. Reading, PE parsing, structural validation,
//! compression detection and hashing are all done by `rukibldr`; this module classifies the
//! result into an outcome and an exit status.
//!
//! Read-only: the file is opened with `File::open` inside `rukibldr`, nothing is written,
//! no program is executed, and no EFI variable or other system state is read.

use std::io;
use std::path::Path;

use rukibldr::pe::PeError;
use rukibldr::{BuildId, InspectOptions, KernelRelease, Sha256Digest, UkiImage, UkiReport};

use crate::ExitStatus;

/// Why a file could not be inspected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageError {
    /// Stable kind, e.g. `not_found`, `permission_denied`, `malformed`.
    pub(crate) kind: &'static str,
    /// Human-readable detail from `rukibldr`.
    pub(crate) message: String,
}

/// The result of `ruki uki inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The file could not be read at all.
    Unreadable(ImageError),
    /// The file was read but is not an inspectable PE32+ image. `size`/`sha256` describe the
    /// file as read (hashed separately; `None` if that also failed).
    InvalidPe {
        error: ImageError,
        size: Option<u64>,
        sha256: Option<Sha256Digest>,
    },
    /// The file is a PE32+ image; the report holds all facts and problems.
    Inspected(Box<UkiReport>),
}

impl Outcome {
    pub(crate) fn status(&self) -> ExitStatus {
        match self {
            Self::Unreadable(_) => ExitStatus::FileUnreadable,
            Self::InvalidPe { .. } => ExitStatus::InvalidPe,
            Self::Inspected(r) if r.is_valid() => ExitStatus::Success,
            Self::Inspected(_) => ExitStatus::UkiInvalid,
        }
    }
}

fn io_kind(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::NotFound => "not_found",
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::IsADirectory => "is_a_directory",
        _ => "io_error",
    }
}

/// Inspects the file at `path` against the optional expectations.
pub(crate) fn inspect_file(
    path: &Path,
    kver: Option<&KernelRelease>,
    build_id: Option<&BuildId>,
) -> Outcome {
    let img = match UkiImage::read(path) {
        Ok(img) => img,
        Err(e) => {
            let message = e.to_string();
            let kind = match &e {
                PeError::Io { source, .. } => {
                    return Outcome::Unreadable(ImageError {
                        kind: io_kind(source),
                        message,
                    });
                }
                PeError::TooLarge { .. } => "too_large",
                PeError::UnsupportedPe32 => "unsupported_pe32",
                PeError::Malformed(_) => "malformed",
                PeError::SectionOutOfBounds { .. } => "section_out_of_bounds",
                PeError::CertificateTableOutOfBounds { .. } => "certificate_table_out_of_bounds",
                _ => "invalid",
            };
            // Describe the file as read; a second read-only pass (hashing streams, no size
            // limit needed). Failure here is not an error of its own.
            let size = std::fs::metadata(path).ok().map(|m| m.len());
            let sha256 = Sha256Digest::of_file(path).ok();
            return Outcome::InvalidPe {
                error: ImageError { kind, message },
                size,
                sha256,
            };
        }
    };
    let opts = InspectOptions {
        release: kver,
        build: build_id,
        ..InspectOptions::default()
    };
    Outcome::Inspected(Box::new(rukibldr::inspect(&img, &opts)))
}
