//! Signing ([`sign`]) and signature verification ([`verify_signature`]) of Ruki UKIs with
//! sbsigntools (`/usr/bin/sbsign`, `/usr/bin/sbverify`).
//!
//! No decision rests on a tool's exit code alone: `sbsign` exits 0 even when it could not write
//! its output, appends a second signature to a signed input and ignores unknown options. Every
//! input is checked first, the tools' exact output is compared, and the signed file must differ
//! from the input only by the PE checksum, the certificate-table entry and one appended
//! `WIN_CERTIFICATE`.
//!
//! A successful verification means one signature that verifies against the pinned Ruki leaf
//! certificate. It says nothing about `db`/`dbx`/MOK enrollment, SBAT or whether firmware will
//! boot the image.
//!
//! The key is never decoded or stored: its file is read once, bounded, only to refuse an
//! encrypted PEM (which would make `sbsign` prompt on `/dev/tty`), and the buffer is zeroed. Its
//! identity must be unchanged after `sbsign`.
//!
//! Every trusted file and its directories up to `/` must be root-owned and not writable by group
//! or others (a root-owned sticky directory is allowed). The tools work on private snapshots of
//! the certificate and the image in a 0700 work directory; a signed file is published with a
//! no-replace link, and on failure the work directory stays as evidence.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::exec::{
    Capture, CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind, build_env,
    read_capture,
};
use crate::hash::Sha256Digest;
use crate::ids::BuildId;
use crate::pe::{CertificateEntry, CertificateTable, MAX_IMAGE_SIZE, UkiImage};
use crate::verify::{
    Expectations, InspectOptions, SignatureExpectation, inspect, verify_structure,
};

/// The signing tool (Fedora `sbsigntools`).
pub const SBSIGN: &str = "/usr/bin/sbsign";
/// The verification tool (Fedora `sbsigntools`).
pub const SBVERIFY: &str = "/usr/bin/sbverify";
/// Wall-clock limit for each `sbsign` and `sbverify` run.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(120);
/// At most this many bytes of a tool's stdout or stderr are read; more is a failure.
pub const MAX_CAPTURE: usize = 64 * 1024;
/// Largest certificate or key file that is examined.
pub const MAX_PEM_FILE: u64 = 64 * 1024;
/// `sbsign`'s complete stderr for an unsigned input (sbsigntools 0.9.5 `image.c`; confirmed
/// on Fedora 44 and 45).
pub const SBSIGN_EXPECTED_STDERR: &[u8] = b"Signing Unsigned original image\n";
/// `sbverify`'s complete stdout on success (sbsigntools 0.9.5 `sbverify.c`; confirmed
/// on Fedora 44 and 45).
pub const SBVERIFY_OK_STDOUT: &[u8] = b"Signature verification OK\n";
/// `sbverify`'s stdout when verification fails.
pub const SBVERIFY_FAILED_STDOUT: &[u8] = b"Signature verification failed\n";
/// The only owner accepted for keys, certificates, inputs and their directories.
pub const ROOT_UID: u32 = 0;
/// Name of the certificate snapshot in a work directory.
pub const CERTIFICATE_SNAPSHOT: &str = "certificate.pem";
/// Name of `sbsign`'s output in a work directory (never a publishable name).
pub const UNVERIFIED_OUTPUT: &str = "unverified.efi";
/// Name of the source snapshot in a `verify.<random>` work directory.
pub const SOURCE_SNAPSHOT: &str = "source-snapshot.efi";
/// Name of the result marker in a work directory.
pub const RESULT_MARKER: &str = "RESULT";

/// `wRevision` of an Authenticode `WIN_CERTIFICATE`.
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
/// `wCertificateType` of a PKCS#7 `SignedData` entry.
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// Size of the `WIN_CERTIFICATE` header.
const WIN_CERT_HEADER: u32 = 8;

/// A signing certificate created by Ruki under the leaf policy (`CA:FALSE`, `digitalSignature`,
/// `codeSigning`), identified by the SHA-256 of its PEM file. Imported certificates
/// are not supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafCertificate {
    path: PathBuf,
    sha256: Sha256Digest,
}

impl LeafCertificate {
    /// The certificate at `path` with the expected file hash `sha256` (the pin recorded when Ruki
    /// generated it). Nothing is read here; [`sign`] and [`verify_signature`] check the file.
    #[must_use]
    pub fn new(path: PathBuf, sha256: Sha256Digest) -> Self {
        Self { path, sha256 }
    }

    /// The PEM file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The pinned SHA-256 of the file.
    #[must_use]
    pub fn sha256(&self) -> &Sha256Digest {
        &self.sha256
    }
}

/// Where the private key is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRef {
    /// An unencrypted PEM private key file: absolute path, regular file (not a symbolic link),
    /// owned by root, mode exactly 0600, in a safe directory (see the module documentation).
    File(PathBuf),
}

/// What to sign. Every file and directory must be owned by root; the policy cannot be relaxed
/// by the caller:
///
/// ```compile_fail
/// # use std::path::Path;
/// # use rukibldr::{BuildId, Expectations, KernelRelease, KeyRef, LeafCertificate, Sha256Digest, SignRequest};
/// # let kver: KernelRelease = "6.99.0-1.ruki.x86_64".parse().unwrap();
/// # let build: BuildId = "0123456789abcdef0123456789abcdef".parse().unwrap();
/// # let key = KeyRef::File("/k/key.pem".into());
/// # let cert = LeafCertificate::new("/k/cert.pem".into(), Sha256Digest::of_bytes(b""));
/// let req = SignRequest {
///     unsigned: Path::new("/s/uki.efi"),
///     signed_out: Path::new("/s/signed.efi"),
///     key: &key,
///     certificate: &cert,
///     expectations: Expectations::new(&kver, &build),
///     trusted_uid: 1000, // no such field: ownership is always root
/// };
/// ```
///
/// The same request without that field compiles:
///
/// ```no_run
/// # use std::path::Path;
/// # use rukibldr::{BuildId, Expectations, KernelRelease, KeyRef, LeafCertificate, Sha256Digest, SignRequest};
/// # let kver: KernelRelease = "6.99.0-1.ruki.x86_64".parse().unwrap();
/// # let build: BuildId = "0123456789abcdef0123456789abcdef".parse().unwrap();
/// # let key = KeyRef::File("/k/key.pem".into());
/// # let cert = LeafCertificate::new("/k/cert.pem".into(), Sha256Digest::of_bytes(b""));
/// let req = SignRequest {
///     unsigned: Path::new("/s/uki.efi"),
///     signed_out: Path::new("/s/signed.efi"),
///     key: &key,
///     certificate: &cert,
///     expectations: Expectations::new(&kver, &build),
/// };
/// # let _ = req;
/// ```
#[derive(Debug, Clone, Copy)]
pub struct SignRequest<'a> {
    /// The unsigned UKI (built by Ruki, owned by root, in a safe directory).
    pub unsigned: &'a Path,
    /// The signed output. Must not exist; must be in the same directory as `unsigned`.
    pub signed_out: &'a Path,
    /// The private key.
    pub key: &'a KeyRef,
    /// The pinned leaf certificate.
    pub certificate: &'a LeafCertificate,
    /// What the UKI must contain (kernel release, build id, optionally the exact command line).
    /// The signature expectation is set by [`sign`] itself (unsigned before, one entry after).
    pub expectations: Expectations<'a>,
}

/// What to verify.
#[derive(Debug, Clone, Copy)]
pub struct VerifyRequest<'a> {
    /// The signed UKI to verify (the **source**). It may be anywhere and owned by anyone: it is
    /// copied into the work directory and only the copy is checked and verified.
    pub image: &'a Path,
    /// The pinned leaf certificate.
    pub certificate: &'a LeafCertificate,
    /// An existing safe directory (see the module documentation) in which a new
    /// `verify.<random>` directory receives the snapshots and `sbverify`'s captured output.
    pub work_parent: &'a Path,
}

/// One tool run, as recorded for reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRun {
    /// Absolute program path.
    pub program: PathBuf,
    /// Arguments (paths only; never key material).
    pub args: Vec<OsString>,
    /// The complete environment passed.
    pub env: Vec<(OsString, OsString)>,
    /// How it ended.
    pub status: ExitKind,
    /// Wall-clock duration.
    pub elapsed: Duration,
    /// Captured stdout file.
    pub stdout: PathBuf,
    /// Captured stderr file.
    pub stderr: PathBuf,
}

/// A verified signature ([`verify_signature`], and step P7 of [`sign`]).
///
/// It means: exactly one signature entry, verified by `sbverify --cert` against the pinned
/// leaf. It does **not** prove firmware `db`/`dbx` or MOK enrollment, shim or SBAT acceptance,
/// revocation status, certificate validity dates, or that the image boots.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct SignatureOk {
    /// The path the bytes came from. **Not** a verified object: it may change after the
    /// operation.
    pub source: PathBuf,
    /// The private copy (in the work directory) that was checked and verified. For [`sign`] this
    /// is the work directory's `unverified.efi`, the very inode that was then published.
    pub snapshot: PathBuf,
    /// The snapshot's SHA-256: the bytes that were verified.
    pub snapshot_sha256: Sha256Digest,
    /// The certificate's SHA-256 (equal to the pin).
    pub certificate_sha256: Sha256Digest,
    /// The certificate snapshot the tools used.
    pub certificate_snapshot: PathBuf,
    pub table: CertificateTable,
    /// The single `WIN_CERTIFICATE` entry.
    pub entry: CertificateEntry,
    /// The **structural** checks that passed on the snapshot, before any cryptography
    /// ([`STRUCTURAL_CHECKS`]).
    pub structural_checks: &'static [&'static str],
    /// The **cryptographic** check that passed: `sbverify --cert` with the pinned certificate
    /// snapshot ([`CRYPTOGRAPHIC_CHECK`]).
    pub cryptographic_check: &'static str,
    /// The directory holding `sbverify`'s captured output.
    pub work_dir: PathBuf,
    pub sbverify: ToolRun,
}

/// The structural checks behind every [`SignatureOk`], in order: the canonical signed layout
/// (sections contiguous from `SizeOfHeaders` up to the table, consistent headers), exactly one
/// well-formed signature entry ending at the end of the file, and the UKI structure check.
pub const STRUCTURAL_CHECKS: &[&str] = &[
    "canonical_layout",
    "single_signature_entry",
    "uki_structure",
];

/// The cryptographic check behind every [`SignatureOk`].
pub const CRYPTOGRAPHIC_CHECK: &str = "sbverify --cert <pinned certificate snapshot>";

/// Whether publication was confirmed durable.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Durability {
    /// The signed file and the directory entry that names it were flushed (`fsync`).
    Confirmed,
    /// The signed file was flushed and **published** (it exists under the requested name, and
    /// every check passed), but flushing its directory failed: after a crash the name may be
    /// missing. Nothing is rolled back; the caller must treat this as not yet durable.
    Unconfirmed {
        /// Why the directory flush failed.
        detail: String,
    },
}

/// A signed, checked and published UKI ([`sign`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct SignedUki {
    /// The published file (the request's `signed_out`).
    pub path: PathBuf,
    /// Its SHA-256.
    pub sha256: Sha256Digest,
    /// Its size in bytes.
    pub size: u64,
    /// Its permission bits (as `sbsign` created them; never group- or other-writable).
    pub mode: u32,
    /// The input's SHA-256 (unchanged by signing).
    pub input_sha256: Sha256Digest,
    /// The certificate's SHA-256 (equal to the pin).
    pub certificate_sha256: Sha256Digest,
    /// The work directory `sign.<random>` with the tools' captured output (kept as evidence).
    pub work_dir: PathBuf,
    /// The work directory's second link to the output was removed after publication.
    pub work_link_removed: bool,
    /// Whether the publication was confirmed durable. `published` is always true here; this says
    /// whether it is also known to survive a crash.
    pub durability: Durability,
    pub sbsign: ToolRun,
    /// The verification of the output (P7).
    pub verification: SignatureOk,
}

/// How a [`SignError`] is classified (the CLI maps it to an exit status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureClass {
    /// A precondition failed; no tool was started and nothing was created.
    Refused,
    /// `sbsign` failed, or its output is unusable. Nothing was published.
    SignFailed,
    /// The signature is missing, malformed, or did not verify.
    SignatureInvalid,
    /// An I/O error of Ruki's own (work directory, reading a file).
    Io,
}

/// Why signing or verification did not succeed. Never contains key material.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct SignError {
    kind: SignErrorKind,
    work_dir: Option<PathBuf>,
}

impl SignError {
    pub(crate) fn new(kind: SignErrorKind) -> Self {
        Self {
            kind,
            work_dir: None,
        }
    }

    fn in_work_dir(kind: SignErrorKind, work_dir: &Path) -> Self {
        Self {
            kind,
            work_dir: Some(work_dir.to_path_buf()),
        }
    }

    /// The reason.
    #[must_use]
    pub fn kind(&self) -> &SignErrorKind {
        &self.kind
    }

    /// The work directory, if one was created. It is kept, with everything in it, as evidence.
    #[must_use]
    pub fn work_dir(&self) -> Option<&Path> {
        self.work_dir.as_deref()
    }

    /// A stable machine-readable code (snake case).
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    #[must_use]
    pub fn class(&self) -> FailureClass {
        self.kind.class()
    }

    /// The stage at which it failed.
    #[must_use]
    pub fn stage(&self) -> Stage {
        self.kind.stage()
    }
}

/// The stage at which a [`SignError`] happened. It keeps structural failures (layout, entry,
/// UKI structure) apart from cryptographic ones (`sbverify`'s verdict) in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// A precondition, before anything was created.
    Precondition,
    /// Running `sbsign` and checking its exact output.
    Signing,
    /// A file changed while a tool was running (input, key, certificate snapshot, image).
    Integrity,
    /// A native structural check (output or image layout, signature entry, UKI structure).
    Structure,
    /// `sbverify`'s verdict or its output.
    Cryptographic,
    /// Publishing the signed file.
    Publication,
    /// Ruki's own environment (I/O, the work directory).
    Environment,
}

impl Stage {
    /// A stable snake-case name for reports.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Precondition => "precondition",
            Self::Signing => "signing",
            Self::Integrity => "integrity",
            Self::Structure => "structure",
            Self::Cryptographic => "cryptographic",
            Self::Publication => "publication",
            Self::Environment => "environment",
        }
    }
}

/// The reasons of a [`SignError`]. Every variant has a stable [`SignErrorKind::code`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignErrorKind {
    /// A path is not absolute, not normalised (`.`/`..`), not UTF-8, contains a control
    /// character, or is in the wrong place.
    #[error("unusable path {path}: {reason}")]
    InvalidPath {
        path: PathBuf,
        /// Why.
        reason: &'static str,
    },
    /// The input is missing, not a regular file, not owned by the trusted uid, not a PE32+
    /// image, or fails the structure check.
    #[error("input {path} is not a usable unsigned Ruki UKI: {detail}")]
    InputInvalid {
        /// The input.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("input {0} is already signed (it has a certificate table)")]
    InputAlreadySigned(PathBuf),
    /// The input does not have the canonical layout (contiguous sections from `SizeOfHeaders`,
    /// no trailing data, size a multiple of 8, a certificate-table directory entry).
    #[error(
        "input {0} does not have the canonical layout (contiguous sections, no trailing data, \
         size a multiple of 8)"
    )]
    InputLayoutUnsupported(PathBuf),
    #[error("output {0} already exists and is not replaced")]
    OutputExists(PathBuf),
    /// A directory is missing, not a real directory, reached through a symbolic link, not
    /// owned by the trusted uid, or writable by group or others.
    #[error("directory {path} is unsafe: {detail}")]
    DirectoryUnsafe {
        /// The directory.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("certificate {path} is unsafe or malformed: {detail}")]
    CertificateUnsafe {
        /// The file.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("certificate {path} has SHA-256 {actual}, not the pinned {expected}")]
    CertificatePinMismatch {
        /// The file.
        path: PathBuf,
        /// The pin.
        expected: Sha256Digest,
        /// The file's hash.
        actual: Sha256Digest,
    },
    #[error("certificate {0} changed while the tools were running")]
    CertificateChanged(PathBuf),
    #[error("key {path} is unsafe: {detail}")]
    KeyUnsafe {
        /// The file.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    /// The key file is an encrypted PEM key (unsupported: `sbsign` would prompt on the
    /// terminal).
    #[error("key {0} is encrypted, but Ruki supports only unencrypted PEM keys")]
    KeyEncryptedUnsupported(PathBuf),
    /// The key file is not a single unencrypted PEM private key block (`PRIVATE KEY` or
    /// `RSA PRIVATE KEY`).
    #[error("key {path} is not a single unencrypted PEM private key: {detail}")]
    KeyFormatUnsupported {
        /// The file.
        path: PathBuf,
        /// Why (never the contents).
        detail: &'static str,
    },
    #[error("{SBSIGN} is not installed")]
    SignToolMissing,
    #[error("{SBVERIFY} is not installed")]
    VerifyToolMissing,
    #[error("sbsign failed: {detail}")]
    SignToolFailed {
        /// Exit status or start error.
        detail: String,
    },
    #[error("sbsign did not finish within {} s and was killed", TOOL_TIMEOUT.as_secs())]
    SignToolTimedOut,
    #[error("sbsign output is not the expected output: {detail}")]
    SignOutputUnexplained {
        /// What differed (the captured files are in the work directory).
        detail: &'static str,
    },
    #[error("input {0} changed while sbsign was running")]
    InputModified(PathBuf),
    /// The unsigned input is not the file whose hash the caller recorded (build-and-sign: the build that
    /// produced it). Only reachable through the crate-private output-directory placement;
    /// public [`sign()`] never produces it.
    #[error(
        "unsigned input {path} changed after it was recorded (expected {expected}, found {actual})"
    )]
    IntermediateChanged {
        /// The input.
        path: PathBuf,
        /// The hash the caller recorded.
        expected: Sha256Digest,
        /// The hash of the input as read now.
        actual: Sha256Digest,
    },
    #[error("key {0} changed while sbsign was running")]
    KeyChanged(PathBuf),
    #[error("work directory {path} is not as created: {detail}")]
    WorkDirectoryUnsafe {
        /// The directory.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("sbsign created no output {0}")]
    OutputMissing(PathBuf),
    /// The output is not a new regular file owned by the trusted uid with one link and no
    /// group or other write permission.
    #[error("sbsign output {path} is unacceptable: {detail}")]
    OutputNotRegular {
        /// The file.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("sbsign output is not a valid PE32+ image: {0}")]
    OutputInvalidPe(String),
    #[error("the certificate table of the output is misplaced: {0}")]
    OutputTableMisplaced(String),
    #[error("the output has {0} certificate entries, but exactly one is required")]
    OutputSignatureCount(usize),
    #[error("the output's certificate entry is invalid: {0}")]
    OutputEntryInvalid(String),
    #[error("sbsign changed the image at file offset {0}")]
    OutputBytesChanged(usize),
    #[error("the signed UKI fails the structure check: {}", .0.join(", "))]
    OutputStructureInvalid(Vec<&'static str>),
    /// Publication with `link` (no replace) failed; nothing was published.
    #[error("cannot publish {path}: {detail}")]
    PromotionFailed {
        /// The destination.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("cannot read {path}: {detail}")]
    ImageUnreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("the image is not signed (no certificate table)")]
    SignatureMissing,
    /// The signed image does not have the canonical layout (sections contiguous from
    /// `SizeOfHeaders` up to the certificate table, consistent headers).
    #[error(
        "the signed image {0} does not have the canonical layout (gap, overlap or data before \
         the certificate table, or inconsistent headers)"
    )]
    ImageLayoutUnsupported(PathBuf),
    #[error("the signed image fails the UKI structure check: {}", .0.join(", "))]
    ImageStructureInvalid(Vec<&'static str>),
    #[error("the signature structure is invalid: {0}")]
    SignatureStructureInvalid(String),
    #[error("the image has {0} certificate entries, but exactly one is required")]
    SignatureCount(usize),
    #[error("sbverify rejected the signature against the pinned certificate")]
    SignatureRejected,
    #[error("sbverify output is not the expected output: {detail}")]
    VerifyOutputUnexplained {
        /// What differed (the captured files are in the work directory).
        detail: &'static str,
    },
    #[error("sbverify failed: {detail}")]
    VerifyToolFailed {
        /// Exit status or start error.
        detail: String,
    },
    #[error("sbverify did not finish within {} s and was killed", TOOL_TIMEOUT.as_secs())]
    VerifyToolTimedOut,
    #[error("{0} changed while sbverify was running")]
    ImageChanged(PathBuf),
    #[error("cannot {op} {path}: {source}")]
    Io {
        /// The operation.
        op: &'static str,
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
}

impl SignErrorKind {
    /// Every code, in declaration order (documentation and tests).
    pub const CODES: [&'static str; 42] = [
        "invalid_path",
        "input_invalid",
        "input_already_signed",
        "input_layout_unsupported",
        "output_exists",
        "directory_unsafe",
        "certificate_unsafe",
        "certificate_pin_mismatch",
        "certificate_changed",
        "key_unsafe",
        "key_encrypted_unsupported",
        "key_format_unsupported",
        "sign_tool_missing",
        "verify_tool_missing",
        "sign_tool_failed",
        "sign_tool_timed_out",
        "sign_output_unexplained",
        "input_modified",
        "key_changed",
        "work_directory_unsafe",
        "output_missing",
        "output_not_regular",
        "output_invalid_pe",
        "output_table_misplaced",
        "output_signature_count",
        "output_entry_invalid",
        "output_bytes_changed",
        "output_structure_invalid",
        "promotion_failed",
        "image_unreadable",
        "signature_missing",
        "image_layout_unsupported",
        "image_structure_invalid",
        "signature_structure_invalid",
        "signature_count",
        "signature_rejected",
        "verify_output_unexplained",
        "verify_tool_failed",
        "verify_tool_timed_out",
        "image_changed",
        "io_error",
        "intermediate_changed",
    ];

    /// A stable machine-readable code (snake case). Codes never change meaning.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath { .. } => "invalid_path",
            Self::InputInvalid { .. } => "input_invalid",
            Self::InputAlreadySigned(_) => "input_already_signed",
            Self::InputLayoutUnsupported(_) => "input_layout_unsupported",
            Self::OutputExists(_) => "output_exists",
            Self::DirectoryUnsafe { .. } => "directory_unsafe",
            Self::CertificateUnsafe { .. } => "certificate_unsafe",
            Self::CertificatePinMismatch { .. } => "certificate_pin_mismatch",
            Self::CertificateChanged(_) => "certificate_changed",
            Self::KeyUnsafe { .. } => "key_unsafe",
            Self::KeyEncryptedUnsupported(_) => "key_encrypted_unsupported",
            Self::KeyFormatUnsupported { .. } => "key_format_unsupported",
            Self::SignToolMissing => "sign_tool_missing",
            Self::VerifyToolMissing => "verify_tool_missing",
            Self::SignToolFailed { .. } => "sign_tool_failed",
            Self::SignToolTimedOut => "sign_tool_timed_out",
            Self::SignOutputUnexplained { .. } => "sign_output_unexplained",
            Self::InputModified(_) => "input_modified",
            Self::IntermediateChanged { .. } => "intermediate_changed",
            Self::KeyChanged(_) => "key_changed",
            Self::WorkDirectoryUnsafe { .. } => "work_directory_unsafe",
            Self::OutputMissing(_) => "output_missing",
            Self::OutputNotRegular { .. } => "output_not_regular",
            Self::OutputInvalidPe(_) => "output_invalid_pe",
            Self::OutputTableMisplaced(_) => "output_table_misplaced",
            Self::OutputSignatureCount(_) => "output_signature_count",
            Self::OutputEntryInvalid(_) => "output_entry_invalid",
            Self::OutputBytesChanged(_) => "output_bytes_changed",
            Self::OutputStructureInvalid(_) => "output_structure_invalid",
            Self::PromotionFailed { .. } => "promotion_failed",
            Self::ImageUnreadable { .. } => "image_unreadable",
            Self::SignatureMissing => "signature_missing",
            Self::ImageLayoutUnsupported(_) => "image_layout_unsupported",
            Self::ImageStructureInvalid(_) => "image_structure_invalid",
            Self::SignatureStructureInvalid(_) => "signature_structure_invalid",
            Self::SignatureCount(_) => "signature_count",
            Self::SignatureRejected => "signature_rejected",
            Self::VerifyOutputUnexplained { .. } => "verify_output_unexplained",
            Self::VerifyToolFailed { .. } => "verify_tool_failed",
            Self::VerifyToolTimedOut => "verify_tool_timed_out",
            Self::ImageChanged(_) => "image_changed",
            Self::Io { .. } => "io_error",
        }
    }

    /// The stage at which it happened.
    #[must_use]
    pub fn stage(&self) -> Stage {
        match self.class() {
            FailureClass::Refused => return Stage::Precondition,
            FailureClass::Io => return Stage::Environment,
            _ => {}
        }
        match self {
            Self::SignToolFailed { .. }
            | Self::SignToolTimedOut
            | Self::SignOutputUnexplained { .. } => Stage::Signing,
            Self::InputModified(_)
            | Self::IntermediateChanged { .. }
            | Self::KeyChanged(_)
            | Self::CertificateChanged(_)
            | Self::ImageChanged(_) => Stage::Integrity,
            Self::SignatureRejected
            | Self::VerifyOutputUnexplained { .. }
            | Self::VerifyToolFailed { .. }
            | Self::VerifyToolTimedOut => Stage::Cryptographic,
            Self::PromotionFailed { .. } => Stage::Publication,
            _ => Stage::Structure,
        }
    }

    #[must_use]
    pub fn class(&self) -> FailureClass {
        match self {
            Self::InvalidPath { .. }
            | Self::InputInvalid { .. }
            | Self::InputAlreadySigned(_)
            | Self::InputLayoutUnsupported(_)
            | Self::OutputExists(_)
            | Self::DirectoryUnsafe { .. }
            | Self::CertificateUnsafe { .. }
            | Self::CertificatePinMismatch { .. }
            | Self::KeyUnsafe { .. }
            | Self::KeyEncryptedUnsupported(_)
            | Self::KeyFormatUnsupported { .. }
            | Self::SignToolMissing
            | Self::VerifyToolMissing
            | Self::ImageUnreadable { .. } => FailureClass::Refused,
            Self::SignToolFailed { .. }
            | Self::SignToolTimedOut
            | Self::SignOutputUnexplained { .. }
            | Self::InputModified(_)
            | Self::IntermediateChanged { .. }
            | Self::KeyChanged(_)
            | Self::OutputMissing(_)
            | Self::OutputNotRegular { .. }
            | Self::OutputInvalidPe(_)
            | Self::OutputTableMisplaced(_)
            | Self::OutputSignatureCount(_)
            | Self::OutputEntryInvalid(_)
            | Self::OutputBytesChanged(_)
            | Self::OutputStructureInvalid(_)
            | Self::PromotionFailed { .. } => FailureClass::SignFailed,
            Self::CertificateChanged(_)
            | Self::SignatureMissing
            | Self::ImageLayoutUnsupported(_)
            | Self::ImageStructureInvalid(_)
            | Self::SignatureStructureInvalid(_)
            | Self::SignatureCount(_)
            | Self::SignatureRejected
            | Self::VerifyOutputUnexplained { .. }
            | Self::VerifyToolFailed { .. }
            | Self::VerifyToolTimedOut
            | Self::ImageChanged(_) => FailureClass::SignatureInvalid,
            Self::Io { .. } | Self::WorkDirectoryUnsafe { .. } => FailureClass::Io,
        }
    }
}

/// The signing backend. There is exactly one.
#[derive(Debug, Clone, Copy)]
enum Backend {
    Sbsigntools,
}

const BACKEND: Backend = Backend::Sbsigntools;

impl Backend {
    /// `sbsign --key K --cert C --output O I`. No other option is ever passed: `sbsign` ignores
    /// unknown options silently, so the argv is fixed here and pinned by tests.
    fn sign_spec(
        self,
        key: &Path,
        cert: &Path,
        input: &Path,
        output: &Path,
        work: &Path,
    ) -> CommandSpec {
        match self {
            Self::Sbsigntools => CommandSpec {
                program: PathBuf::from(SBSIGN),
                args: vec![
                    "--key".into(),
                    key.into(),
                    "--cert".into(),
                    cert.into(),
                    "--output".into(),
                    output.into(),
                    input.into(),
                ],
                env: build_env(),
                stdout: work.join("sbsign.stdout"),
                stderr: work.join("sbsign.stderr"),
                timeout: Some(TOOL_TIMEOUT),
                new_process_group: true,
            },
        }
    }

    /// `sbverify --cert C F`. Never `--list` (always exits 0), `--detached` or `-v`.
    fn verify_spec(self, cert: &Path, image: &Path, work: &Path, name: &str) -> CommandSpec {
        match self {
            Self::Sbsigntools => CommandSpec {
                program: PathBuf::from(SBVERIFY),
                args: vec!["--cert".into(), cert.into(), image.into()],
                env: build_env(),
                stdout: work.join(format!("{name}.stdout")),
                stderr: work.join(format!("{name}.stderr")),
                timeout: Some(TOOL_TIMEOUT),
                new_process_group: true,
            },
        }
    }

    /// Accepts only exit 0, empty stdout and stderr exactly [`SBSIGN_EXPECTED_STDERR`].
    fn classify_sign(
        self,
        outcome: &CommandOutcome,
        stdout: &Capture,
        stderr: &Capture,
    ) -> Result<(), SignErrorKind> {
        match self {
            Self::Sbsigntools => {
                if outcome.timed_out {
                    return Err(SignErrorKind::SignToolTimedOut);
                }
                if !outcome.status.success() {
                    return Err(SignErrorKind::SignToolFailed {
                        detail: outcome.status.to_string(),
                    });
                }
                if stdout.truncated || stderr.truncated {
                    return Err(SignErrorKind::SignOutputUnexplained {
                        detail: "output larger than the capture limit",
                    });
                }
                if !stdout.bytes.is_empty() {
                    return Err(SignErrorKind::SignOutputUnexplained {
                        detail: "stdout is not empty",
                    });
                }
                if stderr.bytes != SBSIGN_EXPECTED_STDERR {
                    return Err(SignErrorKind::SignOutputUnexplained {
                        detail: "stderr is not exactly \"Signing Unsigned original image\"",
                    });
                }
                Ok(())
            }
        }
    }

    /// Accepts only exit 0 with stdout exactly [`SBVERIFY_OK_STDOUT`] and an empty stderr. Exit
    /// 1 with [`SBVERIFY_FAILED_STDOUT`] is a rejection; everything else is unexplained.
    fn classify_verify(
        self,
        outcome: &CommandOutcome,
        stdout: &Capture,
        stderr: &Capture,
    ) -> Result<(), SignErrorKind> {
        match self {
            Self::Sbsigntools => {
                if outcome.timed_out {
                    return Err(SignErrorKind::VerifyToolTimedOut);
                }
                let truncated = stdout.truncated || stderr.truncated;
                match outcome.status {
                    ExitKind::Code(0) => {
                        if truncated {
                            Err(SignErrorKind::VerifyOutputUnexplained {
                                detail: "output larger than the capture limit",
                            })
                        } else if stdout.bytes != SBVERIFY_OK_STDOUT {
                            Err(SignErrorKind::VerifyOutputUnexplained {
                                detail: "exit 0 without exactly \"Signature verification OK\"",
                            })
                        } else if !stderr.bytes.is_empty() {
                            Err(SignErrorKind::VerifyOutputUnexplained {
                                detail: "exit 0 with a non-empty stderr",
                            })
                        } else {
                            Ok(())
                        }
                    }
                    ExitKind::Code(1) if !truncated && stdout.bytes == SBVERIFY_FAILED_STDOUT => {
                        Err(SignErrorKind::SignatureRejected)
                    }
                    ExitKind::Code(1) => Err(SignErrorKind::VerifyOutputUnexplained {
                        detail: "exit 1 without exactly \"Signature verification failed\"",
                    }),
                    other => Err(SignErrorKind::VerifyToolFailed {
                        detail: other.to_string(),
                    }),
                }
            }
        }
    }
}

/// The ownership policy. Production is [`ROOT_UID`] only ([`Policy::PRODUCTION`]); the public
/// API always uses it. Only this crate's own tests can choose another owner, because tests
/// cannot create root-owned files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Policy {
    owner: u32,
}

impl Policy {
    /// Root only.
    pub(crate) const PRODUCTION: Self = Self { owner: ROOT_UID };

    /// Another owner, for this crate's tests only.
    #[cfg(test)]
    pub(crate) const fn test_owner(owner: u32) -> Self {
        Self { owner }
    }
}

/// Operating-system actions that tests must be able to make fail (crate-private seam).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Platform {
    /// Flushes a directory (`fsync` of its descriptor).
    pub(crate) sync_dir: fn(&Path) -> io::Result<()>,
}

impl Platform {
    /// The real operating system.
    pub(crate) const REAL: Self = Self {
        sync_dir: sync_dir_real,
    };
}

fn sync_dir_real(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// `S_ISVTX`.
const STICKY: u32 = 0o1000;

/// An absolute, normalised, UTF-8 path without control characters (so it can never be read as
/// an option and is safe to report).
fn check_path(path: &Path) -> Result<(), SignErrorKind> {
    let invalid = |reason| {
        Err(SignErrorKind::InvalidPath {
            path: path.to_path_buf(),
            reason,
        })
    };
    if !path.is_absolute() {
        return invalid("not absolute");
    }
    if !path
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return invalid("not normalised (contains . or ..)");
    }
    match path.to_str() {
        None => invalid("not UTF-8"),
        Some(s) if s.chars().any(char::is_control) => invalid("contains a control character"),
        Some(_) => Ok(()),
    }
}

/// Why one directory component is unacceptable, or `None` (pure):
///
/// - the **target** directory (the one that holds the file Ruki trusts or creates): a real
///   directory owned by the policy owner, not writable by group or others;
/// - an **ancestor**: a real directory owned by root or the policy owner, not writable by group
///   or others, **except** a sticky directory owned by root (`/tmp`, `/var/tmp`). In a sticky
///   directory only an entry's owner (or root) can rename or delete it, so the next component —
///   which this rule requires to be owned by root or the policy owner — cannot be replaced by
///   another user. A sticky directory owned by anyone other than root, or a group/other-writable
///   directory without the sticky bit, is refused.
fn component_problem(
    is_symlink: bool,
    is_dir: bool,
    uid: u32,
    mode: u32,
    policy: Policy,
    target: bool,
) -> Option<String> {
    if is_symlink {
        return Some("is a symbolic link".into());
    }
    if !is_dir {
        return Some("is not a directory".into());
    }
    let writable = mode & 0o022 != 0;
    if target {
        if uid != policy.owner {
            return Some(format!("owned by uid {uid}, not {}", policy.owner));
        }
        if writable {
            return Some(format!(
                "writable by group or others (mode {:04o})",
                mode & 0o7777
            ));
        }
        return None;
    }
    if uid != ROOT_UID && uid != policy.owner {
        return Some(format!(
            "owned by uid {uid}, neither root nor {}",
            policy.owner
        ));
    }
    if writable && !(mode & STICKY != 0 && uid == ROOT_UID) {
        return Some(format!(
            "writable by group or others (mode {:04o}) and not a root-owned sticky directory",
            mode & 0o7777
        ));
    }
    None
}

/// The directory `dir` and every ancestor up to `/` satisfy [`component_problem`], and `dir` is
/// its own canonical path (no symbolic link anywhere in it). Returns the reason otherwise.
fn trusted_dir_problem(dir: &Path, policy: Policy) -> Option<String> {
    if !dir.is_absolute() {
        return Some(format!("{} is not absolute", dir.display()));
    }
    let examine = |p: &Path, target: bool| match fs::symlink_metadata(p) {
        Err(e) => Some(format!("{} cannot be examined: {e}", p.display())),
        Ok(m) => component_problem(
            m.file_type().is_symlink(),
            m.file_type().is_dir(),
            m.uid(),
            m.mode(),
            policy,
            target,
        )
        .map(|why| format!("{} {why}", p.display())),
    };
    if let Some(why) = examine(dir, true) {
        return Some(why);
    }
    match fs::canonicalize(dir) {
        Ok(c) if c == dir => {}
        Ok(c) => return Some(format!("{} resolves to {}", dir.display(), c.display())),
        Err(e) => return Some(format!("{} cannot be resolved: {e}", dir.display())),
    }
    dir.ancestors()
        .skip(1)
        .find_map(|a| examine(a, false).map(|why| format!("ancestor {why}")))
}

pub(crate) fn check_directory(path: &Path, policy: Policy) -> Result<(), SignErrorKind> {
    trusted_dir_problem(path, policy).map_or(Ok(()), |detail| {
        Err(SignErrorKind::DirectoryUnsafe {
            path: path.to_path_buf(),
            detail,
        })
    })
}

/// The identity of a file: if any of these change, its contents or its directory entry may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileIdentity {
    fn of(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// Opens `path`; the opened file must be the regular file `lstat` reported (same device and
/// inode), so a symbolic link or a replacement between the two is refused. Reads at most
/// [`MAX_PEM_FILE`] bytes.
fn read_small_regular(path: &Path, lstat: &Metadata) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.dev() != lstat.dev() || meta.ino() != lstat.ino() {
        return Err(io::Error::other("the file was replaced while being opened"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_PEM_FILE).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// A buffer that holds key bytes and is overwritten with zeros when dropped — on success, on
/// every error path, and on unwinding.
///
/// **Limits (no guarantee of erasure):** the zeroing uses `fill(0)` followed by
/// [`std::hint::black_box`], which the standard library documents as a best-effort hint, not a
/// guarantee, that the compiler keeps the writes. Copies outside this buffer are not covered:
/// the kernel page cache, `sbsign`/OpenSSL's own memory (they read the key themselves), swap and
/// core dumps. The buffer is allocated once at the file's exact size and filled with
/// `read_exact`, so no reallocation leaves an unzeroed copy behind.
struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrites `buf` with zeros (best effort against optimisation: see [`Wiped`]).
fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&buf);
}

/// Test access to [`read_secret`]: a copy of what it read (test key material only).
#[cfg(test)]
pub(crate) fn read_secret_for_test(path: &Path, lstat: &Metadata) -> io::Result<Vec<u8>> {
    read_secret(path, lstat).map(|w| w.0.clone())
}

/// Test access to [`wipe`].
#[cfg(test)]
pub(crate) fn wipe_for_test(buf: &mut [u8]) {
    wipe(buf);
}

/// Reads the key file into a [`Wiped`] buffer of exactly `lstat.len()` bytes (at most
/// [`MAX_PEM_FILE`]). The opened file must be the regular file `lstat` reported (same device and
/// inode) and must end there.
fn read_secret(path: &Path, lstat: &Metadata) -> io::Result<Wiped> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.dev() != lstat.dev() || meta.ino() != lstat.ino() {
        return Err(io::Error::other("the file was replaced while being opened"));
    }
    let len = usize::try_from(lstat.len().min(MAX_PEM_FILE))
        .map_err(|_| io::Error::other("the file is too large"))?;
    let mut buf = Wiped(vec![0_u8; len]);
    file.read_exact(&mut buf.0)?;
    let mut probe = Wiped(vec![0_u8; 1]);
    if file.read(&mut probe.0)? != 0 {
        return Err(io::Error::other("the file grew while being read"));
    }
    Ok(buf)
}

/// PEM lines without a trailing `\r`.
fn pem_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// A checked certificate: its exact bytes (to be snapshotted) and their hash (= the pin).
struct CheckedCertificate {
    bytes: Vec<u8>,
    sha256: Sha256Digest,
}

/// The certificate file: absolute, in a safe directory (with all ancestors), regular (not a
/// symbolic link), owned by the policy owner, not group- or other-writable, at most
/// [`MAX_PEM_FILE`] bytes, ASCII, exactly one `-----BEGIN CERTIFICATE-----` …
/// `-----END CERTIFICATE-----` block and no other armor line, and its SHA-256 equal to the pin.
fn check_certificate(
    cert: &LeafCertificate,
    policy: Policy,
) -> Result<CheckedCertificate, SignErrorKind> {
    let path = cert.path();
    check_path(path)?;
    let bad = |detail: String| SignErrorKind::CertificateUnsafe {
        path: path.to_path_buf(),
        detail,
    };
    let parent = path
        .parent()
        .ok_or_else(|| bad("has no parent directory".into()))?;
    if let Some(why) = trusted_dir_problem(parent, policy) {
        return Err(bad(format!("its directory: {why}")));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| bad(format!("cannot be examined: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(bad("not a regular file".into()));
    }
    if meta.uid() != policy.owner {
        return Err(bad(format!(
            "owned by uid {}, not {}",
            meta.uid(),
            policy.owner
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(bad(format!(
            "writable by group or others (mode {:04o})",
            meta.mode() & 0o7777
        )));
    }
    if meta.len() > MAX_PEM_FILE {
        return Err(bad(format!("larger than {MAX_PEM_FILE} bytes")));
    }
    let bytes = read_small_regular(path, &meta).map_err(|e| bad(format!("cannot be read: {e}")))?;
    if !bytes.is_ascii() {
        return Err(bad("not an ASCII PEM file".into()));
    }
    let (mut begins, mut ends, mut other_armor, mut order_ok) = (0_usize, 0_usize, false, false);
    for line in pem_lines(&bytes) {
        if line == b"-----BEGIN CERTIFICATE-----" {
            begins = begins.saturating_add(1);
        } else if line == b"-----END CERTIFICATE-----" {
            order_ok = begins == 1 && ends == 0;
            ends = ends.saturating_add(1);
        } else if line.starts_with(b"-----BEGIN") || line.starts_with(b"-----END") {
            other_armor = true;
        }
    }
    if begins != 1 || ends != 1 || other_armor || !order_ok {
        return Err(bad(
            "not exactly one PEM CERTIFICATE block (and nothing else)".into(),
        ));
    }
    let sha256 = Sha256Digest::of_bytes(&bytes);
    if &sha256 != cert.sha256() {
        return Err(SignErrorKind::CertificatePinMismatch {
            path: path.to_path_buf(),
            expected: *cert.sha256(),
            actual: sha256,
        });
    }
    Ok(CheckedCertificate { bytes, sha256 })
}

/// The armor of a private-key file, judged from its lines only (never decoded).
///
/// **Limit:** armor and headers are all that is inspected. A PKCS#8
/// `EncryptedPrivateKeyInfo` body under a plain `PRIVATE KEY` label, with no header, is
/// indistinguishable from an unencrypted key without decoding the body, so it is classified
/// [`KeyArmor::Unencrypted`]. `sbsign` then fails (it cannot read a passphrase: stdin is
/// `/dev/null` and it runs in its own process group), reported as `sign_tool_failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyArmor {
    /// One `PRIVATE KEY` or `RSA PRIVATE KEY` block without encryption markers.
    Unencrypted,
    /// An `ENCRYPTED` label, or any non-base64 line in the block that names `Proc-Type` or
    /// `DEK-Info` or contains `ENCRYPTED` (case-insensitive, any spacing, with or without `:`).
    Encrypted,
    /// Anything else.
    Unsupported(&'static str),
}

/// One line inside a PEM block, judged without decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyLine {
    /// Empty, or only base64 characters: never inspected further (so random base64 cannot
    /// look like a keyword).
    Data,
    /// Names an encryption header or says `ENCRYPTED`.
    EncryptionMarker,
    /// Another header (`Name: value`).
    OtherHeader,
    /// Other text without `:` (tolerated, as by OpenSSL's base64 decoder).
    Other,
}

fn body_line(line: &[u8]) -> BodyLine {
    let base64 = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    if line.iter().all(base64) {
        return BodyLine::Data;
    }
    let lower = line.to_ascii_lowercase();
    let has = |needle: &[u8]| lower.windows(needle.len()).any(|w| w == needle);
    if has(b"proc-type") || has(b"dek-info") || has(b"encrypted") {
        BodyLine::EncryptionMarker
    } else if line.contains(&b':') {
        BodyLine::OtherHeader
    } else {
        BodyLine::Other
    }
}

fn key_armor(text: &[u8]) -> KeyArmor {
    if !text.is_ascii() {
        return KeyArmor::Unsupported("not an ASCII PEM file");
    }
    let mut label: Option<&[u8]> = None;
    let (mut begins, mut ends, mut ended, mut legacy_headers) = (0_usize, 0_usize, false, false);
    let (mut end_matches, mut other_header) = (false, false);
    for line in pem_lines(text) {
        if let Some(rest) = line.strip_prefix(b"-----BEGIN ") {
            begins = begins.saturating_add(1);
            label = rest.strip_suffix(b"-----");
        } else if let Some(rest) = line.strip_prefix(b"-----END ") {
            ends = ends.saturating_add(1);
            end_matches = begins == 1 && label.is_some() && rest.strip_suffix(b"-----") == label;
            ended = true;
        } else if begins == 1 && !ended {
            match body_line(line) {
                BodyLine::EncryptionMarker => legacy_headers = true,
                BodyLine::OtherHeader => other_header = true,
                BodyLine::Data | BodyLine::Other => {}
            }
        }
    }
    let encrypted_label = label.is_some_and(|l| l.windows(9).any(|w| w == b"ENCRYPTED"));
    // An encryption marker wins over every other verdict: the dedicated code, before any tool.
    if encrypted_label || legacy_headers {
        return KeyArmor::Encrypted;
    }
    if begins != 1 || ends != 1 || !end_matches {
        return KeyArmor::Unsupported("not exactly one PEM block");
    }
    if other_header {
        return KeyArmor::Unsupported("the PEM block has a header line");
    }
    match label {
        Some(b"PRIVATE KEY" | b"RSA PRIVATE KEY") => KeyArmor::Unencrypted,
        _ => KeyArmor::Unsupported("the PEM label is not PRIVATE KEY or RSA PRIVATE KEY"),
    }
}

/// The key file: absolute, in a safe directory (with all ancestors), regular (not a symbolic
/// link), owned by the policy owner, mode exactly 0600, and a single unencrypted PEM private key
/// block. Returns the path and the file's identity (to be compared after `sbsign`).
fn check_key(key: &KeyRef, policy: Policy) -> Result<(&Path, FileIdentity), SignErrorKind> {
    let KeyRef::File(path) = key;
    check_path(path)?;
    let bad = |detail: String| SignErrorKind::KeyUnsafe {
        path: path.clone(),
        detail,
    };
    let parent = path
        .parent()
        .ok_or_else(|| bad("has no parent directory".into()))?;
    if let Some(why) = trusted_dir_problem(parent, policy) {
        return Err(bad(format!("its directory: {why}")));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| bad(format!("cannot be examined: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(bad("not a regular file".into()));
    }
    if meta.uid() != policy.owner {
        return Err(bad(format!(
            "owned by uid {}, not {}",
            meta.uid(),
            policy.owner
        )));
    }
    if meta.mode() & 0o7777 != 0o600 {
        return Err(bad(format!(
            "mode {:04o}, but 0600 is required",
            meta.mode() & 0o7777
        )));
    }
    if meta.len() > MAX_PEM_FILE {
        return Err(bad(format!("larger than {MAX_PEM_FILE} bytes")));
    }
    // The only read of the key, into one exact-size buffer that is zeroed when dropped, on every
    // path (see `Wiped`).
    let verdict = read_secret(path, &meta)
        .map(|bytes| key_armor(&bytes.0))
        .map_err(|e| bad(format!("cannot be read: {e}")))?;
    match verdict {
        KeyArmor::Unencrypted => Ok((path, FileIdentity::of(&meta))),
        KeyArmor::Encrypted => Err(SignErrorKind::KeyEncryptedUnsupported(path.clone())),
        KeyArmor::Unsupported(detail) => Err(SignErrorKind::KeyFormatUnsupported {
            path: path.clone(),
            detail,
        }),
    }
}

/// Why the signature structure of an image is not acceptable.
enum EntryProblem {
    Missing,
    Misplaced(String),
    Count(usize),
    Invalid(String),
}

/// The certificate table is at the end of the file, 8-aligned, and holds exactly one
/// well-formed `WIN_CERTIFICATE` (revision 2.0, PKCS `SignedData`, length within the table,
/// zero padding to the 8-byte boundary that ends the table).
fn single_entry(img: &UkiImage) -> Result<(CertificateTable, CertificateEntry), EntryProblem> {
    let table = img.certificate_table().ok_or(EntryProblem::Missing)?;
    let end = u64::from(table.file_offset).checked_add(u64::from(table.size));
    if end != Some(img.size()) {
        return Err(EntryProblem::Misplaced(format!(
            "the table (offset {}, size {}) does not end at the end of the file ({} bytes)",
            table.file_offset,
            table.size,
            img.size()
        )));
    }
    if !table.file_offset.is_multiple_of(8) || !table.size.is_multiple_of(8) || table.size < 16 {
        return Err(EntryProblem::Misplaced(format!(
            "the table (offset {}, size {}) is not 8-aligned or too small",
            table.file_offset, table.size
        )));
    }
    let entries = img
        .certificate_entries()
        .map_err(|e| EntryProblem::Invalid(e.to_string()))?;
    let [entry] = entries.as_slice() else {
        return Err(EntryProblem::Count(entries.len()));
    };
    let entry = *entry;
    if entry.revision != WIN_CERT_REVISION_2_0
        || entry.certificate_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA
    {
        return Err(EntryProblem::Invalid(format!(
            "revision {:#06x}, type {:#06x}",
            entry.revision, entry.certificate_type
        )));
    }
    let padded = entry.length.checked_add(7).map(|l| l & !7);
    if entry.offset != 0
        || entry.length <= WIN_CERT_HEADER
        || entry.length > table.size
        || padded != Some(table.size)
    {
        return Err(EntryProblem::Invalid(format!(
            "length {} does not fill the table of {} bytes",
            entry.length, table.size
        )));
    }
    let padding = usize::try_from(table.file_offset)
        .ok()
        .zip(usize::try_from(entry.length).ok())
        .zip(usize::try_from(table.size).ok())
        .and_then(|((off, len), size)| {
            img.bytes()
                .get(off.checked_add(len)?..off.checked_add(size)?)
        });
    match padding {
        Some(p) if p.iter().all(|&b| b == 0) => Ok((table, entry)),
        _ => Err(EntryProblem::Invalid("the padding is not zero".into())),
    }
}

/// The first offset below `input.len()` where `output` differs from `input`, ignoring the
/// 4-byte `CheckSum` at `checksum` and the 8-byte directory entry at `security`.
fn first_changed_byte(
    input: &[u8],
    output: &[u8],
    checksum: usize,
    security: usize,
) -> Option<usize> {
    let n = input.len();
    let Some(head) = output.get(..n) else {
        return Some(output.len());
    };
    let allowed = |i: usize| {
        (checksum..checksum.saturating_add(4)).contains(&i)
            || (security..security.saturating_add(8)).contains(&i)
    };
    input
        .iter()
        .zip(head)
        .enumerate()
        .find(|&(i, (a, b))| a != b && !allowed(i))
        .map(|(i, _)| i)
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> SignErrorKind + 'a {
    move |source| SignErrorKind::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

/// Creates `<parent>/<prefix>.<random>` with mode 0700 (never an existing path) and checks it.
/// `parent` must already have passed [`check_directory`]. A check failure after creation is
/// [`SignErrorKind::WorkDirectoryUnsafe`] (class `Io`), never a refusal.
fn create_work_dir(
    parent: &Path,
    prefix: &str,
    policy: Policy,
) -> Result<PathBuf, (SignErrorKind, Option<PathBuf>)> {
    let id = BuildId::generate().map_err(|e| {
        let kind = SignErrorKind::Io {
            op: "generate a name for a work directory in",
            path: parent.to_path_buf(),
            source: io::Error::other(e.to_string()),
        };
        (kind, None)
    })?;
    let dir = parent.join(format!("{prefix}.{id}"));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| (io_err("create work directory", &dir)(e), None))?;
    if let Some(detail) = trusted_dir_problem(&dir, policy) {
        let kind = SignErrorKind::WorkDirectoryUnsafe {
            path: dir.clone(),
            detail,
        };
        return Err((kind, Some(dir)));
    }
    Ok(dir)
}

/// A new file readable and writable only by its owner (`O_CREAT|O_EXCL`, mode 0600).
fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Writes `bytes` to a new private file and flushes it.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), SignErrorKind> {
    create_private_file(path)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .map_err(io_err("write", path))
}

/// Best effort: records the result of the run in the work directory. A failure to write
/// it does not change the result.
fn write_result_marker(work: &Path, text: &str) {
    let _ = write_private_file(&work.join(RESULT_MARKER), text.as_bytes());
}

fn capture(path: &Path) -> Result<Capture, SignErrorKind> {
    read_capture(path, MAX_CAPTURE).map_err(io_err("read captured output", path))
}

fn record(spec: &CommandSpec, outcome: &CommandOutcome) -> ToolRun {
    ToolRun {
        program: spec.program.clone(),
        args: spec.args.clone(),
        env: spec.env.clone(),
        status: outcome.status,
        elapsed: outcome.elapsed,
        stdout: spec.stdout.clone(),
        stderr: spec.stderr.clone(),
    }
}

/// Runs a tool. Its presence was checked before the work directory was created; if it cannot be
/// started now (even "not found"), that is a tool failure, not a refusal.
fn run_tool(
    runner: &dyn CommandRunner,
    spec: &CommandSpec,
    failed: fn(String) -> SignErrorKind,
) -> Result<CommandOutcome, SignErrorKind> {
    runner.run(spec).map_err(|e| match e {
        ExecError::OutputFile { path, source } => SignErrorKind::Io {
            op: "create capture file",
            path,
            source,
        },
        other => failed(other.to_string()),
    })
}

/// Both tools are present (checked before anything is created).
fn check_tools(runner: &dyn CommandRunner, sign: bool) -> Result<(), SignErrorKind> {
    if sign && !runner.program_exists(Path::new(SBSIGN)) {
        return Err(SignErrorKind::SignToolMissing);
    }
    if !runner.program_exists(Path::new(SBVERIFY)) {
        return Err(SignErrorKind::VerifyToolMissing);
    }
    Ok(())
}

/// Runs `sbverify` on the private file `image` (already parsed as `img`, structure checked)
/// with the certificate snapshot, into `work`; then re-hashes the certificate snapshot and the
/// image.
fn verify_in(
    image: &Path,
    img: &UkiImage,
    cert_snapshot: &Path,
    pin: &Sha256Digest,
    work: &Path,
    runner: &dyn CommandRunner,
) -> Result<ToolRun, SignErrorKind> {
    let spec = BACKEND.verify_spec(cert_snapshot, image, work, "sbverify");
    let outcome = run_tool(runner, &spec, |detail| SignErrorKind::VerifyToolFailed {
        detail,
    })?;
    let (stdout, stderr) = (capture(&spec.stdout)?, capture(&spec.stderr)?);
    BACKEND.classify_verify(&outcome, &stdout, &stderr)?;
    match Sha256Digest::of_file(cert_snapshot) {
        Ok(h) if &h == pin => {}
        _ => {
            return Err(SignErrorKind::CertificateChanged(
                cert_snapshot.to_path_buf(),
            ));
        }
    }
    match Sha256Digest::of_file(image) {
        Ok(h) if &h == img.sha256() => {}
        _ => return Err(SignErrorKind::ImageChanged(image.to_path_buf())),
    }
    Ok(record(&spec, &outcome))
}

fn entry_error(p: EntryProblem) -> SignErrorKind {
    match p {
        EntryProblem::Missing => SignErrorKind::SignatureMissing,
        EntryProblem::Misplaced(d) | EntryProblem::Invalid(d) => {
            SignErrorKind::SignatureStructureInvalid(d)
        }
        EntryProblem::Count(n) => SignErrorKind::SignatureCount(n),
    }
}

/// The source of a verification, opened before the work directory exists.
pub(crate) struct OpenedSource {
    file: File,
    identity: FileIdentity,
}

/// Opens the source: `lstat` must show a regular file (no symbolic link), the opened descriptor
/// must be the same file, and it must not exceed [`MAX_IMAGE_SIZE`].
pub(crate) fn open_source(path: &Path) -> Result<OpenedSource, SignErrorKind> {
    let unreadable = |detail: String| SignErrorKind::ImageUnreadable {
        path: path.to_path_buf(),
        detail,
    };
    let lstat = fs::symlink_metadata(path).map_err(|e| unreadable(e.to_string()))?;
    if !lstat.file_type().is_file() {
        return Err(unreadable("not a regular file".into()));
    }
    let file = File::open(path).map_err(|e| unreadable(e.to_string()))?;
    let meta = file.metadata().map_err(|e| unreadable(e.to_string()))?;
    if !meta.file_type().is_file() || meta.dev() != lstat.dev() || meta.ino() != lstat.ino() {
        return Err(unreadable(
            "the file was replaced while being opened".into(),
        ));
    }
    if meta.len() > MAX_IMAGE_SIZE {
        return Err(unreadable(format!(
            "larger than the {MAX_IMAGE_SIZE}-byte limit"
        )));
    }
    Ok(OpenedSource {
        file,
        identity: FileIdentity::of(&meta),
    })
}

/// Copies the opened source into the new private file `dest`, hashing while copying, and checks
/// that the source did not change meanwhile: the descriptor's size, mtime and ctime, and the
/// path's device and inode, are as when it was opened, and exactly the opened size was copied.
/// The copy is then re-read from disk and must hash the same. Returns that hash.
pub(crate) fn snapshot_source(
    source: &OpenedSource,
    path: &Path,
    dest: &Path,
) -> Result<Sha256Digest, SignErrorKind> {
    use sha2::{Digest, Sha256};
    let changed = || SignErrorKind::ImageChanged(path.to_path_buf());
    let mut out = create_private_file(dest).map_err(io_err("create", dest))?;
    let mut hasher = Sha256::new();
    let mut copied: u64 = 0;
    let mut buf = vec![0_u8; 64 * 1024];
    let mut reader = &source.file;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err("read", path)(e)),
        };
        let chunk = buf.get(..n).unwrap_or_default();
        copied = copied
            .checked_add(u64::try_from(n).unwrap_or(u64::MAX))
            .ok_or_else(changed)?;
        if copied > source.identity.size {
            return Err(changed());
        }
        hasher.update(chunk);
        out.write_all(chunk).map_err(io_err("write", dest))?;
    }
    out.sync_all().map_err(io_err("flush", dest))?;
    if copied != source.identity.size {
        return Err(changed());
    }
    let after = source.file.metadata().map_err(io_err("examine", path))?;
    if FileIdentity::of(&after) != source.identity {
        return Err(changed());
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.dev() == source.identity.dev && m.ino() == source.identity.ino => {}
        _ => return Err(changed()),
    }
    let hash = Sha256Digest::from_bytes(hasher.finalize().into());
    match Sha256Digest::of_file(dest) {
        Ok(h) if h == hash => Ok(hash),
        _ => Err(SignErrorKind::ImageChanged(dest.to_path_buf())),
    }
}

/// [`verify_signature`] with an explicit ownership policy (production: [`Policy::PRODUCTION`]).
pub(crate) fn verify_with(
    req: &VerifyRequest<'_>,
    runner: &dyn CommandRunner,
    policy: Policy,
) -> Result<SignatureOk, SignError> {
    // Refusals: nothing is created before all of these pass.
    check_path(req.image).map_err(SignError::new)?;
    check_path(req.work_parent).map_err(SignError::new)?;
    let cert = check_certificate(req.certificate, policy).map_err(SignError::new)?;
    check_directory(req.work_parent, policy).map_err(SignError::new)?;
    check_tools(runner, false).map_err(SignError::new)?;
    let source = open_source(req.image).map_err(SignError::new)?;
    let work = create_work_dir(req.work_parent, "verify", policy).map_err(|(k, w)| SignError {
        kind: k,
        work_dir: w,
    })?;
    let result = verify_in_work(req, runner, &cert, &source, &work);
    let marker = match &result {
        Ok(_) => "verified\n".to_owned(),
        Err(k) => format!("failed {}\n", k.code()),
    };
    write_result_marker(&work, &marker);
    result.map_err(|k| SignError::in_work_dir(k, &work))
}

fn verify_in_work(
    req: &VerifyRequest<'_>,
    runner: &dyn CommandRunner,
    cert: &CheckedCertificate,
    source: &OpenedSource,
    work: &Path,
) -> Result<SignatureOk, SignErrorKind> {
    let cert_snapshot = work.join(CERTIFICATE_SNAPSHOT);
    write_private_file(&cert_snapshot, &cert.bytes)?;
    let snapshot = work.join(SOURCE_SNAPSHOT);
    let copied = snapshot_source(source, req.image, &snapshot)?;
    let img = UkiImage::read(&snapshot)
        .map_err(|e| SignErrorKind::SignatureStructureInvalid(e.to_string()))?;
    if img.sha256() != &copied {
        return Err(SignErrorKind::ImageChanged(snapshot));
    }
    // Structure first (all native, on the snapshot), then cryptography.
    let (table, entry) = single_entry(&img).map_err(entry_error)?;
    check_signed_structure(&img, &snapshot)?;
    let sbverify = verify_in(&snapshot, &img, &cert_snapshot, &cert.sha256, work, runner)?;
    Ok(SignatureOk {
        source: req.image.to_path_buf(),
        snapshot_sha256: *img.sha256(),
        snapshot,
        certificate_sha256: cert.sha256,
        certificate_snapshot: cert_snapshot,
        table,
        entry,
        structural_checks: STRUCTURAL_CHECKS,
        cryptographic_check: CRYPTOGRAPHIC_CHECK,
        work_dir: work.to_path_buf(),
        sbverify,
    })
}

/// The signed image has the canonical layout (sections contiguous from `SizeOfHeaders` up
/// to the certificate table, consistent headers) and passes the UKI structure check with exactly
/// one signature (required sections, kernel release, exactly one valid `ruki.uki=` token,
/// `.osrel`, `.sbat`, initramfs). Without expectations the release and build id need only be
/// valid, not specific values.
fn check_signed_structure(img: &UkiImage, path: &Path) -> Result<(), SignErrorKind> {
    if !img.has_canonical_signed_layout() {
        return Err(SignErrorKind::ImageLayoutUnsupported(path.to_path_buf()));
    }
    let report = inspect(
        img,
        &InspectOptions {
            signature: SignatureExpectation::ExactlyOne,
            ..InspectOptions::default()
        },
    );
    if report.is_valid() {
        Ok(())
    } else {
        Err(SignErrorKind::ImageStructureInvalid(
            report.problems.iter().map(|p| p.code()).collect(),
        ))
    }
}

/// Verifies that the UKI at `req.image` carries exactly one signature that `sbverify --cert`
/// accepts for the pinned leaf certificate.
///
/// 1. Refusals, before anything is created: paths; the certificate (its directory and all
///    ancestors, metadata, PEM armor, pin); the work parent (safe, with all ancestors);
///    `sbverify` is installed; the source is a regular file (no symbolic link), opened and
///    identity-checked, at most 512 MiB.
/// 2. A new `verify.<random>` work directory (0700) with a certificate snapshot and a **source
///    snapshot**, copied through the opened descriptor; the source must not change while it is
///    copied (descriptor size, mtime, ctime; path device and inode), and the copy must re-hash
///    the same.
/// 3. The snapshot's signature structure is checked natively (table at the end of the file,
///    exactly one well-formed entry), then `sbverify --cert <certificate snapshot> <snapshot>`
///    with the exact success contract, then both snapshots are re-hashed. `RESULT` records the
///    outcome.
///
/// The result names the verified **snapshot**. It does not claim anything about the source path
/// after the operation, and it does **not** prove firmware `db`/`dbx` or MOK enrollment, shim or
/// SBAT acceptance, revocation status, certificate validity dates, or that the image boots.
///
/// # Errors
///
/// [`SignError`]: see [`SignErrorKind`] and [`FailureClass`]. A [`FailureClass::Refused`] error
/// never leaves anything behind.
pub fn verify_signature(
    req: &VerifyRequest<'_>,
    runner: &dyn CommandRunner,
) -> Result<SignatureOk, SignError> {
    verify_with(req, runner, Policy::PRODUCTION)
}

/// Where signing keeps its work directory and publishes the signed UKI (crate-private).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placement {
    /// The output is in the input's directory, and the work directory is created there.
    /// The only placement reachable from the public [`sign()`].
    SameDirectory,
    /// The output is in a **separate** directory, checked under the same policy; the work
    /// directory is created there, so `sbsign`'s output, the hard link and the published name
    /// share one directory (one filesystem). The output must end in `.efi`, neither directory
    /// may contain the other, and the input must hash to `expected_input_sha256` (the hash
    /// recorded when it was built), else `intermediate_changed` before anything is created.
    OutputDirectory {
        /// The hash the unsigned input must have.
        expected_input_sha256: Sha256Digest,
    },
}

/// The facts established by the preconditions of [`sign`].
struct Prepared<'a> {
    /// Where the work directory is created and the output published.
    out_dir: &'a Path,
    input: UkiImage,
    cert: CheckedCertificate,
    key: &'a Path,
    key_identity: FileIdentity,
}

/// The directory the output is published in, by placement. `SameDirectory` keeps the public `sign`'s rule
/// and message exactly; `OutputDirectory` requires a separate directory and a `.efi` name.
fn publication_dir<'a>(
    signed_out: &'a Path,
    input_dir: &Path,
    placement: Placement,
) -> Result<&'a Path, SignErrorKind> {
    match placement {
        Placement::SameDirectory => {
            let out_dir = signed_out
                .parent()
                .ok_or_else(|| SignErrorKind::InvalidPath {
                    path: signed_out.to_path_buf(),
                    reason: "has no parent directory",
                })?;
            if out_dir != input_dir {
                return Err(SignErrorKind::InvalidPath {
                    path: signed_out.to_path_buf(),
                    reason: "the output must be in the same directory as the input",
                });
            }
            Ok(out_dir)
        }
        Placement::OutputDirectory { .. } => separate_output_dir(signed_out, input_dir),
    }
}

/// The output-directory rules of [`Placement::OutputDirectory`]: a `.efi` name, in a directory
/// that is neither the input's directory, inside it, nor above it. Returns the directory.
fn separate_output_dir<'a>(
    signed_out: &'a Path,
    input_dir: &Path,
) -> Result<&'a Path, SignErrorKind> {
    let invalid = |reason: &'static str| SignErrorKind::InvalidPath {
        path: signed_out.to_path_buf(),
        reason,
    };
    let out_dir = signed_out
        .parent()
        .ok_or_else(|| invalid("has no parent directory"))?;
    if signed_out.extension() != Some(OsStr::new("efi")) {
        return Err(invalid("the output name must end in .efi"));
    }
    if out_dir.starts_with(input_dir) || input_dir.starts_with(out_dir) {
        return Err(invalid(
            "the output directory and the input directory must be separate (neither inside the other)",
        ));
    }
    Ok(out_dir)
}

/// Preflight of everything about the **output side** of [`Placement::OutputDirectory`]
/// that does not need the (not yet built) input: the output path and its directory (separate
/// from `input_dir`, `.efi`, safe under `policy`, the name absent), the certificate (safe, pin),
/// the key (safe, unencrypted armor) and the tools. These are the same functions as in
/// [`sign_preconditions`], which repeats every one of them immediately before signing: this is
/// an early refusal, never a substitute.
pub(crate) fn output_preflight(
    signed_out: &Path,
    input_dir: &Path,
    certificate: &LeafCertificate,
    key: &KeyRef,
    runner: &dyn CommandRunner,
    policy: Policy,
) -> Result<(), SignErrorKind> {
    check_path(signed_out)?;
    let out_dir = separate_output_dir(signed_out, input_dir)?;
    check_directory(out_dir, policy)?;
    match fs::symlink_metadata(signed_out) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(SignErrorKind::OutputExists(signed_out.to_path_buf())),
    }
    check_certificate(certificate, policy)?;
    check_key(key, policy)?;
    check_tools(runner, true)
}

/// The preconditions of [`sign`] that need no process and no write.
fn sign_preconditions<'a>(
    req: &SignRequest<'a>,
    runner: &dyn CommandRunner,
    policy: Policy,
    placement: Placement,
) -> Result<Prepared<'a>, SignErrorKind> {
    check_path(req.unsigned)?;
    check_path(req.signed_out)?;
    let dir = req
        .unsigned
        .parent()
        .ok_or_else(|| SignErrorKind::InvalidPath {
            path: req.unsigned.to_path_buf(),
            reason: "has no parent directory",
        })?;
    let out_dir = publication_dir(req.signed_out, dir, placement)?;
    check_directory(dir, policy)?;
    if out_dir != dir {
        check_directory(out_dir, policy)?;
    }
    match fs::symlink_metadata(req.signed_out) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(SignErrorKind::OutputExists(req.signed_out.to_path_buf())),
    }
    let invalid = |detail: String| SignErrorKind::InputInvalid {
        path: req.unsigned.to_path_buf(),
        detail,
    };
    let meta = fs::symlink_metadata(req.unsigned).map_err(|e| invalid(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(invalid("not a regular file".into()));
    }
    if meta.uid() != policy.owner {
        return Err(invalid(format!(
            "owned by uid {}, not {}",
            meta.uid(),
            policy.owner
        )));
    }
    let input = UkiImage::read(req.unsigned).map_err(|e| invalid(e.to_string()))?;
    if input.certificate_table().is_some() {
        return Err(SignErrorKind::InputAlreadySigned(
            req.unsigned.to_path_buf(),
        ));
    }
    if !input.has_canonical_layout() {
        return Err(SignErrorKind::InputLayoutUnsupported(
            req.unsigned.to_path_buf(),
        ));
    }
    let exp = req
        .expectations
        .with_signature(SignatureExpectation::Unsigned);
    if let Err(e) = verify_structure(&input, &exp) {
        let codes: Vec<&str> = e.problems.iter().map(|p| p.code()).collect();
        return Err(invalid(format!(
            "structure check failed: {}",
            codes.join(", ")
        )));
    }
    if let Placement::OutputDirectory {
        expected_input_sha256,
    } = placement
        && input.sha256() != &expected_input_sha256
    {
        return Err(SignErrorKind::IntermediateChanged {
            path: req.unsigned.to_path_buf(),
            expected: expected_input_sha256,
            actual: *input.sha256(),
        });
    }
    let cert = check_certificate(req.certificate, policy)?;
    let (key, key_identity) = check_key(req.key, policy)?;
    check_tools(runner, true)?;
    Ok(Prepared {
        out_dir,
        input,
        cert,
        key,
        key_identity,
    })
}

/// P1: `path` is a regular file owned by the policy owner, with one link, no group or other
/// write permission and no setuid/setgid/sticky bit. Returns its metadata.
fn check_new_output(path: &Path, policy: Policy) -> Result<Metadata, SignErrorKind> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(SignErrorKind::OutputMissing(path.to_path_buf()));
        }
        Err(e) => return Err(io_err("examine", path)(e)),
    };
    let bad = |detail: String| {
        Err(SignErrorKind::OutputNotRegular {
            path: path.to_path_buf(),
            detail,
        })
    };
    if !meta.file_type().is_file() {
        return bad("not a regular file".into());
    }
    if meta.nlink() != 1 {
        return bad(format!("{} links instead of 1", meta.nlink()));
    }
    if meta.uid() != policy.owner {
        return bad(format!("owned by uid {}, not {}", meta.uid(), policy.owner));
    }
    // `sbsign` creates its output with mode 0666 minus the caller's umask (observed: 0600
    // under umask 077, 0644 under 022). Ruki never changes modes, so it accepts that mode only
    // when it is safe to publish as is.
    if meta.mode() & 0o022 != 0 {
        return bad(format!(
            "writable by group or others (mode {:04o}; the caller's umask lets sbsign create it so)",
            meta.mode() & 0o7777
        ));
    }
    if meta.mode() & 0o7000 != 0 {
        return bad(format!(
            "has setuid, setgid or sticky bits (mode {:04o})",
            meta.mode() & 0o7777
        ));
    }
    Ok(meta)
}

/// P2–P6 on the output `out_path` of input `input`.
fn check_signed_output(
    input: &UkiImage,
    out_path: &Path,
    req: &SignRequest<'_>,
) -> Result<UkiImage, SignErrorKind> {
    let out =
        UkiImage::read(out_path).map_err(|e| SignErrorKind::OutputInvalidPe(e.to_string()))?;
    let n = input.size();
    let table = out.certificate_table().ok_or_else(|| {
        SignErrorKind::OutputTableMisplaced("the output has no certificate table".into())
    })?;
    if u64::from(table.file_offset) != n {
        return Err(SignErrorKind::OutputTableMisplaced(format!(
            "the table starts at {}, not at the input's end of file {n}",
            table.file_offset
        )));
    }
    single_entry(&out).map_err(|p| match p {
        EntryProblem::Missing => {
            SignErrorKind::OutputTableMisplaced("the output has no certificate table".into())
        }
        EntryProblem::Misplaced(d) => SignErrorKind::OutputTableMisplaced(d),
        EntryProblem::Count(c) => SignErrorKind::OutputSignatureCount(c),
        EntryProblem::Invalid(d) => SignErrorKind::OutputEntryInvalid(d),
    })?;
    let headers = input.headers();
    let security = headers
        .security_entry_offset
        .ok_or_else(|| SignErrorKind::InputLayoutUnsupported(req.unsigned.to_path_buf()))?;
    if out.headers() != headers {
        return Err(SignErrorKind::OutputBytesChanged(headers.checksum_offset));
    }
    if let Some(at) = first_changed_byte(
        input.bytes(),
        out.bytes(),
        headers.checksum_offset,
        security,
    ) {
        return Err(SignErrorKind::OutputBytesChanged(at));
    }
    let exp = req
        .expectations
        .with_signature(SignatureExpectation::ExactlyOne);
    if let Err(e) = verify_structure(&out, &exp) {
        return Err(SignErrorKind::OutputStructureInvalid(
            e.problems.iter().map(|p| p.code()).collect(),
        ));
    }
    Ok(out)
}

/// [`sign`] with an explicit ownership policy (production: [`Policy::PRODUCTION`]).
pub(crate) fn sign_with(
    req: &SignRequest<'_>,
    runner: &dyn CommandRunner,
    policy: Policy,
) -> Result<SignedUki, SignError> {
    sign_with_platform(req, runner, policy, Platform::REAL)
}

/// [`sign_with`] with an explicit [`Platform`] (tests make the directory flush fail).
pub(crate) fn sign_with_platform(
    req: &SignRequest<'_>,
    runner: &dyn CommandRunner,
    policy: Policy,
    platform: Platform,
) -> Result<SignedUki, SignError> {
    sign_placed(req, runner, policy, platform, Placement::SameDirectory)
}

/// The signing core with an explicit [`Placement`]. Every check runs unchanged in both
/// placements; only the directory of the work directory, of the publication and of the flush
/// differs.
pub(crate) fn sign_placed(
    req: &SignRequest<'_>,
    runner: &dyn CommandRunner,
    policy: Policy,
    platform: Platform,
    placement: Placement,
) -> Result<SignedUki, SignError> {
    let prepared = sign_preconditions(req, runner, policy, placement).map_err(SignError::new)?;
    let work = create_work_dir(prepared.out_dir, "sign", policy).map_err(|(k, w)| SignError {
        kind: k,
        work_dir: w,
    })?;
    // The work directory and the published name must share a filesystem, so that the single
    // `link` publishes the verified inode itself. A directory created inside `out_dir` is on
    // its filesystem unless something was mounted on it meanwhile: check, never assume.
    match (
        fs::symlink_metadata(&work),
        fs::symlink_metadata(prepared.out_dir),
    ) {
        (Ok(w), Ok(o)) if w.dev() == o.dev() => {}
        _ => {
            let kind = SignErrorKind::WorkDirectoryUnsafe {
                path: work.clone(),
                detail: format!(
                    "not on the same filesystem as {}",
                    prepared.out_dir.display()
                ),
            };
            write_result_marker(&work, &format!("failed {}\n", kind.code()));
            return Err(SignError::in_work_dir(kind, &work));
        }
    }
    let result = sign_in_work(req, runner, policy, platform, &prepared, &work);
    let marker = match &result {
        Ok(s) => format!(
            "published {} sha256 {} durability {}\n",
            s.path.display(),
            s.sha256,
            match &s.durability {
                Durability::Confirmed => "confirmed",
                _ => "unconfirmed",
            }
        ),
        Err(k) => format!("failed {}\n", k.code()),
    };
    write_result_marker(&work, &marker);
    result.map_err(|k| SignError::in_work_dir(k, &work))
}

fn sign_in_work(
    req: &SignRequest<'_>,
    runner: &dyn CommandRunner,
    policy: Policy,
    platform: Platform,
    prepared: &Prepared<'_>,
    work: &Path,
) -> Result<SignedUki, SignErrorKind> {
    let input = &prepared.input;
    let cert_snapshot = work.join(CERTIFICATE_SNAPSHOT);
    write_private_file(&cert_snapshot, &prepared.cert.bytes)?;
    let work_out = work.join(UNVERIFIED_OUTPUT);

    // 3. sbsign.
    let spec = BACKEND.sign_spec(prepared.key, &cert_snapshot, req.unsigned, &work_out, work);
    let outcome = run_tool(runner, &spec, |detail| SignErrorKind::SignToolFailed {
        detail,
    })?;
    let (stdout, stderr) = (capture(&spec.stdout)?, capture(&spec.stderr)?);
    BACKEND.classify_sign(&outcome, &stdout, &stderr)?;
    match Sha256Digest::of_file(req.unsigned) {
        Ok(h) if &h == input.sha256() => {}
        _ => return Err(SignErrorKind::InputModified(req.unsigned.to_path_buf())),
    }
    match fs::symlink_metadata(prepared.key) {
        Ok(m) if FileIdentity::of(&m) == prepared.key_identity => {}
        _ => return Err(SignErrorKind::KeyChanged(prepared.key.to_path_buf())),
    }

    // 4. P1–P7.
    let meta = check_new_output(&work_out, policy)?;
    let out = check_signed_output(input, &work_out, req)?;
    let sbverify = verify_in(
        &work_out,
        &out,
        &cert_snapshot,
        &prepared.cert.sha256,
        work,
        runner,
    )?;
    let (table, entry) = single_entry(&out).map_err(entry_error)?;

    // 5. Publication (no replace).
    let published = |detail: String| SignErrorKind::PromotionFailed {
        path: req.signed_out.to_path_buf(),
        detail,
    };
    File::open(&work_out)
        .and_then(|f| f.sync_all())
        .map_err(|e| published(format!("cannot flush the signed file: {e}")))?;
    fs::hard_link(&work_out, req.signed_out).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            published("the destination already exists and was not replaced".into())
        } else {
            published(e.to_string())
        }
    })?;
    // Published from here on: nothing below can unpublish it, and nothing is rolled back.
    let dir = prepared.out_dir;
    let durability = match (platform.sync_dir)(dir) {
        Ok(()) => Durability::Confirmed,
        Err(e) => Durability::Unconfirmed {
            detail: format!("cannot flush {}: {e}", dir.display()),
        },
    };
    // Remove the work directory's name only if both names are still the same regular file.
    let same_file = match (
        fs::symlink_metadata(&work_out),
        fs::symlink_metadata(req.signed_out),
    ) {
        (Ok(a), Ok(b)) => {
            a.file_type().is_file()
                && b.file_type().is_file()
                && a.dev() == b.dev()
                && a.ino() == b.ino()
        }
        _ => false,
    };
    let work_link_removed = same_file && fs::remove_file(&work_out).is_ok();

    Ok(SignedUki {
        path: req.signed_out.to_path_buf(),
        sha256: *out.sha256(),
        size: out.size(),
        mode: meta.mode() & 0o7777,
        input_sha256: *input.sha256(),
        certificate_sha256: prepared.cert.sha256,
        work_dir: work.to_path_buf(),
        work_link_removed,
        durability,
        sbsign: record(&spec, &outcome),
        verification: SignatureOk {
            source: work_out.clone(),
            snapshot: work_out,
            snapshot_sha256: *out.sha256(),
            certificate_sha256: prepared.cert.sha256,
            certificate_snapshot: cert_snapshot,
            table,
            entry,
            structural_checks: STRUCTURAL_CHECKS,
            cryptographic_check: CRYPTOGRAPHIC_CHECK,
            work_dir: work.to_path_buf(),
            sbverify,
        },
    })
}

/// Signs `req.unsigned` into `req.signed_out`.
///
/// 1. Refusals, before anything is created: paths; the input directory (safe, with all
///    ancestors); the output does not exist; the input is a regular root-owned file, an unsigned
///    PE32+ image with the canonical layout that passes the structure check; the certificate
///    (directory and ancestors, metadata, armor, pin); the key (directory and ancestors,
///    metadata, mode 0600, unencrypted PEM armor); `sbsign` and `sbverify` are installed.
/// 2. A new work directory `sign.<random>` (0700) next to the output, holding the certificate
///    snapshot that both tools use. `sbsign` writes only `<work>/unverified.efi` (it opens its
///    output without `O_EXCL` and follows symbolic links, which the fresh directory makes
///    harmless).
/// 3. `sbsign` with the exact argv, cleared environment, stdin `/dev/null` and a timeout. Exit
///    0, empty stdout and the exact stderr are all required. The input and the key file must be
///    unchanged.
/// 4. P1–P6 on the output; P7: `sbverify` on it with the certificate snapshot.
/// 5. Publication: `link(<work>/unverified.efi, signed_out)`, which fails if the destination
///    exists (never replaces); then the directory is flushed, the work directory's name for the
///    file is removed after checking that it is the same inode, and `RESULT` records it.
///
/// On any failure nothing is published; the work directory (if created) stays with `RESULT`
/// `failed <code>` and is named in the error.
///
/// # Errors
///
/// [`SignError`]: see [`SignErrorKind`] and [`FailureClass`]. A [`FailureClass::Refused`] error
/// never leaves anything behind.
pub fn sign(req: &SignRequest<'_>, runner: &dyn CommandRunner) -> Result<SignedUki, SignError> {
    sign_with(req, runner, Policy::PRODUCTION)
}

#[cfg(test)]
#[path = "../tests/unit/sign.rs"]
pub(crate) mod scenarios;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_armor_recognises_only_unencrypted_single_blocks() {
        let block = |label: &str, body: &str| {
            format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n").into_bytes()
        };
        assert_eq!(
            key_armor(&block("PRIVATE KEY", "QUJD\n")),
            KeyArmor::Unencrypted
        );
        assert_eq!(
            key_armor(&block("RSA PRIVATE KEY", "QUJD\n")),
            KeyArmor::Unencrypted
        );
        assert_eq!(
            key_armor(&block("ENCRYPTED PRIVATE KEY", "QUJD\n")),
            KeyArmor::Encrypted
        );
        assert_eq!(
            key_armor(&block(
                "RSA PRIVATE KEY",
                "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nQUJD\n"
            )),
            KeyArmor::Encrypted
        );
        assert_eq!(
            key_armor(&block("PRIVATE KEY", "DEK-Info: x\nQUJD\n")),
            KeyArmor::Encrypted
        );
        // CRLF line ends are accepted.
        assert_eq!(
            key_armor(b"-----BEGIN PRIVATE KEY-----\r\nQUJD\r\n-----END PRIVATE KEY-----\r\n"),
            KeyArmor::Unencrypted
        );
        for bad in [
            block("EC PRIVATE KEY", "QUJD\n"),
            block("OPENSSH PRIVATE KEY", "QUJD\n"),
            block("CERTIFICATE", "QUJD\n"),
            b"-----BEGIN PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----\n".to_vec(),
            b"-----BEGIN PRIVATE KEY-----\nQUJD\n".to_vec(),
            b"-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n".to_vec(),
            [
                block("PRIVATE KEY", "QUJD\n"),
                block("PRIVATE KEY", "QUJD\n"),
            ]
            .concat(),
            b"\x30\x82\x01\x00".to_vec(),
            "-----BEGIN PRIVATE KEY-----\n\u{e9}\n-----END PRIVATE KEY-----\n"
                .as_bytes()
                .to_vec(),
            Vec::new(),
        ] {
            assert!(
                matches!(key_armor(&bad), KeyArmor::Unsupported(_)),
                "{:?}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    /// Every armor- or header-level encryption marker is refused before any tool runs,
    /// whatever its spelling; unencrypted keys stay accepted; other headers are unsupported.
    #[test]
    fn key_armor_detects_encryption_markers_and_malformed_headers() {
        let block = |label: &str, body: &str| {
            format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n").into_bytes()
        };
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nQUJD\n";
        // Ordinary unencrypted PEM (PKCS#8 and PKCS#1), including a tolerated non-base64 line.
        for ok in [
            block("PRIVATE KEY", body),
            block("RSA PRIVATE KEY", body),
            block("PRIVATE KEY", "QUJD\n\nQUJD\n"),
            block("PRIVATE KEY", "QUJD\nKEY-MATERIAL-MARKER\n"),
        ] {
            assert_eq!(
                key_armor(&ok),
                KeyArmor::Unencrypted,
                "{}",
                String::from_utf8_lossy(&ok)
            );
        }
        // Encrypted PKCS#8 and legacy encrypted PEM under either label.
        let legacy = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,57F4E871774F559D\n\nQUJD\n";
        for enc in [
            block("ENCRYPTED PRIVATE KEY", body),
            block("PRIVATE KEY", legacy),
            block("RSA PRIVATE KEY", legacy),
            // Malformed or unusual header spellings.
            block("PRIVATE KEY", "proc-type: 4,encrypted\nQUJD\n"),
            block("PRIVATE KEY", " Proc-Type: 4,ENCRYPTED\nQUJD\n"),
            block("PRIVATE KEY", "Proc-Type :4,ENCRYPTED\nQUJD\n"),
            block("PRIVATE KEY", "Proc-Type 4,ENCRYPTED\nQUJD\n"),
            block("PRIVATE KEY", "\tDEK-Info:AES-128-CBC,00\nQUJD\n"),
            block("PRIVATE KEY", "QUJD\nDEK-Info: AES-128-CBC,00\n"),
            block("PRIVATE KEY", "X-Note: ENCRYPTED\nQUJD\n"),
            block("PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\r\nQUJD\r\n"),
            block("ENCRYPTED RSA PRIVATE KEY", body),
            // Even when the rest of the armor is broken, the marker gives the dedicated code.
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUJD\n".to_vec(),
            b"-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nQUJD\n".to_vec(),
        ] {
            assert_eq!(
                key_armor(&enc),
                KeyArmor::Encrypted,
                "{}",
                String::from_utf8_lossy(&enc)
            );
        }
        // Other header lines are not accepted silently.
        for bad in [
            block("PRIVATE KEY", "Comment: x\nQUJD\n"),
            block("RSA PRIVATE KEY", "QUJD\nX: y\n"),
        ] {
            assert_eq!(
                key_armor(&bad),
                KeyArmor::Unsupported("the PEM block has a header line"),
                "{}",
                String::from_utf8_lossy(&bad)
            );
        }
        // Base64 never triggers a keyword match, whatever letters it contains.
        assert_eq!(
            key_armor(&block("PRIVATE KEY", "ENCRYPTEDprocTYPEdekINFO\n")),
            KeyArmor::Unencrypted
        );
    }

    /// The documented limit: an `EncryptedPrivateKeyInfo` body (here only its public
    /// DER prefix, not a key) under a plain `PRIVATE KEY` label carries no armor or header
    /// marker, so without decoding it is classified as unencrypted.
    #[test]
    fn relabelled_encrypted_body_is_not_detectable_from_armor() {
        let relabelled = b"-----BEGIN PRIVATE KEY-----\nMIIFLTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQI\n-----END PRIVATE KEY-----\n";
        assert_eq!(key_armor(relabelled), KeyArmor::Unencrypted);
    }

    #[test]
    fn path_rules() {
        for ok in ["/a/b", "/srv/ruki/staging/uki.efi"] {
            assert!(check_path(Path::new(ok)).is_ok(), "{ok}");
        }
        for bad in ["a/b", "/a/../b", "./a", "/a/b\n", "/a/\u{1b}[0m", ""] {
            let e = check_path(Path::new(bad)).unwrap_err();
            assert_eq!(e.code(), "invalid_path", "{bad:?}");
        }
    }

    #[test]
    fn first_changed_byte_ignores_only_checksum_and_security_entry() {
        let input = vec![0_u8; 300];
        let mut out = input.clone();
        out.extend_from_slice(&[1; 16]);
        assert_eq!(first_changed_byte(&input, &out, 100, 200), None);
        for i in (100..104).chain(200..208) {
            let mut o = out.clone();
            o[i] = 0xff;
            assert_eq!(first_changed_byte(&input, &o, 100, 200), None, "{i}");
        }
        for i in [0, 99, 104, 199, 208, 299] {
            let mut o = out.clone();
            o[i] = 0xff;
            assert_eq!(first_changed_byte(&input, &o, 100, 200), Some(i));
        }
        assert_eq!(first_changed_byte(&input, &out[..10], 100, 200), Some(10));
    }

    #[test]
    fn directory_component_rules_are_exact() {
        let prod = Policy::PRODUCTION;
        let user = Policy::test_owner(1000);
        let ok = |sym, dir, uid, mode, p, target| {
            component_problem(sym, dir, uid, mode, p, target).is_none()
        };
        // Ancestors: root-owned 0755 and root-owned sticky world-writable (/tmp) are accepted.
        assert!(ok(false, true, 0, 0o755, prod, false));
        assert!(ok(false, true, 0, 0o1777, prod, false));
        assert!(ok(false, true, 0, 0o1777, user, false));
        // Writable without the sticky bit, or sticky but not owned by root: refused.
        assert!(!ok(false, true, 0, 0o777, prod, false));
        assert!(!ok(false, true, 0, 0o775, prod, false));
        assert!(!ok(false, true, 1000, 0o1777, user, false));
        assert!(!ok(false, true, 1000, 0o1777, prod, false));
        // Owned by someone who is neither root nor the policy owner: refused even if 0755.
        assert!(!ok(false, true, 1000, 0o755, prod, false));
        assert!(!ok(false, true, 2000, 0o755, user, false));
        assert!(ok(false, true, 1000, 0o755, user, false));
        // Symbolic links and non-directories: refused in every position.
        for target in [false, true] {
            assert!(!ok(true, false, 0, 0o777, prod, target));
            assert!(!ok(false, false, 0, 0o700, prod, target));
        }
        // The target directory itself: owned by the policy owner, never group/other-writable,
        // and the sticky exception does not apply.
        assert!(ok(false, true, 0, 0o700, prod, true));
        assert!(ok(false, true, 0, 0o755, prod, true));
        assert!(!ok(false, true, 0, 0o1777, prod, true));
        assert!(!ok(false, true, 0, 0o720, prod, true));
        assert!(!ok(false, true, 1000, 0o700, prod, true));
        assert!(ok(false, true, 1000, 0o700, user, true));
    }

    #[test]
    fn production_policy_is_root() {
        assert_eq!(Policy::PRODUCTION, Policy::test_owner(ROOT_UID));
    }

    #[test]
    fn codes_are_unique_and_classified() {
        let mut codes = SignErrorKind::CODES.to_vec();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), SignErrorKind::CODES.len());
    }
}
