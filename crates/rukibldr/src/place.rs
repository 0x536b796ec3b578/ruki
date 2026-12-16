//! Atomic, no-replace placement of a signed UKI in `\EFI\ruki\` on the ESP.
//!
//! Every operation is relative to directory descriptors opened without following links, from an
//! ESP mount point whose device must be the one the caller identified. The file is written to a
//! temporary name while hashing, synced, renamed with `RENAME_NOREPLACE` (no fallback where it is
//! unsupported) and re-hashed from the ESP. Only files this call created are ever removed.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use sha2::{Digest, Sha256};

use crate::hash::Sha256Digest;

/// Largest UKI that is placed (the inspection limit of [`crate::verify`]).
pub const MAX_UKI_SIZE: u64 = 512 * 1024 * 1024;

/// The ESP-relative directory Ruki owns.
pub const RUKI_DIR: [&str; 2] = ["EFI", "ruki"];

/// The file mode requested on creation (vfat ignores it; the mount options decide).
const FILE_MODE: u32 = 0o644;
/// The directory mode requested on creation.
const DIR_MODE: u32 = 0o700;
/// Copy block size.
const BLOCK: usize = 1024 * 1024;

/// What to place.
#[derive(Debug, Clone)]
pub struct PlaceRequest<'a> {
    /// The ESP mount point (as discovered).
    pub esp_mount: &'a Path,
    /// The ESP's device number `(major, minor)`, as discovered; the opened mount point must be
    /// on exactly this device.
    pub esp_device: (u32, u32),
    /// The signed UKI to publish (a regular file).
    pub source: &'a Path,
    /// The final file name in `\EFI\ruki\`.
    pub final_name: &'a str,
    /// The temporary file name in `\EFI\ruki\` (unique per build).
    pub tmp_name: &'a str,
    /// The SHA-256 the published bytes must have.
    pub expected_sha256: Sha256Digest,
    /// Free space that must remain after placement (room for fwupd capsules).
    pub reserve_bytes: u64,
}

/// A step after which [`place_until`] stops, as a crash would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceStep {
    /// The temporary file exists and holds part of the data (not synced).
    TmpPartial,
    /// The temporary file is complete and synced; not renamed.
    TmpWritten,
    /// Renamed to the final name; the directory is not yet synced and nothing re-verified.
    Renamed,
}

/// Facts checked before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preflight {
    /// Size of the source.
    pub size: u64,
    /// Bytes available to an unprivileged writer on the ESP (`f_bavail * f_frsize`).
    pub available: u64,
    /// Whether `\EFI\ruki\` already exists.
    pub ruki_dir_exists: bool,
}

/// A completed placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The final path (under the mount point).
    pub path: PathBuf,
    /// SHA-256 re-read from the ESP.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
    /// Whether the directory sync succeeded after the rename.
    pub durable: bool,
}

/// What an ESP file is, observed read-only (for reconciliation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EspFile {
    /// The directory was opened and has no such entry.
    Absent,
    /// A regular file with this content hash.
    Present {
        /// SHA-256 of its content.
        sha256: Sha256Digest,
        /// Size in bytes.
        size: u64,
    },
    /// Something that is not a regular file.
    NotRegular,
    /// Could not be determined.
    Unknown(String),
}

/// Why placement failed or was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PlaceError {
    #[error("invalid ESP file name {0:?}")]
    InvalidName(String),
    #[error("ESP mount {path} is not usable: {detail}")]
    EspUnavailable {
        /// The mount point.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("ESP mount {path} is on device {found}, expected {expected}")]
    EspDeviceMismatch {
        /// The mount point.
        path: PathBuf,
        /// Device found.
        found: String,
        /// Device expected.
        expected: String,
    },
    #[error("ESP directory {0} is missing or not a directory")]
    EspLayout(String),
    #[error("source {path}: {detail}")]
    SourceInvalid {
        /// The source.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    #[error("{0} already exists on the ESP and is not replaced")]
    DestinationExists(String),
    #[error("temporary file {0} already exists on the ESP (an interrupted placement)")]
    TmpExists(String),
    #[error(
        "the ESP is too full: {} MiB needed, {} MiB free", needed.div_ceil(1 << 20), available >> 20
    )]
    InsufficientSpace {
        /// File size plus reserve.
        needed: u64,
        /// Available bytes.
        available: u64,
    },
    /// The copied bytes do not have the expected hash (the source changed or is not the
    /// artifact that was verified); the temporary file was removed.
    #[error("the source does not have the expected SHA-256 (found {found})")]
    SourceChanged {
        /// The hash of what was read.
        found: Sha256Digest,
    },
    /// The filesystem does not support `RENAME_NOREPLACE`; there is no non-atomic fallback.
    #[error("the ESP filesystem does not support no-replace rename ({0})")]
    NoReplaceUnsupported(String),
    /// The re-read final file differs from what was written; the file was removed.
    #[error(
        "the published file does not have the expected SHA-256 (found {found}) and was removed"
    )]
    VerifyMismatch {
        /// The hash re-read from the ESP.
        found: Sha256Digest,
    },
    #[error("{op} {path}: {source}")]
    Io {
        /// What was attempted.
        op: &'static str,
        /// The ESP-relative or absolute path.
        path: String,
        source: io::Error,
    },
    #[error("placement interrupted after {0:?}")]
    Interrupted(PlaceStep),
    /// [`remove_owned`]: the file does not have the hash its owner recorded; it is left alone.
    #[error("{name} does not have the recorded SHA-256 (found {found}) and was not changed")]
    NotOwned {
        /// The file name in `\EFI\ruki`.
        name: String,
        /// The hash found.
        found: Sha256Digest,
    },
}

impl PlaceError {
    /// A stable snake_case code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidName(_) => "invalid_name",
            Self::EspUnavailable { .. } => "esp_unavailable",
            Self::EspDeviceMismatch { .. } => "esp_device_mismatch",
            Self::EspLayout(_) => "esp_layout_invalid",
            Self::SourceInvalid { .. } => "source_invalid",
            Self::DestinationExists(_) => "destination_exists",
            Self::TmpExists(_) => "tmp_exists",
            Self::InsufficientSpace { .. } => "insufficient_space",
            Self::SourceChanged { .. } => "source_changed",
            Self::NoReplaceUnsupported(_) => "noreplace_unsupported",
            Self::VerifyMismatch { .. } => "verify_mismatch",
            Self::Io { .. } => "io_error",
            Self::Interrupted(_) => "interrupted",
            Self::NotOwned { .. } => "file_not_owned",
        }
    }

    /// Whether nothing was written on the ESP (a refusal in preflight).
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::InvalidName(_)
                | Self::EspUnavailable { .. }
                | Self::EspDeviceMismatch { .. }
                | Self::EspLayout(_)
                | Self::SourceInvalid { .. }
                | Self::DestinationExists(_)
                | Self::TmpExists(_)
                | Self::InsufficientSpace { .. }
                | Self::NotOwned { .. }
        )
    }
}

fn io_err(op: &'static str, path: impl Into<String>) -> impl FnOnce(io::Error) -> PlaceError {
    let path = path.into();
    move |source| PlaceError::Io { op, path, source }
}

fn errno(
    op: &'static str,
    path: impl Into<String>,
) -> impl FnOnce(rustix::io::Errno) -> PlaceError {
    let f = io_err(op, path);
    move |e| f(io::Error::from(e))
}

/// A single file-name component: `[A-Za-z0-9._+-]`, 1–200 bytes, not `.`/`..`.
fn check_name(name: &str) -> Result<(), PlaceError> {
    let ok = !name.is_empty()
        && name.len() <= 200
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(PlaceError::InvalidName(name.to_owned()))
    }
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Opens the ESP mount point and checks its device.
fn open_esp(mount: &Path, (major, minor): (u32, u32)) -> Result<OwnedFd, PlaceError> {
    let fd = rustix::fs::open(mount, DIR_FLAGS, Mode::empty()).map_err(|e| {
        PlaceError::EspUnavailable {
            path: mount.to_path_buf(),
            detail: io::Error::from(e).to_string(),
        }
    })?;
    let st = rustix::fs::fstat(&fd).map_err(|e| PlaceError::EspUnavailable {
        path: mount.to_path_buf(),
        detail: io::Error::from(e).to_string(),
    })?;
    let found = (rustix::fs::major(st.st_dev), rustix::fs::minor(st.st_dev));
    if found != (major, minor) {
        return Err(PlaceError::EspDeviceMismatch {
            path: mount.to_path_buf(),
            found: format!("{}:{}", found.0, found.1),
            expected: format!("{major}:{minor}"),
        });
    }
    Ok(fd)
}

/// Opens `name` below `dir` as a directory without following links. `Ok(None)` if absent.
fn open_subdir(dir: &OwnedFd, name: &str) -> Result<Option<OwnedFd>, PlaceError> {
    match rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
            Err(PlaceError::EspLayout(name.to_owned()))
        }
        Err(e) => Err(errno("open directory", name)(e)),
    }
}

/// `\EFI` (must exist) and `\EFI\ruki` (may be absent).
fn open_dirs(req: &PlaceRequest<'_>) -> Result<(OwnedFd, Option<OwnedFd>), PlaceError> {
    let esp = open_esp(req.esp_mount, req.esp_device)?;
    let [efi_name, ruki_name] = RUKI_DIR;
    let efi = open_subdir(&esp, efi_name)?.ok_or_else(|| PlaceError::EspLayout(efi_name.into()))?;
    let ruki = open_subdir(&efi, ruki_name)?;
    Ok((efi, ruki))
}

/// What `name` is in `dir`, without following links.
fn entry_kind(dir: &OwnedFd, name: &str) -> Result<Option<bool>, PlaceError> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(
            rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::RegularFile,
        )),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(errno("examine", name)(e)),
    }
}

fn available(dir: &impl AsFd) -> Result<u64, PlaceError> {
    let v = rustix::fs::fstatvfs(dir).map_err(errno("statvfs", "\\EFI"))?;
    Ok(v.f_bavail.saturating_mul(v.f_frsize))
}

/// Opens the source as a regular file and returns it with its size.
fn open_source(path: &Path) -> Result<(File, u64), PlaceError> {
    let invalid = |detail: String| PlaceError::SourceInvalid {
        path: path.to_path_buf(),
        detail,
    };
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| invalid(io::Error::from(e).to_string()))?;
    let file = File::from(fd);
    let m = file.metadata().map_err(|e| invalid(e.to_string()))?;
    if !m.is_file() {
        return Err(invalid("not a regular file".into()));
    }
    if m.len() == 0 || m.len() > MAX_UKI_SIZE {
        return Err(invalid(format!(
            "size {} outside 1..={MAX_UKI_SIZE}",
            m.len()
        )));
    }
    Ok((file, m.len()))
}

/// Checks every precondition without writing anything.
///
/// # Errors
///
/// A refusal ([`PlaceError::is_refusal`]) or an I/O error while observing.
pub fn preflight(req: &PlaceRequest<'_>) -> Result<Preflight, PlaceError> {
    check_name(req.final_name)?;
    check_name(req.tmp_name)?;
    if req.final_name == req.tmp_name {
        return Err(PlaceError::InvalidName(req.tmp_name.to_owned()));
    }
    let (_, size) = open_source(req.source)?;
    let (efi, ruki) = open_dirs(req)?;
    if let Some(dir) = &ruki {
        match entry_kind(dir, req.final_name)? {
            None => {}
            Some(_) => return Err(PlaceError::DestinationExists(req.final_name.to_owned())),
        }
        if entry_kind(dir, req.tmp_name)?.is_some() {
            return Err(PlaceError::TmpExists(req.tmp_name.to_owned()));
        }
    }
    let available = available(&efi)?;
    let needed = size.saturating_add(req.reserve_bytes);
    if available < needed {
        return Err(PlaceError::InsufficientSpace { needed, available });
    }
    Ok(Preflight {
        size,
        available,
        ruki_dir_exists: ruki.is_some(),
    })
}

/// Places the UKI (see the module documentation).
///
/// # Errors
///
/// Any [`PlaceError`]. On error, everything this call created on the ESP has been removed,
/// except after [`PlaceError::Io`] at the removal itself (reported) and in
/// [`place_until`]'s simulated interruptions.
pub fn place(req: &PlaceRequest<'_>) -> Result<Placed, PlaceError> {
    place_until(req, None)
}

/// [`place`], stopping after `stop` exactly as a crash at that point would (validation of
/// recovery; nothing is cleaned up).
///
/// # Errors
///
/// As [`place`], plus [`PlaceError::Interrupted`].
pub fn place_until(req: &PlaceRequest<'_>, stop: Option<PlaceStep>) -> Result<Placed, PlaceError> {
    let pre = preflight(req)?;
    let (efi, ruki) = open_dirs(req)?;
    let ruki = match ruki {
        Some(d) => d,
        None => {
            let [_, ruki_name] = RUKI_DIR;
            match rustix::fs::mkdirat(&efi, ruki_name, Mode::from_raw_mode(DIR_MODE)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(errno("create directory", "\\EFI\\ruki")(e)),
            }
            File::from(efi.try_clone().map_err(io_err("sync", "\\EFI"))?)
                .sync_all()
                .map_err(io_err("sync", "\\EFI"))?;
            open_subdir(&efi, ruki_name)?.ok_or_else(|| PlaceError::EspLayout(ruki_name.into()))?
        }
    };
    let (mut source, size) = open_source(req.source)?;
    if size != pre.size {
        return Err(PlaceError::SourceInvalid {
            path: req.source.to_path_buf(),
            detail: "changed size since preflight".into(),
        });
    }
    let tmp_fd = rustix::fs::openat(
        &ruki,
        req.tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    )
    .map_err(|e| match e {
        rustix::io::Errno::EXIST => PlaceError::TmpExists(req.tmp_name.to_owned()),
        other => errno("create", req.tmp_name)(other),
    })?;
    let mut tmp = File::from(tmp_fd);
    let copied = copy_hashing(&mut source, &mut tmp, stop == Some(PlaceStep::TmpPartial));
    let found = match copied {
        Ok(Some(found)) => found,
        Ok(None) => return Err(PlaceError::Interrupted(PlaceStep::TmpPartial)),
        Err(e) => {
            drop(tmp);
            return Err(cleanup(
                &ruki,
                req.tmp_name,
                io_err("write", req.tmp_name)(e),
            ));
        }
    };
    if let Err(e) = tmp.sync_all() {
        drop(tmp);
        return Err(cleanup(
            &ruki,
            req.tmp_name,
            io_err("sync", req.tmp_name)(e),
        ));
    }
    drop(tmp);
    if found != req.expected_sha256 {
        return Err(cleanup(
            &ruki,
            req.tmp_name,
            PlaceError::SourceChanged { found },
        ));
    }
    if stop == Some(PlaceStep::TmpWritten) {
        return Err(PlaceError::Interrupted(PlaceStep::TmpWritten));
    }
    match rustix::fs::renameat_with(
        &ruki,
        req.tmp_name,
        &ruki,
        req.final_name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => {
            return Err(cleanup(
                &ruki,
                req.tmp_name,
                PlaceError::DestinationExists(req.final_name.to_owned()),
            ));
        }
        Err(e @ (rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS)) => {
            return Err(cleanup(
                &ruki,
                req.tmp_name,
                PlaceError::NoReplaceUnsupported(io::Error::from(e).to_string()),
            ));
        }
        Err(e) => {
            return Err(cleanup(
                &ruki,
                req.tmp_name,
                errno("rename", req.tmp_name)(e),
            ));
        }
    }
    if stop == Some(PlaceStep::Renamed) {
        return Err(PlaceError::Interrupted(PlaceStep::Renamed));
    }
    let durable = ruki
        .try_clone()
        .and_then(|fd| File::from(fd).sync_all())
        .is_ok();
    match observe_in(&ruki, req.final_name) {
        EspFile::Present { sha256, size: n } if sha256 == req.expected_sha256 && n == size => {
            Ok(Placed {
                path: req.esp_mount.join("EFI/ruki").join(req.final_name),
                sha256,
                size,
                durable,
            })
        }
        EspFile::Present { sha256, .. } => Err(cleanup(
            &ruki,
            req.final_name,
            PlaceError::VerifyMismatch { found: sha256 },
        )),
        other => Err(PlaceError::Io {
            op: "re-read",
            path: req.final_name.to_owned(),
            source: io::Error::other(format!("{other:?}")),
        }),
    }
}

/// Copies `src` to `dst` while hashing. Returns `None` if `stop_early` (after the first block).
fn copy_hashing(
    src: &mut File,
    dst: &mut File,
    stop_early: bool,
) -> io::Result<Option<Sha256Digest>> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; BLOCK];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = buf.get(..n).unwrap_or_default();
        hasher.update(chunk);
        dst.write_all(chunk)?;
        if stop_early {
            return Ok(None);
        }
    }
    Ok(Some(Sha256Digest::from_bytes(hasher.finalize().into())))
}

/// Removes `name` (a file this call created) and returns `err`; a removal failure is reported
/// instead, because the caller must then reconcile.
fn cleanup(dir: &OwnedFd, name: &str, err: PlaceError) -> PlaceError {
    match unlink_own(dir, name) {
        Ok(()) => err,
        Err(e) => e,
    }
}

/// The only removal in this module.
fn unlink_own(dir: &OwnedFd, name: &str) -> Result<(), PlaceError> {
    rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(errno("remove", name))
}

fn observe_in(dir: &OwnedFd, name: &str) -> EspFile {
    match rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let mut f = File::from(fd);
            match f.metadata() {
                Ok(m) if m.is_file() => match Sha256Digest::of_reader(&mut f) {
                    Ok(sha256) => EspFile::Present {
                        sha256,
                        size: m.len(),
                    },
                    Err(e) => EspFile::Unknown(e.to_string()),
                },
                Ok(_) => EspFile::NotRegular,
                Err(e) => EspFile::Unknown(e.to_string()),
            }
        }
        Err(rustix::io::Errno::NOENT) => EspFile::Absent,
        Err(rustix::io::Errno::LOOP) => EspFile::NotRegular,
        Err(e) => EspFile::Unknown(io::Error::from(e).to_string()),
    }
}

/// Observes `\EFI\ruki\<name>` read-only (for reconciliation). An absent `\EFI\ruki` means the
/// file is absent.
#[must_use]
pub fn observe(esp_mount: &Path, esp_device: (u32, u32), name: &str) -> EspFile {
    if check_name(name).is_err() {
        return EspFile::Unknown(format!("invalid name {name:?}"));
    }
    let req = PlaceRequest {
        esp_mount,
        esp_device,
        source: Path::new("/"),
        final_name: name,
        tmp_name: name,
        expected_sha256: Sha256Digest::from_bytes([0; 32]),
        reserve_bytes: 0,
    };
    match open_dirs(&req) {
        Ok((_, Some(dir))) => observe_in(&dir, name),
        Ok((_, None)) => EspFile::Absent,
        Err(e) => EspFile::Unknown(e.to_string()),
    }
}

/// Removes a temporary file Ruki recorded in an `Install` intent (reconciliation). Only a
/// regular file with exactly that name is removed. Returns whether a file was removed.
///
/// # Errors
///
/// [`PlaceError`] if the ESP cannot be opened, the name is invalid, the entry is not a regular
/// file, or the removal fails.
pub fn discard_tmp(
    esp_mount: &Path,
    esp_device: (u32, u32),
    tmp_name: &str,
) -> Result<bool, PlaceError> {
    check_name(tmp_name)?;
    let req = PlaceRequest {
        esp_mount,
        esp_device,
        source: Path::new("/"),
        final_name: tmp_name,
        tmp_name,
        expected_sha256: Sha256Digest::from_bytes([0; 32]),
        reserve_bytes: 0,
    };
    let Some(dir) = open_dirs(&req)?.1 else {
        return Ok(false);
    };
    match entry_kind(&dir, tmp_name)? {
        None => Ok(false),
        Some(false) => Err(PlaceError::EspLayout(format!(
            "{tmp_name} is not a regular file"
        ))),
        Some(true) => {
            unlink_own(&dir, tmp_name)?;
            File::from(dir.try_clone().map_err(io_err("sync", "\\EFI\\ruki"))?)
                .sync_all()
                .map_err(io_err("sync", "\\EFI\\ruki"))?;
            Ok(true)
        }
    }
}

/// The free space on the ESP for unprivileged-reserve-aware writers (`f_bavail × f_frsize`),
/// read-only (`ruki status`). The ESP is opened exactly as for placement: by its mount point,
/// whose device must equal `esp_device`.
///
/// # Errors
///
/// The ESP cannot be opened or its device differs.
pub fn free_space(esp_mount: &Path, esp_device: (u32, u32)) -> Result<u64, PlaceError> {
    let esp = open_esp(esp_mount, esp_device)?;
    available(&esp)
}

/// Removes a published file `\EFI\ruki\<name>` **only** if it is a regular file whose SHA-256
/// equals `expected` (retirement of a Ruki-owned UKI). Returns whether a file was
/// removed; an absent file (or `\EFI\ruki`) is `Ok(false)`, so a retirement can be repeated.
///
/// # Errors
///
/// [`PlaceError::NotOwned`] for another content (nothing is removed), [`PlaceError::EspLayout`]
/// for a non-regular entry, and ESP or I/O errors.
pub fn remove_owned(
    esp_mount: &Path,
    esp_device: (u32, u32),
    name: &str,
    expected: &Sha256Digest,
) -> Result<bool, PlaceError> {
    check_name(name)?;
    let req = PlaceRequest {
        esp_mount,
        esp_device,
        source: Path::new("/"),
        final_name: name,
        tmp_name: name,
        expected_sha256: *expected,
        reserve_bytes: 0,
    };
    let Some(dir) = open_dirs(&req)?.1 else {
        return Ok(false);
    };
    match observe_in(&dir, name) {
        EspFile::Absent => Ok(false),
        EspFile::Present { sha256, .. } if sha256 == *expected => {
            unlink_own(&dir, name)?;
            File::from(dir.try_clone().map_err(io_err("sync", "\\EFI\\ruki"))?)
                .sync_all()
                .map_err(io_err("sync", "\\EFI\\ruki"))?;
            Ok(true)
        }
        EspFile::Present { sha256, .. } => Err(PlaceError::NotOwned {
            name: name.to_owned(),
            found: sha256,
        }),
        EspFile::NotRegular => Err(PlaceError::EspLayout(format!(
            "{name} is not a regular file"
        ))),
        EspFile::Unknown(why) => Err(PlaceError::EspLayout(format!("{name}: {why}"))),
    }
}
