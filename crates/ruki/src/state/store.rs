//! The ledger, the intent journal and the system lock: the only file in `ruki` that creates,
//! renames or removes state files, always under a [`StateLock`] (`flock` on
//! `/run/ruki/ruki.lock`).
//!
//! Files are created exclusively (0600), synced, then renamed or removed with a directory sync.
//! Directories are 0700, owned by root and not writable by others, with every ancestor safe
//! (a root-owned sticky directory is allowed). Symbolic links are refused, and an opened file
//! must have the device and inode of the checked path.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use super::codec::{self, Corrupt};
use super::intent::Intent;
use super::model::Ledger;

/// Default state directory.
pub const STATE_DIR: &str = "/var/lib/ruki";
/// Default lock directory.
pub const LOCK_DIR: &str = "/run/ruki";
pub const LEDGER_FILE: &str = "ledger";
/// Temporary ledger name during a commit.
const LEDGER_NEW: &str = "ledger.new";
/// Journal directory name.
pub const JOURNAL_DIR: &str = "journal";
pub const LOCK_FILE: &str = "ruki.lock";
/// Runtime scratch directory name (below the lock directory).
pub const SCRATCH_DIR: &str = "scratch";
/// Build artifacts under the state directory (`ruki update`).
pub const ARTIFACTS_DIR: &str = "artifacts";

/// The directories of one build's artifacts ([`StateLock::artifact_dirs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDirs {
    /// `<state>/artifacts/<build>`.
    pub dir: PathBuf,
    /// `<dir>/staging`: must not exist; the dracut build creates it.
    pub staging: PathBuf,
    /// `<dir>/out`: the signed UKI is published here.
    pub out: PathBuf,
}
/// Upper bound for a ledger or intent file.
const MAX_STATE_FILE: u64 = 16 * 1024 * 1024;
/// Root's uid.
const ROOT_UID: u32 = 0;
/// `S_ISVTX`.
const STICKY: u32 = 0o1000;

/// Where state lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePaths {
    /// State directory (`/var/lib/ruki`).
    pub dir: PathBuf,
    /// Lock directory (`/run/ruki`).
    pub lock_dir: PathBuf,
}

impl StatePaths {
    /// The production locations.
    #[must_use]
    pub fn host() -> Self {
        Self {
            dir: PathBuf::from(STATE_DIR),
            lock_dir: PathBuf::from(LOCK_DIR),
        }
    }

    #[must_use]
    pub fn ledger(&self) -> PathBuf {
        self.dir.join(LEDGER_FILE)
    }

    /// The journal directory.
    #[must_use]
    pub fn journal(&self) -> PathBuf {
        self.dir.join(JOURNAL_DIR)
    }

    #[must_use]
    pub fn lock_file(&self) -> PathBuf {
        self.lock_dir.join(LOCK_FILE)
    }
}

/// The ownership policy. Production is root only; only this crate's tests choose another owner
/// (tests cannot create root-owned files).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Policy {
    owner: u32,
}

impl Policy {
    /// Root only.
    pub(crate) const PRODUCTION: Self = Self { owner: ROOT_UID };

    /// Another owner, for tests.
    #[cfg(test)]
    pub(crate) const fn test_owner(owner: u32) -> Self {
        Self { owner }
    }
}

/// A protocol step at which tests can simulate a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `ledger.new` written and synced, not yet renamed.
    LedgerWritten,
    /// Renamed, directory not yet synced.
    LedgerRenamed,
    /// Intent file written, journal directory not yet synced.
    IntentWritten,
    /// Intent file removed, journal directory not yet synced.
    IntentRemoved,
}

/// Errors of the state store. Every variant leaves Ruki's previous committed state intact.
#[derive(Debug)]
#[non_exhaustive]
pub enum StateError {
    /// A path is not safe (symbolic link, wrong owner or mode, unsafe ancestor, not a directory).
    Unsafe {
        path: PathBuf,
        /// Why.
        detail: String,
    },
    /// Another Ruki process holds the lock.
    LockBusy(PathBuf),
    /// The ledger or an intent is corrupt: treat everything as foreign, refuse writes.
    Corrupt {
        /// The file.
        path: PathBuf,
        corrupt: Corrupt,
    },
    /// The in-memory ledger is not based on the committed generation.
    StaleGeneration {
        /// Committed generation.
        committed: u64,
        /// The generation the caller started from.
        base: u64,
    },
    /// A value cannot be represented (programming error).
    Encode(String),
    /// An I/O operation failed.
    Io {
        /// What was attempted.
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// A simulated crash (tests only).
    Injected(Step),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsafe { path, detail } => {
                write!(f, "{} is not safe to use: {detail}", path.display())
            }
            Self::LockBusy(p) => write!(
                f,
                "another ruki command is running ({} is locked)",
                p.display()
            ),
            Self::Corrupt { path, corrupt } => {
                write!(f, "{} is damaged: {corrupt}", path.display())
            }
            Self::StaleGeneration { committed, base } => write!(
                f,
                "the state changed while the command was running (generation {committed}, expected {base})"
            ),
            Self::Encode(e) => write!(f, "the state could not be written: {e}"),
            Self::Io { op, path, source } => {
                write!(f, "could not {op} {}: {source}", path.display())
            }
            Self::Injected(s) => write!(f, "simulated crash at {s:?}"),
        }
    }
}

impl std::error::Error for StateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Corrupt { corrupt, .. } => Some(corrupt),
            _ => None,
        }
    }
}

impl StateError {
    /// A stable snake_case code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsafe { .. } => "state_unsafe",
            Self::LockBusy(_) => "lock_busy",
            Self::Corrupt { .. } => "state_corrupt",
            Self::StaleGeneration { .. } => "stale_generation",
            Self::Encode(_) => "state_encode_failed",
            Self::Io { .. } => "state_io_error",
            Self::Injected(_) => "injected_fault",
        }
    }
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> StateError + 'a {
    move |source| StateError::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

fn unsafe_path(path: &Path, detail: impl Into<String>) -> StateError {
    StateError::Unsafe {
        path: path.to_path_buf(),
        detail: detail.into(),
    }
}

/// Checks that `path` is a real directory owned by the policy owner with no group/other access,
/// and that every ancestor is safe.
pub(crate) fn check_dir(path: &Path, policy: Policy) -> Result<(), StateError> {
    let m = fs::symlink_metadata(path).map_err(io_err("examine", path))?;
    if !m.file_type().is_dir() {
        return Err(unsafe_path(path, "not a directory (or a symbolic link)"));
    }
    if m.uid() != policy.owner {
        return Err(unsafe_path(path, format!("owned by uid {}", m.uid())));
    }
    if m.mode() & 0o077 != 0 {
        return Err(unsafe_path(
            path,
            format!("mode {:o} allows group/other access", m.mode() & 0o7777),
        ));
    }
    check_ancestors(path, policy)
}

fn check_ancestors(path: &Path, policy: Policy) -> Result<(), StateError> {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            continue;
        }
        let m = fs::symlink_metadata(anc).map_err(io_err("examine", anc))?;
        if !m.file_type().is_dir() {
            return Err(unsafe_path(anc, "ancestor is not a real directory"));
        }
        let owner_ok = m.uid() == ROOT_UID || m.uid() == policy.owner;
        let sticky_root = m.uid() == ROOT_UID && m.mode() & STICKY != 0;
        if !owner_ok || (m.mode() & 0o022 != 0 && !sticky_root) {
            return Err(unsafe_path(
                anc,
                "ancestor is writable by others or not root-owned",
            ));
        }
    }
    Ok(())
}

/// Creates `path` (mode 0700) if absent, then checks it.
fn ensure_dir(path: &Path, policy: Policy) -> Result<(), StateError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            check_ancestors(path, policy)?;
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_err("create directory", path)(e)),
            }
        }
        Err(e) => return Err(io_err("examine", path)(e)),
    }
    check_dir(path, policy)
}

fn sync_dir(dir: &Path) -> Result<(), StateError> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(io_err("sync directory", dir))
}

/// Reads a regular state file owned by the policy owner, refusing symbolic links and large
/// files. `Ok(None)` if it does not exist.
fn read_state_file(path: &Path, policy: Policy) -> Result<Option<String>, StateError> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("examine", path)(e)),
    };
    if !before.file_type().is_file() {
        return Err(unsafe_path(path, "not a regular file (or a symbolic link)"));
    }
    if before.uid() != policy.owner || before.mode() & 0o077 != 0 {
        return Err(unsafe_path(path, "wrong owner or group/other access"));
    }
    if before.len() > MAX_STATE_FILE {
        return Err(unsafe_path(path, "larger than the state file limit"));
    }
    let mut f = File::open(path).map_err(io_err("open", path))?;
    let after = f.metadata().map_err(io_err("examine", path))?;
    if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err(unsafe_path(path, "replaced while being opened"));
    }
    let mut text = String::new();
    io::Read::take(&mut f, MAX_STATE_FILE)
        .read_to_string(&mut text)
        .map_err(io_err("read", path))?;
    Ok(Some(text))
}

/// Writes a new file exclusively (0600) and syncs it.
fn write_new(path: &Path, content: &str) -> Result<(), StateError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io_err("create", path))?;
    f.write_all(content.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(io_err("write", path))
}

/// The canonical file name of intent `seq`.
fn intent_file_name(seq: u64) -> String {
    format!("{seq:020}.intent")
}

/// The result of reading the ledger without the lock (read-only commands).
#[derive(Debug)]
pub enum LedgerLoad {
    /// No ledger: Ruki manages nothing here.
    Absent,
    /// A valid ledger.
    Present(Ledger),
    /// The ledger (or its directory) is unsafe, corrupt or unreadable.
    Failed(StateError),
}

/// Reads the ledger (no lock; commits are atomic renames, so the file is always a complete
/// committed version).
#[must_use]
pub(crate) fn load_ledger(paths: &StatePaths, policy: Policy) -> LedgerLoad {
    match fs::symlink_metadata(&paths.dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return LedgerLoad::Absent,
        Err(e) => return LedgerLoad::Failed(io_err("examine", &paths.dir)(e)),
        Ok(_) => {}
    }
    if let Err(e) = check_dir(&paths.dir, policy) {
        return LedgerLoad::Failed(e);
    }
    let path = paths.ledger();
    match read_state_file(&path, policy) {
        Ok(None) => LedgerLoad::Absent,
        Ok(Some(text)) => match codec::decode_ledger(&text) {
            Ok(l) => LedgerLoad::Present(l),
            Err(corrupt) => LedgerLoad::Failed(StateError::Corrupt { path, corrupt }),
        },
        Err(e) => LedgerLoad::Failed(e),
    }
}

/// A pending intent found in the journal.
#[derive(Debug)]
pub struct PendingIntent {
    /// Its file.
    pub path: PathBuf,
    /// Its sequence number and content, or why it cannot be read.
    pub content: Result<(u64, Intent), StateError>,
}

/// Lists pending intents in sequence order (no lock). A missing journal is empty.
///
/// # Errors
///
/// [`StateError`] if the journal directory is unsafe or cannot be listed.
pub(crate) fn pending_intents(
    paths: &StatePaths,
    policy: Policy,
) -> Result<Vec<PendingIntent>, StateError> {
    let dir = paths.journal();
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err("examine", &dir)(e)),
        Ok(_) => check_dir(&dir, policy)?,
    }
    let mut names: Vec<String> = fs::read_dir(&dir)
        .map_err(io_err("list", &dir))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<_>>()
        .map_err(io_err("list", &dir))?;
    names.sort();
    Ok(names
        .into_iter()
        .map(|name| {
            let path = dir.join(&name);
            let content = if name.ends_with(".intent") {
                match read_state_file(&path, policy) {
                    Ok(Some(text)) => match codec::decode_intent(&text) {
                        // The file name must be the canonical name of the sequence it records.
                        Ok((seq, intent)) if name == intent_file_name(seq) => Ok((seq, intent)),
                        Ok(_) => Err(unsafe_path(
                            &path,
                            "file name does not match the recorded sequence number",
                        )),
                        Err(corrupt) => Err(StateError::Corrupt {
                            path: path.clone(),
                            corrupt,
                        }),
                    },
                    Ok(None) => Err(io_err("read", &path)(io::ErrorKind::NotFound.into())),
                    Err(e) => Err(e),
                }
            } else {
                Err(unsafe_path(&path, "unexpected file in the journal"))
            };
            PendingIntent { path, content }
        })
        .collect())
}

/// [`pending_intents`] for the holder of the lock (reconciliation).
///
/// # Errors
///
/// As [`pending_intents`].
pub(crate) fn pending_intents_locked(lock: &StateLock) -> Result<Vec<PendingIntent>, StateError> {
    pending_intents(&lock.paths, lock.policy)
}

/// Whether the lock is currently held, observed without taking it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockStatus {
    /// No lock file (no Ruki process has run since boot).
    Absent,
    Free,
    /// Held by another process.
    Held,
    /// Could not be determined.
    Unknown(String),
}

/// Observes the lock with a shared, non-blocking probe on a read-only descriptor.
#[must_use]
pub(crate) fn lock_status(paths: &StatePaths) -> LockStatus {
    let path = paths.lock_file();
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return LockStatus::Absent,
        Err(e) => return LockStatus::Unknown(e.to_string()),
        Ok(m) if !m.file_type().is_file() => {
            return LockStatus::Unknown("not a regular file".into());
        }
        Ok(_) => {}
    }
    match File::open(&path) {
        Ok(f) => match f.try_lock_shared() {
            Ok(()) => LockStatus::Free,
            Err(TryLockError::WouldBlock) => LockStatus::Held,
            Err(TryLockError::Error(e)) => LockStatus::Unknown(e.to_string()),
        },
        Err(e) => LockStatus::Unknown(e.to_string()),
    }
}

/// The exclusive system lock. Every state mutation is a method of this type, so it cannot run
/// unlocked. Dropping it releases the lock.
#[derive(Debug)]
pub struct StateLock {
    _file: File,
    paths: StatePaths,
    policy: Policy,
    fault: fn(Step) -> bool,
}

fn no_fault(_: Step) -> bool {
    false
}

impl StateLock {
    /// Takes the exclusive lock (root-owned state only), waiting at most `timeout`. Creates
    /// `/run/ruki` (0700) and the lock file (0600) if needed. This is the entry point for every
    /// state-changing operation.
    ///
    /// # Errors
    ///
    /// [`StateError::LockBusy`] after the timeout, [`StateError::Unsafe`] or I/O errors.
    pub fn acquire(paths: &StatePaths, timeout: Duration) -> Result<Self, StateError> {
        Self::acquire_with(paths, Policy::PRODUCTION, timeout)
    }

    /// [`StateLock::acquire`] with an explicit ownership policy (tests).
    pub(crate) fn acquire_with(
        paths: &StatePaths,
        policy: Policy,
        timeout: Duration,
    ) -> Result<Self, StateError> {
        ensure_dir(&paths.lock_dir, policy)?;
        let path = paths.lock_file();
        if let Ok(m) = fs::symlink_metadata(&path)
            && !m.file_type().is_file()
        {
            return Err(unsafe_path(
                &path,
                "not a regular file (or a symbolic link)",
            ));
        }
        // The single non-exclusive open in this crate: the lock file is long-lived and is
        // never truncated or written.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(io_err("open", &path))?;
        let opened = file.metadata().map_err(io_err("examine", &path))?;
        let checked = fs::symlink_metadata(&path).map_err(io_err("examine", &path))?;
        if !checked.file_type().is_file()
            || (opened.dev(), opened.ino()) != (checked.dev(), checked.ino())
            || opened.uid() != policy.owner
        {
            return Err(unsafe_path(&path, "replaced, not regular, or wrong owner"));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::WouldBlock) => return Err(StateError::LockBusy(path)),
                Err(TryLockError::Error(e)) => return Err(io_err("lock", &path)(e)),
            }
        }
        Ok(Self {
            _file: file,
            paths: paths.clone(),
            policy,
            fault: no_fault,
        })
    }

    /// Installs a crash simulator (tests).
    #[cfg(test)]
    pub(crate) fn with_fault(mut self, fault: fn(Step) -> bool) -> Self {
        self.fault = fault;
        self
    }

    fn step(&self, s: Step) -> Result<(), StateError> {
        if (self.fault)(s) {
            Err(StateError::Injected(s))
        } else {
            Ok(())
        }
    }

    /// A root-only scratch directory on the runtime filesystem (`/run/ruki/scratch`, 0700),
    /// created if absent. Used as the parent of `verify-signature` work directories during
    /// installation, so the verified snapshots live in memory and vanish at reboot.
    ///
    /// # Errors
    ///
    /// Unsafe paths or I/O.
    pub fn scratch_dir(&self) -> Result<PathBuf, StateError> {
        let dir = self.paths.lock_dir.join(SCRATCH_DIR);
        ensure_dir(&dir, self.policy)?;
        Ok(dir)
    }

    /// A private directory (0700, created if absent) below the state directory,
    /// `/var/lib/ruki/<name>` (LUKS2 header backups). `name` must be one plain
    /// component.
    ///
    /// # Errors
    ///
    /// Unsafe name or path, or I/O.
    pub fn private_dir(&self, name: &str) -> Result<PathBuf, StateError> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(unsafe_path(Path::new(name), "not a plain directory name"));
        }
        ensure_dir(&self.paths.dir, self.policy)?;
        let dir = self.paths.dir.join(name);
        ensure_dir(&dir, self.policy)?;
        Ok(dir)
    }

    /// Removes one file that a command wrote into [`Self::scratch_dir`] (captured
    /// LUKS2 metadata must not linger). Only a regular file whose parent is exactly the scratch
    /// directory is removed; anything else is refused. A missing file is not an error.
    ///
    /// # Errors
    ///
    /// The path is outside the scratch directory, not a regular file, or cannot be removed.
    pub fn remove_scratch_file(&self, path: &Path) -> Result<(), StateError> {
        let dir = self.paths.lock_dir.join(SCRATCH_DIR);
        if path.parent() != Some(dir.as_path()) {
            return Err(unsafe_path(path, "not a file of the scratch directory"));
        }
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err("examine", path)(e)),
            Ok(m) if !m.file_type().is_file() => Err(unsafe_path(path, "not a regular file")),
            Ok(_) => fs::remove_file(path).map_err(io_err("remove", path)),
        }
    }

    /// The artifact directory of one build, `<state>/artifacts/<build>/`, and inside it the
    /// output directory `out/` (both 0700, created if absent; `ruki update`). The
    /// staging directory `<build>/staging` is **not** created here: the build creates it and
    /// requires that it does not exist. Never shared between builds; removed only when the build
    /// is retired ([`Self::remove_artifacts`]); until then it is kept as evidence.
    ///
    /// # Errors
    ///
    /// Unsafe paths or I/O.
    pub fn artifact_dirs(&self, build: &rukibldr::BuildId) -> Result<ArtifactDirs, StateError> {
        let root = self.paths.dir.join(ARTIFACTS_DIR);
        ensure_dir(&self.paths.dir, self.policy)?;
        ensure_dir(&root, self.policy)?;
        let dir = root.join(build.to_string());
        ensure_dir(&dir, self.policy)?;
        let out = dir.join("out");
        ensure_dir(&out, self.policy)?;
        Ok(ArtifactDirs {
            staging: dir.join("staging"),
            out,
            dir,
        })
    }

    /// Removes the artifact directory of a retired build, `<state>/artifacts/<build>/`
    /// (retirement). It must be a real, private directory owned by the policy owner
    /// under a safe artifacts directory; a symbolic link is never followed (the removal of the
    /// tree does not follow links inside it either). Returns whether a directory was removed.
    ///
    /// # Errors
    ///
    /// Unsafe paths or I/O.
    pub fn remove_artifacts(&self, build: &rukibldr::BuildId) -> Result<bool, StateError> {
        let root = self.paths.dir.join(ARTIFACTS_DIR);
        let dir = root.join(build.to_string());
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io_err("examine", &dir)(e)),
            Ok(_) => {}
        }
        check_dir(&root, self.policy)?;
        check_dir(&dir, self.policy)?;
        fs::remove_dir_all(&dir).map_err(io_err("remove", &dir))?;
        sync_dir(&root)?;
        Ok(true)
    }

    /// Opens the state for modification: creates the state and journal directories (0700) if
    /// needed, removes a stale `ledger.new`, and returns the committed ledger (an empty
    /// generation-0 ledger if none exists).
    ///
    /// # Errors
    ///
    /// [`StateError::Corrupt`] (callers must then refuse automatic writes), unsafe paths, I/O.
    pub fn open_ledger(&self) -> Result<Ledger, StateError> {
        ensure_dir(&self.paths.dir, self.policy)?;
        ensure_dir(&self.paths.journal(), self.policy)?;
        let stale = self.paths.dir.join(LEDGER_NEW);
        match fs::symlink_metadata(&stale) {
            Ok(m) if m.file_type().is_file() && m.uid() == self.policy.owner => {
                fs::remove_file(&stale).map_err(io_err("remove", &stale))?;
                sync_dir(&self.paths.dir)?;
            }
            Ok(_) => {
                return Err(unsafe_path(
                    &stale,
                    "unexpected object with the temporary ledger name",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err("examine", &stale)(e)),
        }
        match load_ledger(&self.paths, self.policy) {
            LedgerLoad::Absent => Ok(Ledger::new()),
            LedgerLoad::Present(l) => Ok(l),
            LedgerLoad::Failed(e) => Err(e),
        }
    }

    /// Commits `ledger`, which must have been derived from the committed generation `base`.
    /// On success `ledger.generation` is `base + 1`.
    ///
    /// # Errors
    ///
    /// [`StateError::StaleGeneration`] if another commit happened since `base` was read; I/O and
    /// encoding errors. On any error the previously committed ledger remains in place.
    pub fn commit(&self, base: u64, ledger: &mut Ledger) -> Result<(), StateError> {
        let committed = match load_ledger(&self.paths, self.policy) {
            LedgerLoad::Absent => 0,
            LedgerLoad::Present(l) => l.generation,
            LedgerLoad::Failed(e) => return Err(e),
        };
        if committed != base || ledger.generation != base {
            return Err(StateError::StaleGeneration { committed, base });
        }
        let next = base
            .checked_add(1)
            .ok_or(StateError::Encode("generation overflow".into()))?;
        let mut candidate = ledger.clone();
        candidate.generation = next;
        let text = codec::encode_ledger(&candidate).map_err(StateError::Encode)?;
        let tmp = self.paths.dir.join(LEDGER_NEW);
        let target = self.paths.ledger();
        write_new(&tmp, &text)?;
        self.step(Step::LedgerWritten)?;
        fs::rename(&tmp, &target).map_err(io_err("rename", &tmp))?;
        self.step(Step::LedgerRenamed)?;
        sync_dir(&self.paths.dir)?;
        ledger.generation = next;
        Ok(())
    }

    /// Makes `intent` durable before its action and returns its sequence number.
    ///
    /// # Errors
    ///
    /// I/O, unsafe paths or encoding errors; then the action must not be performed.
    pub fn record_intent(&self, intent: &Intent) -> Result<u64, StateError> {
        let dir = self.paths.journal();
        ensure_dir(&dir, self.policy)?;
        let mut last = 0u64;
        for p in pending_intents(&self.paths, self.policy)? {
            match p.content {
                Ok((seq, _)) => last = last.max(seq),
                Err(e) => return Err(e),
            }
        }
        let seq = last
            .checked_add(1)
            .ok_or(StateError::Encode("sequence overflow".into()))?;
        let text = codec::encode_intent(seq, intent).map_err(StateError::Encode)?;
        let path = dir.join(intent_file_name(seq));
        write_new(&path, &text)?;
        self.step(Step::IntentWritten)?;
        sync_dir(&dir)?;
        Ok(seq)
    }

    /// Removes the completed intent `seq` (only after the ledger commit that records its
    /// result).
    ///
    /// # Errors
    ///
    /// I/O errors; the intent then stays pending and is reconciled again later.
    pub fn complete_intent(&self, seq: u64) -> Result<(), StateError> {
        let dir = self.paths.journal();
        let path = dir.join(intent_file_name(seq));
        // Must still be a readable intent with this sequence number.
        match read_state_file(&path, self.policy)? {
            Some(text) => match codec::decode_intent(&text) {
                Ok((s, _)) if s == seq => {}
                Ok(_) => {
                    return Err(unsafe_path(
                        &path,
                        "sequence number does not match the file name",
                    ));
                }
                Err(corrupt) => return Err(StateError::Corrupt { path, corrupt }),
            },
            None => return Err(io_err("remove", &path)(io::ErrorKind::NotFound.into())),
        }
        fs::remove_file(&path).map_err(io_err("remove", &path))?;
        self.step(Step::IntentRemoved)?;
        sync_dir(&dir)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/state_store.rs"]
mod tests;
