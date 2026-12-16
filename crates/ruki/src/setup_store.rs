//! File creation for `ruki key init` and `ruki key rotate`. Everything is created new, except
//! [`replace_config`], which atomically replaces `/etc/ruki/ruki.conf`. The key itself is written
//! by `openssl` into the private directory made here.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

fn sync_dir(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync {}: {e}", dir.display()))
}

fn parent(path: &Path) -> Result<&Path, String> {
    path.parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))
}

/// Ensures the configuration directory exists (created 0755 if absent; the configuration is
/// not secret) and is a directory owned by `owner` that group and others cannot write.
pub(crate) fn ensure_config_dir(dir: &Path, owner: u32) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match DirBuilder::new().mode(0o755).create(dir) {
                Ok(()) => sync_dir(parent(dir)?)?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("create {}: {e}", dir.display())),
            }
        }
        Err(e) => return Err(format!("{}: {e}", dir.display())),
        Ok(_) => {}
    }
    let m = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !m.file_type().is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be a directory owned by uid {owner}, not writable by group or others",
            dir.display()
        ));
    }
    Ok(())
}

/// Creates a new private directory (0700). Fails if anything exists at `path`.
pub(crate) fn create_private_dir(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    sync_dir(parent(path)?)
}

/// Creates a new file with `mode` and `bytes`, synced with its directory. Fails if anything
/// exists at `path` (never replaces).
pub(crate) fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        // create_new is O_CREAT|O_EXCL: it also fails on a symbolic link, dangling or not.
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    sync_dir(parent(path)?)
}

/// Publishes the finished key directory: renames `from` to `to`, which must not exist, then
/// syncs the parent. `from` and `to` must share the parent directory.
pub(crate) fn publish_dir(from: &Path, to: &Path) -> Result<(), String> {
    let dir = parent(to)?;
    if parent(from)? != dir {
        return Err("the key directory must be published within one directory".into());
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(format!(
            "{} was created by another program and was not replaced",
            to.display()
        ));
    }
    fs::rename(from, to).map_err(|e| format!("rename to {}: {e}", to.display()))?;
    sync_dir(dir)
}

/// Replaces the configuration atomically (`ruki key rotate`): renames the complete new
/// file `from` (written with [`write_new`] in the same directory) over `to`, then syncs the
/// directory. A reader sees either the old or the new configuration, never a mixture.
pub(crate) fn replace_config(from: &Path, to: &Path) -> Result<(), String> {
    let dir = parent(to)?;
    if parent(from)? != dir {
        return Err("the new configuration must be in the configuration directory".into());
    }
    let m = fs::symlink_metadata(to).map_err(|e| format!("{}: {e}", to.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{} is not a regular file", to.display()));
    }
    fs::rename(from, to).map_err(|e| format!("rename to {}: {e}", to.display()))?;
    sync_dir(dir)
}
