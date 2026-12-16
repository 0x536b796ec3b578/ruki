//! Read-only view of the host's `/sys`, `/proc` and `/dev` used to resolve boot targets.
//!
//! [`SystemRoot`] maps absolute paths below a configurable root directory. The host uses `/`.
//! Tests use a fixture directory containing regular files and symlinks only, so no device
//! nodes and no privileges are needed. Only reads (`read_to_string`, `read_link`,
//! `symlink_metadata`, `read_dir`) are performed.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::guid::Guid;
use crate::observation::{AccessError, Observation, classify_io};

/// A root directory under which system paths are resolved.
#[derive(Debug, Clone)]
pub struct SystemRoot {
    root: PathBuf,
}

impl SystemRoot {
    /// The running system (`/`).
    #[must_use]
    pub fn host() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// A fixture tree rooted at `root`.
    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Maps an absolute system path to the path under this root.
    #[must_use]
    pub fn path(&self, absolute: &Path) -> PathBuf {
        let relative: PathBuf = absolute
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .collect();
        self.root.join(relative)
    }

    pub(crate) fn read_to_string(&self, absolute: &str) -> io::Result<String> {
        fs::read_to_string(self.path(Path::new(absolute)))
    }

    pub(crate) fn read_link(&self, absolute: &str) -> io::Result<PathBuf> {
        fs::read_link(self.path(Path::new(absolute)))
    }

    pub(crate) fn exists(&self, absolute: &str) -> io::Result<bool> {
        match fs::symlink_metadata(self.path(Path::new(absolute))) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads and parses `/proc/self/mountinfo`.
    ///
    /// # Errors
    ///
    /// Returns the I/O error if the file cannot be read.
    pub fn mounts(&self) -> io::Result<Vec<MountEntry>> {
        Ok(parse_mountinfo(
            &self.read_to_string("/proc/self/mountinfo")?,
        ))
    }

    /// A property of block device `major:minor` from the udev database
    /// (`/run/udev/data/b<major>:<minor>`, lines `E:<key>=<value>`). The file is world-readable
    /// on Fedora 44/45).
    ///
    /// Returns [`Observation::Missing`] only if the device's database file exists and has no
    /// such property. A missing database file is [`Observation::Unknown`]: udev recorded
    /// nothing, which does not prove the property is absent. [`Observation::Invalid`] for a
    /// malformed `device_number`.
    #[must_use]
    pub fn udev_property(&self, device_number: &str, key: &str) -> Observation<String> {
        let valid = device_number.split_once(':').is_some_and(|(maj, min)| {
            !maj.is_empty()
                && !min.is_empty()
                && maj.bytes().all(|b| b.is_ascii_digit())
                && min.bytes().all(|b| b.is_ascii_digit())
        });
        if !valid {
            return Observation::Invalid(format!("invalid device number {device_number:?}"));
        }
        let path = format!("/run/udev/data/b{device_number}");
        let text = match self.read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Observation::Unknown(format!("{path}: no udev database entry"));
            }
            Err(e) => return classify_io(&e, &path),
        };
        let prefix = format!("E:{key}=");
        text.lines()
            .find_map(|l| l.strip_prefix(prefix.as_str()))
            .map_or(Observation::Missing, |v| {
                Observation::Present(v.trim().to_owned())
            })
    }

    /// The GPT partition type GUID of block device `major:minor` (udev `ID_PART_ENTRY_TYPE`).
    #[must_use]
    pub fn partition_type(&self, device_number: &str) -> Observation<Guid> {
        self.udev_property(device_number, "ID_PART_ENTRY_TYPE")
            .and_then(|v| match v.parse::<Guid>() {
                Ok(g) => Observation::Present(g),
                Err(e) => Observation::Invalid(e.to_string()),
            })
    }

    /// The GPT partition GUID (PARTUUID) of block device `major:minor` (udev
    /// `ID_PART_ENTRY_UUID`).
    #[must_use]
    pub fn partition_uuid(&self, device_number: &str) -> Observation<Guid> {
        self.udev_property(device_number, "ID_PART_ENTRY_UUID")
            .and_then(|v| match v.parse::<Guid>() {
                Ok(g) => Observation::Present(g),
                Err(e) => Observation::Invalid(e.to_string()),
            })
    }

    /// Determines whether the file at `relative_components` below `mount_point` exists.
    ///
    /// The lookup is case-insensitive per component (FAT file systems are case-insensitive),
    /// trying an exact match first. **[`FileStatus::Missing`] is returned only if the
    /// containing directory was successfully listed and no matching entry exists.**
    /// Permission errors yield [`FileStatus::Inaccessible`].
    #[must_use]
    pub fn file_status(&self, mount_point: &Path, relative_components: &[String]) -> FileStatus {
        let mut current = self.path(mount_point);
        for component in relative_components {
            if component.is_empty()
                || component == "."
                || component == ".."
                || component.contains('/')
            {
                return FileStatus::Unsupported(format!(
                    "unsupported path component {component:?}"
                ));
            }
            let candidate = current.join(component);
            match fs::symlink_metadata(&candidate) {
                Ok(_) => {
                    current = candidate;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return FileStatus::from_lookup_error(&e, &candidate),
            }
            // Exact name not found: list the parent to check case-insensitively.
            let entries = match fs::read_dir(&current) {
                Ok(e) => e,
                Err(e) => return FileStatus::from_lookup_error(&e, &current),
            };
            let mut found = None;
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        if entry
                            .file_name()
                            .to_string_lossy()
                            .eq_ignore_ascii_case(component)
                        {
                            found = Some(entry.path());
                            break;
                        }
                    }
                    Err(e) => return FileStatus::from_lookup_error(&e, &current),
                }
            }
            match found {
                Some(p) => current = p,
                None => return FileStatus::Missing,
            }
        }
        FileStatus::Present
    }
}

/// Existence of a file referenced by a boot entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileStatus {
    /// The file exists.
    Present,
    /// The containing directory was listed and has no such entry.
    Missing,
    /// The file or a parent directory could not be accessed (e.g. a root-only ESP).
    Inaccessible(AccessError),
    /// The state could not be determined (partition not mounted, I/O error, …).
    Unknown(String),
    /// The path cannot be checked by this implementation.
    Unsupported(String),
}

impl FileStatus {
    fn from_lookup_error(err: &io::Error, path: &Path) -> Self {
        let ctx = path.display().to_string();
        match classify_io::<()>(err, &ctx) {
            Observation::Inaccessible(a) => Self::Inaccessible(a),
            // NotFound on an *already-resolved* parent or entry is a race; never report
            // Missing from here.
            _ => Self::Unknown(format!("{ctx}: {err}")),
        }
    }
}

/// One line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// `major:minor` of the mounted device.
    pub device: String,
    /// Root of the mount within the file system (usually `/`).
    pub root: PathBuf,
    pub mount_point: PathBuf,
    /// Per-mount options (contains `ro` or `rw`).
    pub options: String,
    /// File system type.
    pub fs_type: String,
    /// Mount source (device path or other).
    pub source: String,
}

impl MountEntry {
    /// `true` if the per-mount options contain `ro`.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.options.split(',').any(|o| o == "ro")
    }
}

/// Parses `/proc/self/mountinfo` (see `proc(5)`), skipping malformed lines.
#[must_use]
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines().filter_map(parse_mountinfo_line).collect()
}

fn parse_mountinfo_line(line: &str) -> Option<MountEntry> {
    let (left, right) = line.split_once(" - ")?;
    let mut l = left.split(' ');
    let _mount_id = l.next()?;
    let _parent_id = l.next()?;
    let device = l.next()?.to_owned();
    let root = PathBuf::from(unescape_octal(l.next()?));
    let mount_point = PathBuf::from(unescape_octal(l.next()?));
    let options = l.next()?.to_owned();
    let mut r = right.split(' ');
    let fs_type = r.next()?.to_owned();
    let source = unescape_octal(r.next()?);
    Some(MountEntry {
        device,
        root,
        mount_point,
        options,
        fs_type,
        source,
    })
}

/// Decodes the `\NNN` octal escapes used by the kernel in mountinfo fields.
fn unescape_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            let digits = bytes.get(i.saturating_add(1)..i.saturating_add(4));
            if let Some(d) = digits.filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c))) {
                let text = std::str::from_utf8(d).unwrap_or("0");
                if let Ok(v) = u8::from_str_radix(text, 8) {
                    out.push(v);
                    i = i.saturating_add(4);
                    continue;
                }
            }
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 252:3 /root / rw,relatime shared:1 - btrfs /dev/mapper/luks-x rw,seclabel
60 22 252:2 / /boot rw,relatime shared:30 - ext4 /dev/vda2 rw,seclabel
61 60 252:1 / /boot/efi rw,relatime shared:31 - vfat /dev/vda1 rw,fmask=0077,dmask=0077
25 21 0:24 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime shared:4 - efivarfs efivarfs rw
70 22 8:1 / /mnt/with\\040space ro,relatime - vfat /dev/sdb1 ro
";

    #[test]
    fn parses_mountinfo_including_escapes() {
        let m = parse_mountinfo(MOUNTINFO);
        assert_eq!(m.len(), 5);
        assert_eq!(m[2].device, "252:1");
        assert_eq!(m[2].mount_point, PathBuf::from("/boot/efi"));
        assert_eq!(m[2].fs_type, "vfat");
        assert_eq!(m[0].root, PathBuf::from("/root"));
        assert_eq!(m[4].mount_point, PathBuf::from("/mnt/with space"));
        assert!(m[4].is_read_only());
        assert!(!m[3].is_read_only());
    }

    #[test]
    fn malformed_lines_are_skipped() {
        assert!(parse_mountinfo("garbage line\n1 2 3").is_empty());
    }

    #[test]
    fn root_mapping_strips_absolute_prefix() {
        let s = SystemRoot::with_root("/tmp/fixture");
        assert_eq!(
            s.path(Path::new("/sys/class/block")),
            PathBuf::from("/tmp/fixture/sys/class/block")
        );
        assert_eq!(
            s.path(Path::new("/../etc")),
            PathBuf::from("/tmp/fixture/etc")
        );
    }
}
