//! Discovery of installed kernels.
//!
//! A kernel release `KVER` is installed when `/usr/lib/modules/<KVER>/` exists. Fedora's
//! `kernel-core` package places the image at `/usr/lib/modules/<KVER>/vmlinuz`; that file is a
//! UKI build input ([`crate::build::kernel_image_path`]). Read-only: directory listing and
//! `symlink_metadata` only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::ids::KernelRelease;

/// The default modules root.
pub const MODULES_ROOT: &str = "/usr/lib/modules";

/// State of a release's kernel image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageState {
    /// `vmlinuz` is a regular file.
    Present,
    /// No `vmlinuz` (for example a modules-only directory left by a removed kernel or by
    /// out-of-tree modules).
    Missing,
    /// `vmlinuz` exists but is not a regular file (directory, symbolic link, …).
    NotRegular,
    /// The state could not be determined.
    Unknown(String),
}

/// One entry of the modules root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveredKernel {
    /// A directory named by a valid kernel release.
    Release {
        release: KernelRelease,
        /// The image path (`<root>/<KVER>/vmlinuz`).
        image: PathBuf,
        image_state: ImageState,
    },
    /// An entry that is not a valid kernel release name or not a directory; reported, never
    /// used as a build input.
    Ignored {
        /// The entry name (lossy UTF-8).
        name: String,
        /// Why.
        reason: &'static str,
    },
}

/// Lists the kernels under `modules_root`, sorted by name.
///
/// # Errors
///
/// The I/O error of listing `modules_root` itself (for example `NotFound`). Errors on
/// individual entries are reported per entry.
pub fn discover(modules_root: &Path) -> io::Result<Vec<DiscoveredKernel>> {
    let mut names: Vec<_> = fs::read_dir(modules_root)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<_>>()?;
    names.sort();
    Ok(names
        .into_iter()
        .map(|name| {
            let dir = modules_root.join(&name);
            let lossy = name.to_string_lossy().into_owned();
            let Some(release) = name.to_str().and_then(|s| s.parse::<KernelRelease>().ok()) else {
                return DiscoveredKernel::Ignored {
                    name: lossy,
                    reason: "not a valid kernel release name",
                };
            };
            match fs::symlink_metadata(&dir) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    return DiscoveredKernel::Ignored {
                        name: lossy,
                        reason: "not a directory",
                    };
                }
                Err(_) => {
                    return DiscoveredKernel::Ignored {
                        name: lossy,
                        reason: "cannot be examined",
                    };
                }
            }
            let image = dir.join("vmlinuz");
            let image_state = match fs::symlink_metadata(&image) {
                Ok(m) if m.is_file() => ImageState::Present,
                Ok(_) => ImageState::NotRegular,
                Err(e) if e.kind() == io::ErrorKind::NotFound => ImageState::Missing,
                Err(e) => ImageState::Unknown(e.to_string()),
            };
            DiscoveredKernel::Release {
                release,
                image,
                image_state,
            }
        })
        .collect())
}
