//! Read-only discovery of the system facts Ruki's lifecycle depends on.
//!
//! Everything here reads files, sysfs/udev data and EFI variables through the injectable
//! [`Environment`]. Nothing is written, nothing is executed, and no privilege is required: what
//! cannot be read is reported as `inaccessible`, never as absent. Discovery reports facts and
//! anomalies; it makes no policy decision.

use std::io;
use std::path::Path;

use rukibldr::Sha256Digest;
use rukibldr::kernel::{self, DiscoveredKernel, ImageState};
use rukibootmgr::Observation;
use rukibootmgr::devpath::PartitionSignature;
use rukibootmgr::guid::{ESP_PARTITION_TYPE, Guid};
use rukibootmgr::siglist::{SignatureEntry, SignatureType};
use rukibootmgr::system::{FileStatus, MountEntry, SystemRoot};
use rukibootmgr::trust::TrustState;

use crate::Environment;
use crate::json::Json;
use crate::model::{Inspection, Severity};
use crate::output::{self, Fields, Level, Line, sentence};
use crate::state::{LedgerLoad, StatePaths, StateView};

/// Kernel-install plugin of uki-direct (must not run alongside Ruki).
pub(crate) const UKI_DIRECT_PLUGIN: &str = "99-uki-uefi-setup.install";
/// Ruki's kernel-install plugin.
pub(crate) const RUKI_PLUGIN: &str = "96-ruki.install";
/// Where ukify can be found.
const UKIFY_DIRS: [&str; 4] = [
    "/usr/lib/systemd",
    "/usr/bin",
    "/usr/local/bin",
    "/usr/sbin",
];
/// Maximum size of a configuration file read by discovery.
const MAX_CONFIG: u64 = 64 * 1024;

/// One discovery finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) severity: Severity,
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

/// A kernel-install plugin as seen in the two plugin directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plugin {
    pub(crate) name: String,
    /// `/etc/kernel/install.d/<name>` is a link to `/dev/null`.
    pub(crate) masked: bool,
    /// Present in `/etc` (overriding `/usr/lib`).
    pub(crate) local: bool,
}

/// An ESP candidate: a mounted partition whose GPT type is the ESP type, or a partition
/// referenced by a boot entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Esp {
    pub(crate) partuuid: Option<Guid>,
    pub(crate) type_is_esp: Observation<bool>,
    pub(crate) mount: Option<MountEntry>,
    pub(crate) referenced_by: Vec<String>,
    /// A referencing entry's loader is `\EFI\fedora\shimx64.efi` (Fedora's GRUB path, the recovery tier).
    pub(crate) holds_fedora_shim_entry: bool,
    pub(crate) fedora_shim_file: Option<FileStatus>,
}

/// Summary of one signature list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListSummary {
    pub(crate) counts: Vec<(&'static str, usize)>,
    pub(crate) x509_sha256: Vec<String>,
}

/// A crypttab line, without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrypttabEntry {
    pub(crate) name: String,
    pub(crate) device_kind: &'static str,
    pub(crate) key: &'static str,
    pub(crate) options: Vec<String>,
}

/// Everything discovery found.
#[derive(Debug)]
pub(crate) struct Discovery {
    pub(crate) os_release: Observation<(String, String)>,
    pub(crate) running_kernel: Observation<String>,
    pub(crate) kernels: Result<Vec<DiscoveredKernel>, String>,
    pub(crate) layout_etc: Observation<Option<String>>,
    pub(crate) layout_usr: Observation<Option<String>>,
    pub(crate) entry_token_file: Observation<bool>,
    pub(crate) machine_id: Observation<bool>,
    pub(crate) plugins: Result<Vec<Plugin>, String>,
    pub(crate) cmdline: Observation<(usize, String, bool)>,
    pub(crate) ukify: Option<String>,
    pub(crate) kernel_uki_virt: Vec<String>,
    pub(crate) tools: Vec<(&'static str, Observation<bool>)>,
    pub(crate) esps: Vec<Esp>,
    pub(crate) boot_mount: Option<(MountEntry, Observation<bool>)>,
    pub(crate) secure_boot: Option<bool>,
    pub(crate) trust: Option<TrustSummary>,
    pub(crate) crypttab: Observation<Vec<CrypttabEntry>>,
    pub(crate) selinux: &'static str,
    pub(crate) state: StateView,
    pub(crate) findings: Vec<Finding>,
}

/// Summarised trust state.
#[derive(Debug)]
pub(crate) struct TrustSummary {
    pub(crate) db: Observation<ListSummary>,
    pub(crate) dbx: Observation<ListSummary>,
    pub(crate) mok_list: Observation<ListSummary>,
    pub(crate) mok_list_x: Observation<ListSummary>,
    pub(crate) mok_list_trusted: Observation<Vec<u8>>,
    pub(crate) sbat_level: Observation<String>,
    pub(crate) shim_validation_disabled: Observation<bool>,
}

fn io_obs<T>(e: &io::Error, what: &str) -> Observation<T> {
    match e.kind() {
        io::ErrorKind::NotFound => Observation::Missing,
        io::ErrorKind::PermissionDenied => {
            Observation::Inaccessible(rukibootmgr::AccessError::from_io(e, what))
        }
        _ => Observation::Unknown(format!("{what}: {e}")),
    }
}

fn read_config(sys: &SystemRoot, abs: &str) -> Observation<String> {
    let path = sys.path(Path::new(abs));
    match std::fs::metadata(&path) {
        Ok(m) if !m.is_file() => return Observation::Invalid(format!("{abs}: not a regular file")),
        Ok(m) if m.len() > MAX_CONFIG => return Observation::Invalid(format!("{abs}: too large")),
        Ok(_) => {}
        Err(e) => return io_obs(&e, abs),
    }
    match std::fs::read_to_string(&path) {
        Ok(t) => Observation::Present(t),
        Err(e) => io_obs(&e, abs),
    }
}

fn exists(sys: &SystemRoot, abs: &str) -> Observation<bool> {
    match std::fs::symlink_metadata(sys.path(Path::new(abs))) {
        Ok(_) => Observation::Present(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Observation::Present(false),
        Err(e) => io_obs(&e, abs),
    }
}

/// The value of the last `layout=` line of an `install.conf`.
fn layout_of(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("layout="))
        .next_back()
        .map(|v| v.trim().to_owned())
}

fn summarize(entries: &[SignatureEntry]) -> ListSummary {
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    let mut x509_sha256 = Vec::new();
    for e in entries {
        let name = e.kind.name();
        match counts.iter_mut().find(|(n, _)| *n == name) {
            Some((_, c)) => *c = c.saturating_add(1),
            None => counts.push((name, 1)),
        }
        if e.kind == SignatureType::X509 {
            x509_sha256.push(Sha256Digest::of_bytes(&e.data).to_string());
        }
    }
    ListSummary {
        counts,
        x509_sha256,
    }
}

/// Whether uki-direct's kernel-install plugin is installed and not masked. Both
/// would write `BootNext` and `BootOrder` for every kernel; Ruki refuses to run alongside it.
///
/// # Errors
///
/// The plugin directories could not be listed.
pub(crate) fn uki_direct_active(sys: &SystemRoot) -> Result<bool, String> {
    Ok(plugins(sys)?
        .iter()
        .any(|p| p.name == UKI_DIRECT_PLUGIN && !p.masked))
}

/// Whether Ruki's own kernel-install plugin is installed and not masked.
///
/// # Errors
///
/// The plugin directories could not be listed.
pub(crate) fn ruki_plugin_active(sys: &SystemRoot) -> Result<bool, String> {
    Ok(plugins(sys)?
        .iter()
        .any(|p| p.name == RUKI_PLUGIN && !p.masked))
}

fn plugins(sys: &SystemRoot) -> Result<Vec<Plugin>, String> {
    let list = |abs: &str| -> Result<Vec<(String, bool)>, String> {
        let dir = sys.path(Path::new(abs));
        match std::fs::read_dir(&dir) {
            Ok(rd) => rd
                .map(|e| {
                    let e = e.map_err(|e| format!("{abs}: {e}"))?;
                    let masked =
                        std::fs::read_link(e.path()).is_ok_and(|t| t == Path::new("/dev/null"));
                    Ok((e.file_name().to_string_lossy().into_owned(), masked))
                })
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("{abs}: {e}")),
        }
    };
    let usr = list("/usr/lib/kernel/install.d")?;
    let etc = list("/etc/kernel/install.d")?;
    let mut out: Vec<Plugin> = usr
        .into_iter()
        .map(|(name, _)| Plugin {
            name,
            masked: false,
            local: false,
        })
        .collect();
    for (name, masked) in etc {
        match out.iter_mut().find(|p| p.name == name) {
            Some(p) => {
                p.masked = masked;
                p.local = true;
            }
            None => out.push(Plugin {
                name,
                masked,
                local: true,
            }),
        }
    }
    out.retain(|p| p.name.ends_with(".install"));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub(crate) fn crypttab(sys: &SystemRoot) -> Observation<Vec<CrypttabEntry>> {
    read_config(sys, "/etc/crypttab").map(|text| {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let device = f.get(1).copied().unwrap_or_default();
                let device_kind = if device.starts_with("UUID=") {
                    "uuid"
                } else if device.starts_with("PARTUUID=") {
                    "partuuid"
                } else if device.starts_with("LABEL=") {
                    "label"
                } else if device.starts_with('/') {
                    "path"
                } else {
                    "other"
                };
                let key = match f.get(2).copied() {
                    None | Some("none" | "-") => "none",
                    Some(_) => "key_file_configured",
                };
                // Option keywords only: values (for example key paths) are never reported.
                let options = f
                    .get(3)
                    .map(|o| {
                        o.split(',')
                            .map(|kv| kv.split_once('=').map_or(kv, |(k, _)| k).to_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                CrypttabEntry {
                    name: f.first().copied().unwrap_or_default().to_owned(),
                    device_kind,
                    key,
                    options,
                }
            })
            .collect()
    })
}

pub(crate) fn esps(sys: &SystemRoot, inspection: &Inspection, mounts: &[MountEntry]) -> Vec<Esp> {
    let mut out: Vec<Esp> = Vec::new();
    // Mounted block devices whose GPT type is the ESP type. Identity is the device number
    // (`major:minor`): bind mounts and repeated mounts of one partition are one candidate. A
    // vfat mount whose type cannot be determined (for example an unreadable udev database) is
    // kept with that observation, never silently dropped (unknown is not absent).
    for m in mounts {
        if !m.device.contains(':') || m.device.starts_with("0:") {
            continue;
        }
        if out
            .iter()
            .any(|e| e.mount.as_ref().is_some_and(|x| x.device == m.device))
        {
            continue;
        }
        let type_is_esp = match sys.partition_type(&m.device) {
            Observation::Present(g) if g == ESP_PARTITION_TYPE => Observation::Present(true),
            Observation::Present(_) | Observation::Missing => continue,
            other if m.fs_type == "vfat" => other.map(|_| false),
            _ => continue,
        };
        out.push(Esp {
            partuuid: sys.partition_uuid(&m.device).present().copied(),
            type_is_esp,
            mount: Some(m.clone()),
            referenced_by: Vec::new(),
            holds_fedora_shim_entry: false,
            fedora_shim_file: None,
        });
    }
    for e in &inspection.entries {
        let Some(r) = e.resolution.as_ref() else {
            continue;
        };
        let Some(p) = r.partition.as_ref() else {
            continue;
        };
        let PartitionSignature::Gpt(sig) = p.signature else {
            continue;
        };
        let fedora_shim = r.file.as_ref().is_some_and(|f| {
            f.efi_path
                .eq_ignore_ascii_case("\\EFI\\fedora\\shimx64.efi")
        });
        let idx = format!("Boot{}", e.index());
        let dev = p
            .partition
            .present()
            .and_then(|pi| pi.device_number.present().cloned());
        if let Some(esp) = out.iter_mut().find(|x| {
            x.partuuid == Some(sig)
                || (dev.is_some() && x.mount.as_ref().map(|m| &m.device) == dev.as_ref())
        }) {
            esp.partuuid.get_or_insert(sig);
            esp.referenced_by.push(idx);
            esp.holds_fedora_shim_entry |= fedora_shim;
            continue;
        }
        let mount = dev
            .as_ref()
            .and_then(|d| mounts.iter().rev().find(|m| &m.device == d).cloned());
        let type_is_esp = match &dev {
            Some(d) => sys.partition_type(d).map(|g| g == ESP_PARTITION_TYPE),
            None => Observation::Unknown("partition not found on this system".into()),
        };
        out.push(Esp {
            partuuid: Some(sig),
            type_is_esp,
            mount,
            referenced_by: vec![idx],
            holds_fedora_shim_entry: fedora_shim,
            fedora_shim_file: None,
        });
    }
    for esp in &mut out {
        if let Some(m) = &esp.mount {
            esp.fedora_shim_file = Some(sys.file_status(
                &m.mount_point,
                &["EFI".into(), "fedora".into(), "shimx64.efi".into()],
            ));
        }
    }
    out
}

impl Discovery {
    /// Collects everything. Read-only.
    pub(crate) fn collect(env: &Environment, state_paths: &StatePaths) -> Self {
        let sys = &env.system;
        let inspection = Inspection::collect(env);
        let os_release = read_config(sys, "/etc/os-release").and_then(|t| {
            let get = |k: &str| {
                t.lines()
                    .find_map(|l| l.strip_prefix(k))
                    .map(|v| v.trim_matches('"').to_owned())
            };
            match (get("ID="), get("VERSION_ID=")) {
                (Some(id), Some(v)) => Observation::Present((id, v)),
                _ => Observation::Invalid("ID or VERSION_ID missing".into()),
            }
        });
        let running_kernel =
            read_config(sys, "/proc/sys/kernel/osrelease").map(|s| s.trim().to_owned());
        let kernels = kernel::discover(&sys.path(Path::new(kernel::MODULES_ROOT)))
            .map_err(|e| format!("{}: {e}", kernel::MODULES_ROOT));
        let layout_etc = read_config(sys, "/etc/kernel/install.conf").map(|t| layout_of(&t));
        let layout_usr = read_config(sys, "/usr/lib/kernel/install.conf").map(|t| layout_of(&t));
        let cmdline = read_config(sys, "/etc/kernel/cmdline").map(|t| {
            (
                t.len(),
                Sha256Digest::of_bytes(t.as_bytes()).to_string(),
                t.split_whitespace().any(|w| w.starts_with("ruki.uki=")),
            )
        });
        let ukify_dirs: Vec<_> = UKIFY_DIRS.iter().map(|d| sys.path(Path::new(d))).collect();
        let ukify_refs: Vec<&Path> = ukify_dirs.iter().map(|p| p.as_path()).collect();
        let ukify = rukibldr::dracut::ukify_on_path(&ukify_refs).map(|p| p.display().to_string());
        let kernel_uki_virt = match &kernels {
            Ok(ks) => ks
                .iter()
                .filter_map(|k| match k {
                    DiscoveredKernel::Release { release, .. } => {
                        let abs = format!("{}/{release}/vmlinuz-virt.efi", kernel::MODULES_ROOT);
                        exists(sys, &abs)
                            .present()
                            .copied()
                            .unwrap_or(false)
                            .then_some(abs)
                    }
                    DiscoveredKernel::Ignored { .. } => None,
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        let tools = vec![
            ("dracut", exists(sys, rukibldr::dracut::DRACUT)),
            ("systemd_stub", exists(sys, rukibldr::build::STUB)),
            ("sbsign", exists(sys, rukibldr::sign::SBSIGN)),
            ("sbverify", exists(sys, rukibldr::sign::SBVERIFY)),
        ];
        let mounts = match &inspection.mounts {
            Observation::Present(m) => m.clone(),
            _ => Vec::new(),
        };
        let esps = esps(sys, &inspection, &mounts);
        let boot_mount = mounts
            .iter()
            .rev()
            .find(|m| m.mount_point == Path::new("/boot"))
            .map(|m| {
                let t = sys
                    .partition_type(&m.device)
                    .map(|g| g == ESP_PARTITION_TYPE);
                (m.clone(), t)
            });
        let secure_boot = match inspection.firmware.secure_boot.present() {
            Some(rukibootmgr::firmware::FirmwareFlag::Enabled) => Some(true),
            Some(_) => Some(false),
            None => None,
        };
        let trust = inspection.snapshot.as_ref().map(|_| {
            let t = TrustState::read(env.vars.as_ref());
            let sum = |o: &Observation<Vec<SignatureEntry>>| match o {
                Observation::Present(v) => Observation::Present(summarize(v)),
                other => other.clone().map(|v| summarize(&v)),
            };
            TrustSummary {
                db: sum(&t.db),
                dbx: sum(&t.dbx),
                mok_list: sum(&t.mok_list),
                mok_list_x: sum(&t.mok_list_x),
                mok_list_trusted: t.mok_list_trusted.clone(),
                sbat_level: t.sbat_level.clone(),
                shim_validation_disabled: match &t.mok_sb_state {
                    Observation::Present(_) => Observation::Present(true),
                    Observation::Missing => Observation::Present(false),
                    other => other.clone().map(|_| false),
                },
            }
        });
        let selinux = match read_config(sys, "/sys/fs/selinux/enforce") {
            Observation::Present(t) if t.trim() == "1" => "enforcing",
            Observation::Present(t) if t.trim() == "0" => "permissive",
            Observation::Missing => "disabled",
            _ => "unknown",
        };
        let mut d = Self {
            os_release,
            running_kernel,
            kernels,
            layout_etc,
            layout_usr,
            entry_token_file: exists(sys, "/etc/kernel/entry-token"),
            machine_id: exists(sys, "/etc/machine-id"),
            plugins: plugins(sys),
            cmdline,
            ukify,
            kernel_uki_virt,
            tools,
            esps,
            boot_mount,
            secure_boot,
            trust,
            crypttab: crypttab(sys),
            selinux,
            state: StateView::collect(state_paths),
            findings: Vec::new(),
        };
        d.findings = findings(&d);
        d
    }

    /// The effective kernel-install layout (`/etc` overrides `/usr/lib`; unset = automatic).
    pub(crate) fn effective_layout(&self) -> Option<&str> {
        self.layout_etc
            .present()
            .and_then(Option::as_deref)
            .or_else(|| self.layout_usr.present().and_then(Option::as_deref))
    }
}

fn not_read<T>(o: &Observation<T>) -> bool {
    !matches!(o, Observation::Present(_) | Observation::Missing)
}

fn findings(d: &Discovery) -> Vec<Finding> {
    let mut f = Vec::new();
    let mut push = |severity, code, message: String| {
        f.push(Finding {
            severity,
            code,
            message,
        });
    };
    use Severity::{Info, Warning};
    if d.effective_layout() == Some("uki") {
        push(Warning, "layout_uki_configured", "kernel-install uses layout=uki, which stops Fedora from updating its GRUB entries. Ruki needs them as a fallback".into());
    }
    if let Ok(ps) = &d.plugins
        && ps.iter().any(|p| p.name == UKI_DIRECT_PLUGIN && !p.masked)
    {
        push(
            Warning,
            "uki_direct_active",
            format!(
                "the uki-direct plugin {UKI_DIRECT_PLUGIN} conflicts with Ruki. Run `sudo ln -s /dev/null /etc/kernel/install.d/{UKI_DIRECT_PLUGIN}`"
            ),
        );
    }
    if let Some(u) = &d.ukify {
        push(
            Warning,
            "ukify_present",
            format!("ukify is installed ({u}). Ruki cannot build a UKI while dracut uses it"),
        );
    }
    if !d.kernel_uki_virt.is_empty() {
        push(
            Info,
            "kernel_uki_virt_present",
            "kernel-uki-virt is installed. Ruki does not manage its UKIs".into(),
        );
    }
    if let Observation::Present((_, _, true)) = &d.cmdline {
        push(
            Warning,
            "cmdline_has_ruki_token",
            "/etc/kernel/cmdline contains ruki.uki=, so Ruki cannot build a UKI. Remove it".into(),
        );
    }
    if d.esps
        .iter()
        .any(|e| e.mount.is_some() && !matches!(e.type_is_esp, Observation::Present(_)))
    {
        push(
            Warning,
            "esp_type_undetermined",
            "the type of a mounted vfat partition could not be determined".into(),
        );
    }
    match d
        .esps
        .iter()
        .filter(|e| e.type_is_esp.present() == Some(&true) && e.mount.is_some())
        .count()
    {
        0 => push(Warning, "no_mounted_esp", "no mounted ESP was found".into()),
        1 => {}
        n => push(
            Warning,
            "multiple_esps",
            format!("{n} ESPs are mounted. Choose one with --esp"),
        ),
    }
    if !d.esps.iter().any(|e| e.holds_fedora_shim_entry) {
        push(
            Warning,
            "no_fedora_shim_entry",
            "no boot entry starts Fedora's own boot loader".into(),
        );
    }
    if let Some((m, t)) = &d.boot_mount
        && t.present() == Some(&true)
    {
        push(
            Info,
            "boot_is_esp",
            format!("/boot is the ESP ({})", m.fs_type),
        );
    }
    if d.secure_boot == Some(false) {
        push(
            Warning,
            "secure_boot_disabled",
            "Secure Boot is not enabled".into(),
        );
    }
    if let Some(t) = &d.trust
        && t.shim_validation_disabled.present() == Some(&true)
    {
        push(
            Warning,
            "shim_validation_disabled",
            "shim does not verify boot images (MokSBStateRT is set)".into(),
        );
    }
    if !d.state.writes_allowed() {
        push(
            Warning,
            "state_not_usable",
            "the state of Ruki could not be read, so updates are blocked".into(),
        );
    }
    let unread = [
        ("os_release", not_read(&d.os_release)),
        ("running_kernel", not_read(&d.running_kernel)),
        ("kernels", d.kernels.is_err()),
        (
            "kernel_install_config",
            not_read(&d.layout_etc) || not_read(&d.layout_usr),
        ),
        ("plugins", d.plugins.is_err()),
        ("cmdline", not_read(&d.cmdline)),
        ("crypttab", not_read(&d.crypttab)),
        (
            "esp_files",
            d.esps.iter().any(|e| {
                matches!(
                    e.fedora_shim_file,
                    Some(FileStatus::Inaccessible(_) | FileStatus::Unknown(_))
                )
            }),
        ),
        (
            "ruki_state",
            matches!(d.state.ledger, LedgerLoad::Failed(_)),
        ),
    ];
    for (what, bad) in unread {
        if bad {
            push(
                Warning,
                "not_fully_read",
                format!("{what} could not be read completely"),
            );
        }
    }
    f
}

fn obs<T>(o: &Observation<T>, f: impl FnOnce(&T) -> Json) -> Json {
    let (value, detail) = match o {
        Observation::Present(v) => (f(v), Json::Null),
        Observation::Missing => (Json::Null, Json::Null),
        other => (
            Json::Null,
            Json::str(crate::model::observation_detail(other)),
        ),
    };
    Json::Object(vec![
        ("state", Json::str(o.state())),
        ("value", value),
        ("detail", detail),
    ])
}

fn list_json(s: &ListSummary) -> Json {
    Json::Object(vec![
        (
            "entries",
            Json::Map(
                s.counts
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), Json::count(*v)))
                    .collect(),
            ),
        ),
        (
            "x509_sha256",
            Json::Array(s.x509_sha256.iter().map(|h| Json::str(h.clone())).collect()),
        ),
    ])
}

fn mount_json(m: &MountEntry) -> Json {
    Json::Object(vec![
        ("device", Json::str(m.device.clone())),
        (
            "mount_point",
            Json::str(m.mount_point.display().to_string()),
        ),
        ("fs_type", Json::str(m.fs_type.clone())),
        ("read_only", Json::Bool(m.is_read_only())),
        ("options", Json::str(m.options.clone())),
    ])
}

fn file_status_json(s: &FileStatus) -> Json {
    let (state, detail) = crate::report::file_state(s);
    Json::Object(vec![
        ("state", Json::str(state)),
        ("detail", Json::opt(detail, Json::Str)),
    ])
}

pub(crate) fn json_body(d: &Discovery) -> Vec<(&'static str, Json)> {
    let kernels = match &d.kernels {
        Ok(ks) => Json::Array(
            ks.iter()
                .map(|k| match k {
                    DiscoveredKernel::Release {
                        release,
                        image_state,
                        ..
                    } => Json::Object(vec![
                        ("release", Json::str(release.as_str())),
                        (
                            "image",
                            Json::str(match image_state {
                                ImageState::Present => "present",
                                ImageState::Missing => "missing",
                                ImageState::NotRegular => "not_regular",
                                _ => "unknown",
                            }),
                        ),
                        (
                            "running",
                            Json::Bool(
                                d.running_kernel
                                    .present()
                                    .is_some_and(|r| r == release.as_str()),
                            ),
                        ),
                    ]),
                    DiscoveredKernel::Ignored { name, reason } => Json::Object(vec![
                        ("ignored", Json::str(name.clone())),
                        ("reason", Json::str(*reason)),
                    ]),
                })
                .collect(),
        ),
        Err(e) => Json::Object(vec![("error", Json::str(e.clone()))]),
    };
    let plugins = match &d.plugins {
        Ok(ps) => Json::Array(
            ps.iter()
                .map(|p| {
                    Json::Object(vec![
                        ("name", Json::str(p.name.clone())),
                        ("masked", Json::Bool(p.masked)),
                        ("local", Json::Bool(p.local)),
                    ])
                })
                .collect(),
        ),
        Err(e) => Json::Object(vec![("error", Json::str(e.clone()))]),
    };
    let esps = Json::Array(
        d.esps
            .iter()
            .map(|e| {
                Json::Object(vec![
                    (
                        "partuuid",
                        Json::opt(e.partuuid, |g| Json::str(g.to_string())),
                    ),
                    ("type_is_esp", obs(&e.type_is_esp, |b| Json::Bool(*b))),
                    ("mount", Json::opt(e.mount.as_ref(), mount_json)),
                    (
                        "referenced_by",
                        Json::Array(
                            e.referenced_by
                                .iter()
                                .map(|r| Json::str(r.clone()))
                                .collect(),
                        ),
                    ),
                    (
                        "holds_fedora_shim_entry",
                        Json::Bool(e.holds_fedora_shim_entry),
                    ),
                    (
                        "fedora_shim_file",
                        Json::opt(e.fedora_shim_file.as_ref(), file_status_json),
                    ),
                ])
            })
            .collect(),
    );
    let trust = Json::opt(d.trust.as_ref(), |t| {
        Json::Object(vec![
            ("db", obs(&t.db, list_json)),
            ("dbx", obs(&t.dbx, list_json)),
            ("mok_list", obs(&t.mok_list, list_json)),
            ("mok_list_x", obs(&t.mok_list_x, list_json)),
            (
                "mok_list_trusted",
                obs(&t.mok_list_trusted, |b| Json::str(crate::text::hex(b))),
            ),
            ("sbat_level", obs(&t.sbat_level, |s| Json::str(s.clone()))),
            (
                "shim_validation_disabled",
                obs(&t.shim_validation_disabled, |b| Json::Bool(*b)),
            ),
        ])
    });
    let crypttab = obs(&d.crypttab, |v| {
        Json::Array(
            v.iter()
                .map(|c| {
                    Json::Object(vec![
                        ("name", Json::str(c.name.clone())),
                        ("device_kind", Json::str(c.device_kind)),
                        ("key", Json::str(c.key)),
                        (
                            "options",
                            Json::Array(c.options.iter().map(|o| Json::str(o.clone())).collect()),
                        ),
                    ])
                })
                .collect(),
        )
    });
    let state = Json::Object(vec![
        (
            "ledger",
            Json::str(match &d.state.ledger {
                LedgerLoad::Absent => "absent".to_owned(),
                LedgerLoad::Present(l) => format!("present (generation {})", l.generation),
                LedgerLoad::Failed(e) => e.code().to_owned(),
            }),
        ),
        ("writes_allowed", Json::Bool(d.state.writes_allowed())),
    ]);
    vec![
        (
            "os_release",
            obs(&d.os_release, |(id, v)| {
                Json::Object(vec![
                    ("id", Json::str(id.clone())),
                    ("version_id", Json::str(v.clone())),
                ])
            }),
        ),
        (
            "running_kernel",
            obs(&d.running_kernel, |s| Json::str(s.clone())),
        ),
        ("kernels", kernels),
        (
            "kernel_install",
            Json::Object(vec![
                (
                    "layout_etc",
                    obs(&d.layout_etc, |v| Json::opt(v.clone(), Json::Str)),
                ),
                (
                    "layout_usr",
                    obs(&d.layout_usr, |v| Json::opt(v.clone(), Json::Str)),
                ),
                (
                    "effective_layout",
                    Json::str(d.effective_layout().unwrap_or("automatic")),
                ),
                (
                    "entry_token_file",
                    obs(&d.entry_token_file, |b| Json::Bool(*b)),
                ),
                ("machine_id", obs(&d.machine_id, |b| Json::Bool(*b))),
                ("plugins", plugins),
                (
                    "ruki_plugin_present",
                    Json::Bool(
                        d.plugins
                            .as_ref()
                            .is_ok_and(|ps| ps.iter().any(|p| p.name == RUKI_PLUGIN && !p.masked)),
                    ),
                ),
            ]),
        ),
        (
            "cmdline",
            obs(&d.cmdline, |(len, sha, tok)| {
                Json::Object(vec![
                    ("bytes", Json::count(*len)),
                    ("sha256", Json::str(sha.clone())),
                    ("contains_ruki_token", Json::Bool(*tok)),
                ])
            }),
        ),
        (
            "conflicts",
            Json::Object(vec![
                ("ukify", Json::opt(d.ukify.clone(), Json::Str)),
                (
                    "kernel_uki_virt",
                    Json::Array(
                        d.kernel_uki_virt
                            .iter()
                            .map(|s| Json::str(s.clone()))
                            .collect(),
                    ),
                ),
            ]),
        ),
        (
            "tools",
            Json::Map(
                d.tools
                    .iter()
                    .map(|(n, o)| ((*n).to_owned(), obs(o, |b| Json::Bool(*b))))
                    .collect(),
            ),
        ),
        ("esps", esps),
        (
            "boot_mount",
            Json::opt(d.boot_mount.as_ref(), |(m, t)| {
                Json::Object(vec![
                    ("mount", mount_json(m)),
                    ("is_esp", obs(t, |b| Json::Bool(*b))),
                ])
            }),
        ),
        ("secure_boot", Json::opt(d.secure_boot, Json::Bool)),
        ("trust", trust),
        ("crypttab", crypttab),
        ("selinux", Json::str(d.selinux)),
        ("ruki_state", state),
        (
            "findings",
            Json::Array(
                d.findings
                    .iter()
                    .map(|f| {
                        Json::Object(vec![
                            ("severity", Json::str(f.severity.as_str())),
                            ("code", Json::str(f.code)),
                            ("message", Json::str(f.message.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]
}

fn show<T>(o: &Observation<T>, f: impl FnOnce(&T) -> String) -> String {
    match o {
        Observation::Present(v) => f(v),
        Observation::Missing => "Not found".into(),
        Observation::Inaccessible(_) => "Unknown, needs root".into(),
        other => format!("Unknown: {}", crate::model::observation_detail(other)),
    }
}

fn yes_no(b: bool) -> String {
    if b { "Yes" } else { "No" }.to_owned()
}

pub(crate) fn human(d: &Discovery) -> String {
    let mut s = String::new();
    let mut section = |title: &str, f: &Fields| {
        s.push_str(&format!("{title}\n{}\n", f.render()));
    };

    let mut f = Fields::default();
    f.add("OS", show(&d.os_release, |(i, v)| format!("{i} {v}")))
        .add("Running kernel", show(&d.running_kernel, Clone::clone));
    match &d.kernels {
        Ok(ks) => {
            for k in ks {
                if let DiscoveredKernel::Release {
                    release,
                    image_state,
                    ..
                } = k
                {
                    f.add(
                        "Installed kernel",
                        format!(
                            "{release}{}",
                            if *image_state == ImageState::Present {
                                ""
                            } else {
                                " (no kernel image)"
                            }
                        ),
                    );
                }
            }
        }
        Err(e) => {
            f.add("Installed kernels", format!("Unknown: {e}"));
        }
    }
    let mut selinux = d.selinux.to_owned();
    if let Some(first) = selinux.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    f.add("SELinux", selinux);
    section("System", &f);

    let mut f = Fields::default();
    for e in d.esps.iter().filter(|e| {
        e.mount.is_some() || e.type_is_esp.present() == Some(&true) || e.holds_fedora_shim_entry
    }) {
        f.add(
            "ESP",
            format!(
                "{}{}",
                e.mount.as_ref().map_or("Not mounted".to_owned(), |m| m
                    .mount_point
                    .display()
                    .to_string()),
                e.partuuid
                    .map_or(String::new(), |g| format!(" (PARTUUID {g})")),
            ),
        )
        .add("Boot entries", {
            let refs: Vec<String> = e.referenced_by.clone();
            if refs.is_empty() {
                "None".to_owned()
            } else {
                refs.join(", ")
            }
        });
    }
    if d.esps.is_empty() {
        f.add("ESP", "Not found");
    }
    f.add(
        "Secure Boot",
        d.secure_boot
            .map_or("Unknown", |b| if b { "Enabled" } else { "Disabled" }),
    );
    if let Some(t) = &d.trust {
        let l = |o: &Observation<ListSummary>| {
            show(o, |v| {
                v.counts
                    .iter()
                    .map(|(k, n)| format!("{n} {k}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
        };
        f.add("Firmware keys (db)", l(&t.db))
            .add("Revoked (dbx)", l(&t.dbx))
            .add("MOK keys", l(&t.mok_list))
            .add("Revoked MOK keys", l(&t.mok_list_x));
    }
    section("Firmware", &f);

    let mut f = Fields::default();
    f.add(
        "Kernel layout",
        d.effective_layout().unwrap_or("Automatic").to_owned(),
    );
    match &d.plugins {
        Ok(ps) => f.add(
            "Ruki plugin",
            match ps.iter().find(|p| p.name == RUKI_PLUGIN) {
                Some(p) if p.masked => "Disabled",
                Some(_) => "Installed",
                None => "Not installed",
            },
        ),
        Err(e) => f.add("Ruki plugin", format!("Unknown: {e}")),
    };
    for (n, o) in &d.tools {
        f.add(
            n.replace('_', " "),
            show(o, |b| {
                if *b { "Installed" } else { "Not installed" }.to_owned()
            }),
        );
    }
    f.add(
        "Command line",
        show(&d.cmdline, |_| "/etc/kernel/cmdline".to_owned()),
    )
    .add(
        "Encrypted volumes",
        show(&d.crypttab, |v| {
            if v.is_empty() {
                "None".to_owned()
            } else {
                v.iter()
                    .map(|c| c.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }),
    )
    .add(
        "Ruki state",
        match &d.state.ledger {
            LedgerLoad::Absent => "Not set up".to_owned(),
            LedgerLoad::Present(_) => "Present".to_owned(),
            LedgerLoad::Failed(e) if e.to_string().contains("Permission denied") => {
                "Unknown, needs root".to_owned()
            }
            LedgerLoad::Failed(e) => format!("Unreadable: {e}"),
        },
    );
    if let Some((m, t)) = &d.boot_mount {
        f.add(
            "/boot",
            format!("{}, ESP: {}", m.fs_type, show(t, |b| yes_no(*b))),
        );
    }
    section("Boot setup", &f);

    let mut lines: Vec<Line> = Vec::new();
    let needs_root = |f: &Finding| f.code == "not_fully_read";
    for f in d.findings.iter().filter(|f| !needs_root(f)) {
        if f.code == "state_not_usable"
            && matches!(&d.state.ledger, LedgerLoad::Failed(e)
                if e.to_string().contains("Permission denied"))
        {
            continue;
        }
        lines.push((
            match f.severity {
                Severity::Info => Level::Note,
                Severity::Warning => Level::Warning,
                Severity::Error => Level::Error,
            },
            sentence(&f.message),
        ));
    }
    if d.findings.iter().any(needs_root) {
        lines.push((
            Level::Note,
            "Some facts could not be read. Run `sudo ruki discover`.".into(),
        ));
    }
    format!("{}\n{}", s.trim_end(), {
        if lines.is_empty() {
            String::new()
        } else {
            format!("\n{}", output::lines(&lines))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_takes_the_last_uncommented_line() {
        assert_eq!(layout_of("#layout=uki\n"), None);
        assert_eq!(
            layout_of("layout=bls\nlayout=other\n"),
            Some("other".into())
        );
        assert_eq!(layout_of(" layout=uki \n"), Some("uki".into()));
    }

    #[test]
    fn signature_lists_are_summarised_by_type_with_certificate_digests() {
        use rukibootmgr::guid::Guid;
        let e = |kind, data: &[u8]| SignatureEntry {
            kind,
            owner: Guid::from_bytes([0; 16]),
            data: data.to_vec(),
        };
        let s = summarize(&[
            e(SignatureType::Sha256, &[1; 32]),
            e(SignatureType::Sha256, &[2; 32]),
            e(SignatureType::X509, b"der"),
        ]);
        assert_eq!(s.counts, vec![("sha256", 2), ("x509", 1)]);
        assert_eq!(
            s.x509_sha256,
            vec![Sha256Digest::of_bytes(b"der").to_string()]
        );
    }
}
