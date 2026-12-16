//! `/etc/ruki/ruki.conf`:
//!
//! ```text
//! format = 1
//! signing.key = /etc/ruki/keys/uki-signing.key
//! signing.cert = /etc/ruki/keys/uki-signing.crt
//! signing.cert_sha256 = <SHA-256 of the certificate file>
//! health.failed_units = critical          # optional; or: any
//! health.ignore_units = foo.service bar-*.service
//! tpm.unlock = tpm2                       # optional; default: off
//! tpm.root_luks_uuid = <LUKS2 UUID of the volume that backs />
//! ```
//!
//! Unknown keys, repeated keys, relative or unusual paths, and a file or directory that is not
//! root-owned or is writable by group or others are refused. The file names the key; it never
//! contains key material.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rukibldr::Sha256Digest;

/// The configuration file.
pub const CONFIG_PATH: &str = "/etc/ruki/ruki.conf";
/// The only supported format version.
pub const FORMAT: &str = "1";
/// Upper bound on the file size.
pub const MAX_CONFIG: u64 = 64 * 1024;

/// Which failed units make a trial boot unhealthy (`health.failed_units`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailedUnits {
    /// Only units that belong to the boot itself: mounts, swap, targets, systemd's own services
    /// (`systemd-*`: module loading, fsck, cryptsetup, udev, journald, …), the initrd's units
    /// (`dracut-*`, `initrd-*`) and the D-Bus broker. A failure of any other unit is reported
    /// but does not prevent promotion.
    #[default]
    Critical,
    /// Every failed unit prevents promotion.
    Any,
}

/// The health policy of `ruki boot confirm`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HealthPolicy {
    /// `health.failed_units`.
    pub failed_units: FailedUnits,
    /// `health.ignore_units`: unit names never counted; `*` matches any run of characters.
    pub ignore_units: Vec<String>,
}

/// A unit name pattern with `*` wildcards.
fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, rest)) => {
            let Some(tail) = name.strip_prefix(head) else {
                return false;
            };
            (0..=tail.len())
                .filter(|i| tail.is_char_boundary(*i))
                .any(|i| tail.get(i..).is_some_and(|t| glob(rest, t)))
        }
    }
}

/// Whether a failed unit belongs to the boot itself (see [`FailedUnits::Critical`]).
#[must_use]
pub fn is_boot_critical(unit: &str) -> bool {
    [".mount", ".swap", ".target"]
        .iter()
        .any(|s| unit.ends_with(s))
        || ["systemd-", "dracut-", "initrd-"]
            .iter()
            .any(|p| unit.starts_with(p))
        || matches!(unit, "dbus.service" | "dbus-broker.service")
}

impl HealthPolicy {
    /// Whether this failed unit makes the trial unhealthy.
    #[must_use]
    pub fn blocks(&self, unit: &str) -> bool {
        if self.ignore_units.iter().any(|p| glob(p, unit)) {
            return false;
        }
        match self.failed_units {
            FailedUnits::Any => true,
            FailedUnits::Critical => is_boot_critical(unit),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TpmUnlock {
    /// The UKI command line is exactly `/etc/kernel/cmdline` plus the build
    /// token, and no TPM command may enroll anything.
    #[default]
    Off,
    /// The hardened TPM2 profile: every new UKI selects root by its decrypted device, measures the
    /// root volume key into PCR 15, refuses an emergency shell and includes dracut's `tpm2-tss`.
    Tpm2,
}

impl TpmUnlock {
    /// The configuration value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Tpm2 => "tpm2",
        }
    }
}

/// The TPM2 settings (all optional; absent means [`TpmUnlock::Off`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TpmConfig {
    pub unlock: TpmUnlock,
    /// `tpm.root_luks_uuid`: the LUKS2 UUID (lower-case, 8-4-4-4-12) of the volume that backs
    /// `/`. Required when [`TpmConfig::unlock`] is [`TpmUnlock::Tpm2`].
    pub root_luks_uuid: Option<String>,
}

/// Whether `v` is a lower-case canonical UUID (`8-4-4-4-12` hex digits).
#[must_use]
pub fn is_canonical_uuid(v: &str) -> bool {
    let groups: Vec<&str> = v.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8usize, 4, 4, 4, 12])
        && v.bytes()
            .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The parsed configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RukiConfig {
    /// The unencrypted PEM private key (path only; Ruki never reads it, `sbsign` does).
    pub signing_key: PathBuf,
    /// The PEM leaf certificate.
    pub signing_cert: PathBuf,
    /// The SHA-256 of the certificate **file** (the pin used by every signing step).
    pub signing_cert_sha256: Sha256Digest,
    /// The health policy (optional keys; defaults when absent).
    pub health: HealthPolicy,
    /// The TPM2 unlock profile (optional keys; off when absent).
    pub tpm: TpmConfig,
}

/// Why the configuration cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The file does not exist (Ruki is not set up: run `ruki key init`).
    Missing(PathBuf),
    /// The file or its directory is not safe (owner, mode, type).
    Unsafe {
        /// The offending path.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// The file could not be read.
    Unreadable {
        path: PathBuf,
        /// The I/O error.
        reason: String,
    },
    /// The content is not a valid configuration.
    Invalid {
        /// 1-based line (0 for whole-file problems).
        line: usize,
        /// Why.
        reason: String,
    },
}

impl ConfigError {
    /// The stable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing(_) => "config_missing",
            Self::Unsafe { .. } => "config_unsafe",
            Self::Unreadable { .. } => "config_unreadable",
            Self::Invalid { .. } => "config_invalid",
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(p) => write!(
                f,
                "{} does not exist. Run `sudo ruki key init` to create it",
                p.display()
            ),
            Self::Unsafe { path, reason } => write!(f, "{}: {reason}", path.display()),
            Self::Unreadable { path, reason } => {
                write!(f, "cannot read {}: {reason}", path.display())
            }
            Self::Invalid { line: 0, reason } => write!(f, "{CONFIG_PATH}: {reason}"),
            Self::Invalid { line, reason } => write!(f, "{CONFIG_PATH}, line {line}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(line: usize, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        line,
        reason: reason.into(),
    }
}

/// An absolute, plain path: starts with `/`, no `.`/`..` components, no whitespace or control
/// characters.
fn plain_absolute(v: &str) -> bool {
    let p = Path::new(v);
    p.is_absolute()
        && !v
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && !v.ends_with('/')
}

/// Parses the configuration text.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for any deviation from the format.
pub fn parse(text: &str) -> Result<RukiConfig, ConfigError> {
    let mut format = None;
    let mut key = None;
    let mut cert = None;
    let mut pin = None;
    let mut failed_units = None;
    let mut ignore_units = None;
    let mut tpm_unlock = None;
    let mut tpm_uuid = None;
    for (n, raw) in (1usize..).zip(text.lines()) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| invalid(n, "expected `key = value`"))?;
        let (k, v) = (k.trim(), v.trim());
        let slot = match k {
            "format" => &mut format,
            "signing.key" => &mut key,
            "signing.cert" => &mut cert,
            "signing.cert_sha256" => &mut pin,
            "health.failed_units" => &mut failed_units,
            "health.ignore_units" => &mut ignore_units,
            "tpm.unlock" => &mut tpm_unlock,
            "tpm.root_luks_uuid" => &mut tpm_uuid,
            other => return Err(invalid(n, format!("unknown key {other:?}"))),
        };
        if slot.is_some() {
            return Err(invalid(n, format!("duplicate key {k:?}")));
        }
        *slot = Some((n, v.to_owned()));
    }
    let need = |s: Option<(usize, String)>, k: &str| {
        s.ok_or_else(|| invalid(0, format!("missing key {k:?}")))
    };
    let (n, f) = need(format, "format")?;
    if f != FORMAT {
        return Err(invalid(
            n,
            format!("unsupported format {f:?} (expected {FORMAT})"),
        ));
    }
    let path = |s: Option<(usize, String)>, k: &str| -> Result<PathBuf, ConfigError> {
        let (n, v) = need(s, k)?;
        if plain_absolute(&v) {
            Ok(PathBuf::from(v))
        } else {
            Err(invalid(n, format!("{k} must be a plain absolute path")))
        }
    };
    let signing_key = path(key, "signing.key")?;
    let signing_cert = path(cert, "signing.cert")?;
    let (n, p) = need(pin, "signing.cert_sha256")?;
    let signing_cert_sha256 = p
        .parse::<Sha256Digest>()
        .map_err(|_| invalid(n, "signing.cert_sha256 must be 64 lowercase hex digits"))?;
    if signing_key == signing_cert {
        return Err(invalid(0, "signing.key and signing.cert must differ"));
    }
    let mut health = HealthPolicy::default();
    if let Some((n, v)) = failed_units {
        health.failed_units = match v.as_str() {
            "critical" => FailedUnits::Critical,
            "any" => FailedUnits::Any,
            _ => {
                return Err(invalid(
                    n,
                    "health.failed_units must be `critical` or `any`",
                ));
            }
        };
    }
    if let Some((n, v)) = ignore_units {
        for unit in v.split_whitespace() {
            let ok = unit.len() <= 256
                && unit.contains('.')
                && unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@:._-\\*".contains(&b));
            if !ok {
                return Err(invalid(
                    n,
                    format!("{unit:?} is not a unit name or pattern"),
                ));
            }
            health.ignore_units.push(unit.to_owned());
        }
    }
    let mut tpm = TpmConfig::default();
    if let Some((n, v)) = tpm_unlock {
        tpm.unlock = match v.as_str() {
            "off" => TpmUnlock::Off,
            "tpm2" => TpmUnlock::Tpm2,
            _ => return Err(invalid(n, "tpm.unlock must be `off` or `tpm2`")),
        };
    }
    if let Some((n, v)) = tpm_uuid {
        if !is_canonical_uuid(&v) {
            return Err(invalid(n, "tpm.root_luks_uuid must be a lower-case UUID"));
        }
        tpm.root_luks_uuid = Some(v);
    }
    if tpm.unlock == TpmUnlock::Tpm2 && tpm.root_luks_uuid.is_none() {
        return Err(invalid(0, "tpm.unlock = tpm2 requires tpm.root_luks_uuid"));
    }
    Ok(RukiConfig {
        signing_key,
        signing_cert,
        signing_cert_sha256,
        health,
        tpm,
    })
}

/// The configuration text with the three `signing.*` values replaced and every other line
/// (comments, health and TPM settings) kept byte for byte (`ruki key rotate`). The result is
/// parsed again before it is returned.
///
/// # Errors
///
/// The input does not parse, or a `signing.*` line is missing.
pub fn with_signing(
    text: &str,
    key: &Path,
    cert: &Path,
    pin: &Sha256Digest,
) -> Result<String, ConfigError> {
    parse(text)?;
    let mut out = String::with_capacity(text.len());
    let mut replaced = 0u8;
    for line in text.split_inclusive('\n') {
        let key_of = line.trim().split_once('=').map(|(k, _)| k.trim());
        let value = match key_of {
            Some("signing.key") => Some(key.display().to_string()),
            Some("signing.cert") => Some(cert.display().to_string()),
            Some("signing.cert_sha256") => Some(pin.to_string()),
            _ => None,
        };
        match (key_of, value) {
            (Some(k), Some(v)) if !line.trim_start().starts_with('#') => {
                replaced = replaced.saturating_add(1);
                out.push_str(&format!("{k} = {v}\n"));
            }
            _ => out.push_str(line),
        }
    }
    if replaced != 3 {
        return Err(invalid(0, "expected exactly one line per signing.* key"));
    }
    parse(&out)?;
    Ok(out)
}

/// The canonical text of a configuration (written by `ruki key init`).
#[must_use]
pub fn render(c: &RukiConfig) -> String {
    format!(
        "# Ruki configuration\n\
         \n\
         format = {FORMAT}\n\
         \n\
         # Signing key and certificate. Only root may have access to the key.\n\
         # cert_sha256 is the SHA-256 of the certificate file.\n\
         signing.key = {}\n\
         signing.cert = {}\n\
         signing.cert_sha256 = {}\n\
         \n\
         # Failed units that keep a new UKI from becoming the default.\n\
         # critical: units needed to boot (default). any: every unit.\n\
         #health.failed_units = critical\n\
         \n\
         # Units to ignore, separated by spaces. * is a wildcard.\n\
         #health.ignore_units = example.service vendor-*.service\n\
         \n\
         # TPM2 unlocking of the root volume. Enable it before the first `ruki update`.\n\
         # root_luks_uuid is the UUID of the crypto_LUKS partition shown by `lsblk -f`.\n\
         #tpm.unlock = tpm2\n\
         #tpm.root_luks_uuid = 00000000-0000-0000-0000-000000000000\n",
        c.signing_key.display(),
        c.signing_cert.display(),
        c.signing_cert_sha256
    )
}

/// Owner, type and mode checks shared by the configuration and its directory: owned by `owner`,
/// not writable by group or others, not a symbolic link.
fn not_writable_by_others(path: &Path, owner: u32, want_dir: bool) -> Result<fs::Metadata, String> {
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let kind_ok = if want_dir {
        m.file_type().is_dir()
    } else {
        m.file_type().is_file()
    };
    if !kind_ok {
        return Err(if want_dir {
            "not a directory".into()
        } else {
            "not a regular file".into()
        });
    }
    if m.uid() != owner {
        return Err(format!("owned by uid {}, expected {owner}", m.uid()));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!(
            "mode {:o} is writable by group or others",
            m.mode() & 0o7777
        ));
    }
    Ok(m)
}

/// Loads and validates the configuration at `path`, owned by `owner` (root in production).
pub fn load(path: &Path, owner: u32) -> Result<RukiConfig, ConfigError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfigError::Missing(path.to_path_buf()));
        }
        Err(e) => {
            return Err(ConfigError::Unreadable {
                path: path.to_path_buf(),
                reason: e.to_string(),
            });
        }
        Ok(_) => {}
    }
    let parent = path.parent().unwrap_or(Path::new("/"));
    not_writable_by_others(parent, owner, true).map_err(|reason| ConfigError::Unsafe {
        path: parent.to_path_buf(),
        reason,
    })?;
    let m = not_writable_by_others(path, owner, false).map_err(|reason| ConfigError::Unsafe {
        path: path.to_path_buf(),
        reason,
    })?;
    if m.len() > MAX_CONFIG {
        return Err(ConfigError::Unsafe {
            path: path.to_path_buf(),
            reason: format!("larger than {MAX_CONFIG} bytes"),
        });
    }
    let mut text = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIG + 1).read_to_string(&mut text))
        .map_err(|e| ConfigError::Unreadable {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
    parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "95028d7eb261f96cb5da2ad0e9190fc6f60b85a7817f9fe56c7aecfc580a7a76";

    fn text() -> String {
        format!(
            "# c\nformat = 1\nsigning.key = /etc/ruki/keys/k.key\n\
             signing.cert=/etc/ruki/keys/c.crt\n  signing.cert_sha256 =  {PIN}\n\n"
        )
    }

    #[test]
    fn parses_and_round_trips() {
        let c = parse(&text()).unwrap();
        assert_eq!(c.signing_key, PathBuf::from("/etc/ruki/keys/k.key"));
        assert_eq!(c.signing_cert, PathBuf::from("/etc/ruki/keys/c.crt"));
        assert_eq!(c.signing_cert_sha256.to_string(), PIN);
        assert_eq!(parse(&render(&c)).unwrap(), c);
    }

    /// Uncommenting the optional lines of a new file gives a valid configuration with the values the
    /// comments describe, and `ruki key rotate` keeps everything but the key.
    #[test]
    fn every_optional_setting_of_a_new_file_works_when_uncommented() {
        let c = parse(&text()).unwrap();
        let new = render(&c);
        for line in new.lines() {
            assert!(line.len() <= 80 || line.starts_with("signing."), "{line}");
            assert!(!line.contains(';'), "{line}");
        }
        let all: String = new
            .lines()
            .map(|l| match l.strip_prefix('#') {
                Some(rest) if rest.starts_with(|x: char| x.is_ascii_lowercase()) => {
                    format!("{rest}\n")
                }
                _ => format!("{l}\n"),
            })
            .collect();
        let all = parse(&all).unwrap();
        assert_eq!(all.health.failed_units, FailedUnits::Critical);
        assert_eq!(
            all.health.ignore_units,
            ["example.service", "vendor-*.service"]
        );
        assert_eq!(all.tpm.unlock, TpmUnlock::Tpm2);
        assert!(all.tpm.root_luks_uuid.is_some());
        let key = Path::new("/etc/ruki/keys-1/k.key");
        let cert = Path::new("/etc/ruki/keys-1/c.crt");
        let rotated = with_signing(&new, key, cert, &c.signing_cert_sha256).unwrap();
        let comments = |t: &str| {
            t.lines()
                .filter(|l| l.starts_with('#'))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(comments(&rotated), comments(&new));
        assert_eq!(parse(&rotated).unwrap().signing_key, key);
    }

    #[test]
    fn the_health_policy_is_optional_and_strict() {
        let c = parse(&text()).unwrap();
        assert_eq!(c.health, HealthPolicy::default());
        assert!(c.health.blocks("systemd-modules-load.service"));
        assert!(c.health.blocks("home.mount"));
        assert!(!c.health.blocks("vendor-agent.service"));
        let c = parse(&format!(
            "{}health.failed_units = any\nhealth.ignore_units = flaky.service app-*.service\n",
            text()
        ))
        .unwrap();
        assert!(c.health.blocks("vendor-agent.service"));
        assert!(!c.health.blocks("flaky.service"));
        assert!(!c.health.blocks("app-1.service"));
        assert!(c.health.blocks("app.socket"));
        for bad in [
            "health.failed_units = some\n",
            "health.ignore_units = a;b.service\n",
            "health.ignore_units = noext\n",
            "health.failed_units = any\nhealth.failed_units = any\n",
        ] {
            assert_eq!(
                parse(&format!("{}{bad}", text())).unwrap_err().code(),
                "config_invalid",
                "{bad}"
            );
        }
        assert!(glob("a*b*c", "axxbyyc") && !glob("a*b", "ab.c") && glob("*", "x"));
    }

    #[test]
    fn refuses_every_deviation() {
        let t = text();
        let cases = [
            (t.replace("format = 1", "format = 2"), "unsupported format"),
            (t.replace("format = 1\n", ""), "missing key \"format\""),
            (format!("{t}signing.key = /x\n"), "duplicate key"),
            (format!("{t}esp = /boot/efi\n"), "unknown key"),
            (format!("{t}garbage\n"), "key = value"),
            (
                t.replace("/etc/ruki/keys/k.key", "etc/k.key"),
                "plain absolute",
            ),
            (
                t.replace("/etc/ruki/keys/k.key", "/etc/../k.key"),
                "plain absolute",
            ),
            (
                t.replace("/etc/ruki/keys/k.key", "/etc/ruki/keys/"),
                "plain absolute",
            ),
            (t.replace(PIN, &PIN.to_uppercase()), "64 lowercase hex"),
            (t.replace(PIN, "abc"), "64 lowercase hex"),
            (
                t.replace("/etc/ruki/keys/c.crt", "/etc/ruki/keys/k.key"),
                "must differ",
            ),
        ];
        for (text, want) in cases {
            let e = parse(&text).unwrap_err();
            assert_eq!(e.code(), "config_invalid");
            assert!(e.to_string().contains(want), "{want}: {e}");
        }
    }
}
