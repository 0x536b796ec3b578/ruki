//! The signing key: a root-only key and leaf certificate for unattended updates.
//!
//! The private key is never read: Ruki checks its metadata and passes its path to `sbsign`.
//! `ruki update` refuses unless the certificate is in `MokListRT` or `db` and not in
//! `MokListXRT` or `dbx`. Enrollment is never automatic: the user runs `mokutil --import` and
//! confirms in MokManager at the console.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rukibldr::Sha256Digest;
use rukibldr::exec::{CommandRunner, CommandSpec};
use rukibootmgr::Observation;
use rukibootmgr::siglist::{self, SignatureEntry, SignatureType};
use rukibootmgr::trust::{SHIM_LOCK, TrustState};
use rukibootmgr::vars::{VarId, VarReader};

use crate::ExitStatus;
use crate::config::{self, ConfigError, RukiConfig};
use crate::output::{self, Fields};
use crate::state::{SignerPhase, SignerRecord, StateLock};

/// The key directory.
pub const KEY_DIR: &str = "/etc/ruki/keys";
/// The private key file name.
pub const KEY_FILE: &str = "uki-signing.key";
/// The PEM certificate file name.
pub const CERT_FILE: &str = "uki-signing.crt";
/// The DER certificate file name (for `mokutil --import`).
pub const CERT_DER_FILE: &str = "uki-signing.der";
/// The `openssl` CLI.
pub const OPENSSL: &str = "/usr/bin/openssl";
/// Upper bound on a certificate file.
pub const MAX_CERT: u64 = 64 * 1024;
/// Certificate validity requested at generation (days). shim does not check expiry.
pub const VALID_DAYS: &str = "3650";

/// Why the configured key material cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError {
    /// `key_missing`, `key_unsafe`, `cert_missing`, `cert_unsafe`, `cert_pin_mismatch`,
    /// `cert_invalid`.
    pub code: &'static str,
    /// Human-readable detail (paths and reasons only, never key content).
    pub message: String,
}

fn key_err(code: &'static str, message: impl Into<String>) -> KeyError {
    KeyError {
        code,
        message: message.into(),
    }
}

/// The checked certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCert {
    /// The DER certificate decoded from the PEM file.
    pub der: Vec<u8>,
    /// The file's SHA-256 (equal to the configured pin).
    pub sha256: Sha256Digest,
}

/// Checks the configured key and certificate: the key is a regular file owned by `owner` with
/// no group/other access, in a directory owned by `owner` with no group/other access; the
/// certificate is a regular file owned by `owner`, not writable by others, whose SHA-256 is the
/// pin and which contains exactly one PEM certificate.
pub fn check_material(cfg: &RukiConfig, owner: u32) -> Result<CheckedCert, KeyError> {
    let key = &cfg.signing_key;
    let km = match fs::symlink_metadata(key) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(key_err(
                "key_missing",
                format!("{} does not exist", key.display()),
            ));
        }
        Err(e) => return Err(key_err("key_unsafe", format!("{}: {e}", key.display()))),
    };
    if !km.file_type().is_file() {
        return Err(key_err(
            "key_unsafe",
            format!("{} is not a regular file", key.display()),
        ));
    }
    if km.uid() != owner || km.mode() & 0o077 != 0 {
        return Err(key_err(
            "key_unsafe",
            format!(
                "{} must be owned by uid {owner} with no group/other access (uid {}, mode {:o})",
                key.display(),
                km.uid(),
                km.mode() & 0o7777
            ),
        ));
    }
    let dir = key.parent().unwrap_or(Path::new("/"));
    match fs::symlink_metadata(dir) {
        Ok(d) if d.file_type().is_dir() && d.uid() == owner && d.mode() & 0o077 == 0 => {}
        Ok(d) => {
            return Err(key_err(
                "key_unsafe",
                format!(
                    "the key directory {} must be a directory owned by uid {owner} with no \
                     group/other access (uid {}, mode {:o})",
                    dir.display(),
                    d.uid(),
                    d.mode() & 0o7777
                ),
            ));
        }
        Err(e) => return Err(key_err("key_unsafe", format!("{}: {e}", dir.display()))),
    }
    let cert = &cfg.signing_cert;
    let cm = match fs::symlink_metadata(cert) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(key_err(
                "cert_missing",
                format!("{} does not exist", cert.display()),
            ));
        }
        Err(e) => return Err(key_err("cert_unsafe", format!("{}: {e}", cert.display()))),
    };
    if !cm.file_type().is_file() || cm.uid() != owner || cm.mode() & 0o022 != 0 {
        return Err(key_err(
            "cert_unsafe",
            format!(
                "{} must be a regular file owned by uid {owner}, not writable by group or others",
                cert.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(cert)
        .and_then(|f| f.take(MAX_CERT + 1).read_to_end(&mut bytes))
        .map_err(|e| key_err("cert_unsafe", format!("{}: {e}", cert.display())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CERT {
        return Err(key_err(
            "cert_invalid",
            format!("{} is too large", cert.display()),
        ));
    }
    let sha256 = Sha256Digest::of_bytes(&bytes);
    if sha256 != cfg.signing_cert_sha256 {
        return Err(key_err(
            "cert_pin_mismatch",
            format!(
                "{} has the SHA-256 {sha256}, but signing.cert_sha256 is {}",
                cert.display(),
                cfg.signing_cert_sha256
            ),
        ));
    }
    let der = pem_certificate_der(&bytes)
        .map_err(|why| key_err("cert_invalid", format!("{}: {why}", cert.display())))?;
    Ok(CheckedCert { der, sha256 })
}

/// Decodes the single `CERTIFICATE` block of a PEM file to DER.
///
/// # Errors
///
/// A description if there is not exactly one well-formed block.
pub fn pem_certificate_der(pem: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "not UTF-8 text".to_owned())?;
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines().map(str::trim) {
        match (&mut current, line) {
            (None, "-----BEGIN CERTIFICATE-----") => current = Some(String::new()),
            (None, l) if l.starts_with("-----BEGIN") => {
                return Err(format!("unexpected PEM block {l:?}"));
            }
            (None, _) => {}
            (Some(b), "-----END CERTIFICATE-----") => {
                blocks.push(std::mem::take(b));
                current = None;
            }
            (Some(_), l) if l.starts_with("-----") => return Err("malformed PEM block".into()),
            (Some(b), l) => b.push_str(l),
        }
    }
    if current.is_some() {
        return Err("unterminated PEM block".into());
    }
    let [block] = blocks.as_slice() else {
        return Err(format!(
            "expected exactly one certificate, found {}",
            blocks.len()
        ));
    };
    let der = base64_decode(block).ok_or_else(|| "invalid base64 in the certificate".to_owned())?;
    // A DER certificate is a SEQUENCE (0x30).
    if der.first() != Some(&0x30) || der.len() < 16 {
        return Err("the certificate is not DER".into());
    }
    Ok(der)
}

/// Strict standard base64 (RFC 4648 §4) with `=` padding; no whitespace (the caller joins lines).
#[must_use]
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let body_len = b
        .len()
        .checked_sub(b.iter().rev().take_while(|c| **c == b'=').count())?;
    let pad = b.len().checked_sub(body_len)?;
    let (body, padding) = b.split_at(body_len);
    if pad > 2 || padding.iter().any(|c| *c != b'=') {
        return None;
    }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in body {
        let v = ALPHABET.iter().position(|a| a == c)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        bits = bits.checked_add(6)?;
        if bits >= 8 {
            bits = bits.checked_sub(8)?;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
        acc &= (1u32 << bits).checked_sub(1)?;
    }
    // The leftover bits of a padded final group must be zero (canonical encoding).
    (acc == 0).then_some(out)
}

/// Whether shim will trust the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrollment {
    /// In `MokListRT` (`list` = `MokListRT`) or the firmware `db` (`list` = `db`), and in no deny
    /// list.
    Enrolled {
        /// Where it was found.
        list: &'static str,
    },
    /// In `MokListXRT` or `dbx` (exact DER): shim rejects anything it signed.
    Revoked {
        /// Where it was found.
        list: &'static str,
    },
    /// Not trusted yet, but queued in `MokNew` (`mokutil --import` done; confirm in MokManager
    /// at the next boot).
    Pending,
    /// Not trusted.
    NotEnrolled,
    /// A deciding variable could not be read; never treated as enrolled.
    Unknown(String),
}

impl Enrollment {
    /// The stable name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Enrolled { .. } => "enrolled",
            Self::Revoked { .. } => "revoked",
            Self::Pending => "pending",
            Self::NotEnrolled => "not_enrolled",
            Self::Unknown(_) => "unknown",
        }
    }

    /// The refusal code `ruki update` uses, or `None` when enrolled.
    #[must_use]
    pub fn refusal(&self) -> Option<&'static str> {
        match self {
            Self::Enrolled { .. } => None,
            Self::Revoked { .. } => Some("cert_revoked"),
            Self::Pending => Some("cert_enrollment_pending"),
            Self::NotEnrolled => Some("cert_not_enrolled"),
            Self::Unknown(_) => Some("cert_enrollment_unknown"),
        }
    }
}

fn contains(entries: &[SignatureEntry], der: &[u8]) -> bool {
    entries
        .iter()
        .any(|e| e.kind == SignatureType::X509 && e.data == der)
}

/// Reads `MokNew` (shim's queue of keys to enroll, written by `mokutil --import`).
#[must_use]
pub fn read_mok_new(vars: &dyn VarReader) -> Observation<Vec<SignatureEntry>> {
    let Ok(id) = VarId::new("MokNew", SHIM_LOCK) else {
        return Observation::Unknown("invalid variable name".into());
    };
    vars.read(&id)
        .and_then(|raw| match siglist::decode(&raw.data) {
            Ok(entries) => Observation::Present(entries),
            Err(e) => Observation::Invalid(format!("MokNew: {e}")),
        })
}

/// Decides whether shim trusts `der` (exact DER match against X.509 entries).
///
/// Deny lists first: an entry in `MokListXRT` or `dbx` is [`Enrollment::Revoked`]; a deny list
/// that cannot be read makes the result [`Enrollment::Unknown`]. Then `MokListRT`, then `db`.
/// A missing `MokListRT` (not booted through shim) is not enrollment. Certificate *hash* entries
/// in the deny lists (`x509_sha256`) are not evaluated (no TBS parser); documented limitation.
#[must_use]
pub fn enrollment(
    der: &[u8],
    trust: &TrustState,
    mok_new: &Observation<Vec<SignatureEntry>>,
) -> Enrollment {
    for (list, obs) in [("MokListXRT", &trust.mok_list_x), ("dbx", &trust.dbx)] {
        match obs {
            Observation::Present(e) if contains(e, der) => return Enrollment::Revoked { list },
            Observation::Present(_) | Observation::Missing => {}
            other => return Enrollment::Unknown(format!("{list}: {}", other.state())),
        }
    }
    for (list, obs) in [("MokListRT", &trust.mok_list), ("db", &trust.db)] {
        match obs {
            Observation::Present(e) if contains(e, der) => return Enrollment::Enrolled { list },
            Observation::Present(_) | Observation::Missing => {}
            other => return Enrollment::Unknown(format!("{list}: {}", other.state())),
        }
    }
    match mok_new {
        Observation::Present(e) if contains(e, der) => Enrollment::Pending,
        _ => Enrollment::NotEnrolled,
    }
}

/// Where `ruki key init` writes and what it runs (injectable for tests).
pub struct SetupHost {
    /// `/etc/ruki/ruki.conf`.
    pub config: PathBuf,
    /// `/etc/ruki/keys`.
    pub key_dir: PathBuf,
    /// The `openssl` CLI.
    pub openssl: PathBuf,
    /// The required owner of configuration and key material (0 in production).
    pub owner: u32,
}

impl SetupHost {
    /// The running system.
    #[must_use]
    pub fn host() -> Self {
        Self {
            config: PathBuf::from(config::CONFIG_PATH),
            key_dir: PathBuf::from(KEY_DIR),
            openssl: PathBuf::from(OPENSSL),
            owner: 0,
        }
    }
}

/// A `key init` / `key status` failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFailure {
    /// Stable code.
    pub code: &'static str,
    pub message: String,
    pub status: ExitStatus,
}

fn refuse(code: &'static str, message: impl Into<String>) -> KeyFailure {
    KeyFailure {
        code,
        message: message.into(),
        status: ExitStatus::Refused,
    }
}

fn fatal(code: &'static str, message: impl Into<String>) -> KeyFailure {
    KeyFailure {
        code,
        message: message.into(),
        status: ExitStatus::Fatal,
    }
}

/// The result of `ruki key init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCreated {
    /// The configuration written.
    pub config: RukiConfig,
    /// The configuration file.
    pub config_path: PathBuf,
    /// The DER certificate for `mokutil --import`.
    pub cert_der: PathBuf,
    /// The certificate subject common name.
    pub common_name: String,
    /// Whether the new key was recorded as a signer that has signed nothing yet (TPM2
    /// enrollment needs such a key); the error otherwise.
    pub signer_recorded: Result<(), String>,
}

fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

fn openssl_config(common_name: &str) -> String {
    // A self-signed CA:FALSE leaf for code signing (a leaf, never a CA).
    format!(
        "[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = leaf\n\n\
         [dn]\nCN = {common_name}\n\n\
         [leaf]\nbasicConstraints = critical,CA:FALSE\n\
         keyUsage = critical,digitalSignature\n\
         extendedKeyUsage = codeSigning\n\
         subjectKeyIdentifier = hash\n"
    )
}

fn run_openssl(
    runner: &dyn CommandRunner,
    openssl: &Path,
    work: &Path,
    step: &str,
    args: &[&Path],
    words: &[&str],
) -> Result<(), KeyFailure> {
    // Arguments are paths and fixed words only: never key material.
    let mut argv: Vec<std::ffi::OsString> = Vec::new();
    let mut paths = args.iter();
    for w in words {
        if *w == "{}" {
            let p = paths
                .next()
                .ok_or_else(|| fatal("internal_error", "missing path argument"))?;
            argv.push(p.as_os_str().to_owned());
        } else {
            argv.push((*w).into());
        }
    }
    let spec = CommandSpec {
        program: openssl.to_path_buf(),
        args: argv,
        env: vec![("PATH".into(), "/usr/bin:/usr/sbin".into())],
        stdout: work.join(format!("openssl-{step}.out")),
        stderr: work.join(format!("openssl-{step}.err")),
        timeout: Some(Duration::from_secs(120)),
        new_process_group: true,
    };
    match runner.run(&spec) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(fatal(
            "keygen_failed",
            format!(
                "openssl {step} failed ({}). See {}",
                o.status,
                spec.stderr.display()
            ),
        )),
        Err(e) => Err(fatal("keygen_failed", format!("openssl {step}: {e}"))),
    }
}

/// `ruki key init`: creates the dedicated signing key, its certificate (PEM and DER) and the
/// configuration. Refuses if any of them exists (never overwrites, never reuses other key
/// material). Generation happens in a new private directory `<key_dir>.new-<random>` that is
/// renamed to `<key_dir>` only when complete; the configuration is written last.
///
/// # Errors
///
/// [`KeyFailure`]: refused (11) before anything is created; fatal (1) after.
/// 12 random hex digits naming a key (certificate common name and rotated key directory).
fn new_tag() -> Result<String, KeyFailure> {
    let tag = rukibldr::BuildId::generate()
        .map_err(|e| fatal("random_unavailable", e.to_string()))?
        .to_string();
    Ok(tag.get(..12).unwrap_or(&tag).to_owned())
}

/// Generates a key and leaf certificate into a new private work directory next to `target` and
/// publishes it as `target` (which must not exist). Returns the common name and the PEM bytes.
fn generate(
    host: &SetupHost,
    runner: &dyn CommandRunner,
    target: &Path,
    short: &str,
) -> Result<(String, Vec<u8>), KeyFailure> {
    let common_name = format!("Ruki UKI signing {short}");
    let key_parent = target
        .parent()
        .ok_or_else(|| refuse("config_invalid", "the key directory has no parent"))?;
    let work = key_parent.join(format!(
        "{}.new-{short}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("keys")
    ));
    crate::setup_store::create_private_dir(&work).map_err(|e| fatal("setup_io_error", e))?;
    let cnf = work.join("openssl.cnf");
    crate::setup_store::write_new(&cnf, openssl_config(&common_name).as_bytes(), 0o600)
        .map_err(|e| fatal("setup_io_error", e))?;
    let key = work.join(KEY_FILE);
    let pem = work.join(CERT_FILE);
    let der = work.join(CERT_DER_FILE);
    let o = host.openssl.as_path();
    run_openssl(
        runner,
        o,
        &work,
        "req",
        &[&cnf, &key, &pem],
        &[
            "req", "-x509", "-config", "{}", "-newkey", "rsa:2048", "-noenc", "-sha256", "-days",
            VALID_DAYS, "-keyout", "{}", "-out", "{}",
        ],
    )?;
    run_openssl(
        runner,
        o,
        &work,
        "der",
        &[&pem, &der],
        &["x509", "-in", "{}", "-outform", "DER", "-out", "{}"],
    )?;
    let km = fs::symlink_metadata(&key)
        .map_err(|e| fatal("keygen_failed", format!("{}: {e}", key.display())))?;
    if !km.file_type().is_file() || km.mode() & 0o077 != 0 {
        return Err(fatal(
            "key_mode_unsafe",
            format!(
                "openssl created {} with the unsafe mode {:o}. Remove {}",
                key.display(),
                km.mode() & 0o7777,
                work.display()
            ),
        ));
    }
    let pem_bytes = fs::read(&pem).map_err(|e| fatal("keygen_failed", e.to_string()))?;
    let der_bytes = fs::read(&der).map_err(|e| fatal("keygen_failed", e.to_string()))?;
    let decoded = pem_certificate_der(&pem_bytes).map_err(|e| fatal("keygen_failed", e))?;
    if decoded != der_bytes {
        return Err(fatal(
            "keygen_failed",
            "the DER certificate differs from the PEM one",
        ));
    }
    crate::setup_store::publish_dir(&work, target).map_err(|e| fatal("setup_io_error", e))?;
    Ok((common_name, pem_bytes))
}

pub fn init(
    host: &SetupHost,
    state: &crate::state::StatePaths,
    runner: &dyn CommandRunner,
    is_root: bool,
) -> Result<KeyCreated, KeyFailure> {
    if !is_root {
        return Err(refuse("not_root", "`ruki key init` must be run as root"));
    }
    if exists(&host.config) {
        return Err(refuse(
            "config_exists",
            format!(
                "{} already exists and is not replaced",
                host.config.display()
            ),
        ));
    }
    if exists(&host.key_dir) {
        return Err(refuse(
            "key_material_exists",
            format!(
                "{} already exists and is not replaced",
                host.key_dir.display()
            ),
        ));
    }
    if !runner.program_exists(&host.openssl) {
        return Err(refuse(
            "openssl_missing",
            format!(
                "{} is not installed. Run `sudo dnf install openssl`",
                host.openssl.display()
            ),
        ));
    }
    let etc = host
        .config
        .parent()
        .ok_or_else(|| refuse("config_invalid", "the configuration path has no directory"))?;
    crate::setup_store::ensure_config_dir(etc, host.owner)
        .map_err(|e| fatal("setup_io_error", e))?;
    let tag = new_tag()?;
    let (common_name, pem_bytes) = generate(host, runner, &host.key_dir, &tag)?;
    let cfg = RukiConfig {
        signing_key: host.key_dir.join(KEY_FILE),
        signing_cert: host.key_dir.join(CERT_FILE),
        signing_cert_sha256: Sha256Digest::of_bytes(&pem_bytes),
        health: crate::config::HealthPolicy::default(),
        tpm: crate::config::TpmConfig::default(),
    };
    crate::setup_store::write_new(&host.config, config::render(&cfg).as_bytes(), 0o644)
        .map_err(|e| fatal("setup_io_error", e))?;
    let signer_recorded = StateLock::acquire(state, crate::install::LOCK_TIMEOUT)
        .map_err(|e| e.to_string())
        .and_then(|lock| record_new_signer(&lock, cfg.signing_cert_sha256));
    Ok(KeyCreated {
        cert_der: host.key_dir.join(CERT_DER_FILE),
        config: cfg,
        config_path: host.config.clone(),
        common_name,
        signer_recorded,
    })
}

/// Records a key `ruki key init` has just created as an active signer that has signed nothing
/// yet. The first UKI it signs without the TPM2 profile clears `hardened` (`ruki update`), so the
/// record stays true to the key's history. A key the ledger already knows is left as it is.
fn record_new_signer(lock: &StateLock, cert: Sha256Digest) -> Result<(), String> {
    let mut ledger = lock.open_ledger().map_err(|e| e.to_string())?;
    if ledger.signer(&cert).is_some() {
        return Ok(());
    }
    let base = ledger.generation;
    ledger.set_signer(SignerRecord {
        cert,
        hardened: true,
        phase: SignerPhase::Active,
    });
    lock.commit(base, &mut ledger).map_err(|e| e.to_string())
}

/// What `ruki key rotate` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rotation {
    /// A new key was generated and recorded as staged; the user must enroll it.
    Staged {
        /// Its directory.
        dir: PathBuf,
        /// The DER certificate for `mokutil --import`.
        der: PathBuf,
        pin: Sha256Digest,
        common_name: String,
    },
    /// A staged key exists but shim does not trust it yet.
    Waiting {
        /// Its directory.
        dir: PathBuf,
        /// The DER certificate.
        der: PathBuf,
        /// Its enrollment state.
        enrollment: Enrollment,
    },
    /// The staged key is enrolled and is now the configured key.
    Activated {
        /// The previous pin.
        old: Sha256Digest,
        /// The new pin.
        new: Sha256Digest,
        /// The new key directory.
        dir: PathBuf,
        /// The previous key directory (kept; remove it once no build signed with it remains).
        old_dir: PathBuf,
    },
}

/// The directory of a staged key: `keys-<first 12 hex digits of the build-id tag>`.
fn staged_dirs(etc: &Path) -> Vec<PathBuf> {
    fs::read_dir(etc)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("keys-") && !n.contains(".new-"))
                        && p.is_dir()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn cert_pin(dir: &Path) -> Option<Sha256Digest> {
    let bytes = fs::read(dir.join(CERT_FILE)).ok()?;
    Some(Sha256Digest::of_bytes(&bytes))
}

/// `ruki key rotate`: the first run generates a new key into its own directory and records it as
/// staged (the configured key keeps signing); once the user has enrolled it with `mokutil
/// --import` and MokManager, the next run makes it the configured key by replacing
/// `/etc/ruki/ruki.conf` atomically. Nothing is deleted.
pub(crate) fn rotate(env: &crate::Environment) -> Result<Rotation, KeyFailure> {
    let host = &env.setup;
    if crate::install::check_root(env).is_err() {
        return Err(refuse("not_root", "`ruki key rotate` must be run as root"));
    }
    let text = fs::read_to_string(&host.config).map_err(|e| {
        refuse(
            "config_missing",
            format!(
                "{} could not be read: {e}. Run `sudo ruki key init` first",
                host.config.display()
            ),
        )
    })?;
    let cfg =
        config::load(&host.config, host.owner).map_err(|e| refuse(e.code(), e.to_string()))?;
    let lock = StateLock::acquire(&env.state, crate::install::LOCK_TIMEOUT)
        .map_err(|e| fatal("lock_unavailable", e.to_string()))?;
    let state_err = |e: crate::state::StateError| fatal("state_error", e.to_string());
    let mut ledger = lock.open_ledger().map_err(state_err)?;
    let base = ledger.generation;
    let etc = host
        .config
        .parent()
        .ok_or_else(|| refuse("config_invalid", "the configuration path has no directory"))?;
    let staged: Vec<Sha256Digest> = ledger
        .signers()
        .filter(|s| s.phase == SignerPhase::Staged)
        .map(|s| s.cert)
        .collect();
    match staged.as_slice() {
        [] => {
            if !env.sign.runner.program_exists(&host.openssl) {
                return Err(refuse(
                    "openssl_missing",
                    format!(
                        "{} is not installed. Run `sudo dnf install openssl`",
                        host.openssl.display()
                    ),
                ));
            }
            let tag = new_tag()?;
            let dir = etc.join(format!("keys-{tag}"));
            let (common_name, pem) = generate(host, env.sign.runner.as_ref(), &dir, &tag)?;
            let pin = Sha256Digest::of_bytes(&pem);
            ledger.set_signer(SignerRecord {
                cert: pin,
                hardened: true,
                phase: SignerPhase::Staged,
            });
            lock.commit(base, &mut ledger).map_err(state_err)?;
            Ok(Rotation::Staged {
                der: dir.join(CERT_DER_FILE),
                dir,
                pin,
                common_name,
            })
        }
        [pin] => {
            let dir = staged_dirs(etc)
                .into_iter()
                .find(|d| cert_pin(d) == Some(*pin))
                .ok_or_else(|| {
                    refuse(
                        "staged_key_missing",
                        format!(
                            "the new signing key {pin} was not found in {}",
                            etc.display()
                        ),
                    )
                })?;
            let next = RukiConfig {
                signing_key: dir.join(KEY_FILE),
                signing_cert: dir.join(CERT_FILE),
                signing_cert_sha256: *pin,
                ..cfg.clone()
            };
            let checked =
                check_material(&next, host.owner).map_err(|e| refuse(e.code, e.message))?;
            let vars = env.vars.as_ref();
            let state = enrollment(&checked.der, &TrustState::read(vars), &read_mok_new(vars));
            if !matches!(state, Enrollment::Enrolled { .. }) {
                return Ok(Rotation::Waiting {
                    der: dir.join(CERT_DER_FILE),
                    dir,
                    enrollment: state,
                });
            }
            let new_text = config::with_signing(&text, &next.signing_key, &next.signing_cert, pin)
                .map_err(|e| fatal("config_invalid", e.to_string()))?;
            let tmp = etc.join(format!(
                "ruki.conf.new-{}",
                pin.to_string().get(..12).unwrap_or("x")
            ));
            crate::setup_store::write_new(&tmp, new_text.as_bytes(), 0o644)
                .map_err(|e| fatal("setup_io_error", e))?;
            crate::setup_store::replace_config(&tmp, &host.config)
                .map_err(|e| fatal("setup_io_error", e))?;
            let old = cfg.signing_cert_sha256;
            let old_hardened = ledger.signer(&old).is_some_and(|s| s.hardened);
            ledger.set_signer(SignerRecord {
                cert: old,
                hardened: old_hardened,
                phase: SignerPhase::Retired,
            });
            let hardened = ledger.signer(pin).is_none_or(|s| s.hardened);
            ledger.set_signer(SignerRecord {
                cert: *pin,
                hardened,
                phase: SignerPhase::Active,
            });
            lock.commit(base, &mut ledger).map_err(state_err)?;
            Ok(Rotation::Activated {
                old,
                new: *pin,
                old_dir: cfg
                    .signing_key
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default(),
                dir,
            })
        }
        _ => Err(refuse(
            "several_staged_keys",
            "more than one new signing key is recorded",
        )),
    }
}

pub(crate) fn rotate_json(o: &Result<Rotation, KeyFailure>) -> Vec<(&'static str, Json)> {
    match o {
        Ok(Rotation::Staged {
            dir,
            der,
            pin,
            common_name,
        }) => vec![
            ("phase", Json::str("staged")),
            ("dir", Json::str(dir.display().to_string())),
            ("signing_cert_sha256", Json::str(pin.to_string())),
            ("common_name", Json::str(common_name.clone())),
            ("next_step", Json::str(mokutil_command(der))),
        ],
        Ok(Rotation::Waiting {
            dir,
            der,
            enrollment,
        }) => vec![
            ("phase", Json::str("waiting")),
            ("dir", Json::str(dir.display().to_string())),
            ("enrollment", Json::str(enrollment.name())),
            ("next_step", Json::str(mokutil_command(der))),
        ],
        Ok(Rotation::Activated {
            old,
            new,
            dir,
            old_dir,
        }) => vec![
            ("phase", Json::str("activated")),
            ("old_signing_cert_sha256", Json::str(old.to_string())),
            ("signing_cert_sha256", Json::str(new.to_string())),
            ("dir", Json::str(dir.display().to_string())),
            ("old_dir", Json::str(old_dir.display().to_string())),
        ],
        Err(f) => vec![(
            "error",
            Json::Object(vec![
                ("code", Json::str(f.code)),
                ("message", Json::str(f.message.clone())),
            ]),
        )],
    }
}

pub(crate) fn rotate_human(o: &Result<Rotation, KeyFailure>) -> String {
    match o {
        Ok(Rotation::Staged {
            dir,
            der,
            pin,
            common_name,
        }) => {
            let mut f = Fields::default();
            f.add("Directory", dir.display().to_string())
                .add("PIN", format!("{pin} (SHA-256)"));
            format!(
                "Created a new signing key (\"{common_name}\"). The current key stays in use for now.\n\
                 {}\n\
                 Enroll the new certificate, reboot, then run `sudo ruki key rotate` again:\n  {}\n",
                f.render(),
                enroll_command(der)
            )
        }
        Ok(Rotation::Waiting {
            der, enrollment, ..
        }) => match enrollment {
            Enrollment::Pending => "The new certificate is waiting for confirmation. Reboot, \
                 confirm it in MokManager, then run `sudo ruki key rotate` again.\n"
                .to_owned(),
            Enrollment::Revoked { list } => output::error(&format!(
                "the new certificate is revoked ({list}) and cannot be used"
            )),
            Enrollment::Unknown(why) => {
                output::error(&format!("the Secure Boot keys could not be read: {why}"))
            }
            Enrollment::NotEnrolled | Enrollment::Enrolled { .. } => format!(
                "The new certificate is not enrolled yet. Enroll it, reboot, then run \
                 `sudo ruki key rotate` again:\n  {}\n",
                enroll_command(der)
            ),
        },
        Ok(Rotation::Activated { dir, old_dir, .. }) => {
            let mut f = Fields::default();
            f.add("Key", dir.display().to_string())
                .add("Previous key", format!("{} (kept)", old_dir.display()));
            format!(
                "The new signing key is in use.\n{}\n\
                 Run `sudo ruki update` to build a UKI with it, then reboot.\n\
                 If TPM2 unlocking is enrolled, the next boot asks for the passphrase. Run \
                 `sudo ruki tpm reseal` once the new UKI is the default.\n",
                f.render()
            )
        }
        Err(f) => output::error(&f.message),
    }
}

/// The result of `ruki key status` (read-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStatus {
    /// The configuration, or why it is unusable.
    pub config: Result<RukiConfig, ConfigError>,
    /// The key material check (when the configuration loaded).
    pub material: Option<Result<CheckedCert, KeyError>>,
    /// The enrollment (when the certificate was checked).
    pub enrollment: Option<Enrollment>,
}

impl KeyStatus {
    /// 0 when configured, safe and enrolled; 3 otherwise (a status command never refuses).
    #[must_use]
    pub fn status(&self) -> ExitStatus {
        match (&self.config, &self.material, &self.enrollment) {
            (Ok(_), Some(Ok(_)), Some(Enrollment::Enrolled { .. })) => ExitStatus::Success,
            _ => ExitStatus::Warnings,
        }
    }
}

/// `ruki key status`.
#[must_use]
pub fn status(host: &SetupHost, vars: &dyn VarReader) -> KeyStatus {
    let config = config::load(&host.config, host.owner);
    let material = config.as_ref().ok().map(|c| check_material(c, host.owner));
    let enrollment = match &material {
        Some(Ok(c)) => Some(enrollment(
            &c.der,
            &TrustState::read(vars),
            &read_mok_new(vars),
        )),
        _ => None,
    };
    KeyStatus {
        config,
        material,
        enrollment,
    }
}

use crate::json::Json;

fn mokutil_command(der: &Path) -> String {
    format!("mokutil --import {}", der.display())
}

/// [`mokutil_command`] as the user types it.
fn enroll_command(der: &Path) -> String {
    format!("sudo {}", mokutil_command(der))
}

pub(crate) fn init_json(o: &Result<KeyCreated, KeyFailure>) -> Vec<(&'static str, Json)> {
    match o {
        Ok(k) => vec![
            ("created", Json::Bool(true)),
            ("config", Json::str(k.config_path.display().to_string())),
            (
                "signing_key",
                Json::str(k.config.signing_key.display().to_string()),
            ),
            (
                "signing_cert",
                Json::str(k.config.signing_cert.display().to_string()),
            ),
            (
                "signing_cert_der",
                Json::str(k.cert_der.display().to_string()),
            ),
            (
                "signing_cert_sha256",
                Json::str(k.config.signing_cert_sha256.to_string()),
            ),
            ("common_name", Json::str(k.common_name.clone())),
            ("signer_recorded", Json::Bool(k.signer_recorded.is_ok())),
            ("enrolled", Json::Bool(false)),
            ("next_step", Json::str(mokutil_command(&k.cert_der))),
            ("error", Json::Null),
        ],
        Err(f) => vec![
            ("created", Json::Bool(false)),
            (
                "error",
                Json::Object(vec![
                    ("code", Json::str(f.code)),
                    ("message", Json::str(f.message.clone())),
                ]),
            ),
        ],
    }
}

pub(crate) fn init_human(o: &Result<KeyCreated, KeyFailure>) -> String {
    let k = match o {
        Ok(k) => k,
        Err(f) => return output::error(&f.message),
    };
    let mut f = Fields::default();
    f.add(
        "Key",
        format!("{} (private, root only)", k.config.signing_key.display()),
    )
    .add("Certificate", k.config.signing_cert.display().to_string())
    .add("DER", k.cert_der.display().to_string())
    .add("PIN", format!("{} (SHA-256)", k.config.signing_cert_sha256))
    .add("Configuration", k.config_path.display().to_string());
    let mut s = format!(
        "Created the Ruki UKI signing key (\"{}\").\n{}\n\
         Enroll the certificate and reboot before you run `ruki update`:\n  {}\n",
        k.common_name,
        f.render(),
        enroll_command(&k.cert_der)
    );
    if let Err(e) = &k.signer_recorded {
        s.push_str(&output::lines(&[(
            output::Level::Warning,
            format!(
                "The key was not recorded in Ruki's state: {e}. TPM2 unlocking will need \
                 `sudo ruki key rotate` first."
            ),
        )]));
    }
    s
}

pub(crate) fn status_json(st: &KeyStatus) -> Vec<(&'static str, Json)> {
    let err = |code: &str, msg: String| {
        Json::Object(vec![("code", Json::str(code)), ("message", Json::str(msg))])
    };
    vec![
        (
            "config",
            match &st.config {
                Ok(c) => Json::Object(vec![
                    ("state", Json::str("valid")),
                    (
                        "signing_key",
                        Json::str(c.signing_key.display().to_string()),
                    ),
                    (
                        "signing_cert",
                        Json::str(c.signing_cert.display().to_string()),
                    ),
                    (
                        "signing_cert_sha256",
                        Json::str(c.signing_cert_sha256.to_string()),
                    ),
                ]),
                Err(e) => Json::Object(vec![
                    ("state", Json::str("unusable")),
                    ("error", err(e.code(), e.to_string())),
                ]),
            },
        ),
        (
            "key_material",
            match &st.material {
                None => Json::Null,
                Some(Ok(_)) => Json::Object(vec![("state", Json::str("valid"))]),
                Some(Err(e)) => Json::Object(vec![
                    ("state", Json::str("unusable")),
                    ("error", err(e.code, e.message.clone())),
                ]),
            },
        ),
        (
            "enrollment",
            match &st.enrollment {
                None => Json::Null,
                Some(e) => Json::Object(vec![
                    ("state", Json::str(e.name())),
                    (
                        "list",
                        match e {
                            Enrollment::Enrolled { list } | Enrollment::Revoked { list } => {
                                Json::str(*list)
                            }
                            _ => Json::Null,
                        },
                    ),
                    (
                        "detail",
                        match e {
                            Enrollment::Unknown(why) => Json::str(why.clone()),
                            _ => Json::Null,
                        },
                    ),
                ]),
            },
        ),
    ]
}

pub(crate) fn status_human(st: &KeyStatus) -> String {
    let c = match &st.config {
        Ok(c) => c,
        Err(e) => {
            return format!(
                "Signing key: Not usable\n\n{}",
                output::error(&e.to_string())
            );
        }
    };
    let mut next = String::new();
    let (verdict, enrollment) = match (&st.material, &st.enrollment) {
        (Some(Err(e)), _) => {
            next = output::error(&e.message);
            ("Not usable", None)
        }
        (_, Some(Enrollment::Enrolled { list })) => ("Ready", Some(format!("Enrolled ({list})"))),
        (_, Some(Enrollment::Pending)) => {
            next = "Reboot and confirm the certificate in MokManager.\n".into();
            ("Not enrolled", Some("Waiting for confirmation".to_owned()))
        }
        (_, Some(Enrollment::Revoked { list })) => {
            next = "Create a new key with `sudo ruki key rotate`.\n".into();
            ("Revoked", Some(format!("Revoked ({list})")))
        }
        (_, Some(Enrollment::Unknown(why))) => (
            "Unknown",
            Some(format!(
                "Unknown, the Secure Boot keys could not be read: {why}"
            )),
        ),
        (_, Some(Enrollment::NotEnrolled) | None) => {
            next = format!(
                "Enroll the certificate and reboot before you run `ruki update`:\n  {}\n",
                enroll_command(&c.signing_cert.with_file_name(CERT_DER_FILE))
            );
            ("Not enrolled", Some("Not enrolled".to_owned()))
        }
    };
    let mut f = Fields::default();
    f.add("Key", c.signing_key.display().to_string())
        .add("Certificate", c.signing_cert.display().to_string())
        .add("PIN", format!("{} (SHA-256)", c.signing_cert_sha256));
    if let Some(e) = enrollment {
        f.add("Secure Boot", e);
    }
    format!(
        "Signing key: {verdict}\n\n{}{}{next}",
        f.render(),
        if next.is_empty() { "" } else { "\n" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rukibootmgr::guid::Guid;

    #[test]
    fn base64_is_strict() {
        assert_eq!(base64_decode("TWFu").unwrap(), b"Man");
        assert_eq!(base64_decode("TWE=").unwrap(), b"Ma");
        assert_eq!(base64_decode("TQ==").unwrap(), b"M");
        for bad in ["", "TWF", "TW=u", "T===", "TQ==TWFu", "TWF*", "TWFu\n"] {
            assert!(base64_decode(bad).is_none(), "{bad:?}");
        }
    }

    fn pem(der_b64: &str) -> Vec<u8> {
        format!("-----BEGIN CERTIFICATE-----\n{der_b64}\n-----END CERTIFICATE-----\n").into_bytes()
    }

    // 0x30 + 17 bytes, base64.
    const DER_B64: &str = "MBEAAQIDBAUGBwgJCgsMDQ4PEA==";

    #[test]
    fn pem_needs_exactly_one_well_formed_certificate() {
        let der = pem_certificate_der(&pem(DER_B64)).unwrap();
        assert_eq!(der[0], 0x30);
        assert_eq!(der.len(), 19);
        let two = [pem(DER_B64), pem(DER_B64)].concat();
        assert!(
            pem_certificate_der(&two)
                .unwrap_err()
                .contains("exactly one")
        );
        assert!(
            pem_certificate_der(b"none")
                .unwrap_err()
                .contains("exactly one")
        );
        assert!(
            pem_certificate_der(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
                .is_err()
        );
        assert!(
            pem_certificate_der(&pem("QUFBQQ=="))
                .unwrap_err()
                .contains("not DER")
        );
        assert!(pem_certificate_der(b"-----BEGIN CERTIFICATE-----\nMBE=\n").is_err());
    }

    fn entry(der: &[u8]) -> SignatureEntry {
        SignatureEntry {
            kind: SignatureType::X509,
            owner: Guid::from_bytes([0; 16]),
            data: der.to_vec(),
        }
    }

    fn trust() -> TrustState {
        TrustState {
            db: Observation::Present(vec![]),
            dbx: Observation::Present(vec![]),
            mok_list: Observation::Present(vec![entry(b"vendor")]),
            mok_list_x: Observation::Missing,
            mok_list_trusted: Observation::Missing,
            sbat_level: Observation::Missing,
            mok_sb_state: Observation::Missing,
        }
    }

    #[test]
    fn enrollment_is_fail_closed() {
        let me = b"my-der".as_slice();
        let none = Observation::Missing;
        assert_eq!(enrollment(me, &trust(), &none), Enrollment::NotEnrolled);
        let mut t = trust();
        t.mok_list = Observation::Present(vec![entry(b"vendor"), entry(me)]);
        assert_eq!(
            enrollment(me, &t, &none),
            Enrollment::Enrolled { list: "MokListRT" }
        );
        assert_eq!(enrollment(me, &t, &none).refusal(), None);
        // Revocation wins over enrollment.
        t.mok_list_x = Observation::Present(vec![entry(me)]);
        assert_eq!(
            enrollment(me, &t, &none),
            Enrollment::Revoked { list: "MokListXRT" }
        );
        // An unreadable deny or allow list is never "enrolled".
        let mut t = trust();
        t.dbx = Observation::Unknown("io".into());
        assert_eq!(enrollment(me, &t, &none).name(), "unknown");
        let mut t = trust();
        t.mok_list = Observation::Invalid("bad".into());
        assert_eq!(
            enrollment(me, &t, &none).refusal(),
            Some("cert_enrollment_unknown")
        );
        // Not booted through shim: no MokListRT is not enrollment.
        let mut t = trust();
        t.mok_list = Observation::Missing;
        assert_eq!(enrollment(me, &t, &none), Enrollment::NotEnrolled);
        // In db (firmware) counts; queued in MokNew is only pending.
        let mut t = trust();
        t.db = Observation::Present(vec![entry(me)]);
        assert_eq!(
            enrollment(me, &t, &none),
            Enrollment::Enrolled { list: "db" }
        );
        let queued = Observation::Present(vec![entry(me)]);
        assert_eq!(enrollment(me, &trust(), &queued), Enrollment::Pending);
        assert_eq!(
            enrollment(me, &trust(), &queued).refusal(),
            Some("cert_enrollment_pending")
        );
        // A different certificate is not enrolled.
        let mut t = trust();
        t.mok_list = Observation::Present(vec![entry(b"other")]);
        assert_eq!(enrollment(me, &t, &none), Enrollment::NotEnrolled);
    }

    #[test]
    fn key_init_shows_the_files_and_the_one_next_step() {
        let k = KeyCreated {
            config: RukiConfig {
                signing_key: "/etc/ruki/keys/uki-signing.key".into(),
                signing_cert: "/etc/ruki/keys/uki-signing.crt".into(),
                signing_cert_sha256: Sha256Digest::from_bytes([0x90; 32]),
                health: crate::config::HealthPolicy::default(),
                tpm: crate::config::TpmConfig::default(),
            },
            config_path: "/etc/ruki/ruki.conf".into(),
            cert_der: "/etc/ruki/keys/uki-signing.der".into(),
            common_name: "Ruki UKI signing 55f5390d48e3".into(),
            signer_recorded: Ok(()),
        };
        assert_eq!(
            init_human(&Ok(k.clone())),
            format!(
                "Created the Ruki UKI signing key (\"Ruki UKI signing 55f5390d48e3\").\n\
                 \x20 Key:            /etc/ruki/keys/uki-signing.key (private, root only)\n\
                 \x20 Certificate:    /etc/ruki/keys/uki-signing.crt\n\
                 \x20 DER:            /etc/ruki/keys/uki-signing.der\n\
                 \x20 PIN:            {} (SHA-256)\n\
                 \x20 Configuration:  /etc/ruki/ruki.conf\n\
                 \n\
                 Enroll the certificate and reboot before you run `ruki update`:\n\
                 \x20 sudo mokutil --import /etc/ruki/keys/uki-signing.der\n",
                "90".repeat(32)
            )
        );
        // A key that could not be recorded is a problem for the TPM2 enrollment: still shown.
        let text = init_human(&Ok(KeyCreated {
            signer_recorded: Err("disk full".into()),
            ..k
        }));
        assert!(
            text.contains("\nWarning: The key was not recorded"),
            "{text}"
        );
    }

    #[test]
    fn a_new_key_is_recorded_as_a_signer_that_has_signed_nothing() {
        use crate::state::StatePaths;
        use crate::state::store::Policy;
        let dir = tempfile::tempdir().unwrap();
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let paths = StatePaths {
            dir: dir.path().join("lib"),
            lock_dir: dir.path().join("run"),
        };
        let lock =
            StateLock::acquire_with(&paths, Policy::test_owner(uid), Duration::ZERO).unwrap();
        let cert = Sha256Digest::from_bytes([1; 32]);
        record_new_signer(&lock, cert).unwrap();
        let s = lock.open_ledger().unwrap().signer(&cert).cloned().unwrap();
        assert!(s.hardened && s.phase == SignerPhase::Active);
        // A key the ledger already knows keeps its history.
        let mut l = lock.open_ledger().unwrap();
        let base = l.generation;
        l.set_signer(SignerRecord {
            cert,
            hardened: false,
            phase: SignerPhase::Active,
        });
        lock.commit(base, &mut l).unwrap();
        record_new_signer(&lock, cert).unwrap();
        assert!(!lock.open_ledger().unwrap().signer(&cert).unwrap().hardened);
    }
}
