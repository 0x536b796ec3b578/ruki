//! `ruki key init`, `ruki key status` and `ruki update` refusals through the CLI; `openssl` is a
//! fake that writes the files the real one writes.

use std::cell::RefCell;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use ruki::{Environment, ExitStatus, SetupHost, SignHost};
use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind};
use rukibootmgr::system::SystemRoot;
use rukibootmgr::trust::SHIM_LOCK;
use rukibootmgr::vars::{MemoryReader, VarId};
use serde_json::Value;

/// 0x30 + 18 bytes.
const DER_B64: &str = "MBEAAQIDBAUGBwgJCgsMDQ4PEA==";

fn der() -> Vec<u8> {
    vec![
        0x30, 0x11, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10,
    ]
}

/// A fake `openssl`: `req` writes the key (with `key_mode`) and a PEM certificate, `x509` writes
/// the DER form. It records every argument list so tests can check that no key material is
/// passed on the command line.
struct FakeOpenssl {
    exists: bool,
    key_mode: u32,
    calls: Rc<RefCell<Vec<Vec<String>>>>,
}

fn arg_after(args: &[String], flag: &str) -> PathBuf {
    let i = args.iter().position(|a| a == flag).unwrap();
    PathBuf::from(&args[i + 1])
}

impl CommandRunner for FakeOpenssl {
    fn program_exists(&self, program: &Path) -> bool {
        self.exists && program.ends_with("openssl")
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        self.calls.borrow_mut().push(args.clone());
        fs::write(&spec.stdout, b"").unwrap();
        fs::write(&spec.stderr, b"").unwrap();
        match args[0].as_str() {
            "req" => {
                let mut k = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(self.key_mode)
                    .open(arg_after(&args, "-keyout"))
                    .unwrap();
                k.write_all(b"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n")
                    .unwrap();
                let pem =
                    format!("-----BEGIN CERTIFICATE-----\n{DER_B64}\n-----END CERTIFICATE-----\n");
                fs::write(arg_after(&args, "-out"), pem).unwrap();
            }
            "x509" => fs::write(arg_after(&args, "-out"), der()).unwrap(),
            other => panic!("unexpected openssl {other}"),
        }
        Ok(CommandOutcome {
            status: ExitKind::Code(0),
            elapsed: Duration::ZERO,
            timed_out: false,
        })
    }
}

struct World {
    dir: tempfile::TempDir,
    uid: u32,
    calls: Rc<RefCell<Vec<Vec<String>>>>,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let uid = fs::metadata(dir.path()).unwrap().uid();
    fs::create_dir_all(dir.path().join("etc")).unwrap();
    fs::set_permissions(dir.path().join("etc"), fs::Permissions::from_mode(0o755)).unwrap();
    World {
        dir,
        uid,
        calls: Rc::new(RefCell::new(Vec::new())),
    }
}

impl World {
    fn p(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn env(&self, uid: u32, openssl: bool, key_mode: u32, vars: MemoryReader) -> Environment {
        let status = self.p(format!("status-{uid}").as_str());
        fs::write(
            &status,
            format!("Name:\truki\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        Environment::new(SystemRoot::with_root(self.dir.path()), Box::new(vars))
            .with_sign_host(SignHost {
                runner: Box::new(FakeOpenssl {
                    exists: openssl,
                    key_mode,
                    calls: Rc::clone(&self.calls),
                }),
                proc_status: status,
            })
            .with_setup_host(SetupHost {
                config: self.p("etc/ruki/ruki.conf"),
                key_dir: self.p("etc/ruki/keys"),
                openssl: PathBuf::from("/usr/bin/openssl"),
                owner: self.uid,
            })
    }

    fn run(&self, env: &Environment, args: &[&str]) -> (ExitStatus, Value, String) {
        let mut argv = vec!["ruki"];
        argv.extend_from_slice(args);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut json_argv = argv.clone();
        json_argv.push("--json");
        let st = ruki::run(json_argv, env, &mut out, &mut err);
        let v: Value = serde_json::from_slice(&out).unwrap_or(Value::Null);
        (st, v, String::from_utf8_lossy(&err).into_owned())
    }
}

fn x509_list(der: &[u8]) -> Vec<u8> {
    let size = 28 + 16 + der.len();
    let mut v = rukibootmgr::siglist::CERT_X509.as_bytes().to_vec();
    v.extend_from_slice(&(size as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&((16 + der.len()) as u32).to_le_bytes());
    v.extend_from_slice(&[0u8; 16]);
    v.extend_from_slice(der);
    v
}

#[test]
fn key_init_creates_key_cert_and_config_and_never_enrolls_the_certificate() {
    let w = world();
    let env = w.env(0, true, 0o600, MemoryReader::new());
    let (st, v, _) = w.run(&env, &["key", "init"]);
    assert_eq!(st, ExitStatus::Success, "{v}");
    assert_eq!(v["command"], "key init");
    assert_eq!(v["read_only"], false);
    assert_eq!(v["enrolled"], false);
    // The fixture's state directory is not root-owned, so the new key cannot be recorded here;
    // key creation still succeeds (the recording itself is covered by the keys unit tests).
    assert_eq!(v["signer_recorded"], false);
    let key_dir = w.p("etc/ruki/keys");
    let m = fs::metadata(&key_dir).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o700);
    assert_eq!(
        fs::metadata(key_dir.join("uki-signing.key"))
            .unwrap()
            .mode()
            & 0o077,
        0
    );
    assert_eq!(fs::read(key_dir.join("uki-signing.der")).unwrap(), der());
    // The configuration pins the certificate file and names the paths; never key material.
    let conf = fs::read_to_string(w.p("etc/ruki/ruki.conf")).unwrap();
    let pem = fs::read(key_dir.join("uki-signing.crt")).unwrap();
    assert!(conf.contains(&rukibldr::Sha256Digest::of_bytes(&pem).to_string()));
    assert!(!conf.contains("SECRET"));
    assert_eq!(
        v["signing_cert_sha256"],
        rukibldr::Sha256Digest::of_bytes(&pem).to_string()
    );
    assert!(
        v["next_step"]
            .as_str()
            .unwrap()
            .starts_with("mokutil --import ")
    );
    assert!(
        !v.to_string().contains("SECRET"),
        "key content never reported"
    );
    // openssl got paths and fixed words only, and wrote the key itself.
    let calls = w.calls.borrow().clone();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().flatten().all(|a| !a.contains("SECRET")));
    assert!(calls[0].contains(&"-noenc".to_owned()));
    assert!(calls[0].contains(&"rsa:2048".to_owned()));
    let cnf = fs::read_to_string(key_dir.join("openssl.cnf")).unwrap();
    assert!(cnf.contains("basicConstraints = critical,CA:FALSE"));
    assert!(cnf.contains("extendedKeyUsage = codeSigning"));
    // A second init refuses and changes nothing.
    let before = fs::read(key_dir.join("uki-signing.crt")).unwrap();
    let (st, v, _) = w.run(&env, &["key", "init"]);
    assert_eq!(st, ExitStatus::Refused);
    assert_eq!(v["error"]["code"], "config_exists");
    assert_eq!(fs::read(key_dir.join("uki-signing.crt")).unwrap(), before);
    assert_eq!(w.calls.borrow().len(), 2, "no tool started");
}

#[test]
fn key_init_refusals_create_nothing() {
    // Not root.
    let w = world();
    let (st, v, _) = w.run(
        &w.env(1000, true, 0o600, MemoryReader::new()),
        &["key", "init"],
    );
    assert_eq!(
        (st, v["error"]["code"].clone()),
        (ExitStatus::Refused, "not_root".into())
    );
    assert!(!w.p("etc/ruki").exists());
    // openssl missing.
    let (st, v, _) = w.run(
        &w.env(0, false, 0o600, MemoryReader::new()),
        &["key", "init"],
    );
    assert_eq!(st, ExitStatus::Refused);
    assert_eq!(v["error"]["code"], "openssl_missing");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("dnf install openssl")
    );
    assert!(!w.p("etc/ruki").exists());
    // Existing key material is never replaced or reused.
    fs::create_dir_all(w.p("etc/ruki/keys")).unwrap();
    let (st, v, _) = w.run(
        &w.env(0, true, 0o600, MemoryReader::new()),
        &["key", "init"],
    );
    assert_eq!(st, ExitStatus::Refused);
    assert_eq!(v["error"]["code"], "key_material_exists");
    assert!(w.calls.borrow().is_empty());
}

#[test]
fn a_key_written_with_unsafe_permissions_is_never_published() {
    let w = world();
    let (st, v, _) = w.run(
        &w.env(0, true, 0o644, MemoryReader::new()),
        &["key", "init"],
    );
    assert_eq!(st, ExitStatus::Fatal);
    assert_eq!(v["error"]["code"], "key_mode_unsafe");
    assert!(!w.p("etc/ruki/keys").exists(), "not published");
    assert!(!w.p("etc/ruki/ruki.conf").exists(), "no configuration");
}

#[test]
fn key_status_reports_enrollment_without_refusing() {
    let w = world();
    let (st, v, _) = w.run(
        &w.env(0, true, 0o600, MemoryReader::new()),
        &["key", "status"],
    );
    assert_eq!(st, ExitStatus::Warnings);
    assert_eq!(v["read_only"], true);
    assert_eq!(v["config"]["error"]["code"], "config_missing");
    w.run(
        &w.env(0, true, 0o600, MemoryReader::new()),
        &["key", "init"],
    );
    let (st, v, _) = w.run(
        &w.env(0, true, 0o600, MemoryReader::new()),
        &["key", "status"],
    );
    assert_eq!(st, ExitStatus::Warnings);
    assert_eq!(v["key_material"]["state"], "valid");
    assert_eq!(v["enrollment"]["state"], "not_enrolled");
    let queued = MemoryReader::new().with_var(
        VarId::new("MokNew", SHIM_LOCK).unwrap(),
        7,
        &x509_list(&der()),
    );
    let (_, v, _) = w.run(&w.env(0, true, 0o600, queued), &["key", "status"]);
    assert_eq!(v["enrollment"]["state"], "pending");
    let enrolled = MemoryReader::new().with_var(
        VarId::new("MokListRT", SHIM_LOCK).unwrap(),
        6,
        &x509_list(&der()),
    );
    let (st, v, _) = w.run(&w.env(0, true, 0o600, enrolled), &["key", "status"]);
    assert_eq!(st, ExitStatus::Success);
    assert_eq!(v["enrollment"]["state"], "enrolled");
    assert_eq!(v["enrollment"]["list"], "MokListRT");
}

#[test]
fn update_refusals_before_the_lock() {
    let w = world();
    // Not root: refused before anything, nothing created.
    let (st, v, _) = w.run(
        &w.env(1000, true, 0o600, MemoryReader::new()),
        &["update", "--kver", "7.3.6-300.fc45.x86_64"],
    );
    assert_eq!(st, ExitStatus::Refused);
    assert_eq!(v["command"], "update");
    assert_eq!(v["read_only"], false);
    assert_eq!(v["updated"], false);
    assert_eq!(v["firmware_changed"], false);
    assert_eq!(v["error"]["code"], "not_root");
    assert_ne!(v["error"]["recorded"], true);
    assert!(!w.p("var/lib/ruki").exists());
    // Without --kver the newest installed kernel is used (here it is refused later, for the
    // missing ESP): no usage error.
    let (st, v, _) = w.run(&w.env(0, true, 0o600, MemoryReader::new()), &["update"]);
    assert_eq!(st, ExitStatus::Refused);
    assert_eq!(v["updated"], false);
    assert!(v["error"]["code"].is_string());
    // A malformed --kver is still a usage error.
    let (st, _, _) = w.run(
        &w.env(0, true, 0o600, MemoryReader::new()),
        &["update", "--kver", "../x"],
    );
    assert_eq!(st, ExitStatus::InvalidInput);
}
