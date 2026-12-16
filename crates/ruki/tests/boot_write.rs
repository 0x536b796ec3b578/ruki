//! `ruki boot …` through the CLI: parsing, the JSON envelope and every refusal before the lock,
//! against an efivarfs-format temporary directory.

use std::fs;
use std::path::Path;

use ruki::{Environment, ExitStatus, SignHost};
use rukibldr::exec::SystemRunner;
use rukibootmgr::system::SystemRoot;
use rukibootmgr::vars::MemoryReader;
use rukibootmgr::write::EfivarfsStore;
use serde_json::Value;

const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const BUILD: &str = "0123456789abcdef0123456789abcdef";

struct World {
    dir: tempfile::TempDir,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let vars = dir.path().join("efivars");
    fs::create_dir(&vars).unwrap();
    fs::write(vars.join(format!("BootOrder-{GLOBAL}")), [7, 0, 0, 0, 4, 0]).unwrap();
    fs::write(vars.join(format!("BootNext-{GLOBAL}")), [7, 0, 0, 0, 4, 0]).unwrap();
    World { dir }
}

impl World {
    fn vars(&self) -> std::path::PathBuf {
        self.dir.path().join("efivars")
    }

    fn env(&self, uid: u32, store: Option<&Path>) -> Environment {
        let status = self.dir.path().join(format!("status-{uid}"));
        fs::write(
            &status,
            format!("Name:\truki\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        let env = Environment::new(
            SystemRoot::with_root(self.dir.path().join("root")),
            Box::new(MemoryReader::new()),
        )
        .with_sign_host(SignHost {
            runner: Box::new(SystemRunner),
            proc_status: status,
        });
        match store {
            Some(p) => env.with_firmware_store(Box::new(EfivarfsStore::with_root(p))),
            None => env,
        }
    }

    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = fs::read_dir(self.vars())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    }
}

fn run(env: &Environment, args: &[&str]) -> (ExitStatus, Value, String) {
    let mut argv = vec!["ruki"];
    argv.extend_from_slice(args);
    argv.push("--json");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let st = ruki::run(argv, env, &mut out, &mut err);
    let v = serde_json::from_slice(&out).unwrap_or(Value::Null);
    (st, v, String::from_utf8_lossy(&err).into_owned())
}

#[test]
fn non_root_is_refused_before_anything() {
    let w = world();
    let before = w.snapshot();
    for verb in ["register", "stage", "unstage"] {
        let (st, v, _) = run(&w.env(1000, Some(&w.vars())), &["boot", verb, BUILD]);
        assert_eq!(st, ExitStatus::Refused, "{verb}");
        assert_eq!(v["command"], format!("boot {verb}"));
        assert_eq!(v["read_only"], false);
        assert_eq!(v["outcome"], "refused");
        assert_eq!(v["error"]["code"], "not_root");
        assert_eq!(v["firmware_changed"], false);
        assert_eq!(v["action"], Value::Null);
    }
    assert_eq!(w.snapshot(), before);
    assert!(!w.dir.path().join("root/var/lib/ruki").exists());
}

#[test]
fn without_a_variable_store_the_efi_environment_is_unavailable() {
    let w = world();
    // No store at all (every fixture environment), and a store directory that does not exist.
    let missing = w.dir.path().join("no-efivars");
    for store in [None, Some(missing.as_path())] {
        for verb in ["register", "stage", "unstage"] {
            let (st, v, _) = run(&w.env(0, store), &["boot", verb, BUILD]);
            assert_eq!(st, ExitStatus::EfiUnavailable, "{verb}");
            assert_eq!(st.code(), 4);
            assert_eq!(v["error"]["code"], "firmware_unavailable");
            assert_eq!(v["firmware_changed"], false);
        }
    }
    assert!(!missing.exists());
}

#[test]
fn refusals_before_the_lock_leave_the_variables_untouched() {
    let w = world();
    let before = w.snapshot();
    let env = w.env(0, Some(&w.vars()));
    // register and stage need an identified ESP; this fixture system has none.
    for verb in ["register", "stage"] {
        let (st, v, _) = run(&env, &["boot", verb, BUILD]);
        assert_eq!(st, ExitStatus::Refused, "{verb}");
        assert_eq!(v["error"]["code"], "esp_not_identified");
    }
    // unstage needs no ESP and reaches the lock, whose state directory must be root's: a
    // BootNext that exists (here a foreign one) is not touched on that refusal either.
    let (st, v, _) = run(&env, &["boot", "unstage", BUILD]);
    assert_ne!(st, ExitStatus::Success);
    assert_eq!(v["error"]["stage"], "lock");
    assert_eq!(v["firmware_changed"], false);
    assert_eq!(w.snapshot(), before);
}

#[test]
fn arguments_are_validated() {
    let w = world();
    let env = w.env(0, Some(&w.vars()));
    let usage = |args: &[&str]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut argv = vec!["ruki"];
        argv.extend_from_slice(args);
        let st = ruki::run(argv, &env, &mut out, &mut err);
        (st, String::from_utf8_lossy(&err).into_owned())
    };
    for verb in ["register", "stage", "unstage"] {
        assert_eq!(usage(&["boot", verb]).0, ExitStatus::InvalidInput);
        assert_eq!(usage(&["boot", verb, "xyz"]).0, ExitStatus::InvalidInput);
        // A boot entry index is not accepted in place of a build id: these commands never
        // address a firmware variable chosen by the caller.
        assert_eq!(usage(&["boot", verb, "0004"]).0, ExitStatus::InvalidInput);
        assert_eq!(
            usage(&["boot", verb, "Boot0004"]).0,
            ExitStatus::InvalidInput
        );
    }
    // unstage has no --esp.
    assert_eq!(
        usage(&["boot", "unstage", BUILD, "--esp", "/boot/efi"]).0,
        ExitStatus::InvalidInput
    );
    let (st, text) = usage(&["boot", "stage", "--help"]);
    assert_eq!(st, ExitStatus::Success);
    assert!(text.is_empty());
}

#[test]
fn lifecycle_commands_refuse_before_the_lock_without_touching_firmware() {
    let w = world();
    let before = w.snapshot();
    for verb in ["reconcile", "confirm", "health", "rollback"] {
        let (st, v, _) = run(&w.env(1000, Some(&w.vars())), &["boot", verb]);
        assert_eq!(st, ExitStatus::Refused, "{verb}");
        assert_eq!(v["command"], format!("boot {verb}"));
        assert_eq!(v["read_only"], false);
        assert_eq!(v["error"]["code"], "not_root");
        let (st, v, _) = run(&w.env(0, None), &["boot", verb]);
        assert_eq!(st, ExitStatus::EfiUnavailable, "{verb}");
        assert_eq!(v["error"]["code"], "firmware_unavailable");
        // Root with a variable store, but no identified ESP in this fixture system.
        let (st, v, _) = run(
            &w.env(0, Some(&w.vars())),
            &["boot", verb, "--esp", "/boot/efi"],
        );
        assert_eq!(st, ExitStatus::Refused, "{verb}");
        assert_eq!(v["error"]["code"], "esp_not_identified");
    }
    assert_eq!(w.snapshot(), before);
    // They take no build id, entry index or variable name.
    let env = w.env(0, Some(&w.vars()));
    for verb in ["reconcile", "confirm", "health", "rollback"] {
        for extra in [BUILD, "0004", "BootOrder"] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let st = ruki::run(["ruki", "boot", verb, extra], &env, &mut out, &mut err);
            assert_eq!(st, ExitStatus::InvalidInput, "{verb} {extra}");
        }
    }
}

#[test]
fn confirm_wait_stops_at_a_refusal_after_one_report() {
    let w = world();
    let schedule = ruki::ConfirmSchedule {
        first: std::time::Duration::ZERO,
        retry: std::time::Duration::ZERO,
        attempts: 15,
    };
    let env = w.env(1000, Some(&w.vars())).with_confirm_schedule(schedule);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let st = ruki::run(
        ["ruki", "boot", "confirm", "--wait"],
        &env,
        &mut out,
        &mut err,
    );
    assert_eq!(st, ExitStatus::Refused);
    assert!(out.is_empty(), "a refusal goes to stderr");
    let err = String::from_utf8(err).unwrap();
    assert_eq!(err.matches("must be run as root").count(), 1, "{err}");
}
