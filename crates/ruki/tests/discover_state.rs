//! `ruki discover`, `ruki state` and the ESP-related refusals of `ruki update`, on fixture trees.

mod common;

use std::fs;
use std::path::Path;

use common::*;
use ruki::{Environment, ExitStatus};
use serde_json::Value;

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

/// The common fixture plus what discovery reads.
fn discovery_tree() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    system_tree(r);
    write(
        r,
        "run/udev/data/b252:1",
        &format!(
            "E:ID_FS_TYPE=vfat\nE:ID_PART_ENTRY_TYPE=c12a7328-f81f-11d2-ba4b-00a0c93ec93b\nE:ID_PART_ENTRY_UUID={ESP_UUID}\n"
        ),
    );
    write(
        r,
        "etc/os-release",
        "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=45\n",
    );
    write(r, "proc/sys/kernel/osrelease", "7.3.6-300.fc45.x86_64\n");
    write(r, "usr/lib/modules/7.3.6-300.fc45.x86_64/vmlinuz", "k");
    write(r, "usr/lib/kernel/install.conf", "#layout=bls|other\n");
    write(r, "usr/lib/kernel/install.d/20-grub.install", "");
    write(r, "usr/lib/kernel/install.d/50-dracut.install", "");
    write(r, "etc/kernel/cmdline", "root=UUID=x ro rhgb quiet\n");
    write(r, "etc/machine-id", "0123456789abcdef0123456789abcdef\n");
    write(
        r,
        "etc/crypttab",
        "luks-x UUID=x none discard,x-initrd.attach\n",
    );
    write(r, "sys/fs/selinux/enforce", "1");
    write(r, "usr/bin/dracut", "");
    d
}

fn run(root: &Path, args: &[&str]) -> (ExitStatus, String) {
    let env = Environment::new(system(root), Box::new(healthy_vars()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut argv = vec!["ruki"];
    argv.extend_from_slice(args);
    let st = ruki::run(argv, &env, &mut out, &mut err);
    (st, String::from_utf8(out).unwrap())
}

fn json(root: &Path, args: &[&str]) -> (ExitStatus, Value) {
    let (st, out) = run(root, args);
    (st, serde_json::from_str(&out).unwrap())
}

fn codes(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn discover_reports_the_system_facts() {
    let d = discovery_tree();
    let (st, v) = json(d.path(), &["discover", "--json"]);
    assert_eq!(v["command"], "discover");
    assert_eq!(v["read_only"], true);
    assert_eq!(v["exit_code"], st.code());
    assert_eq!(v["os_release"]["value"]["id"], "fedora");
    assert_eq!(v["os_release"]["value"]["version_id"], "45");
    assert_eq!(v["kernels"][0]["release"], "7.3.6-300.fc45.x86_64");
    assert_eq!(v["kernels"][0]["image"], "present");
    assert_eq!(v["kernels"][0]["running"], true);
    assert_eq!(v["kernel_install"]["effective_layout"], "automatic");
    assert_eq!(v["kernel_install"]["ruki_plugin_present"], false);
    assert_eq!(v["kernel_install"]["plugins"].as_array().unwrap().len(), 2);
    assert_eq!(v["cmdline"]["value"]["contains_ruki_token"], false);
    assert_eq!(v["tools"]["dracut"]["value"], true);
    assert_eq!(v["tools"]["sbsign"]["value"], false);
    let esp = &v["esps"][0];
    assert_eq!(esp["partuuid"], ESP_UUID);
    assert_eq!(esp["type_is_esp"]["value"], true);
    assert_eq!(esp["mount"]["mount_point"], "/boot/efi");
    assert_eq!(esp["mount"]["fs_type"], "vfat");
    assert_eq!(esp["holds_fedora_shim_entry"], true);
    assert_eq!(esp["fedora_shim_file"]["state"], "present");
    assert_eq!(
        v["esps"].as_array().unwrap().len(),
        1,
        "entry and mount are the same ESP"
    );
    assert_eq!(v["crypttab"]["value"][0]["name"], "luks-x");
    assert_eq!(v["crypttab"]["value"][0]["device_kind"], "uuid");
    assert_eq!(v["crypttab"]["value"][0]["key"], "none");
    assert_eq!(v["crypttab"]["value"][0]["options"][1], "x-initrd.attach");
    assert_eq!(v["selinux"], "enforcing");
    assert_eq!(v["ruki_state"]["ledger"], "absent");
    assert_eq!(v["ruki_state"]["writes_allowed"], true);
    // Never prints the command line itself.
    let (_, text) = run(d.path(), &["discover", "--json"]);
    assert!(!text.contains("rhgb"));
}

#[test]
fn discover_flags_conflicts_and_anomalies() {
    let d = discovery_tree();
    let r = d.path();
    write(r, "etc/kernel/install.conf", "layout=uki\n");
    write(r, "usr/lib/kernel/install.d/99-uki-uefi-setup.install", "");
    write(r, "etc/kernel/cmdline", "ro ruki.uki=00\n");
    let (st, v) = json(r, &["discover", "--json"]);
    assert_eq!(st, ExitStatus::Warnings);
    let c = codes(&v);
    for code in [
        "layout_uki_configured",
        "uki_direct_active",
        "cmdline_has_ruki_token",
    ] {
        assert!(c.contains(&code.to_owned()), "{code} in {c:?}");
    }
    // Masking uki-direct's plugin clears that finding.
    fs::create_dir_all(r.join("etc/kernel/install.d")).unwrap();
    std::os::unix::fs::symlink(
        "/dev/null",
        r.join("etc/kernel/install.d/99-uki-uefi-setup.install"),
    )
    .unwrap();
    let (_, v) = json(r, &["discover", "--json"]);
    assert!(!codes(&v).contains(&"uki_direct_active".to_owned()));
}

#[test]
fn discover_reports_unreadable_facts_as_inaccessible_not_absent() {
    let d = discovery_tree();
    let p = d.path().join("etc/crypttab");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&p).is_ok() {
        return; // running as root: permissions do not apply
    }
    let (st, v) = json(d.path(), &["discover", "--json"]);
    assert_eq!(v["crypttab"]["state"], "inaccessible");
    assert_eq!(st, ExitStatus::Warnings);
}

#[test]
fn discover_human_output_mentions_each_section() {
    let d = discovery_tree();
    let (_, text) = run(d.path(), &["discover"]);
    for s in [
        "System\n  OS:",
        "\nFirmware\n  ESP:",
        "  Secure Boot:",
        "\nBoot setup\n  Kernel layout:",
        "  dracut:",
        "  Ruki state:",
    ] {
        assert!(text.contains(s), "{s:?}:\n{text}");
    }
}

#[test]
fn state_without_a_ledger_is_not_initialized_and_usable() {
    let d = discovery_tree();
    let (st, v) = json(d.path(), &["state", "--json"]);
    assert_eq!(st, ExitStatus::Success);
    assert_eq!(v["command"], "state");
    assert_eq!(v["read_only"], true);
    assert_eq!(v["ledger"]["state"], "absent");
    assert_eq!(v["pending_intents"].as_array().unwrap().len(), 0);
    assert_eq!(v["lock"]["state"], "absent");
    assert_eq!(v["writes_allowed"], true);
    let (_, text) = run(d.path(), &["state"]);
    assert_eq!(
        text,
        format!(
            "{}\n\
             ├─ Builds   None, Ruki is not set up\n\
             ├─ Journal  Clean\n\
             ├─ Lock     Free\n\
             └─ Writes   Allowed\n",
            d.path().join("var/lib/ruki").display()
        )
    );
    // Read-only: nothing was created.
    assert!(!d.path().join("var/lib/ruki").exists());
    assert!(!d.path().join("run/ruki").exists());
}

#[test]
fn state_refuses_an_unsafe_state_directory() {
    let d = discovery_tree();
    // Owned by the test user, not root: refused under the production policy.
    write(d.path(), "var/lib/ruki/ledger", "ruki-ledger 1\n");
    let (st, v) = json(d.path(), &["state", "--json"]);
    if fs::metadata(d.path().join("var/lib/ruki"))
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap()
        == 0
    {
        return;
    }
    assert_eq!(st, ExitStatus::Warnings);
    assert_eq!(v["ledger"]["state"], "unusable");
    assert_eq!(v["ledger"]["code"], "state_unsafe");
    assert_eq!(v["writes_allowed"], false);
}

#[test]
fn an_undeterminable_esp_type_is_reported_not_dropped() {
    let d = discovery_tree();
    fs::remove_file(d.path().join("run/udev/data/b252:1")).unwrap();
    let (st, v) = json(d.path(), &["discover", "--json"]);
    assert_eq!(st, ExitStatus::Warnings);
    let c = codes(&v);
    assert!(c.contains(&"esp_type_undetermined".to_owned()), "{c:?}");
    let mounted: Vec<&Value> = v["esps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| !e["mount"].is_null())
        .collect();
    assert_eq!(mounted.len(), 1);
    assert_eq!(mounted[0]["type_is_esp"]["state"], "unknown");
}

#[test]
fn a_bind_mounted_esp_is_one_candidate() {
    let d = discovery_tree();
    let mi = d.path().join("proc/self/mountinfo");
    let mut t = fs::read_to_string(&mi).unwrap();
    t.push_str("62 22 252:1 / /efi rw,relatime - vfat /dev/vda1 rw\n");
    fs::write(&mi, t).unwrap();
    let (_, v) = json(d.path(), &["discover", "--json"]);
    assert_eq!(v["esps"].as_array().unwrap().len(), 1);
    assert!(!codes(&v).contains(&"multiple_esps".to_owned()));
}

/// Compatibility pin for schema version 2: the version, the
/// `state_ledger` domain and the ledger path. Changing any of these requires a new version.
#[test]
fn status_schema_v2_contract_is_pinned() {
    let d = discovery_tree();
    let (_, v) = json(d.path(), &["status", "--json"]);
    assert_eq!(v["schema_version"], 2);
    let m = &v["management"];
    assert!(
        ["not_initialized", "present", "unusable"].contains(&m["state_ledger"].as_str().unwrap())
    );
    assert_eq!(m["state_ledger"], "not_initialized");
    assert_eq!(m["state_ledger_path"], "/var/lib/ruki/ledger");
    assert_eq!(m["managed_by_ruki"], false);
    for cmd in [
        &["discover", "--json"][..],
        &["state", "--json"][..],
        &["boot", "list", "--json"][..],
    ] {
        assert_eq!(json(d.path(), cmd).1["schema_version"], 2, "{cmd:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// `ruki update`: refusal paths with fixtures. Placement, ledger and recovery are
// covered by the in-crate core tests and runs on real vfat.
// ---------------------------------------------------------------------------------------------

mod update_refusals {
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

    use ruki::SignHost;
    use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError};

    use super::*;

    struct Recorder(Rc<RefCell<usize>>);

    impl CommandRunner for Recorder {
        fn program_exists(&self, _: &Path) -> bool {
            true
        }
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
            *self.0.borrow_mut() += 1;
            Err(ExecError::Spawn {
                program: spec.program.clone(),
                source: std::io::Error::other("no process may start in these tests"),
            })
        }
    }

    fn run_as(root: &Path, uid: u32, args: &[&str]) -> (ExitStatus, Value, usize) {
        let status = root.join(format!("status-{uid}"));
        fs::write(
            &status,
            format!("Name:\truki\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        let calls = Rc::new(RefCell::new(0));
        let env =
            Environment::new(system(root), Box::new(healthy_vars())).with_sign_host(SignHost {
                runner: Box::new(Recorder(Rc::clone(&calls))),
                proc_status: status,
            });
        let mut argv = vec!["ruki", "update"];
        argv.extend_from_slice(args);
        argv.push("--json");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let st = ruki::run(argv, &env, &mut out, &mut err);
        let v = serde_json::from_slice(&out).unwrap_or(Value::Null);
        let n = *calls.borrow();
        (st, v, n)
    }

    fn args() -> Vec<&'static str> {
        vec!["--kver", "7.3.6-300.fc45.x86_64"]
    }

    fn nothing_written(root: &Path) {
        assert!(!root.join("var/lib/ruki").exists());
        assert!(!root.join("boot/efi/EFI/ruki").exists());
    }

    #[test]
    fn an_esp_that_is_not_identified_by_type_is_refused() {
        let d = discovery_tree();
        let mut a = args();
        a.extend(["--esp", "/boot"]);
        let (st, v, calls) = run_as(d.path(), 0, &a);
        assert_eq!(st, ExitStatus::Refused);
        assert_eq!(v["error"]["code"], "esp_not_identified");
        assert_eq!(calls, 0);
        nothing_written(d.path());
        // Without the udev type the mounted vfat partition is not an ESP candidate at all.
        fs::remove_file(d.path().join("run/udev/data/b252:1")).unwrap();
        let (st, v, _) = run_as(d.path(), 0, &args());
        assert_eq!(st, ExitStatus::Refused);
        assert_eq!(v["error"]["code"], "esp_not_identified");
    }

    #[test]
    fn state_not_owned_by_root_is_refused_before_verification() {
        // The fixture tree is owned by the test user: the production ownership policy refuses
        // the state location before any process starts or any ESP write.
        let d = discovery_tree();
        if fs::metadata(d.path())
            .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
            .unwrap()
            == 0
        {
            return;
        }
        let (st, v, calls) = run_as(d.path(), 0, &args());
        assert_eq!(st, ExitStatus::Refused);
        assert_eq!(v["error"]["code"], "state_unsafe");
        assert_eq!(v["error"]["stage"], "lock");
        assert_eq!(calls, 0);
        assert!(!d.path().join("boot/efi/EFI/ruki").exists());
    }

    #[test]
    fn a_path_traversing_kernel_release_is_invalid_input() {
        let d = discovery_tree();
        let (st, _, calls) = run_as(d.path(), 0, &["--kver", "../etc"]);
        assert_eq!(st, ExitStatus::InvalidInput);
        assert_eq!(calls, 0);
        nothing_written(d.path());
    }
}

#[test]
fn status_states_whether_ruki_is_set_up() {
    let d = discovery_tree();
    let (_, v) = json(d.path(), &["status", "--json"]);
    assert_eq!(v["ruki"]["state"], "not_set_up");
    // Installed (plugin present) but nothing built yet: an informational hint, not a warning.
    write(
        d.path(),
        "etc/kernel/install.d/96-ruki.install",
        "#!/bin/sh\n",
    );
    let (_, v) = json(d.path(), &["status", "--json"]);
    assert_eq!(v["ruki"]["state"], "not_set_up");
    let diags: Vec<&str> = v["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert!(diags.contains(&"not_set_up"), "{diags:?}");
    let (_, text) = run(d.path(), &["status"]);
    assert!(text.starts_with("Ruki: Not set up\n"), "{text}");
    // `boot list` does not run the management checks.
    let (_, v) = json(d.path(), &["boot", "list", "--json"]);
    assert!(v.get("ruki").is_none());
}
