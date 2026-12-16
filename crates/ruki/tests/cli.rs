//! End-to-end tests of `ruki boot list`, `ruki boot inspect` and `ruki status` against fixture
//! system trees and in-memory EFI variables. No test reads the host's EFI variables and no
//! test needs root.

mod common;

use std::io::{self, Write};
use std::path::Path;

use common::*;
use ruki::{Environment, ExitStatus};
use rukibootmgr::devpath::DevicePathNode;
use rukibootmgr::vars::{EfivarfsReader, MemoryReader, RawVar};
use rukibootmgr::{AccessError, Observation};
use serde_json::Value;

struct Out {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Out {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{}", self.stdout))
    }
}

fn run_env(env: &Environment, args: &[&str]) -> Out {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = ruki::run(
        std::iter::once("ruki").chain(args.iter().copied()),
        env,
        &mut stdout,
        &mut stderr,
    );
    let out = Out {
        status,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    };
    // No command may ever emit terminal control sequences.
    for s in [&out.stdout, &out.stderr] {
        assert!(
            !s.chars().any(|c| c == '\u{1b}' || c == '\u{9b}'),
            "escape character in output:\n{s}"
        );
    }
    out
}

fn run(vars: MemoryReader, root: &Path, args: &[&str]) -> Out {
    run_env(&Environment::new(system(root), Box::new(vars)), args)
}

fn tree() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    system_tree(d.path());
    d
}

fn diag_codes(v: &Value) -> Vec<String> {
    v["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap().to_owned())
        .collect()
}

fn inaccessible(path: &str) -> Observation<RawVar> {
    Observation::Inaccessible(AccessError {
        kind: io::ErrorKind::PermissionDenied,
        detail: format!("{path}: Permission denied (os error 13)"),
    })
}

// ---------------------------------------------------------------------------------------------
// boot list
// ---------------------------------------------------------------------------------------------

#[test]
fn boot_list_human_shows_relations_partition_and_chain() {
    let d = tree();
    let o = run(healthy_vars(), d.path(), &["boot", "list"]);
    assert_eq!(o.status, ExitStatus::Success, "{}", o.stdout);
    assert_eq!(
        o.stdout,
        "  BootCurrent:  0001\n\
         \x20 BootNext:     Not set\n\
         \x20 BootOrder:    0001,0000\n\
         \n\
         Boot0000  EFI Firmware Setup\n\
         ├─ Status  Active, #2 in boot order\n\
         └─ Target  Firmware application\n\
         \n\
         Boot0001  Fedora\n\
         ├─ Status     Active, booted, #1 in boot order\n\
         ├─ Partition  vda1 (/boot/efi)\n\
         ├─ Loader     \\EFI\\fedora\\shimx64.efi\n\
         └─ Starts     \\EFI\\fedora\\grubx64.efi\n"
    );
    let s = &o.stdout;
    // No success wording for unverified entries.
    for word in ["OK", "valid", "usable", "bootable", "verified ("] {
        assert!(!s.contains(word), "unexpected {word:?} in:\n{s}");
    }
    assert!(o.stderr.is_empty());
}

#[test]
fn boot_list_json_has_stable_fields_and_states() {
    let d = tree();
    let o = run(healthy_vars(), d.path(), &["boot", "list", "--json"]);
    assert_eq!(o.status, ExitStatus::Success);
    let v = o.json();
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["command"], "boot list");
    assert_eq!(v["read_only"], true);
    assert_eq!(v["outcome"], "complete");
    assert_eq!(v["exit_code"], 0);
    let bv = &v["boot_variables"];
    assert_eq!(bv["boot_current"]["state"], "present");
    assert_eq!(bv["boot_current"]["value"], "0001");
    assert_eq!(bv["boot_next"]["state"], "missing");
    assert_eq!(bv["boot_next"]["value"], Value::Null);
    assert_eq!(bv["boot_order"]["value"][1], "0000");

    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let e = entries.iter().find(|e| e["index"] == "0001").unwrap();
    for key in [
        "index",
        "variable",
        "boot_current",
        "boot_next",
        "in_boot_order",
        "boot_order_position",
        "decode",
        "description",
        "attributes",
        "device_path",
        "optional_data",
        "target",
        "partition",
        "chain",
        "chain_summary",
    ] {
        assert!(e.get(key).is_some(), "missing key {key}");
    }
    assert!(
        e.get("raw_hex").is_none(),
        "list must not include raw bytes"
    );
    assert_eq!(e["boot_current"], true);
    assert_eq!(e["boot_next"], false);
    assert_eq!(e["boot_order_position"], 1);
    assert_eq!(e["attributes"]["active"], true);
    assert_eq!(e["target"]["kind"], "partition_file");
    assert_eq!(e["partition"]["signature"]["value"], ESP_UUID);
    let res = &e["partition"]["resolution"];
    assert_eq!(res["state"], "present");
    assert_eq!(res["value"]["block_device"], "vda1");
    assert_eq!(res["value"]["mounts"]["value"][0]["fs_type"], "vfat");
    assert_eq!(e["partition"]["geometry_check"]["result"], "consistent");
    assert_eq!(e["chain"][0]["loader_kind"], "shim");
    assert_eq!(e["chain"][0]["file"]["state"], "present");
    assert_eq!(e["chain"][1]["path_source"], "shim_default_loader");
    assert_eq!(e["chain_summary"], "shim → grub");
    let setup = entries.iter().find(|e| e["index"] == "0000").unwrap();
    assert_eq!(setup["target"]["kind"], "firmware_application");
    assert_eq!(setup["partition"], Value::Null);
    assert_eq!(setup["chain"], Value::Array(vec![]));
}

#[test]
fn inaccessible_esp_files_are_inaccessible_not_missing() {
    let d = tree();
    let efi = d.path().join("boot/efi/EFI");
    if !make_unreadable(&efi) {
        restore_permissions(&efi);
        eprintln!("skipped: running with privileges that bypass permissions");
        return;
    }
    let human = run(healthy_vars(), d.path(), &["boot", "list"]);
    let json = run(healthy_vars(), d.path(), &["boot", "list", "--json"]);
    restore_permissions(&efi);

    assert_eq!(human.status, ExitStatus::Warnings);
    assert!(
        human
            .stdout
            .contains("shimx64.efi (not checked, needs root)")
    );
    assert!(!human.stdout.contains("(missing)"));
    assert!(
        !human
            .stdout
            .to_lowercase()
            .contains("does not exist on the partition")
    );
    let v = json.json();
    assert_eq!(v["outcome"], "complete_with_warnings");
    assert_eq!(v["exit_code"], 3);
    let e = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["index"] == "0001")
        .unwrap();
    assert_eq!(e["chain"][0]["file"]["state"], "inaccessible");
    assert_eq!(e["chain"][1]["file"]["state"], "inaccessible");
    assert!(diag_codes(&v).contains(&"file_inaccessible".to_owned()));
    assert!(!diag_codes(&v).contains(&"file_missing".to_owned()));
}

#[test]
fn missing_uki_file_is_reported_missing() {
    let d = tree();
    let uki = option(
        "Fedora UKI",
        vec![
            hd(),
            DevicePathNode::FilePath("\\EFI\\Linux\\gone.efi".into()),
        ],
        true,
    );
    let vars = healthy_vars()
        .with_var(gid("Boot0002"), ATTRS, &uki)
        .with_var(gid("BootOrder"), ATTRS, &order(&[1, 2, 0]));
    let o = run(vars.clone(), d.path(), &["boot", "list"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    assert!(o.stdout.contains("\\EFI\\Linux\\gone.efi (missing)"));
    let v = run(vars, d.path(), &["boot", "list", "--json"]).json();
    assert!(diag_codes(&v).contains(&"file_missing".to_owned()));
}

#[test]
fn malformed_entry_is_reported_and_others_still_inspected() {
    let d = tree();
    // Valid header, then a device path node with length 2 (< 4) at offset 6 + description.
    let mut bad = vec![1, 0, 0, 0, 8, 0, b'X', 0, 0, 0];
    bad.extend_from_slice(&[0x04, 0x04, 0x02, 0x00, 0, 0, 0, 0]);
    let vars = healthy_vars()
        .with_var(gid("Boot0005"), ATTRS, &bad)
        .with_var(gid("BootOrder"), ATTRS, &order(&[1, 0, 5]));

    let list = run(vars.clone(), d.path(), &["boot", "list"]);
    assert_eq!(list.status, ExitStatus::Warnings);
    assert!(list.stdout.contains("\nBoot0005\n├─ Status  Unreadable"));
    assert!(
        list.stdout
            .contains("└─ Error   invalid device path node length 2 at byte 10")
    );
    assert!(
        list.stdout.contains("Boot0001  Fedora"),
        "other entries must still be listed"
    );

    let inspect = run(
        vars.clone(),
        d.path(),
        &["boot", "inspect", "0005", "--json"],
    );
    let v = inspect.json();
    assert_eq!(v["entry"]["decode"]["status"], "error");
    assert_eq!(v["entry"]["decode"]["offset"], 10);
    assert_eq!(v["entry"]["description"], Value::Null);
    assert!(
        v["entry"]["raw_hex"]
            .as_str()
            .unwrap()
            .starts_with("01000000")
    );
    assert!(diag_codes(&v).contains(&"entry_undecodable".to_owned()));

    let human = run(vars.clone(), d.path(), &["boot", "inspect", "0005"]);
    assert!(
        human
            .stdout
            .contains("Warning: Boot0005 could not be decoded: invalid device path node length 2")
    );
    assert!(human.stdout.contains("0000: 01 00 00 00"));

    // A healthy entry inspected on the same system is unaffected by Boot0005.
    let ok = run(vars, d.path(), &["boot", "inspect", "0001"]);
    assert_eq!(ok.status, ExitStatus::Success, "{}", ok.stdout);
}

// ---------------------------------------------------------------------------------------------
// boot inspect
// ---------------------------------------------------------------------------------------------

#[test]
fn inspect_shows_nodes_and_unsupported_node_raw_bytes() {
    let d = tree();
    let entry = option(
        "Odd device",
        vec![
            DevicePathNode::Acpi {
                hid: 0x0a03_41d0,
                uid: 0,
            },
            DevicePathNode::Unknown {
                node_type: 0x03,
                sub_type: 0x0b,
                data: vec![0xbc, 0x24, 0x11, 0xd9, 0x64, 0xae],
            },
        ],
        false,
    );
    let vars = healthy_vars().with_var(gid("Boot0007"), ATTRS, &entry);

    let o = run(vars.clone(), d.path(), &["boot", "inspect", "Boot0007"]);
    assert_eq!(o.status, ExitStatus::Success, "{}", o.stdout);
    assert!(o.stdout.contains("0x02/0x01  acpi  PciRoot(0x0)"));
    assert!(o.stdout.contains("0x03/0x0b  unsupported  "));
    assert!(o.stdout.contains("\n             bc2411d964ae\n"));
    assert!(o.stdout.contains("Attributes:     0x00000000 (boot)"));
    assert!(o.stdout.contains("Inactive, not in boot order"));

    let v = run(vars, d.path(), &["boot", "inspect", "0007", "--json"]).json();
    let n = &v["entry"]["device_path_nodes"][1];
    assert_eq!(n["type"], 3);
    assert_eq!(n["subtype"], 11);
    assert_eq!(n["interpreted"], false);
    assert_eq!(n["payload_hex"], "bc2411d964ae");
    assert_eq!(v["entry"]["in_boot_order"], false);
    assert_eq!(v["entry"]["boot_order_position"], Value::Null);
    let codes = diag_codes(&v);
    assert!(codes.contains(&"unsupported_device_path_node".to_owned()));
    assert!(codes.contains(&"entry_not_in_boot_order".to_owned()));
}

#[test]
fn inspect_json_includes_raw_bytes_and_optional_data_hex() {
    let d = tree();
    let v = run(
        healthy_vars(),
        d.path(),
        &["boot", "inspect", "0001", "--json"],
    )
    .json();
    assert_eq!(v["command"], "boot inspect");
    assert_eq!(v["requested_entry"], "0001");
    let e = &v["entry"];
    assert_eq!(e["index"], "0001");
    assert_eq!(e["variable"]["read"]["value"]["attributes"], 7);
    assert_eq!(e["variable"]["immutable"]["value"], false);
    assert_eq!(e["optional_data"]["kind"], "empty");
    assert_eq!(e["optional_data"]["hex"], "");
    assert_eq!(e["device_path_nodes"][0]["kind"], "hard_drive");
    assert_eq!(e["device_path_nodes"][1]["kind"], "file_path");
    assert_eq!(e["device_path_trailing_hex"], "");
    assert!(!e["raw_hex"].as_str().unwrap().is_empty());
}

#[test]
fn invalid_entry_identifiers_are_usage_errors_without_reading_efi() {
    let d = tree();
    for bad in ["3", "zzzz", "00001", "Boot12", "-1"] {
        let o = run(healthy_vars(), d.path(), &["boot", "inspect", bad]);
        assert_eq!(o.status, ExitStatus::InvalidInput, "{bad}");
        assert_eq!(o.status.code(), 2);
        assert!(o.stdout.is_empty(), "usage errors go to stderr");
        assert!(
            o.stderr.starts_with("Error: ")
                && (o.stderr.contains("Invalid") || o.stderr.contains("Unexpected")),
            "{}",
            o.stderr
        );
    }
    let o = run(healthy_vars(), d.path(), &["boot", "inspect"]);
    assert_eq!(o.status, ExitStatus::InvalidInput);
    let o = run(healthy_vars(), d.path(), &["boot", "delete", "0001"]);
    assert_eq!(o.status, ExitStatus::InvalidInput);
}

#[test]
fn unknown_entry_is_not_found() {
    let d = tree();
    let o = run(healthy_vars(), d.path(), &["boot", "inspect", "0042"]);
    assert_eq!(o.status, ExitStatus::EntryNotFound);
    assert_eq!(o.status.code(), 5);
    assert!(o.stdout.is_empty());
    assert_eq!(o.stderr, "Error: There is no boot entry Boot0042.\n");
    let v = run(
        healthy_vars(),
        d.path(),
        &["boot", "inspect", "0042", "--json"],
    )
    .json();
    assert_eq!(v["outcome"], "entry_not_found");
    assert_eq!(v["entry"], Value::Null);
}

// ---------------------------------------------------------------------------------------------
// Missing, empty and unreadable variables
// ---------------------------------------------------------------------------------------------

#[test]
fn missing_boot_variables_are_warnings_not_errors() {
    let d = tree();
    let vars = MemoryReader::new()
        .with_var(gid("Boot0001"), ATTRS, &shim_entry())
        .with_var(gid("SecureBoot"), 6, &[0]);
    let o = run(vars.clone(), d.path(), &["boot", "list"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    assert!(o.stdout.contains("BootCurrent:  Not set"));
    assert!(o.stdout.contains("BootOrder:    Not set"));
    assert!(o.stdout.contains("not in boot order"));
    let v = run(vars, d.path(), &["boot", "list", "--json"]).json();
    assert_eq!(v["boot_variables"]["boot_order"]["state"], "missing");
    let codes = diag_codes(&v);
    assert!(codes.contains(&"boot_order_missing".to_owned()));
    assert!(codes.contains(&"boot_current_missing".to_owned()));
}

#[test]
fn empty_boot_order_is_reported() {
    let d = tree();
    let vars = healthy_vars().with_var(gid("BootOrder"), ATTRS, &[]);
    let o = run(vars.clone(), d.path(), &["boot", "list"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    assert!(o.stdout.contains("BootOrder:    Empty"));
    let v = run(vars, d.path(), &["boot", "list", "--json"]).json();
    assert_eq!(v["boot_variables"]["boot_order"]["state"], "present");
    assert_eq!(
        v["boot_variables"]["boot_order"]["value"],
        Value::Array(vec![])
    );
    assert!(diag_codes(&v).contains(&"boot_order_empty".to_owned()));
    assert_eq!(v["entries"][0]["in_boot_order"], false);
}

#[test]
fn boot_next_absent_and_present() {
    let d = tree();
    let absent = run(healthy_vars(), d.path(), &["boot", "list", "--json"]).json();
    assert_eq!(absent["boot_variables"]["boot_next"]["state"], "missing");
    assert!(!diag_codes(&absent).contains(&"boot_next_set".to_owned()));

    let vars = healthy_vars().with_var(gid("BootNext"), 7, &[0, 0]);
    let o = run(vars.clone(), d.path(), &["boot", "list"]);
    assert!(o.stdout.contains("BootNext:     0000"));
    assert!(o.stdout.contains("Active, next boot, #2 in boot order"));
    let v = run(vars, d.path(), &["boot", "list", "--json"]).json();
    assert!(diag_codes(&v).contains(&"boot_next_set".to_owned()));
    // No ledger here: the entry is not Ruki's, and nothing is attributed to "another tool".
    let text = v["diagnostics"].to_string();
    assert!(text.contains("not scheduled by Ruki"), "{text}");
    assert!(
        !text.contains("another tool") && !text.contains("Ruki does not set"),
        "{text}"
    );
    assert_eq!(
        v["outcome"], "complete",
        "a pending BootNext is a note, not a warning"
    );
}

#[test]
fn unreadable_boot_order_makes_relations_unknown() {
    let d = tree();
    let vars = healthy_vars().with_observation(gid("BootOrder"), inaccessible("BootOrder"));
    let v = run(vars.clone(), d.path(), &["boot", "list", "--json"]).json();
    assert_eq!(v["boot_variables"]["boot_order"]["state"], "inaccessible");
    assert!(
        v["boot_variables"]["boot_order"]["detail"]
            .as_str()
            .unwrap()
            .contains("Permission")
    );
    assert_eq!(v["entries"][0]["in_boot_order"], Value::Null);
    assert_eq!(v["exit_code"], 3);
    let o = run(vars, d.path(), &["boot", "list"]);
    assert!(o.stdout.contains("boot order unknown"));
    assert!(o.stdout.contains("BootOrder:    Unknown: "));
}

#[test]
fn partial_inspection_when_listing_fails() {
    let d = tree();
    let vars = healthy_vars()
        .with_var(gid("Boot0009"), ATTRS, &shim_entry()) // exists but cannot be discovered
        .with_listing(Observation::Unknown("EIO".into()));
    let o = run(vars.clone(), d.path(), &["boot", "list", "--json"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    let v = o.json();
    let idx: Vec<&str> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["index"].as_str().unwrap())
        .collect();
    assert_eq!(
        idx,
        vec!["0000", "0001"],
        "only referenced entries are found"
    );
    assert_eq!(v["boot_variables"]["entry_listing"]["state"], "unknown");
    assert!(diag_codes(&v).contains(&"entries_incomplete".to_owned()));
}

#[test]
fn unreadable_entry_variable_is_inaccessible() {
    let d = tree();
    let vars = healthy_vars().with_observation(gid("Boot0001"), inaccessible("Boot0001"));
    let o = run(vars.clone(), d.path(), &["boot", "list"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    assert!(o.stdout.contains("\nBoot0001\n├─ Status  Unreadable"));
    let v = run(vars, d.path(), &["boot", "inspect", "0001", "--json"]).json();
    assert_eq!(v["entry"]["variable"]["read"]["state"], "inaccessible");
    assert_eq!(v["entry"]["decode"]["status"], "not_read");
    assert!(diag_codes(&v).contains(&"variable_inaccessible".to_owned()));
}

#[test]
fn dangling_boot_order_reference() {
    let d = tree();
    let vars = healthy_vars().with_var(gid("BootOrder"), ATTRS, &order(&[1, 3, 0]));
    let o = run(vars.clone(), d.path(), &["boot", "list"]);
    assert!(o.stdout.contains("\nBoot0003\n"));
    assert!(o.stdout.contains("└─ Error   The entry does not exist"));
    let v = run(vars, d.path(), &["status", "--json"]).json();
    assert_eq!(v["observed"]["entries"]["dangling_references"], 1);
    assert!(diag_codes(&v).contains(&"dangling_reference".to_owned()));
}

// ---------------------------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------------------------

#[test]
fn status_human_is_short_and_json_keeps_the_details() {
    let d = tree();
    let vars = healthy_vars()
        .with_var(lid("StubInfo"), 6, &text("systemd-stub 262"))
        .with_var(lid("StubImageIdentifier"), 6, &text("\\EFI\\Linux\\a.efi"));
    let o = run(vars.clone(), d.path(), &["status"]);
    assert_eq!(o.status, ExitStatus::Success, "{}", o.stdout);
    assert_eq!(
        o.stdout,
        "Ruki: Not set up\n\
         \n\
         \x20 Boot entry:   Boot0001, Fedora\n\
         \x20 Next boot:    Boot0001, Fedora\n\
         \x20 Secure Boot:  Enabled\n\
         \n\
         Note: Run `sudo ruki key init` to create the signing key.\n"
    );
    // What the text leaves out is still in the JSON document.
    let v = run(vars, d.path(), &["status", "--json"]).json();
    let seen = &v["observed"];
    assert_eq!(seen["identity"]["stub_info"]["value"], "systemd-stub 262");
    assert_eq!(
        seen["firmware"]["setup_mode"]["value"]["meaning"],
        "disabled"
    );
    assert_eq!(seen["entries"]["total"], 2);
    assert_eq!(seen["entries"]["inactive"], 0);
    let inferred = &v["inferred"];
    assert_eq!(inferred["systemd_stub_ran"], true);
    assert_eq!(inferred["esp_candidates"].as_array().unwrap().len(), 1);
    assert_eq!(v["management"]["state_ledger"], "not_initialized");
}

#[test]
fn status_json_schema() {
    let d = tree();
    let o = run(healthy_vars(), d.path(), &["status", "--json"]);
    let v = o.json();
    assert_eq!(v["command"], "status");
    let fw = &v["observed"]["firmware"];
    assert_eq!(fw["boot_mode"], "uefi");
    assert_eq!(fw["platform_size"]["value"], 64);
    assert_eq!(fw["efivarfs"]["state"], "mounted");
    assert_eq!(fw["efivarfs"]["read_only"], false);
    assert_eq!(fw["efi_variables"], "available");
    assert_eq!(fw["secure_boot"]["value"]["meaning"], "enabled");
    assert_eq!(fw["secure_boot"]["value"]["raw"], 1);
    assert_eq!(fw["audit_mode"]["state"], "missing");
    let c = &v["observed"]["entries"];
    assert_eq!(c["total"], 2);
    assert_eq!(c["active"], 2);
    let id = &v["observed"]["identity"];
    assert_eq!(id["loader_info"]["value"], "GRUB 2.12");
    assert_eq!(id["loader_device_part_uuid"]["value"], ESP_UUID);
    assert_eq!(id["stub_info"]["state"], "missing");
    let inf = &v["inferred"];
    assert_eq!(inf["boot_current_entry"]["index"], "0001");
    assert_eq!(inf["systemd_stub_ran"], false);
    assert_eq!(inf["esp_candidates"][0]["referenced_by"][0], "0001");
    assert_eq!(inf["esp_candidates"][0]["referenced_by_boot_current"], true);
    let m = &v["management"];
    assert_eq!(m["state_ledger"], "not_initialized");
    assert_eq!(m["managed_by_ruki"], false);
    assert_eq!(m["firmware_writes_supported"], true);
    assert_eq!(m["lifecycle"], serde_json::json!([]));
    assert!(diag_codes(&v).contains(&"stub_not_recorded".to_owned()));
    assert_eq!(v["outcome"], "complete");
    for d in v["diagnostics"].as_array().unwrap() {
        for k in ["severity", "code", "scope", "entry", "message"] {
            assert!(d.get(k).is_some());
        }
    }
}

#[test]
fn stub_variables_missing_or_inaccessible() {
    let d = tree();
    let missing = run(healthy_vars(), d.path(), &["status"]);
    assert_eq!(missing.status, ExitStatus::Success, "{}", missing.stdout);
    assert!(!missing.stdout.contains("Warning"), "{}", missing.stdout);

    let vars = healthy_vars()
        .with_observation(lid("StubInfo"), inaccessible("StubInfo"))
        .with_observation(
            lid("StubImageIdentifier"),
            inaccessible("StubImageIdentifier"),
        );
    let o = run(vars.clone(), d.path(), &["status"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    assert!(
        o.stdout.contains("Warning: StubInfo is inaccessible"),
        "{}",
        o.stdout
    );
    let v = run(vars, d.path(), &["status", "--json"]).json();
    assert_eq!(
        v["observed"]["identity"]["stub_info"]["state"],
        "inaccessible"
    );
    assert_eq!(v["inferred"]["systemd_stub_ran"], Value::Null);
    assert!(diag_codes(&v).contains(&"variable_inaccessible".to_owned()));
    // Identity problems do not affect `boot list`.
    let list = run(
        healthy_vars().with_observation(lid("StubInfo"), inaccessible("StubInfo")),
        d.path(),
        &["boot", "list"],
    );
    assert_eq!(list.status, ExitStatus::Success);
}

#[test]
fn secure_boot_state_unavailable() {
    let d = tree();
    let missing = MemoryReader::new()
        .with_var(gid("BootOrder"), ATTRS, &order(&[1]))
        .with_var(gid("BootCurrent"), 6, &[1, 0])
        .with_var(gid("Boot0001"), ATTRS, &shim_entry());
    let o = run(missing.clone(), d.path(), &["status"]);
    assert_eq!(o.status, ExitStatus::Warnings);
    assert!(
        o.stdout
            .contains("Secure Boot:  Not reported by the firmware")
    );
    let v = run(missing, d.path(), &["status", "--json"]).json();
    assert_eq!(v["observed"]["firmware"]["secure_boot"]["state"], "missing");
    assert!(diag_codes(&v).contains(&"secure_boot_unavailable".to_owned()));

    let unreadable = healthy_vars().with_observation(gid("SecureBoot"), inaccessible("SecureBoot"));
    let o = run(unreadable, d.path(), &["status"]);
    assert!(o.stdout.contains("Secure Boot:  Unknown: "));

    let odd = healthy_vars().with_var(gid("SecureBoot"), 6, &[7]);
    let v = run(odd, d.path(), &["status", "--json"]).json();
    assert_eq!(
        v["observed"]["firmware"]["secure_boot"]["value"]["meaning"],
        "unexpected"
    );
    assert!(diag_codes(&v).contains(&"secure_boot_unexpected_value".to_owned()));
}

#[test]
fn an_unsafe_state_directory_is_not_interpreted_as_managed() {
    // The fixture directory is owned by the test user, not root: it is refused as unsafe.
    let d = tree();
    std::fs::create_dir_all(d.path().join("var/lib/ruki")).unwrap();
    std::fs::write(d.path().join("var/lib/ruki/ledger"), "ruki-ledger 1\n").unwrap();
    let v = run(healthy_vars(), d.path(), &["status", "--json"]).json();
    assert_eq!(v["management"]["state_ledger"], "unusable");
    assert_eq!(v["management"]["managed_by_ruki"], Value::Null);
    assert!(diag_codes(&v).contains(&"state_ledger_unusable".to_owned()));
}

// ---------------------------------------------------------------------------------------------
// EFI unavailable
// ---------------------------------------------------------------------------------------------

#[test]
fn efi_unavailable_on_bios_systems() {
    let d = tempfile::tempdir().unwrap();
    bios_tree(d.path());
    for args in [
        &["boot", "list"][..],
        &["boot", "inspect", "0001"][..],
        &["status"][..],
    ] {
        let o = run(MemoryReader::new(), d.path(), args);
        assert_eq!(o.status, ExitStatus::EfiUnavailable, "{args:?}");
        assert_eq!(o.status.code(), 4);
        // `status` is a report; for the others, the message is all there is.
        let (shown, other) = if args == ["status"] {
            (&o.stdout, &o.stderr)
        } else {
            (&o.stderr, &o.stdout)
        };
        assert!(
            shown.contains("Error: The EFI variables are not available"),
            "{shown}"
        );
        assert!(other.is_empty(), "{other}");
        let mut json_args = args.to_vec();
        json_args.push("--json");
        let v = run(MemoryReader::new(), d.path(), &json_args).json();
        assert_eq!(v["outcome"], "efi_unavailable");
        assert!(diag_codes(&v).contains(&"efi_unavailable".to_owned()));
    }
    let v = run(MemoryReader::new(), d.path(), &["status", "--json"]).json();
    assert_eq!(v["observed"]["firmware"]["boot_mode"], "not_uefi");
    assert_eq!(v["observed"]["firmware"]["secure_boot"], Value::Null);
    assert_eq!(v["observed"]["boot_variables"], Value::Null);
    assert_eq!(v["observed"]["entries"], Value::Null);
}

#[test]
fn efi_unavailable_when_efivarfs_not_mounted() {
    let d = tree();
    std::fs::write(
        d.path().join("proc/self/mountinfo"),
        "22 1 252:3 /root / rw,relatime - btrfs /dev/mapper/root rw\n",
    )
    .unwrap();
    let o = run(healthy_vars(), d.path(), &["status"]);
    assert_eq!(o.status, ExitStatus::EfiUnavailable);
    assert!(o.stdout.contains("efivarfs is not mounted"));
}

// ---------------------------------------------------------------------------------------------
// efivarfs-format fixture directory, untrusted text, output errors
// ---------------------------------------------------------------------------------------------

fn write_var(dir: &Path, name: &str, guid: &str, attrs: u32, data: &[u8]) {
    let mut bytes = attrs.to_le_bytes().to_vec();
    bytes.extend_from_slice(data);
    std::fs::write(dir.join(format!("{name}-{guid}")), bytes).unwrap();
}

#[test]
fn reads_an_efivarfs_format_directory_with_an_unreadable_variable() {
    let d = tree();
    let efivars = d.path().join("efivars-fixture");
    std::fs::create_dir_all(&efivars).unwrap();
    let g = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
    write_var(&efivars, "BootOrder", g, ATTRS, &order(&[1, 2]));
    write_var(&efivars, "BootCurrent", g, 6, &[1, 0]);
    write_var(&efivars, "Boot0001", g, ATTRS, &shim_entry());
    write_var(&efivars, "Boot0002", g, ATTRS, &setup_entry());
    write_var(&efivars, "SecureBoot", g, 6, &[1]);
    let locked = efivars.join(format!("Boot0002-{g}"));
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let can_bypass = std::fs::read(&locked).is_ok();

    let env = Environment::new(
        system(d.path()),
        Box::new(EfivarfsReader::with_root(&efivars)),
    );
    let o = run_env(&env, &["boot", "list", "--json"]);
    let v = o.json();
    assert_eq!(v["entries"][0]["description"], "Fedora");
    if can_bypass {
        eprintln!("skipped permission assertions: running with privileges");
    } else {
        assert_eq!(v["entries"][1]["variable"]["read"]["state"], "inaccessible");
        assert_eq!(o.status, ExitStatus::Warnings);
    }
}

#[test]
fn terminal_escapes_in_firmware_strings_are_neutralised() {
    let d = tree();
    let evil = option(
        "Evil\u{1b}]0;title\u{7}\u{1b}[2J\u{202e}",
        vec![
            hd(),
            DevicePathNode::FilePath("\\EFI\\x\u{1b}[31m.efi".into()),
        ],
        true,
    );
    let vars = healthy_vars().with_var(gid("Boot0004"), ATTRS, &evil);
    // run_env asserts that no ESC/CSI character reaches stdout or stderr.
    let human = run(vars.clone(), d.path(), &["boot", "inspect", "0004"]);
    assert!(
        human
            .stdout
            .contains("Evil\\u{1b}]0;title\\u{7}\\u{1b}[2J\\u{202e}")
    );
    let list = run(vars.clone(), d.path(), &["boot", "list"]);
    assert!(list.stdout.contains("\\EFI\\x\\u{1b}[31m.efi"));
    let json = run(
        vars.clone(),
        d.path(),
        &["boot", "inspect", "0004", "--json"],
    );
    assert!(json.stdout.contains("\\u001b"));
    assert_eq!(
        json.json()["entry"]["description"],
        "Evil\u{1b}]0;title\u{7}\u{1b}[2J\u{202e}",
        "JSON keeps the exact text, escaped"
    );
    let st = run(vars, d.path(), &["status"]);
    assert!(!st.stdout.contains('\u{202e}'));
}

struct FailingWriter(io::ErrorKind);

impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(self.0))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn output_errors() {
    let d = tree();
    let env = Environment::new(system(d.path()), Box::new(healthy_vars()));
    let mut err = Vec::new();
    let s = ruki::run(
        ["ruki", "status"],
        &env,
        &mut FailingWriter(io::ErrorKind::BrokenPipe),
        &mut err,
    );
    assert_eq!(
        s,
        ExitStatus::Success,
        "a closed pipe keeps the inspection's status"
    );
    assert!(err.is_empty());

    let s = ruki::run(
        ["ruki", "status"],
        &env,
        &mut FailingWriter(io::ErrorKind::Other),
        &mut err,
    );
    assert_eq!(s, ExitStatus::Fatal);
    assert_eq!(s.code(), 1);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("cannot write output")
    );
}

const HELP: &str = "\
Build, sign and boot Unified Kernel Images on Fedora

Usage: ruki [OPTIONS] <COMMAND>

Commands:
  status    Show whether Ruki is working
  update    Build and install a UKI for the newest kernel
  key       Manage the signing key
  tpm       Manage TPM2 unlocking of the root volume
  boot      Manage boot entries and trial boots
  state     Show the recorded builds and pending operations
  discover  Show the system configuration that Ruki depends on
  uki       Examine UKI files
  disable   Stop using Ruki and boot Fedora's own entry
  enable    Resume using Ruki

Options:
      --json     Print JSON
  -h, --help     Print help
  -V, --version  Print version
";

/// Every command and subcommand, with the arguments that print its help.
const COMMANDS: [&[&str]; 31] = [
    &["status"],
    &["update"],
    &["key"],
    &["key", "init"],
    &["key", "status"],
    &["key", "rotate"],
    &["tpm"],
    &["tpm", "status"],
    &["tpm", "enroll"],
    &["tpm", "reseal"],
    &["tpm", "remove"],
    &["tpm", "recovery-key"],
    &["tpm", "test-recovery"],
    &["boot"],
    &["boot", "list"],
    &["boot", "inspect"],
    &["boot", "register"],
    &["boot", "stage"],
    &["boot", "unstage"],
    &["boot", "health"],
    &["boot", "confirm"],
    &["boot", "reconcile"],
    &["boot", "rollback"],
    &["boot", "gc"],
    &["state"],
    &["discover"],
    &["uki"],
    &["uki", "inspect"],
    &["disable"],
    &["enable"],
    &["kernel-install"],
];

/// The style of every help text: short descriptions without questions, semicolons, exit codes or
/// explanations in parentheses, and nothing wider than a terminal.
#[test]
fn every_help_text_is_short_and_plain() {
    let d = tree();
    for cmd in COMMANDS {
        let mut args = cmd.to_vec();
        args.push("--help");
        let o = run(MemoryReader::new(), d.path(), &args);
        assert_eq!(o.status, ExitStatus::Success, "{cmd:?}: {}", o.stderr);
        let text = &o.stdout;
        for unwanted in [
            ";",
            "? ",
            "(root",
            "Exit",
            "idempotent",
            "ledger",
            "provabl",
        ] {
            assert!(!text.contains(unwanted), "{cmd:?} {unwanted:?}:\n{text}");
        }
        for line in text.lines() {
            assert!(line.chars().count() <= 100, "{cmd:?}: {line}");
        }
        let commands = text
            .split_once("Commands:\n")
            .and_then(|(_, t)| t.split_once("\n\n"));
        for line in commands.map(|(t, _)| t).unwrap_or_default().lines() {
            let about = line.trim().split_once("  ").unwrap_or_default().1.trim();
            assert!(about.starts_with(char::is_uppercase), "{line}");
            assert!(!about.ends_with(['.', '?']), "{line}");
        }
    }
}

#[test]
fn help_and_version_succeed() {
    let d = tree();
    let o = run(MemoryReader::new(), d.path(), &["--help"]);
    assert_eq!(o.status, ExitStatus::Success);
    assert_eq!(o.stdout, HELP);
    let o = run(MemoryReader::new(), d.path(), &["--version"]);
    assert!(o.stdout.contains(env!("CARGO_PKG_VERSION")));
    let o = run(MemoryReader::new(), d.path(), &[]);
    assert_eq!(o.status, ExitStatus::InvalidInput);
}

/// The real binary maps statuses to exit codes and streams: help and version on stdout with 0,
/// usage errors on stderr with 2, a command status (here 6) unchanged. Only invocations that
/// finish during argument parsing or read one named file are used, never EFI variables.
#[test]
fn the_binary_maps_statuses_to_exit_codes_and_streams() {
    for args in [&["--help"][..], &["--version"][..]] {
        let o = binary(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(!o.stdout.is_empty(), "{args:?}");
    }
    for args in [
        &["boot", "inspect", "xyz"][..],
        &["boot", "frobnicate"][..],
        &[][..],
    ] {
        let o = binary(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty() && !o.stderr.is_empty(), "{args:?}");
    }
    let o = binary(&[
        "uki",
        "inspect",
        "/nonexistent/ruki-binary-test.efi",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(6));
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"outcome\": \"file_unreadable\""));
}

fn binary(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_ruki"))
        .args(args)
        .output()
        .unwrap()
}
