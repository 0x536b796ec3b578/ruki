//! End-to-end tests of `ruki uki inspect`.
//!
//! Inputs are rukibldr's static synthetic fixtures (objcopy-made PE32+ images with fake kernel
//! and initramfs payloads) and byte-level variants of them, written to temporary directories.
//! They prove CLI behaviour and the JSON contract, not compatibility with real Fedora UKIs.
//!
//! Every test runs with an EFI variable reader that panics on any access, so a passing test also
//! proves that `uki inspect` never reads EFI variables.

#[path = "../../rukibldr/tests/common/mod.rs"]
mod bldr;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use ruki::{Environment, ExitStatus};
use rukibldr::Sha256Digest;
use rukibootmgr::Observation;
use rukibootmgr::system::SystemRoot;
use rukibootmgr::vars::{RawVar, VarId, VarListing, VarReader};
use serde_json::Value;

const UKI_VALID: &[u8] = include_bytes!("../../rukibldr/tests/fixtures/uki-valid.efi");
const UKI_MISSING_SBAT: &[u8] =
    include_bytes!("../../rukibldr/tests/fixtures/uki-missing-sbat.efi");
const UKI_TWO_TOKENS: &[u8] = include_bytes!("../../rukibldr/tests/fixtures/uki-two-tokens.efi");
const KVER: &str = "6.99.0-1.ruki.x86_64";
const BUILD: &str = "0123456789abcdef0123456789abcdef";

/// Fails the test if `uki inspect` touches EFI variables.
struct NoEfi;
impl VarReader for NoEfi {
    fn list(&self) -> Observation<VarListing> {
        panic!("uki inspect listed EFI variables")
    }
    fn read(&self, id: &VarId) -> Observation<RawVar> {
        panic!("uki inspect read EFI variable {id:?}")
    }
    fn immutable(&self, id: &VarId) -> Observation<bool> {
        panic!("uki inspect checked EFI variable {id:?}")
    }
}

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

fn ruki(args: &[&str]) -> Out {
    // The system root points at an empty directory: nothing on the host is consulted.
    let empty = tempfile::tempdir().unwrap();
    let env = Environment::new(SystemRoot::with_root(empty.path()), Box::new(NoEfi));
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = ruki::run(
        std::iter::once("ruki").chain(args.iter().copied()),
        &env,
        &mut stdout,
        &mut stderr,
    );
    let out = Out {
        status,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    };
    for s in [&out.stdout, &out.stderr] {
        assert!(
            !s.contains('\u{1b}') && !s.contains('\u{9b}'),
            "escape in output:\n{s}"
        );
    }
    out
}

/// Writes `bytes` to a fresh temporary file and returns (dir guard, path).
fn file(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("uki.efi");
    fs::write(&p, bytes).unwrap();
    (d, p)
}

fn inspect_json(bytes: &[u8], extra: &[&str]) -> (Out, Value) {
    let (_d, p) = file(bytes);
    let path = p.to_str().unwrap();
    let mut args = vec!["uki", "inspect", path, "--json"];
    args.extend_from_slice(extra);
    let out = ruki(&args);
    let v = out.json();
    (out, v)
}

fn codes(v: &Value) -> Vec<String> {
    v["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap().to_owned())
        .collect()
}

fn required(v: &Value, name: &str) -> (String, u64) {
    let r = v["required_sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("{name} not in required_sections"));
    (
        r["state"].as_str().unwrap().to_owned(),
        r["count"].as_u64().unwrap(),
    )
}

/// Replaces the first occurrence of `from` with `to` (same length) in a copy of `bytes`.
fn patch(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let mut out = bytes.to_vec();
    let pos = out
        .windows(from.len())
        .position(|w| w == from)
        .expect("pattern not found");
    out[pos..pos + to.len()].copy_from_slice(to);
    out
}

/// Appends one 24-byte WIN_CERTIFICATE entry and points data directory 4 at it. The "signature"
/// is 16 bytes of junk: present, and certainly not valid.
fn with_fake_signature(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let at = u32::try_from(out.len()).unwrap();
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0x0200_u16.to_le_bytes());
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&[0xee; 16]);
    let lfanew = u32::from_le_bytes(out[0x3c..0x40].try_into().unwrap()) as usize;
    let dd4 = lfanew + 4 + 20 + 112 + 4 * 8;
    out[dd4..dd4 + 4].copy_from_slice(&at.to_le_bytes());
    out[dd4 + 4..dd4 + 8].copy_from_slice(&24_u32.to_le_bytes());
    out
}

const ENVELOPE_AND_BODY_KEYS: [&str; 21] = [
    "schema_version",
    "command",
    "ruki_version",
    "read_only",
    "outcome",
    "exit_code",
    "path",
    "expected",
    "file",
    "image_error",
    "architecture",
    "kernel",
    "cmdline",
    "os_release",
    "sbat",
    "sections",
    "required_sections",
    "initrd",
    "signature",
    "structure",
    "diagnostics",
];

/// Top-level member names in document order, read from the raw pretty-printed text (serde_json
/// sorts keys when parsing, so order can only be checked here).
fn top_level_keys(raw: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|l| l.strip_prefix("  \""))
        .filter(|l| !l.starts_with(' '))
        .filter_map(|l| l.split_once("\":").map(|(k, _)| k.to_owned()))
        .collect()
}

fn assert_contract_raw(raw: &str, status: ExitStatus) {
    assert_eq!(top_level_keys(raw), ENVELOPE_AND_BODY_KEYS, "field order");
    let v: Value = serde_json::from_str(raw).unwrap();
    assert_contract(&v, status);
}

fn assert_contract(v: &Value, status: ExitStatus) {
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let mut want = ENVELOPE_AND_BODY_KEYS.to_vec();
    keys.sort_unstable();
    want.sort_unstable();
    assert_eq!(keys, want, "field set");
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["command"], "uki inspect");
    assert_eq!(v["read_only"], true);
    assert_eq!(v["outcome"], status.outcome());
    assert_eq!(v["exit_code"], status.code());
    assert_eq!(
        v["signature"]["cryptographic_verification"],
        "not_performed"
    );
    assert!(
        v["signature"].get("valid").is_none(),
        "no validity claim may exist"
    );
    assert!(
        v["signature"].get("verified").is_none(),
        "no validity claim may exist"
    );
}

#[test]
fn valid_synthetic_uki() {
    let (out, v) = inspect_json(UKI_VALID, &[]);
    assert_eq!(out.status, ExitStatus::Success);
    assert!(out.stderr.is_empty());
    assert_contract(&v, ExitStatus::Success);
    assert_eq!(v["outcome"], "complete");
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["image_error"], Value::Null);
    assert_eq!(v["file"]["size"], UKI_VALID.len() as u64);
    assert_eq!(
        v["file"]["sha256"],
        Sha256Digest::of_bytes(UKI_VALID).to_string()
    );
    assert_eq!(v["architecture"]["machine"], "0x8664");
    assert_eq!(v["architecture"]["name"], "x86_64");
    assert_eq!(v["kernel"]["release"], KVER);
    assert!(
        v["kernel"]["version_string"]
            .as_str()
            .unwrap()
            .starts_with(KVER)
    );
    assert_eq!(v["cmdline"]["build_tokens"], serde_json::json!([BUILD]));
    assert_eq!(v["os_release"]["id"], "fedora");
    assert_eq!(v["os_release"]["version_id"], "44");
    for name in [".linux", ".initrd", ".cmdline", ".osrel", ".sbat"] {
        assert_eq!(required(&v, name), ("present".into(), 1), "{name}");
    }
    let names: Vec<&str> = v["sections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            ".text", ".note.gn", ".idata", ".osrel", ".cmdline", ".sbat", ".linux", ".initrd"
        ]
    );
    // Section hashes cover the raw section data in the file.
    for s in v["sections"].as_array().unwrap() {
        let off = usize::try_from(s["file_offset"].as_u64().unwrap()).unwrap();
        let len = usize::try_from(s["raw_size"].as_u64().unwrap()).unwrap();
        let want = Sha256Digest::of_bytes(&UKI_VALID[off..off + len]).to_string();
        assert_eq!(s["raw_sha256"], want.as_str(), "{}", s["name"]);
        let req = [".linux", ".initrd", ".cmdline", ".osrel", ".sbat"]
            .contains(&s["name"].as_str().unwrap());
        assert_eq!(s["required"], req);
    }
    assert_eq!(v["initrd"]["state"], "detected");
    assert_eq!(v["initrd"]["compression"], "gzip");
    assert_eq!(v["initrd"]["early_cpio_archives"], 1);
    assert_eq!(v["initrd"]["uncompressed_cpio"], false);
    assert_eq!(v["signature"]["present"], false);
    assert_eq!(v["signature"]["certificate_table_present"], false);
    assert_eq!(v["signature"]["certificate_entry_count"], 0);
    assert_eq!(v["structure"]["valid"], true);
    assert_eq!(v["structure"]["problem_count"], 0);
    assert_eq!(v["diagnostics"], serde_json::json!([]));
    assert_eq!(
        v["expected"],
        serde_json::json!({"kernel_release": null, "build_id": null})
    );
}

#[test]
fn valid_uki_with_matching_expectations() {
    let (out, v) = inspect_json(UKI_VALID, &["--kver", KVER, "--build-id", BUILD]);
    assert_eq!(out.status, ExitStatus::Success);
    assert_eq!(v["expected"]["kernel_release"], KVER);
    assert_eq!(v["expected"]["build_id"], BUILD);
}

#[test]
fn missing_required_section() {
    let (out, v) = inspect_json(UKI_MISSING_SBAT, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(out.status.code(), 8);
    assert_contract(&v, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["missing_section"]);
    assert_eq!(required(&v, ".sbat"), ("missing".into(), 0));
    assert_eq!(v["structure"]["valid"], false);
    assert_eq!(v["structure"]["problem_count"], 1);
    let d = &v["diagnostics"][0];
    assert_eq!(d["severity"], "error");
    assert_eq!(d["scope"], "uki");
    assert!(d["message"].as_str().unwrap().contains(".sbat"));
    // Facts that could be determined are still reported, not hidden.
    assert_eq!(v["kernel"]["release"], KVER);
}

#[test]
fn duplicate_required_section() {
    // objcopy refuses duplicates; rename the .osrel section header to .cmdline instead.
    let dup = patch(UKI_VALID, b".osrel\0\0", b".cmdline");
    let (out, v) = inspect_json(&dup, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    let c = codes(&v);
    assert!(
        c.contains(&"duplicate_section".into()) && c.contains(&"missing_section".into()),
        "{c:?}"
    );
    assert_eq!(required(&v, ".cmdline"), ("duplicate".into(), 2));
    assert_eq!(required(&v, ".osrel"), ("missing".into(), 0));
    // A duplicated .cmdline is not interpreted: no build token is reported from it.
    assert_eq!(v["cmdline"]["text"], Value::Null);
}

#[test]
fn invalid_pe_input() {
    let (out, v) = inspect_json(b"this is not a PE image at all", &[]);
    assert_eq!(out.status, ExitStatus::InvalidPe);
    assert_eq!(out.status.code(), 7);
    assert_contract(&v, ExitStatus::InvalidPe);
    assert_eq!(v["image_error"]["kind"], "malformed");
    assert_eq!(codes(&v), ["invalid_pe"]);
    assert_eq!(v["file"]["size"], 29);
    assert_eq!(
        v["file"]["sha256"],
        Sha256Digest::of_bytes(b"this is not a PE image at all").to_string()
    );
    assert_eq!(v["structure"]["valid"], Value::Null);
    assert_eq!(v["sections"], serde_json::json!([]));
    assert_eq!(v["initrd"]["state"], "not_examined");
    assert_eq!(v["signature"]["present"], Value::Null);

    // PE32 (32-bit) is refused as unsupported, not misread.
    let mut pe32 = UKI_VALID.to_vec();
    let lfanew = u32::from_le_bytes(pe32[0x3c..0x40].try_into().unwrap()) as usize;
    pe32[lfanew + 24..lfanew + 26].copy_from_slice(&0x10b_u16.to_le_bytes());
    let (out, v) = inspect_json(&pe32, &[]);
    assert_eq!(out.status, ExitStatus::InvalidPe);
    assert_eq!(v["image_error"]["kind"], "unsupported_pe32");

    let (out, v) = inspect_json(b"", &[]);
    assert_eq!(out.status, ExitStatus::InvalidPe);
    assert_eq!(v["file"]["size"], 0);
}

#[test]
fn truncated_input() {
    // Cut inside the headers.
    let (out, v) = inspect_json(&UKI_VALID[..200], &[]);
    assert_eq!(out.status, ExitStatus::InvalidPe);
    assert_eq!(v["image_error"]["kind"], "malformed");
    // Cut inside the section data.
    let (out, v) = inspect_json(&UKI_VALID[..0x1800], &[]);
    assert_eq!(out.status, ExitStatus::InvalidPe);
    assert_eq!(v["image_error"]["kind"], "section_out_of_bounds");
    assert!(
        v["image_error"]["message"]
            .as_str()
            .unwrap()
            .contains(".initrd")
    );
    // Every prefix that cuts headers or section data yields a well-formed document and a
    // non-zero status. The section data ends at 0x1c00; the bytes after it are the COFF symbol
    // table left by ld/objcopy, which PE images do not need, so longer prefixes may succeed.
    const SECTION_DATA_END: usize = 0x1c00;
    assert!(UKI_VALID.len() > SECTION_DATA_END);
    for len in (0..SECTION_DATA_END).step_by(97) {
        let (out, v) = inspect_json(&UKI_VALID[..len], &[]);
        assert_ne!(out.status, ExitStatus::Success, "{len}-byte prefix");
        assert_contract(&v, out.status);
    }
    let (out, _) = inspect_json(&UKI_VALID[..SECTION_DATA_END], &[]);
    assert_eq!(
        out.status,
        ExitStatus::Success,
        "only the symbol table is missing"
    );
}

#[test]
fn invalid_command_line_identity_in_the_image() {
    // Two ruki.uki= tokens.
    let (out, v) = inspect_json(UKI_TWO_TOKENS, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["build_token_count"]);
    assert_eq!(
        v["cmdline"]["build_tokens"],
        serde_json::json!([BUILD, BUILD])
    );
    // A token whose value is not a build id (same length, uppercase hex).
    let bad = patch(UKI_VALID, BUILD.as_bytes(), BUILD.to_uppercase().as_bytes());
    let (out, v) = inspect_json(&bad, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["build_token_invalid"]);
    // A forbidden argument smuggled into .cmdline (same length as "rhgb quiet").
    let forbidden = patch(UKI_VALID, b"rhgb quiet", b"initrd=/xx");
    let (out, v) = inspect_json(&forbidden, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["cmdline_invalid"]);
    assert!(
        v["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("initrd")
    );
}

#[test]
fn identity_mismatch_against_expectations() {
    let other = "ffffffffffffffffffffffffffffffff";
    let (out, v) = inspect_json(UKI_VALID, &["--build-id", other]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["build_token_mismatch"]);
    let (out, v) = inspect_json(UKI_VALID, &["--kver", "6.99.0-1.ruki.x86_64+debug"]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["kernel_release_mismatch"]);
}

#[test]
fn invalid_identity_arguments_are_usage_errors() {
    let (_d, p) = file(UKI_VALID);
    let path = p.to_str().unwrap();
    for args in [
        &["uki", "inspect", path, "--kver", "../../etc"][..],
        &["uki", "inspect", path, "--kver", ""][..],
        &["uki", "inspect", path, "--build-id", "not-hex"][..],
        &[
            "uki",
            "inspect",
            path,
            "--build-id",
            "00000000000000000000000000000000",
        ][..],
        &["uki", "inspect"][..],
    ] {
        let out = ruki(args);
        assert_eq!(out.status, ExitStatus::InvalidInput, "{args:?}");
        assert_eq!(out.status.code(), 2);
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(!out.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn missing_and_unreadable_files() {
    let d = tempfile::tempdir().unwrap();
    let missing = d.path().join("absent.efi");
    let out = ruki(&["uki", "inspect", missing.to_str().unwrap(), "--json"]);
    assert_eq!(out.status, ExitStatus::FileUnreadable);
    assert_eq!(out.status.code(), 6);
    let v = out.json();
    assert_contract(&v, ExitStatus::FileUnreadable);
    assert_eq!(v["image_error"]["kind"], "not_found");
    assert_eq!(v["file"], serde_json::json!({"size": null, "sha256": null}));
    assert_eq!(codes(&v), ["file_unreadable"]);

    let out = ruki(&["uki", "inspect", d.path().to_str().unwrap(), "--json"]);
    assert_eq!(out.status, ExitStatus::FileUnreadable);
    assert_eq!(out.json()["image_error"]["kind"], "is_a_directory");

    let p = d.path().join("locked.efi");
    fs::write(&p, UKI_VALID).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&p).is_ok() {
        eprintln!("skipped permission case: running with privileges that bypass file permissions");
        return;
    }
    let out = ruki(&["uki", "inspect", p.to_str().unwrap(), "--json"]);
    assert_eq!(out.status, ExitStatus::FileUnreadable);
    assert_eq!(out.json()["image_error"]["kind"], "permission_denied");
}

#[test]
fn signature_presence_is_never_reported_as_verification() {
    let signed = with_fake_signature(UKI_VALID);
    let (out, v) = inspect_json(&signed, &[]);
    // The junk signature is reported as present, and the command still succeeds structurally:
    // presence is all `uki inspect` examines.
    assert_eq!(out.status, ExitStatus::Success);
    let s = &v["signature"];
    assert_eq!(s["present"], true);
    assert_eq!(s["certificate_table_present"], true);
    assert_eq!(s["certificate_entry_count"], 1);
    assert_eq!(s["entries"][0]["certificate_type"], "0x0002");
    assert_eq!(s["entries"][0]["revision"], "0x0200");
    assert_eq!(s["cryptographic_verification"], "not_performed");
    assert!(
        s["note"]
            .as_str()
            .unwrap()
            .contains("not cryptographically verified")
    );

    let (_d, p) = file(&signed);
    let text = ruki(&["uki", "inspect", p.to_str().unwrap()]);
    assert_eq!(text.status, ExitStatus::Success);
    assert!(
        text.stdout
            .contains("  Signature:     Present, not verified\n"),
        "{}",
        text.stdout
    );
    let lower = text.stdout.to_lowercase();
    for claim in [
        "signature valid",
        "valid signature",
        "signature verified",
        "verified signature",
        "trusted",
    ] {
        assert!(
            !lower.contains(claim),
            "text output claims {claim:?}:\n{}",
            text.stdout
        );
    }
}

#[test]
fn corrupt_certificate_table_is_a_finding() {
    let mut signed = with_fake_signature(UKI_VALID);
    let n = signed.len();
    signed[n - 24..n - 20].copy_from_slice(&4_u32.to_le_bytes()); // dwLength < header
    let (out, v) = inspect_json(&signed, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["certificate_table_invalid"]);
    assert_eq!(v["signature"]["present"], Value::Null);
    assert!(v["signature"]["table_error"].is_string());
}

#[test]
fn human_output() {
    let (_d, p) = file(UKI_VALID);
    let out = ruki(&["uki", "inspect", p.to_str().unwrap()]);
    assert_eq!(out.status, ExitStatus::Success);
    for want in [
        "  Architecture:  x86_64\n",
        &format!("  Kernel:        {KVER}\n"),
        &format!("  Build:         {BUILD}\n"),
        "  Initramfs:     gzip\n",
        "  Signature:     None\n",
        ": Valid UKI structure\n",
    ] {
        assert!(
            out.stdout.contains(want),
            "missing {want:?}:\n{}",
            out.stdout
        );
    }
    let (_d2, p2) = file(UKI_MISSING_SBAT);
    let out = ruki(&["uki", "inspect", p2.to_str().unwrap()]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert!(out.stdout.contains(": Invalid UKI structure\n"));
    assert!(
        out.stdout
            .ends_with("Error: Required section .sbat is missing.\n")
    );
    let out = ruki(&["uki", "inspect", "/nonexistent/ruki-test.efi"]);
    assert_eq!(out.status, ExitStatus::FileUnreadable);
    assert!(out.stdout.is_empty());
    assert!(out.stderr.starts_with("Error: Cannot read "));
}

#[test]
fn inspected_file_is_not_modified() {
    let (_d, p) = file(UKI_VALID);
    let before = (
        fs::read(&p).unwrap(),
        fs::metadata(&p).unwrap().modified().unwrap(),
    );
    let out = ruki(&["uki", "inspect", p.to_str().unwrap(), "--json"]);
    assert_eq!(out.status, ExitStatus::Success);
    let after = (
        fs::read(&p).unwrap(),
        fs::metadata(&p).unwrap().modified().unwrap(),
    );
    assert_eq!(before, after);
    let entries: Vec<PathBuf> = fs::read_dir(p.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        entries,
        std::slice::from_ref(&p),
        "no other file was created next to the input"
    );
}

#[test]
fn every_outcome_emits_the_same_field_set() {
    let cases: Vec<(Vec<u8>, ExitStatus)> = vec![
        (UKI_VALID.to_vec(), ExitStatus::Success),
        (UKI_MISSING_SBAT.to_vec(), ExitStatus::UkiInvalid),
        (b"junk".to_vec(), ExitStatus::InvalidPe),
    ];
    for (bytes, status) in cases {
        let (out, _) = inspect_json(&bytes, &[]);
        assert_eq!(out.status, status);
        assert_contract_raw(&out.stdout, status);
    }
    let out = ruki(&["uki", "inspect", "/nonexistent/x.efi", "--json"]);
    assert_contract_raw(&out.stdout, ExitStatus::FileUnreadable);
}

// ---------------------------------------------------------------------------------------------
// The strict .sbat member
// ---------------------------------------------------------------------------------------------

#[test]
fn valid_uki_reports_its_sbat_records() {
    let (out, v) = inspect_json(UKI_VALID, &[]);
    assert_eq!(out.status, ExitStatus::Success);
    assert_eq!(v["sbat"]["valid"], true);
    assert_eq!(v["sbat"]["invalid_kind"], Value::Null);
    let records = v["sbat"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["component_name"], "sbat");
    assert_eq!(records[1]["component_name"], "systemd-stub");
    assert_eq!(records[1]["component_generation"], 1);
    assert_eq!(records[1]["vendor_url"], "https://systemd.io/");
    let (_d, p) = file(UKI_VALID);
    let text = ruki(&["uki", "inspect", p.to_str().unwrap()]);
    assert!(
        text.stdout
            .contains("  SBAT:          sbat,1 systemd-stub,1\n"),
        "{}",
        text.stdout
    );
}

#[test]
fn dracut_108_merge_defect_is_uki_invalid_exit_8() {
    let f44 = bldr::PeBuilder::uki(KVER, BUILD)
        .with_sbat(&bldr::f44_shaped_sbat())
        .build();
    let (out, v) = inspect_json(&f44, &[]);
    assert_eq!(out.status, ExitStatus::UkiInvalid);
    assert_contract(&v, ExitStatus::UkiInvalid);
    assert_eq!(codes(&v), ["sbat_invalid"]);
    assert_eq!(v["sbat"]["valid"], false);
    assert_eq!(v["sbat"]["invalid_kind"], "data_after_nul");
    assert_eq!(v["sbat"]["records"], Value::Array(vec![]));
    assert!(
        v["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("shim ignores it")
    );
    let (_d, p) = file(&f44);
    let text = ruki(&["uki", "inspect", p.to_str().unwrap()]);
    assert_eq!(text.status, ExitStatus::UkiInvalid);
    assert!(
        text.stdout
            .contains("  SBAT:          Invalid (data_after_nul)\n"),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("Error: .sbat: non-NUL data"));
}

#[test]
fn missing_sbat_is_not_examined() {
    let (_, v) = inspect_json(UKI_MISSING_SBAT, &[]);
    assert_eq!(v["sbat"]["valid"], Value::Null);
    assert_eq!(v["sbat"]["invalid_kind"], Value::Null);
}
