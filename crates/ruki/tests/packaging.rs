//! The files the package installs (`packaging/systemd/`, `packaging/kernel-install/`) and the spec
//! template, checked against `ruki`'s interface.

const CONFIRM_SERVICE: &str = include_str!("../../../packaging/systemd/ruki-boot-confirm.service");
const RECONCILE_SERVICE: &str =
    include_str!("../../../packaging/systemd/ruki-boot-reconcile.service");
const PRESET: &str = include_str!("../../../packaging/systemd/80-ruki.preset");
const SHIM: &str = include_str!("../../../packaging/kernel-install/96-ruki.install");
const SPEC: &str = include_str!("../../../packaging/ruki.spec.in");
const INSTALL: &str = include_str!("../../../packaging/install.sh");
const MODULE_SETUP: &str =
    include_str!("../../../packaging/dracut/90ruki-pcrextend/module-setup.sh");

/// The values of every `key=` line of a unit file (comments excluded), split on whitespace.
fn unit_values(unit: &str, keys: &[&str]) -> Vec<String> {
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| keys.contains(k))
        .flat_map(|(_, v)| v.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .collect()
}

#[test]
fn the_confirmation_service_cannot_satisfy_its_own_readiness_check() {
    // Everything the service activates or is ordered against.
    let pulled = unit_values(
        CONFIRM_SERVICE,
        &[
            "Requires",
            "Wants",
            "BindsTo",
            "Upholds",
            "Requisite",
            "After",
            "PartOf",
        ],
    );
    assert!(pulled.contains(&"boot-complete.target".to_owned()));
    // The health queries name no unit at all.
    for query in ruki::HEALTH_QUERIES {
        for arg in query {
            assert!(!pulled.iter().any(|u| arg.contains(u.as_str())), "{arg}");
            assert!(!arg.contains("boot-complete"), "{arg}");
            assert!(
                !arg.contains(".target") && !arg.contains(".service"),
                "{arg}"
            );
        }
        assert!(["show", "list-units"].contains(&query[0]), "{query:?}");
    }
    // Boot completion is the manager's own record.
    assert!(ruki::HEALTH_QUERIES[0].contains(&"--property=FinishTimestampMonotonic"));
    assert!(ruki::HEALTH_QUERIES[0].contains(&"--property=SystemState"));
    assert_eq!(ruki::SETTLE_SECONDS, 120);
}

#[test]
fn the_units_do_nothing_but_run_ruki() {
    // One command each, no helper that could start, wait for or mark anything.
    assert_eq!(
        unit_values(CONFIRM_SERVICE, &["ExecStart"]),
        ["/usr/bin/ruki", "boot", "confirm", "--wait"]
    );
    assert_eq!(
        unit_values(RECONCILE_SERVICE, &["ExecStart"]),
        ["/usr/bin/ruki", "boot", "reconcile"]
    );
    for unit in [CONFIRM_SERVICE, RECONCILE_SERVICE] {
        assert!(
            unit_values(
                unit,
                &[
                    "ExecStartPre",
                    "ExecStartPost",
                    "ExecCondition",
                    "ExecStopPost"
                ]
            )
            .is_empty()
        );
        assert!(!unit.contains("systemctl") && !unit.contains("sleep"));
        assert_eq!(unit_values(unit, &["WantedBy"]), ["multi-user.target"]);
        assert!(unit_values(unit, &["Restart", "StartLimitBurst"]).is_empty());
    }
}

#[test]
fn two_units_cover_the_boot_lifecycle_and_nothing_else_is_enabled() {
    let enabled: Vec<&str> = PRESET
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .collect();
    assert_eq!(
        enabled,
        [
            "enable ruki-boot-reconcile.service",
            "enable ruki-boot-confirm.service"
        ]
    );
    // Observation runs early, before fwupd can take BootNext, and never waits for the
    // confirmation or for boot completion.
    assert_eq!(unit_values(RECONCILE_SERVICE, &["Type"]), ["oneshot"]);
    let before = unit_values(RECONCILE_SERVICE, &["Before"]);
    assert!(before.contains(&"fwupd.service".to_owned()));
    let reconcile_deps = unit_values(RECONCILE_SERVICE, &["After", "Requires", "Wants"]);
    assert!(
        !reconcile_deps
            .iter()
            .any(|u| u.contains("boot-complete") || u.contains("confirm"))
    );
    // The observation reports through exit 3 and must not become a failed unit by it.
    assert_eq!(
        unit_values(RECONCILE_SERVICE, &["SuccessExitStatus"]),
        ["3"]
    );
    // The confirmation waits inside `ruki`, so it must not hold back the end of startup, the
    // record its health check reads: Type=exec is active as soon as the command runs.
    assert_eq!(unit_values(CONFIRM_SERVICE, &["Type"]), ["exec"]);
    let after = unit_values(CONFIRM_SERVICE, &["After"]);
    assert!(after.contains(&"ruki-boot-reconcile.service".to_owned()));
    assert!(after.contains(&"boot-complete.target".to_owned()));
    assert!(unit_values(CONFIRM_SERVICE, &["TimeoutStartSec", "RemainAfterExit"]).is_empty());
    for unit in [CONFIRM_SERVICE, RECONCILE_SERVICE] {
        assert!(
            unit_values(unit, &["ConditionPathExists"])
                .contains(&"/var/lib/ruki/ledger".to_owned())
        );
    }
}

fn code_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn the_shim_can_only_exit_zero_and_only_calls_ruki() {
    assert!(SHIM.starts_with("#!/usr/bin/sh\n"));
    assert_eq!(
        code_lines(SHIM),
        [
            "RUKI=/usr/bin/ruki",
            "[ -x \"$RUKI\" ] || exit 0",
            "\"$RUKI\" kernel-install \"$@\"",
            "exit 0",
        ]
    );
    // No `set -e`, no `exec` (a crash or a kill of ruki must still end in `exit 0`), and never
    // the "skip the remaining plugins" status.
    for forbidden in ["set -e", "exec ", "exit 77", "exit 1", "|| exit $", "&&"] {
        assert!(
            !code_lines(SHIM).iter().any(|l| l.contains(forbidden)),
            "{forbidden}"
        );
    }
}

#[test]
fn the_package_installs_the_plugin_units_and_preset_consistently() {
    // Packaged locations: the binary the plugin and the units name, kernel-install's vendor
    // plugin directory, the vendor unit directory and a preset.
    assert!(!SPEC.contains("Source2"));
    for needle in [
        "%{_bindir}/ruki",
        "%{_prefix}/lib/kernel/install.d/96-ruki.install",
        "%{_unitdir}/ruki-boot-reconcile.service",
        "%{_unitdir}/ruki-boot-confirm.service",
        "%{_presetdir}/80-ruki.preset",
        "cargo build --release --locked --offline",
        "cargo test --release --locked --offline --workspace",
        "%autosetup -n ruki-%{version} -a1\n",
        // The same installation as `make install`.
        "\npackaging/install.sh files %{buildroot} target/release/ruki\n",
        "%{_prefix}/lib/dracut/modules.d/90ruki-pcrextend/\n",
    ] {
        assert!(SPEC.contains(needle), "{needle}");
    }
    // packaging/dist.sh sets the version from Cargo.toml.
    assert!(SPEC.contains("Version:        @VERSION@\n"));
    for macro_line in ["%systemd_post ", "%systemd_preun ", "%systemd_postun "] {
        let line = SPEC.lines().find(|l| l.starts_with(macro_line)).unwrap();
        assert!(
            line.ends_with("ruki-boot-reconcile.service ruki-boot-confirm.service"),
            "{line}"
        );
    }
    let enabled: Vec<&str> = PRESET
        .lines()
        .filter_map(|l| l.strip_prefix("enable "))
        .collect();
    assert_eq!(
        enabled,
        ["ruki-boot-reconcile.service", "ruki-boot-confirm.service"]
    );
    // On erase only (not on upgrade), the boot is given back to the firmware's other entries;
    // a failure never fails the package transaction, and nothing is purged.
    assert!(SPEC.contains("if [ \"$1\" -eq 0 ] && [ -e %{_sharedstatedir}/ruki/ledger ]; then"));
    assert!(SPEC.contains("%{_bindir}/ruki disable >/dev/null 2>&1"));
    assert!(!SPEC.contains("--purge >"), "the package never purges");
    // The package never owns Ruki's key or state directories.
    for owned in ["%{_sysconfdir}/ruki", "%{_sharedstatedir}/ruki\n", "%dir"] {
        assert!(!SPEC.contains(owned), "{owned}");
    }
}

const CHECK_RPM: &str = include_str!("../../../packaging/check-rpm.sh");
const VERIFY_DIST: &str = include_str!("../../../packaging/verify-dist.sh");
const INSTALL_SH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/install.sh");

/// `packaging/install.sh list`: the installed paths, relative to `/`.
fn installed_list() -> Vec<String> {
    let out = std::process::Command::new("bash")
        .args([INSTALL_SH, "list"])
        .output()
        .unwrap();
    assert!(out.status.success() && out.stderr.is_empty());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// `install.sh list` is the one list of installed files: the spec's `%files` (Fedora's macros
/// expanded) declares exactly those, plus the dracut module's directory it owns.
#[test]
fn the_spec_declares_exactly_the_listed_files() {
    let mut listed: Vec<String> = installed_list().iter().map(|p| format!("/{p}")).collect();
    let section = SPEC
        .split("%files\n")
        .nth(1)
        .unwrap()
        .split("%changelog")
        .next()
        .unwrap();
    let mut packaged: Vec<String> = section
        .lines()
        .filter(|l| l.starts_with("%{"))
        .map(|l| {
            l.replace("%{_bindir}", "/usr/bin")
                .replace("%{_prefix}", "/usr")
                .replace("%{_unitdir}", "/usr/lib/systemd/system")
                .replace("%{_presetdir}", "/usr/lib/systemd/system-preset")
        })
        .collect();
    let dirs: Vec<String> = packaged
        .iter()
        .filter(|p| p.ends_with('/'))
        .cloned()
        .collect();
    assert_eq!(dirs, ["/usr/lib/dracut/modules.d/90ruki-pcrextend/"]);
    // A directory entry packages every file under it: expand it from the list.
    packaged.retain(|p| !p.ends_with('/'));
    packaged.extend(listed.iter().filter(|p| p.starts_with(&dirs[0])).cloned());
    listed.sort();
    packaged.sort();
    assert_eq!(listed, packaged);
}

/// `install.sh files` (the RPM's `%install` and `make install`) installs exactly the listed files,
/// and the verification scripts take the list from `install.sh` instead of keeping a copy.
#[test]
fn the_list_is_what_gets_installed_and_what_gets_checked() {
    let listed = installed_list();
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("ruki");
    std::fs::write(&bin, "").unwrap();
    std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let dest = dir.path().join("root");
    let status = std::process::Command::new("bash")
        .arg(INSTALL_SH)
        .arg("files")
        .arg(&dest)
        .arg(&bin)
        .status()
        .unwrap();
    assert!(status.success());
    let mut installed = Vec::new();
    let mut stack = vec![dest.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                installed.push(p.strip_prefix(&dest).unwrap().display().to_string());
            }
        }
    }
    let mut want = listed.clone();
    want.sort();
    installed.sort();
    assert_eq!(installed, want);
    for (name, script) in [("check-rpm.sh", CHECK_RPM), ("verify-dist.sh", VERIFY_DIST)] {
        assert!(script.contains("install.sh list"), "{name}");
        for path in &listed {
            assert!(!script.contains(path.as_str()), "{name} repeats {path}");
        }
    }
    // Removal is the RPM's: nothing in the script deletes the key, the state, keyslots or the
    // enrollment.
    assert!(!INSTALL.contains("\nremove)"));
    for kept in [
        "rm ",
        "/etc/ruki",
        "/var/lib/ruki\"",
        "cryptsetup",
        "systemd-cryptenroll",
        "--purge",
    ] {
        assert!(
            !INSTALL.lines().any(|l| !l.trim_start().starts_with('#')
                && l.contains(kept)
                && !l.contains("echo")),
            "{kept}"
        );
    }
}

/// The plugin never fails a kernel transaction: whether `ruki` is missing, fails or is killed,
/// it exits 0, and it passes kernel-install's arguments through unchanged.
#[test]
fn the_shim_exits_zero_whatever_happens_to_ruki() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("ruki");
    let args_file = dir.path().join("args");
    let shim = dir.path().join("96-ruki.install");
    std::fs::write(&shim, SHIM.replace("/usr/bin/ruki", fake.to_str().unwrap())).unwrap();
    let run = || {
        std::process::Command::new("sh")
            .arg(&shim)
            .args([
                "add",
                "7.3.8-300.fc45.x86_64",
                "/boot/x",
                "/lib/modules/x/vmlinuz",
            ])
            .status()
            .unwrap()
    };
    // Missing.
    assert_eq!(run().code(), Some(0));
    for body in [
        format!("echo \"$@\" > {}\nexit 3", args_file.display()),
        "kill -KILL $$".to_owned(),
    ] {
        std::fs::write(&fake, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        assert_eq!(run().code(), Some(0), "{body}");
    }
    assert_eq!(
        std::fs::read_to_string(&args_file).unwrap(),
        "kernel-install add 7.3.8-300.fc45.x86_64 /boot/x /lib/modules/x/vmlinuz\n"
    );
}

/// rpmbuild rewrites `#!/bin/...` shebangs to `#!/usr/bin/...`. The installed scripts already use
/// the /usr form, so the RPM and `make install` install byte-identical files; the dracut module's
/// bytes are part of the TPM2 build fingerprint, and a difference would ask for a rebuild whenever
/// one installation replaced the other.
#[test]
fn installed_scripts_use_usr_bin_shebangs() {
    for (name, script) in [("module-setup.sh", MODULE_SETUP), ("96-ruki.install", SHIM)] {
        let first = script.lines().next().unwrap();
        assert!(first.starts_with("#!/usr/bin/"), "{name}: {first}");
    }
}

/// `make install` checks for exactly the packages the RPM requires (the spec's `Requires:`; the
/// version bound and weak dependencies are the RPM's alone).
#[test]
fn make_install_checks_the_packages_the_rpm_requires() {
    let checked: Vec<&str> = INSTALL
        .lines()
        .find_map(|l| l.split("(rpm -q ").nth(1))
        .unwrap()
        .split(" || true)")
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    let required: Vec<&str> = SPEC
        .lines()
        .filter_map(|l| l.strip_prefix("Requires:"))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let (mut a, mut b) = (checked, required);
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
}

/// The README's TPM2 procedure and the program agree: enrollment comes after `Ruki: OK`, the user
/// is told to wait for it without restarting, and every quoted status and command exists. (That
/// `Ruki: OK` really means an enrollable boot is tested with the trial lifecycle.)
#[test]
fn the_readme_enrolls_the_tpm2_only_after_the_trial_boot_is_confirmed() {
    const README: &str = include_str!("../../../README.md");
    let at = |text: &str| {
        README
            .find(text)
            .unwrap_or_else(|| panic!("the README lacks {text:?}"))
    };
    let steps = [
        "sudo ruki key init",
        "tpm.unlock = tpm2",
        "sudo mokutil --import /etc/ruki/keys/uki-signing.der",
        "sudo ruki update\n",
        "Do not restart",
        "Ruki: OK",
        "sudo ruki tpm enroll",
        "TPM2 unlock: Active",
    ]
    .map(at);
    assert!(steps.is_sorted(), "{steps:?}");
    at("sudo ruki boot stage");

    // Every `ruki` command in the README is one the program knows.
    for line in README.lines() {
        for part in line.split("sudo ruki ").skip(1) {
            let args: Vec<&str> = part
                .split(['`', '#', '|'])
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .filter(|a| !a.starts_with(['-', '<']) && a.len() != 8)
                .chain(["--help"])
                .collect();
            let o = std::process::Command::new(env!("CARGO_BIN_EXE_ruki"))
                .args(&args)
                .output()
                .unwrap();
            assert!(o.status.success(), "{args:?} in: {line}");
        }
    }
}
