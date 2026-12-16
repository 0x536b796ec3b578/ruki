// `ruki status` diagnostics.

use super::*;

fn kv(s: &str) -> KernelRelease {
    s.parse().unwrap()
}

fn ledger(builds: &[(u8, &str, BuildState)]) -> Ledger {
    let mut l = Ledger::new();
    for (n, k, s) in builds {
        let id = format!("{n:032x}").parse().unwrap();
        l.insert(BuildRecord::new(id, kv(k), *s)).unwrap();
    }
    l
}

fn coverage(builds: &[(u8, &str, BuildState)], newest: &str) -> Vec<(&'static str, Severity)> {
    let l = ledger(builds);
    let good = l.records().find(|r| r.state == BuildState::Good).cloned();
    let mut out = Vec::new();
    kernel_coverage(&l, good.as_ref(), Some(&kv(newest)), &mut out);
    out.iter().map(|d| (d.code, d.severity)).collect()
}

#[test]
fn the_newest_kernel_is_covered_or_the_reason_is_reported() {
    use BuildState::*;
    let g = (1, "7.3.8-300.fc45.x86_64", Good);
    // Good is the newest: nothing to say.
    assert!(coverage(&[g], "7.3.8-300.fc45.x86_64").is_empty());
    // A newer kernel with no build: Ruki is behind.
    assert_eq!(
        coverage(&[g], "7.3.10-300.fc45.x86_64"),
        vec![("ruki_behind_kernel", Severity::Warning)]
    );
    let k = "7.3.10-300.fc45.x86_64";
    for (state, want) in [
        (Staged, ("trial_pending", Severity::Info)),
        (Trying, ("trial_running", Severity::Info)),
        (Deferred, ("trial_waiting", Severity::Warning)),
        (FellBack, ("trial_failed", Severity::Warning)),
        (NotConfirmed, ("trial_failed", Severity::Warning)),
        (Rejected, ("kernel_rejected", Severity::Info)),
    ] {
        assert_eq!(coverage(&[g, (2, k, state)], k), vec![want], "{state}");
    }
    // A pending trial outranks an older failed build of the same kernel.
    assert_eq!(
        coverage(&[g, (2, k, FellBack), (3, k, Staged)], k),
        vec![("trial_pending", Severity::Info)]
    );
    // No good build yet.
    assert_eq!(
        coverage(&[], k),
        vec![("ruki_behind_kernel", Severity::Warning)]
    );
}

/// Regression: on a boot of a build signed with a previous key,
/// `ruki status` reported the slot as enrolled (info) although it cannot have unlocked.
#[test]
fn a_boot_of_a_previous_key_build_warns_that_the_tpm_was_not_used() {
    use crate::state::model::{SignerPhase, SignerRecord, TpmRecord};
    use rukibldr::Sha256Digest;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    const UUID: &str = "cfaebddf-8541-4fd6-952c-b86bb1810cc7";
    let root = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(root.path()).unwrap().uid();
    let p = |rel: &str| root.path().join(rel);
    std::fs::create_dir_all(p("etc/ruki")).unwrap();
    std::fs::create_dir_all(p("proc")).unwrap();
    std::fs::set_permissions(p("etc/ruki"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = crate::config::RukiConfig {
        signing_key: "/etc/ruki/keys/uki-signing.key".into(),
        signing_cert: "/etc/ruki/keys/uki-signing.crt".into(),
        signing_cert_sha256: Sha256Digest::from_bytes([1; 32]),
        health: crate::config::HealthPolicy::default(),
        tpm: crate::config::TpmConfig::default(),
    };
    // `render` writes a fresh configuration (TPM2 keys commented out); add the profile.
    let text = format!(
        "{}tpm.unlock = tpm2\ntpm.root_luks_uuid = {UUID}\n",
        crate::config::render(&cfg)
    );
    std::fs::write(p("etc/ruki/ruki.conf"), text).unwrap();
    let id = format!("{:032x}", 7);
    std::fs::write(
        p("proc/cmdline"),
        format!("root=UUID=x ruki.uki={id} quiet\n"),
    )
    .unwrap();
    let env = Environment::new(
        crate::SystemRoot::with_root(root.path()),
        Box::new(rukibootmgr::vars::MemoryReader::default()),
    )
    .with_setup_host(crate::SetupHost {
        config: p("etc/ruki/ruki.conf"),
        key_dir: p("etc/ruki/keys"),
        openssl: p("usr/bin/openssl"),
        owner: uid,
    });
    let ledger_signed_by = |cert: u8| {
        let mut l = Ledger::new();
        let mut b = BuildRecord::new(
            id.parse().unwrap(),
            kv("7.3.6-300.fc45.x86_64"),
            BuildState::Good,
        );
        b.cert = Some(Sha256Digest::from_bytes([cert; 32]));
        l.insert(b).unwrap();
        l.tpm = Some(Box::new(TpmRecord {
            luks_uuid: UUID.into(),
            tpm_slot: Some(3),
            ..TpmRecord::default()
        }));
        l.set_signer(SignerRecord {
            cert: Sha256Digest::from_bytes([1; 32]),
            hardened: true,
            phase: SignerPhase::Active,
        });
        l
    };
    let summary = |l: &Ledger| {
        let mut out = Vec::new();
        tpm_summary(&env, l, &mut out);
        out.iter().map(|d| (d.code, d.severity)).collect::<Vec<_>>()
    };
    assert_eq!(
        summary(&ledger_signed_by(2)),
        vec![("tpm_not_used", Severity::Warning)]
    );
    let l = ledger_signed_by(1);
    assert_ne!(
        summary(&l),
        vec![("tpm_not_used", Severity::Warning)],
        "current-key build"
    );
}

/// A changed-inputs warning must not tell the user to run `ruki update` while a build from the
/// current inputs is already staged or in its trial (observed on Fedora 45 during a trial).
#[test]
fn a_rebuild_already_in_trial_is_reported_instead_of_recommended() {
    use rukibldr::Sha256Digest;
    let k = "7.3.6-300.fc45.x86_64";
    let live = Sha256Digest::from_bytes([5; 32]);
    let with = |state: BuildState, inputs: u8, kver: &str| {
        let mut l = ledger(&[(1, k, BuildState::Good)]);
        let mut b = BuildRecord::new(format!("{:032x}", 2).parse().unwrap(), kv(kver), state);
        b.inputs = Some(Sha256Digest::from_bytes([inputs; 32]));
        l.insert(b).unwrap();
        l
    };
    let good = |l: &Ledger| {
        l.records()
            .find(|r| r.state == BuildState::Good)
            .cloned()
            .unwrap()
    };
    for state in [BuildState::Staged, BuildState::Trying] {
        let l = with(state, 5, k);
        assert!(rebuild_in_trial(&l, &good(&l), live).is_some(), "{state}");
    }
    for (state, inputs, kver) in [
        (BuildState::Installed, 5, k), // `ruki update` still stages it
        (BuildState::Rejected, 5, k),  // rolled back
        (BuildState::Staged, 6, k),    // other inputs
        (BuildState::Staged, 5, "7.3.8-300.fc45.x86_64"), // other kernel
    ] {
        let l = with(state, inputs, kver);
        assert!(
            rebuild_in_trial(&l, &good(&l), live).is_none(),
            "{state} {inputs} {kver}"
        );
    }
}

/// When the inputs return to those of the build `ruki boot rollback` would choose, `ruki update`
/// reports up_to_date and changes nothing; the advice must be the rollback (observed on Fedora 45).
#[test]
fn inputs_that_return_to_the_rollback_target_recommend_the_rollback() {
    use rukibldr::Sha256Digest;
    let k = "7.3.6-300.fc45.x86_64";
    let live = Sha256Digest::from_bytes([5; 32]);
    let mut l = ledger(&[(1, k, BuildState::Good)]);
    let id: BuildId = format!("{:032x}", 2).parse().unwrap();
    let mut b = BuildRecord::new(id, kv(k), BuildState::Superseded);
    b.inputs = Some(live);
    l.insert(b).unwrap();
    assert_eq!(
        rebuilt_by_rollback(&l, Some(id), live).map(|r| r.id),
        Some(id)
    );
    assert!(rebuilt_by_rollback(&l, Some(id), Sha256Digest::from_bytes([6; 32])).is_none());
    assert!(
        rebuilt_by_rollback(&l, None, live).is_none(),
        "no rollback target"
    );
}

/// A renamed or removed unit leaves its enablement link behind: `ruki status` names it. Links of
/// units that exist, and other packages' links, are not reported.
#[test]
fn an_enablement_link_whose_unit_is_gone_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wants = root.join("etc/systemd/system/multi-user.target.wants");
    let units = root.join("usr/lib/systemd/system");
    std::fs::create_dir_all(&wants).unwrap();
    std::fs::create_dir_all(&units).unwrap();
    for name in ["ruki-boot-reconcile.service", "ruki-boot-confirm.service"] {
        std::fs::write(units.join(name), "").unwrap();
        std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{name}"), wants.join(name))
            .unwrap();
    }
    let sys = rukibootmgr::system::SystemRoot::with_root(root);
    assert!(stale_unit_links(&sys).is_empty());
    for name in ["ruki-boot-observe.service", "sshd.service"] {
        std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{name}"), wants.join(name))
            .unwrap();
    }
    assert_eq!(stale_unit_links(&sys), ["ruki-boot-observe.service"]);
}
