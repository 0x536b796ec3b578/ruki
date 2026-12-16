// TPM2 state evaluation, journal parsing, header backups and enrollment decisions.

use super::*;

#[test]
fn lockout_parsing() {
    let t = "TPM2_PT_PERMANENT:\n  inLockout:                 0\nTPM2_PT_LOCKOUT_COUNTER: 0x2\nTPM2_PT_MAX_AUTH_FAIL: 0x20\n";
    assert_eq!(
        parse_lockout(t),
        Some(Lockout {
            in_lockout: false,
            counter: 2,
            max_tries: Some(32)
        })
    );
    assert_eq!(parse_lockout("nothing"), None);
}

#[test]
fn unlock_mechanism_from_the_cryptsetup_journal() {
    let tpm = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/vda3.\nAutomatically discovered security TPM2 token unlocks volume.\n";
    assert_eq!(unlock_from_journal(tpm), Unlock::Tpm2);
    let pass = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/vda3.\nNo valid TPM2 token data found.\n";
    assert!(matches!(unlock_from_journal(pass), Unlock::Other(_)));
    assert_eq!(unlock_from_journal(""), Unlock::Unknown);
    // Observed on Fedora 45: the discovery line precedes a policy mismatch, then the passphrase.
    let refused = "Automatically discovered security TPM2 token unlocks volume.\nTPM policy does not match current system state. Either system has been tampered with or policy out-of-date: Operation not permitted\nSet cipher aes, mode xts-plain64, key size 512 bits for device /dev/vda3.\n";
    assert!(matches!(unlock_from_journal(refused), Unlock::Other(_)));
    // Observed on Fedora 45 (PIN): a wrong PIN, then the right one, is a TPM2 unlock.
    let pin_retry = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/vda3.\nAutomatically discovered security TPM2 token unlocks volume.\nWARNING:esys:src/tss2-esys/api/Esys_StartAuthSession.c:380:Esys_StartAuthSession_Finish() Received TPM Error\nBad password.\n";
    assert_eq!(unlock_from_journal(pin_retry), Unlock::Tpm2);
    // PIN attempts exhausted, then the passphrase: a second volume setup follows.
    let pin_fallback = format!(
        "{pin_retry}Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/vda3.\n"
    );
    assert!(matches!(
        unlock_from_journal(&pin_fallback),
        Unlock::Other(_)
    ));
}

#[test]
fn cryptsetup_unit_names_are_systemd_escaped() {
    assert_eq!(
        cryptsetup_unit("luks-cfaebddf-8541"),
        "systemd-cryptsetup@luks\\x2dcfaebddf\\x2d8541.service"
    );
}

#[test]
fn journal_lockout_refusal_is_named() {
    // Observed on Fedora 45: three wrong PINs, then the TPM refused in lockout.
    let text = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/x.\n\
Automatically discovered security TPM2 token unlocks volume.\n\
Bad password.\nBad password.\nBad password.\n\
TPM is in dictionary attack lock-out mode.\n\
TPM2 PIN unlock failed, falling back to traditional unlocking.\n\
Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/x.\n";
    match unlock_from_journal(text) {
        Unlock::Other(m) => assert!(m.contains(LOCKOUT_NOTE)),
        other => panic!("{other:?}"),
    }
}

mod state_machine {
    use super::super::luks::tests::{meta_json, recovery_token, tpm_token};
    use super::*;
    use crate::config::{HealthPolicy, TpmConfig, TpmUnlock};
    use crate::state::model::{BuildRecord, BuildState, SignerPhase, SignerRecord};

    const UUID: &str = "cfaebddf-8541-4fd6-952c-b86bb1810cc7";
    const BOOT: &str = "91c4aee0-af8a-4a84-8799-aa8c97201358";

    fn digest(b: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([b; 32])
    }

    /// An enrolled system (passphrase 0, recovery 2, TPM2 slot 3) booted from a good hardened build
    /// signed with the current key, unlocked by the TPM2, with a verified root measurement.
    fn active() -> View {
        let header = luks::parse(&meta_json(
            &[0, 2, 3],
            &[(0, &recovery_token(2)), (1, &tpm_token(3, "7,15", false))],
        ));
        let mut ledger = Ledger::new();
        ledger.tpm = Some(Box::new(TpmRecord {
            luks_uuid: UUID.into(),
            recovery_slot: Some(2),
            recovery_proven: Some(1),
            tpm_slot: Some(3),
            pcrs: Some("7+15".into()),
            srk: Some(digest(9)),
            ..TpmRecord::default()
        }));
        ledger.set_signer(SignerRecord {
            cert: digest(1),
            hardened: true,
            phase: SignerPhase::Active,
        });
        let mut build = BuildRecord::new(
            "0123456789abcdef0123456789abcdef".parse().unwrap(),
            "7.3.6-300.fc45.x86_64".parse().unwrap(),
            BuildState::Good,
        );
        build.cert = Some(digest(1));
        View {
            is_root: true,
            config: Ok(RukiConfig {
                signing_key: "/etc/ruki/keys/uki-signing.key".into(),
                signing_cert: "/etc/ruki/keys/uki-signing.crt".into(),
                signing_cert_sha256: digest(1),
                health: HealthPolicy::default(),
                tpm: TpmConfig {
                    unlock: TpmUnlock::Tpm2,
                    root_luks_uuid: Some(UUID.into()),
                },
            }),
            capability: Capability {
                version_major: Some(2),
                resource_manager: true,
                sha256_bank: true,
                secure_boot: Some(true),
                setup_mode: Some(false),
                measured_uki: true,
                lockout: Some(Lockout {
                    in_lockout: false,
                    counter: 0,
                    max_tries: Some(3),
                }),
                srk_handle: Some(true),
                srk_public: Some(digest(9)),
            },
            root: Err(profile::ProfileError {
                code: "test",
                message: String::new(),
            }),
            header,
            ledger: Ok(ledger),
            running: RunningBoot {
                build: Some(build),
                profile_cmdline: true,
                boot_id: Some(BOOT.parse().unwrap()),
            },
            evidence: measure::Evidence {
                firmware: Err("not read in this test".into()),
                systemd: Err("not read in this test".into()),
                live: Vec::new(),
            },
            verdict: Verdict::Verified {
                event: format!("cryptsetup:luks-{UUID}:{UUID}"),
            },
            unlock: Unlock::Tpm2,
            now: 2,
        }
    }

    fn record_mut(v: &mut View) -> Option<&mut TpmRecord> {
        v.ledger.as_mut().ok().and_then(|l| l.tpm.as_deref_mut())
    }

    fn refused(v: &mut View) {
        v.unlock = Unlock::Other("passphrase or recovery key (the TPM2 refused)".into());
    }

    #[test]
    fn a_tpm2_unlock_with_a_verified_measurement_is_active() {
        assert_eq!(active().state(), State::Active);
        assert_eq!(next_step(&active()), None);
    }

    #[test]
    fn a_tpm2_unlock_without_a_verified_measurement_is_degraded_never_active() {
        let mut v = active();
        v.verdict = Verdict::Missing;
        assert_eq!(v.state(), State::Degraded);
        let mut v = active();
        v.verdict = Verdict::Unknown("replay mismatch".into());
        assert_eq!(v.state(), State::Degraded);
        let mut v = active();
        v.running.profile_cmdline = false;
        assert_eq!(v.state(), State::Degraded);
    }

    /// Regression: right after `enroll`, this boot was unlocked by the
    /// previous slot or a passphrase; the new slot has not unlocked anything yet.
    #[test]
    fn a_slot_enrolled_in_this_boot_is_enrolled_not_active() {
        let mut v = active();
        if let Some(t) = record_mut(&mut v) {
            t.boot_id = Some(BOOT.parse().unwrap());
        }
        assert_eq!(v.state(), State::Enrolled);
    }

    /// Regression: a TPM cleared after boot must not keep reporting `active`.
    #[test]
    fn a_missing_storage_root_key_needs_resealing_even_in_the_same_boot() {
        let mut v = active();
        v.capability.srk_handle = Some(false);
        assert_eq!(v.state(), State::NeedsReseal);
        assert!(v.srk_problem().is_some());
        let mut v = active();
        v.capability.srk_public = Some(digest(8));
        assert_eq!(
            v.state(),
            State::NeedsReseal,
            "a different SRK than at enrollment"
        );
    }

    /// Regression: a refusal in dictionary-attack lockout is `lockout`, never a reason to
    /// reseal, whether the TPM still reports the lockout or has recovered since.
    #[test]
    fn a_refusal_in_lockout_is_lockout_and_never_advises_resealing() {
        let mut v = active();
        v.unlock = Unlock::Other(format!("passphrase or recovery key ({LOCKOUT_NOTE})"));
        v.capability.lockout = Some(Lockout {
            in_lockout: false,
            counter: 2,
            max_tries: Some(3),
        });
        assert_eq!(v.state(), State::Lockout);
        let step = next_step(&v).unwrap_or_default();
        assert!(
            step.contains("do not need to reseal") && step.contains("recovered"),
            "{step}"
        );
        let mut v = active();
        refused(&mut v);
        v.capability.lockout = Some(Lockout {
            in_lockout: true,
            counter: 3,
            max_tries: Some(3),
        });
        assert_eq!(v.state(), State::Lockout);
        assert!(
            next_step(&v)
                .unwrap_or_default()
                .contains("use the passphrase. You do not need to reseal")
        );
    }

    /// Regression: a refusal with PCR 7 and the SRK unchanged is not blamed on drift.
    #[test]
    fn an_unexplained_refusal_is_not_blamed_on_drift() {
        let mut v = active();
        refused(&mut v);
        assert_eq!(v.state(), State::NeedsReseal);
        let step = next_step(&v).unwrap_or_default();
        assert!(
            step.contains("unchanged") && !step.contains("drift"),
            "{step}"
        );
    }

    /// A boot's firmware log: the PCR 7 Secure Boot state (with `mok` as the certificate that
    /// verified the UKI) and the PCR 4 digest of the UKI image that was started.
    fn firmware_log(mok: u8, uki: u8) -> Vec<measure::Event> {
        let ev = |pcr: u32, event_type: u32, d: u8, label: &str| measure::Event {
            source: measure::Source::Firmware,
            pcr,
            event_type,
            digest: digest(d),
            label: label.into(),
        };
        vec![
            ev(7, 0x8000_0001, 20, "SecureBoot"),
            ev(7, 0x8000_0001, 21, "db"),
            ev(7, 0x8000_0001, 22, "dbx"),
            ev(7, 0x0000_0004, 23, ""),
            ev(7, 0x8000_00E0, 24, "db"),
            ev(7, 0x8000_00E0, mok, "MokListRT"),
            ev(4, 0x8000_0003, uki, ""),
        ]
    }

    /// An enrolled system whose record holds the PCR 7 baseline of a boot with `firmware_log(30, _)`.
    fn enrolled_with_baseline() -> View {
        let mut v = active();
        v.evidence.firmware = Ok(firmware_log(30, 40));
        let baseline = v.evidence.pcr7_components().unwrap();
        if let Some(t) = record_mut(&mut v) {
            t.pcr7_events = baseline;
        }
        v
    }

    /// A kernel update builds a new UKI (new build, new kernel, new PCR 4/11 measurements) signed
    /// with the same key: PCR 7 is unchanged, so the enrollment stays `active` and nothing asks to
    /// reseal. The policy never includes the PCRs a new UKI changes.
    #[test]
    fn a_kernel_update_keeps_the_enrollment_active() {
        let mut v = enrolled_with_baseline();
        v.evidence.firmware = Ok(firmware_log(30, 41));
        let mut build = BuildRecord::new(
            "fedcba9876543210fedcba9876543210".parse().unwrap(),
            "7.4.1-200.fc45.x86_64".parse().unwrap(),
            BuildState::Good,
        );
        build.cert = Some(digest(1));
        build.tpm_profile = true;
        v.running.build = Some(build);
        assert_eq!(v.pcr7_drift(), Some(vec![]));
        assert_eq!(v.state(), State::Active);
        assert_eq!(next_step(&v), None);
        assert_eq!(
            PCRS_ARG,
            "--tpm2-pcrs=7+15:sha256=0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    /// What does require resealing: a UKI verified by another certificate (`ruki key rotate`)
    /// changes PCR 7, and the cause is named.
    #[test]
    fn a_new_signing_certificate_changes_pcr7_and_asks_to_reseal() {
        let mut v = enrolled_with_baseline();
        v.evidence.firmware = Ok(firmware_log(31, 41));
        refused(&mut v);
        assert_eq!(
            v.pcr7_drift(),
            Some(vec!["authority:MokListRT changed".to_owned()])
        );
        assert_eq!(v.state(), State::NeedsReseal);
        assert!(
            next_step(&v)
                .unwrap_or_default()
                .contains("ruki tpm reseal")
        );
    }

    /// Regression: a boot of a build signed with a previous key is diagnosed as such, and the
    /// advice is to roll forward, not to reseal from that boot.
    #[test]
    fn a_boot_of_an_old_key_build_says_roll_forward() {
        let mut v = active();
        refused(&mut v);
        if let Some(b) = v.running.build.as_mut() {
            b.cert = Some(digest(2));
        }
        assert_eq!(v.state(), State::NeedsReseal);
        let step = next_step(&v).unwrap_or_default();
        assert!(
            step.contains("previous key") && step.contains("ruki update"),
            "{step}"
        );
        assert!(
            !enroll_blockers(&v, false, true).is_empty(),
            "reseal from an old-key boot"
        );
    }

    #[test]
    fn a_tpm2_token_ruki_did_not_record_is_inconsistent() {
        let mut v = active();
        v.header = luks::parse(&meta_json(
            &[0, 2, 3, 4],
            &[
                (0, &recovery_token(2)),
                (1, &tpm_token(3, "7,15", false)),
                (2, &tpm_token(4, "7", false)),
            ],
        ));
        assert_eq!(v.state(), State::Inconsistent);
        let mut v = active();
        if let Ok(l) = v.ledger.as_mut() {
            l.tpm = None;
        }
        assert_eq!(v.state(), State::Inconsistent, "a token but no record");
    }

    #[test]
    fn an_interrupted_operation_is_pending_whatever_else_is_observed() {
        let mut v = active();
        if let Some(t) = record_mut(&mut v) {
            t.pending = Some(TpmPending::Reseal);
        }
        refused(&mut v);
        assert_eq!(v.state(), State::Pending);
    }

    #[test]
    fn a_boot_outside_ruki_is_the_fallback_tier() {
        let mut v = active();
        refused(&mut v);
        v.running.build = None;
        assert_eq!(v.state(), State::FallbackBoot);
    }

    /// Regression: a recovery slot wiped outside Ruki, whose number the TPM2
    /// slot then reused, is not reported as a proven recovery key.
    #[test]
    fn a_recorded_recovery_slot_that_is_gone_from_the_header_is_shown_as_none() {
        let mut v = active();
        v.header = luks::parse(&meta_json(&[0, 2], &[(0, &tpm_token(2, "7,15", false))]));
        if let Some(t) = record_mut(&mut v) {
            t.tpm_slot = Some(2);
        }
        let out = human(&Outcome {
            verb: TpmVerb::Status,
            view: Some(v),
            result: Ok(Vec::new()),
            reconciled: Vec::new(),
        });
        assert!(
            out.contains("Fallback:      Passphrase in keyslot 0\n"),
            "{out}"
        );
        assert!(!out.to_lowercase().contains("recovery key"), "{out}");
    }

    #[test]
    fn enrolling_is_refused_in_tpm_lockout() {
        let mut v = active();
        v.capability.lockout = Some(Lockout {
            in_lockout: true,
            counter: 3,
            max_tries: Some(3),
        });
        assert!(
            enroll_blockers(&v, false, true)
                .iter()
                .any(|(c, _)| *c == "tpm_lockout")
        );
    }

    /// The installer's state before enrollment: passphrase slot 0 only, no recovery key, no TPM2
    /// record, a good hardened build running with a verified measurement.
    fn ready() -> View {
        let mut v = active();
        v.header = luks::parse(&meta_json(&[0], &[]));
        if let Ok(l) = v.ledger.as_mut() {
            l.tpm = None;
        }
        v.unlock = Unlock::Other("passphrase or recovery key".into());
        if let Some(b) = v.running.build.as_mut() {
            b.tpm_profile = true;
        }
        v.root = Ok(profile::RootFacts {
            mapper_name: format!("luks-{UUID}"),
            luks_uuid: UUID.into(),
            luks_version: "LUKS2".into(),
            fs_uuid: None,
            slaves: vec!["vda3".into()],
        });
        v
    }

    #[test]
    fn the_passphrase_is_enough_to_enroll_and_a_recovery_key_is_optional() {
        let v = ready();
        assert_eq!(v.state(), State::ProfileVerified);
        assert_eq!(enroll_blockers(&v, false, false), vec![]);
        assert_eq!(next_step(&v), Some("run `sudo ruki tpm enroll`".to_owned()));
        // An optional recovery key that was never proven does not block either.
        let mut v = ready();
        v.header = luks::parse(&meta_json(&[0, 2], &[(0, &recovery_token(2))]));
        v.ledger.as_mut().unwrap().tpm = Some(Box::new(TpmRecord {
            luks_uuid: UUID.into(),
            recovery_slot: Some(2),
            ..TpmRecord::default()
        }));
        assert_eq!(v.state(), State::RecoveryUnproven);
        assert_eq!(enroll_blockers(&v, false, false), vec![]);
    }

    /// [`ready`], but the running build is in `state`, and it is the only one in the ledger.
    fn ready_in(state: BuildState) -> View {
        let mut v = ready();
        let build = v.running.build.as_mut().unwrap();
        build.state = state;
        let build = build.clone();
        v.ledger.as_mut().unwrap().insert(build).unwrap();
        v
    }

    fn refusal(v: &View) -> (&'static str, String) {
        enroll_blockers(v, false, false).remove(0)
    }

    /// Observed on Fedora 45 (the README's setup, `ruki tpm enroll` 10 seconds after the first boot
    /// of the UKI): everything was right except that the trial was not confirmed yet. The refusal
    /// must say so, and that restarting is the wrong thing to do.
    #[test]
    fn enrolling_during_the_trial_boot_says_to_wait_and_not_to_restart() {
        let v = ready_in(BuildState::Trying);
        let blockers = enroll_blockers(&v, false, false);
        assert_eq!(blockers.len(), 1, "{blockers:?}");
        let (code, why) = refusal(&v);
        assert_eq!(code, "boot_not_hardened");
        for part in [
            "the trial boot of this UKI is not confirmed yet",
            "Wait until `sudo ruki status` reports `Ruki: OK`",
            "Do not restart the system before then",
        ] {
            assert!(why.contains(part), "{part}: {why}");
        }
        // `ruki tpm status` says the same, and never advises a key rotation here.
        assert_eq!(v.state(), State::ProfilePending);
        assert_eq!(next_step(&v), Some(why));
        // Confirmed, the same boot can be enrolled.
        assert_eq!(
            enroll_blockers(&ready_in(BuildState::Good), false, false),
            vec![]
        );
    }

    /// The next step the same user took: a boot through GRUB, after the restart had cancelled the
    /// trial. Enrollment stays refused, and the message names the way back.
    #[test]
    fn enrolling_from_fedoras_entry_is_refused_with_the_way_to_a_ruki_boot() {
        let grub = |state: BuildState| {
            let mut v = ready_in(state);
            v.running.build = None;
            v.running.profile_cmdline = false;
            v.verdict = Verdict::Missing;
            v.capability.measured_uki = false;
            v
        };
        for (state, way) in [
            (
                BuildState::NotConfirmed,
                "The last trial boot did not complete. Run `sudo ruki boot stage 01234567`, reboot",
            ),
            (BuildState::FellBack, "sudo ruki boot stage 01234567"),
            (BuildState::Staged, "Reboot to start the trial boot"),
            (BuildState::Good, "Reboot into the Ruki entry"),
        ] {
            let v = grub(state);
            let (code, why) = refusal(&v);
            assert_eq!(code, "boot_not_hardened", "{state}");
            assert!(
                why.starts_with("the system was not started from a Ruki UKI. "),
                "{why}"
            );
            assert!(why.contains(way), "{state}: {why}");
            assert!(!why.contains("key rotate"), "{why}");
            assert_eq!(next_step(&v), Some(why), "{state}");
        }
    }

    /// A key rotation is advised only when the key really signed UKIs without TPM2 unlocking.
    #[test]
    fn a_key_rotation_is_advised_only_for_a_key_that_needs_it() {
        let mut v = ready_in(BuildState::Good);
        v.ledger.as_mut().unwrap().set_signer(SignerRecord {
            cert: digest(1),
            hardened: false,
            phase: SignerPhase::Active,
        });
        assert_eq!(refusal(&v).0, "signing_key_not_fresh");
        assert!(next_step(&v).unwrap().contains("sudo ruki key rotate"));
        assert_eq!(enroll_blockers(&v, true, false), vec![], "with a PIN");
        // A default UKI without TPM2 unlocking, or signed with another key, needs a new UKI.
        let mut v = ready_in(BuildState::Good);
        v.running.build.as_mut().unwrap().tpm_profile = false;
        assert!(refusal(&v).1.contains("built without TPM2 unlocking"));
        let mut v = ready_in(BuildState::Good);
        v.running.build.as_mut().unwrap().cert = Some(digest(2));
        assert!(refusal(&v).1.contains("signed with a previous key"));
    }

    /// `ruki tpm status` says whether unlocking works on its first line, and never that it does
    /// when the state does not show it.
    #[test]
    fn the_status_line_claims_a_working_unlock_only_when_it_was_observed() {
        let first = |v: View| {
            human(&Outcome {
                verb: TpmVerb::Status,
                view: Some(v),
                result: Ok(Vec::new()),
                reconciled: Vec::new(),
            })
            .lines()
            .next()
            .unwrap()
            .to_owned()
        };
        assert_eq!(first(active()), "TPM2 unlock: Active");
        assert_eq!(first(ready()), "TPM2 unlock: Ready to enroll");
        assert_eq!(
            first(ready_in(BuildState::Trying)),
            "TPM2 unlock: Not enrolled"
        );
        let mut v = active();
        refused(&mut v);
        assert_eq!(first(v), "TPM2 unlock: Not working");
        let mut v = active();
        v.verdict = Verdict::Missing;
        assert_eq!(first(v), "TPM2 unlock: Not verified");
        let mut v = active();
        if let Some(t) = record_mut(&mut v) {
            t.boot_id = Some(BOOT.parse().unwrap());
        }
        assert_eq!(first(v), "TPM2 unlock: Enrolled, not used yet");
        // Without root neither the header nor the ledger is known.
        let mut v = active();
        v.is_root = false;
        v.ledger = Err("it can only be read as root".into());
        v.header = Err("it can only be read as root".into());
        v.running.build = None;
        assert_eq!(first(v), "TPM2 unlock: Unknown");
    }

    #[test]
    fn enrolling_without_a_tpm_independent_keyslot_is_refused() {
        // Only the TPM2 slot opens the volume: resealing it would leave no fallback.
        let mut v = active();
        v.header = luks::parse(&meta_json(&[3], &[(0, &tpm_token(3, "7,15", false))]));
        if let Some(t) = record_mut(&mut v) {
            t.recovery_slot = None;
        }
        assert!(
            enroll_blockers(&v, false, true)
                .iter()
                .any(|(c, _)| *c == "no_passphrase_slot")
        );
    }

    /// `execute` against a scripted `cryptsetup`/`systemd-cryptenroll` on an in-memory header.
    mod enrollment {
        use super::*;
        use crate::state::store::{Policy, StateLock};
        use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind};
        use std::cell::RefCell;
        use std::ffi::OsString;
        use std::os::unix::fs::MetadataExt;
        use std::rc::Rc;
        use std::time::Duration;

        /// What the scripted `systemd-cryptenroll --tpm2-device` does to the header.
        #[derive(Clone, Copy)]
        enum Cryptenroll {
            /// Adds TPM2 slot 1 (PCRs 7+15), as the real tool does.
            AddsSlot,
            /// Adds TPM2 slot 1 and loses slot 0: must never be reported as a success.
            LosesPassphrase,
        }

        /// Keyslots and `(token id, token JSON)` pairs.
        type Header = (Vec<u32>, Vec<(u32, String)>);

        struct Tools {
            header: Rc<RefCell<Header>>,
            cryptenroll: Cryptenroll,
            interactive: Rc<RefCell<Vec<Vec<String>>>>,
        }

        impl Tools {
            fn dump(&self) -> String {
                let h = self.header.borrow();
                let tokens: Vec<(u32, &str)> = h.1.iter().map(|(i, t)| (*i, t.as_str())).collect();
                meta_json(&h.0, &tokens)
            }
        }

        impl CommandRunner for Tools {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
                let args: Vec<String> = spec
                    .args
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect();
                let out = match args.first().map(String::as_str) {
                    Some("luksHeaderBackup") => {
                        std::fs::write(&args[3], b"header bytes").unwrap();
                        String::new()
                    }
                    Some("luksDump") => self.dump(),
                    _ if spec.program == Path::new(SYNC) => String::new(),
                    _ => panic!("unexpected call {} {args:?}", spec.program.display()),
                };
                std::fs::write(&spec.stdout, out).unwrap();
                std::fs::write(&spec.stderr, "").unwrap();
                Ok(CommandOutcome {
                    status: ExitKind::Code(0),
                    elapsed: Duration::ZERO,
                    timed_out: false,
                })
            }

            fn run_interactive(
                &self,
                program: &Path,
                args: &[OsString],
                _env: &[(OsString, OsString)],
            ) -> Result<ExitKind, ExecError> {
                let mut call = vec![program.display().to_string()];
                call.extend(args.iter().map(|a| a.to_string_lossy().into_owned()));
                if call.iter().any(|a| a == "--tpm2-device=auto") {
                    let mut h = self.header.borrow_mut();
                    h.0.push(1);
                    let id = u32::try_from(h.1.len()).unwrap();
                    h.1.push((id, tpm_token(1, "7,15", false)));
                    if matches!(self.cryptenroll, Cryptenroll::LosesPassphrase) {
                        h.0.retain(|s| *s != 0);
                    }
                }
                self.interactive.borrow_mut().push(call);
                Ok(ExitKind::Code(0))
            }
        }

        struct Run {
            result: Result<Vec<String>, Failure>,
            header: Metadata,
            record: Option<TpmRecord>,
            interactive: Vec<Vec<String>>,
        }

        fn run(
            verb: TpmVerb,
            slots: &[u32],
            tokens: &[(u32, String)],
            record: Option<TpmRecord>,
            cryptenroll: Cryptenroll,
        ) -> Run {
            let dir = tempfile::tempdir().unwrap();
            let uid = std::fs::metadata(dir.path()).unwrap().uid();
            let paths = crate::state::StatePaths {
                dir: dir.path().join("lib-ruki"),
                lock_dir: dir.path().join("run-ruki"),
            };
            let lock =
                StateLock::acquire_with(&paths, Policy::test_owner(uid), Duration::ZERO).unwrap();
            let mut v = ready();
            let mut ledger = lock.open_ledger().unwrap();
            let base = ledger.generation;
            ledger.set_signer(SignerRecord {
                cert: digest(1),
                hardened: true,
                phase: SignerPhase::Active,
            });
            ledger.tpm = record.map(Box::new);
            lock.commit(base, &mut ledger).unwrap();

            let header = Rc::new(RefCell::new((slots.to_vec(), tokens.to_vec())));
            let interactive = Rc::new(RefCell::new(vec![]));
            let tools = Tools {
                header: Rc::clone(&header),
                cryptenroll,
                interactive: Rc::clone(&interactive),
            };
            v.header = luks::parse(&tools.dump());
            v.ledger = lock.open_ledger().map_err(|e| e.to_string());
            let env = Environment::new(
                crate::SystemRoot::with_root(dir.path()),
                Box::new(rukibootmgr::vars::MemoryReader::default()),
            )
            .with_sign_host(crate::sign::SignHost {
                runner: Box::new(tools),
                proc_status: dir.path().join("proc-status"),
            });
            let result = execute(verb, &env, &lock, &v);
            let h = header.borrow();
            let tokens: Vec<(u32, &str)> = h.1.iter().map(|(i, t)| (*i, t.as_str())).collect();
            Run {
                result,
                header: luks::parse(&meta_json(&h.0, &tokens)).unwrap(),
                record: lock.open_ledger().unwrap().tpm.map(|b| *b),
                interactive: interactive.borrow().clone(),
            }
        }

        #[test]
        fn enrollment_adds_one_tpm2_slot_and_keeps_the_passphrase_slot() {
            let r = run(
                TpmVerb::Enroll { pin: false },
                &[0],
                &[],
                None,
                Cryptenroll::AddsSlot,
            );
            let notes = r.result.unwrap();
            assert!(notes.iter().any(|n| n
                == "The volume can still be unlocked without the TPM2 (passphrase in keyslot 0)."));
            // No recovery key was asked for: the only interactive tool run is the enrollment.
            assert_eq!(
                r.interactive,
                vec![vec![
                    CRYPTENROLL.to_owned(),
                    "--tpm2-device=auto".into(),
                    PCRS_ARG.into(),
                    "/dev/vda3".into()
                ]]
            );
            assert_eq!(r.header.tpm_independent_slots(), vec![0]);
            assert!(r.header.token_for_slot(0).is_none());
            let rec = r.record.unwrap();
            assert_eq!((rec.tpm_slot, rec.recovery_slot), (Some(1), None));
            assert_eq!(rec.pcrs.as_deref(), Some(POLICY));
        }

        #[test]
        fn an_optional_recovery_key_is_kept_and_can_be_proven_after_enrollment() {
            let recovery = vec![(0, recovery_token(2))];
            let record = TpmRecord {
                luks_uuid: UUID.into(),
                recovery_slot: Some(2),
                ..TpmRecord::default()
            };
            let r = run(
                TpmVerb::Enroll { pin: false },
                &[0, 2],
                &recovery,
                Some(record.clone()),
                Cryptenroll::AddsSlot,
            );
            assert!(r.result.is_ok(), "{:?}", r.result);
            assert_eq!(r.header.tpm_independent_slots(), vec![0, 2]);
            let r = run(
                TpmVerb::TestRecovery,
                &[0, 2],
                &recovery,
                Some(record),
                Cryptenroll::AddsSlot,
            );
            assert_eq!(
                r.result.unwrap(),
                vec!["The recovery key works (keyslot 2).".to_owned()]
            );
            assert_eq!(
                r.interactive[0][1..4],
                ["open", "--test-passphrase", "--key-slot"]
            );
            assert!(r.record.unwrap().recovery_proven.is_some());
        }

        #[test]
        fn an_enrollment_that_loses_another_keyslot_is_a_failure() {
            let r = run(
                TpmVerb::Enroll { pin: false },
                &[0],
                &[],
                None,
                Cryptenroll::LosesPassphrase,
            );
            let f = r.result.unwrap_err();
            assert_eq!(f.code, "enroll_failed");
            assert!(
                f.message.contains("other keyslots intact: false"),
                "{}",
                f.message
            );
            // Reconciled from the header: the new slot is recorded (so that `ruki tpm remove`
            // can wipe it) and no operation is left pending; the header backup was taken first.
            let rec = r.record.unwrap();
            assert_eq!((rec.tpm_slot, rec.pending), (Some(1), None));
        }
    }
}

/// Regression: a header backup is synced and verified against the header the
/// operation decided from; any mismatch or failure refuses before the header is touched.
mod header_backup {
    use super::super::luks::tests::{meta_json, recovery_token};
    use super::*;
    use crate::state::store::{Policy, StateLock};
    use rukibldr::exec::{CommandOutcome, CommandRunner, CommandSpec, ExecError, ExitKind};
    use std::cell::RefCell;
    use std::os::unix::fs::MetadataExt;
    use std::rc::Rc;
    use std::time::Duration;

    /// A scripted `cryptsetup`/`sync`: `luksHeaderBackup` writes a file (or fails), `luksDump`
    /// prints `dump` for the copy. Records every call.
    struct Tools {
        backup_ok: bool,
        dump: String,
        calls: Rc<RefCell<Vec<Vec<String>>>>,
    }

    impl CommandRunner for Tools {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
            let mut call = vec![spec.program.display().to_string()];
            call.extend(spec.args.iter().map(|a| a.to_string_lossy().into_owned()));
            let (code, out) = match call.get(1).map(String::as_str) {
                Some("luksHeaderBackup") if self.backup_ok => {
                    std::fs::write(&call[4], b"header bytes").unwrap();
                    (0, String::new())
                }
                Some("luksHeaderBackup") => (1, String::new()),
                Some("luksDump") => (0, self.dump.clone()),
                _ if call[0] == SYNC => (0, String::new()),
                _ => panic!("unexpected call {call:?}"),
            };
            self.calls.borrow_mut().push(call);
            std::fs::write(&spec.stdout, out).unwrap();
            std::fs::write(&spec.stderr, "").unwrap();
            Ok(CommandOutcome {
                status: ExitKind::Code(code),
                elapsed: Duration::ZERO,
                timed_out: false,
            })
        }
    }

    fn header() -> Metadata {
        luks::parse(&meta_json(&[0, 2], &[(0, &recovery_token(2))])).unwrap()
    }

    /// Runs `backup_header` with the scripted tools; returns the result and the calls made.
    fn backup(backup_ok: bool, dump: String) -> (Result<PathBuf, Failure>, Vec<Vec<String>>) {
        let dir = tempfile::tempdir().unwrap();
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        let paths = crate::state::StatePaths {
            dir: dir.path().join("lib-ruki"),
            lock_dir: dir.path().join("run-ruki"),
        };
        let lock =
            StateLock::acquire_with(&paths, Policy::test_owner(uid), Duration::ZERO).unwrap();
        let calls = Rc::new(RefCell::new(vec![]));
        let tools = Tools {
            backup_ok,
            dump,
            calls: Rc::clone(&calls),
        };
        let env = Environment::new(
            crate::SystemRoot::with_root(dir.path()),
            Box::new(rukibootmgr::vars::MemoryReader::default()),
        )
        .with_sign_host(crate::sign::SignHost {
            runner: Box::new(tools),
            proc_status: dir.path().join("proc-status"),
        });
        let r = backup_header(&env, &lock, Path::new("/dev/vda3"), &header(), "enroll", 7);
        let calls = calls.borrow().clone();
        (r, calls)
    }

    #[test]
    fn a_verified_backup_is_synced_and_read_back() {
        let (r, calls) = backup(true, meta_json(&[0, 2], &[(0, &recovery_token(2))]));
        let file = r.unwrap();
        assert!(
            file.ends_with("luks/header-7-enroll.img"),
            "{}",
            file.display()
        );
        let verbs: Vec<&str> = calls.iter().map(|c| c[1].as_str()).collect();
        assert_eq!(
            verbs,
            ["luksHeaderBackup", file.to_str().unwrap(), "luksDump"]
        );
        assert_eq!(calls[1][0], SYNC);
        assert_eq!(
            calls[2].last().map(String::as_str),
            file.to_str(),
            "the copy is dumped, not the device"
        );
    }

    #[test]
    fn a_backup_that_differs_from_the_header_read_is_refused() {
        // The copy has an extra keyslot: not the header the operation decided from.
        let (r, calls) = backup(true, meta_json(&[0, 2, 3], &[(0, &recovery_token(2))]));
        assert_eq!(r.unwrap_err().code, "backup_unverified");
        assert!(calls.iter().all(|c| c[0] != CRYPTENROLL));
    }

    #[test]
    fn a_failed_backup_is_refused_before_anything_else_runs() {
        let (r, calls) = backup(false, String::new());
        assert_eq!(r.unwrap_err().code, "backup_failed");
        assert_eq!(calls.len(), 1, "{calls:?}");
    }
}

/// Regression: after a TPM clear, `reseal` with unchanged PCRs added no
/// slot (systemd-cryptenroll skips an identical policy); this must trigger the wipe-first retry.
#[test]
fn a_reseal_that_added_no_slot_is_retried_after_wiping_the_old_one() {
    use super::luks::tests::{meta_json, recovery_token, tpm_token};
    let before = luks::parse(&meta_json(
        &[0, 2, 3],
        &[(0, &recovery_token(2)), (1, &tpm_token(3, "7,15", false))],
    ))
    .unwrap();
    let replaced = luks::parse(&meta_json(
        &[0, 2, 4],
        &[(0, &recovery_token(2)), (1, &tpm_token(4, "7,15", false))],
    ))
    .unwrap();
    assert!(needs_wipe_first(true, true, &before, &before));
    assert!(
        !needs_wipe_first(true, true, &before, &replaced),
        "a new slot was added"
    );
    assert!(
        !needs_wipe_first(true, false, &before, &before),
        "a failure is reported, not retried"
    );
    assert!(
        !needs_wipe_first(false, true, &before, &before),
        "enroll never wipes"
    );
}

/// Regression: after `enroll --pin` the hint must name the PIN.
#[test]
fn the_reboot_hint_names_the_pin_when_one_was_enrolled() {
    assert!(reboot_hint(true).contains("PIN"));
    assert!(!reboot_hint(false).contains("PIN"));
}
