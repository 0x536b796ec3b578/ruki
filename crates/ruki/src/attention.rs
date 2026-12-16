//! What `ruki status` says about Ruki itself: is Ruki working, is the newest
//! kernel covered, did an update or a trial fail, is there a conflict, will the next update fit
//! on the ESP. Read-only: the ledger, the kernels on disk, the configuration, the plugin and unit
//! links, the EFI variables already read by the inspection, and the ESP's free space.
//!
//! The facts are turned into diagnostics of scope `Management`, so they follow the same
//! severity and exit-status rules as every other diagnostic, and into a one-line verdict.

use std::cmp::Ordering;
use std::path::Path;

use rukibldr::{BuildId, KernelRelease};
use rukibootmgr::Observation;

use crate::Environment;
use crate::model::{Diagnostic, Inspection, Scope, Severity};
use crate::state::{BuildRecord, BuildState, Ledger, LedgerLoad, StateView};
use crate::vercmp::cmp_kver;

/// Where the units' `[Install]` links live.
const WANTS_DIR: &str = "/etc/systemd/system/multi-user.target.wants";

/// The units a working installation has enabled (their `[Install]` links).
pub const UNIT_LINKS: [&str; 2] = [
    "/etc/systemd/system/multi-user.target.wants/ruki-boot-reconcile.service",
    "/etc/systemd/system/multi-user.target.wants/ruki-boot-confirm.service",
];

/// The overall verdict for the first line of `ruki status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// No ledger: Ruki has never built anything here.
    NotSetUp,
    /// `ruki disable` is in effect.
    Disabled,
    /// Working; the text says what boots.
    Ok(String),
    /// The running build is in its trial boot and is not confirmed yet.
    TrialRunning(String),
    /// No build has been confirmed, and the next boot tries one.
    TrialPending(String),
    /// At least one warning or error of scope `Management`.
    NeedsAttention,
}

/// The management facts and diagnostics.
#[derive(Debug, Clone)]
pub(crate) struct Attention {
    pub(crate) verdict: Verdict,
    pub(crate) diagnostics: Vec<Diagnostic>,
}

fn d(severity: Severity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        scope: Scope::Management,
        message,
    }
}

/// `ruki-*.service` links in the wants directory whose unit does not exist: replacing or removing
/// a unit file never removes its enablement link.
pub(crate) fn stale_unit_links(sys: &rukibootmgr::system::SystemRoot) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(sys.path(Path::new(WANTS_DIR))) else {
        return Vec::new();
    };
    let mut out: Vec<String> = dir
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("ruki-") && n.ends_with(".service"))
        .filter(|n| {
            let link = sys.path(&Path::new(WANTS_DIR).join(n));
            std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink())
                && !sys
                    .path(Path::new("/usr/lib/systemd/system"))
                    .join(n)
                    .exists()
                && !sys.path(Path::new("/etc/systemd/system")).join(n).exists()
        })
        .collect();
    out.sort();
    out
}

fn short(r: &BuildRecord) -> String {
    r.id.to_string().chars().take(8).collect()
}

/// Collects the management diagnostics for `ruki status`.
pub(crate) fn collect(env: &Environment, inspection: &Inspection) -> Attention {
    let mut out = Vec::new();
    let sys = &env.system;
    let plugin = crate::discover::ruki_plugin_active(sys);
    let ledger = match StateView::collect(&env.state).ledger {
        LedgerLoad::Present(l) => l,
        // The unusable case is already a diagnostic of the inspection.
        LedgerLoad::Failed(_) => {
            return Attention {
                verdict: Verdict::NeedsAttention,
                diagnostics: out,
            };
        }
        LedgerLoad::Absent => return not_set_up(env, out),
    };
    // `ruki key init` has run, but no UKI was built or attempted yet.
    if ledger.records().next().is_none() && ledger.failures().next().is_none() && !ledger.disabled {
        return not_set_up(env, out);
    }

    if ledger.disabled {
        return Attention {
            verdict: Verdict::Disabled,
            diagnostics: out,
        };
    }
    tpm_summary(env, &ledger, &mut out);
    match plugin {
        Ok(true) => {}
        Ok(false) => out.push(d(
            Severity::Warning,
            "hook_not_installed",
            "The kernel-install plugin 96-ruki.install is missing or disabled, so new kernels get \
             no UKI"
                .into(),
        )),
        Err(e) => out.push(d(
            Severity::Warning,
            "hook_unknown",
            format!("The kernel-install plugins could not be read: {e}"),
        )),
    }
    let missing: Vec<&str> = UNIT_LINKS
        .iter()
        .filter(|l| std::fs::symlink_metadata(sys.path(Path::new(l))).is_err())
        .filter_map(|l| l.rsplit('/').next())
        .collect();
    if !missing.is_empty() {
        out.push(d(
            Severity::Warning,
            "units_not_enabled",
            format!(
                "{} is not enabled, so trial boots are not confirmed. Run `sudo systemctl enable {}`",
                missing.join(" and "),
                missing.join(" ")
            ),
        ));
    }
    for name in stale_unit_links(sys) {
        out.push(d(
            Severity::Warning,
            "stale_unit_link",
            format!("{name} is enabled but no longer exists. Run `sudo rm {WANTS_DIR}/{name}`"),
        ));
    }
    if crate::discover::uki_direct_active(sys) == Ok(true) {
        out.push(d(
            Severity::Warning,
            "uki_direct_active",
            format!(
                "The uki-direct plugin {} conflicts with Ruki. Run \
                 `sudo ln -s /dev/null /etc/kernel/install.d/{}`",
                crate::discover::UKI_DIRECT_PLUGIN,
                crate::discover::UKI_DIRECT_PLUGIN
            ),
        ));
    }

    let good = ledger
        .records()
        .find(|r| r.state == BuildState::Good)
        .cloned();
    let newest = crate::workflow::newest_kernel(env).ok();
    kernel_coverage(&ledger, good.as_ref(), newest.as_ref(), &mut out);
    for f in ledger.failures() {
        let relevant = good
            .as_ref()
            .is_none_or(|g| cmp_kver(&f.kver, &g.kver) != Ordering::Less);
        let installed = sys
            .path(Path::new(rukibldr::kernel::MODULES_ROOT))
            .join(f.kver.as_str())
            .join("vmlinuz")
            .is_file();
        if relevant && installed {
            out.push(d(
                Severity::Warning,
                "update_failed",
                // `ruki boot confirm` records a failed health check here too.
                if f.stage.as_str() == "health" {
                    format!(
                        "The trial boot of kernel {} did not pass the health check ({}). Run \
                         `sudo ruki boot health` during the trial for details",
                        f.kver, f.code
                    )
                } else {
                    format!(
                        "The last update for kernel {} failed ({}). Run `sudo ruki update --kver {}` \
                         to try again",
                        f.kver, f.code, f.kver
                    )
                },
            ));
        }
    }

    if let (Some(g), Some(snap)) = (&good, &inspection.snapshot)
        && let Observation::Present(current) = &snap.boot_current
    {
        let ruki_entry = ledger.records().any(|r| r.entry == Some(current.0));
        let good_first = matches!(&snap.boot_order, Observation::Present(o)
            if o.0.first().map(|i| i.0) == g.entry);
        if !ruki_entry {
            out.push(d(
                if good_first {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                "booted_outside_ruki",
                format!(
                    "This boot used Boot{current}, not a Ruki entry{}",
                    if good_first {
                        ". The firmware skipped the default entry, or another one was selected by hand"
                    } else {
                        ""
                    }
                ),
            ));
        }
        if !good_first && g.entry.is_some() {
            out.push(d(
                Severity::Warning,
                "good_not_first",
                format!(
                    "The default UKI (Boot{:04X}) is not first in the boot order. Run `sudo ruki enable` \
                     to put it first again",
                    g.entry.unwrap_or_default()
                ),
            ));
        }
    }

    if let Ok(esp) = crate::install::select_esp(env, None)
        && let Ok(free) = rukibldr::place::free_space(&esp.mount, esp.device)
    {
        let largest = ledger.records().filter_map(|r| r.size).max().unwrap_or(0);
        let needed = largest.saturating_add(crate::install::ESP_RESERVE);
        if largest > 0 && free < needed {
            out.push(d(
                Severity::Warning,
                "esp_space_low",
                format!(
                    "The ESP has {} MiB free, and the next UKI needs about {} MiB. Run \
                     `sudo ruki boot gc` to remove old builds",
                    free / (1024 * 1024),
                    needed / (1024 * 1024)
                ),
            ));
        }
    }

    if let Some(g) = &good {
        let order: Vec<u16> = match inspection.snapshot.as_ref().map(|s| &s.boot_order) {
            Some(Observation::Present(o)) => o.0.iter().map(|i| i.0).collect(),
            _ => Vec::new(),
        };
        let rollback = crate::lifecycle::rollback_choice(&ledger, &order);
        inputs_and_trust(env, &ledger, g, rollback, &mut out);
    }

    let verdict = if out.iter().any(|x| x.severity >= Severity::Warning) {
        Verdict::NeedsAttention
    } else {
        working_verdict(
            &ledger,
            good.as_ref(),
            crate::boot::read_boot_id(env).as_ref(),
        )
    };
    Attention {
        verdict,
        diagnostics: out,
    }
}

/// Ruki has not built anything yet: the next step of the setup.
fn not_set_up(env: &Environment, mut out: Vec<Diagnostic>) -> Attention {
    let key = crate::keys::status(&env.setup, env.vars.as_ref());
    let next = match (&key.config, &key.enrollment) {
        (Err(crate::config::ConfigError::Missing(_)), _) => {
            "Run `sudo ruki key init` to create the signing key"
        }
        (Ok(_), Some(crate::keys::Enrollment::Enrolled { .. })) => {
            "Run `sudo ruki update` to install the first UKI"
        }
        _ => "Run `sudo ruki key status` to check the signing key",
    };
    out.push(d(Severity::Info, "not_set_up", next.into()));
    Attention {
        verdict: Verdict::NotSetUp,
        diagnostics: out,
    }
}

/// The verdict when nothing needs attention. `Ok` is the state the rest of the documentation relies
/// on ("wait until `ruki status` reports OK"), so it needs a confirmed build and no trial that is
/// still running: a restart now would cancel that trial.
pub(crate) fn working_verdict(
    ledger: &Ledger,
    good: Option<&BuildRecord>,
    boot: Option<&crate::state::BootId>,
) -> Verdict {
    let trial = |s: BuildState| ledger.records().find(|r| r.state == s);
    if let Some(t) = trial(BuildState::Trying).filter(|t| t.boot_id.as_ref() == boot) {
        return Verdict::TrialRunning(format!(
            "Kernel {} becomes the default after it has run for {} without problems. Restarting \
             earlier cancels the trial.",
            t.kver,
            crate::workflow::TRIAL_TIME
        ));
    }
    match (good, trial(BuildState::Staged)) {
        (Some(g), _) => Verdict::Ok(format!("Kernel {} is the default.", g.kver)),
        (None, Some(t)) => Verdict::TrialPending(format!("Reboot to try kernel {}.", t.kver)),
        (None, None) => Verdict::TrialPending(
            "No UKI is confirmed yet. Run `sudo ruki update`, then reboot.".to_owned(),
        ),
    }
}

/// Whether the newest installed kernel is (or is about to be) the one Ruki boots.
fn kernel_coverage(
    ledger: &Ledger,
    good: Option<&BuildRecord>,
    newest: Option<&KernelRelease>,
    out: &mut Vec<Diagnostic>,
) {
    let Some(newest) = newest else {
        return;
    };
    if good.is_some_and(|g| cmp_kver(&g.kver, newest) != Ordering::Less) {
        return;
    }
    let rank = |s: BuildState| match s {
        BuildState::Trying => 6,
        BuildState::Staged => 5,
        BuildState::Registered | BuildState::Deferred | BuildState::Preempted => 4,
        BuildState::FellBack
        | BuildState::Mismatch
        | BuildState::NotConfirmed
        | BuildState::Rejected => 3,
        _ => 0,
    };
    let build = ledger
        .records()
        .filter(|r| &r.kver == newest)
        .max_by_key(|r| rank(r.state));
    let (severity, code, text) = match build.map(|b| (b, b.state)) {
        Some((b, BuildState::Trying)) => (
            Severity::Info,
            "trial_running",
            format!(
                "The trial boot of kernel {newest} (build {}) is running",
                short(b)
            ),
        ),
        Some((b, BuildState::Staged)) => (
            Severity::Info,
            "trial_pending",
            format!("The next boot tries kernel {newest} (build {})", short(b)),
        ),
        Some((b, BuildState::Registered | BuildState::Deferred | BuildState::Preempted)) => (
            Severity::Warning,
            "trial_waiting",
            format!(
                "Kernel {newest} (build {}) is waiting for its trial boot. Ruki schedules it at the \
                 next boot",
                short(b)
            ),
        ),
        Some((b, s @ (BuildState::FellBack | BuildState::Mismatch | BuildState::NotConfirmed))) => {
            (
                Severity::Warning,
                "trial_failed",
                format!(
                    "Kernel {newest} is not used. {}. To try it again, run `sudo ruki boot stage {}` \
                     and reboot",
                    crate::workflow::trial_failure(s),
                    short(b)
                ),
            )
        }
        Some((b, BuildState::Rejected)) => (
            Severity::Info,
            "kernel_rejected",
            format!(
                "Kernel {newest} (build {}) was rolled back and is not used",
                short(b)
            ),
        ),
        _ => (
            Severity::Warning,
            "ruki_behind_kernel",
            format!(
                "The newest kernel {newest} has no UKI{}. Run `sudo ruki update`",
                good.map_or_else(String::new, |g| format!(
                    ". The default is kernel {}",
                    g.kver
                ))
            ),
        ),
    };
    out.push(d(severity, code, text));
}

/// The signing certificate must still be enrolled, and the good build's recorded inputs should
/// still be the live inputs.
fn inputs_and_trust(
    env: &Environment,
    ledger: &Ledger,
    good: &BuildRecord,
    rollback: Option<BuildId>,
    out: &mut Vec<Diagnostic>,
) {
    let Ok(cfg) = crate::config::load(&env.setup.config, env.setup.owner) else {
        out.push(d(
            Severity::Warning,
            "config_unusable",
            format!(
                "{} is not usable, so the next kernel update will fail. Run `ruki key status`",
                env.setup.config.display()
            ),
        ));
        return;
    };
    match crate::keys::check_material(&cfg, env.setup.owner) {
        Ok(cert) => {
            let e = crate::keys::enrollment(
                &cert.der,
                &rukibootmgr::trust::TrustState::read(env.vars.as_ref()),
                &crate::keys::read_mok_new(env.vars.as_ref()),
            );
            if e.refusal().is_some() {
                out.push(d(
                    Severity::Warning,
                    "certificate_not_trusted",
                    format!(
                        "The signing certificate is {}, so the next kernel update will fail. Run \
                         `ruki key status`",
                        e.name().replace('_', " ")
                    ),
                ));
            }
        }
        Err(e) => out.push(d(
            Severity::Warning,
            "key_unusable",
            format!(
                "The signing key is not usable, so the next kernel update will fail: {}",
                e.message
            ),
        )),
    }
    let (Some(recorded), Ok(live)) = (
        good.inputs,
        crate::update::collect_inputs(
            env,
            &good.kver,
            &cfg,
            crate::update::tpm_profile(env, &cfg).ok().flatten(),
        ),
    ) else {
        return;
    };
    if live.digest == recorded {
        return;
    }
    if let Some(b) = rebuild_in_trial(ledger, good, live.digest) {
        out.push(d(
            Severity::Info,
            "rebuild_pending",
            format!(
                "A rebuilt UKI for kernel {} (build {}) is waiting to become the default",
                good.kver,
                short(b)
            ),
        ));
    } else if let Some(b) = rebuilt_by_rollback(ledger, rollback, live.digest) {
        // `ruki update` would report up_to_date (that build exists) and change nothing.
        out.push(d(
            Severity::Warning,
            "rebuild_recommended",
            format!(
                "The system configuration matches the previous UKI (build {}) again. Run \
                 `sudo ruki boot rollback` to return to it",
                short(b)
            ),
        ));
    } else {
        out.push(d(
            Severity::Warning,
            "rebuild_recommended",
            format!(
                "The boot configuration changed since the default UKI (build {}) was built. Run \
                 `sudo ruki update` to rebuild it",
                short(good)
            ),
        ));
    }
}

/// A build of the good build's kernel from `live` inputs that is staged or in its trial:
/// `ruki update` would do nothing, and the confirmation service promotes it after a healthy boot.
fn rebuild_in_trial<'a>(
    ledger: &'a Ledger,
    good: &BuildRecord,
    live: rukibldr::Sha256Digest,
) -> Option<&'a BuildRecord> {
    ledger.records().find(|r| {
        r.kver == good.kver
            && r.inputs == Some(live)
            && matches!(r.state, BuildState::Staged | BuildState::Trying)
    })
}

/// The build `ruki boot rollback` would return to, if it was built from `live` inputs.
fn rebuilt_by_rollback(
    ledger: &Ledger,
    rollback: Option<BuildId>,
    live: rukibldr::Sha256Digest,
) -> Option<&BuildRecord> {
    ledger.get(&rollback?).filter(|r| r.inputs == Some(live))
}

/// One line about the TPM2 unlock (details: `ruki tpm status`).
fn tpm_summary(env: &Environment, ledger: &crate::state::Ledger, out: &mut Vec<Diagnostic>) {
    let cfg = crate::config::load(&env.setup.config, env.setup.owner).ok();
    let profile_uuid = cfg.as_ref().and_then(|c| {
        (c.tpm.unlock == crate::config::TpmUnlock::Tpm2)
            .then(|| c.tpm.root_luks_uuid.clone())
            .flatten()
    });
    let enrolled = ledger.tpm.as_ref().and_then(|t| t.tpm_slot);
    match (enrolled, profile_uuid) {
        (None, None) => {}
        (None, Some(_)) => out.push(d(
            Severity::Info,
            "tpm_profile_on",
            "TPM2 unlocking is enabled but not enrolled. Run `sudo ruki tpm status`".into(),
        )),
        (Some(slot), None) => out.push(d(
            Severity::Warning,
            "tpm_profile_off",
            format!(
                "TPM2 unlocking is enrolled (keyslot {slot}), but tpm.unlock is off in \
                 /etc/ruki/ruki.conf, so updates fail. Set it to `tpm2`, or run `sudo ruki tpm remove`"
            ),
        )),
        (Some(slot), Some(uuid)) => {
            let reasons = crate::lifecycle::tpm_profile_reasons(&env.system, &uuid);
            // Without the journal (no lock here), two facts still show that the slot cannot have
            // unlocked this boot: PCR 7 differs from enrollment, or the running build was signed
            // with another key than the active one.
            let rec = ledger.tpm.as_deref();
            let drift = rec.filter(|r| !r.pcr7_events.is_empty()).and_then(|r| {
                crate::tpm::measure::Evidence::read(&env.system)
                    .pcr7_components()
                    .ok()
                    .map(|now| now != r.pcr7_events)
            });
            let running =
                std::fs::read_to_string(env.system.path(std::path::Path::new("/proc/cmdline")))
                    .ok()
                    .and_then(|c| {
                        c.split_whitespace()
                            .find_map(|t| t.strip_prefix("ruki.uki="))
                            .and_then(|id| id.parse::<rukibldr::BuildId>().ok())
                    });
            let active = ledger
                .signers()
                .find(|s| s.phase == crate::state::SignerPhase::Active)
                .map(|s| s.cert);
            let old_key = running
                .and_then(|id| ledger.get(&id))
                .is_some_and(|b| b.cert.is_some() && active.is_some() && b.cert != active);
            if old_key || drift == Some(true) {
                out.push(d(
                    Severity::Warning,
                    "tpm_not_used",
                    format!(
                        "The TPM2 could not unlock this boot because {}. Run `sudo ruki tpm status`",
                        if old_key {
                            "the running UKI is signed with a previous key"
                        } else {
                            "the Secure Boot state changed"
                        }
                    ),
                ));
                return;
            }
            // `ruki status` takes no lock, so it cannot read how the volume was unlocked from the
            // journal; `ruki tpm status` does.
            out.push(match reasons.first() {
                Some((_, why)) => d(
                    Severity::Warning,
                    "tpm_protection_unverified",
                    format!("TPM2 unlocking could not be verified in this boot: {why}. Run `sudo ruki tpm status`"),
                ),
                None => d(
                    Severity::Info,
                    "tpm_enrolled",
                    format!("TPM2 unlocking is enrolled (keyslot {slot})"),
                ),
            });
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/attention.rs"]
mod tests;
