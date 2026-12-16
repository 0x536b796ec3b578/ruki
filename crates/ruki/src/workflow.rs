//! The kernel-update workflow of `ruki update` and the kernel-install hook: retire builds no
//! longer needed, build and install the UKI, then create its entry and stage one trial boot.
//! `BootOrder` is never changed here.

use rukibldr::kernel::{self, DiscoveredKernel, ImageState};
use rukibldr::{BuildId, KernelRelease};

use crate::boot::{self, BootDone};
use crate::install::InstallFailure;
use crate::json::Json;
use crate::kernel_install::add_after_update;
use crate::lifecycle::{GcDone, gc_core, gc_json, gc_lines};
use crate::output::{self, Level, Line, sentence, short, stop};
use crate::state::BuildState;
use crate::update::{self, Action, UpdateArgs, UpdateResult};
use crate::vercmp::cmp_kver;
use crate::{Environment, ExitStatus};

/// Entry creation and staging: the steps and the reconciliation notes, or the failure.
pub(crate) type BootSteps = Result<(Vec<BootDone>, Vec<String>), InstallFailure>;

/// What the workflow did.
#[derive(Debug)]
pub(crate) struct WorkflowResult {
    /// The garbage collection before the build (`None` if it could not run, with why).
    pub(crate) cleanup: Result<GcDone, InstallFailure>,
    /// The build and installation.
    pub(crate) update: UpdateResult,
    /// Entry creation and staging (`None`: not attempted, because the update failed or the
    /// caller asked for `--no-boot`).
    pub(crate) boot: Option<BootSteps>,
    /// Why nothing was built although nothing failed (the kernel is older than the good build).
    pub(crate) skipped: Option<String>,
}

impl WorkflowResult {
    /// The exit status of `ruki update`.
    pub(crate) fn status(&self) -> ExitStatus {
        if self.skipped.is_some() {
            return ExitStatus::Warnings;
        }
        if let UpdateResult::Failed(_) = &self.update {
            return self.update.status();
        }
        match &self.boot {
            Some(Err(f)) => f.status,
            Some(Ok((steps, _)))
                if steps.iter().any(|d| {
                    d.deferral.is_some()
                        || matches!(d.action, "older_than_good" | "older_than_trial")
                }) =>
            {
                ExitStatus::Warnings
            }
            _ if self.update.status() != ExitStatus::Success => self.update.status(),
            // Nothing was built because this build already failed its trial.
            Some(Ok((steps, _)))
                if steps.is_empty()
                    && matches!(&self.update, UpdateResult::Done(u) if trial_failed(u.state)) =>
            {
                ExitStatus::Warnings
            }
            _ if self.cleanup.as_ref().is_ok_and(|g| !g.skipped.is_empty()) => ExitStatus::Warnings,
            _ => ExitStatus::Success,
        }
    }
}

/// Garbage collection under its own lock and session. Never fatal for the caller.
pub(crate) fn cleanup(env: &Environment) -> Result<GcDone, InstallFailure> {
    boot::session(env, "cleanup", true, None, |ctx, esp| {
        let esp =
            esp.ok_or_else(|| boot::refuse("esp_not_identified", "esp", "no ESP selected"))?;
        gc_core(ctx, esp)
    })
    .map(|(gc, _)| gc)
}

/// Runs the workflow for `args`. With `make_bootable` false it stops after the installation
/// (the behaviour of `ruki update --no-boot`).
pub(crate) fn run(args: &UpdateArgs, env: &Environment, make_bootable: bool) -> WorkflowResult {
    if is_disabled(env) {
        let refusal = || {
            InstallFailure::new(
                "ruki_disabled",
                "disabled",
                DISABLED_TEXT,
                ExitStatus::Refused,
            )
        };
        return WorkflowResult {
            cleanup: Err(refusal()),
            update: UpdateResult::Failed(Box::new(update::UpdateFailure::new(
                "ruki_disabled",
                "disabled",
                DISABLED_TEXT,
                ExitStatus::Refused,
            ))),
            boot: None,
            skipped: None,
        };
    }
    if let Some(good) = older_than_good(env, &args.kver) {
        let text = format!(
            "{} is older than the kernel of the default UKI ({good}). No UKI was built",
            args.kver
        );
        return WorkflowResult {
            cleanup: Ok(GcDone::default()),
            update: UpdateResult::Failed(Box::new(update::UpdateFailure::new(
                "older_than_good",
                "candidate",
                text.clone(),
                ExitStatus::Warnings,
            ))),
            boot: None,
            skipped: Some(text),
        };
    }
    let cleanup = cleanup(env);
    let update = update::run(args, env);
    let boot = match (&update, make_bootable) {
        (UpdateResult::Done(u), true) => {
            let build = u.build;
            Some(boot::session(
                env,
                "update",
                true,
                args.esp.as_deref(),
                |ctx, esp| {
                    let esp = esp.ok_or_else(|| {
                        boot::refuse("esp_not_identified", "esp", "no ESP selected")
                    })?;
                    add_after_update(ctx, esp, &build, &|rec, path| {
                        boot::entry_bytes(&env.system, esp, &rec.kver, &rec.id, path)
                    })
                },
            ))
        }
        _ => None,
    };
    WorkflowResult {
        cleanup,
        update,
        boot,
        skipped: None,
    }
}

/// The good build's kernel release, if `kver` is older (rpm order). A rebuild of the good kernel
/// itself is not older.
fn older_than_good(env: &Environment, kver: &KernelRelease) -> Option<KernelRelease> {
    match crate::state::StateView::collect(&env.state).ledger {
        crate::state::LedgerLoad::Present(l) => older_than_good_in(&l, kver),
        _ => None,
    }
}

/// [`older_than_good`] on a ledger.
pub(crate) fn older_than_good_in(
    ledger: &crate::state::Ledger,
    kver: &KernelRelease,
) -> Option<KernelRelease> {
    ledger
        .records()
        .find(|r| r.state == crate::state::BuildState::Good)
        .filter(|g| cmp_kver(kver, &g.kver) == std::cmp::Ordering::Less)
        .map(|g| g.kver.clone())
}

/// What every automatic action says while Ruki is disabled.
pub(crate) const DISABLED_TEXT: &str = "Ruki is disabled. Run `sudo ruki enable` to resume";

/// Whether `ruki disable` is in effect (read without the lock: a hint for callers that then
/// take the lock; every writer re-reads the ledger under the lock).
pub(crate) fn is_disabled(env: &Environment) -> bool {
    matches!(
        crate::state::StateView::collect(&env.state).ledger,
        crate::state::LedgerLoad::Present(l) if l.disabled
    )
}

/// The newest installed kernel (rpm order) that has a regular `vmlinuz`: what `ruki update`
/// builds for when no `--kver` is given.
///
/// # Errors
///
/// A refusal when no installed kernel is found.
pub(crate) fn newest_kernel(env: &Environment) -> Result<KernelRelease, InstallFailure> {
    let none =
        |why: String| InstallFailure::new("kernel_missing", "kernel", why, ExitStatus::Refused);
    let list = kernel::discover(&env.build.modules_dir).map_err(|e| {
        none(format!(
            "{} could not be read: {e}",
            env.build.modules_dir.display()
        ))
    })?;
    list.into_iter()
        .filter_map(|k| match k {
            DiscoveredKernel::Release {
                release,
                image_state: ImageState::Present,
                ..
            } => Some(release),
            _ => None,
        })
        .max_by(cmp_kver)
        .ok_or_else(|| {
            none(format!(
                "no installed kernel was found in {}",
                env.build.modules_dir.display()
            ))
        })
}

/// How long a healthy trial runs before Ruki confirms it, as told to the user
/// ([`crate::ConfirmSchedule::SERVICE`]).
pub(crate) const TRIAL_TIME: &str = "about 3 minutes";

/// What the last trial step means for the next boot.
fn step_lines(d: &BootDone, out: &mut Vec<Line>) {
    match (&d.deferral, d.action) {
        (Some((_, why)), _) => out.push((
            Level::Warning,
            format!(
                "The trial boot is postponed: {why}. Ruki tries to schedule it again at the next boot."
            ),
        )),
        (None, "staged" | "already_staged") => out.extend(trial_scheduled()),
        (None, "older_than_good") => out.push((
            Level::Warning,
            "No trial boot is scheduled because the default UKI has a newer kernel.".into(),
        )),
        (None, "older_than_trial") => out.push((
            Level::Warning,
            "No trial boot is scheduled because a newer kernel is already being tried.".into(),
        )),
        (None, _) => {}
    }
}

fn trial_scheduled() -> [Line; 2] {
    [
        (
            Level::Info,
            format!(
                "The next boot tries it once. It becomes the default after it has run for \
                 {TRIAL_TIME} without problems."
            ),
        ),
        (
            Level::Info,
            "Restarting earlier cancels the trial.".to_owned(),
        ),
    ]
}

/// Where a build that needed no work stands.
fn up_to_date_lines(build: &BuildId, state: BuildState, out: &mut Vec<Line>) {
    let id = short(build);
    match state {
        BuildState::Good => out.push((Level::Info, "It is the default.".into())),
        BuildState::Staged => out.extend(trial_scheduled()),
        BuildState::Trying => out.push((
            Level::Info,
            format!(
                "Its trial boot is running. It becomes the default after {TRIAL_TIME} without \
                 problems. Restarting earlier cancels the trial."
            ),
        )),
        BuildState::Superseded => out.push((
            Level::Info,
            "It is not the default. `sudo ruki boot rollback` returns to it.".into(),
        )),
        BuildState::Rejected => out.push((
            Level::Warning,
            "It was rolled back, so Ruki does not boot it again.".into(),
        )),
        s if trial_failed(s) => out.push((
            Level::Warning,
            format!(
                "{}. To try it again, run `sudo ruki boot stage {id}` and reboot.",
                trial_failure(s)
            ),
        )),
        _ => {}
    }
}

/// Whether the build had its trial boot and did not become the default.
pub(crate) fn trial_failed(s: BuildState) -> bool {
    matches!(
        s,
        BuildState::FellBack | BuildState::Mismatch | BuildState::NotConfirmed
    )
}

/// Why a trial boot ended without success.
pub(crate) fn trial_failure(s: BuildState) -> &'static str {
    match s {
        BuildState::FellBack => "Its trial boot did not start, and the firmware used another entry",
        BuildState::Mismatch => "Its trial boot started a different image",
        _ => "Its trial boot was not confirmed before the system restarted",
    }
}

/// The report of `ruki update` and the kernel-install hook.
pub(crate) fn report(o: &WorkflowResult) -> Vec<Line> {
    if let Some(why) = &o.skipped {
        return vec![(Level::Info, sentence(why))];
    }
    let mut out = Vec::new();
    match &o.update {
        UpdateResult::Failed(f) => {
            out.push((Level::Error, sentence(&f.message)));
            if let Err(why) = &f.aux.recorded
                && why != update::NOT_ATTEMPTED
            {
                out.push((
                    Level::Warning,
                    format!("The failure was not recorded: {why}"),
                ));
            }
            out.extend(notes(&f.aux.reconciled));
            if f.code == "ruki_disabled" {
                return out;
            }
        }
        UpdateResult::Done(u) => {
            let id = short(&u.build);
            out.push((
                Level::Info,
                match u.action {
                    Action::UpToDate => {
                        format!("The UKI for kernel {} is up to date (build {id}).", u.kver)
                    }
                    Action::Resumed | Action::Built => {
                        format!("Installed a new UKI for kernel {} (build {id}).", u.kver)
                    }
                },
            ));
            if u.installed.as_ref().is_some_and(|i| !i.durable) {
                out.push((
                    Level::Warning,
                    "The ESP could not be synced. The UKI may be lost if the power fails now."
                        .into(),
                ));
            }
            match &o.boot {
                None => out.push((
                    Level::Info,
                    "No trial boot is scheduled because of --no-boot.".into(),
                )),
                Some(Ok((steps, reconciled))) => {
                    match steps.last() {
                        Some(d) => step_lines(d, &mut out),
                        None => up_to_date_lines(&u.build, u.state, &mut out),
                    }
                    for d in steps {
                        out.extend(notes(&d.reconciled));
                    }
                    out.extend(notes(reconciled));
                }
                Some(Err(f)) => {
                    out.push((
                        Level::Error,
                        format!(
                            "The UKI is installed, but its trial boot could not be scheduled: {}",
                            stop(&f.message)
                        ),
                    ));
                    out.extend(notes(&f.reconciled));
                }
            }
            out.extend(notes(&u.reconciled));
        }
    }
    match &o.cleanup {
        Ok(gc) => out.extend(gc_lines(gc)),
        // The update failed for the same reason.
        Err(f) if matches!(&o.update, UpdateResult::Failed(u) if u.code == f.code) => {}
        Err(f) => out.push((
            Level::Warning,
            format!("Old builds were not removed: {}", stop(&f.message)),
        )),
    }
    out
}

/// Notes about operations an earlier run left unfinished.
pub(crate) fn notes(list: &[String]) -> Vec<Line> {
    list.iter().map(|n| (Level::Note, sentence(n))).collect()
}

/// The human-readable report of `ruki update`.
pub(crate) fn human(o: &WorkflowResult) -> String {
    let lines = report(o);
    // The result first, then what follows from it.
    match lines.split_first() {
        Some((first, rest)) if !rest.is_empty() && first.0 == Level::Info => format!(
            "{}\n{}",
            output::lines(std::slice::from_ref(first)),
            output::lines(rest)
        ),
        _ => output::lines(&lines),
    }
}

/// The JSON body of `ruki update`.
pub(crate) fn json_body(o: &WorkflowResult) -> Vec<(&'static str, Json)> {
    let mut body = update::json_body(&o.update);
    let done_json = |d: &BootDone| {
        Json::Object(vec![
            ("action", Json::str(d.action)),
            ("entry", Json::opt(d.index.map(boot::idx), Json::Str)),
            ("state", Json::str(d.state.as_str())),
            (
                "deferral",
                d.deferral.as_ref().map_or(Json::Null, |(code, text)| {
                    Json::Object(vec![
                        ("code", Json::str(*code)),
                        ("message", Json::str(text.clone())),
                    ])
                }),
            ),
            ("firmware_changed", Json::Bool(d.firmware_changed)),
        ])
    };
    let boot = match &o.boot {
        None => Json::Null,
        Some(Ok((steps, _))) => Json::Object(vec![
            ("steps", Json::Array(steps.iter().map(done_json).collect())),
            ("error", Json::Null),
        ]),
        Some(Err(f)) => Json::Object(vec![
            ("steps", Json::Array(Vec::new())),
            (
                "error",
                Json::Object(vec![
                    ("code", Json::str(f.code)),
                    ("stage", Json::str(f.stage)),
                    ("message", Json::str(f.message.clone())),
                ]),
            ),
        ]),
    };
    let firmware_changed =
        matches!(&o.boot, Some(Ok((steps, _))) if steps.iter().any(|d| d.firmware_changed));
    for (k, v) in &mut body {
        if *k == "firmware_changed" {
            *v = Json::Bool(firmware_changed);
        }
    }
    body.insert(body.len().saturating_sub(2), ("boot", boot));
    body.insert(
        body.len().saturating_sub(2),
        (
            "cleanup",
            match &o.cleanup {
                Ok(gc) => gc_json(gc),
                Err(f) => Json::Object(vec![(
                    "error",
                    Json::Object(vec![
                        ("code", Json::str(f.code)),
                        ("message", Json::str(f.message.clone())),
                    ]),
                )]),
            },
        ),
    );
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{BuildRecord, BuildState, Ledger};
    use crate::update::Inputs;

    fn done(action: &'static str, state: BuildState) -> BootDone {
        BootDone {
            action,
            build: "677b65e53a05b1810162cea0aad66124".parse().unwrap(),
            kver: "7.3.8-300.fc45.x86_64".parse().unwrap(),
            index: Some(5),
            state,
            deferral: None,
            firmware_changed: true,
            generation: 8,
            reconciled: Vec::new(),
        }
    }

    fn result(action: Action, state: BuildState, steps: Vec<BootDone>) -> WorkflowResult {
        let d = done("", state);
        WorkflowResult {
            cleanup: Ok(GcDone::default()),
            update: UpdateResult::Done(Box::new(update::Updated {
                action,
                kver: d.kver,
                build: d.build,
                state,
                inputs: Inputs::from_items(Vec::new()),
                esp: crate::install::EspTarget {
                    mount: "/boot/efi".into(),
                    device: (252, 1),
                    partuuid: None,
                },
                esp_path: "\\EFI\\ruki\\x.efi".parse().unwrap(),
                sha256: None,
                installed: None,
                enrollment: "enrolled",
                reconciled: Vec::new(),
            })),
            boot: Some(Ok((steps, Vec::new()))),
            skipped: None,
        }
    }

    /// A new UKI is only tried: the report says so, warns about restarting early, and leaves build
    /// ids, digests and boot variables to `ruki state` and JSON.
    #[test]
    fn a_successful_update_reports_the_result_and_the_trial_boot() {
        let r = result(
            Action::Built,
            BuildState::Installed,
            vec![
                done("registered", BuildState::Registered),
                done("staged", BuildState::Staged),
            ],
        );
        assert_eq!(r.status(), ExitStatus::Success);
        assert_eq!(
            human(&r),
            "Installed a new UKI for kernel 7.3.8-300.fc45.x86_64 (build 677b65e5).\n\
             \n\
             The next boot tries it once. It becomes the default after it has run for about 3 \
             minutes without problems.\n\
             Restarting earlier cancels the trial.\n"
        );
    }

    /// Observed on Fedora 45: after an interrupted trial `ruki update` said there was nothing to
    /// do, and nothing named the way to try the UKI again.
    #[test]
    fn an_update_after_a_failed_trial_warns_and_names_the_retry() {
        for state in [
            BuildState::NotConfirmed,
            BuildState::FellBack,
            BuildState::Mismatch,
        ] {
            let r = result(Action::UpToDate, state, Vec::new());
            assert_eq!(r.status(), ExitStatus::Warnings, "{state}");
            let text = human(&r);
            assert!(text.contains("\nWarning: Its trial boot "), "{text}");
            assert!(
                text.contains("run `sudo ruki boot stage 677b65e5` and reboot."),
                "{text}"
            );
        }
        let r = result(Action::UpToDate, BuildState::Good, Vec::new());
        assert_eq!(r.status(), ExitStatus::Success);
        assert!(human(&r).ends_with("\nIt is the default.\n"));
    }

    #[test]
    fn a_postponed_trial_is_a_warning() {
        let mut d = done("deferred", BuildState::Deferred);
        d.deferral = Some((
            "fwupd_update_pending",
            "a firmware update is pending".into(),
        ));
        let r = result(Action::Built, BuildState::Installed, vec![d]);
        assert_eq!(r.status(), ExitStatus::Warnings);
        let text = human(&r);
        assert!(
            text.contains("Warning: The trial boot is postponed: a firmware update is pending."),
            "{text}"
        );
        assert!(!text.contains("The next boot tries"), "{text}");
    }

    #[test]
    fn only_kernels_older_than_the_good_one_are_skipped() {
        let kv = |s: &str| s.parse::<KernelRelease>().unwrap();
        let mut l = Ledger::new();
        assert_eq!(older_than_good_in(&l, &kv("7.2.11-300.fc45.x86_64")), None);
        let id = "000000000000000000000000000000a1".parse().unwrap();
        l.insert(BuildRecord::new(
            id,
            kv("7.3.8-300.fc45.x86_64"),
            BuildState::Good,
        ))
        .unwrap();
        assert_eq!(
            older_than_good_in(&l, &kv("7.2.11-300.fc45.x86_64")),
            Some(kv("7.3.8-300.fc45.x86_64"))
        );
        // The good kernel itself (a rebuild) and newer kernels are built.
        assert_eq!(older_than_good_in(&l, &kv("7.3.8-300.fc45.x86_64")), None);
        assert_eq!(older_than_good_in(&l, &kv("7.3.10-300.fc45.x86_64")), None);
    }
}
