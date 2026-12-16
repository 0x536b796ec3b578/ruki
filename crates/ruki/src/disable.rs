//! `ruki disable [--purge]` and `ruki enable`: leaving and resuming Ruki's
//! management cleanly. The firmware work is `boot`'s ([`crate::boot::disable_core`],
//! [`crate::boot::enable_core`]); this module runs them in a session and formats the result.

use std::path::Path;

use crate::boot::{self, BootDone, Disabled};
use crate::install::InstallFailure;
use crate::json::Json;
use crate::lifecycle::{GcDone, gc_json, gc_lines};
use crate::output::{self, Level, Line, sentence, short};
use crate::workflow::notes;
use crate::{Environment, ExitStatus};

/// The outcome of `ruki disable` or `ruki enable`.
#[derive(Debug)]
pub(crate) enum Outcome {
    Disabled(Box<Disabled>, Vec<String>),
    Enabled(Option<Box<BootDone>>, Vec<String>),
    Failed(InstallFailure),
}

impl Outcome {
    pub(crate) fn status(&self) -> ExitStatus {
        match self {
            Self::Disabled(d, _) if !d.not_retired.is_empty() => ExitStatus::Warnings,
            Self::Disabled(..) | Self::Enabled(..) => ExitStatus::Success,
            Self::Failed(f) => f.status,
        }
    }
}

/// Runs `ruki disable`.
pub(crate) fn disable(env: &Environment, esp: Option<&Path>, purge: bool) -> Outcome {
    match boot::session(env, "disable", true, esp, |ctx, esp| {
        let esp =
            esp.ok_or_else(|| boot::refuse("esp_not_identified", "esp", "no ESP selected"))?;
        boot::disable_core(ctx, esp, purge)
    }) {
        Ok((d, notes)) => Outcome::Disabled(Box::new(d), notes),
        Err(f) => Outcome::Failed(f),
    }
}

/// Runs `ruki enable`.
pub(crate) fn enable(env: &Environment, esp: Option<&Path>) -> Outcome {
    match boot::session(env, "enable", true, esp, |ctx, esp| {
        let esp =
            esp.ok_or_else(|| boot::refuse("esp_not_identified", "esp", "no ESP selected"))?;
        boot::enable_core(ctx, esp)
    }) {
        Ok((d, notes)) => Outcome::Enabled(d.map(Box::new), notes),
        Err(f) => Outcome::Failed(f),
    }
}

fn purge_gc(d: &Disabled) -> GcDone {
    GcDone {
        retired: d.retired.clone(),
        skipped: d
            .not_retired
            .iter()
            .map(|(b, c, m)| (Some(*b), *c, m.clone()))
            .collect(),
    }
}

/// The human-readable report.
pub(crate) fn human(o: &Outcome) -> String {
    let mut out: Vec<Line> = Vec::new();
    let mut info = |text: String| out.push((Level::Info, text));
    let reconciled = match o {
        Outcome::Disabled(d, n) => {
            info(
                if d.already {
                    "Ruki was already disabled."
                } else {
                    "Ruki is disabled. The firmware boots Fedora's own entry again."
                }
                .to_owned(),
            );
            for b in &d.unstaged {
                info(format!(
                    "The trial boot of build {} is cancelled.",
                    short(b)
                ));
            }
            for b in &d.trial_cancelled {
                info(format!(
                    "The running trial boot of build {} will not be confirmed.",
                    short(b)
                ));
            }
            if d.retired.is_empty() && d.not_retired.is_empty() {
                info(
                    "The installed UKIs are kept. Run `sudo ruki enable` to resume, or \
                     `sudo ruki disable --purge` to remove them."
                        .to_owned(),
                );
            }
            out.extend(gc_lines(&purge_gc(d)));
            n
        }
        Outcome::Enabled(d, n) => {
            match d {
                Some(d) => {
                    info(format!(
                        "Ruki is enabled. The next boot uses kernel {} (build {}).",
                        d.kver,
                        short(&d.build)
                    ));
                    out.extend(notes(&d.reconciled));
                }
                None => info(
                    "Ruki is enabled, but it has no default UKI. Run `sudo ruki update` to install \
                     one."
                        .to_owned(),
                ),
            }
            n
        }
        Outcome::Failed(f) => {
            out.push((Level::Error, sentence(&f.message)));
            &f.reconciled
        }
    };
    out.extend(notes(reconciled));
    output::lines(&out)
}

pub(crate) fn json_body(o: &Outcome) -> Vec<(&'static str, Json)> {
    let notes = |n: &[String]| Json::Array(n.iter().map(|s| Json::str(s.clone())).collect());
    let ids =
        |v: &[rukibldr::BuildId]| Json::Array(v.iter().map(|b| Json::str(b.to_string())).collect());
    match o {
        Outcome::Disabled(d, n) => vec![
            ("disabled", Json::Bool(true)),
            ("already_disabled", Json::Bool(d.already)),
            ("unstaged", ids(&d.unstaged)),
            ("trial_cancelled", ids(&d.trial_cancelled)),
            (
                "removed_from_boot_order",
                Json::Array(
                    d.removed_from_order
                        .iter()
                        .map(|i| Json::str(boot::idx(*i)))
                        .collect(),
                ),
            ),
            ("purge", gc_json(&purge_gc(d))),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        Outcome::Enabled(d, n) => vec![
            ("disabled", Json::Bool(false)),
            (
                "restored",
                Json::opt(d.as_deref(), |d| {
                    Json::Object(vec![
                        ("build_id", Json::str(d.build.to_string())),
                        ("entry", Json::opt(d.index.map(boot::idx), Json::Str)),
                        ("firmware_changed", Json::Bool(d.firmware_changed)),
                    ])
                }),
            ),
            ("reconciled", notes(n)),
            ("error", Json::Null),
        ],
        Outcome::Failed(f) => vec![
            ("reconciled", notes(&f.reconciled)),
            (
                "error",
                Json::Object(vec![
                    ("code", Json::str(f.code)),
                    ("stage", Json::str(f.stage)),
                    ("message", Json::str(f.message.clone())),
                ]),
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::BuildState;

    fn done(notes: Vec<String>) -> BootDone {
        BootDone {
            action: "re_enabled",
            build: "000000000000000000000000000000a1".parse().unwrap(),
            kver: "7.3.8-300.fc45.x86_64".parse().unwrap(),
            index: Some(5),
            state: BuildState::Good,
            deferral: None,
            firmware_changed: true,
            generation: 35,
            reconciled: notes,
        }
    }

    #[test]
    fn enable_reports_the_restored_good_build_and_the_rollback_target() {
        let note = "the previous default (build 677b65e5) is back in the boot order";
        let text = human(&Outcome::Enabled(
            Some(Box::new(done(vec![note.to_owned()]))),
            Vec::new(),
        ));
        assert!(
            text.starts_with(
                "Ruki is enabled. The next boot uses kernel 7.3.8-300.fc45.x86_64 (build 00000000).\n"
            ),
            "{text}"
        );
        // The note about the previous default is printed, not dropped.
        assert!(
            text.contains(
                "Note: The previous default (build 677b65e5) is back in the boot order.\n"
            ),
            "{text}"
        );
        let text = human(&Outcome::Enabled(None, Vec::new()));
        assert!(text.contains("sudo ruki update"), "{text}");
    }
}
