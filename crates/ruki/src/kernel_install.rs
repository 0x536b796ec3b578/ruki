//! `ruki kernel-install add|remove`, the backend of the kernel-install plugin.
//!
//! `add` is `ruki update` followed by registering and staging the build; `remove` marks the
//! kernel's builds and retires those no longer protected. It always exits 0: a failing plugin
//! would fail the kernel transaction and Fedora's own GRUB entry must not depend on Ruki, so
//! every failure is printed, sent to the journal and recorded in the ledger instead. Nothing is
//! staged unless the build was fully verified and installed, `BootOrder` is never changed, and
//! a build that already had its trial is never retried.

use std::os::unix::net::UnixDatagram;
use std::path::Path;

use rukibldr::{BuildId, EntryToken, KernelRelease};

use crate::Environment;
use crate::boot::{self, BootDone, Ctx, MakeBytes};
use crate::install::{EspTarget, InstallFailure, LOCK_TIMEOUT};
use crate::output::{Level, Line, sentence, short, stop};
use crate::state::model::FailureRecord;
use crate::state::{BuildState, StateLock};
use crate::update::{UpdateArgs, UpdateResult};
use crate::workflow;

/// The syslog socket of the journal.
pub const JOURNAL_SOCKET: &str = "/dev/log";

const USAGE: &str = "\
Usage: ruki kernel-install add|remove KERNEL-VERSION [ENTRY-DIR [KERNEL-IMAGE [INITRD...]]]

Called by kernel-install when a kernel is installed or removed. Use `ruki update` to build a UKI
by hand.

The exit status is always 0, so that Ruki never interrupts a kernel update. Failures are written to
the journal and shown by `ruki status`.
";

/// What kernel-install asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hook {
    /// `add KVER ENTRY-DIR [IMAGE [INITRD…]]`.
    Add {
        kver: KernelRelease,
        image: Option<String>,
    },
    Remove {
        kver: KernelRelease,
    },
    /// A verb this plugin has nothing to do for.
    Ignored(String),
}

/// Parses kernel-install's plugin arguments (`COMMAND KERNEL-VERSION ENTRY-DIR-ABS
/// [KERNEL-IMAGE [INITRD…]]`, kernel-install(8)).
pub(crate) fn parse(args: &[String]) -> Result<Hook, String> {
    let verb = args.first().ok_or("no command")?;
    if !matches!(verb.as_str(), "add" | "remove") {
        return Ok(Hook::Ignored(verb.clone()));
    }
    let kver: KernelRelease = args
        .get(1)
        .ok_or("no kernel version")?
        .parse()
        .map_err(|e| format!("kernel version: {e}"))?;
    Ok(if verb == "add" {
        Hook::Add {
            kver,
            image: args.get(3).cloned(),
        }
    } else {
        Hook::Remove { kver }
    })
}

/// What the hook did, line by line.
#[derive(Debug, Default)]
pub(crate) struct Log {
    pub(crate) lines: Vec<(Level, String)>,
}

impl Log {
    fn push(&mut self, level: Level, text: impl AsRef<str>) {
        for line in text.as_ref().lines().filter(|l| !l.trim().is_empty()) {
            self.lines.push((level, line.trim_end().to_owned()));
        }
    }
    fn info(&mut self, text: impl AsRef<str>) {
        self.push(Level::Info, text);
    }
    fn warn(&mut self, text: impl AsRef<str>) {
        self.push(Level::Warning, text);
    }
    fn error(&mut self, text: impl AsRef<str>) {
        self.push(Level::Error, text);
    }

    fn extend(&mut self, lines: Vec<Line>) {
        self.lines.extend(lines);
    }

    /// The text for kernel-install's output. Each line is also sent to the journal (best
    /// effort: a missing journal socket is reported in the text, never an error).
    fn finish(mut self, socket: Option<&Path>) -> String {
        if let Some(path) = socket
            && let Err(why) = self.send(path)
        {
            self.lines.push((
                Level::Warning,
                format!("These messages were not written to the journal: {why}"),
            ));
        }
        let mut out = String::new();
        for (level, line) in &self.lines {
            out.push_str(&format!("ruki: {}{line}\n", level.prefix()));
        }
        out
    }

    /// syslog datagrams to the journal: facility `daemon`, severity by level (RFC 3164 form).
    fn send(&self, path: &Path) -> Result<(), String> {
        let socket = UnixDatagram::unbound().map_err(|e| e.to_string())?;
        for (level, line) in &self.lines {
            let priority = match level {
                Level::Info | Level::Note => 30,
                Level::Warning => 28,
                Level::Error => 27,
            };
            let message = format!("<{priority}>ruki[{}]: {line}", std::process::id());
            socket
                .send_to(message.as_bytes(), path)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// After a successful `ruki update` for `build`: create its boot entry and stage it, if and only
/// if the build has not been through that yet.
///
/// | Ledger state | Action |
/// |---|---|
/// | `installed` | register, then stage |
/// | `registered`, `deferred` | stage (which defers again rather than overwrite `BootNext`) |
/// | anything else | nothing: the build is already staged, or already had its trial |
///
/// The returned steps are what was done, in order (empty: nothing to do).
pub(crate) fn add_after_update(
    ctx: &Ctx<'_>,
    esp: &EspTarget,
    build: &BuildId,
    make_bytes: &MakeBytes<'_>,
) -> Result<Vec<BootDone>, InstallFailure> {
    let mut steps = Vec::new();
    let mut state = boot::record(ctx, build, "register")?.state;
    if state == BuildState::Installed {
        let done = boot::register_core(ctx, esp, build, make_bytes)?;
        state = done.state;
        steps.push(done);
    }
    if matches!(state, BuildState::Registered | BuildState::Deferred) {
        steps.push(boot::stage_candidate(ctx, esp, build)?);
    }
    Ok(steps)
}

/// Records a hook failure for `kver` in the ledger (replacing an older one for that kernel).
pub(crate) fn record_failure(
    lock: &StateLock,
    kver: &KernelRelease,
    stage: &str,
    code: &str,
    build: Option<BuildId>,
) -> Result<(), String> {
    let mut ledger = lock.open_ledger().map_err(|e| e.to_string())?;
    let base = ledger.generation;
    let failure = FailureRecord {
        kver: kver.clone(),
        stage: stage.parse()?,
        code: code.parse()?,
        build,
        inputs: None,
    };
    // The same failure again (a repeated hook run) is already on record: no new commit.
    if ledger.failure(kver) == Some(&failure) {
        return Ok(());
    }
    ledger.set_failure(failure);
    lock.commit(base, &mut ledger).map_err(|e| e.to_string())
}

/// The result of `remove`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Removed {
    /// Builds newly marked `kernel_removed`.
    pub(crate) marked: Vec<BuildId>,
    /// Builds of that kernel that are still a boot path: `(build, state, entry)`.
    pub(crate) still_bootable: Vec<(BuildId, BuildState, Option<u16>)>,
}

/// `remove`: marks every build of `kver` as `kernel_removed`. Nothing is deleted: the UKI, the
/// boot entry and its `BootOrder` position stay, so no boot path disappears with the package.
pub(crate) fn remove_core(
    lock: &StateLock,
    kver: &KernelRelease,
) -> Result<Removed, InstallFailure> {
    let st = |e| InstallFailure::state("remove", &e);
    let mut ledger = lock.open_ledger().map_err(st)?;
    let base = ledger.generation;
    let marked = ledger.mark_kernel_removed(kver);
    if !marked.is_empty() {
        lock.commit(base, &mut ledger).map_err(st)?;
    }
    let still_bootable = ledger
        .records()
        .filter(|r| r.kver == *kver && r.entry.is_some())
        .filter(|r| !matches!(r.state, BuildState::Retired | BuildState::Quarantined))
        .map(|r| (r.id, r.state, r.entry))
        .collect();
    Ok(Removed {
        marked,
        still_bootable,
    })
}

fn record_with_new_lock(
    env: &Environment,
    log: &mut Log,
    kver: &KernelRelease,
    stage: &str,
    code: &str,
    build: Option<BuildId>,
) {
    let recorded = StateLock::acquire(&env.state, LOCK_TIMEOUT)
        .map_err(|e| e.to_string())
        .and_then(|lock| record_failure(&lock, kver, stage, code, build));
    match recorded {
        Ok(()) => {}
        Err(why) => log.warn(format!("The failure was not recorded: {why}")),
    }
}

fn add(kver: &KernelRelease, image: Option<&str>, env: &Environment, log: &mut Log) {
    if workflow::is_disabled(env) {
        log.info(sentence(workflow::DISABLED_TEXT));
        return;
    }
    if env
        .hook_env
        .get("KERNEL_INSTALL_IMAGE_TYPE")
        .map(String::as_str)
        == Some("uki")
    {
        log.info(format!(
            "Kernel {kver} comes with its own UKI. Ruki does not build one."
        ));
        return;
    }
    if let Some(image) = image {
        let expected = [
            format!("/lib/modules/{kver}/vmlinuz"),
            format!("/usr/lib/modules/{kver}/vmlinuz"),
        ];
        if !expected.iter().any(|e| e == image) {
            log.error(format!(
                "No UKI was built for kernel {kver}: {image} is not the packaged kernel image."
            ));
            record_with_new_lock(env, log, kver, "hook", "kernel_image_unsupported", None);
            return;
        }
    }
    let entry_token = match env.hook_env.get("KERNEL_INSTALL_ENTRY_TOKEN") {
        Some(t) if !t.is_empty() => match t.parse::<EntryToken>() {
            Ok(token) => Some(token),
            Err(e) => {
                log.error(format!(
                    "No UKI was built for kernel {kver}: KERNEL_INSTALL_ENTRY_TOKEN is not valid: {e}."
                ));
                record_with_new_lock(env, log, kver, "hook", "entry_token_invalid", None);
                return;
            }
        },
        _ => None,
    };
    let args = UpdateArgs {
        kver: kver.clone(),
        esp: None,
        entry_token,
    };
    let result = workflow::run(&args, env, true);
    log.extend(workflow::report(&result));
    if matches!(result.update, UpdateResult::Failed(_)) && result.skipped.is_none() {
        // `ruki update` has already recorded what it could.
        log.info(format!(
            "No UKI was built for kernel {kver}. Fedora's own boot entry for it still works."
        ));
    }
    if let (UpdateResult::Done(u), Some(Err(f))) = (&result.update, &result.boot) {
        record_with_new_lock(env, log, kver, f.stage, f.code, Some(u.build));
    }
}

/// The marker Fedora's `kernel-core` `%post` creates and its `%posttrans` removes. RPM runs the
/// new package's `%post` before the old package's `%preun`, and `kernel-core`'s `%preun` calls
/// `kernel-install remove` unconditionally, so during a **reinstall** the marker exists when
/// `remove` runs: the kernel is not going away.
pub const FEDORA_INSTALLING_MARKER: &str = "/var/lib/rpm-state/kernel/installing_core_";

/// Whether `kver` is being (re)installed in this RPM transaction ([`FEDORA_INSTALLING_MARKER`]).
pub(crate) fn being_reinstalled(env: &Environment, kver: &KernelRelease) -> bool {
    let marker = format!("{FEDORA_INSTALLING_MARKER}{kver}");
    std::fs::symlink_metadata(env.system.path(Path::new(&marker))).is_ok()
}

fn remove(kver: &KernelRelease, env: &Environment, log: &mut Log) {
    if workflow::is_disabled(env) {
        log.info(sentence(workflow::DISABLED_TEXT));
        return;
    }
    if being_reinstalled(env, kver) {
        log.info(format!(
            "Kernel {kver} is being reinstalled. Its UKI is kept."
        ));
        return;
    }
    let result = StateLock::acquire(&env.state, LOCK_TIMEOUT)
        .map_err(|e| InstallFailure::state("lock", &e))
        .and_then(|lock| remove_core(&lock, kver));
    match result {
        Ok(r) => {
            let running =
                std::fs::read_to_string(env.system.path(Path::new("/proc/sys/kernel/osrelease")))
                    .ok();
            if running.as_deref().map(str::trim) == Some(kver.as_str()) {
                log.warn(format!(
                    "Kernel {kver} is running. Reboot into another kernel."
                ));
            }
            let retired = cleanup(env, log);
            for (build, _, _) in r.still_bootable {
                if retired.contains(&build) {
                    continue;
                }
                log.warn(format!(
                    "Build {} of kernel {kver} is kept because it is in use, but its kernel modules are gone.",
                    short(&build)
                ));
            }
        }
        Err(f) => log.error(format!(
            "The removal of kernel {kver} was not recorded, and nothing was deleted: {}",
            stop(&f.message)
        )),
    }
}

/// Garbage collection after a kernel transaction: retires the Ruki builds that are no
/// longer needed. Never fails the hook; returns the retired builds.
fn cleanup(env: &Environment, log: &mut Log) -> Vec<BuildId> {
    match workflow::cleanup(env) {
        Ok(gc) => {
            log.extend(crate::lifecycle::gc_lines(&gc));
            gc.retired.iter().map(|r| r.build).collect()
        }
        Err(f) => {
            log.warn(format!("Old builds were not removed: {}", stop(&f.message)));
            Vec::new()
        }
    }
}

/// Runs the hook and returns its output. There is no failure result: see the module rules.
pub(crate) fn run(args: &[String], env: &Environment) -> String {
    if matches!(
        args.first().map(String::as_str),
        None | Some("--help" | "-h")
    ) {
        return USAGE.to_owned();
    }
    let mut log = Log::default();
    match parse(args) {
        Err(why) => log.error(format!(
            "The arguments from kernel-install are not valid ({why}): {}",
            args.join(" ")
        )),
        Ok(Hook::Ignored(verb)) => log.info(format!("There is nothing to do for `{verb}`.")),
        Ok(Hook::Add { kver, image }) => {
            add(&kver, image.as_deref(), env, &mut log);
        }
        Ok(Hook::Remove { kver }) => {
            remove(&kver, env, &mut log);
        }
    }
    log.finish(env.journal.as_deref())
}

#[cfg(test)]
#[path = "../tests/unit/kernel_install.rs"]
mod tests;
