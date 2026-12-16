//! The only module in `rukibldr` that starts processes.
//!
//! Every command has an absolute program, an explicit argv, a cleared environment, stdin
//! `/dev/null` and its output captured to new files (bounded memory, no pipe deadlock). A time
//! limit kills the child with `SIGKILL`; if its state cannot then be established the run is an
//! error, never a success. With [`CommandSpec::new_process_group`] the child is a background job
//! of the terminal: it can open `/dev/tty` but never read from it.
//!
//! Interactive commands ([`CommandRunner::run_interactive`]) inherit the terminal so a
//! secret-bearing tool can talk to the user; their output is never captured or read.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// The fixed part of the environment for build tools: `PATH=/usr/sbin:/usr/bin`, `LANG=C`.
/// Nothing from the caller's environment (for example `KERNEL_INSTALL_*`, `TMPDIR`, `TMP` or
/// `TEMP`) reaches the child: [`SystemRunner`] clears it.
///
/// dracut (the `--help` probe and the build) gets exactly this plus [`TMPDIR_VAR`] pointing to
/// the staging `tmp/` directory ([`dracut_env`]).
pub const BUILD_ENV: [(&str, &str); 2] = [("PATH", "/usr/sbin:/usr/bin"), ("LANG", "C")];

/// The name of the temporary-directory variable that [`dracut_env`] sets.
///
/// dracut 108 assigns its `--tmpdir` to the shell variable `TMPDIR` but never exports it
/// (`dracut.sh` lines 1358–1359; Fedora's 108-8 patches do not touch `dracut.sh`). In a cleared
/// environment its child processes would therefore see no `TMPDIR` and fall back to `/tmp`.
/// Passing `TMPDIR` in the environment makes bash import it with the export attribute, so the
/// children inherit the staging directory. Observed on Fedora 44: dracut's helpers otherwise write into the system `/tmp`.
pub const TMPDIR_VAR: &str = "TMPDIR";

/// The directories of [`BUILD_ENV`]'s `PATH`. A tool the child could find through `PATH` (for
/// example `ukify`) must be in one of these.
pub const BUILD_PATH_DIRS: [&str; 2] = ["/usr/sbin", "/usr/bin"];

/// [`BUILD_ENV`] as owned pairs, for [`CommandSpec::env`].
#[must_use]
pub fn build_env() -> Vec<(OsString, OsString)> {
    BUILD_ENV
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect()
}

/// The complete environment for a dracut process: [`BUILD_ENV`] followed by
/// `TMPDIR=<tmpdir>`, in this order, and nothing else.
///
/// `tmpdir` must be the same path as dracut's `--tmpdir` argument; it is used byte for byte.
/// This function does not check the directory: callers check it immediately before starting the
/// process (`crate::build::check_staging_tmp`). There is no fallback to `/tmp`.
#[must_use]
pub fn dracut_env(tmpdir: &Path) -> Vec<(OsString, OsString)> {
    let mut env = build_env();
    env.push((OsString::from(TMPDIR_VAR), tmpdir.as_os_str().to_owned()));
    env
}

/// One command to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Absolute path of the program.
    pub program: PathBuf,
    /// Arguments (without `argv[0]`).
    pub args: Vec<OsString>,
    /// The complete environment of the child.
    pub env: Vec<(OsString, OsString)>,
    /// File that receives stdout. Must not exist yet.
    pub stdout: PathBuf,
    /// File that receives stderr. Must not exist yet.
    pub stderr: PathBuf,
    /// Wall-clock limit. `None` (the dracut calls): wait without limit.
    pub timeout: Option<Duration>,
    /// Start the child in a new process group (`setpgid(0, 0)`), so that it is never in the
    /// terminal's foreground group and cannot read from the terminal. `false` for the dracut
    /// calls (unchanged behaviour).
    pub new_process_group: bool,
}

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    /// Normal exit with this code.
    Code(i32),
    /// Terminated by this signal.
    Signal(i32),
}

impl ExitKind {
    /// Whether the process exited with code 0.
    #[must_use]
    pub fn success(self) -> bool {
        self == Self::Code(0)
    }
}

impl std::fmt::Display for ExitKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Code(c) => write!(f, "exit code {c}"),
            Self::Signal(s) => write!(f, "signal {s}"),
        }
    }
}

/// The result of a completed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandOutcome {
    /// How it ended.
    pub status: ExitKind,
    /// Wall-clock duration (monotonic).
    pub elapsed: Duration,
    /// The [`CommandSpec::timeout`] expired: the child was killed (`SIGKILL`) and reaped, and
    /// [`CommandOutcome::status`] is the resulting signal.
    pub timed_out: bool,
}

/// The command could not be run, or its end could not be observed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExecError {
    #[error("program {0} is not an absolute path")]
    ProgramNotAbsolute(PathBuf),
    #[error("cannot create output file {path}: {source}")]
    OutputFile {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    #[error("cannot start {program}: {source}")]
    Spawn {
        program: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    #[error("cannot wait for {program}: {source}")]
    Wait {
        program: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    #[error("{0} cannot be run interactively by this runner")]
    InteractiveUnsupported(PathBuf),
    #[error("{0} ended with an unknown status")]
    UnknownStatus(PathBuf),
    /// After its time limit, `SIGKILL` did not make the process exit within [`KILL_GRACE`] (for
    /// example uninterruptible sleep). Its state is unknown; it may stay unreaped until it exits.
    #[error("{program} did not exit within {} s after SIGKILL", KILL_GRACE.as_secs())]
    NotReaped { program: PathBuf },
}

/// Runs commands. Implemented by [`SystemRunner`]; tests use mocks.
pub trait CommandRunner {
    /// Runs `spec` to completion.
    ///
    /// # Errors
    ///
    /// [`ExecError`] if the command could not be started or observed. A non-zero exit is **not**
    /// an error here: it is reported in [`CommandOutcome::status`].
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError>;

    /// Runs `program` with `args` and exactly `env`, attached to the caller's terminal: stdin,
    /// stdout and stderr are inherited, never captured (see the module documentation). Waits
    /// without a time limit.
    ///
    /// # Errors
    ///
    /// [`ExecError`] if the command could not be started or observed;
    /// [`ExecError::InteractiveUnsupported`] from runners that do not support it (the default).
    fn run_interactive(
        &self,
        program: &Path,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Result<ExitKind, ExecError> {
        let _ = (args, env);
        Err(ExecError::InteractiveUnsupported(program.to_path_buf()))
    }

    /// Whether `program` (an absolute path) is an executable regular file, checked before any
    /// work directory is created so that a missing tool is a clean refusal. The default
    /// asks the file system; test runners answer for the programs they imitate.
    fn program_exists(&self, program: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        program.is_absolute()
            && std::fs::metadata(program)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
}

/// Runs commands with [`std::process::Command`] under the rules of this module.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

fn create_output(path: &Path) -> Result<std::fs::File, ExecError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| ExecError::OutputFile {
            path: path.to_path_buf(),
            source,
        })
}

impl CommandRunner for SystemRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        if !spec.program.is_absolute() {
            return Err(ExecError::ProgramNotAbsolute(spec.program.clone()));
        }
        let stdout = create_output(&spec.stdout)?;
        let stderr = create_output(&spec.stderr)?;
        let start = Instant::now();
        let mut command = Command::new(&spec.program);
        if spec.new_process_group {
            std::os::unix::process::CommandExt::process_group(&mut command, 0);
        }
        let mut child = command
            .args(&spec.args)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|source| ExecError::Spawn {
                program: spec.program.clone(),
                source,
            })?;
        let wait_err = |source| ExecError::Wait {
            program: spec.program.clone(),
            source,
        };
        let (status, timed_out) = match spec.timeout {
            None => (child.wait().map_err(wait_err)?, false),
            Some(limit) => match supervise(&mut child, start, limit, KILL_GRACE) {
                Ok(Supervision::Exited(status)) => (status, false),
                Ok(Supervision::TimedOut(status)) => (status, true),
                Err(SupervisionError::Wait(source)) => return Err(wait_err(source)),
                Err(SupervisionError::NotReaped) => {
                    return Err(ExecError::NotReaped {
                        program: spec.program.clone(),
                    });
                }
            },
        };
        let elapsed = start.elapsed();
        let status = exit_kind(status, &spec.program)?;
        Ok(CommandOutcome {
            status,
            elapsed,
            timed_out,
        })
    }

    fn run_interactive(
        &self,
        program: &Path,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Result<ExitKind, ExecError> {
        if !program.is_absolute() {
            return Err(ExecError::ProgramNotAbsolute(program.to_path_buf()));
        }
        let status = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|source| ExecError::Spawn {
                program: program.to_path_buf(),
                source,
            })?;
        exit_kind(status, program)
    }
}

fn exit_kind(status: ExitStatus, program: &Path) -> Result<ExitKind, ExecError> {
    match (status.code(), status.signal()) {
        (Some(c), _) => Ok(ExitKind::Code(c)),
        (None, Some(s)) => Ok(ExitKind::Signal(s)),
        (None, None) => Err(ExecError::UnknownStatus(program.to_path_buf())),
    }
}

/// How long [`supervise`] waits for a process to exit after `SIGKILL`.
pub const KILL_GRACE: Duration = Duration::from_secs(5);

/// The operations [`supervise`] needs from a child process ([`std::process::Child`]; tests use
/// scripted fakes to reach every error path deterministically).
pub trait Supervised {
    /// `waitpid(WNOHANG)`: `Ok(None)` while the child runs.
    ///
    /// # Errors
    ///
    /// The `waitpid` error.
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    /// `SIGKILL` (`Ok` if the child has already exited).
    ///
    /// # Errors
    ///
    /// The `kill` error.
    fn kill(&mut self) -> io::Result<()>;
}

impl Supervised for std::process::Child {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        std::process::Child::try_wait(self)
    }
    fn kill(&mut self) -> io::Result<()> {
        std::process::Child::kill(self)
    }
}

/// How a supervised process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Supervision {
    /// It exited (or was signalled) before the limit.
    Exited(ExitStatus),
    /// The limit expired; it was killed and reaped. An exit that races the deadline is reported
    /// here too (fail closed): a timed-out run is never a success.
    TimedOut(ExitStatus),
}

/// Why a supervised process's state is unknown. Both are failures; neither waits without bound.
#[derive(Debug)]
pub enum SupervisionError {
    /// `waitpid` failed. The child was sent `SIGKILL` and, if possible, reaped within the grace
    /// period, but its outcome is not trusted.
    Wait(io::Error),
    /// The child did not exit within the grace period after `SIGKILL`.
    NotReaped,
}

/// Polls `child` until it exits, or until `limit` (from `start`) expires; then sends `SIGKILL`
/// and polls for at most `grace` until it is reaped.
///
/// - Exit before the limit: [`Supervision::Exited`].
/// - Limit expired: `SIGKILL` (a `kill` error is tolerated: the reap decides), then
///   [`Supervision::TimedOut`] once reaped, or [`SupervisionError::NotReaped`] after `grace`.
/// - A `waitpid` error at any point: `SIGKILL` and a bounded reap attempt, then
///   [`SupervisionError::Wait`] whatever the reap gave.
///
/// The total time is bounded by `limit + grace` plus one polling interval (at most 50 ms).
/// Limitation: a child that ignores `SIGKILL` cannot exist, but one in uninterruptible sleep
/// exits only when the kernel lets it; then it stays unreaped until it exits, and this function
/// reports [`SupervisionError::NotReaped`] instead of waiting.
pub fn supervise(
    child: &mut dyn Supervised,
    start: Instant,
    limit: Duration,
    grace: Duration,
) -> Result<Supervision, SupervisionError> {
    let mut pause = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Supervision::Exited(status)),
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = reap(child, grace);
                return Err(SupervisionError::Wait(e));
            }
        }
        if start.elapsed() >= limit {
            let _ = child.kill();
            return reap(child, grace).map(Supervision::TimedOut);
        }
        std::thread::sleep(pause.min(limit.saturating_sub(start.elapsed())));
        pause = pause.saturating_mul(2).min(Duration::from_millis(50));
    }
}

/// Polls for at most `grace` until `child` has exited and been reaped.
fn reap(child: &mut dyn Supervised, grace: Duration) -> Result<ExitStatus, SupervisionError> {
    let start = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(e) => return Err(SupervisionError::Wait(e)),
        }
        if start.elapsed() >= grace {
            return Err(SupervisionError::NotReaped);
        }
        std::thread::sleep(pause);
        pause = pause.saturating_mul(2).min(Duration::from_millis(50));
    }
}

/// A captured output file read with a size bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// The first bytes of the file (at most the bound).
    pub bytes: Vec<u8>,
    /// The file is larger than the bound.
    pub truncated: bool,
}

/// Reads at most `max` bytes from the start of `path` (memory stays bounded however large the
/// file is) and says whether there was more.
///
/// # Errors
///
/// The I/O error of opening or reading the file.
pub fn read_capture(path: &Path, max: usize) -> io::Result<Capture> {
    let file = std::fs::File::open(path)?;
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    let truncated = bytes.len() > max;
    bytes.truncate(max);
    Ok(Capture { bytes, truncated })
}

/// The last `max` bytes of a file, decoded lossily. Used for error reports. Returns an empty
/// string if the file cannot be read. Only the tail is read: memory stays bounded.
#[must_use]
pub fn file_tail(path: &Path, max: usize) -> String {
    let tail = || -> io::Result<Vec<u8>> {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        let max = u64::try_from(max).unwrap_or(u64::MAX);
        file.seek(SeekFrom::Start(len.saturating_sub(max)))?;
        let mut bytes = Vec::new();
        file.take(max).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    tail().map_or_else(
        |_| String::new(),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted child: `try_wait` answers come from `script` in order (the last one repeats);
    /// `kill` calls are counted and may fail.
    struct Scripted {
        script: Vec<io::Result<Option<ExitStatus>>>,
        calls: usize,
        kills: usize,
        kill_fails: bool,
        /// From this `try_wait` call on (if set), the child has exited with this status.
        exits_at: Option<(usize, ExitStatus)>,
        /// The child exits only after a `kill`.
        dies_on_kill: bool,
    }

    fn code(c: i32) -> ExitStatus {
        ExitStatus::from_raw(c << 8)
    }
    fn signal(s: i32) -> ExitStatus {
        ExitStatus::from_raw(s)
    }

    impl Scripted {
        fn new() -> Self {
            Self {
                script: vec![Ok(None)],
                calls: 0,
                kills: 0,
                kill_fails: false,
                exits_at: None,
                dies_on_kill: false,
            }
        }
    }

    impl Supervised for Scripted {
        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            let n = self.calls;
            self.calls += 1;
            if let Some((at, st)) = self.exits_at
                && n >= at
            {
                return Ok(Some(st));
            }
            if self.dies_on_kill && self.kills > 0 {
                return Ok(Some(signal(9)));
            }
            let i = n.min(self.script.len() - 1);
            match &self.script[i] {
                Ok(v) => Ok(*v),
                Err(e) => Err(io::Error::new(e.kind(), "scripted")),
            }
        }
        fn kill(&mut self) -> io::Result<()> {
            self.kills += 1;
            if self.kill_fails {
                Err(io::Error::other("scripted kill failure"))
            } else {
                Ok(())
            }
        }
    }

    const LIMIT: Duration = Duration::from_millis(40);
    const GRACE: Duration = Duration::from_millis(60);

    #[test]
    fn exit_before_the_limit_is_reported_without_kill() {
        let mut c = Scripted::new();
        c.exits_at = Some((2, code(3)));
        let r = supervise(&mut c, Instant::now(), LIMIT, GRACE).unwrap();
        assert_eq!(r, Supervision::Exited(code(3)));
        assert_eq!(c.kills, 0);
    }

    #[test]
    fn limit_expired_child_is_killed_and_reaped() {
        let mut c = Scripted::new();
        c.dies_on_kill = true;
        let start = Instant::now();
        let r = supervise(&mut c, start, LIMIT, GRACE).unwrap();
        assert_eq!(r, Supervision::TimedOut(signal(9)));
        assert_eq!(c.kills, 1);
        assert!(start.elapsed() >= LIMIT);
        assert!(start.elapsed() < LIMIT + GRACE + Duration::from_millis(200));
    }

    #[test]
    fn a_kill_error_is_tolerated_if_the_child_is_reaped() {
        let mut c = Scripted::new();
        c.dies_on_kill = true;
        c.kill_fails = true;
        assert_eq!(
            supervise(&mut c, Instant::now(), LIMIT, GRACE).unwrap(),
            Supervision::TimedOut(signal(9))
        );
    }

    #[test]
    fn a_child_that_does_not_die_is_not_reaped_and_the_wait_is_bounded() {
        let mut c = Scripted::new(); // never exits, even after kill
        let start = Instant::now();
        let r = supervise(&mut c, start, LIMIT, GRACE);
        assert!(matches!(r, Err(SupervisionError::NotReaped)));
        assert_eq!(c.kills, 1);
        assert!(start.elapsed() >= LIMIT + GRACE);
        assert!(start.elapsed() < LIMIT + GRACE + Duration::from_millis(300));
    }

    #[test]
    fn a_waitpid_error_is_never_a_success_and_the_child_is_killed() {
        // Error on the first poll.
        let mut c = Scripted::new();
        c.script = vec![Err(io::Error::other("x"))];
        let r = supervise(&mut c, Instant::now(), LIMIT, GRACE);
        assert!(matches!(r, Err(SupervisionError::Wait(_))));
        assert_eq!(c.kills, 1);
        // Error later, after some polls; the child is reaped during the attempt, still an error.
        let mut c = Scripted::new();
        c.script = vec![
            Ok(None),
            Ok(None),
            Err(io::Error::other("x")),
            Ok(Some(code(0))),
        ];
        let r = supervise(&mut c, Instant::now(), LIMIT, GRACE);
        assert!(matches!(r, Err(SupervisionError::Wait(_))));
        // Error while reaping after the limit (the reap is reached only after the limit).
        let mut errs = Scripted::new();
        errs.script = vec![Err(io::Error::other("reap"))];
        assert!(matches!(
            reap(&mut errs, GRACE),
            Err(SupervisionError::Wait(_))
        ));
    }

    #[test]
    fn an_exit_racing_the_deadline_is_reported_as_timed_out() {
        // The child is running at every poll before the limit and has exited by the time it is
        // killed (so `kill` may fail on the already-exited child): fail closed, timed out, with
        // its real status.
        let mut c = Scripted::new();
        c.dies_on_kill = true;
        c.kill_fails = true;
        let r = supervise(&mut c, Instant::now(), LIMIT, GRACE).unwrap();
        assert_eq!(r, Supervision::TimedOut(signal(9)));
    }

    #[test]
    fn a_zero_limit_still_polls_once() {
        let mut c = Scripted::new();
        c.exits_at = Some((0, code(0)));
        assert_eq!(
            supervise(&mut c, Instant::now(), Duration::ZERO, GRACE).unwrap(),
            Supervision::Exited(code(0))
        );
    }

    #[test]
    fn exit_kind() {
        assert!(ExitKind::Code(0).success());
        assert!(!ExitKind::Code(1).success());
        assert!(!ExitKind::Signal(15).success());
        assert_eq!(ExitKind::Signal(9).to_string(), "signal 9");
        assert_eq!(ExitKind::Code(2).to_string(), "exit code 2");
    }

    #[test]
    fn build_env_is_minimal() {
        let env = build_env();
        assert_eq!(env.len(), 2);
        assert_eq!(env[0], ("PATH".into(), "/usr/sbin:/usr/bin".into()));
        assert_eq!(env[1], ("LANG".into(), "C".into()));
        assert_eq!(BUILD_ENV[0].1, BUILD_PATH_DIRS.join(":"));
    }

    #[test]
    fn dracut_env_is_build_env_plus_tmpdir() {
        let env = dracut_env(Path::new("/srv/ruki/run/staging/tmp"));
        assert_eq!(
            env,
            [
                ("PATH".into(), "/usr/sbin:/usr/bin".into()),
                ("LANG".into(), "C".into()),
                ("TMPDIR".into(), "/srv/ruki/run/staging/tmp".into()),
            ]
        );
    }
}
