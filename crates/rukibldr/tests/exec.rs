//! `SystemRunner` with real processes (base utilities only): exit status, environment, stdin,
//! captures, time limit, process group and interactive children.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rukibldr::exec::{
    CommandRunner, CommandSpec, ExecError, ExitKind, SystemRunner, build_env, dracut_env,
    file_tail, read_capture,
};

fn spec(dir: &Path, args: &[&str], timeout: Option<Duration>) -> CommandSpec {
    CommandSpec {
        program: "/bin/sh".into(),
        args: args.iter().map(OsString::from).collect(),
        env: build_env(),
        stdout: dir.join("out"),
        stderr: dir.join("err"),
        timeout,
        new_process_group: false,
    }
}

#[test]
fn a_child_over_the_limit_is_killed_and_reaped() {
    let d = tempfile::tempdir().unwrap();
    let pidfile = d.path().join("pid");
    let script = format!("echo $$ > {}; exec sleep 30", pidfile.display());
    let s = spec(d.path(), &["-c", &script], Some(Duration::from_millis(300)));
    let o = SystemRunner.run(&s).unwrap();
    assert!(o.timed_out);
    assert_eq!(o.status, ExitKind::Signal(9));
    assert!(o.elapsed >= Duration::from_millis(300));
    assert!(o.elapsed < Duration::from_secs(10), "{:?}", o.elapsed);
    // Reaped: a zombie would still have a /proc entry while its parent (this process) lives.
    let pid = fs::read_to_string(&pidfile).unwrap().trim().to_owned();
    assert!(
        !Path::new("/proc").join(&pid).exists(),
        "process {pid} still exists"
    );
}

#[test]
fn a_child_within_the_limit_is_unaffected() {
    let d = tempfile::tempdir().unwrap();
    let s = spec(
        d.path(),
        &["-c", "echo hi; exit 3"],
        Some(Duration::from_secs(30)),
    );
    let o = SystemRunner.run(&s).unwrap();
    assert!(!o.timed_out);
    assert_eq!(o.status, ExitKind::Code(3));
    assert_eq!(fs::read_to_string(&s.stdout).unwrap(), "hi\n");
    // A signal that is not the timeout's is reported as such.
    let d2 = tempfile::tempdir().unwrap();
    let s = spec(
        d2.path(),
        &["-c", "kill -TERM $$"],
        Some(Duration::from_secs(30)),
    );
    let o = SystemRunner.run(&s).unwrap();
    assert!(!o.timed_out);
    assert_eq!(o.status, ExitKind::Signal(15));
}

#[test]
fn stdin_is_eof_and_the_environment_is_exact_with_a_limit_too() {
    let d = tempfile::tempdir().unwrap();
    let s = spec(
        d.path(),
        &[
            "-c",
            "read x; echo \"read=$?\"; /usr/bin/env | /usr/bin/sort",
        ],
        Some(Duration::from_secs(30)),
    );
    let o = SystemRunner.run(&s).unwrap();
    assert!(o.status.success() && !o.timed_out);
    let out = fs::read_to_string(&s.stdout).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[0], "read=1",
        "stdin must be /dev/null (immediate EOF)"
    );
    // sh itself may export PWD/SHLVL/_; the variables Ruki passed are exactly PATH and LANG.
    assert!(lines.contains(&"LANG=C") && lines.contains(&"PATH=/usr/sbin:/usr/bin"));
    for l in &lines[1..] {
        let name = l.split('=').next().unwrap();
        assert!(
            ["LANG", "PATH", "PWD", "SHLVL", "_"].contains(&name),
            "unexpected variable {l}"
        );
    }
}

#[test]
fn captures_are_read_with_a_bound() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("big");
    fs::write(&p, vec![b'a'; 100_000]).unwrap();
    let c = read_capture(&p, 1024).unwrap();
    assert_eq!(c.bytes.len(), 1024);
    assert!(c.truncated);
    let small = d.path().join("small");
    fs::write(&small, b"exact\n").unwrap();
    let c = read_capture(&small, 6).unwrap();
    assert_eq!(c.bytes, b"exact\n");
    assert!(!c.truncated);
    assert!(read_capture(&d.path().join("missing"), 10).is_err());
    // file_tail reads only the tail.
    let mut v = vec![b'a'; 10_000];
    v.extend_from_slice(b"END");
    fs::write(&p, v).unwrap();
    assert_eq!(file_tail(&p, 3), "END");
    assert_eq!(file_tail(&small, 100), "exact\n");
    assert_eq!(file_tail(&d.path().join("missing"), 10), "");
}

/// The process group of the process whose `/proc/<pid>/stat` text is `stat` (field 5, after the
/// parenthesised command name).
fn pgrp(stat: &str) -> i64 {
    let after = &stat[stat.rfind(')').unwrap() + 2..];
    after.split_whitespace().nth(2).unwrap().parse().unwrap()
}

#[test]
fn new_process_group_puts_the_child_outside_the_callers_group() {
    let ours = pgrp(&fs::read_to_string("/proc/self/stat").unwrap());
    for (new_group, expect_own_group) in [(true, true), (false, false)] {
        let d = tempfile::tempdir().unwrap();
        let mut s = spec(
            d.path(),
            &["-c", "echo $$; cat /proc/$$/stat"],
            Some(Duration::from_secs(30)),
        );
        s.new_process_group = new_group;
        let o = SystemRunner.run(&s).unwrap();
        assert!(o.status.success());
        let out = fs::read_to_string(&s.stdout).unwrap();
        let (pid, stat) = out.split_once('\n').unwrap();
        let child_group = pgrp(stat);
        if expect_own_group {
            assert_eq!(
                child_group,
                pid.trim().parse::<i64>().unwrap(),
                "group leader"
            );
            assert_ne!(child_group, ours);
        } else {
            assert_eq!(child_group, ours, "no new process group unless asked");
        }
    }
}

/// A child that tries to read a passphrase from the terminal never gets input. Without a
/// controlling terminal (CI, systemd) opening `/dev/tty` fails; with one (a developer's shell),
/// the read from a background process group stops the child (`SIGTTIN`) or fails (`EIO`), and
/// the time limit then kills and reaps it. Either way: no input, bounded time, no success.
#[test]
fn an_interactive_child_cannot_read_from_the_terminal() {
    let d = tempfile::tempdir().unwrap();
    let mut s = spec(
        d.path(),
        &[
            "-c",
            "if read -r secret < /dev/tty; then echo GOT-INPUT; else echo NO-TERMINAL-INPUT; fi",
        ],
        Some(Duration::from_secs(2)),
    );
    s.new_process_group = true;
    let start = std::time::Instant::now();
    let o = SystemRunner.run(&s).unwrap();
    assert!(start.elapsed() < Duration::from_secs(2) + rukibldr::exec::KILL_GRACE);
    let out = fs::read_to_string(&s.stdout).unwrap();
    assert!(
        !out.contains("GOT-INPUT"),
        "the child read from the terminal"
    );
    assert!(
        o.timed_out || out.contains("NO-TERMINAL-INPUT"),
        "neither refused nor stopped: {o:?} {out:?}"
    );
}

/// The same with a real controlling terminal: re-runs
/// [`an_interactive_child_cannot_read_from_the_terminal`] inside a pseudo-terminal created by
/// util-linux `script` (Fedora package `util-linux-script`). There the child's `/dev/tty` open
/// succeeds, so the background-group read must stop it and the time limit must kill it.
#[test]
fn an_interactive_child_cannot_read_from_a_real_terminal() {
    let script = Path::new("/usr/bin/script");
    assert!(
        script.exists(),
        "/usr/bin/script (Fedora package util-linux-script) is required to create a pseudo-terminal"
    );
    let me = std::env::current_exe().unwrap();
    let inner = format!(
        "{} --exact an_interactive_child_cannot_read_from_the_terminal --nocapture --test-threads=1",
        me.display()
    );
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("typescript");
    let o = std::process::Command::new(script)
        .args(["-q", "-e", "-c", &inner])
        .arg(&log)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "inner test failed under a pty:\n{text}");
    assert!(text.contains("1 passed"), "{text}");
}
// ---------------------------------------------------------------------------------------------
// SystemRunner (real processes; base utilities only)
// ---------------------------------------------------------------------------------------------

fn program_spec(dir: &Path, program: &str, args: &[&str]) -> CommandSpec {
    CommandSpec {
        program: program.into(),
        args: args.iter().map(OsString::from).collect(),
        env: build_env(),
        stdout: dir.join("out"),
        stderr: dir.join("err"),
        timeout: None,
        new_process_group: false,
    }
}

#[test]
fn system_runner_reports_exit_codes_and_signals() {
    let d = tempfile::tempdir().unwrap();
    let run = |name: &str, program: &str, args: &[&str]| {
        let sub = d.path().join(name);
        fs::create_dir(&sub).unwrap();
        SystemRunner
            .run(&program_spec(&sub, program, args))
            .unwrap()
            .status
    };
    assert_eq!(run("t", "/bin/true", &[]), ExitKind::Code(0));
    assert_eq!(run("f", "/bin/false", &[]), ExitKind::Code(1));
    assert_eq!(run("s", "/bin/sh", &["-c", "exit 7"]), ExitKind::Code(7));
    assert_eq!(
        run("k", "/bin/sh", &["-c", "kill -TERM $$"]),
        ExitKind::Signal(15)
    );
}

#[test]
fn system_runner_clears_the_environment() {
    let d = tempfile::tempdir().unwrap();
    // The child sees exactly the spec's environment. (That nothing of the *parent's* environment
    // leaks is shown by `parent_tmp_variables_do_not_reach_the_child`.)
    let s = program_spec(d.path(), "/usr/bin/env", &[]);
    SystemRunner.run(&s).unwrap();
    let mut lines: Vec<String> = fs::read_to_string(&s.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    assert_eq!(lines, ["LANG=C", "PATH=/usr/sbin:/usr/bin"]);
}

/// `/usr/bin/env` started by `SystemRunner` with [`dracut_env`]: the sorted lines of its output.
fn child_env_lines(dir: &Path, tmp: &Path) -> Vec<String> {
    let s = CommandSpec {
        env: dracut_env(tmp),
        ..program_spec(dir, "/usr/bin/env", &[])
    };
    assert!(SystemRunner.run(&s).unwrap().status.success());
    let mut lines: Vec<String> = fs::read_to_string(&s.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}

#[test]
fn system_runner_passes_tmpdir_to_a_real_child() {
    let d = tempfile::tempdir().unwrap();
    let tmp = staging_tmp(d.path());
    assert_eq!(
        child_env_lines(d.path(), &tmp),
        [
            "LANG=C".to_owned(),
            "PATH=/usr/sbin:/usr/bin".to_owned(),
            format!("TMPDIR={}", tmp.display()),
        ]
    );
}

/// Set by `parent_tmp_variables_do_not_reach_the_child` for its re-executed copy of this test
/// binary: the directory to work in.
const CHILD_ENV_HELPER_DIR: &str = "RUKI_TEST_CHILD_ENV_HELPER_DIR";

/// Does nothing unless [`CHILD_ENV_HELPER_DIR`] is set (it is only in the re-executed copy).
/// Then it checks that this process really has the parent `TMPDIR`/`TMP`/`TEMP`, starts
/// `/usr/bin/env` through `SystemRunner` and writes the child's environment to `result`.
#[test]
fn child_env_helper() {
    let Some(dir) = std::env::var_os(CHILD_ENV_HELPER_DIR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    for var in ["TMPDIR", "TMP", "TEMP"] {
        assert_eq!(
            std::env::var(var).unwrap(),
            "/tmp",
            "{var} set in the parent"
        );
    }
    let tmp = staging_tmp(&dir);
    let lines = child_env_lines(&dir, &tmp);
    fs::write(dir.join("result"), lines.join("\n")).unwrap();
}

#[test]
fn parent_tmp_variables_do_not_reach_the_child() {
    // The test process's own environment cannot be changed safely (`set_var` is `unsafe`, and
    // the workspace forbids unsafe code), so this re-executes the test binary with
    // TMPDIR=TMP=TEMP=/tmp and runs `child_env_helper` in it.
    let d = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_env_helper", "--test-threads=1", "--quiet"])
        .env("TMPDIR", "/tmp")
        .env("TMP", "/tmp")
        .env("TEMP", "/tmp")
        .env(CHILD_ENV_HELPER_DIR, d.path())
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "helper failed: {status}");
    let result = fs::read_to_string(d.path().join("result")).unwrap();
    let tmp = d.path().join("tmp");
    assert_eq!(
        result,
        format!("LANG=C\nPATH=/usr/sbin:/usr/bin\nTMPDIR={}", tmp.display()),
        "only the staging TMPDIR; no TMP, no TEMP, no /tmp"
    );
}

#[test]
fn system_runner_stdin_is_dev_null_and_output_goes_to_files() {
    let d = tempfile::tempdir().unwrap();
    let s = program_spec(d.path(), "/bin/sh", &["-c", "cat; echo out; echo err >&2"]);
    let o = SystemRunner.run(&s).unwrap();
    assert!(o.status.success());
    assert_eq!(
        fs::read_to_string(&s.stdout).unwrap(),
        "out\n",
        "cat read nothing from stdin"
    );
    assert_eq!(fs::read_to_string(&s.stderr).unwrap(), "err\n");
    for f in [&s.stdout, &s.stderr] {
        assert_eq!(fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(o.elapsed < Duration::from_secs(30));
}

#[test]
fn system_runner_refusals() {
    let d = tempfile::tempdir().unwrap();
    assert!(matches!(
        SystemRunner.run(&program_spec(d.path(), "true", &[])),
        Err(ExecError::ProgramNotAbsolute(_))
    ));
    // Output files are never overwritten.
    fs::write(d.path().join("out"), "keep").unwrap();
    assert!(matches!(
        SystemRunner.run(&program_spec(d.path(), "/bin/true", &[])),
        Err(ExecError::OutputFile { .. })
    ));
    assert_eq!(fs::read_to_string(d.path().join("out")).unwrap(), "keep");
    let e = tempfile::tempdir().unwrap();
    assert!(matches!(
        SystemRunner.run(&program_spec(
            e.path(),
            "/nonexistent/ruki-test-program",
            &[]
        )),
        Err(ExecError::Spawn { .. })
    ));
}

/// Creates `<dir>/tmp` with mode 0700, as a staging directory's `tmp/`.
fn staging_tmp(dir: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let tmp = dir.join("tmp");
    fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    tmp
}
