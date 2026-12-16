//! dracut capability detection.
//!
//! dracut 108 has no `--no-ukify` and hands UKI assembly to the Python `ukify` whenever it is in
//! `PATH`; dracut 111 has `--no-ukify`. Ruki passes it when available and otherwise refuses to
//! build while `ukify` is reachable through the fixed build `PATH`.

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::build::{BuildError, check_staging_tmp};
use crate::exec::{CommandRunner, CommandSpec, dracut_env, file_tail};

/// The dracut executable.
pub const DRACUT: &str = "/usr/bin/dracut";

/// What the installed dracut supports, from its `--help` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DracutCapabilities {
    /// The `Version:` line, for example `108-8.fc44`.
    pub version: Option<String>,
    /// Whether `--no-ukify` is an option.
    pub has_no_ukify: bool,
}

impl DracutCapabilities {
    /// The upstream major version from [`Self::version`]: the leading ASCII digits, which must be
    /// followed by the end of the string, `-` or `.` (`111-5.fc45` → 111, `108-8.fc44` → 108,
    /// `111` → 111).
    ///
    /// **Fails closed**: `None` for no version, a version that does not start with a digit
    /// (`v111`, `abc`), digits followed by anything else (`111abc`), or a number that does not fit
    /// in `u32`.
    #[must_use]
    pub fn major_version(&self) -> Option<u32> {
        let v = self.version.as_deref()?;
        let digits = v.bytes().take_while(u8::is_ascii_digit).count();
        let (major, rest) = (v.get(..digits)?, v.get(digits..)?);
        if major.is_empty() || !(rest.is_empty() || rest.starts_with(['-', '.'])) {
            return None;
        }
        major.parse().ok()
    }

    /// The logfile expectation for this dracut ([`LogfileExpectation`]). Only major version
    /// exactly [`EMPTY_LOGFILE_DRACUT_MAJOR`] (111) gets
    /// [`LogfileExpectation::EmptyAllowedWithTouchLine`]. Every other version, including 108,
    /// 112+, and an unknown or unparseable version, gets [`LogfileExpectation::NonEmpty`].
    #[must_use]
    pub fn logfile_expectation(&self) -> LogfileExpectation {
        match self.major_version() {
            Some(EMPTY_LOGFILE_DRACUT_MAJOR) => LogfileExpectation::EmptyAllowedWithTouchLine,
            _ => LogfileExpectation::NonEmpty,
        }
    }
}

/// The only dracut major version whose empty `--logfile` can be explained: dracut 111 logs to
/// the journal only when it runs from kernel-install.
///
/// dracut 111 initialises its logger (`dracut.sh` line 1213, `dlog_init` from
/// `dracut-functions.sh`) **before** it creates `--logfile` (the `touch` at line 1304). The file
/// does not exist yet, so `fileloglvl` becomes 0 (`dracut-logger.sh` line 112): dracut writes no
/// file log, and the logfile stays a 0-byte file (Fedora's dracut 111-5). dracut 108 initialises its logger after the
/// `touch` (`dracut-init.sh`, line 1419) and writes the file log.
pub const EMPTY_LOGFILE_DRACUT_MAJOR: u32 = 111;

/// What a successful build may leave in dracut's `--logfile`. Derived from the probed dracut
/// version ([`DracutCapabilities::logfile_expectation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogfileExpectation {
    /// A non-empty regular file (dracut 108, and every version not verified otherwise).
    NonEmpty,
    /// dracut 111: also a 0-byte regular file, but only together with the exact
    /// [`logfile_touch_false_positive`] line on stderr.
    EmptyAllowedWithTouchLine,
}

/// Parses `dracut --help` output.
///
/// An option is recognised only where the help text defines it: as the first word of a line
/// (after indentation). A mention inside prose does not count.
#[must_use]
pub fn parse_help(text: &str) -> DracutCapabilities {
    let mut caps = DracutCapabilities {
        version: None,
        has_no_ukify: false,
    };
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(v) = trimmed.strip_prefix("Version:") {
            let v = v.trim();
            if !v.is_empty() && caps.version.is_none() {
                caps.version = Some(v.to_owned());
            }
        }
        // Option lines look like "  --no-ukify            Disables ukify." or "  -f, --force ...".
        if line.starts_with(' ') && trimmed.starts_with('-') {
            let defines_no_ukify = trimmed
                .split([' ', ',', '\t'])
                .take_while(|w| w.is_empty() || w.starts_with('-'))
                .any(|w| w == "--no-ukify");
            caps.has_no_ukify |= defines_no_ukify;
        }
    }
    caps
}

/// The first executable regular file named `ukify` in `dirs`, if any.
///
/// Only file metadata is examined: nothing is executed.
#[must_use]
pub fn ukify_on_path(dirs: &[&Path]) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join("ukify")).find(|p| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

/// The result of [`probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DracutProbe {
    /// What `dracut --help` reported.
    pub capabilities: DracutCapabilities,
    /// The complete environment `dracut --help` was started with.
    pub env: Vec<(OsString, OsString)>,
}

/// Runs `<dracut> --help` and parses it.
///
/// The output goes to `<scratch>/dracut-help.stdout` and `<scratch>/dracut-help.stderr`. Both
/// must not exist yet; `scratch` must exist. `tmpdir` must be the staging `tmp/` directory: it
/// is checked with [`check_staging_tmp`] and passed as `TMPDIR` ([`dracut_env`]), exactly as for
/// the build.
///
/// # Errors
///
/// [`BuildError::StagingTmpUnsafe`] (dracut is not started); [`BuildError::Exec`] if dracut
/// cannot be run; [`BuildError::ProbeFailed`] if it exits non-zero or prints no `Usage:` line.
pub fn probe(
    runner: &dyn CommandRunner,
    dracut: &Path,
    scratch: &Path,
    tmpdir: &Path,
) -> Result<DracutProbe, BuildError> {
    check_staging_tmp(tmpdir)?;
    let spec = CommandSpec {
        program: dracut.to_path_buf(),
        args: vec!["--help".into()],
        env: dracut_env(tmpdir),
        stdout: scratch.join("dracut-help.stdout"),
        stderr: scratch.join("dracut-help.stderr"),
        timeout: None,
        new_process_group: false,
    };
    let outcome = runner.run(&spec).map_err(BuildError::Exec)?;
    let text = std::fs::read_to_string(&spec.stdout).unwrap_or_default();
    if !outcome.status.success() || !text.lines().any(|l| l.starts_with("Usage:")) {
        return Err(BuildError::ProbeFailed {
            status: outcome.status,
            stderr_tail: file_tail(&spec.stderr, 4096),
        });
    }
    Ok(DracutProbe {
        capabilities: parse_help(&text),
        env: spec.env,
    })
}

/// The state of dracut's `--logfile` after a build. Determined with `symlink_metadata`, so a
/// symbolic link is never followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogfileState {
    /// The path does not exist.
    Missing,
    /// The metadata could not be read (other than "not found").
    Inaccessible,
    /// It exists but is not a regular file (directory, symbolic link, device, …).
    NotRegular,
    /// A regular file of zero bytes.
    Empty,
    /// A non-empty regular file.
    Regular {
        /// Size in bytes.
        len: u64,
    },
}

impl LogfileState {
    /// Examines `path` without following symbolic links.
    #[must_use]
    pub fn of(path: &Path) -> Self {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::Missing,
            Err(_) => Self::Inaccessible,
            Ok(m) if !m.file_type().is_file() => Self::NotRegular,
            Ok(m) if m.len() == 0 => Self::Empty,
            Ok(m) => Self::Regular { len: m.len() },
        }
    }
}

/// The exact stderr line (without its `\n`) that dracut 107/108/111 prints for a logfile it has
/// just created **successfully**.
///
/// The code is an inverted test:
/// - 108 (`dracut.sh` lines 1257–1258):
///   `if touch "$logfile"; then printf "%s\n" "dracut[W]: touch $logfile failed." >&2; fi`;
/// - 111 (lines 1304–1305): `if touch "$logfile"; then dwarn "touch $logfile failed."; fi`.
///   `dwarn` prints `dracut[W]: <message>` to stderr (`dracut-logger.sh`, `_do_dlog`).
///
/// Fedora's 108-8 and 111-5 patches do not touch this code. Both lines were observed
/// byte-identical on Fedora 44 and 45.
#[must_use]
pub fn logfile_touch_false_positive(logfile: &Path) -> Vec<u8> {
    let path = logfile.as_os_str().as_encoded_bytes();
    let mut line = Vec::with_capacity(path.len().saturating_add(32));
    line.extend_from_slice(b"dracut[W]: touch ");
    line.extend_from_slice(path);
    line.extend_from_slice(b" failed.");
    line
}

/// One line of dracut's stderr after classification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StderrLine {
    /// Exactly [`logfile_touch_false_positive`] for this build's `--logfile`, terminated by
    /// `\n`, while the logfile is a non-empty regular file, or, for
    /// [`LogfileExpectation::EmptyAllowedWithTouchLine`] only, a 0-byte regular file. At most one
    /// line per build is classified this way.
    KnownLogfileTouchFalsePositive,
    /// Any other line, kept verbatim (invalid UTF-8 shown as U+FFFD). It must be reported.
    Unexplained(String),
}

/// dracut's stderr, line by line. Nothing is dropped: every line is either the single documented
/// false positive or [`StderrLine::Unexplained`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DracutStderr {
    /// Every line, in order.
    pub lines: Vec<StderrLine>,
    /// The stderr file was larger than the read limit; lines after it were not examined.
    pub truncated: bool,
}

impl DracutStderr {
    /// Whether anything needs attention: an unexplained line, or a truncated read.
    #[must_use]
    pub fn needs_attention(&self) -> bool {
        self.truncated
            || self
                .lines
                .iter()
                .any(|l| matches!(l, StderrLine::Unexplained(_)))
    }

    /// The unexplained lines, in order.
    pub fn unexplained(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().filter_map(|l| match l {
            StderrLine::Unexplained(s) => Some(s.as_str()),
            StderrLine::KnownLogfileTouchFalsePositive => None,
        })
    }
}

/// Classifies dracut's stderr bytes (pure; no file access).
///
/// A line is [`StderrLine::KnownLogfileTouchFalsePositive`] only if **all** of these hold:
/// 1. its bytes equal [`logfile_touch_false_positive`]`(logfile)` exactly, which means the same
///    message and the same run-specific path, with no extra whitespace;
/// 2. it is terminated by `\n`;
/// 3. `logfile_state` is [`LogfileState::Regular`] (exists, regular file, non-empty), or it is
///    [`LogfileState::Empty`] (a 0-byte regular file) and `expectation` is
///    [`LogfileExpectation::EmptyAllowedWithTouchLine`];
/// 4. no earlier line was already classified this way.
///
/// Every other line, including empty lines and a second copy of the known line, is
/// [`StderrLine::Unexplained`].
#[must_use]
pub fn classify_stderr(
    stderr: &[u8],
    truncated: bool,
    logfile: &Path,
    logfile_state: LogfileState,
    expectation: LogfileExpectation,
) -> DracutStderr {
    let known = logfile_touch_false_positive(logfile);
    let logfile_ok = match logfile_state {
        LogfileState::Regular { .. } => true,
        LogfileState::Empty => expectation == LogfileExpectation::EmptyAllowedWithTouchLine,
        LogfileState::Missing | LogfileState::Inaccessible | LogfileState::NotRegular => false,
    };
    let mut known_used = false;
    let lines = stderr
        .split_inclusive(|&b| b == b'\n')
        .map(|piece| {
            let (line, terminated) = match piece.strip_suffix(b"\n") {
                Some(l) => (l, true),
                None => (piece, false),
            };
            if !known_used && terminated && logfile_ok && line == known.as_slice() {
                known_used = true;
                StderrLine::KnownLogfileTouchFalsePositive
            } else {
                StderrLine::Unexplained(String::from_utf8_lossy(line).into_owned())
            }
        })
        .collect();
    DracutStderr { lines, truncated }
}

/// The single verdict on dracut's `--logfile`, shared by the exit status and both reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogfileVerdict {
    /// A non-empty regular file.
    Written,
    /// A 0-byte regular file from dracut 111, explained by the exact touch line on stderr
    /// ([`EMPTY_LOGFILE_DRACUT_MAJOR`]). dracut's full log is **not** in the file. It may only be
    /// in the system journal, depending on dracut's syslog level.
    EmptyKnownDracut111,
    /// Anything else: missing, inaccessible, not a regular file (including a symbolic link), or
    /// empty without the dracut 111 conditions. Needs attention.
    Unexplained,
}

impl LogfileVerdict {
    /// Whether the logfile state is explained (it does not need attention).
    #[must_use]
    pub fn is_explained(self) -> bool {
        matches!(self, Self::Written | Self::EmptyKnownDracut111)
    }
}

/// Decides [`LogfileVerdict`] (pure). `state` must come from [`LogfileState::of`] after dracut
/// exited, a check that never follows symbolic links. `stderr` must come from
/// [`classify_stderr`] with the same `expectation`.
///
/// An empty logfile is explained **only** if `expectation` is
/// [`LogfileExpectation::EmptyAllowedWithTouchLine`] **and** `stderr` contains the classified
/// [`StderrLine::KnownLogfileTouchFalsePositive`]. An empty logfile alone never is. Other stderr
/// lines are judged separately ([`DracutStderr::needs_attention`]).
#[must_use]
pub fn assess_logfile(
    state: LogfileState,
    expectation: LogfileExpectation,
    stderr: &DracutStderr,
) -> LogfileVerdict {
    let touch_line_known = stderr
        .lines
        .iter()
        .any(|l| matches!(l, StderrLine::KnownLogfileTouchFalsePositive));
    match state {
        LogfileState::Regular { .. } => LogfileVerdict::Written,
        LogfileState::Empty
            if expectation == LogfileExpectation::EmptyAllowedWithTouchLine && touch_line_known =>
        {
            LogfileVerdict::EmptyKnownDracut111
        }
        LogfileState::Empty
        | LogfileState::Missing
        | LogfileState::Inaccessible
        | LogfileState::NotRegular => LogfileVerdict::Unexplained,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic excerpts in the layout of the real help text (the real text is GPL and not
    // copied here).
    const HELP_108: &str = concat!(
        "Usage: /usr/bin/dracut [OPTION]... [<initramfs> [<kernel-version>]]\n",
        "\n",
        "Version: 108-8.fc44\n",
        "\n",
        "  --kver [VERSION]      Set kernel version to [VERSION].\n",
        "  -f, --force           Overwrite existing initramfs file.\n",
        "  --uefi                Create an UEFI executable with the kernel cmdline and\n",
        "                         kernel combined.\n",
        "  --no-uefi             Disables UEFI mode.\n",
    );
    const HELP_111: &str = concat!(
        "Usage: /usr/bin/dracut [OPTION]... [<initramfs> [<kernel-version>]]\n",
        "\n",
        "Version: 111-5.fc45\n",
        "\n",
        "  --uefi                Create an UEFI executable with the kernel cmdline and\n",
        "  --ukify               Enables ukify.\n",
        "  --no-uefi             Disables UEFI mode.\n",
        "  --no-ukify            Disables ukify.\n",
    );

    #[test]
    fn help_fixtures_have_real_indentation() {
        // Guards against string-continuation pitfalls that strip leading spaces.
        assert!(HELP_108.lines().any(|l| l.starts_with("  --uefi")));
        assert!(HELP_111.lines().any(|l| l.starts_with("  --no-ukify")));
    }

    #[test]
    fn dracut_108_has_no_no_ukify() {
        let c = parse_help(HELP_108);
        assert_eq!(c.version.as_deref(), Some("108-8.fc44"));
        assert!(!c.has_no_ukify);
    }

    #[test]
    fn dracut_111_has_no_ukify() {
        let c = parse_help(HELP_111);
        assert_eq!(c.version.as_deref(), Some("111-5.fc45"));
        assert!(c.has_no_ukify);
    }

    #[test]
    fn prose_mentions_and_lookalikes_do_not_count() {
        let text = "Version: x\n  --uefi   Hint: pass --no-ukify to disable ukify.\n\
                    --no-ukify-at-column-zero\n  --no-ukifyx   other\nsee --no-ukify\n";
        assert!(!parse_help(text).has_no_ukify);
        assert!(parse_help("  -x, --no-ukify   Disables ukify.\n").has_no_ukify);
    }

    // ----- stderr classification (the dracut 107/108 logfile `touch` false positive) -----

    const LOG: &str = "/var/tmp/ruki-build/RUN/dracut-file.log";
    const OK: LogfileState = LogfileState::Regular { len: 3288 };
    const NE: LogfileExpectation = LogfileExpectation::NonEmpty;
    const E111: LogfileExpectation = LogfileExpectation::EmptyAllowedWithTouchLine;

    fn known_line() -> Vec<u8> {
        let mut l = format!("dracut[W]: touch {LOG} failed.").into_bytes();
        l.push(b'\n');
        l
    }

    #[test]
    fn exact_message_with_a_valid_logfile_is_the_known_false_positive() {
        assert_eq!(
            logfile_touch_false_positive(Path::new(LOG)),
            format!("dracut[W]: touch {LOG} failed.").into_bytes()
        );
        let r = classify_stderr(&known_line(), false, Path::new(LOG), OK, NE);
        assert_eq!(r.lines, [StderrLine::KnownLogfileTouchFalsePositive]);
        assert!(!r.needs_attention());
        assert_eq!(r.unexplained().count(), 0);
    }

    #[test]
    fn any_other_text_or_path_stays_unexplained() {
        let variants: [(&str, String); 12] = [
            (
                "other path",
                "dracut[W]: touch /tmp/other.log failed.\n".into(),
            ),
            ("path prefix", format!("dracut[W]: touch {LOG}x failed.\n")),
            (
                "parent path",
                "dracut[W]: touch /var/tmp/ruki-build/RUN failed.\n".into(),
            ),
            (
                "trailing space",
                format!("dracut[W]: touch {LOG} failed. \n"),
            ),
            (
                "leading space",
                format!(" dracut[W]: touch {LOG} failed.\n"),
            ),
            ("CR", format!("dracut[W]: touch {LOG} failed.\r\n")),
            ("no period", format!("dracut[W]: touch {LOG} failed\n")),
            ("other level", format!("dracut[E]: touch {LOG} failed.\n")),
            (
                "dracut 111 style prefix",
                format!("dracut[W]: dracut: touch {LOG} failed.\n"),
            ),
            ("other verb", format!("dracut[W]: mkdir {LOG} failed.\n")),
            ("not terminated", format!("dracut[W]: touch {LOG} failed.")),
            (
                "doubled space",
                format!("dracut[W]:  touch {LOG} failed.\n"),
            ),
        ];
        for (why, text) in variants {
            let r = classify_stderr(text.as_bytes(), false, Path::new(LOG), OK, NE);
            assert_eq!(r.lines.len(), 1, "{why}");
            assert!(matches!(r.lines[0], StderrLine::Unexplained(_)), "{why}");
            assert!(r.needs_attention(), "{why}");
        }
    }

    #[test]
    fn the_exact_message_is_unexplained_unless_the_logfile_is_a_non_empty_regular_file() {
        for state in [
            LogfileState::Missing,
            LogfileState::Inaccessible,
            LogfileState::NotRegular,
            LogfileState::Empty,
        ] {
            let r = classify_stderr(&known_line(), false, Path::new(LOG), state, NE);
            assert!(
                matches!(r.lines[..], [StderrLine::Unexplained(_)]),
                "{state:?}"
            );
            assert!(r.needs_attention());
        }
    }

    #[test]
    fn only_one_occurrence_is_classified_and_other_lines_stay_visible() {
        let mut text = b"dracut: something else\n".to_vec();
        text.extend(known_line());
        text.extend(known_line());
        text.extend(b"\n");
        text.extend(b"bad \xff byte\n");
        let r = classify_stderr(&text, false, Path::new(LOG), OK, NE);
        assert_eq!(
            r.lines,
            [
                StderrLine::Unexplained("dracut: something else".into()),
                StderrLine::KnownLogfileTouchFalsePositive,
                StderrLine::Unexplained(format!("dracut[W]: touch {LOG} failed.")),
                StderrLine::Unexplained(String::new()),
                StderrLine::Unexplained("bad \u{fffd} byte".into()),
            ]
        );
        assert_eq!(r.unexplained().count(), 4);
    }

    #[test]
    fn empty_and_truncated_stderr() {
        let r = classify_stderr(b"", false, Path::new(LOG), OK, NE);
        assert!(r.lines.is_empty());
        assert!(!r.needs_attention());
        let r = classify_stderr(&known_line(), true, Path::new(LOG), OK, NE);
        assert!(
            r.needs_attention(),
            "a truncated read always needs attention"
        );
    }

    // ----- dracut 111 empty-logfile rule (cases T1–T18) -----

    fn caps(version: Option<&str>) -> DracutCapabilities {
        DracutCapabilities {
            version: version.map(str::to_owned),
            has_no_ukify: false,
        }
    }

    #[test]
    fn major_version_parsing_fails_closed() {
        // T18
        let cases: [(Option<&str>, Option<u32>); 12] = [
            (Some("111-5.fc45"), Some(111)),
            (Some("108-8.fc44"), Some(108)),
            (Some("111"), Some(111)),
            (Some("111.1"), Some(111)),
            (Some("112-1.fc46"), Some(112)),
            (Some("v111"), None),
            (Some("abc"), None),
            (Some("111abc"), None),
            (Some("-111"), None),
            (Some(""), None),
            (Some("99999999999-1"), None),
            (None, None),
        ];
        for (v, want) in cases {
            assert_eq!(caps(v).major_version(), want, "{v:?}");
        }
    }

    #[test]
    fn only_major_111_allows_an_empty_logfile() {
        for (v, want) in [
            (Some("111-5.fc45"), E111),
            (Some("111"), E111),
            (Some("108-8.fc44"), NE),
            (Some("107-1"), NE),
            (Some("112-1.fc46"), NE),
            (Some("1111-1"), NE),
            (Some("v111"), NE),
            (Some("garbage"), NE),
            (None, NE),
        ] {
            assert_eq!(caps(v).logfile_expectation(), want, "{v:?}");
        }
        // has_no_ukify is not a proxy for the version.
        let mut c = caps(Some("108-8.fc44"));
        c.has_no_ukify = true;
        assert_eq!(c.logfile_expectation(), NE);
        let mut c = caps(None);
        c.has_no_ukify = true;
        assert_eq!(c.logfile_expectation(), NE);
    }

    #[test]
    fn empty_logfile_without_the_exact_line_is_unexplained() {
        for text in [
            &b""[..],
            b"dracut[W]: something unrelated\n",
            b"dracut[I]: info\n",
        ] {
            let r = classify_stderr(text, false, Path::new(LOG), LogfileState::Empty, E111);
            let v = assess_logfile(LogfileState::Empty, E111, &r);
            assert_eq!(v, LogfileVerdict::Unexplained, "{text:?}");
            assert!(!v.is_explained());
        }
    }

    #[test]
    fn missing_inaccessible_or_non_regular_logfile_is_unexplained() {
        for state in [
            LogfileState::Missing,
            LogfileState::Inaccessible,
            LogfileState::NotRegular,
        ] {
            for exp in [NE, E111] {
                let r = classify_stderr(&known_line(), false, Path::new(LOG), state, exp);
                assert!(
                    matches!(r.lines[..], [StderrLine::Unexplained(_)]),
                    "{state:?} {exp:?}"
                );
                assert_eq!(assess_logfile(state, exp, &r), LogfileVerdict::Unexplained);
            }
        }
    }

    #[test]
    fn dracut_111_extra_duplicate_variant_or_truncated_stderr_needs_attention() {
        let empty = LogfileState::Empty;
        // T9: the exact line plus any other line.
        for extra in [
            &b"dracut[W]: other warning\n"[..],
            b"dracut[E]: error\n",
            b"\n",
        ] {
            let mut text = known_line();
            text.extend_from_slice(extra);
            let r = classify_stderr(&text, false, Path::new(LOG), empty, E111);
            assert!(r.needs_attention(), "{extra:?}");
            assert_eq!(r.unexplained().count(), 1);
        }
        // T10: the exact line twice: the second copy is unexplained.
        let mut text = known_line();
        text.extend(known_line());
        let r = classify_stderr(&text, false, Path::new(LOG), empty, E111);
        assert_eq!(r.lines[0], StderrLine::KnownLogfileTouchFalsePositive);
        assert!(matches!(r.lines[1], StderrLine::Unexplained(_)));
        assert!(r.needs_attention());
        // T11: different text or no terminating newline.
        for text in [
            format!("dracut[W]: touch {LOG} failed."),
            format!("dracut[E]: touch {LOG} failed.\n"),
            format!("dracut[W]: touch {LOG}x failed.\n"),
            format!("dracut[W]: touch {LOG} failed\n"),
        ] {
            let r = classify_stderr(text.as_bytes(), false, Path::new(LOG), empty, E111);
            assert!(r.needs_attention(), "{text:?}");
            assert_eq!(
                assess_logfile(empty, E111, &r),
                LogfileVerdict::Unexplained,
                "{text:?}"
            );
        }
        // T12: a truncated read always needs attention.
        let r = classify_stderr(&known_line(), true, Path::new(LOG), empty, E111);
        assert!(r.needs_attention());
    }

    #[test]
    fn missing_version() {
        assert_eq!(parse_help("Usage: dracut\n").version, None);
        assert_eq!(parse_help("Version:   \n").version, None);
    }
}
