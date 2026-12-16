//! Command-line parsing (clap builder API).
//!
//! Parsing is pure: it never touches the system. In particular, a malformed entry identifier is
//! rejected here, before any EFI variable is read.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Arg, ArgAction, Command as Cli, error::ErrorKind, value_parser};
use rukibldr::{BuildId, KernelRelease};
use rukibootmgr::loadopt::BootIndex;

use crate::output;
use crate::tpm::TpmVerb;
use crate::{BootArgs, Command};

/// The outcome of parsing.
pub(crate) enum Parsed {
    /// A command to execute.
    Command(Box<Command>),
    /// `--help` / `--version` text, printed to stdout with exit status 0.
    Info(String),
    /// A usage error, printed to stderr with exit status 2.
    Usage(String),
}

const UPDATE_HELP: &str = "\
Kernel updates run this automatically. The next boot tries the new UKI once. It becomes the default
after it has run for about 3 minutes without problems. If the trial fails, the firmware boots the
previous default.";

const DISABLE_HELP: &str = "\
The firmware boots Fedora's own entry again, and kernel updates no longer build UKIs. The installed
UKIs are kept unless --purge is given.";

const KEY_INIT_HELP: &str = "\
Creates the key and its certificate in /etc/ruki/keys, and /etc/ruki/ruki.conf. Existing files are
never replaced. Enroll the certificate with mokutil afterwards.";

const KEY_ROTATE_HELP: &str = "\
Run it once to create the new key, enroll its certificate, reboot, then run it again to start using
the key. The old key is kept.";

const TPM_HELP: &str = "\
Set tpm.unlock and tpm.root_luks_uuid in /etc/ruki/ruki.conf first. Enrollment works only in a Ruki
boot that is already the default. The passphrase always remains valid.";

const TPM_RESEAL_HELP: &str = "\
Needed after `ruki key rotate`, a change of the firmware's Secure Boot keys, a cleared or replaced
TPM, or to add or remove the PIN. Kernel updates never need it.";

const STAGE_HELP: &str = "\
The trial is postponed if another program has already set the next boot or a firmware update is
pending.";

const CONFIRM_HELP: &str = "\
The trial must be running in this boot, Secure Boot must be on, the root volume must be mounted as
configured, and the system must have started without failed units at least 2 minutes ago.";

const UKI_INSPECT_HELP: &str = "\
Signatures are reported as present or absent. They are not verified.";

fn esp_arg() -> Arg {
    Arg::new("esp")
        .long("esp")
        .value_name("MOUNT")
        .help("Mount point of the ESP, if there are several")
        .value_parser(value_parser!(PathBuf))
}

/// Parses a boot entry identifier: exactly four hexadecimal digits (`0003`, `000a`), optionally
/// prefixed with `Boot` (`Boot0003`).
///
/// # Errors
///
/// Returns a message suitable for a usage error if `s` is not of that form.
pub fn parse_boot_index(s: &str) -> Result<BootIndex, String> {
    let hex = s
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("boot"))
        .and_then(|_| s.get(4..))
        .unwrap_or(s);
    if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid boot entry {s:?}: expected four hexadecimal digits, such as 0003 or Boot0003"
        ));
    }
    u16::from_str_radix(hex, 16)
        .map(BootIndex)
        .map_err(|e| format!("invalid boot entry {s:?}: {e}"))
}

fn pin_arg() -> Arg {
    Arg::new("pin")
        .long("pin")
        .help("Ask for a PIN at every boot")
        .action(ArgAction::SetTrue)
}

/// A build id or its first digits, as `ruki state` shows them.
fn parse_build(s: &str) -> Result<String, String> {
    let digits = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if digits && (crate::boot::MIN_BUILD_PREFIX..=32).contains(&s.len()) {
        Ok(s.to_owned())
    } else {
        Err("expected a build id, or at least its first 8 digits".to_owned())
    }
}

fn json_arg() -> Arg {
    Arg::new("json")
        .long("json")
        .help("Print JSON")
        .display_order(100)
        .action(ArgAction::SetTrue)
        .global(true)
}

fn kver_arg(help: &'static str) -> Arg {
    Arg::new("kver")
        .long("kver")
        .value_name("KERNEL")
        .help(help)
        .value_parser(|s: &str| s.parse::<KernelRelease>().map_err(|e| e.to_string()))
}

/// A command of `ruki boot` that takes a build.
fn build_command(name: &'static str, about: &'static str) -> Cli {
    Cli::new(name).about(about).arg(
        Arg::new("build")
            .value_name("BUILD")
            .required(true)
            .help("Build id shown by `ruki state`")
            .value_parser(parse_build),
    )
}

/// A command group: without a subcommand it prints its help.
fn group(name: &'static str, about: &'static str) -> Cli {
    Cli::new(name)
        .about(about)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .disable_help_subcommand(true)
}

fn command() -> Cli {
    group(
        "ruki",
        "Build, sign and boot Unified Kernel Images on Fedora",
    )
    .version(env!("CARGO_PKG_VERSION"))
    .arg(json_arg())
    .subcommand(Cli::new("status").about("Show whether Ruki is working"))
    .subcommand(
        Cli::new("update")
            .about("Build and install a UKI for the newest kernel")
            .after_help(UPDATE_HELP)
            .arg(kver_arg("Build for this kernel instead of the newest one"))
            .arg(
                Arg::new("no_boot")
                    .long("no-boot")
                    .action(ArgAction::SetTrue)
                    .help("Install the UKI without scheduling a trial boot"),
            )
            .arg(esp_arg()),
    )
    .subcommand(
        group("key", "Manage the signing key")
            .subcommand(
                Cli::new("init")
                    .about("Create the signing key and the configuration")
                    .after_help(KEY_INIT_HELP),
            )
            .subcommand(Cli::new("status").about("Show the signing key and its enrollment"))
            .subcommand(
                Cli::new("rotate")
                    .about("Replace the signing key")
                    .after_help(KEY_ROTATE_HELP),
            ),
    )
    .subcommand(
        group("tpm", "Manage TPM2 unlocking of the root volume")
            .after_help(TPM_HELP)
            .subcommand(Cli::new("status").about("Show whether TPM2 unlocking works"))
            .subcommand(
                Cli::new("enroll")
                    .about("Enroll the TPM2")
                    .after_help(TPM_HELP)
                    .arg(pin_arg()),
            )
            .subcommand(
                Cli::new("reseal")
                    .about("Replace the TPM2 enrollment")
                    .after_help(TPM_RESEAL_HELP)
                    .arg(pin_arg()),
            )
            .subcommand(
                Cli::new("remove").about("Remove the TPM2 enrollment and keep the passphrase"),
            )
            .subcommand(Cli::new("recovery-key").about("Add a recovery key"))
            .subcommand(Cli::new("test-recovery").about("Test the recovery key")),
    )
    .subcommand(
        group("boot", "Manage boot entries and trial boots")
            .subcommand(Cli::new("list").about("List the boot entries"))
            .subcommand(
                Cli::new("inspect")
                    .about("Show one boot entry in detail")
                    .arg(
                        Arg::new("entry")
                            .value_name("ENTRY")
                            .help("Boot entry, such as 0003 or Boot0003")
                            .required(true)
                            .value_parser(parse_boot_index),
                    ),
            )
            .subcommand(
                build_command("register", "Create the boot entry of a build").arg(esp_arg()),
            )
            .subcommand(
                build_command("stage", "Try a build once at the next boot")
                    .after_help(STAGE_HELP)
                    .arg(esp_arg()),
            )
            .subcommand(build_command("unstage", "Cancel the trial boot of a build"))
            .subcommand(
                Cli::new("health")
                    .about("Check whether the running trial boot is healthy")
                    .arg(esp_arg()),
            )
            .subcommand(
                Cli::new("confirm")
                    .about("Make the running trial the default if it is healthy")
                    .after_help(CONFIRM_HELP)
                    .arg(
                        Arg::new("wait")
                            .long("wait")
                            .action(ArgAction::SetTrue)
                            .help("Wait 3 minutes, then retry every 2 minutes, up to 15 times"),
                    )
                    .arg(esp_arg()),
            )
            .subcommand(
                Cli::new("reconcile")
                    .about("Record the result of the last trial boot")
                    .arg(esp_arg()),
            )
            .subcommand(
                Cli::new("rollback")
                    .about("Return to the previous default")
                    .arg(esp_arg()),
            )
            .subcommand(Cli::new("gc").about("Remove old builds").arg(esp_arg())),
    )
    .subcommand(Cli::new("state").about("Show the recorded builds and pending operations"))
    .subcommand(Cli::new("discover").about("Show the system configuration that Ruki depends on"))
    .subcommand(
        group("uki", "Examine UKI files").subcommand(
            Cli::new("inspect")
                .about("Check the structure of a UKI")
                .after_help(UKI_INSPECT_HELP)
                .arg(
                    Arg::new("path")
                        .value_name("FILE")
                        .help("UKI file")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(kver_arg("Kernel the UKI must contain"))
                .arg(
                    Arg::new("build_id")
                        .long("build-id")
                        .value_name("BUILD")
                        .help("Build id the UKI must contain")
                        .value_parser(|s: &str| s.parse::<BuildId>().map_err(|e| e.to_string())),
                ),
        ),
    )
    .subcommand(
        Cli::new("disable")
            .about("Stop using Ruki and boot Fedora's own entry")
            .after_help(DISABLE_HELP)
            .arg(
                Arg::new("purge")
                    .long("purge")
                    .action(ArgAction::SetTrue)
                    .help("Also remove the installed UKIs and their boot entries"),
            )
            .arg(esp_arg()),
    )
    .subcommand(Cli::new("enable").about("Resume using Ruki").arg(esp_arg()))
}

/// Parses `args` (including the program name).
pub(crate) fn parse<I, T>(args: I) -> Parsed
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    // `ruki kernel-install …` is called by kernel-install inside a package transaction and must
    // never end with a usage error: its arguments are taken verbatim, not parsed by clap.
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if args.get(1).is_some_and(|a| a == "kernel-install") {
        return Parsed::Command(Box::new(Command::KernelInstall {
            args: args
                .iter()
                .skip(2)
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
        }));
    }
    let matches = match command().try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => {
            let text = e.render().to_string();
            return match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => Parsed::Info(text),
                // clap writes its own errors in lower case.
                _ => Parsed::Usage(match text.strip_prefix("error: ") {
                    Some(rest) => {
                        output::error(rest.lines().next().unwrap_or_default())
                            + &rest
                                .lines()
                                .skip(1)
                                .fold(String::new(), |t, l| t + l + "\n")
                    }
                    None => text,
                }),
            };
        }
    };
    let json = matches.get_flag("json");
    let cmd = match matches.subcommand() {
        Some(("status", sub)) => Command::Status {
            json: json || sub.get_flag("json"),
        },
        Some(("discover", sub)) => Command::Discover {
            json: json || sub.get_flag("json"),
        },
        Some(("state", sub)) => Command::State {
            json: json || sub.get_flag("json"),
        },
        Some(("disable", sub)) => Command::Disable {
            purge: sub.get_flag("purge"),
            esp: sub.get_one::<PathBuf>("esp").cloned(),
            json: json || sub.get_flag("json"),
        },
        Some(("enable", sub)) => Command::Enable {
            esp: sub.get_one::<PathBuf>("esp").cloned(),
            json: json || sub.get_flag("json"),
        },
        Some(("update", sub)) => Command::Update {
            kver: sub.get_one::<KernelRelease>("kver").cloned(),
            esp: sub.get_one::<PathBuf>("esp").cloned(),
            no_boot: sub.get_flag("no_boot"),
            json: json || sub.get_flag("json"),
        },
        Some(("key", key)) => match key.subcommand() {
            Some(("init", sub)) => Command::KeyInit {
                json: json || key.get_flag("json") || sub.get_flag("json"),
            },
            Some(("status", sub)) => Command::KeyStatus {
                json: json || key.get_flag("json") || sub.get_flag("json"),
            },
            Some(("rotate", sub)) => Command::KeyRotate {
                json: json || key.get_flag("json") || sub.get_flag("json"),
            },
            _ => return Parsed::Usage(command().render_usage().to_string()),
        },
        Some(("tpm", t)) => {
            let Some((name, sub)) = t.subcommand() else {
                return Parsed::Usage(command().render_usage().to_string());
            };
            let verb = match name {
                "status" => TpmVerb::Status,
                "recovery-key" => TpmVerb::RecoveryKey,
                "test-recovery" => TpmVerb::TestRecovery,
                "enroll" => TpmVerb::Enroll {
                    pin: sub.get_flag("pin"),
                },
                "reseal" => TpmVerb::Reseal {
                    pin: sub.get_flag("pin"),
                },
                "remove" => TpmVerb::Remove,
                _ => return Parsed::Usage(command().render_usage().to_string()),
            };
            Command::Tpm {
                verb,
                json: json || t.get_flag("json") || sub.get_flag("json"),
            }
        }
        Some(("boot", boot)) => match boot.subcommand() {
            Some(("list", sub)) => Command::BootList {
                json: json || boot.get_flag("json") || sub.get_flag("json"),
            },
            Some(("inspect", sub)) => match sub.get_one::<BootIndex>("entry") {
                Some(index) => Command::BootInspect {
                    index: *index,
                    json: json || boot.get_flag("json") || sub.get_flag("json"),
                },
                None => return Parsed::Usage(output::error("the boot entry is missing")),
            },
            Some((verb @ ("reconcile" | "confirm" | "health" | "rollback" | "gc"), sub)) => {
                let json = json || boot.get_flag("json") || sub.get_flag("json");
                let esp = sub.get_one::<PathBuf>("esp").cloned();
                match verb {
                    "reconcile" => Command::BootReconcile { esp, json },
                    "confirm" => Command::BootConfirm {
                        esp,
                        json,
                        wait: sub.get_flag("wait"),
                    },
                    "health" => Command::BootHealth { esp, json },
                    "gc" => Command::BootGc { esp, json },
                    _ => Command::BootRollback { esp, json },
                }
            }
            Some((verb @ ("register" | "stage" | "unstage"), sub)) => {
                let Some(build) = sub.get_one::<String>("build").cloned() else {
                    return Parsed::Usage(output::error("the build id is missing"));
                };
                let json = json || boot.get_flag("json") || sub.get_flag("json");
                let args = BootArgs {
                    build,
                    esp: sub.try_get_one::<PathBuf>("esp").ok().flatten().cloned(),
                };
                match verb {
                    "register" => Command::BootRegister { args, json },
                    "stage" => Command::BootStage { args, json },
                    _ => Command::BootUnstage { args, json },
                }
            }
            _ => return Parsed::Usage(command().render_usage().to_string()),
        },
        Some(("uki", uki)) => match uki.subcommand() {
            Some(("inspect", sub)) => match sub.get_one::<PathBuf>("path") {
                Some(path) => Command::UkiInspect {
                    path: path.clone(),
                    kver: sub.get_one::<KernelRelease>("kver").cloned(),
                    build_id: sub.get_one::<BuildId>("build_id").copied(),
                    json: json || uki.get_flag("json") || sub.get_flag("json"),
                },
                None => return Parsed::Usage(output::error("the UKI file is missing")),
            },
            _ => return Parsed::Usage(command().render_usage().to_string()),
        },
        _ => return Parsed::Usage(command().render_usage().to_string()),
    };
    Parsed::Command(Box::new(cmd))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(args: &[&str]) -> Command {
        match parse(std::iter::once("ruki").chain(args.iter().copied())) {
            Parsed::Command(c) => *c,
            Parsed::Info(t) | Parsed::Usage(t) => panic!("unexpected parse result: {t}"),
        }
    }

    fn usage(args: &[&str]) -> String {
        match parse(std::iter::once("ruki").chain(args.iter().copied())) {
            Parsed::Usage(t) => t,
            Parsed::Command(c) => panic!("unexpectedly parsed {c:?}"),
            Parsed::Info(t) => panic!("unexpected info {t}"),
        }
    }

    #[test]
    fn parses_all_commands_and_json_positions() {
        assert_eq!(cmd(&["status"]), Command::Status { json: false });
        assert_eq!(cmd(&["status", "--json"]), Command::Status { json: true });
        assert_eq!(cmd(&["--json", "status"]), Command::Status { json: true });
        assert_eq!(cmd(&["boot", "list"]), Command::BootList { json: false });
        assert_eq!(
            cmd(&["boot", "--json", "list"]),
            Command::BootList { json: true }
        );
        assert_eq!(
            cmd(&["boot", "inspect", "000a", "--json"]),
            Command::BootInspect {
                index: BootIndex(0x000A),
                json: true
            }
        );
        assert_eq!(
            cmd(&["boot", "inspect", "Boot0003"]),
            Command::BootInspect {
                index: BootIndex(3),
                json: false
            }
        );
    }

    #[test]
    fn entry_identifiers_are_strict() {
        assert_eq!(parse_boot_index("FFFF"), Ok(BootIndex(0xFFFF)));
        assert_eq!(parse_boot_index("boot0001"), Ok(BootIndex(1)));
        for bad in [
            "",
            "3",
            "003",
            "00003",
            "zzzz",
            "Boot",
            "Boot3",
            "-001",
            "+001",
            "0x01",
            "Boot 0001",
            "BootOrder",
            "٠٠٠١",
        ] {
            assert!(parse_boot_index(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn usage_errors_are_reported() {
        assert!(usage(&["boot", "inspect", "xyz"]).contains("invalid boot entry"));
        assert!(usage(&["boot", "inspect"]).contains("<ENTRY>"));
        assert!(usage(&["frobnicate"]).contains("frobnicate"));
        assert!(!usage(&[]).is_empty());
        assert!(!usage(&["boot"]).is_empty());
        assert!(usage(&["status", "--write"]).contains("--write"));
    }

    /// `ruki state` shows eight digits of a build id, so the commands that take a build accept them.
    #[test]
    fn a_build_is_named_by_its_id_or_its_first_digits() {
        let stage = |b: &str| cmd(&["boot", "stage", b]);
        for id in ["677b65e5", "677b65e53a05b1810162cea0aad66124"] {
            assert!(
                matches!(stage(id), Command::BootStage { args, .. } if args.build == id),
                "{id}"
            );
        }
        let long = "0".repeat(33);
        for bad in ["677b65e", "677B65E5", "677b65e5/..", "", long.as_str()] {
            assert!(
                usage(&["boot", "stage", bad]).contains("build id"),
                "{bad:?}"
            );
        }
    }

    /// The early boot service runs `ruki boot reconcile`; the pre-release verb is not an alias.
    #[test]
    fn boot_reconcile_parses_and_observe_is_unknown() {
        assert_eq!(
            cmd(&["boot", "reconcile"]),
            Command::BootReconcile {
                esp: None,
                json: false
            }
        );
        assert!(usage(&["boot", "observe"]).contains("observe"));
    }

    /// `reseal` is the only name of the operation; the pre-release name is not an alias.
    #[test]
    fn tpm_reseal_parses_and_reenroll_is_unknown() {
        assert_eq!(
            cmd(&["tpm", "reseal", "--pin"]),
            Command::Tpm {
                verb: TpmVerb::Reseal { pin: true },
                json: false
            }
        );
        assert!(usage(&["tpm", "reenroll"]).contains("reenroll"));
    }

    #[test]
    fn parses_uki_inspect() {
        assert_eq!(
            cmd(&["uki", "inspect", "/tmp/x.efi"]),
            Command::UkiInspect {
                path: "/tmp/x.efi".into(),
                kver: None,
                build_id: None,
                json: false
            }
        );
        assert_eq!(
            cmd(&[
                "--json",
                "uki",
                "inspect",
                "x.efi",
                "--kver",
                "7.3.6-200.fc44.x86_64",
                "--build-id",
                "0123456789abcdef0123456789abcdef"
            ]),
            Command::UkiInspect {
                path: "x.efi".into(),
                kver: Some("7.3.6-200.fc44.x86_64".parse().unwrap()),
                build_id: Some("0123456789abcdef0123456789abcdef".parse().unwrap()),
                json: true
            }
        );
        assert!(matches!(
            cmd(&["uki", "--json", "inspect", "x"]),
            Command::UkiInspect { json: true, .. }
        ));
    }

    #[test]
    fn uki_inspect_identity_arguments_are_validated() {
        assert!(usage(&["uki", "inspect"]).contains("<FILE>"));
        assert!(usage(&["uki", "inspect", "x", "--kver", "../etc"]).contains("kernel release"));
        assert!(usage(&["uki", "inspect", "x", "--kver", ""]).contains("kernel release"));
        assert!(usage(&["uki", "inspect", "x", "--build-id", "XYZ"]).contains("build id"));
        assert!(
            usage(&["uki", "inspect", "x", "--build-id", &"0".repeat(32)]).contains("all zeros")
        );
        assert!(!usage(&["uki"]).is_empty());
    }

    #[test]
    fn help_and_version_are_info() {
        for args in [&["--help"][..], &["--version"][..], &["boot", "--help"][..]] {
            assert!(matches!(
                parse(std::iter::once("ruki").chain(args.iter().copied())),
                Parsed::Info(_)
            ));
        }
    }
}
