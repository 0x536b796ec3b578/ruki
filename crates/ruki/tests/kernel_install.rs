//! `ruki kernel-install` through the CLI: status 0 whatever it is given or whatever fails, a
//! report of what failed, and no change it should not make.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use ruki::{Environment, ExitStatus, SignHost};
use rukibldr::exec::SystemRunner;
use rukibootmgr::system::SystemRoot;
use rukibootmgr::vars::MemoryReader;
use rukibootmgr::write::EfivarfsStore;

const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const KVER: &str = "7.3.6-300.fc45.x86_64";

struct World {
    dir: tempfile::TempDir,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let vars = dir.path().join("efivars");
    fs::create_dir(&vars).unwrap();
    fs::write(vars.join(format!("BootOrder-{GLOBAL}")), [7, 0, 0, 0, 4, 0]).unwrap();
    World { dir }
}

impl World {
    fn vars(&self) -> std::path::PathBuf {
        self.dir.path().join("efivars")
    }

    fn env(&self, uid: u32, hook: &[(&str, &str)], journal: Option<&Path>) -> Environment {
        let status = self.dir.path().join(format!("status-{uid}"));
        fs::write(
            &status,
            format!("Name:\truki\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        let variables: BTreeMap<String, String> = hook
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Environment::new(
            SystemRoot::with_root(self.dir.path().join("root")),
            Box::new(MemoryReader::new()),
        )
        .with_sign_host(SignHost {
            runner: Box::new(SystemRunner),
            proc_status: status,
        })
        .with_firmware_store(Box::new(EfivarfsStore::with_root(self.vars())))
        .with_hook_environment(variables, journal.map(Path::to_path_buf))
    }

    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = fs::read_dir(self.vars())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    }
}

fn hook(env: &Environment, args: &[&str]) -> (ExitStatus, String, String) {
    let mut argv = vec!["ruki", "kernel-install"];
    argv.extend_from_slice(args);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let st = ruki::run(argv, env, &mut out, &mut err);
    (
        st,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn image() -> String {
    format!("/lib/modules/{KVER}/vmlinuz")
}

#[test]
fn the_hook_exits_zero_whatever_it_is_given() {
    let w = world();
    let before = w.snapshot();
    let img = image();
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["--help"],
        vec!["add"],
        vec!["add", "../../etc/passwd"],
        vec!["add", "", "", ""],
        vec!["remove"],
        vec!["remove", "not a kernel"],
        vec!["inspect", KVER],
        vec!["--json", "--bogus", "-x"],
        vec!["add", KVER, "/boot/efi/x", &img, "--verbose", "--", "-h"],
        vec!["frobnicate", "\u{0}", "\u{fffd}"],
    ];
    for uid in [0, 1000] {
        let env = w.env(uid, &[], None);
        for args in &cases {
            let (st, out, err) = hook(&env, args);
            assert_eq!(st, ExitStatus::Success, "{args:?}");
            assert_eq!(st.code(), 0);
            // Nothing is a clap usage error, and something is always said.
            assert!(err.is_empty(), "{args:?}: {err}");
            assert!(!out.is_empty(), "{args:?}");
        }
    }
    assert_eq!(w.snapshot(), before);
    assert!(!w.dir.path().join("root/var/lib/ruki").exists());
}

#[test]
fn a_failed_add_says_so_and_touches_neither_firmware_nor_state() {
    let w = world();
    let before = w.snapshot();
    let img = image();
    // Not root: `ruki update` refuses before anything.
    let (st, out, _) = hook(&w.env(1000, &[], None), &["add", KVER, "/boot/efi/x", &img]);
    assert_eq!(st, ExitStatus::Success);
    assert_eq!(
        out,
        format!(
            "ruki: Error: This command must be run as root.\n\
             ruki: No UKI was built for kernel {KVER}. Fedora's own boot entry for it still works.\n"
        )
    );
    // Root, but this fixture system has no identified ESP: still exit 0, still nothing done.
    let (st, out, _) = hook(&w.env(0, &[], None), &["add", KVER, "/boot/efi/x", &img]);
    assert_eq!(st, ExitStatus::Success);
    assert!(
        out.contains("Error: /proc/self/mountinfo is unreadable."),
        "{out}"
    );
    assert_eq!(w.snapshot(), before);
}

#[test]
fn inputs_ruki_does_not_handle_are_refused_not_guessed() {
    let w = world();
    let before = w.snapshot();
    // A kernel package that is itself a UKI: Ruki builds nothing.
    let env = w.env(0, &[("KERNEL_INSTALL_IMAGE_TYPE", "uki")], None);
    let (st, out, _) = hook(&env, &["add", KVER, "/boot/efi/x", &image()]);
    assert_eq!(st, ExitStatus::Success);
    assert!(out.contains("comes with its own UKI"), "{out}");
    assert!(!out.contains("Error"), "{out}");
    // A kernel image that is not the packaged one.
    let (st, out, _) = hook(
        &w.env(0, &[], None),
        &["add", KVER, "/boot/efi/x", "/tmp/vmlinuz"],
    );
    assert_eq!(st, ExitStatus::Success);
    assert!(
        out.contains("/tmp/vmlinuz is not the packaged kernel image"),
        "{out}"
    );
    // Both spellings of the packaged path are accepted (then fail later, at the ESP).
    for img in [image(), format!("/usr/lib/modules/{KVER}/vmlinuz")] {
        let (_, out, _) = hook(&w.env(0, &[], None), &["add", KVER, "/boot/efi/x", &img]);
        assert!(!out.contains("is not the packaged kernel image"), "{out}");
    }
    // An entry token kernel-install would never produce.
    let env = w.env(0, &[("KERNEL_INSTALL_ENTRY_TOKEN", "../x")], None);
    let (st, out, _) = hook(&env, &["add", KVER, "/boot/efi/x", &image()]);
    assert_eq!(st, ExitStatus::Success);
    assert!(
        out.contains("KERNEL_INSTALL_ENTRY_TOKEN is not valid"),
        "{out}"
    );
    assert_eq!(w.snapshot(), before);
}

#[test]
fn remove_without_usable_state_reports_and_deletes_nothing() {
    let w = world();
    let before = w.snapshot();
    let (st, out, _) = hook(&w.env(0, &[], None), &["remove", KVER, "/boot/efi/x"]);
    assert_eq!(st, ExitStatus::Success);
    assert!(
        out.contains(&format!("The removal of kernel {KVER} was not recorded")),
        "{out}"
    );
    assert!(out.contains("nothing was deleted"), "{out}");
    assert_eq!(w.snapshot(), before);
}

#[test]
fn remove_during_a_reinstall_of_the_same_kernel_does_nothing() {
    // Fedora's kernel-core %post creates this marker before the old package's %preun runs
    // `kernel-install remove` in a reinstall transaction.
    let w = world();
    let marker = w
        .dir
        .path()
        .join("root/var/lib/rpm-state/kernel")
        .join(format!("installing_core_{KVER}"));
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(&marker, b"").unwrap();
    let before = w.snapshot();
    let (st, out, _) = hook(&w.env(0, &[], None), &["remove", KVER, "/boot/efi/x"]);
    assert_eq!(st, ExitStatus::Success);
    assert!(out.contains("being reinstalled"), "{out}");
    assert!(!out.contains("Removed"), "{out}");
    assert!(!w.dir.path().join("root/var/lib/ruki").exists());
    assert_eq!(w.snapshot(), before);
}

#[test]
fn failures_reach_the_journal_socket() {
    let w = world();
    let path = w.dir.path().join("log");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_nonblocking(true).unwrap();
    let (st, out, _) = hook(
        &w.env(1000, &[], Some(&path)),
        &["add", KVER, "/x", &image()],
    );
    assert_eq!(st, ExitStatus::Success);
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while let Ok(n) = socket.recv(&mut buf) {
        got.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    assert_eq!(got.len(), out.lines().count());
    assert!(
        got.iter()
            .any(|m| m.starts_with("<27>ruki[") && m.contains("must be run as root")),
        "{got:?}"
    );
    // An unreachable journal changes neither the status nor the work, and is reported.
    let (st, out, _) = hook(
        &w.env(1000, &[], Some(&w.dir.path().join("absent"))),
        &["add", KVER, "/x", &image()],
    );
    assert_eq!(st, ExitStatus::Success);
    assert!(out.contains("were not written to the journal"), "{out}");
}
