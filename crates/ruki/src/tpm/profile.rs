//! The hardened TPM2 UKI profile (`tpm.unlock = tpm2`).
//!
//! The command line is `/etc/kernel/cmdline` with `root=` replaced by the decrypted device (a
//! forged file system carrying the real UUID can never become root after an unlock), the root
//! volume's crypttab options plus `tpm2-device=auto,tpm2-measure-pcr=yes` (the volume key is
//! measured into PCR 15 before switch-root), and `rd.shell=0 rd.emergency=poweroff`. dracut adds
//! `tpm2-tss`. An ambiguous crypttab, another root volume, or a command line that already sets
//! these options or opens a shell refuses the build.

use std::path::Path;

use rukibootmgr::Observation;
use rukibootmgr::system::SystemRoot;

/// dracut modules the profile adds: the TPM2 token plugin, and Ruki's module that installs the
/// PCR extension socket systemd-cryptsetup needs in the initrd (dracut 111 omits it).
pub(crate) const ADD_MODULES: [&str; 2] = ["tpm2-tss", "ruki-pcrextend"];
/// Ruki's dracut module (packaged), part of the build inputs when the profile is on.
pub(crate) const RUKI_DRACUT_MODULE: &str = "/usr/lib/dracut/modules.d/90ruki-pcrextend";
/// The module's files, every one fingerprinted.
pub(crate) const RUKI_DRACUT_MODULE_FILES: [&str; 2] = ["module-setup.sh", "ruki-pcrextend.conf"];
/// The options Ruki appends to the root volume's crypttab options.
pub(crate) const LUKS_OPTIONS: &str = "tpm2-device=auto,tpm2-measure-pcr=yes";
/// The emergency policy tokens.
pub(crate) const EMERGENCY: [&str; 2] = ["rd.shell=0", "rd.emergency=poweroff"];

/// Command-line keys the profile controls or that would open a shell, a debug console or bypass
/// the initrd's unlock policy. Their presence in `/etc/kernel/cmdline` refuses the profile.
pub(crate) const FORBIDDEN_KEYS: [&str; 24] = [
    "rd.luks.options",
    "luks.options",
    "rd.luks.name",
    "luks.name",
    "rd.luks.key",
    "luks.key",
    "rd.luks.crypttab",
    "luks.crypttab",
    "rd.luks",
    "luks",
    "rd.shell",
    "rd.break",
    "rd.emergency",
    "rd.init",
    "init",
    "emergency",
    "rescue",
    "single",
    "systemd.unit",
    "rd.systemd.unit",
    "systemd.debug-shell",
    "rd.systemd.debug-shell",
    "systemd.tpm2_measured_os",
    "SYSTEMD_SULOGIN_FORCE",
];

/// crypttab option prefixes Ruki manages (or that would replace the TPM2 unlock).
const MANAGED_OPTIONS: [&str; 6] = [
    "tpm2-",
    "fido2-",
    "pkcs11-",
    "headless",
    "token-timeout",
    "fixate-volume-key",
];

/// Why the profile cannot be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

fn perr(code: &'static str, message: impl Into<String>) -> ProfileError {
    ProfileError {
        code,
        message: message.into(),
    }
}

/// The root file system's backing device, from the running system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RootFacts {
    /// The device-mapper name of the device mounted at `/` (`luks-<uuid>` on Fedora).
    pub(crate) mapper_name: String,
    /// The LUKS UUID from the device-mapper UUID (`CRYPT-LUKS2-<hex>-<name>`).
    pub(crate) luks_uuid: String,
    /// The LUKS version from the device-mapper UUID (`LUKS2`).
    pub(crate) luks_version: String,
    /// The file-system UUID of the decrypted device (udev `ID_FS_UUID`).
    pub(crate) fs_uuid: Option<String>,
    /// The kernel names of the devices below the mapping (`vda3`). Exactly one is supported.
    pub(crate) slaves: Vec<String>,
}

impl RootFacts {
    /// The decrypted root device path.
    pub(crate) fn mapper_path(&self) -> String {
        format!("/dev/mapper/{}", self.mapper_name)
    }
}

fn read_trim(sys: &SystemRoot, p: &str) -> Result<String, String> {
    std::fs::read_to_string(sys.path(Path::new(p)))
        .map(|s| s.trim().to_owned())
        .map_err(|e| format!("{p}: {e}"))
}

/// `CRYPT-LUKS2-<32 hex>-<name>` → (`LUKS2`, canonical UUID).
pub(crate) fn parse_dm_uuid(dm_uuid: &str, name: &str) -> Option<(String, String)> {
    let rest = dm_uuid.strip_prefix("CRYPT-")?;
    let (version, rest) = rest.split_once('-')?;
    if !version.starts_with("LUKS") {
        return None;
    }
    let (hex, tail) = rest.split_once('-')?;
    if tail != name || hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let h = hex.to_ascii_lowercase();
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        h.get(..8)?,
        h.get(8..12)?,
        h.get(12..16)?,
        h.get(16..20)?,
        h.get(20..)?
    );
    Some((version.to_owned(), uuid))
}

/// Reads the facts of the device mounted at `/`.
///
/// # Errors
///
/// `/` is not on a device-mapper crypt device, or its attributes cannot be read.
pub(crate) fn root_facts(sys: &SystemRoot) -> Result<RootFacts, ProfileError> {
    let mounts = sys
        .mounts()
        .map_err(|e| perr("root_unknown", format!("/proc/self/mountinfo: {e}")))?;
    let root = mounts
        .iter()
        .rev()
        .find(|m| m.mount_point == Path::new("/"))
        .ok_or_else(|| perr("root_unknown", "no mount at /"))?;
    let source = root.source.as_str();
    let name = source
        .strip_prefix("/dev/mapper/")
        .ok_or_else(|| {
            perr(
                "root_not_encrypted",
                format!("the root file system is not encrypted (it is on {source})"),
            )
        })?
        .to_owned();
    // /dev/mapper/<name> is a symbolic link to ../dm-N.
    let target = std::fs::read_link(sys.path(Path::new(source)))
        .map_err(|e| perr("root_unknown", format!("{source}: {e}")))?;
    let dm = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| n.starts_with("dm-"))
        .ok_or_else(|| {
            perr(
                "root_unknown",
                format!("{source} does not point to a dm device"),
            )
        })?
        .to_owned();
    let class = format!("/sys/class/block/{dm}");
    let dm_name =
        read_trim(sys, &format!("{class}/dm/name")).map_err(|e| perr("root_unknown", e))?;
    if dm_name != name {
        return Err(perr(
            "root_unknown",
            format!("{dm} is named {dm_name}, expected {name}"),
        ));
    }
    let dm_uuid =
        read_trim(sys, &format!("{class}/dm/uuid")).map_err(|e| perr("root_unknown", e))?;
    let (luks_version, luks_uuid) = parse_dm_uuid(&dm_uuid, &name).ok_or_else(|| {
        perr(
            "root_not_luks",
            format!("the root file system is not on a LUKS volume ({source}, {dm_uuid:?})"),
        )
    })?;
    let devno = read_trim(sys, &format!("{class}/dev")).map_err(|e| perr("root_unknown", e))?;
    let fs_uuid = match sys.udev_property(&devno, "ID_FS_UUID") {
        Observation::Present(v) => Some(v.to_ascii_lowercase()),
        _ => None,
    };
    let mut slaves: Vec<String> =
        std::fs::read_dir(sys.path(Path::new(&format!("{class}/slaves"))))
            .map_err(|e| perr("root_unknown", format!("{class}/slaves: {e}")))?
            .filter_map(|e| {
                e.ok()
                    .and_then(|e| e.file_name().to_str().map(str::to_owned))
            })
            .collect();
    slaves.sort();
    Ok(RootFacts {
        mapper_name: name,
        luks_uuid,
        luks_version,
        fs_uuid,
        slaves,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrypttabLine {
    pub(crate) name: String,
    pub(crate) device: String,
    pub(crate) key: String,
    pub(crate) options: Vec<String>,
}

/// The crypttab lines (comments and blank lines skipped).
pub(crate) fn parse_crypttab(text: &str) -> Vec<CrypttabLine> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let field = |i: usize| f.get(i).copied().unwrap_or_default().to_owned();
            let options = f
                .get(3)
                .filter(|o| !matches!(**o, "-" | "none"))
                .map(|o| {
                    o.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            CrypttabLine {
                name: field(0),
                device: field(1),
                key: field(2),
                options,
            }
        })
        .collect()
}

fn names_uuid(device: &str, uuid: &str) -> bool {
    device
        .strip_prefix("UUID=")
        .or_else(|| device.strip_prefix("/dev/disk/by-uuid/"))
        .is_some_and(|u| u.eq_ignore_ascii_case(uuid))
}

/// The composed profile of one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Profile {
    /// The command line **without** Ruki's build token.
    pub(crate) cmdline: String,
    /// The crypttab name of the root volume (the mapper name).
    pub(crate) volume_name: String,
    /// The root volume's LUKS UUID.
    pub(crate) luks_uuid: String,
}

impl Profile {
    /// The dracut modules to add.
    pub(crate) fn add_modules(&self) -> &'static [&'static str] {
        &ADD_MODULES
    }

    /// What the build inputs fingerprint records (the profile changes the UKI).
    pub(crate) fn fingerprint_text(&self) -> String {
        format!("tpm2|{}|{}", self.cmdline, ADD_MODULES.join(" "))
    }
}

/// Composes the profile's command line.
///
/// # Errors
///
/// [`ProfileError`] (codes `tpm_crypttab_*`, `tpm_root_*`, `tpm_cmdline_*`).
pub(crate) fn compose(
    etc_cmdline: &str,
    crypttab: &str,
    uuid: &str,
    root: &RootFacts,
) -> Result<Profile, ProfileError> {
    if root.luks_uuid != uuid {
        return Err(perr(
            "tpm_root_mismatch",
            format!(
                "the root volume is {}, but tpm.root_luks_uuid is {uuid}",
                root.luks_uuid
            ),
        ));
    }
    if root.luks_version != "LUKS2" {
        return Err(perr(
            "tpm_root_not_luks2",
            format!(
                "the root volume is {}, but TPM2 unlocking needs LUKS2",
                root.luks_version
            ),
        ));
    }
    if root.slaves.len() != 1 {
        return Err(perr(
            "tpm_root_layout",
            format!(
                "the root volume has {} devices, but only one is supported",
                root.slaves.len()
            ),
        ));
    }
    let fs_uuid = root.fs_uuid.as_deref().ok_or_else(|| {
        perr(
            "tpm_root_unknown",
            "the UUID of the root file system is unknown",
        )
    })?;
    let lines: Vec<CrypttabLine> = parse_crypttab(crypttab)
        .into_iter()
        .filter(|l| names_uuid(&l.device, uuid))
        .collect();
    let line = match lines.as_slice() {
        [one] => one,
        [] => {
            return Err(perr(
                "tpm_crypttab_missing",
                format!("/etc/crypttab has no line for UUID={uuid}"),
            ));
        }
        _ => {
            return Err(perr(
                "tpm_crypttab_ambiguous",
                format!("/etc/crypttab has several lines for UUID={uuid}"),
            ));
        }
    };
    if line.name != root.mapper_name {
        return Err(perr(
            "tpm_crypttab_name",
            format!(
                "the root volume is named {} in /etc/crypttab, but it is open as {}",
                line.name, root.mapper_name
            ),
        ));
    }
    if !matches!(line.key.as_str(), "" | "-" | "none") {
        return Err(perr(
            "tpm_crypttab_keyfile",
            "the root volume uses a key file in /etc/crypttab, which cannot be combined with TPM2 unlocking",
        ));
    }
    if let Some(o) = line
        .options
        .iter()
        .find(|o| MANAGED_OPTIONS.iter().any(|m| o.starts_with(m)))
    {
        return Err(perr(
            "tpm_crypttab_options",
            format!("Ruki sets the crypttab option {o:?} itself. Remove it from /etc/crypttab"),
        ));
    }
    if let Some(o) = line.options.iter().find(|o| {
        !o.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"=._-:/".contains(&b))
    }) {
        return Err(perr(
            "tpm_crypttab_options",
            format!("crypttab option {o:?} cannot be passed on the kernel command line"),
        ));
    }
    let tokens: Vec<&str> = etc_cmdline.split_whitespace().collect();
    let key = |t: &str| t.split_once('=').map_or(t, |(k, _)| k).to_owned();
    if let Some(t) = tokens
        .iter()
        .find(|t| FORBIDDEN_KEYS.contains(&key(t).as_str()))
    {
        return Err(perr(
            "tpm_cmdline_conflict",
            format!(
                "{t:?} in /etc/kernel/cmdline cannot be combined with TPM2 unlocking. Remove it"
            ),
        ));
    }
    let roots: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| key(t) == "root")
        .map(|(i, _)| i)
        .collect();
    let [ri] = roots.as_slice() else {
        return Err(perr(
            "tpm_cmdline_root",
            format!(
                "/etc/kernel/cmdline must contain exactly one root= (found {})",
                roots.len()
            ),
        ));
    };
    let mapper = root.mapper_path();
    let value = tokens
        .get(*ri)
        .and_then(|t| t.split_once('='))
        .map(|(_, v)| v)
        .unwrap_or_default();
    let ok = value == mapper
        || value
            .strip_prefix("UUID=")
            .or_else(|| value.strip_prefix("/dev/disk/by-uuid/"))
            .is_some_and(|u| u.eq_ignore_ascii_case(fs_uuid));
    if !ok {
        return Err(perr(
            "tpm_cmdline_root",
            format!("root={value} is not the file system on {mapper} (UUID {fs_uuid})"),
        ));
    }
    let mut out: Vec<String> = tokens
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if i == *ri {
                format!("root={mapper}")
            } else {
                (*t).to_owned()
            }
        })
        .collect();
    let mut opts = line.options.clone();
    opts.push(LUKS_OPTIONS.to_owned());
    out.push(format!("rd.luks.options={uuid}={}", opts.join(",")));
    out.extend(EMERGENCY.iter().map(|s| (*s).to_owned()));
    Ok(Profile {
        cmdline: out.join(" "),
        volume_name: line.name.clone(),
        luks_uuid: uuid.to_owned(),
    })
}

/// Whether a running command line has the profile's root selection and measurement options
/// (the health check of a trial under the profile).
pub(crate) fn cmdline_has_profile(cmdline: &str, mapper_path: &str, uuid: &str) -> bool {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let root_ok = tokens.contains(&format!("root={mapper_path}").as_str());
    let opts_ok = tokens.iter().any(|t| {
        t.strip_prefix(&format!("rd.luks.options={uuid}="))
            .is_some_and(|o| o.split(',').any(|x| x == "tpm2-measure-pcr=yes"))
    });
    let emergency_ok = EMERGENCY.iter().all(|e| tokens.contains(e));
    root_ok && opts_ok && emergency_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "cfaebddf-8541-4fd6-952c-b86bb1810cc7";
    const FS: &str = "3ba8562d-6c38-40ff-8125-32dd44aa7275";
    const FEDORA_CMDLINE: &str = "root=UUID=3ba8562d-6c38-40ff-8125-32dd44aa7275 ro rootflags=subvol=root rd.luks.uuid=luks-cfaebddf-8541-4fd6-952c-b86bb1810cc7 rhgb quiet";
    const FEDORA_CRYPTTAB: &str = "luks-cfaebddf-8541-4fd6-952c-b86bb1810cc7 UUID=cfaebddf-8541-4fd6-952c-b86bb1810cc7 none discard,x-initrd.attach\n";

    fn facts() -> RootFacts {
        RootFacts {
            mapper_name: format!("luks-{UUID}"),
            luks_uuid: UUID.into(),
            luks_version: "LUKS2".into(),
            fs_uuid: Some(FS.into()),
            slaves: vec!["vda3".into()],
        }
    }

    #[test]
    fn fedora_default_layout_composes_the_hardened_line() {
        let p = compose(FEDORA_CMDLINE, FEDORA_CRYPTTAB, UUID, &facts());
        let p = p.unwrap_or_else(|e| Profile {
            cmdline: e.message,
            volume_name: String::new(),
            luks_uuid: String::new(),
        });
        assert_eq!(
            p.cmdline,
            format!(
                "root=/dev/mapper/luks-{UUID} ro rootflags=subvol=root rd.luks.uuid=luks-{UUID} rhgb quiet \
                 rd.luks.options={UUID}=discard,x-initrd.attach,tpm2-device=auto,tpm2-measure-pcr=yes \
                 rd.shell=0 rd.emergency=poweroff"
            )
        );
        assert!(cmdline_has_profile(
            &p.cmdline,
            &facts().mapper_path(),
            UUID
        ));
        assert!(!cmdline_has_profile(
            FEDORA_CMDLINE,
            &facts().mapper_path(),
            UUID
        ));
        assert_eq!(p.add_modules(), &["tpm2-tss", "ruki-pcrextend"]);
    }

    #[test]
    fn already_hardened_root_is_accepted_and_idempotent() {
        let line = format!("root=/dev/mapper/luks-{UUID} ro");
        assert!(compose(&line, FEDORA_CRYPTTAB, UUID, &facts()).is_ok());
    }

    fn code(cmdline: &str, crypttab: &str, f: &RootFacts) -> &'static str {
        compose(cmdline, crypttab, UUID, f).map_or_else(|e| e.code, |_| "ok")
    }

    #[test]
    fn refusals() {
        let f = facts();
        assert_eq!(code(FEDORA_CMDLINE, "", &f), "tpm_crypttab_missing");
        let twice = format!("{FEDORA_CRYPTTAB}{FEDORA_CRYPTTAB}");
        assert_eq!(code(FEDORA_CMDLINE, &twice, &f), "tpm_crypttab_ambiguous");
        let renamed = FEDORA_CRYPTTAB.replacen("luks-", "root-", 1);
        assert_eq!(code(FEDORA_CMDLINE, &renamed, &f), "tpm_crypttab_name");
        let keyfile = FEDORA_CRYPTTAB.replace(" none ", " /etc/k.key ");
        assert_eq!(code(FEDORA_CMDLINE, &keyfile, &f), "tpm_crypttab_keyfile");
        let managed = FEDORA_CRYPTTAB.replace("discard", "discard,tpm2-device=auto");
        assert_eq!(code(FEDORA_CMDLINE, &managed, &f), "tpm_crypttab_options");
        for bad in [
            "rd.shell",
            "systemd.debug-shell=1",
            "rd.luks.options=x",
            "init=/bin/sh",
            "rd.break=pre-mount",
        ] {
            assert_eq!(
                code(&format!("{FEDORA_CMDLINE} {bad}"), FEDORA_CRYPTTAB, &f),
                "tpm_cmdline_conflict",
                "{bad}"
            );
        }
        assert_eq!(code("ro quiet", FEDORA_CRYPTTAB, &f), "tpm_cmdline_root");
        assert_eq!(
            code("root=LABEL=fedora ro", FEDORA_CRYPTTAB, &f),
            "tpm_cmdline_root"
        );
        assert_eq!(
            code(
                &format!("{FEDORA_CMDLINE} root=/dev/sda1"),
                FEDORA_CRYPTTAB,
                &f
            ),
            "tpm_cmdline_root"
        );
        let mut other = facts();
        other.luks_uuid = "00000000-0000-0000-0000-000000000000".into();
        assert_eq!(
            code(FEDORA_CMDLINE, FEDORA_CRYPTTAB, &other),
            "tpm_root_mismatch"
        );
        let mut two = facts();
        two.slaves.push("vdb1".into());
        assert_eq!(
            code(FEDORA_CMDLINE, FEDORA_CRYPTTAB, &two),
            "tpm_root_layout"
        );
        let mut luks1 = facts();
        luks1.luks_version = "LUKS1".into();
        assert_eq!(
            code(FEDORA_CMDLINE, FEDORA_CRYPTTAB, &luks1),
            "tpm_root_not_luks2"
        );
    }

    #[test]
    fn dm_uuid_parsing() {
        let name = format!("luks-{UUID}");
        let dm = format!("CRYPT-LUKS2-cfaebddf85414fd6952cb86bb1810cc7-{name}");
        assert_eq!(
            parse_dm_uuid(&dm, &name),
            Some(("LUKS2".into(), UUID.into()))
        );
        assert_eq!(parse_dm_uuid("LVM-abc", &name), None);
        assert_eq!(parse_dm_uuid(&dm, "other"), None);
    }

    #[test]
    fn crypttab_none_options() {
        let l = parse_crypttab("# c\nroot UUID=x - none\n");
        assert_eq!(l.len(), 1);
        assert!(l.first().is_some_and(|l| l.options.is_empty()));
    }
}
