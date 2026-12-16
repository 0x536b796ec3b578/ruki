//! Measured-boot evidence: the firmware's TCG event log and systemd's measurement log, replayed
//! for PCR 7, 11 and 15 and compared with the live PCR values.
//!
//! A log is evidence only when it replays to the live value: on Fedora 45 SELinux denies one
//! writer of `tpm2-measure.log`, so a log can be incomplete. Anything not backed by an exact
//! replay is [`Verdict::Unknown`]. Nothing here talks to the TPM.

use std::path::Path;

use rukibldr::Sha256Digest;

use super::jsonin::{self, Value};

/// The firmware event log.
pub(crate) const FIRMWARE_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
/// systemd's userspace measurement log.
pub(crate) const SYSTEMD_LOG: &str = "/run/log/systemd/tpm2-measure.log";
/// The live SHA-256 PCR values (`<dir>/<index>`, upper-case hex).
pub(crate) const PCR_DIR: &str = "/sys/class/tpm/tpm0/pcr-sha256";

/// Upper bound on the firmware log (real logs are tens of KiB).
pub(crate) const MAX_FIRMWARE_LOG: usize = 4 * 1024 * 1024;

const TPM_ALG_SHA256: u16 = 0x000B;
const EV_NO_ACTION: u32 = 0x0000_0003;
const EV_SEPARATOR: u32 = 0x0000_0004;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;

/// Where an event comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Firmware,
    Systemd,
}

/// One extend operation of the SHA-256 bank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) source: Source,
    pub(crate) pcr: u32,
    /// The TCG event type (systemd events: 0).
    pub(crate) event_type: u32,
    /// The SHA-256 digest that was extended.
    pub(crate) digest: Sha256Digest,
    /// A short description: the UEFI variable name, or systemd's content string.
    pub(crate) label: String,
}

impl Event {
    /// The stable component name of a PCR 7 event, used for drift diagnosis: `config:<var>`,
    /// `authority:<var>`, `separator`, or `type:<hex>`.
    pub(crate) fn component(&self) -> String {
        match self.event_type {
            EV_EFI_VARIABLE_DRIVER_CONFIG => format!("config:{}", self.label),
            EV_EFI_VARIABLE_AUTHORITY => format!("authority:{}", self.label),
            EV_SEPARATOR => "separator".into(),
            t => format!("type:{t:x}"),
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .i
            .checked_add(n)
            .ok_or_else(|| "event log length overflow".to_owned())?;
        let s = self
            .b
            .get(self.i..end)
            .ok_or_else(|| format!("event log truncated at byte {}", self.i))?;
        self.i = end;
        Ok(s)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([
            *s.first().unwrap_or(&0),
            *s.get(1).unwrap_or(&0),
        ]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let s = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(s);
        Ok(u32::from_le_bytes(a))
    }

    fn len(&mut self) -> Result<usize, String> {
        usize::try_from(self.u32()?).map_err(|_| "event size does not fit".to_owned())
    }

    fn done(&self) -> bool {
        self.i >= self.b.len()
    }
}

/// The UTF-16LE variable name of a `UEFI_VARIABLE_DATA` event body (GUID, name length in
/// characters, data length, name, data).
fn variable_name(body: &[u8]) -> Option<String> {
    let len = u64::from_le_bytes(body.get(16..24)?.try_into().ok()?);
    let chars = usize::try_from(len).ok()?;
    let bytes = body.get(32..32usize.checked_add(chars.checked_mul(2)?)?)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            u16::from_le_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })
        .collect();
    let name = String::from_utf16(&units).ok()?;
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
        .then_some(name)
}

/// Parses a crypto-agile TCG event log and returns the SHA-256 extend operations, in order.
///
/// # Errors
///
/// The log is not crypto-agile, has no SHA-256 bank, or is truncated or malformed.
pub(crate) fn parse_firmware_log(b: &[u8]) -> Result<Vec<Event>, String> {
    if b.len() > MAX_FIRMWARE_LOG {
        return Err("firmware event log too large".into());
    }
    let mut r = Reader { b, i: 0 };
    let _pcr = r.u32()?;
    let ty = r.u32()?;
    r.take(20)?;
    let size = r.len()?;
    let spec = r.take(size)?;
    if ty != EV_NO_ACTION || spec.get(..16) != Some(b"Spec ID Event03\0") {
        return Err("not a crypto-agile event log (no Spec ID Event03)".into());
    }
    let mut s = Reader {
        b: spec.get(16..).unwrap_or_default(),
        i: 0,
    };
    s.take(4 + 4)?; // platformClass, versions, errata, uintnSize
    let algs = s.u32()?;
    if algs == 0 || algs > 16 {
        return Err(format!("implausible number of digest algorithms: {algs}"));
    }
    let mut sizes = Vec::new();
    for _ in 0..algs {
        let id = s.u16()?;
        let size = s.u16()?;
        sizes.push((id, usize::from(size)));
    }
    if !sizes
        .iter()
        .any(|(id, sz)| *id == TPM_ALG_SHA256 && *sz == 32)
    {
        return Err("the event log has no SHA-256 bank".into());
    }
    let mut events = Vec::new();
    while !r.done() {
        let pcr = r.u32()?;
        let event_type = r.u32()?;
        let count = r.u32()?;
        if count > 16 {
            return Err(format!("implausible digest count {count}"));
        }
        let mut sha256 = None;
        for _ in 0..count {
            let id = r.u16()?;
            let size = sizes
                .iter()
                .find(|(a, _)| *a == id)
                .map(|(_, s)| *s)
                .ok_or_else(|| format!("unknown digest algorithm 0x{id:04x} in event"))?;
            let d = r.take(size)?;
            if id == TPM_ALG_SHA256 {
                let mut a = [0u8; 32];
                a.copy_from_slice(d.get(..32).ok_or("short SHA-256 digest")?);
                sha256 = Some(Sha256Digest::from_bytes(a));
            }
        }
        let size = r.len()?;
        let body = r.take(size)?;
        if event_type == EV_NO_ACTION {
            continue;
        }
        let digest = sha256.ok_or_else(|| format!("event without SHA-256 digest (PCR {pcr})"))?;
        let label = match event_type {
            EV_EFI_VARIABLE_DRIVER_CONFIG | EV_EFI_VARIABLE_AUTHORITY | EV_EFI_VARIABLE_BOOT => {
                variable_name(body).unwrap_or_else(|| "?".into())
            }
            _ => String::new(),
        };
        events.push(Event {
            source: Source::Firmware,
            pcr,
            event_type,
            digest,
            label,
        });
    }
    Ok(events)
}

/// Parses systemd's `tpm2-measure.log` and returns the SHA-256 PCR extensions (records without a
/// `pcr` member, for example NvPCR records, are skipped).
///
/// # Errors
///
/// A record does not parse or has a malformed PCR or digest.
pub(crate) fn parse_systemd_log(text: &str) -> Result<Vec<Event>, String> {
    let mut out = Vec::new();
    for (n, rec) in (1usize..).zip(jsonin::parse_seq(text)?) {
        let Some(pcr) = rec.get("pcr") else { continue };
        let pcr = pcr
            .as_u32()
            .filter(|p| *p < 24)
            .ok_or_else(|| format!("record {n}: invalid pcr"))?;
        let digests = rec
            .get("digests")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("record {n}: no digests"))?;
        let hex = digests
            .iter()
            .find(|d| d.get("hashAlg").and_then(Value::as_str) == Some("sha256"))
            .and_then(|d| d.get("digest"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("record {n}: no sha256 digest"))?;
        let digest = hex
            .to_ascii_lowercase()
            .parse::<Sha256Digest>()
            .map_err(|_| format!("record {n}: malformed sha256 digest"))?;
        let label = rec
            .get("content")
            .and_then(|c| c.get("string"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        out.push(Event {
            source: Source::Systemd,
            pcr,
            event_type: 0,
            digest,
            label,
        });
    }
    Ok(out)
}

/// The SHA-256 replay of `pcr` (initial value: all zeros) over `events` in order.
pub(crate) fn replay(pcr: u32, events: &[Event]) -> Sha256Digest {
    let mut v = [0u8; 32];
    for e in events.iter().filter(|e| e.pcr == pcr) {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&v);
        buf[32..].copy_from_slice(e.digest.as_bytes());
        v = *Sha256Digest::of_bytes(&buf).as_bytes();
    }
    Sha256Digest::from_bytes(v)
}

/// Parses one live PCR file (hex, either case, trailing newline).
pub(crate) fn parse_live_pcr(text: &str) -> Option<Sha256Digest> {
    text.trim().to_ascii_lowercase().parse().ok()
}

/// What was read from the host. Every member keeps its own error: one unreadable source does not
/// hide the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub(crate) firmware: Result<Vec<Event>, String>,
    pub(crate) systemd: Result<Vec<Event>, String>,
    /// Live PCR values for 7, 11 and 15.
    pub(crate) live: Vec<(u32, Result<Sha256Digest, String>)>,
}

/// The PCRs Ruki replays.
pub(crate) const REPLAYED: [u32; 3] = [7, 11, 15];

impl Evidence {
    /// Reads the two logs and the live values below `root` (`/` on the host).
    pub(crate) fn read(root: &rukibootmgr::system::SystemRoot) -> Self {
        let firmware = std::fs::read(root.path(Path::new(FIRMWARE_LOG)))
            .map_err(|e| format!("{FIRMWARE_LOG}: {e}"))
            .and_then(|b| parse_firmware_log(&b));
        // A missing systemd log means no userspace measurement happened (not measured boot).
        let systemd = match std::fs::read_to_string(root.path(Path::new(SYSTEMD_LOG))) {
            Ok(t) => parse_systemd_log(&t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("{SYSTEMD_LOG}: {e}")),
        };
        let live = REPLAYED
            .iter()
            .map(|p| {
                let path = root.path(&Path::new(PCR_DIR).join(p.to_string()));
                let v = std::fs::read_to_string(&path)
                    .map_err(|e| format!("{}: {e}", path.display()))
                    .and_then(|t| {
                        parse_live_pcr(&t).ok_or_else(|| format!("{}: malformed", path.display()))
                    });
                (*p, v)
            })
            .collect();
        Self {
            firmware,
            systemd,
            live,
        }
    }

    /// All events (firmware first, then systemd), if both logs were read.
    pub(crate) fn events(&self) -> Result<Vec<Event>, String> {
        let mut all = self.firmware.clone()?;
        all.extend(self.systemd.clone()?);
        Ok(all)
    }

    /// The replay check of one PCR.
    pub(crate) fn check(&self, pcr: u32) -> PcrCheck {
        let live = match self.live.iter().find(|(p, _)| *p == pcr) {
            Some((_, Ok(v))) => *v,
            Some((_, Err(e))) => return PcrCheck::Unreadable(e.clone()),
            None => return PcrCheck::Unreadable(format!("PCR {pcr} not read")),
        };
        match self.events() {
            Ok(ev) => {
                let replayed = replay(pcr, &ev);
                if replayed == live {
                    PcrCheck::Consistent(live)
                } else {
                    PcrCheck::Mismatch { live, replayed }
                }
            }
            Err(e) => PcrCheck::Unreadable(e),
        }
    }

    /// The PCR 7 events as `(component, digest)` in log order (firmware log only: nothing else
    /// extends PCR 7).
    pub(crate) fn pcr7_components(&self) -> Result<Vec<(String, Sha256Digest)>, String> {
        Ok(self
            .firmware
            .clone()?
            .iter()
            .filter(|e| e.pcr == 7)
            .map(|e| (e.component(), e.digest))
            .collect())
    }
}

/// The result of replaying one PCR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PcrCheck {
    /// The replay equals the live value.
    Consistent(Sha256Digest),
    /// The logs do not explain the live value (an unlogged or lost measurement).
    Mismatch {
        live: Sha256Digest,
        replayed: Sha256Digest,
    },
    /// A log or the live value could not be read.
    Unreadable(String),
}

/// Whether the root volume's key was measured into PCR 15 in this boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// PCR 15 replays exactly and contains the root volume's `cryptsetup:` event.
    Verified { event: String },
    /// PCR 15 replays exactly and has **no** event for the root volume: the measurement did not
    /// happen (degraded protection).
    Missing,
    /// No reliable answer: replay mismatch or unreadable evidence. Never treated as verified.
    Unknown(String),
}

impl Verdict {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::Missing => "missing",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Whether `label` is systemd-cryptsetup's volume-key event for the volume `name` with LUKS UUID
/// `uuid` (`cryptsetup:<name>:<uuid>`).
pub(crate) fn is_volume_event(label: &str, name: &str, uuid: &str) -> bool {
    label
        .strip_prefix("cryptsetup:")
        .and_then(|r| r.strip_prefix(name))
        .and_then(|r| r.strip_prefix(':'))
        .is_some_and(|u| u.eq_ignore_ascii_case(uuid))
}

/// The root-measurement verdict for the volume `name`/`uuid`.
pub(crate) fn root_verdict(ev: &Evidence, name: &str, uuid: &str) -> Verdict {
    match ev.check(15) {
        PcrCheck::Consistent(_) => {}
        PcrCheck::Mismatch { live, replayed } => {
            return Verdict::Unknown(format!(
                "PCR 15 does not replay: live {live}, logs give {replayed}"
            ));
        }
        PcrCheck::Unreadable(e) => return Verdict::Unknown(e),
    }
    let Ok(events) = ev.events() else {
        return Verdict::Unknown("measurement logs unreadable".into());
    };
    let p15: Vec<&Event> = events.iter().filter(|e| e.pcr == 15).collect();
    match p15
        .iter()
        .position(|e| is_volume_event(&e.label, name, uuid))
    {
        // Anything measured into PCR 15 before the root volume would have made the unseal
        // window close earlier; the root volume must be the first PCR 15 event.
        Some(0) => Verdict::Verified {
            event: p15.first().map(|e| e.label.clone()).unwrap_or_default(),
        },
        Some(i) => Verdict::Unknown(format!(
            "the root volume was measured into PCR 15 after {i} other event(s)"
        )),
        None => Verdict::Missing,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn le32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    /// A crypto-agile log with a SHA-1 and a SHA-256 bank and the given (pcr, type, sha256, body)
    /// events (the SHA-1 digest is zeros).
    pub(crate) fn firmware_log(events: &[(u32, u32, [u8; 32], Vec<u8>)]) -> Vec<u8> {
        let mut spec = b"Spec ID Event03\0".to_vec();
        spec.extend(le32(0)); // platform class
        spec.extend([0, 2, 0, 2]); // minor, major, errata, uintn size
        spec.extend(le32(2));
        spec.extend(0x0004u16.to_le_bytes());
        spec.extend(20u16.to_le_bytes());
        spec.extend(TPM_ALG_SHA256.to_le_bytes());
        spec.extend(32u16.to_le_bytes());
        spec.push(0);
        let mut b = Vec::new();
        b.extend(le32(0));
        b.extend(le32(EV_NO_ACTION));
        b.extend([0u8; 20]);
        b.extend(le32(u32::try_from(spec.len()).unwrap_or(0)));
        b.extend(spec);
        for (pcr, ty, d, body) in events {
            b.extend(le32(*pcr));
            b.extend(le32(*ty));
            b.extend(le32(2));
            b.extend(0x0004u16.to_le_bytes());
            b.extend([0u8; 20]);
            b.extend(TPM_ALG_SHA256.to_le_bytes());
            b.extend(d);
            b.extend(le32(u32::try_from(body.len()).unwrap_or(0)));
            b.extend(body);
        }
        b
    }

    pub(crate) fn var_body(name: &str) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        let units: Vec<u16> = name.encode_utf16().collect();
        b.extend((units.len() as u64).to_le_bytes());
        b.extend(0u64.to_le_bytes());
        for u in units {
            b.extend(u.to_le_bytes());
        }
        b
    }

    fn d(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn firmware_log_events_and_pcr7_components() {
        let log = firmware_log(&[
            (
                7,
                EV_EFI_VARIABLE_DRIVER_CONFIG,
                d(1),
                var_body("SecureBoot"),
            ),
            (0, EV_NO_ACTION, d(9), b"StartupLocality\0\0".to_vec()),
            (7, EV_SEPARATOR, d(2), vec![0; 4]),
            (7, EV_EFI_VARIABLE_AUTHORITY, d(3), var_body("MokListRT")),
            (4, 0x8000_0003, d(4), vec![]),
        ]);
        let ev = parse_firmware_log(&log).unwrap_or_default();
        assert_eq!(ev.len(), 4, "EV_NO_ACTION is not an extend");
        let comps: Vec<String> = ev
            .iter()
            .filter(|e| e.pcr == 7)
            .map(Event::component)
            .collect();
        assert_eq!(
            comps,
            ["config:SecureBoot", "separator", "authority:MokListRT"]
        );
    }

    #[test]
    fn replay_is_the_sha256_chain() {
        let ev = vec![Event {
            source: Source::Systemd,
            pcr: 15,
            event_type: 0,
            digest: Sha256Digest::from_bytes(d(5)),
            label: String::new(),
        }];
        let mut buf = vec![0u8; 32];
        buf.extend(d(5));
        assert_eq!(replay(15, &ev), Sha256Digest::of_bytes(&buf));
        assert_eq!(replay(11, &ev), Sha256Digest::from_bytes([0; 32]));
    }

    #[test]
    fn malformed_logs_are_refused() {
        assert!(parse_firmware_log(b"").is_err());
        let mut log = firmware_log(&[(7, EV_SEPARATOR, d(2), vec![0; 4])]);
        log.truncate(log.len() - 2);
        assert!(parse_firmware_log(&log).is_err());
        assert!(parse_systemd_log("\u{1e}{\"pcr\":99,\"digests\":[]}").is_err());
        assert!(
            parse_systemd_log(
                "\u{1e}{\"pcr\":15,\"digests\":[{\"hashAlg\":\"sha256\",\"digest\":\"zz\"}]}"
            )
            .is_err()
        );
    }

    fn sd(pcr: u32, n: u8, label: &str) -> String {
        let hex: String = d(n).iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "\u{1e}{{\"pcr\":{pcr},\"digests\":[{{\"hashAlg\":\"sha256\",\"digest\":\"{hex}\"}}],\"content_type\":\"systemd\",\"content\":{{\"string\":\"{label}\"}}}}\n"
        )
    }

    fn evidence(systemd: &str, live15: Option<Sha256Digest>) -> Evidence {
        let sys = parse_systemd_log(systemd);
        let all = sys.clone().unwrap_or_default();
        let live = live15.unwrap_or_else(|| replay(15, &all));
        Evidence {
            firmware: Ok(Vec::new()),
            systemd: sys,
            live: vec![(15, Ok(live))],
        }
    }

    const NAME: &str = "luks-cfaebddf-8541-4fd6-952c-b86bb1810cc7";
    const UUID: &str = "cfaebddf-8541-4fd6-952c-b86bb1810cc7";

    #[test]
    fn verdict_verified_only_when_the_replay_matches_and_root_is_first() {
        let log = format!(
            "{}{}",
            sd(15, 1, &format!("cryptsetup:{NAME}:{UUID}")),
            sd(15, 2, "machine-id:abc")
        );
        assert!(matches!(
            root_verdict(&evidence(&log, None), NAME, UUID),
            Verdict::Verified { .. }
        ));
        // The same log but a live value the log does not explain: unknown, never verified.
        let wrong = Sha256Digest::from_bytes(d(7));
        assert!(matches!(
            root_verdict(&evidence(&log, Some(wrong)), NAME, UUID),
            Verdict::Unknown(_)
        ));
    }

    #[test]
    fn verdict_missing_and_late_measurement() {
        let only_machine = sd(15, 2, "machine-id:abc");
        assert_eq!(
            root_verdict(&evidence(&only_machine, None), NAME, UUID),
            Verdict::Missing
        );
        let late = format!(
            "{only_machine}{}",
            sd(15, 1, &format!("cryptsetup:{NAME}:{UUID}"))
        );
        assert!(matches!(
            root_verdict(&evidence(&late, None), NAME, UUID),
            Verdict::Unknown(_)
        ));
        let other_volume = sd(15, 1, &format!("cryptsetup:luks-other:{UUID}"));
        assert_eq!(
            root_verdict(&evidence(&other_volume, None), NAME, UUID),
            Verdict::Missing
        );
    }

    #[test]
    fn unreadable_evidence_is_unknown() {
        let ev = Evidence {
            firmware: Err("no log".into()),
            systemd: Ok(Vec::new()),
            live: vec![(15, Ok(Sha256Digest::from_bytes([0; 32])))],
        };
        assert!(matches!(root_verdict(&ev, NAME, UUID), Verdict::Unknown(_)));
    }

    #[test]
    fn live_pcr_parsing_accepts_sysfs_format() {
        let up = "8A68F6D8A4DFB5B804200884808CB56764D70E36027DAA2D963B231598D409AE\n";
        assert!(parse_live_pcr(up).is_some());
        assert!(parse_live_pcr("xyz").is_none());
    }
}
