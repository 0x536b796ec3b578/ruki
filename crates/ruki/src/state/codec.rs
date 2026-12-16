//! The on-disk text format of the ledger and of journal intents.
//!
//! ```text
//! ruki-ledger 1
//! generation <n>
//! build id=<32 hex> kver=<kver> state=<state> [esp=…] [sha256=…] [size=…] [entry=…] [entry_bytes=…] [boot_id=…] [kernel_removed=1] [inputs=<sha256>] [cert=<sha256>] [profile=tpm2]
//! failure kver=<kver> stage=<code> code=<code> [build=<32 hex>] [inputs=<sha256>]
//! tpm luks=<uuid> [recovery_slot=<n>] [recovery_proven=<unix s>] [tpm_slot=<n>] [pcrs=7+15] [pin=1] [pcr7=<sha256>] [pcr7_events=<component>:<sha256>,…] [boot=<boot id>] [srk=<sha256>] [pending=<op>] [pre_slots=<n>,…]
//! signer cert=<sha256> hardened=0|1 phase=staged|active|retired
//! checksum <sha256 of every preceding byte>
//!
//! ruki-intent 1
//! seq <n>
//! intent kind=install|create_entry|stage_next|set_order|retire|build build=<32 hex> <fields>
//! checksum <sha256 of every preceding byte>
//! ```
//!
//! Optional fields keep the version at 1: older ledgers still decode, and an older binary
//! refuses a ledger that uses them. Unknown or duplicate keys, a bad checksum, an unknown
//! version, a malformed value or a duplicate build id make the whole document corrupt.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rukibldr::{BuildId, KernelRelease, Sha256Digest};

use super::intent::Intent;
use super::model::{
    BootId, BuildRecord, BuildState, Code, EspPath, FailureRecord, Ledger, SignerPhase,
    SignerRecord, TpmPending, TpmRecord,
};

/// First line of a ledger.
pub(crate) const LEDGER_MAGIC: &str = "ruki-ledger 1";
/// First line of an intent file.
pub(crate) const INTENT_MAGIC: &str = "ruki-intent 1";

/// Why a document could not be decoded (it is then treated as corrupt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corrupt {
    /// 1-based line number (0 for whole-document problems).
    pub line: usize,
    /// What is wrong.
    pub reason: String,
}

impl std::fmt::Display for Corrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (line {})", self.reason, self.line)
    }
}

impl std::error::Error for Corrupt {}

fn corrupt(line: usize, reason: impl Into<String>) -> Corrupt {
    Corrupt {
        line,
        reason: reason.into(),
    }
}

/// Characters allowed in a value.
fn safe_value(v: &str) -> bool {
    !v.is_empty()
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'+' | b'-' | b':' | b',' | b'\\')
        })
}

/// A `key=value` line builder that refuses unsafe values.
struct Line(String);

impl Line {
    fn new(keyword: &str) -> Self {
        Self(keyword.to_owned())
    }

    fn field(&mut self, key: &str, value: &str) -> Result<(), String> {
        if !safe_value(value) {
            return Err(format!("unsafe value for {key}: {value:?}"));
        }
        let _ = write!(self.0, " {key}={value}");
        Ok(())
    }

    fn opt(&mut self, key: &str, value: Option<String>) -> Result<(), String> {
        value.map_or(Ok(()), |v| self.field(key, &v))
    }
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair.as_slice()).ok()?;
            if text.bytes().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

/// Four uppercase hex digits, as boot entries are named (`Boot0005`).
pub(crate) fn index_text(i: u16) -> String {
    format!("{i:04X}")
}

fn parse_index(s: &str) -> Option<u16> {
    (s.len() == 4
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)))
    .then(|| u16::from_str_radix(s, 16).ok())
    .flatten()
}

fn order_text(order: &[u16]) -> String {
    if order.is_empty() {
        return "-".to_owned();
    }
    order
        .iter()
        .map(|i| index_text(*i))
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_order(s: &str) -> Option<Vec<u16>> {
    if s == "-" {
        return Some(Vec::new());
    }
    s.split(',').map(parse_index).collect()
}

/// Appends the checksum line over everything written so far.
fn seal(mut body: String) -> String {
    let digest = Sha256Digest::of_bytes(body.as_bytes());
    let _ = writeln!(body, "checksum {digest}");
    body
}

/// Checks the magic and the trailing checksum; returns the lines between them (with their
/// 1-based numbers).
fn unseal<'a>(text: &'a str, magic: &str) -> Result<Vec<(usize, &'a str)>, Corrupt> {
    if !text.ends_with('\n') {
        return Err(corrupt(0, "missing final newline (truncated)"));
    }
    // Canonical framing only: exactly one final newline, no carriage returns (`str::lines`
    // would otherwise silently accept `\r\n`).
    if text.ends_with("\n\n") || text.contains('\r') {
        return Err(corrupt(0, "non-canonical line framing"));
    }
    let body_end = text
        .trim_end_matches('\n')
        .rfind('\n')
        .map(|i| i.saturating_add(1))
        .ok_or_else(|| corrupt(0, "no checksum line"))?;
    let (body, last) = text.split_at(body_end);
    let expected = last
        .trim_end_matches('\n')
        .strip_prefix("checksum ")
        .ok_or_else(|| corrupt(0, "last line is not a checksum"))?;
    let actual = Sha256Digest::of_bytes(body.as_bytes()).to_string();
    if expected != actual {
        return Err(corrupt(0, "checksum mismatch"));
    }
    let mut lines = body
        .lines()
        .enumerate()
        .map(|(i, l)| (i.saturating_add(1), l));
    match lines.next() {
        Some((_, l)) if l == magic => {}
        Some((n, l)) => return Err(corrupt(n, format!("unsupported header {l:?}"))),
        None => return Err(corrupt(0, "empty document")),
    }
    Ok(lines.collect())
}

/// Splits `keyword k=v k=v …` into the fields, refusing duplicates and unsafe values.
fn fields(n: usize, rest: &str) -> Result<BTreeMap<&str, &str>, Corrupt> {
    let mut map = BTreeMap::new();
    for part in rest.split(' ').filter(|p| !p.is_empty()) {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| corrupt(n, format!("field without '=': {part:?}")))?;
        if !safe_value(v) {
            return Err(corrupt(n, format!("unsafe value for {k}")));
        }
        if map.insert(k, v).is_some() {
            return Err(corrupt(n, format!("duplicate field {k}")));
        }
    }
    Ok(map)
}

/// Takes a required field.
fn take<'a>(n: usize, m: &mut BTreeMap<&str, &'a str>, k: &str) -> Result<&'a str, Corrupt> {
    m.remove(k)
        .ok_or_else(|| corrupt(n, format!("missing field {k}")))
}

/// A canonical unsigned decimal: digits only, no sign, no leading zero (except `0`).
fn canonical_u64(v: &str) -> Option<u64> {
    let canonical =
        !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'));
    canonical.then(|| v.parse::<u64>().ok()).flatten()
}

fn parse<T>(n: usize, k: &str, v: &str, f: impl FnOnce(&str) -> Option<T>) -> Result<T, Corrupt> {
    f(v).ok_or_else(|| corrupt(n, format!("invalid value for {k}: {v:?}")))
}

fn no_extra(n: usize, m: &BTreeMap<&str, &str>) -> Result<(), Corrupt> {
    match m.keys().next() {
        Some(k) => Err(corrupt(n, format!("unknown field {k}"))),
        None => Ok(()),
    }
}

/// Encodes a ledger.
///
/// # Errors
///
/// A description if a value cannot be represented safely (a programming error: every type
/// is validated on construction, so this is defence in depth).
pub fn encode_ledger(ledger: &Ledger) -> Result<String, String> {
    let mut out = String::new();
    let _ = writeln!(out, "{LEDGER_MAGIC}");
    let _ = writeln!(out, "generation {}", ledger.generation);
    if ledger.disabled {
        let _ = writeln!(out, "disabled");
    }
    for r in ledger.records() {
        let mut l = Line::new("build");
        l.field("id", &r.id.to_string())?;
        l.field("kver", r.kver.as_str())?;
        l.field("state", r.state.as_str())?;
        l.opt("esp", r.esp_path.as_ref().map(ToString::to_string))?;
        l.opt("sha256", r.sha256.as_ref().map(ToString::to_string))?;
        l.opt("size", r.size.map(|s| s.to_string()))?;
        l.opt("entry", r.entry.map(index_text))?;
        l.opt("entry_bytes", r.entry_bytes.as_deref().map(hex))?;
        l.opt("boot_id", r.boot_id.as_ref().map(ToString::to_string))?;
        if r.kernel_removed {
            l.field("kernel_removed", "1")?;
        }
        l.opt("inputs", r.inputs.as_ref().map(ToString::to_string))?;
        l.opt("cert", r.cert.as_ref().map(ToString::to_string))?;
        if r.tpm_profile {
            l.field("profile", "tpm2")?;
        }
        let _ = writeln!(out, "{}", l.0);
    }
    for f in ledger.failures() {
        let mut l = Line::new("failure");
        l.field("kver", f.kver.as_str())?;
        l.field("stage", f.stage.as_str())?;
        l.field("code", f.code.as_str())?;
        l.opt("build", f.build.as_ref().map(ToString::to_string))?;
        l.opt("inputs", f.inputs.as_ref().map(ToString::to_string))?;
        let _ = writeln!(out, "{}", l.0);
    }
    if let Some(t) = &ledger.tpm {
        let mut l = Line::new("tpm");
        l.field("luks", &t.luks_uuid)?;
        l.opt("recovery_slot", t.recovery_slot.map(|v| v.to_string()))?;
        l.opt("recovery_proven", t.recovery_proven.map(|v| v.to_string()))?;
        l.opt("tpm_slot", t.tpm_slot.map(|v| v.to_string()))?;
        l.opt("pcrs", t.pcrs.clone())?;
        if t.pin {
            l.field("pin", "1")?;
        }
        l.opt("pcr7", t.pcr7.as_ref().map(ToString::to_string))?;
        if !t.pcr7_events.is_empty() {
            let v: Vec<String> = t
                .pcr7_events
                .iter()
                .map(|(c, d)| format!("{c}:{d}"))
                .collect();
            l.field("pcr7_events", &v.join(","))?;
        }
        l.opt("boot", t.boot_id.as_ref().map(ToString::to_string))?;
        l.opt("srk", t.srk.as_ref().map(ToString::to_string))?;
        l.opt("pending", t.pending.map(|p| p.as_str().to_owned()))?;
        if !t.pre_slots.is_empty() {
            let v: Vec<String> = t.pre_slots.iter().map(ToString::to_string).collect();
            l.field("pre_slots", &v.join(","))?;
        }
        let _ = writeln!(out, "{}", l.0);
    }
    for sg in ledger.signers() {
        let mut l = Line::new("signer");
        l.field("cert", &sg.cert.to_string())?;
        l.field("hardened", if sg.hardened { "1" } else { "0" })?;
        l.field("phase", sg.phase.as_str())?;
        let _ = writeln!(out, "{}", l.0);
    }
    Ok(seal(out))
}

fn canonical_u32(v: &str) -> Option<u32> {
    canonical_u64(v).and_then(|n| u32::try_from(n).ok())
}

fn u32_list(v: &str) -> Option<Vec<u32>> {
    v.split(',').map(canonical_u32).collect()
}

fn component_list(v: &str) -> Option<Vec<(String, Sha256Digest)>> {
    v.split(',')
        .map(|item| {
            let (c, d) = item.rsplit_once(':')?;
            let ok = !c.is_empty()
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_'));
            ok.then_some(())?;
            Some((c.to_owned(), d.parse::<Sha256Digest>().ok()?))
        })
        .collect()
}

fn decode_tpm(n: usize, rest: &str) -> Result<TpmRecord, Corrupt> {
    let mut m = fields(n, rest)?;
    let mut t = TpmRecord {
        luks_uuid: parse(n, "luks", take(n, &mut m, "luks")?, |v| {
            crate::config::is_canonical_uuid(v).then(|| v.to_owned())
        })?,
        ..TpmRecord::default()
    };
    if let Some(v) = m.remove("recovery_slot") {
        t.recovery_slot = Some(parse(n, "recovery_slot", v, canonical_u32)?);
    }
    if let Some(v) = m.remove("recovery_proven") {
        t.recovery_proven = Some(parse(n, "recovery_proven", v, canonical_u64)?);
    }
    if let Some(v) = m.remove("tpm_slot") {
        t.tpm_slot = Some(parse(n, "tpm_slot", v, canonical_u32)?);
    }
    if let Some(v) = m.remove("pcrs") {
        t.pcrs = Some(parse(n, "pcrs", v, |v| {
            v.split('+')
                .all(|p| canonical_u32(p).is_some_and(|p| p < 24))
                .then(|| v.to_owned())
        })?);
    }
    if let Some(v) = m.remove("pin") {
        t.pin = parse(n, "pin", v, |v| (v == "1").then_some(true))?;
    }
    if let Some(v) = m.remove("pcr7") {
        t.pcr7 = Some(parse(n, "pcr7", v, |v| v.parse::<Sha256Digest>().ok())?);
    }
    if let Some(v) = m.remove("pcr7_events") {
        t.pcr7_events = parse(n, "pcr7_events", v, component_list)?;
    }
    if let Some(v) = m.remove("srk") {
        t.srk = Some(parse(n, "srk", v, |v| v.parse::<Sha256Digest>().ok())?);
    }
    if let Some(v) = m.remove("boot") {
        t.boot_id = Some(parse(n, "boot", v, |v| v.parse::<BootId>().ok())?);
    }
    if let Some(v) = m.remove("pending") {
        t.pending = Some(parse(n, "pending", v, |v| v.parse::<TpmPending>().ok())?);
    }
    if let Some(v) = m.remove("pre_slots") {
        t.pre_slots = parse(n, "pre_slots", v, u32_list)?;
    }
    no_extra(n, &m)?;
    Ok(t)
}

fn decode_signer(n: usize, rest: &str) -> Result<SignerRecord, Corrupt> {
    let mut m = fields(n, rest)?;
    let s = SignerRecord {
        cert: parse(n, "cert", take(n, &mut m, "cert")?, |v| {
            v.parse::<Sha256Digest>().ok()
        })?,
        hardened: parse(n, "hardened", take(n, &mut m, "hardened")?, |v| match v {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        })?,
        phase: parse(n, "phase", take(n, &mut m, "phase")?, |v| {
            v.parse::<SignerPhase>().ok()
        })?,
    };
    no_extra(n, &m)?;
    Ok(s)
}

/// Decodes a ledger.
///
/// # Errors
///
/// [`Corrupt`] for any deviation from the format.
pub fn decode_ledger(text: &str) -> Result<Ledger, Corrupt> {
    let lines = unseal(text, LEDGER_MAGIC)?;
    let mut iter = lines.into_iter();
    let generation = match iter.next() {
        Some((n, l)) => {
            let g = l
                .strip_prefix("generation ")
                .ok_or_else(|| corrupt(n, "expected the generation line"))?;
            parse(n, "generation", g, canonical_u64)?
        }
        None => return Err(corrupt(0, "missing generation")),
    };
    let mut ledger = Ledger::new();
    ledger.generation = generation;
    for (n, l) in iter {
        if l == "disabled" {
            if ledger.disabled {
                return Err(corrupt(n, "duplicate disabled line"));
            }
            ledger.disabled = true;
            continue;
        }
        if let Some(rest) = l.strip_prefix("tpm ") {
            if ledger.tpm.is_some() {
                return Err(corrupt(n, "duplicate tpm line"));
            }
            ledger.tpm = Some(Box::new(decode_tpm(n, rest)?));
            continue;
        }
        if let Some(rest) = l.strip_prefix("signer ") {
            let sg = decode_signer(n, rest)?;
            if ledger.signer(&sg.cert).is_some() {
                return Err(corrupt(n, format!("duplicate signer {}", sg.cert)));
            }
            ledger.set_signer(sg);
            continue;
        }
        if let Some(rest) = l.strip_prefix("failure ") {
            let f = decode_failure(n, rest)?;
            if ledger.failure(&f.kver).is_some() {
                return Err(corrupt(n, format!("duplicate failure for {}", f.kver)));
            }
            ledger.set_failure(f);
            continue;
        }
        let rest = l
            .strip_prefix("build ")
            .ok_or_else(|| corrupt(n, format!("unexpected line {l:?}")))?;
        let mut m = fields(n, rest)?;
        let id = parse(n, "id", take(n, &mut m, "id")?, |v| {
            v.parse::<BuildId>().ok()
        })?;
        let kver = parse(n, "kver", take(n, &mut m, "kver")?, |v| {
            v.parse::<KernelRelease>().ok()
        })?;
        let state = parse(n, "state", take(n, &mut m, "state")?, |v| {
            v.parse::<BuildState>().ok()
        })?;
        let mut r = BuildRecord::new(id, kver, state);
        if let Some(v) = m.remove("esp") {
            r.esp_path = Some(parse(n, "esp", v, |v| v.parse::<EspPath>().ok())?);
        }
        if let Some(v) = m.remove("sha256") {
            r.sha256 = Some(parse(n, "sha256", v, |v| v.parse::<Sha256Digest>().ok())?);
        }
        if let Some(v) = m.remove("size") {
            r.size = Some(parse(n, "size", v, canonical_u64)?);
        }
        if let Some(v) = m.remove("entry") {
            r.entry = Some(parse(n, "entry", v, parse_index)?);
        }
        if let Some(v) = m.remove("entry_bytes") {
            r.entry_bytes = Some(parse(n, "entry_bytes", v, unhex)?);
        }
        if let Some(v) = m.remove("boot_id") {
            r.boot_id = Some(parse(n, "boot_id", v, |v| v.parse::<BootId>().ok())?);
        }
        if let Some(v) = m.remove("kernel_removed") {
            r.kernel_removed = parse(n, "kernel_removed", v, |v| (v == "1").then_some(true))?;
        }
        if let Some(v) = m.remove("inputs") {
            r.inputs = Some(parse(n, "inputs", v, |v| v.parse::<Sha256Digest>().ok())?);
        }
        if let Some(v) = m.remove("cert") {
            r.cert = Some(parse(n, "cert", v, |v| v.parse::<Sha256Digest>().ok())?);
        }
        if let Some(v) = m.remove("profile") {
            r.tpm_profile = parse(n, "profile", v, |v| (v == "tpm2").then_some(true))?;
        }
        no_extra(n, &m)?;
        ledger.insert(r).map_err(|e| corrupt(n, e.to_string()))?;
    }
    Ok(ledger)
}

fn decode_failure(n: usize, rest: &str) -> Result<FailureRecord, Corrupt> {
    let mut m = fields(n, rest)?;
    let code = |v: &str| v.parse::<Code>().ok();
    let f = FailureRecord {
        kver: parse(n, "kver", take(n, &mut m, "kver")?, |v| {
            v.parse::<KernelRelease>().ok()
        })?,
        stage: parse(n, "stage", take(n, &mut m, "stage")?, code)?,
        code: parse(n, "code", take(n, &mut m, "code")?, code)?,
        build: match m.remove("build") {
            Some(v) => Some(parse(n, "build", v, |v| v.parse::<BuildId>().ok())?),
            None => None,
        },
        inputs: match m.remove("inputs") {
            Some(v) => Some(parse(n, "inputs", v, |v| v.parse::<Sha256Digest>().ok())?),
            None => None,
        },
    };
    no_extra(n, &m)?;
    Ok(f)
}

/// Encodes an intent with its sequence number.
///
/// # Errors
///
/// As [`encode_ledger`].
pub fn encode_intent(seq: u64, intent: &Intent) -> Result<String, String> {
    let mut out = String::new();
    let _ = writeln!(out, "{INTENT_MAGIC}");
    let _ = writeln!(out, "seq {seq}");
    let mut l = Line::new("intent");
    l.field("kind", intent.kind())?;
    l.field("build", &intent.build().to_string())?;
    match intent {
        Intent::Install {
            tmp,
            final_path,
            sha256,
            ..
        } => {
            l.field("tmp", tmp.as_str())?;
            l.field("final", final_path.as_str())?;
            l.field("sha256", &sha256.to_string())?;
        }
        Intent::CreateEntry { index, bytes, .. } => {
            l.field("index", &index_text(*index))?;
            l.field("bytes", &hex(bytes))?;
        }
        Intent::StageNext { index, boot_id, .. } => {
            l.field("index", &index_text(*index))?;
            l.field("boot_id", boot_id.as_str())?;
        }
        Intent::SetOrder {
            old, new, rejects, ..
        } => {
            l.field("old", &order_text(old))?;
            l.field("new", &order_text(new))?;
            l.opt("rejects", rejects.map(|b| b.to_string()))?;
        }
        Intent::Retire { index, file, .. } => {
            l.opt("index", index.map(index_text))?;
            l.opt("file", file.as_ref().map(ToString::to_string))?;
        }
        Intent::Build { kver, inputs, .. } => {
            l.field("kver", kver.as_str())?;
            l.field("inputs", &inputs.to_string())?;
        }
    }
    let _ = writeln!(out, "{}", l.0);
    Ok(seal(out))
}

/// Decodes an intent file into its sequence number and intent.
///
/// # Errors
///
/// [`Corrupt`] for any deviation from the format.
pub fn decode_intent(text: &str) -> Result<(u64, Intent), Corrupt> {
    let lines = unseal(text, INTENT_MAGIC)?;
    let [(n1, seq_line), (n, line)] = lines.as_slice() else {
        return Err(corrupt(0, "expected exactly a seq line and an intent line"));
    };
    let seq = parse(
        *n1,
        "seq",
        seq_line.strip_prefix("seq ").unwrap_or_default(),
        canonical_u64,
    )?;
    let n = *n;
    let rest = line
        .strip_prefix("intent ")
        .ok_or_else(|| corrupt(n, "expected the intent line"))?;
    let mut m = fields(n, rest)?;
    let kind = take(n, &mut m, "kind")?;
    let build = parse(n, "build", take(n, &mut m, "build")?, |v| {
        v.parse::<BuildId>().ok()
    })?;
    let index = |m: &mut BTreeMap<&str, &str>| -> Result<u16, Corrupt> {
        parse(n, "index", take(n, m, "index")?, parse_index)
    };
    let intent = match kind {
        "install" => Intent::Install {
            build,
            tmp: parse(n, "tmp", take(n, &mut m, "tmp")?, |v| {
                v.parse::<EspPath>().ok()
            })?,
            final_path: parse(n, "final", take(n, &mut m, "final")?, |v| {
                v.parse::<EspPath>().ok()
            })?,
            sha256: parse(n, "sha256", take(n, &mut m, "sha256")?, |v| {
                v.parse::<Sha256Digest>().ok()
            })?,
        },
        "create_entry" => Intent::CreateEntry {
            build,
            index: index(&mut m)?,
            bytes: parse(n, "bytes", take(n, &mut m, "bytes")?, unhex)?,
        },
        "stage_next" => Intent::StageNext {
            build,
            index: index(&mut m)?,
            boot_id: parse(n, "boot_id", take(n, &mut m, "boot_id")?, |v| {
                v.parse::<BootId>().ok()
            })?,
        },
        "set_order" => Intent::SetOrder {
            build,
            old: parse(n, "old", take(n, &mut m, "old")?, parse_order)?,
            new: parse(n, "new", take(n, &mut m, "new")?, parse_order)?,
            rejects: match m.remove("rejects") {
                Some(v) => Some(parse(n, "rejects", v, |v| v.parse::<BuildId>().ok())?),
                None => None,
            },
        },
        "retire" => Intent::Retire {
            build,
            index: match m.remove("index") {
                Some(v) => Some(parse(n, "index", v, parse_index)?),
                None => None,
            },
            file: match m.remove("file") {
                Some(v) => Some(parse(n, "file", v, |v| v.parse::<EspPath>().ok())?),
                None => None,
            },
        },
        "build" => Intent::Build {
            build,
            kver: parse(n, "kver", take(n, &mut m, "kver")?, |v| {
                v.parse::<KernelRelease>().ok()
            })?,
            inputs: parse(n, "inputs", take(n, &mut m, "inputs")?, |v| {
                v.parse::<Sha256Digest>().ok()
            })?,
        },
        other => return Err(corrupt(n, format!("unknown intent kind {other:?}"))),
    };
    no_extra(n, &m)?;
    Ok((seq, intent))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> BuildId {
        format!("{n:032x}").parse().unwrap()
    }

    fn sample() -> Ledger {
        let mut l = Ledger::new();
        l.generation = 7;
        let mut r = BuildRecord::new(
            id(1),
            "7.3.6-300.fc45.x86_64".parse().unwrap(),
            BuildState::Good,
        );
        r.esp_path = Some(
            "\\EFI\\ruki\\t-7.3.6-300.fc45.x86_64-01.efi"
                .parse()
                .unwrap(),
        );
        r.sha256 = Some(Sha256Digest::of_bytes(b"uki"));
        r.size = Some(67_801_992);
        r.entry = Some(5);
        r.entry_bytes = Some(vec![1, 0, 0, 0, 0xab]);
        r.boot_id = Some("1fff0f3f-32fc-4732-a9a5-61d0abb96e33".parse().unwrap());
        r.kernel_removed = true;
        l.insert(r).unwrap();
        l.insert(BuildRecord::new(
            id(2),
            "7.3.7-300.fc45.x86_64".parse().unwrap(),
            BuildState::Built,
        ))
        .unwrap();
        l
    }

    #[test]
    fn ledger_round_trips() {
        let l = sample();
        let text = encode_ledger(&l).unwrap();
        assert!(text.starts_with("ruki-ledger 1\ngeneration 7\nbuild id="));
        assert!(text.contains(" entry=0005 "));
        assert_eq!(decode_ledger(&text).unwrap(), l);
        assert_eq!(
            decode_ledger(&encode_ledger(&Ledger::new()).unwrap()).unwrap(),
            Ledger::new()
        );
        // The disabled marker is a line of its own, present only when set.
        assert!(!text.contains("\ndisabled\n"));
        let mut d = sample();
        d.disabled = true;
        let t = encode_ledger(&d).unwrap();
        assert!(t.contains("\ngeneration 7\ndisabled\n"));
        assert_eq!(decode_ledger(&t).unwrap(), d);
    }

    #[test]
    fn any_single_byte_change_or_truncation_is_detected() {
        let text = encode_ledger(&sample()).unwrap();
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            let mut b = bytes.to_vec();
            b[i] ^= 0x01;
            if let Ok(t) = String::from_utf8(b) {
                assert!(decode_ledger(&t).is_err(), "flip at {i}");
            }
        }
        for cut in 0..bytes.len() {
            assert!(decode_ledger(&text[..cut]).is_err(), "cut at {cut}");
        }
        assert!(
            decode_ledger(&format!("{text}\n")).is_err(),
            "extra final newline"
        );
    }

    #[test]
    fn resealed_but_invalid_documents_are_refused() {
        let reseal = |body: &str| seal(body.to_owned());
        let id1 = id(1);
        let cases = [
            "ruki-ledger 2\ngeneration 0\n".to_owned(),
            "ruki-ledger 1\n".to_owned(),
            "ruki-ledger 1\ngeneration 01\n".to_owned(),
            format!("ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built color=red\n"),
            format!("ruki-ledger 1\ngeneration 1\nbuild id={id1} id={id1} kver=7.3 state=built\n"),
            format!("ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=building\n"),
            format!(
                "ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built\nbuild id={id1} kver=7.3 state=built\n"
            ),
            format!("ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built entry=5\n"),
            format!(
                "ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built entry_bytes=ABCD\n"
            ),
            format!(
                "ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built esp=\\EFI\\fedora\\x.efi\n"
            ),
            format!(
                "ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built kernel_removed=0\n"
            ),
            "ruki-ledger 1\ngeneration 1\nbuild kver=7.3 state=built\n".to_owned(),
            "ruki-ledger 1\ngeneration +1\n".to_owned(),
            "ruki-ledger 1\ngeneration 1\r\n".to_owned(),
            format!("ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built size=+3\n"),
            format!("ruki-ledger 1\ngeneration 1\nbuild id={id1} kver=7.3 state=built size=03\n"),
            format!("ruki-ledger 1\ngeneration 1\nrecord id={id1}\n"),
        ];
        for c in cases {
            assert!(decode_ledger(&reseal(&c)).is_err(), "{c}");
        }
    }

    #[test]
    fn intents_round_trip() {
        let intents = [
            Intent::Install {
                build: id(3),
                tmp: "\\EFI\\ruki\\.tmp-03".parse().unwrap(),
                final_path: "\\EFI\\ruki\\x-03.efi".parse().unwrap(),
                sha256: Sha256Digest::of_bytes(b"x"),
            },
            Intent::CreateEntry {
                build: id(3),
                index: 0x000a,
                bytes: vec![0, 1, 2],
            },
            Intent::StageNext {
                build: id(3),
                index: 5,
                boot_id: "1fff0f3f-32fc-4732-a9a5-61d0abb96e33".parse().unwrap(),
            },
            Intent::SetOrder {
                build: id(3),
                old: vec![4, 3],
                new: vec![5, 4, 3],
                rejects: None,
            },
            Intent::SetOrder {
                build: id(3),
                old: vec![],
                new: vec![5],
                rejects: Some(id(4)),
            },
            Intent::Retire {
                build: id(3),
                index: Some(5),
                file: None,
            },
            Intent::Retire {
                build: id(3),
                index: None,
                file: Some("\\EFI\\ruki\\x-03.efi".parse().unwrap()),
            },
        ];
        for (seq, i) in intents.iter().enumerate() {
            let text = encode_intent(seq as u64, i).unwrap();
            assert_eq!(
                decode_intent(&text).unwrap(),
                (seq as u64, i.clone()),
                "{text}"
            );
        }
        assert!(
            decode_intent(&seal(
                "ruki-intent 1\nseq 1\nintent kind=reboot build=00\n".into()
            ))
            .is_err()
        );
    }

    #[test]
    fn inputs_and_failure_lines_round_trip_and_are_strict() {
        let mut l = sample();
        let mut r = BuildRecord::new(
            id(9),
            "7.3.6-300.fc45.x86_64".parse().unwrap(),
            BuildState::Signed,
        );
        r.inputs = Some(Sha256Digest::of_bytes(b"inputs"));
        l.insert(r).unwrap();
        l.set_failure(FailureRecord {
            kver: "7.3.7-300.fc45.x86_64".parse().unwrap(),
            stage: "trust".parse().unwrap(),
            code: "cert_not_enrolled".parse().unwrap(),
            build: None,
            inputs: None,
        });
        l.set_failure(FailureRecord {
            kver: "7.3.6-300.fc45.x86_64".parse().unwrap(),
            stage: "build".parse().unwrap(),
            code: "dracut_failed".parse().unwrap(),
            build: Some(id(9)),
            inputs: Some(Sha256Digest::of_bytes(b"inputs")),
        });
        let text = encode_ledger(&l).unwrap();
        assert!(text.contains(" inputs="));
        assert!(text.contains(
            "\nfailure kver=7.3.6-300.fc45.x86_64 stage=build code=dracut_failed build="
        ));
        assert_eq!(decode_ledger(&text).unwrap(), l);
        // A ledger written before the additions still decodes.
        let old = encode_ledger(&sample()).unwrap();
        assert!(!old.contains("inputs=") && !old.contains("failure "));
        assert_eq!(decode_ledger(&old).unwrap(), sample());
        // Duplicate failure lines, bad codes and unknown failure fields are corrupt.
        let body = "ruki-ledger 1\ngeneration 1\nfailure kver=7.3 stage=build code=x\n";
        for bad in [
            format!("{body}failure kver=7.3 stage=build code=y\n"),
            "ruki-ledger 1\ngeneration 1\nfailure kver=7.3 stage=Build code=x\n".to_owned(),
            "ruki-ledger 1\ngeneration 1\nfailure kver=7.3 stage=build\n".to_owned(),
            "ruki-ledger 1\ngeneration 1\nfailure kver=7.3 stage=build code=x extra=1\n".to_owned(),
        ] {
            assert!(decode_ledger(&seal(bad.clone())).is_err(), "{bad}");
        }
        assert!(decode_ledger(&seal(body.to_owned())).is_ok());
    }

    #[test]
    fn the_build_intent_round_trips() {
        let i = Intent::Build {
            build: id(3),
            kver: "7.3.6-300.fc45.x86_64".parse().unwrap(),
            inputs: Sha256Digest::of_bytes(b"i"),
        };
        let text = encode_intent(4, &i).unwrap();
        assert_eq!(decode_intent(&text).unwrap(), (4, i.clone()));
        // Re-sealed with a valid checksum, so only the missing field can fail.
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("checksum "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(decode_intent(&seal(body.clone())).unwrap(), (4, i));
        let no_inputs = seal(body.replace(" inputs=", " x="));
        assert!(
            decode_intent(&no_inputs)
                .unwrap_err()
                .reason
                .contains("inputs")
        );
    }

    #[test]
    fn tpm_signer_and_build_profile_round_trip() {
        let mut l = sample();
        let d = |n: u8| Sha256Digest::from_bytes([n; 32]);
        l.tpm = Some(Box::new(TpmRecord {
            luks_uuid: "cfaebddf-8541-4fd6-952c-b86bb1810cc7".into(),
            recovery_slot: Some(2),
            recovery_proven: Some(1_797_000_000),
            tpm_slot: Some(3),
            pcrs: Some("7+15".into()),
            pin: true,
            pcr7: Some(d(1)),
            pcr7_events: vec![
                ("config:SecureBoot".into(), d(2)),
                ("authority:MokListRT".into(), d(3)),
                ("separator".into(), d(4)),
            ],
            pending: Some(TpmPending::Reseal),
            pre_slots: vec![0, 1, 3],
            boot_id: Some("1fff0f3f-32fc-4732-a9a5-61d0abb96e33".parse().unwrap()),
            srk: Some(d(7)),
        }));
        l.set_signer(SignerRecord {
            cert: d(5),
            hardened: true,
            phase: SignerPhase::Active,
        });
        l.set_signer(SignerRecord {
            cert: d(6),
            hardened: false,
            phase: SignerPhase::Retired,
        });
        let mut r = BuildRecord::new(
            id(9),
            "7.3.8-300.fc45.x86_64".parse().unwrap(),
            BuildState::Signed,
        );
        r.cert = Some(d(5));
        r.tpm_profile = true;
        assert!(l.insert(r).is_ok());
        let text = encode_ledger(&l).unwrap_or_default();
        assert!(text.contains(" profile=tpm2"));
        assert!(text.contains("\ntpm luks=cfaebddf-8541-4fd6-952c-b86bb1810cc7 "));
        assert_eq!(decode_ledger(&text), Ok(l));
    }

    #[test]
    fn malformed_tpm_lines_are_corrupt() {
        let base = encode_ledger(&sample()).unwrap_or_default();
        for bad in [
            "tpm luks=NOT-A-UUID",
            "tpm luks=cfaebddf-8541-4fd6-952c-b86bb1810cc7 pcrs=7+99",
            "tpm luks=cfaebddf-8541-4fd6-952c-b86bb1810cc7 pending=explode",
            "tpm luks=cfaebddf-8541-4fd6-952c-b86bb1810cc7 extra=1",
            "signer cert=00 hardened=1",
            "signer cert=0505050505050505050505050505050505050505050505050505050505050505 hardened=2 phase=active",
            "signer cert=0505050505050505050505050505050505050505050505050505050505050505 hardened=1",
        ] {
            let body: String = base
                .lines()
                .filter(|l| !l.starts_with("checksum"))
                .map(|l| format!("{l}\n"))
                .collect::<String>()
                + bad
                + "\n";
            assert!(decode_ledger(&seal(body)).is_err(), "{bad}");
        }
    }
}
