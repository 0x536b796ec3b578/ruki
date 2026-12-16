//! Human-readable output.
//!
//! Plain text only: no colour, no terminal control sequences, no success highlighting. Every
//! firmware-derived string passes through [`clean`]. Wording rules:
//!
//! - a file that could not be checked is never described as missing;
//! - a file that exists is never described as valid or verified.

use std::fmt::Write as _;

use rukibootmgr::Observation;
use rukibootmgr::devpath::DevicePathNode;
use rukibootmgr::firmware::FirmwareFlag;
use rukibootmgr::loadopt::{BootIndex, LoadOption, OptionalDataView};
use rukibootmgr::resolve::{PartitionInfo, SecondStageSource, SectorCheck};
use rukibootmgr::snapshot::BootSnapshot;
use rukibootmgr::system::FileStatus;

use crate::model::{
    Availability, Diagnostic, EntryView, Inspection, LedgerState, Relation, Scope, Severity,
    observation_detail, signature_text,
};
use crate::output::{self, Fields, Level, Line, Node, sentence};
use crate::report::{category_name, chain_stages, node_name, target_name};
use crate::text::{clean, hex};

/// Appends a line (infallible: writing to a `String`).
macro_rules! line {
    ($out:expr) => { $out.push('\n') };
    ($out:expr, $($arg:tt)*) => {{ let _ = writeln!($out, $($arg)*); }};
}

fn obs_text<T>(o: &Observation<T>, missing: &str, f: impl FnOnce(&T) -> String) -> String {
    match o {
        Observation::Present(v) => f(v),
        Observation::Missing => missing.to_owned(),
        other => format!("Unknown: {}", clean(&observation_detail(other))),
    }
}

/// What is wrong with a file, if anything.
fn file_remark(s: &FileStatus) -> String {
    match s {
        FileStatus::Present => String::new(),
        FileStatus::Missing => " (missing)".into(),
        FileStatus::Inaccessible(_) => " (not checked, needs root)".into(),
        FileStatus::Unknown(r) | FileStatus::Unsupported(r) => {
            format!(" (not checked: {})", clean(r))
        }
        _ => " (not checked)".into(),
    }
}

fn boot_variables(snap: &BootSnapshot) -> Fields {
    let idx = |i: &BootIndex| i.to_string();
    let mut f = Fields::default();
    f.add("BootCurrent", obs_text(&snap.boot_current, "Not set", idx))
        .add("BootNext", obs_text(&snap.boot_next, "Not set", idx))
        .add(
            "BootOrder",
            obs_text(&snap.boot_order, "Not set", |o| {
                if o.0.is_empty() {
                    "Empty".into()
                } else {
                    o.to_string()
                }
            }),
        );
    f
}

/// The most severe first. Files and state that only root can read are summarised in one line.
fn diagnostics(list: &[&Diagnostic], command: &str) -> String {
    let needs_root = |d: &Diagnostic| {
        d.code == "file_inaccessible"
            || (d.code == "state_ledger_unusable" && d.message.contains("Permission denied"))
    };
    let mut out: Vec<Line> = Vec::new();
    // Ruki's own state before the other boot entries.
    let mut list = list.to_vec();
    list.sort_by_key(|d| d.scope != Scope::Management);
    for severity in [Severity::Error, Severity::Warning, Severity::Info] {
        for d in list
            .iter()
            .filter(|d| d.severity == severity && !needs_root(d))
        {
            let level = match severity {
                Severity::Error => Level::Error,
                Severity::Warning => Level::Warning,
                Severity::Info => Level::Note,
            };
            out.push((level, sentence(&clean(&d.message))));
        }
    }
    if list.iter().any(|d| needs_root(d)) {
        out.push((
            Level::Note,
            format!("Some checks need root. Run `sudo ruki {command}`."),
        ));
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("\n{}", output::lines(&out))
    }
}

/// The diagnostics a list shows: its problems, not the facts it already prints.
fn problems<'a>(list: &[&'a Diagnostic]) -> Vec<&'a Diagnostic> {
    list.iter()
        .copied()
        .filter(|d| d.severity >= Severity::Warning)
        .collect()
}

fn flags(e: &EntryView) -> String {
    let mut f = Vec::new();
    match e.is_active() {
        Some(true) => f.push("Active".to_owned()),
        Some(false) => f.push("Inactive".to_owned()),
        None => f.push("Unreadable".to_owned()),
    }
    if let Some(Ok(lo)) = &e.record.load_option
        && lo.attributes.is_hidden()
    {
        f.push("hidden".into());
    }
    match e.is_current {
        Relation::Yes => f.push("booted".into()),
        Relation::Unknown => f.push("BootCurrent unknown".into()),
        Relation::No => {}
    }
    match e.is_next {
        Relation::Yes => f.push("next boot".into()),
        Relation::Unknown => f.push("BootNext unknown".into()),
        Relation::No => {}
    }
    match (e.in_order, e.order_position) {
        (Relation::Yes, Some(p)) => f.push(format!("#{} in boot order", p.saturating_add(1))),
        (Relation::Yes, None) => f.push("in boot order".into()),
        (Relation::No, _) => f.push("not in boot order".into()),
        (Relation::Unknown, _) => f.push("boot order unknown".into()),
    }
    f.join(", ")
}

fn partition_text(info: &PartitionInfo) -> String {
    let mounts = obs_text(&info.mounts, "mount point unknown", |ms| {
        if ms.is_empty() {
            return "not mounted".into();
        }
        ms.iter()
            .map(|m| clean(&m.mount_point.display().to_string()))
            .collect::<Vec<_>>()
            .join(", ")
    });
    format!("{} ({mounts})", clean(&info.block_device))
}

/// What the entry starts, as label and value pairs.
fn entry_target(e: &EntryView, detailed: bool) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let Some(r) = &e.resolution else {
        return out;
    };
    if r.file.is_none() {
        let (kind, detail) = target_name(&r.kind);
        let kind_text = match kind {
            "partition" => "Partition, default boot file".to_owned(),
            "firmware_application" => "Firmware application".to_owned(),
            "device" => "Device".to_owned(),
            other => sentence(&other.replace('_', " "))
                .trim_end_matches('.')
                .to_owned(),
        };
        out.push((
            "Target",
            match detail {
                Some(d) if !d.is_empty() => format!("{kind_text} ({})", clean(&d)),
                _ => kind_text,
            },
        ));
    }
    if let Some(p) = &r.partition {
        let sig = signature_text(&p.signature);
        out.push((
            "Partition",
            match &p.partition {
                Observation::Present(info) if detailed => {
                    format!("{}, {sig}", partition_text(info))
                }
                Observation::Present(info) => partition_text(info),
                Observation::Missing => format!("Not found ({sig})"),
                other => format!("Unknown: {} ({sig})", clean(&observation_detail(other))),
            },
        ));
        match &p.sector_check {
            SectorCheck::Encoded512OnLargerBlocks { logical_block_size } => out.push((
                "Geometry",
                format!("512-byte units on a disk with {logical_block_size}-byte blocks"),
            )),
            SectorCheck::Mismatch(m) => out.push((
                "Geometry",
                format!("Does not match the partition table: {}", clean(m)),
            )),
            SectorCheck::Unknown(m) if detailed => {
                out.push(("Geometry", format!("Not checked: {}", clean(m))));
            }
            _ => {}
        }
    }
    for (role, f, src) in chain_stages(r.file.as_ref(), r.chain.as_ref()) {
        out.push((
            if role == "loader" { "Loader" } else { "Starts" },
            format!(
                "{}{}{}",
                clean(&f.efi_path),
                if detailed && src == Some(SecondStageSource::ShimDefaultLoader) {
                    " (shim's default)"
                } else {
                    ""
                },
                file_remark(&f.status)
            ),
        ));
    }
    out
}

fn entry_header(e: &EntryView) -> String {
    match &e.record.load_option {
        Some(Ok(lo)) => format!("Boot{}  {}", e.index(), clean(&lo.description)),
        _ => format!("Boot{}", e.index()),
    }
}

fn entry_node(e: &EntryView) -> Node {
    let mut node = Node::new(entry_header(e), "");
    node.push(Node::new("Status", flags(e)));
    match &e.record.load_option {
        Some(Ok(_)) => {
            for (label, value) in entry_target(e, false) {
                node.push(Node::new(label, value));
            }
        }
        Some(Err(err)) => node.push(Node::new(
            "Error",
            format!("{} at byte {}", err.kind, err.offset),
        )),
        None => node.push(Node::new(
            "Error",
            obs_text(&e.record.raw, "The entry does not exist", |_| String::new()),
        )),
    }
    node
}

/// `ruki boot list`.
pub(crate) fn boot_list(i: &Inspection) -> String {
    let mut out = String::new();
    let diags = i.diagnostics_for(crate::list_scopes);
    if let Availability::Available = i.availability
        && let Some(snap) = &i.snapshot
    {
        out.push_str(&boot_variables(snap).render());
        for e in &i.entries {
            line!(out);
            out.push_str(&entry_node(e).render());
        }
    }
    out.push_str(&diagnostics(&problems(&diags), "boot list"));
    out.trim_start_matches('\n').to_owned()
}

fn hexdump(out: &mut String, data: &[u8]) {
    for (n, chunk) in data.chunks(16).enumerate() {
        let bytes: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        line!(out, "    {:04x}: {}", n.saturating_mul(16), bytes.join(" "));
    }
}

fn load_option_detail(out: &mut String, lo: &LoadOption) {
    let mut f = Fields::default();
    f.add("Description", clean(&lo.description))
        .add(
            "Attributes",
            format!(
                "{:#010x} ({})",
                lo.attributes.0,
                category_name(lo.attributes)
            ),
        )
        .add("Device path", clean(&lo.device_path.to_string()))
        .add(
            "Optional data",
            match lo.optional_data_view() {
                OptionalDataView::Empty => "None".to_owned(),
                OptionalDataView::Text(t) => clean(&t),
                OptionalDataView::Guid(g) => format!("GUID {g}"),
                _ => format!(
                    "{} bytes: {}",
                    lo.optional_data.len(),
                    hex(&lo.optional_data)
                ),
            },
        );
    out.push_str(&f.render());
    line!(out);
    line!(out, "Device path nodes");
    for node in &lo.device_path.nodes {
        let (t, s) = node.type_and_subtype();
        line!(
            out,
            "  {t:#04x}/{s:#04x}  {}  {}",
            node_name(node),
            clean(&node.to_string())
        );
        if let DevicePathNode::Unknown { data, .. } = node {
            line!(out, "             {}", hex(data));
        }
    }
    for (what, data) in [
        ("End node data", &lo.device_path.end_data),
        ("After end node", &lo.device_path.trailing),
    ] {
        if !data.is_empty() {
            line!(out, "  {what}: {}", hex(data));
        }
    }
}

/// `ruki boot inspect NNNN`.
pub(crate) fn boot_inspect(i: &Inspection, target: BootIndex) -> String {
    let mut out = String::new();
    let diags = i.diagnostics_for(|s| crate::inspect_scopes(s, target));
    if let Availability::Unavailable(_) = i.availability {
        return diagnostics(&diags, "boot inspect").trim_start().to_owned();
    }
    let Some(e) = i.entry(target) else {
        return output::error(&format!("there is no boot entry Boot{target}"));
    };
    line!(out, "{}", entry_header(e));
    line!(out);
    let mut f = Fields::default();
    f.add("Status", flags(e));
    for (label, value) in entry_target(e, true) {
        f.add(label, value);
    }
    out.push_str(&f.render());
    line!(out);
    line!(out, "Variable");
    let mut f = Fields::default();
    f.add("Name", clean(&e.record.variable_name))
        .add(
            "Data",
            obs_text(&e.record.raw, "Does not exist", |(a, d)| {
                format!("{} bytes, attributes {:#010x}", d.len(), a.0)
            }),
        )
        .add(
            "Immutable",
            obs_text(&e.record.immutable, "Unknown", |b| {
                if *b { "Yes" } else { "No" }.to_owned()
            }),
        );
    out.push_str(&f.render());
    if let Some(Ok(lo)) = &e.record.load_option {
        line!(out);
        line!(out, "Load option");
        load_option_detail(&mut out, lo);
    }
    if let Some((_, data)) = e.record.raw.present() {
        line!(out);
        line!(out, "Raw data");
        hexdump(&mut out, data);
    }
    out.push_str(&diagnostics(&problems(&diags), "boot inspect"));
    out
}

/// `ruki status`.
pub(crate) fn status(i: &Inspection) -> String {
    use crate::attention::Verdict;
    let diags = i.diagnostics_for(|_| true);
    let locked_out =
        matches!(&i.ledger, LedgerState::Unusable(_, r) if r.contains("Permission denied"));
    let (verdict, text) = match &i.verdict {
        Some(Verdict::NotSetUp) => ("Not set up", String::new()),
        Some(Verdict::Disabled) => (
            "Disabled",
            "The firmware boots Fedora's own entry. Run `sudo ruki enable` to resume.".to_owned(),
        ),
        Some(Verdict::Ok(t)) => ("OK", t.clone()),
        Some(Verdict::TrialRunning(t)) => ("Trial boot running", t.clone()),
        Some(Verdict::TrialPending(t)) => ("Waiting for a trial boot", t.clone()),
        Some(Verdict::NeedsAttention) if locked_out => ("Unknown", String::new()),
        Some(Verdict::NeedsAttention) | None => ("Needs attention", String::new()),
    };
    let mut out = format!("Ruki: {verdict}\n");
    if !text.is_empty() {
        line!(out, "{text}");
    }
    let mut f = Fields::default();
    if let (Availability::Available, Some(snap)) = (&i.availability, &i.snapshot) {
        let entry = |index: &BootIndex| entry_text(i, *index);
        f.add("Boot entry", obs_text(&snap.boot_current, "Unknown", entry))
            .add(
                "Next boot",
                match (&snap.boot_next, &snap.boot_order) {
                    (Observation::Present(n), _) => format!("{}, once", entry_text(i, *n)),
                    (Observation::Missing, Observation::Present(o)) if !o.0.is_empty() => {
                        o.0.first().map(entry).unwrap_or_default()
                    }
                    (Observation::Missing, _) => "Chosen by the firmware".to_owned(),
                    (other, _) => obs_text(other, "", entry),
                },
            )
            .add(
                "Secure Boot",
                flag_text(&i.firmware.secure_boot, "Not reported by the firmware"),
            );
    }
    let fields = f.render();
    if !fields.is_empty() {
        line!(out);
        out.push_str(&fields);
    }
    // Facts the lines above already state, or that only `ruki boot list` is about.
    let shown: Vec<&Diagnostic> = diags
        .iter()
        .copied()
        .filter(|d| {
            d.severity >= Severity::Warning
                || (d.scope == Scope::Management
                    && !matches!(
                        d.code,
                        "trial_running"
                            | "trial_pending"
                            | "booted_outside_ruki"
                            | "running_non_preferred_build"
                    ))
        })
        .collect();
    out.push_str(&diagnostics(&shown, "status"));
    out
}

/// A boot entry as Ruki's build, if it is one, or by its own description.
fn entry_text(i: &Inspection, index: BootIndex) -> String {
    if let Some(r) = i
        .lifecycle
        .iter()
        .find(|r| r.entry == index.0 && r.entry_owned == Some(true))
    {
        return format!(
            "Boot{index}, Ruki kernel {} (build {})",
            r.kver,
            r.build.get(..8).unwrap_or(&r.build)
        );
    }
    let description = i.entry(index).and_then(|e| match &e.record.load_option {
        Some(Ok(lo)) => Some(clean(&lo.description)),
        _ => None,
    });
    match description {
        Some(d) => format!("Boot{index}, {d}"),
        None => format!("Boot{index}"),
    }
}

fn flag_text(o: &Observation<FirmwareFlag>, missing: &str) -> String {
    obs_text(o, missing, |f| match f {
        FirmwareFlag::Other(v) => format!("Unknown value {v}"),
        FirmwareFlag::Enabled => "Enabled".to_owned(),
        _ => "Disabled".to_owned(),
    })
}

/// The `SBAT` line of `uki inspect`.
fn sbat_text(r: &rukibldr::UkiReport) -> String {
    use rukibldr::verify::Problem;
    match &r.sbat {
        Some(records) => clean(
            &records
                .iter()
                .map(|x| format!("{},{}", x.component_name, x.component_generation))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        None => r
            .problems
            .iter()
            .find_map(|p| match p {
                Problem::SbatInvalid(e) => Some(format!("Invalid ({})", e.kind())),
                _ => None,
            })
            .unwrap_or_else(|| "Unknown".to_owned()),
    }
}

/// `ruki uki inspect`. Every string taken from the image passes through [`clean`]. A signature is
/// only ever described as present or absent, never as valid.
pub(crate) fn uki_inspect(outcome: &crate::uki::Outcome, path: &std::path::Path) -> String {
    use crate::uki::Outcome;
    use rukibldr::initrd::Payload;
    let file = clean(&path.display().to_string());
    let r = match outcome {
        Outcome::Unreadable(e) => {
            return output::error(&clean(&e.message));
        }
        Outcome::InvalidPe { error, .. } => {
            return output::error(&format!("{file} is not a UKI: {}", clean(&error.message)));
        }
        Outcome::Inspected(r) => r,
    };
    let unknown = || "Unknown".to_owned();
    let mut f = Fields::default();
    f.add(
        "Kernel",
        r.kernel_release.as_deref().map_or_else(unknown, clean),
    )
    .add(
        "Build",
        match r.build_tokens.as_slice() {
            [] => "None".to_owned(),
            tokens => tokens
                .iter()
                .map(|t| clean(t))
                .collect::<Vec<_>>()
                .join(", "),
        },
    )
    .add(
        "OS",
        r.os_release.as_ref().map_or_else(unknown, |o| {
            clean(&format!(
                "{} {}",
                o.get("ID").unwrap_or("?"),
                o.get("VERSION_ID").unwrap_or("")
            ))
            .trim_end()
            .to_owned()
        }),
    )
    .add(
        "Architecture",
        rukibldr::pe::machine_name(r.machine)
            .map_or_else(|| format!("Unknown ({:#06x})", r.machine), str::to_owned),
    )
    .add("Size", format!("{} bytes", r.size))
    .add("SHA-256", r.sha256.to_string())
    .add(
        "Initramfs",
        match &r.initrd {
            None => unknown(),
            Some(Err(e)) => format!("Invalid: {}", clean(&e.to_string())),
            Some(Ok(l)) => match l.payload {
                Payload::Compressed { compression, .. } => compression.to_string(),
                Payload::UncompressedCpio => "Not compressed".to_owned(),
                _ => unknown(),
            },
        },
    )
    .add("SBAT", sbat_text(r))
    .add(
        "Signature",
        match &r.certificate_entries {
            Ok(list) if list.is_empty() => "None".to_owned(),
            Ok(_) => "Present, not verified".to_owned(),
            Err(e) => format!("Unreadable: {}", clean(e)),
        },
    );
    let mut out = format!(
        "{file}: {}\n\n{}\nSections\n",
        if r.problems.is_empty() {
            "Valid UKI structure"
        } else {
            "Invalid UKI structure"
        },
        f.render()
    );
    for s in &r.sections {
        line!(
            out,
            "  {:<9} {:>9} bytes  sha256 {}",
            clean(&s.name.to_string()),
            s.virtual_size,
            s.raw_sha256
        );
    }
    if !r.problems.is_empty() {
        line!(out);
        for p in &r.problems {
            out.push_str(&output::error(&clean(&p.to_string())));
        }
    }
    out
}
