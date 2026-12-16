//! JSON documents for `--json`. Changing a field name or meaning requires a new
//! `schema_version`.
//!
//! An observation is `{"state", "value", "detail"}`: `value` is `null` unless the state is
//! `present`. Entry indices are four uppercase hex digits. An undeterminable boolean is `null`.

use rukibootmgr::Observation;
use rukibootmgr::devpath::{DevicePathNode, PartitionSignature};
use rukibootmgr::firmware::{EfiBoot, EfivarfsMount, FirmwareFlag};
use rukibootmgr::loadopt::{BootIndex, LoadOption, LoadOptionAttributes, OptionalDataView};
use rukibootmgr::resolve::{
    ChainResolution, FileResolution, LoaderKind, PartitionInfo, PartitionResolution,
    SecondStageSource, SectorCheck, TargetKind,
};
use rukibootmgr::snapshot::BootSnapshot;
use rukibootmgr::stub::BootIdentity;
use rukibootmgr::system::FileStatus;

use crate::json::Json;
use crate::model::{
    Availability, Diagnostic, EntryView, Inspection, LedgerState, Scope, observation_detail,
};
use crate::text::hex;
use crate::{Command, ExitStatus};

/// JSON schema version of every document.
pub(crate) const SCHEMA_VERSION: u8 = 2;

pub(crate) fn loader_name(k: LoaderKind) -> &'static str {
    match k {
        LoaderKind::Shim => "shim",
        LoaderKind::Grub => "grub",
        LoaderKind::SystemdBoot => "systemd-boot",
        LoaderKind::Uki => "uki",
        LoaderKind::RemovableMediaDefault => "removable-media-default",
        LoaderKind::Other => "other",
    }
}

pub(crate) fn target_name(k: &TargetKind) -> (&'static str, Option<String>) {
    match k {
        TargetKind::PartitionFile => ("partition_file", None),
        TargetKind::Partition => ("partition", None),
        TargetKind::FirmwareApplication => ("firmware_application", None),
        TargetKind::Device => ("device", None),
        TargetKind::Network(uri) => ("network", Some(uri.clone())),
        TargetKind::Unsupported(r) => ("unsupported", Some(r.clone())),
        _ => ("unknown", None),
    }
}

pub(crate) fn file_state(s: &FileStatus) -> (&'static str, Option<String>) {
    match s {
        FileStatus::Present => ("present", None),
        FileStatus::Missing => ("missing", None),
        FileStatus::Inaccessible(e) => ("inaccessible", Some(e.detail.clone())),
        FileStatus::Unknown(r) => ("unknown", Some(r.clone())),
        FileStatus::Unsupported(r) => ("unsupported", Some(r.clone())),
        _ => ("unknown", Some("unrecognised file status".into())),
    }
}

pub(crate) fn node_name(n: &DevicePathNode) -> &'static str {
    match n {
        DevicePathNode::Pci { .. } => "pci",
        DevicePathNode::Acpi { .. } => "acpi",
        DevicePathNode::Sata { .. } => "sata",
        DevicePathNode::Nvme { .. } => "nvme",
        DevicePathNode::Uri(_) => "uri",
        DevicePathNode::HardDrive(_) => "hard_drive",
        DevicePathNode::FilePath(_) => "file_path",
        DevicePathNode::FirmwareFile(_) => "firmware_file",
        DevicePathNode::FirmwareVolume(_) => "firmware_volume",
        DevicePathNode::EndInstance => "end_instance",
        _ => "unsupported",
    }
}

pub(crate) fn flag_meaning(f: FirmwareFlag) -> &'static str {
    match f {
        FirmwareFlag::Enabled => "enabled",
        FirmwareFlag::Disabled => "disabled",
        FirmwareFlag::Other(_) => "unexpected",
    }
}

fn flag_raw(f: FirmwareFlag) -> u8 {
    match f {
        FirmwareFlag::Enabled => 1,
        FirmwareFlag::Disabled => 0,
        FirmwareFlag::Other(v) => v,
    }
}

pub(crate) fn category_name(a: LoadOptionAttributes) -> &'static str {
    match a.category() {
        LoadOptionAttributes::CATEGORY_BOOT => "boot",
        LoadOptionAttributes::CATEGORY_APP => "application",
        _ => "other",
    }
}

/// The stages of a boot chain as `(stage label, file, inferred?)`.
pub(crate) fn chain_stages<'a>(
    file: Option<&'a FileResolution>,
    chain: Option<&'a ChainResolution>,
) -> Vec<(&'static str, &'a FileResolution, Option<SecondStageSource>)> {
    let mut out = Vec::new();
    if let Some(f) = file {
        out.push(("loader", f, None));
    }
    if let Some(c) = chain {
        out.push(("second_stage", &c.second_stage, Some(c.source)));
    }
    out
}

/// `shim → grub`-style summary, from file-name heuristics.
pub(crate) fn chain_summary(entry: &EntryView) -> Option<String> {
    let r = entry.resolution.as_ref()?;
    let stages = chain_stages(r.file.as_ref(), r.chain.as_ref());
    if stages.is_empty() {
        return None;
    }
    Some(
        stages
            .iter()
            .map(|(_, f, _)| loader_name(f.loader))
            .collect::<Vec<_>>()
            .join(" → "),
    )
}

pub(crate) fn source_name(s: Option<SecondStageSource>) -> &'static str {
    match s {
        None => "device_path",
        Some(SecondStageSource::OptionalData) => "optional_data",
        Some(SecondStageSource::ShimDefaultLoader) => "shim_default_loader",
    }
}

fn obs<T>(o: &Observation<T>, f: impl FnOnce(&T) -> Json) -> Json {
    let (value, detail) = match o {
        Observation::Present(v) => (f(v), Json::Null),
        Observation::Missing => (Json::Null, Json::Null),
        other => (Json::Null, Json::str(observation_detail(other))),
    };
    Json::Object(vec![
        ("state", Json::str(o.state())),
        ("value", value),
        ("detail", detail),
    ])
}

fn index(i: BootIndex) -> Json {
    Json::str(i.to_string())
}

fn opt_bool(b: Option<bool>) -> Json {
    Json::opt(b, Json::Bool)
}

fn opt_str(s: Option<String>) -> Json {
    Json::opt(s, Json::Str)
}

pub(crate) fn envelope(
    cmd: &Command,
    status: ExitStatus,
    mut body: Vec<(&'static str, Json)>,
) -> Json {
    let mut members = vec![
        ("schema_version", Json::int(SCHEMA_VERSION)),
        ("command", Json::str(cmd.name())),
        ("ruki_version", Json::str(env!("CARGO_PKG_VERSION"))),
        ("read_only", Json::Bool(cmd.is_read_only())),
        ("outcome", Json::str(status.outcome())),
        ("exit_code", Json::int(status.code())),
    ];
    members.append(&mut body);
    Json::Object(members)
}

pub(crate) fn diagnostics(list: &[&Diagnostic]) -> Json {
    Json::Array(
        list.iter()
            .map(|d| {
                let (scope, entry) = match d.scope {
                    Scope::Environment => ("environment", Json::Null),
                    Scope::BootVariables => ("boot_variables", Json::Null),
                    Scope::Entry(i) => ("entry", index(i)),
                    Scope::Identity => ("identity", Json::Null),
                    Scope::Management => ("management", Json::Null),
                };
                Json::Object(vec![
                    ("severity", Json::str(d.severity.as_str())),
                    ("code", Json::str(d.code)),
                    ("scope", Json::str(scope)),
                    ("entry", entry),
                    ("message", Json::str(d.message.clone())),
                ])
            })
            .collect(),
    )
}

fn boot_variables(snap: &BootSnapshot) -> Json {
    Json::Object(vec![
        ("boot_current", obs(&snap.boot_current, |i| index(*i))),
        ("boot_next", obs(&snap.boot_next, |i| index(*i))),
        (
            "boot_order",
            obs(&snap.boot_order, |o| {
                Json::Array(o.0.iter().map(|i| index(*i)).collect())
            }),
        ),
        ("entry_listing", obs(&snap.listing, |()| Json::Null)),
    ])
}

fn attributes(a: LoadOptionAttributes) -> Json {
    Json::Object(vec![
        ("value", Json::int(a.0)),
        ("active", Json::Bool(a.is_active())),
        ("hidden", Json::Bool(a.is_hidden())),
        ("force_reconnect", Json::Bool(a.is_force_reconnect())),
        ("category", Json::str(category_name(a))),
    ])
}

fn optional_data(lo: &LoadOption, with_hex: bool) -> Json {
    let view = lo.optional_data_view();
    let (kind, text, guid) = match &view {
        OptionalDataView::Empty => ("empty", None, None),
        OptionalDataView::Text(t) => ("text", Some(t.clone()), None),
        OptionalDataView::Guid(g) => ("guid", None, Some(g.to_string())),
        _ => ("binary", None, None),
    };
    let mut m = vec![
        ("length", Json::count(lo.optional_data.len())),
        ("kind", Json::str(kind)),
        ("text", opt_str(text)),
        ("guid", opt_str(guid)),
    ];
    if with_hex {
        m.push(("hex", Json::str(hex(&lo.optional_data))));
    }
    Json::Object(m)
}

fn signature(sig: &PartitionSignature) -> Json {
    match sig {
        PartitionSignature::Gpt(g) => Json::Object(vec![
            ("type", Json::str("gpt")),
            ("value", Json::str(g.to_string())),
        ]),
        PartitionSignature::Mbr(m) => Json::Object(vec![
            ("type", Json::str("mbr")),
            ("value", Json::str(format!("{m:#010x}"))),
        ]),
        PartitionSignature::None => {
            Json::Object(vec![("type", Json::str("none")), ("value", Json::Null)])
        }
        PartitionSignature::Other(t) => Json::Object(vec![
            ("type", Json::str("other")),
            ("value", Json::str(format!("{t:#04x}"))),
        ]),
    }
}

fn partition_info(p: &PartitionInfo) -> Json {
    Json::Object(vec![
        ("block_device", Json::str(p.block_device.clone())),
        ("disk", obs(&p.disk, |d| Json::str(d.clone()))),
        (
            "device_number",
            obs(&p.device_number, |d| Json::str(d.clone())),
        ),
        (
            "partition_number",
            obs(&p.partition_number, |n| Json::int(*n)),
        ),
        ("start_512", obs(&p.start_512, |n| Json::int(*n))),
        ("size_512", obs(&p.size_512, |n| Json::int(*n))),
        (
            "logical_block_size",
            obs(&p.logical_block_size, |n| Json::int(*n)),
        ),
        (
            "mounts",
            obs(&p.mounts, |ms| {
                Json::Array(
                    ms.iter()
                        .map(|m| {
                            Json::Object(vec![
                                (
                                    "mount_point",
                                    Json::str(m.mount_point.display().to_string()),
                                ),
                                ("fs_type", Json::str(m.fs_type.clone())),
                                ("root", Json::str(m.root.display().to_string())),
                                ("read_only", Json::Bool(m.read_only)),
                            ])
                        })
                        .collect(),
                )
            }),
        ),
    ])
}

fn sector_check(c: &SectorCheck) -> Json {
    let (result, lbs, detail) = match c {
        SectorCheck::Consistent { logical_block_size } => {
            ("consistent", Some(*logical_block_size), None)
        }
        SectorCheck::Encoded512OnLargerBlocks { logical_block_size } => (
            "encoded_512_on_larger_blocks",
            Some(*logical_block_size),
            None,
        ),
        SectorCheck::Mismatch(m) => ("mismatch", None, Some(m.clone())),
        SectorCheck::Unknown(m) => ("unknown", None, Some(m.clone())),
        _ => ("unknown", None, None),
    };
    Json::Object(vec![
        ("result", Json::str(result)),
        ("logical_block_size", Json::opt(lbs, Json::int)),
        ("detail", opt_str(detail)),
    ])
}

fn partition(lo: &LoadOption, p: &PartitionResolution) -> Json {
    let hd = lo.device_path.hard_drive();
    Json::Object(vec![
        ("signature", signature(&p.signature)),
        (
            "node_partition_number",
            Json::opt(hd.map(|h| h.partition_number), Json::int),
        ),
        (
            "node_start_lba",
            Json::opt(hd.map(|h| h.partition_start), Json::int),
        ),
        (
            "node_size_lba",
            Json::opt(hd.map(|h| h.partition_size), Json::int),
        ),
        ("resolution", obs(&p.partition, partition_info)),
        ("geometry_check", sector_check(&p.sector_check)),
    ])
}

fn chain(entry: &EntryView) -> Json {
    let Some(r) = &entry.resolution else {
        return Json::Array(vec![]);
    };
    Json::Array(
        chain_stages(r.file.as_ref(), r.chain.as_ref())
            .into_iter()
            .enumerate()
            .map(|(i, (role, f, source))| {
                let (state, detail) = file_state(&f.status);
                Json::Object(vec![
                    ("stage", Json::count(i.saturating_add(1))),
                    ("role", Json::str(role)),
                    ("efi_path", Json::str(f.efi_path.clone())),
                    ("loader_kind", Json::str(loader_name(f.loader))),
                    ("path_source", Json::str(source_name(source))),
                    (
                        "mount_point",
                        opt_str(f.mount_point.as_ref().map(|p| p.display().to_string())),
                    ),
                    (
                        "file",
                        Json::Object(vec![
                            ("state", Json::str(state)),
                            ("detail", opt_str(detail)),
                        ]),
                    ),
                ])
            })
            .collect(),
    )
}

fn decode_status(entry: &EntryView) -> Json {
    match &entry.record.load_option {
        Some(Ok(_)) => Json::Object(vec![("status", Json::str("ok"))]),
        Some(Err(e)) => Json::Object(vec![
            ("status", Json::str("error")),
            ("offset", Json::count(e.offset)),
            ("message", Json::str(e.kind.to_string())),
        ]),
        None => Json::Object(vec![("status", Json::str("not_read"))]),
    }
}

/// Builds the JSON object for one entry. `detailed` adds raw bytes and device-path nodes.
pub(crate) fn entry(entry: &EntryView, detailed: bool) -> Json {
    let rec = &entry.record;
    let lo = match &rec.load_option {
        Some(Ok(lo)) => Some(lo),
        _ => None,
    };
    let mut m = vec![
        ("index", index(rec.index)),
        (
            "variable",
            Json::Object(vec![
                ("name", Json::str(rec.variable_name.clone())),
                (
                    "read",
                    obs(&rec.raw, |(attrs, data)| {
                        Json::Object(vec![
                            ("attributes", Json::int(attrs.0)),
                            ("length", Json::count(data.len())),
                        ])
                    }),
                ),
                ("immutable", obs(&rec.immutable, |b| Json::Bool(*b))),
            ]),
        ),
        ("boot_current", opt_bool(entry.is_current.as_bool())),
        ("boot_next", opt_bool(entry.is_next.as_bool())),
        ("in_boot_order", opt_bool(entry.in_order.as_bool())),
        (
            "boot_order_position",
            Json::opt(entry.order_position, |p| Json::count(p.saturating_add(1))),
        ),
        ("decode", decode_status(entry)),
        (
            "description",
            Json::opt(lo, |l| Json::str(l.description.clone())),
        ),
        ("attributes", Json::opt(lo, |l| attributes(l.attributes))),
        (
            "device_path",
            Json::opt(lo, |l| Json::str(l.device_path.to_string())),
        ),
        (
            "optional_data",
            Json::opt(lo, |l| optional_data(l, detailed)),
        ),
    ];
    let r = entry.resolution.as_ref();
    m.push((
        "target",
        Json::opt(r, |r| {
            let (kind, detail) = target_name(&r.kind);
            Json::Object(vec![("kind", Json::str(kind)), ("detail", opt_str(detail))])
        }),
    ));
    m.push((
        "partition",
        match (lo, r.and_then(|r| r.partition.as_ref())) {
            (Some(lo), Some(p)) => partition(lo, p),
            _ => Json::Null,
        },
    ));
    m.push(("chain", chain(entry)));
    m.push(("chain_summary", opt_str(chain_summary(entry))));
    if detailed {
        m.push((
            "raw_hex",
            Json::opt(rec.raw.present(), |(_, data)| Json::str(hex(data))),
        ));
        m.push((
            "device_path_nodes",
            Json::opt(lo, |l| {
                Json::Array(
                    l.device_path
                        .nodes
                        .iter()
                        .enumerate()
                        .map(|(i, n)| node(i, n))
                        .collect(),
                )
            }),
        ));
        m.push((
            "device_path_end_payload_hex",
            Json::opt(lo, |l| Json::str(hex(&l.device_path.end_data))),
        ));
        m.push((
            "device_path_trailing_hex",
            Json::opt(lo, |l| Json::str(hex(&l.device_path.trailing))),
        ));
    }
    Json::Object(m)
}

fn node(i: usize, n: &DevicePathNode) -> Json {
    let (t, s) = n.type_and_subtype();
    let payload = n
        .encode()
        .ok()
        .and_then(|b| b.get(4..).map(hex))
        .map_or(Json::Null, Json::Str);
    Json::Object(vec![
        ("position", Json::count(i)),
        ("type", Json::int(t)),
        ("subtype", Json::int(s)),
        ("kind", Json::str(node_name(n))),
        (
            "interpreted",
            Json::Bool(!matches!(n, DevicePathNode::Unknown { .. })),
        ),
        ("text", Json::str(n.to_string())),
        ("payload_hex", payload),
    ])
}

pub(crate) fn boot_list(i: &Inspection, cmd: &Command, status: ExitStatus) -> Json {
    let diags = i.diagnostics_for(crate::list_scopes);
    envelope(
        cmd,
        status,
        vec![
            (
                "boot_variables",
                Json::opt(i.snapshot.as_ref(), boot_variables),
            ),
            (
                "entries",
                Json::Array(i.entries.iter().map(|e| entry(e, false)).collect()),
            ),
            ("diagnostics", diagnostics(&diags)),
        ],
    )
}

pub(crate) fn boot_inspect(
    i: &Inspection,
    cmd: &Command,
    status: ExitStatus,
    target: BootIndex,
) -> Json {
    let diags = i.diagnostics_for(|s| crate::inspect_scopes(s, target));
    envelope(
        cmd,
        status,
        vec![
            ("requested_entry", index(target)),
            (
                "boot_variables",
                Json::opt(i.snapshot.as_ref(), boot_variables),
            ),
            ("entry", Json::opt(i.entry(target), |e| entry(e, true))),
            ("diagnostics", diagnostics(&diags)),
        ],
    )
}

fn flag(o: &Observation<FirmwareFlag>) -> Json {
    obs(o, |f| {
        Json::Object(vec![
            ("raw", Json::int(flag_raw(*f))),
            ("meaning", Json::str(flag_meaning(*f))),
        ])
    })
}

fn firmware(i: &Inspection) -> Json {
    let fw = &i.firmware;
    let (mode, mode_detail) = match &fw.efi_boot {
        EfiBoot::Uefi => ("uefi", None),
        EfiBoot::NotUefi => ("not_uefi", None),
        EfiBoot::Unknown(r) => ("unknown", Some(r.clone())),
    };
    let efivarfs = match &fw.efivarfs {
        EfivarfsMount::Mounted {
            mount_point,
            read_only,
        } => Json::Object(vec![
            ("state", Json::str("mounted")),
            ("mount_point", Json::str(mount_point.display().to_string())),
            ("read_only", Json::Bool(*read_only)),
            ("detail", Json::Null),
        ]),
        EfivarfsMount::NotMounted => Json::Object(vec![
            ("state", Json::str("not_mounted")),
            ("mount_point", Json::Null),
            ("read_only", Json::Null),
            ("detail", Json::Null),
        ]),
        EfivarfsMount::Unknown(r) => Json::Object(vec![
            ("state", Json::str("unknown")),
            ("mount_point", Json::Null),
            ("read_only", Json::Null),
            ("detail", Json::str(r.clone())),
        ]),
    };
    let (avail, avail_detail) = match &i.availability {
        Availability::Available => ("available", None),
        Availability::Unavailable(r) => ("unavailable", Some(r.clone())),
    };
    let (sb, sm) = match i.availability {
        Availability::Available => (flag(&fw.secure_boot), flag(&fw.setup_mode)),
        Availability::Unavailable(_) => (Json::Null, Json::Null),
    };
    let (am, dm) = match i.availability {
        Availability::Available => (flag(&fw.audit_mode), flag(&fw.deployed_mode)),
        Availability::Unavailable(_) => (Json::Null, Json::Null),
    };
    Json::Object(vec![
        ("boot_mode", Json::str(mode)),
        ("boot_mode_detail", opt_str(mode_detail)),
        ("platform_size", obs(&fw.platform_size, |n| Json::int(*n))),
        ("efivarfs", efivarfs),
        ("efi_variables", Json::str(avail)),
        ("efi_variables_detail", opt_str(avail_detail)),
        ("secure_boot", sb),
        ("setup_mode", sm),
        ("audit_mode", am),
        ("deployed_mode", dm),
    ])
}

/// Counts of entries by state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryCounts {
    pub(crate) total: usize,
    pub(crate) active: usize,
    pub(crate) inactive: usize,
    pub(crate) undecodable: usize,
    pub(crate) unreadable: usize,
    pub(crate) dangling: usize,
    pub(crate) not_in_boot_order: usize,
}

pub(crate) fn entry_counts(i: &Inspection) -> EntryCounts {
    let count = |f: &dyn Fn(&EntryView) -> bool| i.entries.iter().filter(|e| f(e)).count();
    EntryCounts {
        total: count(&|e| e.record.raw.present().is_some()),
        active: count(&|e| e.is_active() == Some(true)),
        inactive: count(&|e| e.is_active() == Some(false)),
        undecodable: count(&|e| matches!(e.record.load_option, Some(Err(_)))),
        unreadable: count(&|e| {
            !matches!(e.record.raw, Observation::Present(_) | Observation::Missing)
        }),
        dangling: count(&|e| e.record.raw.is_missing()),
        not_in_boot_order: count(&|e| {
            e.record.raw.present().is_some() && e.in_order == crate::model::Relation::No
        }),
    }
}

fn identity(id: &BootIdentity) -> Json {
    let s = |o: &Observation<String>| obs(o, |v| Json::str(v.clone()));
    Json::Object(vec![
        ("stub_info", s(&id.stub_info)),
        ("stub_image_identifier", s(&id.stub_image_identifier)),
        (
            "stub_device_part_uuid",
            obs(&id.stub_device_part_uuid, |g| Json::str(g.to_string())),
        ),
        ("stub_device_url", s(&id.stub_device_url)),
        ("stub_features", obs(&id.stub_features, |v| Json::int(*v))),
        ("stub_profile", s(&id.stub_profile)),
        ("stub_pcr_kernel_image", s(&id.stub_pcr_kernel_image)),
        (
            "stub_pcr_kernel_parameters",
            s(&id.stub_pcr_kernel_parameters),
        ),
        ("loader_info", s(&id.loader_info)),
        ("loader_image_identifier", s(&id.loader_image_identifier)),
        (
            "loader_device_part_uuid",
            obs(&id.loader_device_part_uuid, |g| Json::str(g.to_string())),
        ),
        ("loader_firmware_info", s(&id.loader_firmware_info)),
        ("loader_firmware_type", s(&id.loader_firmware_type)),
    ])
}

/// A partition referenced by boot entries, as a candidate ESP (inferred).
#[derive(Debug, Clone)]
pub(crate) struct EspCandidate<'a> {
    pub(crate) signature: PartitionSignature,
    pub(crate) partition: &'a Observation<PartitionInfo>,
    pub(crate) referenced_by: Vec<BootIndex>,
    pub(crate) referenced_by_boot_current: bool,
}

/// Distinct partitions referenced by Hard Drive nodes, in entry order.
pub(crate) fn esp_candidates(i: &Inspection) -> Vec<EspCandidate<'_>> {
    let mut out: Vec<EspCandidate<'_>> = Vec::new();
    for e in &i.entries {
        let Some(p) = e.resolution.as_ref().and_then(|r| r.partition.as_ref()) else {
            continue;
        };
        let current = e.is_current == crate::model::Relation::Yes;
        if let Some(c) = out.iter_mut().find(|c| c.signature == p.signature) {
            c.referenced_by.push(e.index());
            c.referenced_by_boot_current |= current;
        } else {
            out.push(EspCandidate {
                signature: p.signature,
                partition: &p.partition,
                referenced_by: vec![e.index()],
                referenced_by_boot_current: current,
            });
        }
    }
    out
}

fn inferred(i: &Inspection) -> Json {
    let current = i
        .snapshot
        .as_ref()
        .and_then(|s| s.boot_current.present())
        .and_then(|c| i.entry(*c));
    let stub_ran = i.identity.as_ref().and_then(|id| match &id.stub_info {
        Observation::Present(_) => Some(true),
        Observation::Missing => Some(false),
        _ => None,
    });
    Json::Object(vec![
        (
            "boot_current_entry",
            Json::opt(current, |e| {
                Json::Object(vec![
                    ("index", index(e.index())),
                    (
                        "description",
                        opt_str(match &e.record.load_option {
                            Some(Ok(lo)) => Some(lo.description.clone()),
                            _ => None,
                        }),
                    ),
                    ("chain_summary", opt_str(chain_summary(e))),
                    (
                        "note",
                        Json::str(
                            "BootCurrent names the firmware boot option used for this boot; it \
                             does not prove which image finally executed",
                        ),
                    ),
                ])
            }),
        ),
        ("systemd_stub_ran", opt_bool(stub_ran)),
        (
            "esp_candidates",
            Json::Array(
                esp_candidates(i)
                    .into_iter()
                    .map(|c| {
                        Json::Object(vec![
                            ("signature", signature(&c.signature)),
                            ("partition", obs(c.partition, partition_info)),
                            (
                                "referenced_by",
                                Json::Array(c.referenced_by.iter().map(|x| index(*x)).collect()),
                            ),
                            (
                                "referenced_by_boot_current",
                                Json::Bool(c.referenced_by_boot_current),
                            ),
                            (
                                "basis",
                                Json::str("partition referenced by a boot entry's Hard Drive node"),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

pub(crate) fn status(i: &Inspection, cmd: &Command, status: ExitStatus) -> Json {
    let diags = i.diagnostics_for(|_| true);
    let c = entry_counts(i);
    let n = |v: usize| Json::count(v);
    let counts = Json::Object(vec![
        ("total", n(c.total)),
        ("active", n(c.active)),
        ("inactive", n(c.inactive)),
        ("undecodable", n(c.undecodable)),
        ("unreadable", n(c.unreadable)),
        ("dangling_references", n(c.dangling)),
        ("not_in_boot_order", n(c.not_in_boot_order)),
    ]);
    let (ledger, managed) = match &i.ledger {
        LedgerState::NotInitialized => ("not_initialized", Some(false)),
        LedgerState::Present { builds, .. } => ("present", Some(*builds > 0)),
        LedgerState::Unusable(..) => ("unusable", None),
    };
    let verdict = match &i.verdict {
        None => Json::Null,
        Some(crate::attention::Verdict::NotSetUp) => Json::Object(vec![
            ("state", Json::str("not_set_up")),
            ("message", Json::Null),
        ]),
        Some(crate::attention::Verdict::Disabled) => Json::Object(vec![
            ("state", Json::str("disabled")),
            ("message", Json::Null),
        ]),
        Some(crate::attention::Verdict::Ok(t)) => Json::Object(vec![
            ("state", Json::str("ok")),
            ("message", Json::str(t.clone())),
        ]),
        Some(crate::attention::Verdict::TrialRunning(t)) => Json::Object(vec![
            ("state", Json::str("trial_running")),
            ("message", Json::str(t.clone())),
        ]),
        Some(crate::attention::Verdict::TrialPending(t)) => Json::Object(vec![
            ("state", Json::str("trial_pending")),
            ("message", Json::str(t.clone())),
        ]),
        Some(crate::attention::Verdict::NeedsAttention) => Json::Object(vec![
            ("state", Json::str("needs_attention")),
            ("message", Json::Null),
        ]),
    };
    envelope(
        cmd,
        status,
        vec![
            ("ruki", verdict),
            (
                "observed",
                Json::Object(vec![
                    ("firmware", firmware(i)),
                    (
                        "boot_variables",
                        Json::opt(i.snapshot.as_ref(), boot_variables),
                    ),
                    (
                        "entries",
                        match i.availability {
                            Availability::Available => counts,
                            Availability::Unavailable(_) => Json::Null,
                        },
                    ),
                    ("identity", Json::opt(i.identity.as_ref(), identity)),
                ]),
            ),
            ("inferred", inferred(i)),
            (
                "management",
                Json::Object(vec![
                    ("state_ledger", Json::str(ledger)),
                    (
                        "state_ledger_path",
                        Json::str(crate::model::STATE_LEDGER_PATH),
                    ),
                    ("managed_by_ruki", opt_bool(managed)),
                    ("firmware_writes_supported", Json::Bool(true)),
                    (
                        "lifecycle",
                        Json::Array(
                            i.lifecycle
                                .iter()
                                .map(|r| {
                                    Json::Object(vec![
                                        ("build_id", Json::str(r.build.clone())),
                                        ("kver", Json::str(r.kver.clone())),
                                        ("state", Json::str(r.state)),
                                        ("entry", Json::str(format!("{:04X}", r.entry))),
                                        ("entry_owned", opt_bool(r.entry_owned)),
                                        (
                                            "boot_order_position",
                                            Json::opt(r.boot_order_position, Json::count),
                                        ),
                                        ("boot_next", Json::Bool(r.boot_next)),
                                        ("boot_current", Json::Bool(r.boot_current)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]),
            ),
            ("diagnostics", diagnostics(&diags)),
        ],
    )
}

/// The fixed statement attached to every signature object: presence only.
pub(crate) const SIGNATURE_NOT_VERIFIED: &str = "presence only: the signature is not \
     cryptographically verified (no sbverify, no certificate check); a present signature may be \
     invalid or untrusted";

pub(crate) fn presence_name(p: rukibldr::verify::Presence) -> &'static str {
    use rukibldr::verify::Presence;
    match p {
        Presence::Present => "present",
        Presence::Missing => "missing",
        Presence::Duplicate => "duplicate",
        Presence::Empty => "empty",
        _ => "unknown",
    }
}

fn uki_diag(code: &str, message: String) -> Json {
    Json::Object(vec![
        ("severity", Json::str("error")),
        ("code", Json::str(code)),
        ("scope", Json::str("uki")),
        ("entry", Json::Null),
        ("message", Json::str(message)),
    ])
}

/// The `.sbat` member of `uki inspect`: `valid` is `null` when there is no single
/// non-empty `.sbat` section to examine (the reason is a `missing_section`, `duplicate_section` or
/// `empty_section` diagnostic).
fn sbat_json(r: &rukibldr::UkiReport) -> Json {
    use rukibldr::verify::Problem;
    let invalid = r.problems.iter().find_map(|p| match p {
        Problem::SbatInvalid(e) => Some(e),
        _ => None,
    });
    let (valid, kind) = match (&r.sbat, invalid) {
        (Some(_), _) => (Json::Bool(true), Json::Null),
        (None, Some(e)) => (Json::Bool(false), Json::str(e.kind())),
        (None, None) => (Json::Null, Json::Null),
    };
    let records = r.sbat.as_deref().unwrap_or_default();
    Json::Object(vec![
        ("valid", valid),
        ("invalid_kind", kind),
        (
            "records",
            Json::Array(
                records
                    .iter()
                    .map(|x| {
                        Json::Object(vec![
                            ("component_name", Json::str(x.component_name.clone())),
                            ("component_generation", Json::int(x.component_generation)),
                            ("vendor_name", Json::str(x.vendor_name.clone())),
                            (
                                "vendor_package_name",
                                Json::str(x.vendor_package_name.clone()),
                            ),
                            ("vendor_version", Json::str(x.vendor_version.clone())),
                            ("vendor_url", Json::str(x.vendor_url.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn initrd_json(r: &rukibldr::UkiReport) -> Json {
    use rukibldr::initrd::Payload;
    let none = |state: &str, detail: Option<String>| {
        Json::Object(vec![
            ("state", Json::str(state)),
            ("compression", Json::Null),
            ("payload_offset", Json::Null),
            ("uncompressed_cpio", Json::Null),
            ("early_cpio_archives", Json::Null),
            ("early_cpio_bytes", Json::Null),
            ("detail", opt_str(detail)),
        ])
    };
    match &r.initrd {
        None => none("not_examined", None),
        Some(Err(e)) => none("invalid", Some(e.to_string())),
        Some(Ok(l)) => {
            let (compression, offset, uncompressed) = match l.payload {
                Payload::Compressed {
                    compression,
                    offset,
                } => (Json::str(compression.to_string()), Json::int(offset), false),
                Payload::UncompressedCpio => (Json::Null, Json::Null, true),
                _ => (Json::Null, Json::Null, false),
            };
            Json::Object(vec![
                ("state", Json::str("detected")),
                ("compression", compression),
                ("payload_offset", offset),
                ("uncompressed_cpio", Json::Bool(uncompressed)),
                ("early_cpio_archives", Json::count(l.cpio_archives)),
                ("early_cpio_bytes", Json::int(l.cpio_prefix_bytes)),
                ("detail", Json::Null),
            ])
        }
    }
}

fn signature_json(r: &rukibldr::UkiReport) -> Json {
    let (present, count, entries, error) = match &r.certificate_entries {
        Ok(list) => (
            Json::Bool(!list.is_empty()),
            Json::count(list.len()),
            Json::Array(
                list.iter()
                    .map(|e| {
                        Json::Object(vec![
                            ("table_offset", Json::int(e.offset)),
                            ("length", Json::int(e.length)),
                            ("revision", Json::str(format!("{:#06x}", e.revision))),
                            (
                                "certificate_type",
                                Json::str(format!("{:#06x}", e.certificate_type)),
                            ),
                        ])
                    })
                    .collect(),
            ),
            Json::Null,
        ),
        Err(e) => (
            Json::Null,
            Json::Null,
            Json::Array(vec![]),
            Json::str(e.clone()),
        ),
    };
    Json::Object(vec![
        ("present", present),
        (
            "certificate_table_present",
            Json::Bool(r.certificate_table.is_some()),
        ),
        ("certificate_entry_count", count),
        ("entries", entries),
        ("table_error", error),
        ("cryptographic_verification", Json::str("not_performed")),
        ("note", Json::str(SIGNATURE_NOT_VERIFIED)),
    ])
}

/// The `uki inspect` document. Every field is always present (`null` or `[]` when unknown).
pub(crate) fn uki_inspect(
    outcome: &crate::uki::Outcome,
    cmd: &Command,
    status: ExitStatus,
    path: &std::path::Path,
    kver: Option<&rukibldr::KernelRelease>,
    build_id: Option<&rukibldr::BuildId>,
) -> Json {
    use crate::uki::Outcome;
    let expected = Json::Object(vec![
        ("kernel_release", opt_str(kver.map(ToString::to_string))),
        ("build_id", opt_str(build_id.map(ToString::to_string))),
    ]);
    let mut body = vec![
        ("path", Json::str(path.display().to_string())),
        ("expected", expected),
    ];
    let (report, image_error, size, sha256) = match outcome {
        Outcome::Unreadable(e) => (None, Some(e), None, None),
        Outcome::InvalidPe {
            error,
            size,
            sha256,
        } => (None, Some(error), *size, sha256.map(|d| d.to_string())),
        Outcome::Inspected(r) => (
            Some(r.as_ref()),
            None,
            Some(r.size),
            Some(r.sha256.to_string()),
        ),
    };
    body.push((
        "file",
        Json::Object(vec![
            ("size", Json::opt(size, Json::int)),
            ("sha256", opt_str(sha256)),
        ]),
    ));
    body.push((
        "image_error",
        Json::opt(image_error, |e| {
            Json::Object(vec![
                ("kind", Json::str(e.kind)),
                ("message", Json::str(e.message.clone())),
            ])
        }),
    ));
    let Some(r) = report else {
        let null_obj =
            |keys: &[&'static str]| Json::Object(keys.iter().map(|k| (*k, Json::Null)).collect());
        body.extend([
            ("architecture", null_obj(&["machine", "name"])),
            ("kernel", null_obj(&["version_string", "release"])),
            (
                "cmdline",
                Json::Object(vec![
                    ("text", Json::Null),
                    ("build_tokens", Json::Array(vec![])),
                ]),
            ),
            ("os_release", Json::Null),
            (
                "sbat",
                Json::Object(vec![
                    ("valid", Json::Null),
                    ("invalid_kind", Json::Null),
                    ("records", Json::Array(vec![])),
                ]),
            ),
            ("sections", Json::Array(vec![])),
            ("required_sections", Json::Array(vec![])),
            (
                "initrd",
                Json::Object(vec![
                    ("state", Json::str("not_examined")),
                    ("compression", Json::Null),
                    ("payload_offset", Json::Null),
                    ("uncompressed_cpio", Json::Null),
                    ("early_cpio_archives", Json::Null),
                    ("early_cpio_bytes", Json::Null),
                    ("detail", Json::Null),
                ]),
            ),
            (
                "signature",
                Json::Object(vec![
                    ("present", Json::Null),
                    ("certificate_table_present", Json::Null),
                    ("certificate_entry_count", Json::Null),
                    ("entries", Json::Array(vec![])),
                    ("table_error", Json::Null),
                    ("cryptographic_verification", Json::str("not_performed")),
                    ("note", Json::str(SIGNATURE_NOT_VERIFIED)),
                ]),
            ),
            (
                "structure",
                Json::Object(vec![("valid", Json::Null), ("problem_count", Json::Null)]),
            ),
        ]);
        let (code, message) = match outcome {
            Outcome::Unreadable(e) => ("file_unreadable", e.message.clone()),
            Outcome::InvalidPe { error, .. } => ("invalid_pe", error.message.clone()),
            Outcome::Inspected(_) => ("internal", String::new()),
        };
        body.push(("diagnostics", Json::Array(vec![uki_diag(code, message)])));
        return envelope(cmd, status, body);
    };
    body.extend([
        (
            "architecture",
            Json::Object(vec![
                ("machine", Json::str(format!("{:#06x}", r.machine))),
                (
                    "name",
                    opt_str(rukibldr::pe::machine_name(r.machine).map(str::to_owned)),
                ),
            ]),
        ),
        (
            "kernel",
            Json::Object(vec![
                ("version_string", opt_str(r.kernel_version.clone())),
                ("release", opt_str(r.kernel_release.clone())),
            ]),
        ),
        (
            "cmdline",
            Json::Object(vec![
                ("text", opt_str(r.cmdline.clone())),
                (
                    "build_tokens",
                    Json::Array(
                        r.build_tokens
                            .iter()
                            .map(|t| Json::str(t.clone()))
                            .collect(),
                    ),
                ),
            ]),
        ),
        (
            "os_release",
            Json::opt(r.os_release.as_ref(), |o| {
                Json::Object(vec![
                    ("id", opt_str(o.get("ID").map(str::to_owned))),
                    (
                        "version_id",
                        opt_str(o.get("VERSION_ID").map(str::to_owned)),
                    ),
                    (
                        "pretty_name",
                        opt_str(o.get("PRETTY_NAME").map(str::to_owned)),
                    ),
                ])
            }),
        ),
        ("sbat", sbat_json(r)),
        (
            "sections",
            Json::Array(
                r.sections
                    .iter()
                    .map(|s| {
                        let name = s.name.to_string();
                        let required = rukibldr::verify::REQUIRED_SECTIONS.contains(&name.as_str());
                        Json::Object(vec![
                            ("name", Json::str(name)),
                            ("required", Json::Bool(required)),
                            ("virtual_address", Json::int(s.virtual_address)),
                            ("virtual_size", Json::int(s.virtual_size)),
                            ("raw_size", Json::int(s.raw_size)),
                            ("file_offset", Json::int(s.file_offset)),
                            ("raw_sha256", Json::str(s.raw_sha256.to_string())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "required_sections",
            Json::Array(
                r.required_sections
                    .iter()
                    .map(|q| {
                        Json::Object(vec![
                            ("name", Json::str(q.name)),
                            ("count", Json::count(q.count)),
                            ("state", Json::str(presence_name(q.presence))),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("initrd", initrd_json(r)),
        ("signature", signature_json(r)),
        (
            "structure",
            Json::Object(vec![
                ("valid", Json::Bool(r.is_valid())),
                ("problem_count", Json::count(r.problems.len())),
            ]),
        ),
        (
            "diagnostics",
            Json::Array(
                r.problems
                    .iter()
                    .map(|p| uki_diag(p.code(), p.to_string()))
                    .collect(),
            ),
        ),
    ]);
    envelope(cmd, status, body)
}
