//! Output of the read-only `ruki state` command.

use crate::ExitStatus;
use crate::json::Json;
use crate::output::{Node, count, short, state_name};
use crate::state::codec::index_text;
use crate::state::intent::Intent;
use crate::state::{BuildRecord, BuildState, LedgerLoad, LockStatus, StateView};

/// Exit status: 0 if the state is usable (including "not initialized"), 3 otherwise.
pub(crate) fn status(v: &StateView) -> ExitStatus {
    if v.writes_allowed() {
        ExitStatus::Success
    } else {
        ExitStatus::Warnings
    }
}

fn record_json(r: &BuildRecord) -> Json {
    Json::Object(vec![
        ("build_id", Json::str(r.id.to_string())),
        ("kver", Json::str(r.kver.as_str())),
        ("state", Json::str(r.state.as_str())),
        (
            "esp_path",
            Json::opt(r.esp_path.as_ref(), |p| Json::str(p.to_string())),
        ),
        (
            "sha256",
            Json::opt(r.sha256.as_ref(), |h| Json::str(h.to_string())),
        ),
        ("size", Json::opt(r.size, Json::int)),
        ("entry", Json::opt(r.entry, |i| Json::str(index_text(i)))),
        (
            "entry_bytes_len",
            Json::opt(r.entry_bytes.as_ref(), |b| Json::count(b.len())),
        ),
        (
            "boot_id",
            Json::opt(r.boot_id.as_ref(), |b| Json::str(b.to_string())),
        ),
        ("kernel_removed", Json::Bool(r.kernel_removed)),
        (
            "inputs",
            Json::opt(r.inputs.as_ref(), |h| Json::str(h.to_string())),
        ),
    ])
}

fn failure_json(f: &crate::state::model::FailureRecord) -> Json {
    Json::Object(vec![
        ("kver", Json::str(f.kver.as_str())),
        ("stage", Json::str(f.stage.as_str())),
        ("code", Json::str(f.code.as_str())),
        (
            "build_id",
            Json::opt(f.build.as_ref(), |b| Json::str(b.to_string())),
        ),
        (
            "inputs",
            Json::opt(f.inputs.as_ref(), |h| Json::str(h.to_string())),
        ),
    ])
}

fn intent_json(i: &Intent) -> Json {
    Json::Object(vec![
        ("kind", Json::str(i.kind())),
        ("build_id", Json::str(i.build().to_string())),
    ])
}

fn lock_name(l: &LockStatus) -> (&'static str, Option<String>) {
    match l {
        LockStatus::Absent => ("absent", None),
        LockStatus::Free => ("free", None),
        LockStatus::Held => ("held", None),
        LockStatus::Unknown(r) => ("unknown", Some(r.clone())),
    }
}

pub(crate) fn json_body(v: &StateView) -> Vec<(&'static str, Json)> {
    let ledger = match &v.ledger {
        LedgerLoad::Absent => Json::Object(vec![("state", Json::str("absent"))]),
        LedgerLoad::Present(l) => Json::Object(vec![
            ("state", Json::str("present")),
            ("generation", Json::int(l.generation)),
            (
                "records",
                Json::Array(l.records().map(record_json).collect()),
            ),
            (
                "failures",
                Json::Array(l.failures().map(failure_json).collect()),
            ),
        ]),
        LedgerLoad::Failed(e) => Json::Object(vec![
            ("state", Json::str("unusable")),
            ("code", Json::str(e.code())),
            ("detail", Json::str(e.to_string())),
        ]),
    };
    let intents = match &v.intents {
        Ok(list) => Json::Array(
            list.iter()
                .map(|p| match &p.content {
                    Ok((seq, i)) => {
                        Json::Object(vec![("seq", Json::int(*seq)), ("intent", intent_json(i))])
                    }
                    Err(e) => Json::Object(vec![
                        ("file", Json::str(p.path.display().to_string())),
                        ("error", Json::str(e.code())),
                    ]),
                })
                .collect(),
        ),
        Err(e) => Json::Object(vec![
            ("error", Json::str(e.code())),
            ("detail", Json::str(e.to_string())),
        ]),
    };
    let (lock, lock_detail) = lock_name(&v.lock);
    vec![
        ("state_dir", Json::str(v.paths.dir.display().to_string())),
        ("ledger", ledger),
        ("pending_intents", intents),
        (
            "lock",
            Json::Object(vec![
                ("state", Json::str(lock)),
                ("detail", Json::opt(lock_detail, Json::Str)),
            ]),
        ),
        ("writes_allowed", Json::Bool(v.writes_allowed())),
    ]
}

/// The human-readable text: a tree rooted at the state directory. Removed builds are only counted.
pub(crate) fn human(v: &StateView) -> String {
    let mut root = Node::new(v.paths.dir.display().to_string(), "");
    match &v.ledger {
        LedgerLoad::Absent => root.push(Node::new("Builds", "None, Ruki is not set up")),
        LedgerLoad::Present(l) => {
            let (removed, kept): (Vec<_>, Vec<_>) =
                l.records().partition(|r| r.state == BuildState::Retired);
            let mut builds = Node::new(
                "Builds",
                match (kept.len(), removed.len()) {
                    (0, 0) => "None".to_owned(),
                    (k, 0) => k.to_string(),
                    (k, r) => format!("{k} ({r} removed)"),
                },
            );
            for r in kept {
                builds.push(build_node(r));
            }
            root.push(builds);
            let failures: Vec<_> = l.failures().collect();
            if !failures.is_empty() {
                let mut node = Node::new("Failures", failures.len().to_string());
                for f in failures {
                    node.push(Node::new(
                        f.kver.to_string(),
                        format!("{} ({})", f.code.as_str(), f.stage.as_str()),
                    ));
                }
                root.push(node);
            }
            if l.disabled {
                root.push(Node::new("Ruki", "Disabled"));
            }
        }
        LedgerLoad::Failed(e) => root.push(Node::new("Builds", format!("Unreadable: {e}"))),
    }
    root.push(match &v.intents {
        Ok(list) if list.is_empty() => Node::new("Journal", "Clean"),
        Ok(list) => {
            let mut node = Node::new(
                "Journal",
                format!("{} interrupted", count(list.len(), "operation")),
            );
            for p in list {
                node.push(match &p.content {
                    Ok((_, i)) => Node::new(i.kind(), format!("build {}", short(i.build()))),
                    Err(e) => Node::new(p.path.display().to_string(), e.to_string()),
                });
            }
            node
        }
        Err(e) => Node::new("Journal", format!("Unreadable: {e}")),
    });
    root.push(Node::new(
        "Lock",
        match &v.lock {
            LockStatus::Absent | LockStatus::Free => "Free".to_owned(),
            LockStatus::Held => "Held by a running ruki command".to_owned(),
            LockStatus::Unknown(r) => format!("Unknown: {r}"),
        },
    ));
    root.push(Node::new(
        "Writes",
        if v.writes_allowed() {
            "Allowed"
        } else {
            "Blocked"
        },
    ));
    root.render()
}

fn build_node(r: &BuildRecord) -> Node {
    let mut node = Node::new(short(&r.id), r.kver.to_string());
    node.push(Node::new(
        "State",
        format!(
            "{}{}",
            state_name(r.state),
            if r.kernel_removed {
                ", kernel package removed"
            } else {
                ""
            }
        ),
    ));
    if let Some(i) = r.entry {
        node.push(Node::new("Entry", format!("Boot{}", index_text(i))));
    }
    if let Some(p) = &r.esp_path {
        node.push(Node::new("UKI", p.to_string()));
    }
    node
}
