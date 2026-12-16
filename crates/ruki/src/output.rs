//! The layout of the human-readable output, shared by every command: aligned fields, trees and
//! `Error:`, `Warning:` and `Note:` lines. JSON output never passes through here.

use rukibldr::BuildId;

use crate::state::BuildState;

/// What a line tells the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Info,
    Note,
    Warning,
    Error,
}

impl Level {
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Self::Info => "",
            Self::Note => "Note: ",
            Self::Warning => "Warning: ",
            Self::Error => "Error: ",
        }
    }
}

/// A line of a report.
pub(crate) type Line = (Level, String);

/// Renders `lines`, one per line.
pub(crate) fn lines(lines: &[Line]) -> String {
    lines
        .iter()
        .map(|(level, text)| format!("{}{text}\n", level.prefix()))
        .collect()
}

/// `Error: <Message>.`
pub(crate) fn error(message: &str) -> String {
    lines(&[(Level::Error, sentence(message))])
}

/// Names that keep their lower-case first letter at the start of a sentence.
const LOWER_CASE_NAMES: [&str; 12] = [
    "cryptsetup",
    "dracut",
    "efivarfs",
    "fwupd",
    "mokutil",
    "openssl",
    "ruki",
    "sbsign",
    "sbverify",
    "shim",
    "systemctl",
    "ukify",
];

/// `message` as a sentence: a capital first letter, unless it starts with a name, a path or an
/// identifier, and a final full stop.
pub(crate) fn sentence(message: &str) -> String {
    let message = message.trim();
    let first = message.split_whitespace().next().unwrap_or_default();
    let word = first.trim_end_matches([',', ':']);
    let word = word.strip_suffix("'s").unwrap_or(word);
    let plain = word.bytes().all(|b| b.is_ascii_lowercase()) && !LOWER_CASE_NAMES.contains(&word);
    let mut out = String::with_capacity(message.len().saturating_add(1));
    let mut chars = message.chars();
    match chars.next() {
        Some(c) if plain => out.extend(c.to_uppercase()),
        Some(c) => out.push(c),
        None => {}
    }
    out.push_str(chars.as_str());
    stop(&out)
}

/// `message` with a final full stop, for use after a colon.
pub(crate) fn stop(message: &str) -> String {
    let message = message.trim();
    if message.is_empty() || message.ends_with(['.', '!', '?', ':']) {
        message.to_owned()
    } else {
        format!("{message}.")
    }
}

/// A block of `Label:  value` lines with aligned values.
#[derive(Debug, Default)]
pub(crate) struct Fields(Vec<(String, String)>);

impl Fields {
    pub(crate) fn add(&mut self, label: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.0.push((label.into(), value.into()));
        self
    }

    pub(crate) fn render(&self) -> String {
        let width = self
            .0
            .iter()
            .map(|(l, _)| l.chars().count())
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.0
            .iter()
            .map(|(label, value)| {
                let label = format!("{label}:");
                format!("  {label:<width$}  {value}\n")
            })
            .collect()
    }
}

/// A node of a tree.
#[derive(Debug, Default)]
pub(crate) struct Node {
    label: String,
    value: String,
    children: Vec<Node>,
}

impl Node {
    pub(crate) fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            children: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, child: Self) {
        self.children.push(child);
    }

    /// Renders the node as the root of a tree, in the style of `lsblk`.
    pub(crate) fn render(&self) -> String {
        let root = format!("{}  {}", self.label, self.value);
        let mut out = format!("{}\n", root.trim_end());
        self.render_children(&mut out, "");
        out
    }

    fn render_children(&self, out: &mut String, indent: &str) {
        let width = self
            .children
            .iter()
            .map(|c| c.label.chars().count())
            .max()
            .unwrap_or(0);
        let last = self.children.len().saturating_sub(1);
        for (n, child) in self.children.iter().enumerate() {
            let (branch, below) = if n == last {
                ("└─ ", "   ")
            } else {
                ("├─ ", "│  ")
            };
            let line = format!("{indent}{branch}{:<width$}  {}", child.label, child.value);
            out.push_str(line.trim_end());
            out.push('\n');
            child.render_children(out, &format!("{indent}{below}"));
        }
    }
}

/// The first eight digits of a build id, as shown to users and accepted by `ruki boot`.
pub(crate) fn short(id: &BuildId) -> String {
    id.to_string().chars().take(8).collect()
}

/// `1 build`, `2 builds`.
pub(crate) fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// What a build state means to the user. The ledger and JSON keep [`BuildState::as_str`].
pub(crate) fn state_name(s: BuildState) -> &'static str {
    match s {
        BuildState::Built => "Built, not signed",
        BuildState::Signed => "Signed, not installed",
        BuildState::Quarantined => "Build failed",
        BuildState::Installed => "Installed, no boot entry",
        BuildState::Registered => "Waiting for a trial boot",
        BuildState::Deferred => "Trial boot postponed",
        BuildState::Staged => "Trial at the next boot",
        BuildState::Trying => "Trial boot running",
        BuildState::Preempted => "Trial boot replaced by another boot request",
        BuildState::FellBack => "Trial boot did not start",
        BuildState::Mismatch => "Trial boot started a different image",
        BuildState::NotConfirmed => "Trial boot not confirmed",
        BuildState::Good => "Default",
        BuildState::Superseded => "Previous default",
        BuildState::Rejected => "Rolled back",
        BuildState::Retired => "Removed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_become_sentences_without_renaming_anything() {
        for (message, want) in [
            ("no mount at /", "No mount at /."),
            ("build 1 is gone", "Build 1 is gone."),
            ("/boot/efi is full", "/boot/efi is full."),
            ("tpm.unlock is not `tpm2`", "tpm.unlock is not `tpm2`."),
            ("dracut failed", "dracut failed."),
            ("shim's list is unreadable", "shim's list is unreadable."),
            ("systemd-cryptenroll failed", "systemd-cryptenroll failed."),
            ("Already a sentence.", "Already a sentence."),
            ("", ""),
        ] {
            assert_eq!(sentence(message), want);
        }
    }

    #[test]
    fn field_values_are_aligned() {
        let mut f = Fields::default();
        f.add("Key", "a").add("Certificate", "b");
        assert_eq!(f.render(), "  Key:          a\n  Certificate:  b\n");
    }

    #[test]
    fn trees_align_siblings_and_mark_the_last_child() {
        let mut root = Node::new("/var/lib/ruki", "");
        let mut builds = Node::new("Builds", "1");
        let mut b = Node::new("677b65e5", "7.3.8");
        b.push(Node::new("State", "Default"));
        b.push(Node::new("UKI", "x.efi"));
        builds.push(b);
        root.push(builds);
        root.push(Node::new("Lock", "Free"));
        assert_eq!(
            root.render(),
            "/var/lib/ruki\n\
             ├─ Builds  1\n\
             │  └─ 677b65e5  7.3.8\n\
             │     ├─ State  Default\n\
             │     └─ UKI    x.efi\n\
             └─ Lock    Free\n"
        );
    }
}
