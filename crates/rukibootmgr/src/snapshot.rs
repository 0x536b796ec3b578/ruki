//! A read-only snapshot of the firmware boot configuration.
//!
//! Every `Boot####` variable is kept, decodable or not: decoding failures are recorded per
//! entry and never stop the inspection of other entries.

use std::collections::BTreeMap;

use crate::decode::DecodeError;
use crate::guid::EFI_GLOBAL_VARIABLE;
use crate::loadopt::{BootIndex, BootOrder, LoadOption};
use crate::observation::Observation;
use crate::vars::{VarAttributes, VarId, VarReader};

/// One `Boot####` variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootEntryRecord {
    /// Index (`####`).
    pub index: BootIndex,
    /// The efivarfs variable name as found (may use lowercase hex).
    pub variable_name: String,
    /// The variable read result. If not present, `load_option` is `None`.
    pub raw: Observation<(VarAttributes, Vec<u8>)>,
    /// Decoded load option, or the structured decoding error.
    pub load_option: Option<Result<LoadOption, DecodeError>>,
    /// Whether the variable is immutable in efivarfs.
    pub immutable: Observation<bool>,
}

/// The firmware boot configuration as visible through a [`VarReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSnapshot {
    /// `BootCurrent`: the option the firmware started for this boot.
    pub boot_current: Observation<BootIndex>,
    /// `BootNext`: one-shot option for the next boot (normally missing).
    pub boot_next: Observation<BootIndex>,
    pub boot_order: Observation<BootOrder>,
    /// Whether the variable directory could be listed. If not, `entries` only contains
    /// options referenced by `BootOrder`/`BootNext`/`BootCurrent`.
    pub listing: Observation<()>,
    /// All `Boot####` entries found by listing or by reference.
    pub entries: BTreeMap<BootIndex, BootEntryRecord>,
}

impl BootSnapshot {
    /// Reads the boot configuration. Read-only.
    #[must_use]
    pub fn read(vars: &dyn VarReader) -> Self {
        let boot_current = read_index(vars, "BootCurrent");
        let boot_next = read_index(vars, "BootNext");
        let boot_order =
            read_global(vars, "BootOrder").and_then(|data| match BootOrder::decode(&data) {
                Ok(o) => Observation::Present(o),
                Err(e) => Observation::Invalid(format!("BootOrder: {e}")),
            });

        let mut names: BTreeMap<BootIndex, String> = BTreeMap::new();
        let listing = vars.list().map(|l| {
            for id in l.ids.iter().filter(|id| id.guid() == EFI_GLOBAL_VARIABLE) {
                if let Some(idx) = BootIndex::from_variable_name(id.name()) {
                    names.entry(idx).or_insert_with(|| id.name().to_owned());
                }
            }
        });

        // Also read entries that are referenced but were not listed (listing failure or dangling).
        let mut referenced: Vec<BootIndex> = boot_order
            .present()
            .map(|o| o.0.clone())
            .unwrap_or_default();
        referenced.extend(boot_current.present().copied());
        referenced.extend(boot_next.present().copied());
        for idx in referenced {
            names.entry(idx).or_insert_with(|| idx.variable_name());
        }

        let entries = names
            .into_iter()
            .map(|(index, variable_name)| (index, read_entry(vars, index, variable_name)))
            .collect();

        Self {
            boot_current,
            boot_next,
            boot_order,
            listing,
            entries,
        }
    }

    /// Present entries that are not listed in `BootOrder` (empty if `BootOrder` is unknown).
    #[must_use]
    pub fn entries_not_in_order(&self) -> Vec<BootIndex> {
        let Some(order) = self.boot_order.present() else {
            return Vec::new();
        };
        self.entries
            .values()
            .filter(|e| e.raw.present().is_some() && !order.contains(e.index))
            .map(|e| e.index)
            .collect()
    }
}

fn read_entry(vars: &dyn VarReader, index: BootIndex, variable_name: String) -> BootEntryRecord {
    let Ok(id) = VarId::new(&variable_name, EFI_GLOBAL_VARIABLE) else {
        return BootEntryRecord {
            index,
            raw: Observation::Unknown(format!("invalid name {variable_name}")),
            load_option: None,
            immutable: Observation::Unknown("invalid name".into()),
            variable_name,
        };
    };
    let raw = vars.read(&id).map(|r| (r.attributes, r.data));
    let load_option = raw.present().map(|(_, data)| LoadOption::decode(data));
    let immutable = if raw.present().is_some() {
        vars.immutable(&id)
    } else {
        raw.clone().map(|_| false)
    };
    BootEntryRecord {
        index,
        variable_name,
        raw,
        load_option,
        immutable,
    }
}

fn read_global(vars: &dyn VarReader, name: &str) -> Observation<Vec<u8>> {
    match VarId::new(name, EFI_GLOBAL_VARIABLE) {
        Ok(id) => vars.read(&id).map(|r| r.data),
        Err(e) => Observation::Unknown(e.to_string()),
    }
}

fn read_index(vars: &dyn VarReader, name: &str) -> Observation<BootIndex> {
    read_global(vars, name).and_then(|data| match BootIndex::decode(&data) {
        Ok(i) => Observation::Present(i),
        Err(e) => Observation::Invalid(format!("{name}: {e}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vars::MemoryReader;

    fn gid(name: &str) -> VarId {
        VarId::new(name, EFI_GLOBAL_VARIABLE).unwrap()
    }

    #[test]
    fn dangling_order_reference_is_reported_and_others_still_decoded() {
        let entry = crate::loadopt::LoadOption {
            attributes: crate::loadopt::LoadOptionAttributes(1),
            description: "A".into(),
            device_path: crate::devpath::DevicePath::default(),
            optional_data: vec![],
        }
        .encode()
        .unwrap();
        let r = MemoryReader::new()
            .with_var(gid("BootOrder"), 7, &[1, 0, 2, 0])
            .with_var(gid("BootCurrent"), 6, &[1, 0])
            .with_var(gid("Boot0001"), 7, &entry)
            .with_var(gid("Boot0003"), 7, &[0xFF]); // malformed, not in BootOrder
        let s = BootSnapshot::read(&r);
        assert_eq!(s.boot_current, Observation::Present(BootIndex(1)));
        assert!(s.boot_next.is_missing());
        assert_eq!(s.entries_not_in_order(), vec![BootIndex(3)]);
        assert!(matches!(s.entries[&BootIndex(1)].load_option, Some(Ok(_))));
        assert!(matches!(s.entries[&BootIndex(3)].load_option, Some(Err(_))));
    }

    #[test]
    fn invalid_boot_next_length_is_invalid_not_missing() {
        let r = MemoryReader::new().with_var(gid("BootNext"), 7, &[1, 0, 0]);
        assert_eq!(BootSnapshot::read(&r).boot_next.state(), "invalid");
    }
}
