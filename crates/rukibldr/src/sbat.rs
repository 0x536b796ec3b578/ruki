//! Strict validation of the raw `.sbat` section bytes that shim reads.
//!
//! shim reads `SizeOfRawData` bytes and stops, silently and successfully, at the first line that
//! begins with a NUL, so records after a NUL escape SBAT revocation (dracut 108 produced such a
//! section). The accepted form is 1 to [`MAX_RECORDS`] lines of exactly [`FIELDS`] printable
//! fields, then only NUL padding, with the records inside `VirtualSize`. The first record is
//! `sbat,1`, generations are 1 to 65535 (shim stores them in a `UINT16`) and no component appears
//! twice. Anything else is refused; nothing is rewritten.

use std::fmt;

use crate::pe::Section;

/// Largest accepted `.sbat` section (`SizeOfRawData`), in bytes.
pub const MAX_SECTION_SIZE: u32 = 64 * 1024;
/// Largest accepted number of records.
pub const MAX_RECORDS: usize = 64;
/// Largest accepted field, in bytes.
pub const MAX_FIELD_LEN: usize = 256;
/// Fields per record (`struct sbat_section_entry` in shim).
pub const FIELDS: usize = 6;
/// The component every UKI must carry: the systemd-stub that shim actually starts.
pub const STUB_COMPONENT: &str = "systemd-stub";
/// dracut's default first record (`SBAT_DEFAULT` in `/usr/bin/dracut`, identical in dracut 108-8
/// and 111-5). dracut writes it first and removes every line equal to it from the kernel's and
/// the stub's `.sbat` before appending them.
pub const DRACUT_DEFAULT_RECORD: &str =
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md";

const BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// One validated SBAT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbatRecord {
    /// `component_name`, compared against the `SbatLevel` variable.
    pub component_name: String,
    pub component_generation: u16,
    pub vendor_name: String,
    pub vendor_package_name: String,
    pub vendor_version: String,
    pub vendor_url: String,
}

impl fmt::Display for SbatRecord {
    /// The record as one CSV line, without the newline. Validated records render byte for byte
    /// as they were read.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{},{},{},{},{},{}",
            self.component_name,
            self.component_generation,
            self.vendor_name,
            self.vendor_package_name,
            self.vendor_version,
            self.vendor_url
        )
    }
}

/// Why a `.sbat` section was refused. Record and field numbers are 1-based; offsets are from the
/// start of the raw section.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SbatError {
    #[error("the section is {size} bytes, but the limit is {max}")]
    TooLarge {
        /// `SizeOfRawData`.
        size: u32,
        /// [`MAX_SECTION_SIZE`].
        max: u32,
    },
    #[error("SizeOfRawData {raw} is smaller than VirtualSize {virtual_size}")]
    RawSmallerThanVirtual {
        /// `SizeOfRawData`.
        raw: u32,
        virtual_size: u32,
    },
    #[error("the section has relocations")]
    Relocations,
    #[error("the section holds no record")]
    Empty,
    #[error("the section starts with a UTF-8 byte order mark")]
    ByteOrderMark,
    /// A non-NUL byte follows a NUL byte. shim stops at the NUL: everything after it is invisible
    /// to SBAT revocation.
    #[error("non-NUL data at offset {offset} after a NUL byte at offset {nul}: shim ignores it")]
    DataAfterNul {
        /// The first NUL byte.
        nul: usize,
        /// The first non-NUL byte after it.
        offset: usize,
    },
    #[error("the last record does not end with a newline")]
    MissingFinalNewline,
    #[error("the records end at offset {end}, beyond VirtualSize {virtual_size}")]
    BeyondVirtualSize {
        /// The end of the records (exclusive).
        end: usize,
        virtual_size: u32,
    },
    #[error("blank line at offset {offset}")]
    BlankLine { offset: usize },
    #[error("carriage return at offset {offset}")]
    CarriageReturn { offset: usize },
    #[error("byte {byte:#04x} at offset {offset} is not printable ASCII")]
    InvalidByte { offset: usize, byte: u8 },
    #[error("more than {max} records")]
    TooManyRecords {
        /// [`MAX_RECORDS`].
        max: usize,
    },
    #[error("record {record} has {found} fields, but exactly {FIELDS} are required")]
    FieldCount {
        record: usize,
        /// Fields found.
        found: usize,
    },
    #[error("record {record} field {field} is empty")]
    EmptyField { record: usize, field: usize },
    #[error("record {record} field {field} is {len} bytes, but the limit is {MAX_FIELD_LEN}")]
    FieldTooLong {
        record: usize,
        field: usize,
        /// Its length.
        len: usize,
    },
    #[error("record {record}: component name {name:?} is not [A-Za-z0-9._-]+")]
    InvalidComponentName { record: usize, name: String },
    #[error(
        "record {record}: generation {value:?} is not a decimal number from 1 to 65535 without leading zeros"
    )]
    InvalidGeneration { record: usize, value: String },
    #[error("the first record is not the sbat,1 self-entry")]
    FirstRecordNotSbat,
    #[error("component {name} appears more than once")]
    DuplicateComponent {
        /// The component name.
        name: String,
    },
    #[error("no {STUB_COMPONENT} record")]
    MissingStubRecord,
}

impl SbatError {
    /// A stable machine-readable kind (snake case), reported as the detail of `sbat_invalid`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => "too_large",
            Self::RawSmallerThanVirtual { .. } => "raw_smaller_than_virtual",
            Self::Relocations => "relocations",
            Self::Empty => "empty",
            Self::ByteOrderMark => "byte_order_mark",
            Self::DataAfterNul { .. } => "data_after_nul",
            Self::MissingFinalNewline => "missing_final_newline",
            Self::BeyondVirtualSize { .. } => "beyond_virtual_size",
            Self::BlankLine { .. } => "blank_line",
            Self::CarriageReturn { .. } => "carriage_return",
            Self::InvalidByte { .. } => "invalid_byte",
            Self::TooManyRecords { .. } => "too_many_records",
            Self::FieldCount { .. } => "field_count",
            Self::EmptyField { .. } => "empty_field",
            Self::FieldTooLong { .. } => "field_too_long",
            Self::InvalidComponentName { .. } => "invalid_component_name",
            Self::InvalidGeneration { .. } => "invalid_generation",
            Self::FirstRecordNotSbat => "first_record_not_sbat",
            Self::DuplicateComponent { .. } => "duplicate_component",
            Self::MissingStubRecord => "missing_stub_record",
        }
    }
}

/// Validates the header of a `.sbat` section and the raw bytes shim reads from it (`raw` must be
/// exactly the `SizeOfRawData` bytes at `PointerToRawData`, as [`crate::pe::UkiImage::section_raw`]
/// returns), and returns its records.
///
/// # Errors
///
/// The first [`SbatError`] found, in the order: size limit, `SizeOfRawData >= VirtualSize`,
/// relocations, then [`parse_records`].
pub fn check_section(section: &Section, raw: &[u8]) -> Result<Vec<SbatRecord>, SbatError> {
    if section.raw_size > MAX_SECTION_SIZE {
        return Err(SbatError::TooLarge {
            size: section.raw_size,
            max: MAX_SECTION_SIZE,
        });
    }
    if section.raw_size < section.virtual_size {
        return Err(SbatError::RawSmallerThanVirtual {
            raw: section.raw_size,
            virtual_size: section.virtual_size,
        });
    }
    if section.number_of_relocations != 0 || section.pointer_to_relocations != 0 {
        return Err(SbatError::Relocations);
    }
    parse_records(raw, section.virtual_size)
}

/// Parses the raw bytes of a `.sbat` section strictly (see the module documentation).
///
/// # Errors
///
/// The first [`SbatError`] found. Never panics; the work is linear in `raw.len()`, which is
/// refused above [`MAX_SECTION_SIZE`].
pub fn parse_records(raw: &[u8], virtual_size: u32) -> Result<Vec<SbatRecord>, SbatError> {
    let size = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    if size > MAX_SECTION_SIZE {
        return Err(SbatError::TooLarge {
            size,
            max: MAX_SECTION_SIZE,
        });
    }
    if raw.starts_with(BOM) {
        return Err(SbatError::ByteOrderMark);
    }
    // RECORDS PADDING: nothing but NUL may follow the first NUL.
    let text_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let (text, padding) = raw.split_at(text_end);
    if let Some(p) = padding.iter().position(|&b| b != 0) {
        return Err(SbatError::DataAfterNul {
            nul: text_end,
            offset: text_end.saturating_add(p),
        });
    }
    let Some((&last, body)) = text.split_last() else {
        return Err(SbatError::Empty);
    };
    if last != b'\n' {
        return Err(SbatError::MissingFinalNewline);
    }
    if text_end > usize::try_from(virtual_size).unwrap_or(usize::MAX) {
        return Err(SbatError::BeyondVirtualSize {
            end: text_end,
            virtual_size,
        });
    }
    let mut records: Vec<SbatRecord> = Vec::new();
    let mut offset = 0_usize;
    for line in body.split(|&b| b == b'\n') {
        if line.is_empty() {
            return Err(SbatError::BlankLine { offset });
        }
        if records.len() >= MAX_RECORDS {
            return Err(SbatError::TooManyRecords { max: MAX_RECORDS });
        }
        for (i, &byte) in line.iter().enumerate() {
            let at = offset.saturating_add(i);
            if byte == b'\r' {
                return Err(SbatError::CarriageReturn { offset: at });
            }
            if !(0x20..=0x7E).contains(&byte) {
                return Err(SbatError::InvalidByte { offset: at, byte });
            }
        }
        let record = records.len().saturating_add(1);
        records.push(parse_record(line, record)?);
        offset = offset.saturating_add(line.len()).saturating_add(1);
    }
    match records.first() {
        Some(first) if first.component_name == "sbat" && first.component_generation == 1 => {}
        _ => return Err(SbatError::FirstRecordNotSbat),
    }
    for (i, r) in records.iter().enumerate() {
        let earlier = records.get(..i).unwrap_or_default();
        if earlier.iter().any(|e| e.component_name == r.component_name) {
            return Err(SbatError::DuplicateComponent {
                name: r.component_name.clone(),
            });
        }
    }
    Ok(records)
}

/// One record (printable ASCII already checked).
fn parse_record(line: &[u8], record: usize) -> Result<SbatRecord, SbatError> {
    let fields: Vec<&[u8]> = line.split(|&b| b == b',').collect();
    let [name, generation, vendor, package, version, url] = fields.as_slice() else {
        return Err(SbatError::FieldCount {
            record,
            found: fields.len(),
        });
    };
    let text = |field: usize, bytes: &[u8]| -> Result<String, SbatError> {
        if bytes.is_empty() {
            return Err(SbatError::EmptyField { record, field });
        }
        if bytes.len() > MAX_FIELD_LEN {
            return Err(SbatError::FieldTooLong {
                record,
                field,
                len: bytes.len(),
            });
        }
        Ok(String::from_utf8_lossy(bytes).into_owned())
    };
    let component_name = text(1, name)?;
    let generation_text = text(2, generation)?;
    let vendor_name = text(3, vendor)?;
    let vendor_package_name = text(4, package)?;
    let vendor_version = text(5, version)?;
    let vendor_url = text(6, url)?;
    if !component_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SbatError::InvalidComponentName {
            record,
            name: component_name,
        });
    }
    let Some(component_generation) = parse_generation(&generation_text) else {
        return Err(SbatError::InvalidGeneration {
            record,
            value: generation_text,
        });
    };
    Ok(SbatRecord {
        component_name,
        component_generation,
        vendor_name,
        vendor_package_name,
        vendor_version,
        vendor_url,
    })
}

/// A generation: ASCII digits, no leading zero, 1 to 65535.
fn parse_generation(s: &str) -> Option<u16> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok()
}

/// Requires the [`STUB_COMPONENT`] record that every UKI must carry.
pub fn check_uki_records(records: &[SbatRecord]) -> Result<(), SbatError> {
    if records.iter().any(|r| r.component_name == STUB_COMPONENT) {
        Ok(())
    } else {
        Err(SbatError::MissingStubRecord)
    }
}

/// dracut's default record ([`DRACUT_DEFAULT_RECORD`]) as a record.
#[must_use]
pub fn dracut_default_record() -> SbatRecord {
    SbatRecord {
        component_name: "sbat".to_owned(),
        component_generation: 1,
        vendor_name: "SBAT Version".to_owned(),
        vendor_package_name: "sbat".to_owned(),
        vendor_version: "1".to_owned(),
        vendor_url: "https://github.com/rhboot/shim/blob/main/SBAT.md".to_owned(),
    }
}

/// The records dracut's native UKI path writes for this kernel and stub (`get_sbat_string` in
/// dracut 108/111): [`DRACUT_DEFAULT_RECORD`], then the kernel's records, then the stub's, each
/// without records equal to the default one. Ruki never passes `--sbat`.
#[must_use]
pub fn expected_uki_records(kernel: &[SbatRecord], stub: &[SbatRecord]) -> Vec<SbatRecord> {
    let default = dracut_default_record();
    let mut out = vec![default.clone()];
    out.extend(
        kernel
            .iter()
            .chain(stub.iter())
            .filter(|r| **r != default)
            .cloned(),
    );
    out
}
