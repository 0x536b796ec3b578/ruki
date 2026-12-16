//! PE/COFF inspection of UKIs on top of the `object` crate: section ranges and hashes, the
//! certificate table and the bzImage `kernel_version`. PE32+ only.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{ImageNtHeaders, PeFile64, optional_header_magic};

use crate::hash::Sha256Digest;

/// Largest image [`UkiImage::read`] loads into memory (512 MiB). A generic recovery UKI was
/// estimated at about 230 MiB. Anything larger is refused rather than read.
pub const MAX_IMAGE_SIZE: u64 = 512 * 1024 * 1024;

/// `IMAGE_FILE_MACHINE_AMD64`.
pub const MACHINE_X86_64: u16 = 0x8664;

/// The conventional architecture name of a PE `Machine` value, for reports: `x86_64`,
/// `aarch64`, `riscv64`, `x86` (IA-32) or `arm`. `None` for other values.
#[must_use]
pub fn machine_name(machine: u16) -> Option<&'static str> {
    match machine {
        0x8664 => Some("x86_64"),
        0xaa64 => Some("aarch64"),
        0x5064 => Some("riscv64"),
        0x014c => Some("x86"),
        0x01c2 | 0x01c4 => Some("arm"),
        _ => None,
    }
}

/// An 8-byte PE section name, compared byte-exactly.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SectionName([u8; 8]);

impl SectionName {
    /// Wraps the raw 8 bytes from a section header.
    #[must_use]
    pub const fn from_raw(raw: [u8; 8]) -> Self {
        Self(raw)
    }

    /// Builds a name from a string of at most 8 bytes (NUL-padded).
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let b = name.as_bytes();
        let mut raw = [0_u8; 8];
        raw.get_mut(..b.len())?.copy_from_slice(b);
        Some(Self(raw))
    }

    /// The raw header bytes.
    #[must_use]
    pub const fn as_raw(&self) -> &[u8; 8] {
        &self.0
    }

    /// The name up to the first NUL.
    #[must_use]
    pub fn trimmed(&self) -> &[u8] {
        let end = self.0.iter().position(|&b| b == 0).unwrap_or(self.0.len());
        self.0.get(..end).unwrap_or_default()
    }

    /// Whether this is exactly `name` (for example `".cmdline"`).
    #[must_use]
    pub fn is(&self, name: &str) -> bool {
        self.trimmed() == name.as_bytes()
    }
}

impl fmt::Display for SectionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.trimmed().escape_ascii())
    }
}

impl fmt::Debug for SectionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SectionName({:?})", self.to_string())
    }
}

/// One entry of the section table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: SectionName,
    /// Relative virtual address.
    pub virtual_address: u32,
    /// `VirtualSize`: the size of the section's contents in memory.
    pub virtual_size: u32,
    /// `SizeOfRawData`: the size in the file (padded to the file alignment).
    pub raw_size: u32,
    /// `PointerToRawData`: the file offset.
    pub file_offset: u32,
    /// SHA-256 of the `raw_size` bytes at `file_offset`: the bytes Authenticode covers.
    pub raw_sha256: Sha256Digest,
    /// `PointerToRelocations` (zero in a well-formed image section).
    pub pointer_to_relocations: u32,
    /// `NumberOfRelocations` (zero in a well-formed image section).
    pub number_of_relocations: u16,
}

impl Section {
    /// Length of the meaningful contents: `min(VirtualSize, SizeOfRawData)`, excluding the file
    /// alignment padding.
    #[must_use]
    pub fn content_len(&self) -> u32 {
        self.virtual_size.min(self.raw_size)
    }
}

/// The certificate table (data directory 4). Its "virtual address" is a **file offset**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateTable {
    /// File offset of the table.
    pub file_offset: u32,
    /// Size of the table in bytes.
    pub size: u32,
}

/// One `WIN_CERTIFICATE` entry of the certificate table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateEntry {
    /// Offset of the entry within the table.
    pub offset: u32,
    /// `dwLength`, including the 8-byte header.
    pub length: u32,
    /// `wRevision` (`0x0200` for Authenticode).
    pub revision: u16,
    /// `wCertificateType` (`0x0002` = PKCS#7 `SignedData`).
    pub certificate_type: u16,
}

/// A PE/UKI image could not be read or parsed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PeError {
    #[error("cannot read {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    #[error("image is {size} bytes, but the maximum is {max}")]
    TooLarge {
        /// Size in bytes (at least).
        size: u64,
        /// The limit.
        max: u64,
    },
    #[error("malformed PE image: {0}")]
    Malformed(String),
    #[error("32-bit PE images are not supported")]
    UnsupportedPe32,
    #[error("section {name} raw data (offset {offset}, size {size}) lies outside the file")]
    SectionOutOfBounds {
        name: SectionName,
        /// `PointerToRawData`.
        offset: u32,
        /// `SizeOfRawData`.
        size: u32,
    },
    #[error("certificate table (offset {offset}, size {size}) lies outside the file")]
    CertificateTableOutOfBounds {
        /// File offset.
        offset: u32,
        size: u32,
    },
    #[error("invalid WIN_CERTIFICATE entry at table offset {offset}")]
    CertificateEntryInvalid {
        /// Offset within the table.
        offset: u32,
    },
}

/// A parsed PE32+ image held in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct UkiImage {
    bytes: Vec<u8>,
    machine: u16,
    sections: Vec<Section>,
    certificate_table: Option<CertificateTable>,
    headers: HeaderFacts,
    sha256: Sha256Digest,
}

/// Header facts needed to check that signing changed only what Authenticode allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderFacts {
    /// `SizeOfHeaders` (optional header).
    pub size_of_headers: u32,
    /// File offset of the 4-byte `CheckSum` field (optional header + 64).
    pub checksum_offset: usize,
    /// File offset of the 8-byte certificate-table data-directory entry (`IMAGE_DIRECTORY_ENTRY_SECURITY`,
    /// optional header + 144 for PE32+), or `None` if the image has fewer than five data
    /// directories.
    pub security_entry_offset: Option<usize>,
    /// File offset of the first byte after the optional header (`SizeOfOptionalHeader`).
    pub optional_header_end: usize,
    /// File offset of the first byte after the section table.
    pub section_table_end: usize,
    /// `FileAlignment` (optional header).
    pub file_alignment: u32,
}

impl HeaderFacts {
    /// Why the header facts are inconsistent with each other or with a file of `file_len`
    /// bytes, or `None` if they are consistent:
    ///
    /// - `FileAlignment` is a power of two from 512 to 64 KiB (PE specification);
    /// - `SizeOfHeaders` is a multiple of `FileAlignment`, not larger than the file, and covers
    ///   the optional header, the certificate-table directory entry and the section table.
    ///
    /// Authenticode hashes `[0, SizeOfHeaders)` around the `CheckSum` and the directory entry;
    /// sbsigntools computes that range as "after the directory entry up to `SizeOfHeaders`"
    /// (`image.c` 362–365), which is meaningless when `SizeOfHeaders` is smaller. All arithmetic
    /// is checked; nothing here can panic.
    #[must_use]
    pub fn inconsistency(&self, file_len: u64) -> Option<&'static str> {
        let fa = self.file_alignment;
        if !fa.is_power_of_two() || !(512..=65536).contains(&fa) {
            return Some("FileAlignment is not a power of two from 512 to 65536");
        }
        let soh = u64::from(self.size_of_headers);
        if !soh.is_multiple_of(u64::from(fa)) {
            return Some("SizeOfHeaders is not a multiple of FileAlignment");
        }
        if soh > file_len {
            return Some("SizeOfHeaders is larger than the file");
        }
        let covers = |end: usize| u64::try_from(end).is_ok_and(|e| e <= soh);
        if !covers(self.optional_header_end) {
            return Some("SizeOfHeaders does not cover the optional header");
        }
        if !covers(self.section_table_end) {
            return Some("SizeOfHeaders does not cover the section table");
        }
        match self.security_entry_offset.and_then(|o| o.checked_add(8)) {
            Some(end) if end <= self.optional_header_end && covers(end) => None,
            Some(_) => Some("the certificate-table directory entry lies outside the headers"),
            None => Some("the image has no certificate-table directory entry"),
        }
    }
}

/// Offset of `CheckSum` within the PE32+ optional header.
const CHECKSUM_FIELD: usize = 64;
/// Offset of the data directories within the PE32+ optional header.
const DATA_DIRECTORIES_FIELD: usize = 112;
/// Size of the PE signature plus `IMAGE_FILE_HEADER`.
const NT_PREFIX: usize = 4 + 20;

impl UkiImage {
    /// Reads and parses a file of at most [`MAX_IMAGE_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// [`PeError::Io`], [`PeError::TooLarge`] and the errors of [`UkiImage::parse`].
    pub fn read(path: &Path) -> Result<Self, PeError> {
        let io_err = |source| PeError::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = File::open(path).map_err(io_err)?;
        let len = file.metadata().map_err(io_err)?.len();
        if len > MAX_IMAGE_SIZE {
            return Err(PeError::TooLarge {
                size: len,
                max: MAX_IMAGE_SIZE,
            });
        }
        let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        // Never read more than the limit, even if the file grows while being read.
        file.take(MAX_IMAGE_SIZE.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io_err)?;
        if bytes.len() as u64 > MAX_IMAGE_SIZE {
            return Err(PeError::TooLarge {
                size: bytes.len() as u64,
                max: MAX_IMAGE_SIZE,
            });
        }
        Self::parse(bytes)
    }

    /// Parses an in-memory image.
    ///
    /// # Errors
    ///
    /// [`PeError::Malformed`], [`PeError::UnsupportedPe32`], [`PeError::SectionOutOfBounds`],
    /// [`PeError::CertificateTableOutOfBounds`].
    pub fn parse(bytes: Vec<u8>) -> Result<Self, PeError> {
        let malformed = |e: object::read::Error| PeError::Malformed(e.to_string());
        match optional_header_magic(bytes.as_slice()).map_err(malformed)? {
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => {}
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => return Err(PeError::UnsupportedPe32),
            other => {
                return Err(PeError::Malformed(format!(
                    "unknown optional header magic {other:#06x}"
                )));
            }
        }
        let (machine, sections, certificate_table, headers) = {
            let file = PeFile64::parse(bytes.as_slice()).map_err(malformed)?;
            let headers = header_facts(&file, bytes.len())?;
            let machine = file.nt_headers().file_header().machine.get(LE).0;
            let mut sections = Vec::with_capacity(file.section_table().len());
            for h in file.section_table().iter() {
                let name = SectionName::from_raw(h.name);
                let offset = h.pointer_to_raw_data.get(LE);
                let size = h.size_of_raw_data.get(LE);
                let raw = range(&bytes, offset, size).ok_or(PeError::SectionOutOfBounds {
                    name,
                    offset,
                    size,
                })?;
                sections.push(Section {
                    name,
                    virtual_address: h.virtual_address.get(LE),
                    virtual_size: h.virtual_size.get(LE),
                    raw_size: size,
                    file_offset: offset,
                    raw_sha256: Sha256Digest::of_bytes(raw),
                    pointer_to_relocations: h.pointer_to_relocations.get(LE),
                    number_of_relocations: h.number_of_relocations.get(LE),
                });
            }
            let cert = match file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY) {
                None => None,
                Some(d) => {
                    let (offset, size) = (d.virtual_address.get(LE), d.size.get(LE));
                    if offset == 0 && size == 0 {
                        None
                    } else if range(&bytes, offset, size).is_none() {
                        return Err(PeError::CertificateTableOutOfBounds { offset, size });
                    } else {
                        Some(CertificateTable {
                            file_offset: offset,
                            size,
                        })
                    }
                }
            };
            (machine, sections, cert, headers)
        };
        let sha256 = Sha256Digest::of_bytes(&bytes);
        Ok(Self {
            bytes,
            machine,
            sections,
            certificate_table,
            headers,
            sha256,
        })
    }

    /// Header offsets and `SizeOfHeaders` (signing checks).
    #[must_use]
    pub fn headers(&self) -> HeaderFacts {
        self.headers
    }

    /// Whether the image has the **canonical layout** that Ruki signs:
    /// it is a [canonical prefix](Self::canonical_prefix) of its whole length, the
    /// certificate-table directory entry is all zero, and there is no certificate table. For such
    /// an image every Authenticode implementation hashes the same bytes and `sbsign` appends
    /// without padding.
    #[must_use]
    pub fn has_canonical_layout(&self) -> bool {
        // The directory entry must be all zero: `object` (and so `certificate_table`) ignores an
        // entry with address 0 even if its size is not 0, but `sbsign` would act on that size.
        let entry_is_zero = self.headers.security_entry_offset.is_some_and(|o| {
            o.checked_add(8)
                .and_then(|end| self.bytes.get(o..end))
                .is_some_and(|b| b.iter().all(|&x| x == 0))
        });
        entry_is_zero && self.certificate_table.is_none() && self.canonical_prefix(self.size())
    }

    /// Whether a **signed** image has the canonical layout that Ruki produces and verifies:
    /// a certificate table exists, and the bytes before it are a
    /// [canonical prefix](Self::canonical_prefix), so the table starts exactly where the last
    /// section ends, with no gap and no trailing data before it. (That the table then ends at the
    /// end of the file and holds exactly one well-formed entry is checked separately.)
    #[must_use]
    pub fn has_canonical_signed_layout(&self) -> bool {
        self.certificate_table
            .is_some_and(|t| self.canonical_prefix(u64::from(t.file_offset)))
    }

    /// Whether `[0, prefix_len)` is laid out canonically: the header facts are consistent for a
    /// file of `prefix_len` bytes ([`HeaderFacts::inconsistency`]), `prefix_len` is a multiple of
    /// 8 and at most the file size, and the sections with raw data are contiguous from
    /// `SizeOfHeaders` and end exactly at `prefix_len` (no gap, no overlap, nothing after them).
    /// Checked arithmetic only.
    #[must_use]
    pub fn canonical_prefix(&self, prefix_len: u64) -> bool {
        if prefix_len > self.size()
            || !prefix_len.is_multiple_of(8)
            || self.headers.inconsistency(prefix_len).is_some()
        {
            return false;
        }
        let mut raw: Vec<(u64, u64)> = self
            .sections
            .iter()
            .filter(|s| s.raw_size > 0)
            .map(|s| (u64::from(s.file_offset), u64::from(s.raw_size)))
            .collect();
        raw.sort_unstable();
        let mut end = u64::from(self.headers.size_of_headers);
        for (offset, size) in raw {
            if offset != end {
                return false;
            }
            let Some(next) = offset.checked_add(size) else {
                return false;
            };
            end = next;
        }
        end == prefix_len
    }

    /// `IMAGE_FILE_HEADER.Machine` (for example [`MACHINE_X86_64`]).
    #[must_use]
    pub fn machine(&self) -> u16 {
        self.machine
    }

    /// File size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// SHA-256 of the whole file.
    #[must_use]
    pub fn sha256(&self) -> &Sha256Digest {
        &self.sha256
    }

    /// The whole file.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// All sections, in section-table order.
    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Sections named exactly `name` (normally zero or one).
    pub fn sections_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Section> + 'a {
        self.sections.iter().filter(move |s| s.name.is(name))
    }

    /// The meaningful contents of a section ([`Section::content_len`] bytes).
    #[must_use]
    pub fn section_contents(&self, section: &Section) -> &[u8] {
        // Ranges were validated in `parse`; an empty slice is returned for a foreign `Section`.
        range(&self.bytes, section.file_offset, section.content_len()).unwrap_or_default()
    }

    /// The complete raw data of `section`: the `SizeOfRawData` bytes at `PointerToRawData`,
    /// alignment padding included. This is what shim reads for `.sbat`. An empty slice is
    /// returned for a foreign `Section`.
    #[must_use]
    pub fn section_raw(&self, section: &Section) -> &[u8] {
        range(&self.bytes, section.file_offset, section.raw_size).unwrap_or_default()
    }

    /// The certificate table, if the image has one.
    #[must_use]
    pub fn certificate_table(&self) -> Option<CertificateTable> {
        self.certificate_table
    }

    /// The `WIN_CERTIFICATE` entries of the certificate table (empty when unsigned).
    ///
    /// # Errors
    ///
    /// [`PeError::CertificateEntryInvalid`] for a truncated or impossible entry.
    pub fn certificate_entries(&self) -> Result<Vec<CertificateEntry>, PeError> {
        let Some(t) = self.certificate_table else {
            return Ok(Vec::new());
        };
        let table = range(&self.bytes, t.file_offset, t.size).unwrap_or_default();
        let mut entries = Vec::new();
        let mut pos = 0_usize;
        while pos < table.len() {
            let rest = table.get(pos..).unwrap_or_default();
            if rest.len() < 8 && rest.iter().all(|&b| b == 0) {
                break;
            }
            let offset = u32::try_from(pos).unwrap_or(u32::MAX);
            let invalid = PeError::CertificateEntryInvalid { offset };
            let [l0, l1, l2, l3, r0, r1, c0, c1, ..] = *rest else {
                return Err(invalid);
            };
            let length = u32::from_le_bytes([l0, l1, l2, l3]);
            let len = usize::try_from(length).map_err(|_| invalid_entry(offset))?;
            if len < 8 || len > rest.len() {
                return Err(invalid);
            }
            entries.push(CertificateEntry {
                offset,
                length,
                revision: u16::from_le_bytes([r0, r1]),
                certificate_type: u16::from_le_bytes([c0, c1]),
            });
            // Entries are 8-byte aligned.
            pos = pos
                .checked_add(len)
                .and_then(|p| p.checked_add(7))
                .map(|p| p & !7)
                .ok_or_else(|| invalid_entry(offset))?;
        }
        Ok(entries)
    }

    /// Pairs of sections whose raw file ranges overlap (a sign of a crafted or corrupt image).
    #[must_use]
    pub fn overlapping_sections(&self) -> Vec<(SectionName, SectionName)> {
        let mut ranges: Vec<(u64, u64, SectionName)> = self
            .sections
            .iter()
            .filter(|s| s.raw_size > 0)
            .map(|s| {
                let start = u64::from(s.file_offset);
                (start, start.saturating_add(u64::from(s.raw_size)), s.name)
            })
            .collect();
        ranges.sort_by_key(|&(start, end, _)| (start, end));
        ranges
            .windows(2)
            .filter_map(|w| match w {
                [(_, end_a, a), (start_b, _, b)] if start_b < end_a => Some((*a, *b)),
                _ => None,
            })
            .collect()
    }
}

impl fmt::Debug for UkiImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UkiImage")
            .field("size", &self.bytes.len())
            .field("machine", &format_args!("{:#06x}", self.machine))
            .field("sections", &self.sections)
            .field("certificate_table", &self.certificate_table)
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// The offsets of `CheckSum` and of the certificate-table directory entry, checked against the
/// file length.
fn header_facts(file: &PeFile64<'_>, len: usize) -> Result<HeaderFacts, PeError> {
    let bad = |what: &str| PeError::Malformed(format!("{what} lies outside the file"));
    let nt =
        usize::try_from(file.dos_header().nt_headers_offset()).map_err(|_| bad("NT headers"))?;
    let optional = nt
        .checked_add(NT_PREFIX)
        .ok_or_else(|| bad("optional header"))?;
    let checksum_offset = optional
        .checked_add(CHECKSUM_FIELD)
        .filter(|o| o.checked_add(4).is_some_and(|end| end <= len))
        .ok_or_else(|| bad("CheckSum"))?;
    // `DataDirectories::get` hides entries whose address is 0 (every unsigned image), so ask
    // whether the entry exists at all.
    let security_entry_offset =
        if file.data_directories().len() > pe::IMAGE_DIRECTORY_ENTRY_SECURITY {
            let offset = optional
                .checked_add(DATA_DIRECTORIES_FIELD)
                .and_then(|o| o.checked_add(pe::IMAGE_DIRECTORY_ENTRY_SECURITY.checked_mul(8)?))
                .filter(|o| o.checked_add(8).is_some_and(|end| end <= len))
                .ok_or_else(|| bad("certificate-table directory entry"))?;
            Some(offset)
        } else {
            None
        };
    let optional_header = file.nt_headers().optional_header();
    let size_of_headers = optional_header.size_of_headers.get(LE);
    let file_alignment = optional_header.file_alignment.get(LE);
    let file_header = file.nt_headers().file_header();
    let optional_header_end = optional
        .checked_add(usize::from(file_header.size_of_optional_header.get(LE)))
        .ok_or_else(|| bad("optional header"))?;
    let section_table_end = usize::from(file_header.number_of_sections.get(LE))
        .checked_mul(40)
        .and_then(|t| optional_header_end.checked_add(t))
        .ok_or_else(|| bad("section table"))?;
    Ok(HeaderFacts {
        size_of_headers,
        checksum_offset,
        security_entry_offset,
        optional_header_end,
        section_table_end,
        file_alignment,
    })
}

fn invalid_entry(offset: u32) -> PeError {
    PeError::CertificateEntryInvalid { offset }
}

/// `data[offset .. offset + size]`, or `None` if out of bounds. A zero size is always valid.
fn range(data: &[u8], offset: u32, size: u32) -> Option<&[u8]> {
    if size == 0 {
        return Some(&[]);
    }
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end)
}

/// The bzImage `kernel_version` string could not be read from `.linux`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BzImageError {
    #[error("not an x86 bzImage (no HdrS signature at 0x202)")]
    NotBzImage,
    #[error("boot protocol {major}.{minor:02} has no kernel_version field")]
    ProtocolTooOld {
        /// Major version.
        major: u8,
        /// Minor version.
        minor: u8,
    },
    #[error("the bzImage has no kernel_version string")]
    NoKernelVersion,
    #[error("the kernel_version string is out of bounds or unterminated")]
    VersionOutOfBounds,
    #[error("the kernel_version string is not printable ASCII")]
    VersionNotText,
}

/// Reads the x86 boot protocol `kernel_version` string from bzImage bytes (the `.linux` section):
/// `HdrS` at 0x202, protocol version at 0x206 (≥ 2.00), pointer at 0x20E, string at
/// 0x200 + pointer, NUL-terminated within 256 bytes.
pub fn bzimage_kernel_version(linux: &[u8]) -> Result<String, BzImageError> {
    if linux.get(0x202..0x206) != Some(b"HdrS".as_slice()) {
        return Err(BzImageError::NotBzImage);
    }
    let le16 = |at: usize| match linux.get(at..at.checked_add(2)?) {
        Some(&[a, b]) => Some(u16::from_le_bytes([a, b])),
        _ => None,
    };
    let version = le16(0x206).ok_or(BzImageError::NotBzImage)?;
    if version < 0x0200 {
        let [minor, major] = version.to_le_bytes();
        return Err(BzImageError::ProtocolTooOld { major, minor });
    }
    let ptr = le16(0x20E).ok_or(BzImageError::NotBzImage)?;
    if ptr == 0 {
        return Err(BzImageError::NoKernelVersion);
    }
    let start = 0x200 + usize::from(ptr);
    let tail = linux.get(start..).ok_or(BzImageError::VersionOutOfBounds)?;
    let window = tail.get(..tail.len().min(256)).unwrap_or_default();
    let end = window
        .iter()
        .position(|&b| b == 0)
        .ok_or(BzImageError::VersionOutOfBounds)?;
    let text = window.get(..end).unwrap_or_default();
    if text.is_empty() || !text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return Err(BzImageError::VersionNotText);
    }
    String::from_utf8(text.to_vec()).map_err(|_| BzImageError::VersionNotText)
}

/// The kernel release inside a `kernel_version` string: its first space-separated word
/// (`"7.3.6-200.fc44.x86_64 (mockbuild@…) #1 SMP …"` → `"7.3.6-200.fc44.x86_64"`).
#[must_use]
pub fn release_from_kernel_version(kernel_version: &str) -> &str {
    kernel_version.split(' ').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> HeaderFacts {
        // The layout of the UKIs dracut builds: optional header at 0x58, 240 bytes, 11 sections.
        HeaderFacts {
            size_of_headers: 1024,
            checksum_offset: 0x58 + 64,
            security_entry_offset: Some(0x58 + 144),
            optional_header_end: 0x58 + 240,
            section_table_end: 0x58 + 240 + 11 * 40,
            file_alignment: 512,
        }
    }

    #[test]
    fn header_facts_of_a_real_layout_are_consistent() {
        assert_eq!(facts().inconsistency(67_800_064), None);
        // SizeOfHeaders exactly equal to the file length is still consistent.
        assert_eq!(facts().inconsistency(1024), None);
    }

    #[test]
    fn size_of_headers_boundaries() {
        let mut f = facts();
        // Exactly covering the section table (rounded to FileAlignment): consistent.
        f.section_table_end = 1024;
        assert_eq!(f.inconsistency(4096), None);
        // One byte more: not covered.
        f.section_table_end = 1025;
        assert!(f.inconsistency(4096).unwrap().contains("section table"));
        let mut f = facts();
        f.size_of_headers = 512; // smaller than the section table end (0x58 + 240 + 440)
        assert!(f.inconsistency(4096).unwrap().contains("section table"));
        let mut f = facts();
        f.size_of_headers = 1000; // not a multiple of FileAlignment
        assert!(f.inconsistency(4096).unwrap().contains("multiple"));
        assert!(
            facts()
                .inconsistency(1023)
                .unwrap()
                .contains("larger than the file")
        );
        let mut f = facts();
        f.optional_header_end = 1025;
        assert!(f.inconsistency(4096).unwrap().contains("optional header"));
    }

    #[test]
    fn file_alignment_rules() {
        for fa in [0, 1, 256, 511, 513, 768, 131_072, u32::MAX] {
            let mut f = facts();
            f.file_alignment = fa;
            assert!(f.inconsistency(1 << 20).is_some(), "{fa}");
        }
        for fa in [512, 1024, 4096, 65_536] {
            let mut f = facts();
            f.file_alignment = fa;
            f.size_of_headers = fa.max(1024);
            assert_eq!(f.inconsistency(1 << 20), None, "{fa}");
        }
    }

    #[test]
    fn security_entry_must_lie_inside_the_optional_header() {
        let mut f = facts();
        f.security_entry_offset = None;
        assert!(
            f.inconsistency(4096)
                .unwrap()
                .contains("no certificate-table")
        );
        let mut f = facts();
        f.security_entry_offset = Some(f.optional_header_end - 4);
        assert!(f.inconsistency(4096).unwrap().contains("outside"));
        let mut f = facts();
        f.security_entry_offset = Some(usize::MAX - 2);
        assert!(
            f.inconsistency(4096).is_some(),
            "overflow is an inconsistency, not a panic"
        );
    }

    #[test]
    fn extreme_values_never_panic() {
        let f = HeaderFacts {
            size_of_headers: u32::MAX,
            checksum_offset: usize::MAX,
            security_entry_offset: Some(usize::MAX),
            optional_header_end: usize::MAX,
            section_table_end: usize::MAX,
            file_alignment: 512,
        };
        assert!(f.inconsistency(u64::MAX).is_some());
        assert!(f.inconsistency(0).is_some());
    }

    fn bz(version: u16, ptr: u16, text: &[u8]) -> Vec<u8> {
        let mut v = vec![0_u8; 0x600];
        v[0x202..0x206].copy_from_slice(b"HdrS");
        v[0x206..0x208].copy_from_slice(&version.to_le_bytes());
        v[0x20E..0x210].copy_from_slice(&ptr.to_le_bytes());
        let at = 0x200 + usize::from(ptr);
        v[at..at + text.len()].copy_from_slice(text);
        v
    }

    #[test]
    fn kernel_version_is_read() {
        let v = bz(
            0x020f,
            0x200,
            b"7.3.6-200.fc44.x86_64 (mockbuild@x) #1 SMP\0",
        );
        let s = bzimage_kernel_version(&v).unwrap();
        assert_eq!(s, "7.3.6-200.fc44.x86_64 (mockbuild@x) #1 SMP");
        assert_eq!(release_from_kernel_version(&s), "7.3.6-200.fc44.x86_64");
    }

    #[test]
    fn kernel_version_errors() {
        assert_eq!(
            bzimage_kernel_version(&[0; 0x300]),
            Err(BzImageError::NotBzImage)
        );
        assert_eq!(bzimage_kernel_version(&[]), Err(BzImageError::NotBzImage));
        assert_eq!(
            bzimage_kernel_version(&bz(0x0105, 0x200, b"x\0")),
            Err(BzImageError::ProtocolTooOld { major: 1, minor: 5 })
        );
        assert_eq!(
            bzimage_kernel_version(&bz(0x020f, 0, b"")),
            Err(BzImageError::NoKernelVersion)
        );
        let mut v = bz(0x020f, 0x200, b"");
        v[0x20E..0x210].copy_from_slice(&0xfff0_u16.to_le_bytes());
        assert_eq!(
            bzimage_kernel_version(&v),
            Err(BzImageError::VersionOutOfBounds)
        );
        // No NUL within 256 bytes.
        let mut long = bz(0x020f, 0x200, b"");
        long[0x400..0x500].fill(b'a');
        long[0x500..].fill(b'a');
        assert_eq!(
            bzimage_kernel_version(&long),
            Err(BzImageError::VersionOutOfBounds)
        );
        assert_eq!(
            bzimage_kernel_version(&bz(0x020f, 0x200, b"7.3\x01x\0")),
            Err(BzImageError::VersionNotText)
        );
        assert_eq!(
            bzimage_kernel_version(&bz(0x020f, 0x200, b"\0")),
            Err(BzImageError::VersionNotText)
        );
    }

    #[test]
    fn machine_names() {
        assert_eq!(machine_name(MACHINE_X86_64), Some("x86_64"));
        assert_eq!(machine_name(0xaa64), Some("aarch64"));
        assert_eq!(machine_name(0x1234), None);
    }

    #[test]
    fn section_names() {
        let n = SectionName::new(".cmdline").unwrap();
        assert!(n.is(".cmdline"));
        assert!(!n.is(".cmdlin"));
        assert_eq!(n.to_string(), ".cmdline");
        assert!(SectionName::new(".toolongname").is_none());
        let odd = SectionName::from_raw(*b".a\xff\0\0\0\0\0");
        assert_eq!(odd.to_string(), ".a\\xff");
    }

    #[test]
    fn non_pe_input_is_malformed_not_a_panic() {
        for data in [&b""[..], b"MZ", &[0_u8; 64], b"\x7fELF\x02\x01\x01"] {
            assert!(matches!(
                UkiImage::parse(data.to_vec()),
                Err(PeError::Malformed(_))
            ));
        }
    }
}
