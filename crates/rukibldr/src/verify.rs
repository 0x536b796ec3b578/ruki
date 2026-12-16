//! Structural verification of a UKI: identity, sections, command line, SBAT and certificate
//! table. Signature validity is `sbverify`'s ([`crate::sign`](mod@crate::sign)); only the
//! number of certificate entries is checked here.

use std::fmt;

use crate::cmdline::{
    self, CmdlineError, CmdlineFramingMismatch, FORBIDDEN_KEYS, KernelCmdline, MAX_CMDLINE_LEN,
};
use crate::hash::Sha256Digest;
use crate::ids::{BuildId, KernelRelease};
use crate::initrd::{self, InitrdError, InitrdLayout};
use crate::osrel::{OsRelease, OsReleaseError};
use crate::pe::{
    BzImageError, CertificateEntry, CertificateTable, MACHINE_X86_64, Section, SectionName,
    UkiImage, bzimage_kernel_version, release_from_kernel_version,
};
use crate::sbat::{self, SbatError, SbatRecord};

/// Sections every Ruki UKI must contain exactly once, each non-empty (dracut's native
/// path also emits an optional `.splash`).
pub const REQUIRED_SECTIONS: [&str; 5] = [".linux", ".initrd", ".cmdline", ".osrel", ".sbat"];

/// The expected signature state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureExpectation {
    /// No certificate table entries (dracut output before `sbsign`).
    Unsigned,
    /// Exactly one `WIN_CERTIFICATE` entry (after `sbsign`).
    ExactlyOne,
    /// Do not check.
    Any,
}

/// What a UKI must match ([`verify_structure`], [`check_structure`]).
#[derive(Debug, Clone, Copy)]
pub struct Expectations<'a> {
    /// The kernel release the UKI was built for.
    pub release: &'a KernelRelease,
    /// The build whose token must be in `.cmdline`.
    pub build: &'a BuildId,
    /// Maximum file size (the ESP budget), if any.
    pub max_size: Option<u64>,
    /// Expected signature state.
    pub signature: SignatureExpectation,
    /// The exact command line passed to dracut, if this UKI was built by Ruki. When set,
    /// [`check_exact_cmdline`] is applied in addition to every other check.
    pub exact_cmdline: Option<&'a KernelCmdline>,
}

impl<'a> Expectations<'a> {
    /// Expectations for an unsigned image without a size limit.
    #[must_use]
    pub fn new(release: &'a KernelRelease, build: &'a BuildId) -> Self {
        Self {
            release,
            build,
            max_size: None,
            signature: SignatureExpectation::Unsigned,
            exact_cmdline: None,
        }
    }

    /// Requires the `.cmdline` section to be exactly dracut's framing of `cmdline`
    /// ([`check_exact_cmdline`]). Use it only for a UKI built from exactly this command line.
    #[must_use]
    pub fn with_exact_cmdline(mut self, cmdline: &'a KernelCmdline) -> Self {
        self.exact_cmdline = Some(cmdline);
        self
    }

    /// Sets a maximum file size.
    #[must_use]
    pub fn with_max_size(mut self, max: u64) -> Self {
        self.max_size = Some(max);
        self
    }

    /// Sets the expected signature state.
    #[must_use]
    pub fn with_signature(mut self, signature: SignatureExpectation) -> Self {
        self.signature = signature;
        self
    }

    fn options(&self) -> InspectOptions<'a> {
        InspectOptions {
            release: Some(self.release),
            build: Some(self.build),
            max_size: self.max_size,
            signature: self.signature,
        }
    }
}

/// Options for [`inspect`]. Every expectation is optional.
#[derive(Debug, Clone, Copy)]
pub struct InspectOptions<'a> {
    /// Expected kernel release. Without it, the release in `.linux` must merely be a valid
    /// [`KernelRelease`].
    pub release: Option<&'a KernelRelease>,
    /// Expected build id. Without it, `.cmdline` must carry exactly one `ruki.uki=` token whose
    /// value is a valid [`BuildId`].
    pub build: Option<&'a BuildId>,
    /// Maximum file size, if any.
    pub max_size: Option<u64>,
    /// Expected signature state ([`SignatureExpectation::Any`] reports presence only).
    pub signature: SignatureExpectation,
}

impl Default for InspectOptions<'_> {
    fn default() -> Self {
        Self {
            release: None,
            build: None,
            max_size: None,
            signature: SignatureExpectation::Any,
        }
    }
}

/// One structural problem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Problem {
    /// Not an x86-64 image (the bzImage check is x86-specific; only x86-64 is supported).
    #[error("machine {machine:#06x} is not x86-64")]
    NotX86_64 {
        /// `IMAGE_FILE_HEADER.Machine`.
        machine: u16,
    },
    #[error("required section {name} is missing")]
    MissingSection {
        /// Section name.
        name: &'static str,
    },
    #[error("section {name} appears {count} times")]
    DuplicateSection {
        /// Section name.
        name: &'static str,
        /// Occurrences.
        count: usize,
    },
    #[error("section {name} is empty")]
    EmptySection {
        /// Section name.
        name: &'static str,
    },
    #[error("sections {first} and {second} overlap in the file")]
    OverlappingSections {
        first: SectionName,
        second: SectionName,
    },
    #[error(".linux: {0}")]
    Linux(BzImageError),
    #[error("kernel release mismatch: expected {expected}, found {found}")]
    KernelMismatch {
        /// The expected release.
        expected: String,
        /// The release in `.linux`.
        found: String,
    },
    #[error("the kernel release {found:?} in .linux is not a valid kernel release")]
    KernelReleaseInvalid {
        /// The release text found.
        found: String,
    },
    #[error(".cmdline is not valid UTF-8")]
    CmdlineNotUtf8,
    #[error(".cmdline: {0}")]
    Cmdline(CmdlineError),
    #[error(".cmdline contains {found} ruki.uki= tokens, but exactly one is required")]
    BuildTokenCount {
        /// Tokens found.
        found: usize,
    },
    #[error("build token mismatch: expected {expected}, found {found}")]
    BuildTokenMismatch {
        /// The expected build id.
        expected: String,
        /// The token value found.
        found: String,
    },
    /// The `.cmdline` section is not exactly `" " + E + " \0"` for the expected command line `E`
    /// ([`check_exact_cmdline`]).
    #[error("{0}")]
    CmdlineFramingMismatch(CmdlineFramingMismatch),
    #[error("the ruki.uki= value {found:?} is not a valid build id")]
    BuildTokenInvalid {
        /// The token value found.
        found: String,
    },
    #[error(".osrel is not valid UTF-8")]
    OsReleaseNotUtf8,
    #[error(".osrel: {0}")]
    OsRelease(OsReleaseError),
    #[error(".osrel has no ID= field")]
    OsReleaseMissingId,
    /// `.sbat` fails the strict SBAT validation of the raw bytes shim reads (
    /// [`crate::sbat`]); the detail kind is [`SbatError::kind`].
    #[error(".sbat: {0}")]
    SbatInvalid(SbatError),
    /// The `.sbat` records of a UKI that Ruki built are not exactly the records dracut must have
    /// merged from the kernel image and the stub ([`check_sbat_provenance`]).
    #[error(
        ".sbat record {record} differs from the expected merge of the kernel's and the stub's records: expected {}, found {}",
        expected.as_deref().unwrap_or("no record"),
        found.as_deref().unwrap_or("no record")
    )]
    SbatProvenanceMismatch {
        /// The first differing record (1-based).
        record: usize,
        /// The expected record (CSV line), if any.
        expected: Option<String>,
        /// The record found (CSV line), if any.
        found: Option<String>,
    },
    #[error(".initrd: {0}")]
    Initrd(InitrdError),
    #[error("image is {size} bytes, but the limit is {max}")]
    TooLarge {
        /// Size in bytes.
        size: u64,
        /// The limit.
        max: u64,
    },
    #[error("image has {entries} certificate entries but must be unsigned")]
    UnexpectedSignature { entries: usize },
    #[error("image has {found} certificate entries, but exactly one is required")]
    SignatureCount {
        /// Entries found.
        found: usize,
    },
    #[error("certificate table: {0}")]
    CertificateTable(String),
}

impl Problem {
    /// A stable machine-readable code (snake case) for reports, for example
    /// `"missing_section"`. Codes never change meaning; new problems get new codes.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotX86_64 { .. } => "not_x86_64",
            Self::MissingSection { .. } => "missing_section",
            Self::DuplicateSection { .. } => "duplicate_section",
            Self::EmptySection { .. } => "empty_section",
            Self::OverlappingSections { .. } => "overlapping_sections",
            Self::Linux(_) => "linux_not_bzimage",
            Self::KernelMismatch { .. } => "kernel_release_mismatch",
            Self::KernelReleaseInvalid { .. } => "kernel_release_invalid",
            Self::CmdlineNotUtf8 => "cmdline_not_utf8",
            Self::Cmdline(_) => "cmdline_invalid",
            Self::BuildTokenCount { .. } => "build_token_count",
            Self::BuildTokenMismatch { .. } => "build_token_mismatch",
            Self::BuildTokenInvalid { .. } => "build_token_invalid",
            Self::CmdlineFramingMismatch(_) => "cmdline_framing_mismatch",
            Self::OsReleaseNotUtf8 => "os_release_not_utf8",
            Self::OsRelease(_) => "os_release_invalid",
            Self::OsReleaseMissingId => "os_release_missing_id",
            Self::SbatInvalid(_) => "sbat_invalid",
            Self::SbatProvenanceMismatch { .. } => "sbat_provenance_mismatch",
            Self::Initrd(_) => "initrd_invalid",
            Self::TooLarge { .. } => "too_large",
            Self::UnexpectedSignature { .. } => "unexpected_signature",
            Self::SignatureCount { .. } => "signature_count",
            Self::CertificateTable(_) => "certificate_table_invalid",
        }
    }
}

/// The facts established by a successful [`verify_structure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUki {
    /// The full bzImage `kernel_version` string.
    pub kernel_version: String,
    /// The embedded kernel command line (trailing NULs and whitespace removed).
    pub cmdline: String,
    /// The embedded os-release.
    pub os_release: OsRelease,
    /// The initramfs layout.
    pub initrd: InitrdLayout,
    /// File size in bytes.
    pub size: u64,
    /// SHA-256 of the file.
    pub sha256: Sha256Digest,
    /// Number of certificate-table entries.
    pub certificate_entries: usize,
}

/// [`verify_structure`] found problems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureError {
    /// Every problem found (never empty).
    pub problems: Vec<Problem>,
}

impl fmt::Display for StructureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UKI structure check failed:")?;
        for p in &self.problems {
            write!(f, " [{p}]")?;
        }
        Ok(())
    }
}

impl std::error::Error for StructureError {}

/// How a required section is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Presence {
    /// Exactly once, non-empty.
    Present,
    /// Absent.
    Missing,
    /// More than once.
    Duplicate,
    /// Exactly once, but empty.
    Empty,
}

/// One entry of [`UkiReport::required_sections`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredSection {
    /// The section name (from [`REQUIRED_SECTIONS`]).
    pub name: &'static str,
    /// Number of sections with this name.
    pub count: usize,
    /// The resulting state.
    pub presence: Presence,
}

/// Everything [`inspect`] found. Values that could not be determined are `None`; the reason is
/// in [`UkiReport::problems`]. Nothing is corrected or hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UkiReport {
    /// `IMAGE_FILE_HEADER.Machine`.
    pub machine: u16,
    /// File size in bytes.
    pub size: u64,
    /// SHA-256 of the whole file.
    pub sha256: Sha256Digest,
    /// All sections in section-table order.
    pub sections: Vec<Section>,
    /// The presence of each of [`REQUIRED_SECTIONS`], in that order.
    pub required_sections: Vec<RequiredSection>,
    /// The bzImage `kernel_version` string from `.linux`.
    pub kernel_version: Option<String>,
    /// The kernel release: the first word of [`UkiReport::kernel_version`].
    pub kernel_release: Option<String>,
    /// The embedded command line (trailing NULs and whitespace removed), if it is UTF-8.
    pub cmdline: Option<String>,
    /// Values of every `ruki.uki=` token in `.cmdline`, in order.
    pub build_tokens: Vec<String>,
    /// The embedded os-release, if parseable.
    pub os_release: Option<OsRelease>,
    /// The `.sbat` records, if the section passed the strict validation ([`crate::sbat`]).
    pub sbat: Option<Vec<SbatRecord>>,
    /// The initramfs layout, or why it could not be determined. `None` if `.initrd` is not a
    /// single non-empty section.
    pub initrd: Option<Result<InitrdLayout, InitrdError>>,
    /// The certificate table (data directory 4), if present.
    pub certificate_table: Option<CertificateTable>,
    /// The `WIN_CERTIFICATE` entries, or why the table could not be read. Presence only: no
    /// cryptographic verification is performed.
    pub certificate_entries: Result<Vec<CertificateEntry>, String>,
    /// Every structural problem (empty if the structure is valid).
    pub problems: Vec<Problem>,
}

impl UkiReport {
    /// Whether no structural problem was found.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Inspects `img`: reports all facts and every structural problem. Never fails.
#[must_use]
pub fn inspect(img: &UkiImage, opts: &InspectOptions<'_>) -> UkiReport {
    let mut c = Checker::default();
    c.run(img, opts);
    UkiReport {
        machine: img.machine(),
        size: img.size(),
        sha256: *img.sha256(),
        sections: img.sections().to_vec(),
        required_sections: c.required,
        kernel_version: c.kernel_version,
        kernel_release: c.kernel_release,
        cmdline: c.cmdline,
        build_tokens: c.build_tokens,
        os_release: c.os_release,
        sbat: c.sbat,
        initrd: c.initrd,
        certificate_table: img.certificate_table(),
        certificate_entries: c.certificate_entries.unwrap_or_else(|| Ok(Vec::new())),
        problems: c.problems,
    }
}

/// Verifies `img` against `exp`.
///
/// # Errors
///
/// [`StructureError`] listing every [`Problem`] found.
pub fn verify_structure(
    img: &UkiImage,
    exp: &Expectations<'_>,
) -> Result<VerifiedUki, StructureError> {
    let r = inspect_expected(img, exp);
    if !r.problems.is_empty() {
        return Err(StructureError {
            problems: r.problems,
        });
    }
    let verified = (|| {
        Some(VerifiedUki {
            kernel_version: r.kernel_version?,
            cmdline: r.cmdline?,
            os_release: r.os_release?,
            initrd: r.initrd?.ok()?,
            size: r.size,
            sha256: r.sha256,
            certificate_entries: r.certificate_entries.ok()?.len(),
        })
    })();
    // Every missing fact records a problem, so this cannot be `None` without problems.
    verified.ok_or(StructureError {
        problems: Vec::new(),
    })
}

/// Every structural problem of `img` (empty if it passes).
#[must_use]
pub fn check_structure(img: &UkiImage, exp: &Expectations<'_>) -> Vec<Problem> {
    inspect_expected(img, exp).problems
}

/// Checks that `img` has exactly one `.cmdline` section and that its contents (bounded by
/// `VirtualSize`) are exactly `" " + expected + " \0"`, byte for byte
/// ([`cmdline::check_dracut_cmdline_section`]).
///
/// This check is for a UKI that Ruki built with dracut from exactly `expected`. It does not
/// replace the structural `.cmdline` checks; it is applied in addition to them.
///
/// # Errors
///
/// - [`Problem::MissingSection`] or [`Problem::DuplicateSection`] if there is not exactly one
///   `.cmdline` section;
/// - [`Problem::CmdlineFramingMismatch`] for any other contents, including an empty section.
pub fn check_exact_cmdline(img: &UkiImage, expected: &KernelCmdline) -> Result<(), Problem> {
    const NAME: &str = ".cmdline";
    let found: Vec<&Section> = img.sections_named(NAME).collect();
    match found.as_slice() {
        [] => Err(Problem::MissingSection { name: NAME }),
        [s] => cmdline::check_dracut_cmdline_section(img.section_contents(s), expected)
            .map_err(Problem::CmdlineFramingMismatch),
        many => Err(Problem::DuplicateSection {
            name: NAME,
            count: many.len(),
        }),
    }
}

/// Adds the result of [`check_exact_cmdline`] to `report`, without repeating a problem that is
/// already listed (a missing or duplicate `.cmdline` is reported once).
pub fn apply_exact_cmdline(report: &mut UkiReport, img: &UkiImage, expected: &KernelCmdline) {
    if let Err(p) = check_exact_cmdline(img, expected)
        && !report.problems.contains(&p)
    {
        report.problems.push(p);
    }
}

/// Checks that the `.sbat` records of a UKI that Ruki built with dracut are exactly `expected`
/// ([`sbat::expected_uki_records`] of the kernel's and the stub's records, read before dracut
/// ran), in order (provenance check).
///
/// # Errors
///
/// [`Problem::SbatProvenanceMismatch`] naming the first differing record. Nothing is checked if
/// `report` has no validated records: the section then already has a
/// [`Problem::SbatInvalid`], [`Problem::MissingSection`] or similar problem.
pub fn check_sbat_provenance(report: &UkiReport, expected: &[SbatRecord]) -> Result<(), Problem> {
    let Some(found) = report.sbat.as_deref() else {
        return Ok(());
    };
    if found == expected {
        return Ok(());
    }
    let n = found.len().max(expected.len());
    let first = (0..n)
        .find(|&i| found.get(i) != expected.get(i))
        .unwrap_or(0);
    Err(Problem::SbatProvenanceMismatch {
        record: first.saturating_add(1),
        expected: expected.get(first).map(ToString::to_string),
        found: found.get(first).map(ToString::to_string),
    })
}

/// Adds the result of [`check_sbat_provenance`] to `report`.
pub fn apply_sbat_provenance(report: &mut UkiReport, expected: &[SbatRecord]) {
    if let Err(p) = check_sbat_provenance(report, expected) {
        report.problems.push(p);
    }
}

fn inspect_expected(img: &UkiImage, exp: &Expectations<'_>) -> UkiReport {
    let mut r = inspect(img, &exp.options());
    if let Some(expected) = exp.exact_cmdline {
        apply_exact_cmdline(&mut r, img, expected);
    }
    r
}

#[derive(Default)]
struct Checker {
    problems: Vec<Problem>,
    required: Vec<RequiredSection>,
    kernel_version: Option<String>,
    kernel_release: Option<String>,
    cmdline: Option<String>,
    build_tokens: Vec<String>,
    os_release: Option<OsRelease>,
    sbat: Option<Vec<SbatRecord>>,
    initrd: Option<Result<InitrdLayout, InitrdError>>,
    certificate_entries: Option<Result<Vec<CertificateEntry>, String>>,
}

impl Checker {
    fn run(&mut self, img: &UkiImage, opts: &InspectOptions<'_>) {
        if img.machine() != MACHINE_X86_64 {
            self.problems.push(Problem::NotX86_64 {
                machine: img.machine(),
            });
        }
        for (first, second) in img.overlapping_sections() {
            self.problems
                .push(Problem::OverlappingSections { first, second });
        }
        if let Some(data) = self.unique(img, ".linux") {
            self.check_linux(data, opts.release);
        }
        if let Some(data) = self.unique(img, ".cmdline") {
            self.check_cmdline(data, opts.build);
        }
        if let Some(data) = self.unique(img, ".osrel") {
            self.check_osrel(data);
        }
        if self.unique(img, ".sbat").is_some()
            && let Some(s) = img.sections_named(".sbat").next()
        {
            // The raw section, as shim reads it, not only the VirtualSize contents.
            match sbat::check_section(s, img.section_raw(s))
                .and_then(|r| sbat::check_uki_records(&r).map(|()| r))
            {
                Ok(records) => self.sbat = Some(records),
                Err(e) => self.problems.push(Problem::SbatInvalid(e)),
            }
        }
        if let Some(data) = self.unique(img, ".initrd") {
            let detected = initrd::detect(data);
            if let Err(e) = &detected {
                self.problems.push(Problem::Initrd(e.clone()));
            }
            self.initrd = Some(detected);
        }
        // Keep the documented order of REQUIRED_SECTIONS regardless of check order.
        self.required.sort_by_key(|r| {
            REQUIRED_SECTIONS
                .iter()
                .position(|n| *n == r.name)
                .unwrap_or(usize::MAX)
        });
        if let Some(max) = opts.max_size
            && img.size() > max
        {
            self.problems.push(Problem::TooLarge {
                size: img.size(),
                max,
            });
        }
        self.check_signature(img, opts.signature);
    }

    /// The contents of the single, non-empty section `name`, or `None` after recording why not.
    fn unique<'i>(&mut self, img: &'i UkiImage, name: &'static str) -> Option<&'i [u8]> {
        let found: Vec<&Section> = img.sections_named(name).collect();
        let (presence, data) = match found.as_slice() {
            [] => {
                self.problems.push(Problem::MissingSection { name });
                (Presence::Missing, None)
            }
            [s] => {
                let data = img.section_contents(s);
                if data.is_empty() {
                    self.problems.push(Problem::EmptySection { name });
                    (Presence::Empty, None)
                } else {
                    (Presence::Present, Some(data))
                }
            }
            many => {
                self.problems.push(Problem::DuplicateSection {
                    name,
                    count: many.len(),
                });
                (Presence::Duplicate, None)
            }
        };
        self.required.push(RequiredSection {
            name,
            count: found.len(),
            presence,
        });
        data
    }

    fn check_linux(&mut self, data: &[u8], release: Option<&KernelRelease>) {
        match bzimage_kernel_version(data) {
            Err(e) => self.problems.push(Problem::Linux(e)),
            Ok(v) => {
                let found = release_from_kernel_version(&v).to_owned();
                match release {
                    Some(r) if found != r.as_str() => {
                        self.problems.push(Problem::KernelMismatch {
                            expected: r.to_string(),
                            found: found.clone(),
                        });
                    }
                    Some(_) => {}
                    None if found.parse::<KernelRelease>().is_err() => {
                        self.problems.push(Problem::KernelReleaseInvalid {
                            found: found.clone(),
                        });
                    }
                    None => {}
                }
                self.kernel_release = Some(found);
                self.kernel_version = Some(v);
            }
        }
    }

    fn check_cmdline(&mut self, data: &[u8], build: Option<&BuildId>) {
        let Ok(text) = std::str::from_utf8(data) else {
            self.problems.push(Problem::CmdlineNotUtf8);
            return;
        };
        let text = text.trim_end_matches(['\0', ' ', '\t', '\n', '\r']);
        self.cmdline = Some(text.to_owned());
        if text.len() > MAX_CMDLINE_LEN {
            self.problems.push(Problem::Cmdline(CmdlineError::TooLong {
                len: text.len(),
                max: MAX_CMDLINE_LEN,
            }));
        }
        let tokens = match cmdline::tokenize(text) {
            Ok(t) => t,
            Err(e) => {
                self.problems.push(Problem::Cmdline(e));
                return;
            }
        };
        for t in &tokens {
            let key = cmdline::token_key(t);
            if FORBIDDEN_KEYS.contains(&key) {
                self.problems
                    .push(Problem::Cmdline(CmdlineError::Forbidden {
                        key: key.to_owned(),
                    }));
            }
        }
        self.build_tokens = tokens
            .iter()
            .filter(|t| cmdline::token_key(t) == cmdline::BUILD_TOKEN_KEY)
            .map(|t| cmdline::token_value(t).unwrap_or("").to_owned())
            .collect();
        match (self.build_tokens.as_slice(), build) {
            ([v], Some(b)) if *v != b.to_string() => {
                self.problems.push(Problem::BuildTokenMismatch {
                    expected: b.to_string(),
                    found: v.clone(),
                });
            }
            ([v], None) if v.parse::<BuildId>().is_err() => {
                self.problems
                    .push(Problem::BuildTokenInvalid { found: v.clone() });
            }
            ([_], _) => {}
            (other, _) => self
                .problems
                .push(Problem::BuildTokenCount { found: other.len() }),
        }
    }

    fn check_osrel(&mut self, data: &[u8]) {
        let Ok(text) = std::str::from_utf8(data) else {
            self.problems.push(Problem::OsReleaseNotUtf8);
            return;
        };
        match OsRelease::parse(text.trim_end_matches('\0')) {
            Err(e) => self.problems.push(Problem::OsRelease(e)),
            Ok(o) => {
                if o.get("ID").is_none_or(str::is_empty) {
                    self.problems.push(Problem::OsReleaseMissingId);
                }
                self.os_release = Some(o);
            }
        }
    }

    fn check_signature(&mut self, img: &UkiImage, want: SignatureExpectation) {
        let entries = img.certificate_entries().map_err(|e| e.to_string());
        let n = match &entries {
            Ok(list) => list.len(),
            Err(e) => {
                self.problems.push(Problem::CertificateTable(e.clone()));
                self.certificate_entries = Some(entries);
                return;
            }
        };
        self.certificate_entries = Some(entries);
        match want {
            SignatureExpectation::Unsigned if n != 0 => {
                self.problems
                    .push(Problem::UnexpectedSignature { entries: n });
            }
            SignatureExpectation::ExactlyOne if n != 1 => {
                self.problems.push(Problem::SignatureCount { found: n });
            }
            _ => {}
        }
    }
}
