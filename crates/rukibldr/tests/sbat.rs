//! The strict `.sbat` parser.

use proptest::prelude::*;

use rukibldr::hash::Sha256Digest;
use rukibldr::pe::{Section, SectionName};
use rukibldr::sbat::*;

const STUB_LINE: &str = "systemd-stub,1,The systemd Developers,systemd,262,https://systemd.io/";
const STUB_FEDORA_LINE: &str =
    "systemd-stub.fedora,1,Fedora Linux,systemd,262.2-1.fc45,https://bugzilla.redhat.com/";
const KERNEL_LINE: &str =
    "kernel.fedora,1,Red Hat,kernel-core,7.3.6-300.fc45.x86_64,mailto:secalert@redhat.com";

/// `lines` joined with `\n` (each terminated), then NUL padding to `raw_len`.
fn section(lines: &[&str], raw_len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = lines
        .iter()
        .flat_map(|l| format!("{l}\n").into_bytes())
        .collect();
    assert!(v.len() <= raw_len, "test section too small");
    v.resize(raw_len, 0);
    v
}

fn text_len(lines: &[&str]) -> u32 {
    u32::try_from(lines.iter().map(|l| l.len() + 1).sum::<usize>()).unwrap()
}

fn parse(lines: &[&str]) -> Result<Vec<SbatRecord>, SbatError> {
    parse_records(&section(lines, 512), text_len(lines))
}

fn header(raw_size: u32, virtual_size: u32) -> Section {
    Section {
        name: SectionName::new(".sbat").unwrap(),
        virtual_address: 0x1000,
        virtual_size,
        raw_size,
        file_offset: 0x400,
        raw_sha256: Sha256Digest::of_bytes(b""),
        pointer_to_relocations: 0,
        number_of_relocations: 0,
    }
}

// --- Accepted shapes ---------------------------------------------------------------------------

#[test]
fn fedora_45_dracut_111_shape_is_accepted_with_all_four_records() {
    // A Fedora 45 UKI: 316 bytes of records (VirtualSize), NUL padding to SizeOfRawData 512.
    let lines = [
        DRACUT_DEFAULT_RECORD,
        KERNEL_LINE,
        STUB_LINE,
        STUB_FEDORA_LINE,
    ];
    let raw = section(&lines, 512);
    let records = parse_records(&raw, text_len(&lines)).unwrap();
    let names: Vec<&str> = records.iter().map(|r| r.component_name.as_str()).collect();
    assert_eq!(
        names,
        [
            "sbat",
            "kernel.fedora",
            "systemd-stub",
            "systemd-stub.fedora"
        ]
    );
    assert_eq!(check_uki_records(&records), Ok(()));
    // Records render back byte for byte.
    let rendered: Vec<String> = records.iter().map(ToString::to_string).collect();
    assert_eq!(rendered, lines);
}

#[test]
fn trailing_nul_padding_inside_virtual_size_is_accepted() {
    // A kernel image's own .sbat: VirtualSize 4096 covering the records and the NUL padding.
    let lines = [DRACUT_DEFAULT_RECORD, KERNEL_LINE];
    let raw = section(&lines, 4096);
    assert_eq!(parse_records(&raw, 4096).unwrap().len(), 2);
}

#[test]
fn records_ending_exactly_at_the_end_without_padding_are_accepted() {
    let lines = [DRACUT_DEFAULT_RECORD, STUB_LINE];
    let n = usize::try_from(text_len(&lines)).unwrap();
    let raw = section(&lines, n);
    assert_eq!(parse_records(&raw, text_len(&lines)).unwrap().len(), 2);
}

// --- The dracut 108 defect -----------------------------------------------------------------------------

#[test]
fn fedora_44_dracut_108_shape_is_refused_as_data_after_nul() {
    // A Fedora 44 UKI (dracut 108): sbat + kernel records, 3,935 NULs (the kernel's own padding, merged by
    // dracut 108), then the stub records and 792 NULs. VirtualSize 5044, SizeOfRawData 5120.
    let head = format!(
        "{DRACUT_DEFAULT_RECORD}\nkernel.fedora,1,Red Hat,kernel-core,7.3.6-200.fc44.x86_64,mailto:secalert@redhat.com\n"
    );
    let mut raw = head.clone().into_bytes();
    raw.extend(std::iter::repeat_n(0_u8, 3935));
    raw.extend(
        b"systemd-stub,1,The systemd Developers,systemd,259,https://systemd.io/\n\
          systemd-stub.fedora,1,Fedora Linux,systemd,259.10-1.fc44,https://bugzilla.redhat.com/\n",
    );
    raw.extend(std::iter::repeat_n(0_u8, 792));
    assert_eq!(raw.len(), 5044);
    raw.resize(5120, 0);
    let e = parse_records(&raw, 5044).unwrap_err();
    assert_eq!(
        e,
        SbatError::DataAfterNul {
            nul: head.len(),
            offset: head.len() + 3935
        }
    );
    assert_eq!(e.kind(), "data_after_nul");
}

// --- Section header rules -----------------------------------------------------------------------

#[test]
fn section_header_rules() {
    let raw = section(&[DRACUT_DEFAULT_RECORD, STUB_LINE], 512);
    let n = text_len(&[DRACUT_DEFAULT_RECORD, STUB_LINE]);
    assert_eq!(check_section(&header(512, n), &raw).unwrap().len(), 2);
    assert_eq!(
        check_section(&header(512, 513), &raw),
        Err(SbatError::RawSmallerThanVirtual {
            raw: 512,
            virtual_size: 513
        })
    );
    let mut h = header(512, n);
    h.number_of_relocations = 1;
    assert_eq!(check_section(&h, &raw), Err(SbatError::Relocations));
    let mut h = header(512, n);
    h.pointer_to_relocations = 0x10;
    assert_eq!(check_section(&h, &raw), Err(SbatError::Relocations));
    assert_eq!(
        check_section(&header(MAX_SECTION_SIZE + 1, n), &raw),
        Err(SbatError::TooLarge {
            size: MAX_SECTION_SIZE + 1,
            max: MAX_SECTION_SIZE
        })
    );
}

#[test]
fn size_limit_boundary() {
    // Exactly 64 KiB of raw data is accepted; one byte more is refused.
    let lines = [DRACUT_DEFAULT_RECORD, STUB_LINE];
    let max = usize::try_from(MAX_SECTION_SIZE).unwrap();
    let raw = section(&lines, max);
    assert!(parse_records(&raw, MAX_SECTION_SIZE).is_ok());
    let raw = section(&lines, max + 1);
    assert_eq!(
        parse_records(&raw, MAX_SECTION_SIZE),
        Err(SbatError::TooLarge {
            size: MAX_SECTION_SIZE + 1,
            max: MAX_SECTION_SIZE
        })
    );
}

// --- Byte-level rejections ----------------------------------------------------------------------

#[test]
fn byte_level_rejections() {
    let ok = format!("{DRACUT_DEFAULT_RECORD}\n{STUB_LINE}\n");
    let check = |bytes: &[u8], want: SbatError| {
        let vsz = u32::try_from(bytes.len()).unwrap();
        assert_eq!(parse_records(bytes, vsz), Err(want), "{bytes:?}");
    };
    // Empty section, or NUL only.
    check(b"", SbatError::Empty);
    check(&[0; 64], SbatError::Empty);
    // UTF-8 byte order mark.
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend(ok.as_bytes());
    check(&bom, SbatError::ByteOrderMark);
    // NUL inside a record, followed by the rest of it.
    let mut mid = ok.clone().into_bytes();
    mid.insert(10, 0);
    check(
        &mid,
        SbatError::DataAfterNul {
            nul: 10,
            offset: 11,
        },
    );
    // A NUL that ends a record early: the record has no newline.
    let cut = &ok.as_bytes()[..ok.len() - 5];
    let mut cut = cut.to_vec();
    cut.extend([0, 0, 0]);
    check(&cut, SbatError::MissingFinalNewline);
    // No final newline.
    check(
        ok.trim_end_matches('\n').as_bytes(),
        SbatError::MissingFinalNewline,
    );
    // CR LF line endings (shim accepts them; Ruki keeps one canonical form).
    let crlf = format!("{DRACUT_DEFAULT_RECORD}\r\n{STUB_LINE}\r\n");
    check(
        crlf.as_bytes(),
        SbatError::CarriageReturn {
            offset: DRACUT_DEFAULT_RECORD.len(),
        },
    );
    // Blank lines (shim skips them).
    let blank = format!("{DRACUT_DEFAULT_RECORD}\n\n{STUB_LINE}\n");
    check(
        blank.as_bytes(),
        SbatError::BlankLine {
            offset: DRACUT_DEFAULT_RECORD.len() + 1,
        },
    );
    let leading = format!("\n{DRACUT_DEFAULT_RECORD}\n");
    check(leading.as_bytes(), SbatError::BlankLine { offset: 0 });
    // Non-printable and non-ASCII bytes.
    let tab = format!("{DRACUT_DEFAULT_RECORD}\nsystemd-stub,1,The\tsystemd,systemd,262,u\n");
    let at = DRACUT_DEFAULT_RECORD.len() + 1 + "systemd-stub,1,The".len();
    check(
        tab.as_bytes(),
        SbatError::InvalidByte {
            offset: at,
            byte: b'\t',
        },
    );
    let mut utf8 = format!("{DRACUT_DEFAULT_RECORD}\nsystemd-stub,1,Ven").into_bytes();
    utf8.extend("é".as_bytes());
    utf8.extend(b"dor,systemd,262,u\n");
    check(
        &utf8,
        SbatError::InvalidByte {
            offset: DRACUT_DEFAULT_RECORD.len() + 1 + "systemd-stub,1,Ven".len(),
            byte: 0xC3,
        },
    );
    let del = format!("{DRACUT_DEFAULT_RECORD}\nsystemd-stub,1,V\u{7f},systemd,262,u\n");
    assert!(matches!(
        parse_records(del.as_bytes(), 1000),
        Err(SbatError::InvalidByte { byte: 0x7F, .. })
    ));
}

#[test]
fn records_must_end_within_virtual_size() {
    let lines = [DRACUT_DEFAULT_RECORD, STUB_LINE];
    let raw = section(&lines, 512);
    let n = text_len(&lines);
    assert!(parse_records(&raw, n).is_ok());
    assert_eq!(
        parse_records(&raw, n - 1),
        Err(SbatError::BeyondVirtualSize {
            end: usize::try_from(n).unwrap(),
            virtual_size: n - 1
        })
    );
}

// --- Record and field rules ---------------------------------------------------------------------

#[test]
fn field_count_must_be_exactly_six() {
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, "systemd-stub,1,a,b,c"]),
        Err(SbatError::FieldCount {
            record: 2,
            found: 5
        })
    );
    // shim silently ignores a seventh column; Ruki refuses it.
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, "systemd-stub,1,a,b,c,d,e"]),
        Err(SbatError::FieldCount {
            record: 2,
            found: 7
        })
    );
    assert_eq!(
        parse(&["sbat"]),
        Err(SbatError::FieldCount {
            record: 1,
            found: 1
        })
    );
}

#[test]
fn empty_and_long_fields() {
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, "systemd-stub,1,,b,c,d"]),
        Err(SbatError::EmptyField {
            record: 2,
            field: 3
        })
    );
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, ",1,a,b,c,d"]),
        Err(SbatError::EmptyField {
            record: 2,
            field: 1
        })
    );
    let at_limit = "v".repeat(MAX_FIELD_LEN);
    let line = format!("systemd-stub,1,{at_limit},b,c,d");
    assert!(parse(&[DRACUT_DEFAULT_RECORD, &line]).is_ok());
    let over = "v".repeat(MAX_FIELD_LEN + 1);
    let line = format!("systemd-stub,1,{over},b,c,d");
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, &line]),
        Err(SbatError::FieldTooLong {
            record: 2,
            field: 3,
            len: MAX_FIELD_LEN + 1
        })
    );
}

#[test]
fn component_names() {
    for good in ["systemd-stub", "kernel.fedora", "a_b", "X9"] {
        let line = format!("{good},1,a,b,c,d");
        assert!(parse(&[DRACUT_DEFAULT_RECORD, &line]).is_ok(), "{good}");
    }
    for bad in ["systemd stub", "a/b", "a:b", "a+b"] {
        let line = format!("{bad},1,a,b,c,d");
        assert_eq!(
            parse(&[DRACUT_DEFAULT_RECORD, &line]),
            Err(SbatError::InvalidComponentName {
                record: 2,
                name: bad.to_owned()
            }),
            "{bad}"
        );
    }
}

#[test]
fn generations() {
    for (good, n) in [("1", 1_u16), ("9", 9), ("10", 10), ("65535", 65535)] {
        let line = format!("systemd-stub,{good},a,b,c,d");
        let r = parse(&[DRACUT_DEFAULT_RECORD, &line]).unwrap();
        assert_eq!(r[1].component_generation, n);
    }
    // "0" and leading zeros, sign, letters, and values that would wrap shim's UINT16.
    for bad in [
        "0",
        "01",
        "007",
        "+1",
        "-1",
        "1a",
        "65536",
        "99999",
        "4294967297",
    ] {
        let line = format!("systemd-stub,{bad},a,b,c,d");
        assert_eq!(
            parse(&[DRACUT_DEFAULT_RECORD, &line]),
            Err(SbatError::InvalidGeneration {
                record: 2,
                value: bad.to_owned()
            }),
            "{bad}"
        );
    }
}

#[test]
fn first_record_must_be_the_sbat_self_entry() {
    assert_eq!(
        parse(&[STUB_LINE, DRACUT_DEFAULT_RECORD]),
        Err(SbatError::FirstRecordNotSbat)
    );
    assert_eq!(
        parse(&["sbat,2,SBAT Version,sbat,2,u", STUB_LINE]),
        Err(SbatError::FirstRecordNotSbat)
    );
    // Only the component and generation are enforced; the other fields are reported.
    let r = parse(&["sbat,1,x,y,z,u", STUB_LINE]).unwrap();
    assert_eq!(r[0].vendor_url, "u");
}

#[test]
fn duplicate_components_are_refused() {
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, STUB_LINE, STUB_LINE]),
        Err(SbatError::DuplicateComponent {
            name: "systemd-stub".to_owned()
        })
    );
    // A second self-entry, as a merge with a differently worded default line would produce.
    assert_eq!(
        parse(&[DRACUT_DEFAULT_RECORD, "sbat,1,other,sbat,1,u", STUB_LINE]),
        Err(SbatError::DuplicateComponent {
            name: "sbat".to_owned()
        })
    );
}

#[test]
fn record_count_limit() {
    let names: Vec<String> = (1..MAX_RECORDS)
        .map(|i| format!("c{i},1,a,b,c,d"))
        .collect();
    let mut lines = vec![DRACUT_DEFAULT_RECORD];
    lines.extend(names.iter().map(String::as_str));
    assert_eq!(lines.len(), MAX_RECORDS);
    let raw = section(&lines, 8192);
    assert_eq!(parse_records(&raw, 8192).unwrap().len(), MAX_RECORDS);
    let extra = format!("c{MAX_RECORDS},1,a,b,c,d");
    lines.push(&extra);
    let raw = section(&lines, 8192);
    assert_eq!(
        parse_records(&raw, 8192),
        Err(SbatError::TooManyRecords { max: MAX_RECORDS })
    );
}

#[test]
fn a_uki_needs_its_systemd_stub_record() {
    let r = parse(&[DRACUT_DEFAULT_RECORD, KERNEL_LINE]).unwrap();
    assert_eq!(check_uki_records(&r), Err(SbatError::MissingStubRecord));
    // "systemd-stub.fedora" alone is a vendor entry, not the upstream component.
    let r = parse(&[DRACUT_DEFAULT_RECORD, STUB_FEDORA_LINE]).unwrap();
    assert_eq!(check_uki_records(&r), Err(SbatError::MissingStubRecord));
}

#[test]
fn error_kinds_are_distinct_snake_case() {
    let all = [
        SbatError::TooLarge { size: 0, max: 0 },
        SbatError::RawSmallerThanVirtual {
            raw: 0,
            virtual_size: 0,
        },
        SbatError::Relocations,
        SbatError::Empty,
        SbatError::ByteOrderMark,
        SbatError::DataAfterNul { nul: 0, offset: 0 },
        SbatError::MissingFinalNewline,
        SbatError::BeyondVirtualSize {
            end: 0,
            virtual_size: 0,
        },
        SbatError::BlankLine { offset: 0 },
        SbatError::CarriageReturn { offset: 0 },
        SbatError::InvalidByte { offset: 0, byte: 0 },
        SbatError::TooManyRecords { max: 0 },
        SbatError::FieldCount {
            record: 0,
            found: 0,
        },
        SbatError::EmptyField {
            record: 0,
            field: 0,
        },
        SbatError::FieldTooLong {
            record: 0,
            field: 0,
            len: 0,
        },
        SbatError::InvalidComponentName {
            record: 0,
            name: String::new(),
        },
        SbatError::InvalidGeneration {
            record: 0,
            value: String::new(),
        },
        SbatError::FirstRecordNotSbat,
        SbatError::DuplicateComponent {
            name: String::new(),
        },
        SbatError::MissingStubRecord,
    ];
    let mut kinds: Vec<&str> = all.iter().map(SbatError::kind).collect();
    assert!(
        kinds
            .iter()
            .all(|k| k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    );
    let n = kinds.len();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds.len(), n);
}

// --- Provenance model ----------------------------------------------------------------------------

#[test]
fn expected_merge_follows_dracut() {
    let kernel = parse(&[DRACUT_DEFAULT_RECORD, KERNEL_LINE]).unwrap();
    let stub = parse(&[DRACUT_DEFAULT_RECORD, STUB_LINE, STUB_FEDORA_LINE]).unwrap();
    let merged: Vec<String> = expected_uki_records(&kernel, &stub)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        merged,
        [
            DRACUT_DEFAULT_RECORD,
            KERNEL_LINE,
            STUB_LINE,
            STUB_FEDORA_LINE
        ]
    );
    // A kernel without .sbat contributes nothing.
    let merged = expected_uki_records(&[], &stub);
    assert_eq!(merged.len(), 3);
    assert_eq!(dracut_default_record().to_string(), DRACUT_DEFAULT_RECORD);
    // dracut removes only lines equal to its default line; a differently worded self-entry stays.
    let other = parse(&["sbat,1,other,sbat,1,u", KERNEL_LINE]).unwrap();
    let merged = expected_uki_records(&other, &stub);
    assert_eq!(merged[1].component_name, "sbat");
}

// --- shim 16.1 reference vectors (test-csv.c / test-sbat.c) -------------------------------------
//
// shim's own tests, read from the shim-16.1 release (commit afc49558), document
// inputs shim accepts. Ruki is stricter on purpose: each case below is accepted by shim and
// refused here, with the reason.

#[test]
fn shim_reference_vectors_are_refused_where_ruki_is_stricter() {
    // test_parse_sbat_section_too_many_elem: shim keeps six columns and drops the rest.
    let too_many = b"test1,1,SBAT test1,acme1,1,testURL1,other1,stuff,is,here\n\
                     test2,2,SBAT test2,acme2,2,testURL2,other2";
    assert!(matches!(
        parse_records(too_many, 1000),
        Err(SbatError::MissingFinalNewline)
    ));
    let mut terminated = too_many.to_vec();
    terminated.push(b'\n');
    assert!(matches!(
        parse_records(&terminated, 1000),
        Err(SbatError::FieldCount { found: 10, .. })
    ));
    // test_csv_0 / test_csv_2: a UTF-8 BOM and blank lines are skipped by shim.
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend(b"sbat,1,a,b,c,d\n\n\nsystemd-stub,1,a,b,c,d\n");
    assert_eq!(parse_records(&bom, 1000), Err(SbatError::ByteOrderMark));
    // test_parse_sbat_section_no_newline: shim parses an unterminated last line.
    assert_eq!(
        parse_records(b"sbat,1,a,b,c,d", 1000),
        Err(SbatError::MissingFinalNewline)
    );
}

// --- Properties ---------------------------------------------------------------------------------

fn field() -> impl Strategy<Value = String> {
    "[ -+\\--~]{1,40}" // printable ASCII without ','
}

fn record_line(name: String) -> impl Strategy<Value = String> {
    (1_u16..=u16::MAX, field(), field(), field(), field())
        .prop_map(move |(g, a, b, c, d)| format!("{name},{g},{a},{b},{c},{d}"))
}

fn valid_section() -> impl Strategy<Value = (Vec<String>, usize)> {
    (1_usize..8)
        .prop_flat_map(|n| {
            let lines: Vec<_> = (0..n).map(|i| record_line(format!("c{i}"))).collect();
            (lines, 0_usize..600)
        })
        .prop_map(|(mut lines, pad)| {
            lines.insert(0, DRACUT_DEFAULT_RECORD.to_owned());
            (lines, pad)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048),
                                   vsz in any::<u32>()) {
        let _ = parse_records(&bytes, vsz);
    }

    #[test]
    fn valid_sections_round_trip((lines, pad) in valid_section()) {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let n = usize::try_from(text_len(&refs)).unwrap();
        let raw = section(&refs, n + pad);
        let parsed = parse_records(&raw, text_len(&refs)).unwrap();
        let rendered: Vec<String> = parsed.iter().map(ToString::to_string).collect();
        prop_assert_eq!(rendered, lines);
    }

    #[test]
    fn any_nul_before_the_last_newline_is_refused((lines, pad) in valid_section(),
                                                  at in any::<prop::sample::Index>()) {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let n = usize::try_from(text_len(&refs)).unwrap();
        let mut raw = section(&refs, n + pad);
        let i = at.index(n - 1);
        raw[i] = 0;
        prop_assert!(parse_records(&raw, text_len(&refs)).is_err());
    }

    #[test]
    fn any_non_nul_byte_in_the_padding_is_refused((lines, pad) in valid_section(),
                                                  at in any::<prop::sample::Index>(),
                                                  byte in 1_u8..=255) {
        prop_assume!(pad > 0);
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let n = usize::try_from(text_len(&refs)).unwrap();
        let mut raw = section(&refs, n + pad);
        let i = n + at.index(pad);
        raw[i] = byte;
        let vsz = u32::try_from(raw.len()).unwrap();
        prop_assert!(parse_records(&raw, vsz).is_err());
    }
}
