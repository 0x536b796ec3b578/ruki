//! Structural UKI verification: positive and negative cases per rule, on the committed fixtures,
//! in-memory images and (when binutils is installed) a UKI assembled by objcopy.

mod common;

use common::*;
use rukibldr::cmdline::CmdlineError;
use rukibldr::cmdline::KernelCmdline;
use rukibldr::initrd::{Compression, InitrdError};
use rukibldr::pe::BzImageError;
use rukibldr::sbat::SbatError;
use rukibldr::verify::{Problem, SignatureExpectation, check_structure};
use rukibldr::{BuildId, Expectations, KernelRelease, UkiImage, verify_structure};
use std::process::Command;

fn kver() -> KernelRelease {
    FIXTURE_KVER.parse().unwrap()
}
fn build() -> BuildId {
    FIXTURE_BUILD.parse().unwrap()
}
fn problems(bytes: Vec<u8>) -> Vec<Problem> {
    let img = UkiImage::parse(bytes).unwrap();
    let (k, b) = (kver(), build());
    check_structure(&img, &Expectations::new(&k, &b))
}

#[test]
fn valid_objcopy_fixture_passes() {
    let img = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    let (k, b) = (kver(), build());
    let v = verify_structure(&img, &Expectations::new(&k, &b)).unwrap();
    assert!(v.kernel_version.starts_with(FIXTURE_KVER));
    assert!(v.cmdline.ends_with(&format!("ruki.uki={FIXTURE_BUILD}")));
    assert_eq!(v.os_release.get("ID"), Some("fedora"));
    assert_eq!(v.initrd.cpio_archives, 1);
    assert_eq!(v.initrd.compression(), Some(Compression::Gzip));
    assert_eq!(v.size, UKI_VALID.len() as u64);
    assert_eq!(v.certificate_entries, 0);
}

#[test]
fn valid_builder_image_passes() {
    assert_eq!(
        problems(PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build()),
        []
    );
}

#[test]
fn missing_section() {
    assert_eq!(
        problems(UKI_MISSING_SBAT.to_vec()),
        [Problem::MissingSection { name: ".sbat" }]
    );
}

#[test]
fn duplicate_section_by_renaming() {
    // objcopy refuses duplicate names, so rename .osrel to .cmdline in the section table.
    let dup = rename_section(UKI_VALID, ".osrel", ".cmdline");
    let p = problems(dup);
    assert!(
        p.contains(&Problem::DuplicateSection {
            name: ".cmdline",
            count: 2
        }),
        "{p:?}"
    );
    assert!(
        p.contains(&Problem::MissingSection { name: ".osrel" }),
        "{p:?}"
    );
}

#[test]
fn every_required_section_missing_and_empty() {
    for name in [".linux", ".initrd", ".cmdline", ".osrel", ".sbat"] {
        let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
        b.sections.retain(|s| !s.is(name));
        assert!(
            problems(b.build()).contains(&Problem::MissingSection { name }),
            "{name}"
        );

        let mut e = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
        for s in &mut e.sections {
            if s.is(name) {
                s.data.clear();
            }
        }
        assert!(
            problems(e.build()).contains(&Problem::EmptySection { name }),
            "{name}"
        );
    }
}

#[test]
fn two_build_tokens_fixture() {
    assert_eq!(
        problems(UKI_TWO_TOKENS.to_vec()),
        [Problem::BuildTokenCount { found: 2 }]
    );
}

fn with_cmdline(cmdline: &str) -> Vec<u8> {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[1] = Sec::new(".cmdline", cmdline.as_bytes());
    b.build()
}

#[test]
fn cmdline_token_rules() {
    assert_eq!(
        problems(with_cmdline("root=x ro")),
        [Problem::BuildTokenCount { found: 0 }]
    );
    assert_eq!(
        problems(with_cmdline("ro ruki.uki=ffffffffffffffffffffffffffffffff")),
        [Problem::BuildTokenMismatch {
            expected: FIXTURE_BUILD.into(),
            found: "ffffffffffffffffffffffffffffffff".into()
        }]
    );
    // Quoted duplicate is still a duplicate.
    assert_eq!(
        problems(with_cmdline(&format!(
            "ro ruki.uki={FIXTURE_BUILD} \"ruki.uki={FIXTURE_BUILD}\""
        ))),
        [Problem::BuildTokenCount { found: 2 }]
    );
    // Trailing NULs and newline from the section are ignored.
    assert_eq!(
        problems(with_cmdline(&format!("ro ruki.uki={FIXTURE_BUILD}\n\0\0"))),
        []
    );
}

#[test]
fn cmdline_forbidden_and_malformed() {
    let p = problems(with_cmdline(&format!(
        "BOOT_IMAGE=/vmlinuz ro initrd=/x ruki.uki={FIXTURE_BUILD}"
    )));
    assert_eq!(
        p,
        [
            Problem::Cmdline(CmdlineError::Forbidden {
                key: "BOOT_IMAGE".into()
            }),
            Problem::Cmdline(CmdlineError::Forbidden {
                key: "initrd".into()
            }),
        ]
    );
    assert_eq!(
        problems(with_cmdline("ro \"unterminated")),
        [Problem::Cmdline(CmdlineError::UnterminatedQuote { pos: 3 })]
    );
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[1] = Sec::new(".cmdline", b"ro \xff\xfe");
    assert_eq!(problems(b.build()), [Problem::CmdlineNotUtf8]);
    let long = format!("x={} ruki.uki={FIXTURE_BUILD}", "a".repeat(2100));
    assert!(matches!(
        problems(with_cmdline(&long)).as_slice(),
        [Problem::Cmdline(CmdlineError::TooLong { .. })]
    ));
}

#[test]
fn kernel_release_rules() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[3] = Sec::new(".linux", &fake_bzimage("6.99.0-2.ruki.x86_64"));
    assert_eq!(
        problems(b.build()),
        [Problem::KernelMismatch {
            expected: FIXTURE_KVER.into(),
            found: "6.99.0-2.ruki.x86_64".into()
        }]
    );
    // A prefix is not a match: "6.99.0-1.ruki.x86_64+debug" is another kernel.
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[3] = Sec::new(".linux", &fake_bzimage(&format!("{FIXTURE_KVER}+debug")));
    assert!(matches!(
        problems(b.build()).as_slice(),
        [Problem::KernelMismatch { .. }]
    ));
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[3] = Sec::new(".linux", &[0x4d; 0x800]);
    assert_eq!(
        problems(b.build()),
        [Problem::Linux(BzImageError::NotBzImage)]
    );
}

#[test]
fn osrel_and_sbat_rules() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[0] = Sec::new(".osrel", b"NAME=Fedora\nVERSION_ID=44\n");
    assert_eq!(problems(b.build()), [Problem::OsReleaseMissingId]);
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[0] = Sec::new(".osrel", b"ID=fedora\nnot an assignment\n");
    assert!(matches!(
        problems(b.build()).as_slice(),
        [Problem::OsRelease(_)]
    ));
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[2] = Sec::new(".sbat", b"systemd-stub,1,...\n");
    assert!(matches!(
        problems(b.build()).as_slice(),
        [Problem::SbatInvalid(SbatError::FieldCount {
            record: 1,
            found: 3
        })]
    ));
    // A valid SBAT self-entry alone is not enough: a UKI needs its systemd-stub record.
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[2] = Sec::new(
        ".sbat",
        b"sbat,1,SBAT Version,sbat,1,https://example.invalid\n",
    );
    assert_eq!(
        problems(b.build()),
        [Problem::SbatInvalid(SbatError::MissingStubRecord)]
    );
}

#[test]
fn initrd_rules() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[4] = Sec::new(".initrd", b"\x7fELF not an initramfs");
    assert!(matches!(
        problems(b.build()).as_slice(),
        [Problem::Initrd(InitrdError::UnknownCompression {
            offset: 0,
            ..
        })]
    ));
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[4] = Sec::new(".initrd", &INITRD_EARLY_GZIP[..300]); // cut inside the early cpio
    assert!(matches!(
        problems(b.build()).as_slice(),
        [Problem::Initrd(_)]
    ));
}

#[test]
fn machine_overlap_and_size_rules() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.machine = 0xaa64;
    assert_eq!(
        problems(b.build()),
        [Problem::NotX86_64 { machine: 0xaa64 }]
    );

    let img = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    let (k, bid) = (kver(), build());
    let exp = Expectations::new(&k, &bid).with_max_size(1000);
    assert_eq!(
        check_structure(&img, &exp),
        [Problem::TooLarge {
            size: UKI_VALID.len() as u64,
            max: 1000
        }]
    );
    let exact = Expectations::new(&k, &bid).with_max_size(UKI_VALID.len() as u64);
    assert!(check_structure(&img, &exact).is_empty());
}

#[test]
fn signature_state_rules() {
    let (k, b) = (kver(), build());
    let unsigned = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    let one = UkiImage::parse(
        PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
            .signed(1)
            .build(),
    )
    .unwrap();
    let two = UkiImage::parse(
        PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
            .signed(2)
            .build(),
    )
    .unwrap();
    let exp = |s| Expectations::new(&k, &b).with_signature(s);

    assert!(check_structure(&unsigned, &exp(SignatureExpectation::Unsigned)).is_empty());
    assert_eq!(
        check_structure(&one, &exp(SignatureExpectation::Unsigned)),
        [Problem::UnexpectedSignature { entries: 1 }]
    );
    assert!(check_structure(&one, &exp(SignatureExpectation::ExactlyOne)).is_empty());
    assert_eq!(
        check_structure(&unsigned, &exp(SignatureExpectation::ExactlyOne)),
        [Problem::SignatureCount { found: 0 }]
    );
    assert_eq!(
        check_structure(&two, &exp(SignatureExpectation::ExactlyOne)),
        [Problem::SignatureCount { found: 2 }]
    );
    assert!(check_structure(&two, &exp(SignatureExpectation::Any)).is_empty());
    let v = verify_structure(&one, &exp(SignatureExpectation::ExactlyOne)).unwrap();
    assert_eq!(v.certificate_entries, 1);
}

#[test]
fn verify_structure_reports_all_problems() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections.retain(|s| !s.is(".sbat"));
    b.sections[1] = Sec::new(".cmdline", b"ro");
    let img = UkiImage::parse(b.build()).unwrap();
    let (k, bid) = (kver(), build());
    let err = verify_structure(&img, &Expectations::new(&k, &bid)).unwrap_err();
    assert_eq!(
        err.problems,
        [
            Problem::BuildTokenCount { found: 0 },
            Problem::MissingSection { name: ".sbat" }
        ]
    );
    let msg = err.to_string();
    assert!(
        msg.contains("ruki.uki= tokens") && msg.contains(".sbat"),
        "{msg}"
    );
}

// ---------------------------------------------------------------------------------------------
// inspect(): identity-free inspection and the full report
// ---------------------------------------------------------------------------------------------

use rukibldr::verify::{InspectOptions, Presence, inspect};

fn report(bytes: Vec<u8>) -> rukibldr::UkiReport {
    inspect(&UkiImage::parse(bytes).unwrap(), &InspectOptions::default())
}

#[test]
fn inspect_without_expectations_reports_identity() {
    let r = report(UKI_VALID.to_vec());
    assert!(r.is_valid(), "{:?}", r.problems);
    assert_eq!(r.kernel_release.as_deref(), Some(FIXTURE_KVER));
    assert_eq!(r.build_tokens, [FIXTURE_BUILD]);
    assert_eq!(r.machine, 0x8664);
    assert_eq!(r.sections.len(), 8);
    let order: Vec<&str> = r.required_sections.iter().map(|q| q.name).collect();
    assert_eq!(order, [".linux", ".initrd", ".cmdline", ".osrel", ".sbat"]);
    assert!(
        r.required_sections
            .iter()
            .all(|q| q.presence == Presence::Present && q.count == 1)
    );
    assert!(matches!(r.initrd, Some(Ok(_))));
    assert_eq!(r.certificate_entries, Ok(vec![]));
}

#[test]
fn inspect_identity_free_checks() {
    // A build token that is not a build id.
    let r = report(with_cmdline("ro ruki.uki=not-a-build-id"));
    assert_eq!(
        r.problems,
        [Problem::BuildTokenInvalid {
            found: "not-a-build-id".into()
        }]
    );
    // A kernel release that is not a valid release (contains '/').
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections[3] = Sec::new(".linux", &fake_bzimage("6.99/evil"));
    let r = report(b.build());
    assert_eq!(
        r.problems,
        [Problem::KernelReleaseInvalid {
            found: "6.99/evil".into()
        }]
    );
    assert_eq!(
        r.kernel_release.as_deref(),
        Some("6.99/evil"),
        "reported, not corrected"
    );
}

#[test]
fn inspect_reports_presence_states() {
    let r = report(rename_section(UKI_VALID, ".osrel", ".cmdline"));
    let get = |n: &str| *r.required_sections.iter().find(|q| q.name == n).unwrap();
    assert_eq!(
        (get(".cmdline").presence, get(".cmdline").count),
        (Presence::Duplicate, 2)
    );
    assert_eq!(
        (get(".osrel").presence, get(".osrel").count),
        (Presence::Missing, 0)
    );
    let mut e = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    e.sections[2].data.clear();
    let r = report(e.build());
    let sbat = r
        .required_sections
        .iter()
        .find(|q| q.name == ".sbat")
        .unwrap();
    assert_eq!(sbat.presence, Presence::Empty);
}

#[test]
fn inspect_and_check_structure_agree() {
    for bytes in [UKI_VALID, UKI_MISSING_SBAT, UKI_TWO_TOKENS] {
        let img = UkiImage::parse(bytes.to_vec()).unwrap();
        let (k, b) = (kver(), build());
        let exp = Expectations::new(&k, &b);
        let opts = InspectOptions {
            release: Some(&k),
            build: Some(&b),
            signature: SignatureExpectation::Unsigned,
            max_size: None,
        };
        assert_eq!(inspect(&img, &opts).problems, check_structure(&img, &exp));
    }
}

#[test]
fn problem_codes_are_distinct_snake_case() {
    use rukibldr::cmdline::CmdlineError;
    let all = [
        Problem::NotX86_64 { machine: 0 },
        Problem::MissingSection { name: ".x" },
        Problem::DuplicateSection {
            name: ".x",
            count: 2,
        },
        Problem::EmptySection { name: ".x" },
        Problem::Linux(BzImageError::NotBzImage),
        Problem::KernelMismatch {
            expected: String::new(),
            found: String::new(),
        },
        Problem::KernelReleaseInvalid {
            found: String::new(),
        },
        Problem::CmdlineNotUtf8,
        Problem::Cmdline(CmdlineError::Empty),
        Problem::BuildTokenCount { found: 0 },
        Problem::BuildTokenMismatch {
            expected: String::new(),
            found: String::new(),
        },
        Problem::BuildTokenInvalid {
            found: String::new(),
        },
        Problem::CmdlineFramingMismatch(rukibldr::cmdline::CmdlineFramingMismatch {
            expected_len: 0,
            found_len: 0,
            first_difference: None,
        }),
        Problem::OsReleaseNotUtf8,
        Problem::OsReleaseMissingId,
        Problem::SbatInvalid(SbatError::Empty),
        Problem::SbatProvenanceMismatch {
            record: 1,
            expected: None,
            found: None,
        },
        Problem::Initrd(InitrdError::Empty),
        Problem::TooLarge { size: 0, max: 0 },
        Problem::UnexpectedSignature { entries: 1 },
        Problem::SignatureCount { found: 0 },
        Problem::CertificateTable(String::new()),
    ];
    let mut codes: Vec<&str> = all.iter().map(Problem::code).collect();
    assert!(codes.iter().all(|c| {
        c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }));
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), n, "codes must be unique");
}

/// Pinned regression test: the systemd-stub 262 on Fedora 45 contributes
/// two sections named `.rodata`. Duplicate names of non-required sections are accepted. Only the
/// required sections must be unique, and overlap detection works on file ranges, not names. This
/// pins the existing behaviour; the parser is unchanged.
#[test]
fn duplicate_rodata_sections_are_accepted_and_other_checks_still_hold() {
    let stub_like = || {
        let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
        // Fedora 45 (dracut 111) order: .rodata .text .rodata ... before the dracut sections.
        b.sections.insert(0, Sec::new(".rodata", &[1; 32]));
        b.sections.insert(1, Sec::new(".text", &[2; 32]));
        b.sections.insert(2, Sec::new(".rodata", &[3; 32]));
        b
    };

    // Accepted: no problem, both sections visible, no overlap.
    let bytes = stub_like().build();
    let img = UkiImage::parse(bytes.clone()).unwrap();
    assert_eq!(img.sections_named(".rodata").count(), 2);
    assert!(img.overlapping_sections().is_empty());
    assert_eq!(problems(bytes.clone()), []);
    let (k, b) = (kver(), build());
    assert!(verify_structure(&img, &Expectations::new(&k, &b)).is_ok());

    // Required-section uniqueness still holds next to the duplicate .rodata.
    let mut dup_sbat = stub_like();
    dup_sbat.sections.push(Sec::new(
        ".sbat",
        b"sbat,1,SBAT Version,sbat,1,https://example.invalid\n",
    ));
    let p = problems(dup_sbat.build());
    assert!(
        p.contains(&Problem::DuplicateSection {
            name: ".sbat",
            count: 2
        }),
        "{p:?}"
    );

    // Overlap detection still holds: the second .rodata reuses the first one's file range.
    let first = &img.sections()[0];
    assert!(first.name.is(".rodata"));
    let mut overlapping = stub_like();
    overlapping.sections[2].raw = Some((first.file_offset, first.raw_size));
    let p = problems(overlapping.build());
    assert!(
        p.iter().any(|x| x.code() == "overlapping_sections"),
        "{p:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Strict .sbat, on the raw bytes shim reads
// ---------------------------------------------------------------------------------------------

fn sbat_problem(bytes: Vec<u8>) -> Option<SbatError> {
    let img = UkiImage::parse(bytes).unwrap();
    let r = inspect(&img, &InspectOptions::default());
    r.problems.into_iter().find_map(|p| match p {
        Problem::SbatInvalid(e) => Some(e),
        _ => None,
    })
}

#[test]
fn f44_shaped_sbat_is_invalid_everywhere_and_f45_shape_is_valid() {
    let f44 = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
        .with_sbat(&f44_shaped_sbat())
        .build();
    assert!(matches!(
        sbat_problem(f44.clone()),
        Some(SbatError::DataAfterNul { .. })
    ));
    let release: KernelRelease = FIXTURE_KVER.parse().unwrap();
    let build: BuildId = FIXTURE_BUILD.parse().unwrap();
    let err = verify_structure(
        &UkiImage::parse(f44).unwrap(),
        &Expectations::new(&release, &build),
    )
    .unwrap_err();
    assert!(err.problems.iter().any(|p| p.code() == "sbat_invalid"));
    // dracut 111 shape: four records, no NUL inside.
    let f45 = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n\
kernel.fedora,1,Red Hat,kernel-core,7.3.6-300.fc45.x86_64,mailto:secalert@redhat.com\n\
systemd-stub,1,The systemd Developers,systemd,262,https://systemd.io/\n\
systemd-stub.fedora,1,Fedora Linux,systemd,262.2-1.fc45,https://bugzilla.redhat.com/\n";
    let img = UkiImage::parse(
        PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
            .with_sbat(f45)
            .build(),
    )
    .unwrap();
    let r = inspect(&img, &InspectOptions::default());
    assert!(r.is_valid(), "{:?}", r.problems);
    assert_eq!(r.sbat.as_ref().unwrap().len(), 4);
}

#[test]
fn records_hidden_in_the_raw_padding_beyond_virtual_size_are_refused() {
    // shim reads SizeOfRawData bytes; a loader reading VirtualSize bytes would not see these.
    let mut data = TEST_STUB_SBAT.to_vec();
    let vsz = u32::try_from(data.len()).unwrap();
    data.extend_from_slice(b"hidden.vendor,1,X,x,1,u\n");
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).with_sbat(&data);
    b.sections
        .iter_mut()
        .find(|s| s.is(".sbat"))
        .unwrap()
        .virtual_size = Some(vsz);
    assert!(matches!(
        sbat_problem(b.build()),
        Some(SbatError::BeyondVirtualSize { .. })
    ));
    // NUL-separated data beyond VirtualSize.
    let mut data = TEST_STUB_SBAT.to_vec();
    data.push(0);
    data.extend_from_slice(b"hidden.vendor,1,X,x,1,u\n");
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).with_sbat(&data);
    b.sections
        .iter_mut()
        .find(|s| s.is(".sbat"))
        .unwrap()
        .virtual_size = Some(vsz);
    assert!(matches!(
        sbat_problem(b.build()),
        Some(SbatError::DataAfterNul { .. })
    ));
}

#[test]
fn the_committed_fixtures_pass_the_strict_rules() {
    for (name, bytes) in [
        ("uki-valid.efi", UKI_VALID),
        ("uki-two-tokens.efi", UKI_TWO_TOKENS),
    ] {
        let img = UkiImage::parse(bytes.to_vec()).unwrap();
        let r = inspect(&img, &InspectOptions::default());
        assert!(r.sbat.is_some(), "{name}: {:?}", r.problems);
        let raw = img.section_raw(img.sections_named(".sbat").next().unwrap());
        assert!(raw.starts_with(TEST_STUB_SBAT), "{name}");
    }
}

fn objcopy_available() -> bool {
    Command::new("objcopy")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Builds a UKI the way dracut's native path does (objcopy --add-section on a PE32+ base), with a
/// fresh random build id and a command line composed by `KernelCmdline::with_build`.
#[test]
fn objcopy_generated_uki_verifies() {
    if !objcopy_available() {
        eprintln!("skipped: objcopy is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let kver: KernelRelease = "7.3.6-200.fc44.x86_64".parse().unwrap();
    let build = BuildId::generate().unwrap();
    let cmdline = KernelCmdline::from_etc_kernel_cmdline("root=UUID=1 ro rhgb quiet\n")
        .unwrap()
        .with_build(&build, &[])
        .unwrap();
    std::fs::write(d.join("base.efi"), BASE_EFI).unwrap();
    std::fs::write(d.join("osrel"), "ID=fedora\nVERSION_ID=44\n").unwrap();
    std::fs::write(d.join("cmdline"), cmdline.as_str()).unwrap();
    std::fs::write(d.join("sbat"), TEST_STUB_SBAT).unwrap();
    std::fs::write(d.join("linux"), fake_bzimage(kver.as_str())).unwrap();
    std::fs::write(d.join("initrd"), INITRD_EARLY_GZIP).unwrap();
    let path = |n: &str| d.join(n).display().to_string();
    let mut args: Vec<String> = Vec::new();
    for (sec, file, vma) in [
        (".osrel", "osrel", "0x140010000"),
        (".cmdline", "cmdline", "0x140020000"),
        (".sbat", "sbat", "0x140030000"),
        (".linux", "linux", "0x140100000"),
        (".initrd", "initrd", "0x140200000"),
    ] {
        args.push("--add-section".into());
        args.push(format!("{sec}={}", path(file)));
        args.push("--change-section-vma".into());
        args.push(format!("{sec}={vma}"));
    }
    args.push(path("base.efi"));
    args.push(path("uki.efi"));
    let out = Command::new("objcopy").args(&args).output().unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("wrong format") || err.contains("not recognized") {
            eprintln!("skipped: this objcopy cannot edit PE32+ images: {err}");
            return;
        }
        panic!("objcopy failed: {err}");
    }
    let img = UkiImage::read(&d.join("uki.efi")).unwrap();
    let v = verify_structure(&img, &Expectations::new(&kver, &build)).unwrap();
    assert_eq!(v.cmdline, cmdline.as_str());
    assert!(v.kernel_version.starts_with(kver.as_str()));
    // A different build id must fail the token check.
    let other = BuildId::generate().unwrap();
    assert!(verify_structure(&img, &Expectations::new(&kver, &other)).is_err());
}
