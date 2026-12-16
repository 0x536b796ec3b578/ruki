//! PE/COFF inspection: static objcopy-made fixtures and malformed in-memory images.

mod common;

use common::*;
use proptest::prelude::*;
use rukibldr::Sha256Digest;
use rukibldr::pe::{MACHINE_X86_64, PeError, UkiImage, bzimage_kernel_version};

#[test]
fn static_fixtures_match_their_recorded_checksums() {
    let sums = include_str!("fixtures/SHA256SUMS");
    for (bytes, name) in [
        (BASE_EFI, "base.efi"),
        (UKI_VALID, "uki-valid.efi"),
        (UKI_MISSING_SBAT, "uki-missing-sbat.efi"),
        (UKI_TWO_TOKENS, "uki-two-tokens.efi"),
        (INITRD_EARLY_GZIP, "initrd-early-gzip.img"),
    ] {
        let want = sums
            .lines()
            .find_map(|l| l.strip_suffix(name).map(str::trim))
            .unwrap_or_else(|| panic!("{name} not in SHA256SUMS"));
        assert_eq!(Sha256Digest::of_bytes(bytes).to_string(), want, "{name}");
    }
}

#[test]
fn objcopy_fixture_sections_are_discovered() {
    let img = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    assert_eq!(img.machine(), MACHINE_X86_64);
    let names: Vec<String> = img.sections().iter().map(|s| s.name.to_string()).collect();
    assert_eq!(
        names,
        [
            ".text", ".note.gn", ".idata", ".osrel", ".cmdline", ".sbat", ".linux", ".initrd"
        ]
    );
    let cmdline = img.sections_named(".cmdline").next().unwrap();
    assert_eq!(
        img.section_contents(cmdline),
        format!(
            "root=UUID=00000000-0000-0000-0000-000000000000 ro rhgb quiet ruki.uki={FIXTURE_BUILD}"
        )
        .as_bytes()
    );
    // Raw data includes the file-alignment padding; contents do not.
    assert!(cmdline.raw_size > cmdline.content_len());
    let linux = img.sections_named(".linux").next().unwrap();
    let v = bzimage_kernel_version(img.section_contents(linux)).unwrap();
    assert!(v.starts_with(FIXTURE_KVER), "{v}");
    let initrd = img.sections_named(".initrd").next().unwrap();
    assert_eq!(img.section_contents(initrd), INITRD_EARLY_GZIP);
    assert_eq!(img.certificate_table(), None);
    assert!(img.certificate_entries().unwrap().is_empty());
    assert!(img.overlapping_sections().is_empty());
    assert_eq!(img.size(), UKI_VALID.len() as u64);
    assert_eq!(*img.sha256(), Sha256Digest::of_bytes(UKI_VALID));
}

#[test]
fn section_hashes_cover_raw_data() {
    let img = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    for s in img.sections() {
        let start = s.file_offset as usize;
        let raw = &UKI_VALID[start..start + s.raw_size as usize];
        assert_eq!(s.raw_sha256, Sha256Digest::of_bytes(raw), "{}", s.name);
    }
}

#[test]
fn read_from_file_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("uki.efi");
    std::fs::write(&p, UKI_VALID).unwrap();
    assert_eq!(
        UkiImage::read(&p).unwrap(),
        UkiImage::parse(UKI_VALID.to_vec()).unwrap()
    );
    assert!(matches!(
        UkiImage::read(&dir.path().join("absent")),
        Err(PeError::Io { .. })
    ));
    // A directory opens but cannot be read.
    assert!(matches!(
        UkiImage::read(dir.path()),
        Err(PeError::Io { .. })
    ));
}

#[test]
fn truncated_files_are_errors_never_panics() {
    // Every prefix of the fixture: headers cut → Malformed, section data cut → SectionOutOfBounds.
    // Bytes after the last section's raw data are the COFF symbol/string table that ld/objcopy
    // leave behind; PE images do not need it, so prefixes that only drop it still parse.
    let full = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    let data_end = full
        .sections()
        .iter()
        .map(|s| s.file_offset as usize + s.raw_size as usize)
        .max()
        .unwrap();
    assert!(
        data_end < UKI_VALID.len(),
        "fixture has a trailing symbol table"
    );
    let mut malformed = 0;
    let mut out_of_bounds = 0;
    for len in 0..UKI_VALID.len() {
        match UkiImage::parse(UKI_VALID[..len].to_vec()) {
            Err(PeError::Malformed(_)) => malformed += 1,
            Err(PeError::SectionOutOfBounds { .. }) => out_of_bounds += 1,
            Ok(img) if len >= data_end => assert_eq!(img.sections(), full.sections()),
            Ok(_) => panic!("a {len}-byte prefix cutting section data parsed successfully"),
            Err(e) => panic!("unexpected error for a {len}-byte prefix: {e}"),
        }
    }
    assert!(malformed > 0 && out_of_bounds > 0);
}

#[test]
fn pe32_is_unsupported() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.optional_magic = 0x10b;
    assert!(matches!(
        UkiImage::parse(b.build()),
        Err(PeError::UnsupportedPe32)
    ));
}

#[test]
fn bad_magics_are_malformed() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.optional_magic = 0x1234;
    assert!(matches!(
        UkiImage::parse(b.build()),
        Err(PeError::Malformed(_))
    ));
    let mut no_mz = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    no_mz[0] = b'X';
    assert!(matches!(UkiImage::parse(no_mz), Err(PeError::Malformed(_))));
    let mut no_pe = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    no_pe[0x41] = b'X';
    assert!(matches!(UkiImage::parse(no_pe), Err(PeError::Malformed(_))));
    let mut far = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    far[0x3c..0x40].copy_from_slice(&0x7fff_ffff_u32.to_le_bytes()); // e_lfanew past the end
    assert!(matches!(UkiImage::parse(far), Err(PeError::Malformed(_))));
}

#[test]
fn huge_section_count_is_malformed() {
    let mut img = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build();
    img[0x46..0x48].copy_from_slice(&0xffff_u16.to_le_bytes());
    assert!(matches!(UkiImage::parse(img), Err(PeError::Malformed(_))));
}

#[test]
fn section_data_outside_the_file() {
    let b = PeBuilder::new().section(Sec {
        raw: Some((0x7fff_0000, 0x200)),
        ..Sec::new(".linux", b"x")
    });
    assert!(matches!(
        UkiImage::parse(b.build()),
        Err(PeError::SectionOutOfBounds {
            offset: 0x7fff_0000,
            size: 0x200,
            ..
        })
    ));
    // Offset + size overflows u32 arithmetic.
    let b = PeBuilder::new().section(Sec {
        raw: Some((0xffff_fff0, 0x100)),
        ..Sec::new(".linux", b"x")
    });
    assert!(matches!(
        UkiImage::parse(b.build()),
        Err(PeError::SectionOutOfBounds { .. })
    ));
}

#[test]
fn overlapping_sections_are_reported() {
    let b = PeBuilder::new()
        .section(Sec::new(".a", &[1; 16]))
        .section(Sec {
            raw: Some((0x200, 0x200)), // same range as .a
            ..Sec::new(".b", b"")
        });
    let img = UkiImage::parse(b.build()).unwrap();
    let pairs = img.overlapping_sections();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].0.to_string(), ".a");
    assert_eq!(pairs[0].1.to_string(), ".b");
}

#[test]
fn virtual_size_limits_contents() {
    let b = PeBuilder::new().section(Sec {
        virtual_size: Some(3),
        ..Sec::new(".cmdline", b"abcdef")
    });
    let img = UkiImage::parse(b.build()).unwrap();
    let s = &img.sections()[0];
    assert_eq!(img.section_contents(s), b"abc");
    assert_eq!(s.raw_size, 0x200);
}

#[test]
fn certificate_table_entries() {
    let one = UkiImage::parse(
        PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
            .signed(1)
            .build(),
    )
    .unwrap();
    let entries = one.certificate_entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].length, 24);
    assert_eq!(entries[0].revision, 0x0200);
    assert_eq!(entries[0].certificate_type, 0x0002);
    let two = UkiImage::parse(
        PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD)
            .signed(2)
            .build(),
    )
    .unwrap();
    assert_eq!(two.certificate_entries().unwrap().len(), 2);
}

#[test]
fn certificate_table_errors() {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.security = Some((0x7fff_0000, 64));
    assert!(matches!(
        UkiImage::parse(b.build()),
        Err(PeError::CertificateTableOutOfBounds {
            offset: 0x7fff_0000,
            size: 64
        })
    ));
    // dwLength smaller than its own header, and longer than the table.
    for bad_len in [4_u32, 4096] {
        let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).signed(1);
        b.trailer[0..4].copy_from_slice(&bad_len.to_le_bytes());
        let img = UkiImage::parse(b.build()).unwrap();
        assert!(
            matches!(
                img.certificate_entries(),
                Err(PeError::CertificateEntryInvalid { offset: 0 })
            ),
            "dwLength {bad_len}"
        );
    }
    // A table too short for one header.
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).signed(1);
    b.trailer.truncate(6);
    b.trailer[0] = 0xff;
    let img = UkiImage::parse(b.build()).unwrap();
    assert!(matches!(
        img.certificate_entries(),
        Err(PeError::CertificateEntryInvalid { .. })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Single-byte mutations anywhere in the fixture never panic the parser or the checks.
    #[test]
    fn mutated_fixture_never_panics(pos in 0_usize..UKI_VALID.len(), val in any::<u8>()) {
        let mut data = UKI_VALID.to_vec();
        data[pos] = val;
        if let Ok(img) = UkiImage::parse(data) {
            let _ = img.certificate_entries();
            let _ = img.overlapping_sections();
            let kver = FIXTURE_KVER.parse().unwrap();
            let build = FIXTURE_BUILD.parse().unwrap();
            let _ = rukibldr::verify::check_structure(&img, &rukibldr::Expectations::new(&kver, &build));
        }
    }

    /// Mutations concentrated in the headers (first 0x400 bytes).
    #[test]
    fn mutated_headers_never_panic(pos in 0_usize..0x400, val in any::<u8>(), pos2 in 0_usize..0x400, val2 in any::<u8>()) {
        let mut data = UKI_VALID.to_vec();
        data[pos] = val;
        data[pos2] = val2;
        let _ = UkiImage::parse(data).map(|i| i.certificate_entries());
    }
}

#[test]
fn objcopy_fixture_header_offsets_follow_e_lfanew() {
    let f = UKI_VALID;
    let lfanew = u32::from_le_bytes(f[0x3c..0x40].try_into().unwrap()) as usize;
    let h = rukibldr::UkiImage::parse(f.to_vec()).unwrap().headers();
    assert_eq!(h.checksum_offset, lfanew + 24 + 64);
    assert_eq!(h.security_entry_offset, Some(lfanew + 24 + 144));
}

#[test]
fn static_fixture_initrd_is_one_gzip_archive_after_aligned_early_cpio() {
    let l = rukibldr::initrd::detect(INITRD_EARLY_GZIP).unwrap();
    assert_eq!(l.cpio_archives, 1);
    assert_eq!(l.cpio_prefix_bytes % 512, 0);
    assert_eq!(l.compression(), Some(rukibldr::initrd::Compression::Gzip));
}

/// Checks that the layout of a real dracut initrd is detected, and prints it. Read-only; it needs
/// a real artifact, so it is opt-in:
/// `RUKIBLDR_TEST_INITRD=/path/to/initrd.img cargo test -p rukibldr --test pe_inspect real_initrd -- --ignored`.
#[test]
#[ignore = "needs a real initrd: set RUKIBLDR_TEST_INITRD and run with --ignored"]
fn real_initrd_from_env() {
    let p = std::env::var_os("RUKIBLDR_TEST_INITRD")
        .expect("RUKIBLDR_TEST_INITRD must name a real initrd");
    let data = std::fs::read(std::path::Path::new(&p)).unwrap();
    let layout = rukibldr::initrd::detect(&data).unwrap();
    println!("{}: {layout:?}", std::path::Path::new(&p).display());
}
