//! A UKI that Ruki built has a `.cmdline` section of exactly `" " + E + " \0"`, where `E` is the
//! command line passed to dracut. Every other representation is rejected.

mod common;

use common::*;
use proptest::prelude::*;
use rukibldr::cmdline::{
    CmdlineError, CmdlineFramingMismatch, KernelCmdline, MAX_CMDLINE_LEN,
    check_dracut_cmdline_section, dracut_cmdline_section,
};
use rukibldr::verify::{InspectOptions, Problem, check_exact_cmdline, check_structure, inspect};
use rukibldr::{BuildId, Expectations, KernelRelease, UkiImage, verify_structure};

fn kver() -> KernelRelease {
    FIXTURE_KVER.parse().unwrap()
}
fn build() -> BuildId {
    FIXTURE_BUILD.parse().unwrap()
}
/// `E`: a command line as Ruki composes it.
fn e() -> KernelCmdline {
    KernelCmdline::from_etc_kernel_cmdline("root=UUID=1 ro rhgb quiet")
        .unwrap()
        .with_build(&build(), &[])
        .unwrap()
}
fn framed(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
/// A UKI whose `.cmdline` contents are `section` (optionally with an explicit `VirtualSize`).
fn uki_with(section: &[u8], virtual_size: Option<u32>) -> UkiImage {
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    let s = b.sections.iter_mut().find(|s| s.is(".cmdline")).unwrap();
    s.data = section.to_vec();
    s.virtual_size = virtual_size;
    UkiImage::parse(b.build()).unwrap()
}
/// Rejects `section` at both levels: the byte check and the PE-level check.
fn assert_rejected(section: &[u8], why: &str) {
    let cmd = e();
    let err = check_dracut_cmdline_section(section, &cmd).unwrap_err();
    assert_eq!(err.found_len, section.len(), "{why}");
    assert_eq!(err.expected_len, cmd.as_str().len() + 3, "{why}");
    if !section.is_empty() {
        let img = uki_with(section, None);
        assert!(
            matches!(
                check_exact_cmdline(&img, &cmd),
                Err(Problem::CmdlineFramingMismatch(_))
            ),
            "{why}"
        );
    }
}

#[test]
fn exact_framing_is_accepted() {
    let cmd = e();
    let s = framed(&[b" ", cmd.as_str().as_bytes(), b" \0"]);
    assert_eq!(dracut_cmdline_section(&cmd), s);
    assert_eq!(check_dracut_cmdline_section(&s, &cmd), Ok(()));
    let img = uki_with(&s, None);
    assert_eq!(check_exact_cmdline(&img, &cmd), Ok(()));
    let (k, b) = (kver(), build());
    let exp = Expectations::new(&k, &b).with_exact_cmdline(&cmd);
    assert_eq!(check_structure(&img, &exp), []);
    assert!(verify_structure(&img, &exp).is_ok());
}

#[test]
fn missing_framing_bytes() {
    let c = e();
    let e = c.as_str().as_bytes();
    assert_rejected(&framed(&[e, b" \0"]), "missing leading space");
    assert_rejected(&framed(&[b" ", e, b"\0"]), "missing trailing space");
    assert_rejected(&framed(&[b" ", e, b" "]), "missing NUL");
    assert_rejected(e, "no framing at all (the old objcopy fixtures)");
    assert_rejected(&framed(&[e, b"\0"]), "NUL only");
}

#[test]
fn duplicated_framing_bytes() {
    let c = e();
    let e = c.as_str().as_bytes();
    assert_rejected(&framed(&[b"  ", e, b" \0"]), "two leading spaces");
    assert_rejected(&framed(&[b" ", e, b"  \0"]), "two trailing spaces");
    assert_rejected(&framed(&[b" ", e, b" \0\0"]), "two NULs");
    assert_rejected(&framed(&[b" ", e, b" \0 \0"]), "framing repeated");
}

#[test]
fn reordered_terminator() {
    let c = e();
    let e = c.as_str().as_bytes();
    assert_rejected(&framed(&[b" ", e, b"\0 "]), "NUL before the space");
    assert_rejected(&framed(&[b"\0", e, b"  "]), "NUL in front");
    assert_rejected(&framed(&[b" \0", e, b" "]), "NUL after the leading space");
}

#[test]
fn unexpected_framing_bytes() {
    let c = e();
    let e = c.as_str().as_bytes();
    for (s, why) in [
        (
            framed(&[b"\0", e, b" \0"]),
            "NUL instead of the leading space",
        ),
        (framed(&[b" ", e, b" \n\0"]), "newline before the NUL"),
        (
            framed(&[b" ", e, b"\n\0"]),
            "newline instead of the trailing space",
        ),
        (
            framed(&[b"\t", e, b" \0"]),
            "tab instead of the leading space",
        ),
        (
            framed(&[b" ", e, b"\t\0"]),
            "tab instead of the trailing space",
        ),
        (
            framed(&[b"\r", e, b" \0"]),
            "CR instead of the leading space",
        ),
        (framed(&[b" ", e, b"\r\n\0"]), "CRLF"),
        (framed(&[b"\xa0", e, b" \0"]), "non-ASCII byte as framing"),
        (framed(&[b" ", e, b" \0\n"]), "byte after the NUL"),
    ] {
        assert_rejected(&s, why);
    }
}

#[test]
fn inner_whitespace_is_not_normalised() {
    let c = e();
    let doubled = c.as_str().replacen(' ', "  ", 1);
    let tabbed = c.as_str().replacen(' ', "\t", 1);
    assert_rejected(
        &framed(&[b" ", doubled.as_bytes(), b" \0"]),
        "doubled inner space",
    );
    assert_rejected(
        &framed(&[b" ", tabbed.as_bytes(), b" \0"]),
        "tab between arguments",
    );
}

#[test]
fn same_tokens_in_another_order_are_rejected() {
    let c = e();
    let mut tokens = c.tokens();
    tokens.reverse();
    let reordered = tokens.join(" ");
    assert_ne!(reordered, c.as_str());
    assert_rejected(
        &framed(&[b" ", reordered.as_bytes(), b" \0"]),
        "reordered tokens",
    );
}

#[test]
fn configuration_added_parameters_are_rejected() {
    let c = e();
    let e = c.as_str().as_bytes();
    // dracut.conf.d `kernel_cmdline="X"` gives "X" + " E " (dracut line 1487) + NUL.
    assert_rejected(&framed(&[b"rd.shell=1", b" ", e, b" \0"]), "config prefix");
    assert_rejected(
        &framed(&[b" rd.shell=1 ", e, b" \0"]),
        "framed config prefix",
    );
    assert_rejected(
        &framed(&[b" ", e, b" rd.shell=1 \0"]),
        "extra argument appended",
    );
    // Two --kernel-cmdline arguments are joined with a space.
    assert_rejected(
        &framed(&[b" ", e, b" rd.shell=1 \0"]),
        "second --kernel-cmdline",
    );
}

#[test]
fn section_cut_by_virtual_size_is_rejected() {
    let c = e();
    let s = dracut_cmdline_section(&c);
    for cut in [1_u32, 2, 3] {
        let vsize = s.len() as u32 - cut;
        let img = uki_with(&s, Some(vsize));
        let err = check_exact_cmdline(&img, &c).unwrap_err();
        assert_eq!(
            err,
            Problem::CmdlineFramingMismatch(CmdlineFramingMismatch {
                expected_len: s.len(),
                found_len: vsize as usize,
                first_difference: None,
            }),
            "cut {cut}"
        );
    }
    // Cut inside E.
    let img = uki_with(&s, Some(10));
    assert!(check_exact_cmdline(&img, &c).is_err());
}

#[test]
fn padding_beyond_virtual_size_is_not_part_of_the_section() {
    let c = e();
    let s = dracut_cmdline_section(&c);
    // The builder pads raw data to 0x200 with zeros; VirtualSize is the exact length.
    let img = uki_with(&s, None);
    let sec = img.sections_named(".cmdline").next().unwrap();
    assert!(sec.raw_size as usize > s.len());
    assert_eq!(check_exact_cmdline(&img, &c), Ok(()));
    // Explicit non-zero bytes after VirtualSize are ignored as well.
    let mut padded = s.clone();
    padded.extend_from_slice(b"GARBAGE\0\0");
    let img = uki_with(&padded, Some(s.len() as u32));
    assert_eq!(check_exact_cmdline(&img, &c), Ok(()));
    // But the same bytes inside VirtualSize are rejected.
    let img = uki_with(&padded, None);
    assert!(check_exact_cmdline(&img, &c).is_err());
}

#[test]
fn empty_and_invalid_sections() {
    let c = e();
    assert_rejected(b"", "empty contents");
    // An empty .cmdline in a PE image: the structural EmptySection problem plus the mismatch.
    let mut b = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    b.sections
        .iter_mut()
        .find(|s| s.is(".cmdline"))
        .unwrap()
        .data = Vec::new();
    let img = UkiImage::parse(b.build()).unwrap();
    let (k, bid) = (kver(), build());
    let probs = check_structure(&img, &Expectations::new(&k, &bid).with_exact_cmdline(&c));
    assert!(probs.contains(&Problem::EmptySection { name: ".cmdline" }));
    assert!(
        probs
            .iter()
            .any(|p| matches!(p, Problem::CmdlineFramingMismatch(_)))
    );
    // A non-UTF-8 byte in E's position.
    let mut s = dracut_cmdline_section(&c);
    s[5] = 0xff;
    assert_rejected(&s, "non-UTF-8 byte inside E");
    // Missing and duplicate sections: reported once, not twice.
    let missing = rename_section(
        &PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build(),
        ".cmdline",
        ".cmdlinx",
    );
    let img = UkiImage::parse(missing).unwrap();
    assert_eq!(
        check_exact_cmdline(&img, &c),
        Err(Problem::MissingSection { name: ".cmdline" })
    );
    let probs = check_structure(&img, &Expectations::new(&k, &bid).with_exact_cmdline(&c));
    assert_eq!(
        probs
            .iter()
            .filter(|p| **p == Problem::MissingSection { name: ".cmdline" })
            .count(),
        1
    );
    let dup = rename_section(
        &PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD).build(),
        ".osrel",
        ".cmdline",
    );
    let img = UkiImage::parse(dup).unwrap();
    assert_eq!(
        check_exact_cmdline(&img, &c),
        Err(Problem::DuplicateSection {
            name: ".cmdline",
            count: 2
        })
    );
}

/// A Ruki command line of exactly `len` bytes.
fn cmdline_of_len(len: usize) -> Result<KernelCmdline, CmdlineError> {
    let suffix = format!(" ruki.uki={FIXTURE_BUILD}");
    let base = format!(
        "root=UUID=1 x={}",
        "a".repeat(len - suffix.len() - "root=UUID=1 x=".len())
    );
    KernelCmdline::from_etc_kernel_cmdline(&base)?.with_build(&build(), &[])
}

#[test]
fn length_boundaries() {
    // The composition limit stays 2047 bytes (x86 COMMAND_LINE_SIZE 2048 incl. NUL). systemd-stub
    // removes the framing spaces before the kernel sees the line so the
    // section may be up to 2050 bytes.
    assert_eq!(MAX_CMDLINE_LEN, 2047);
    for len in [2045_usize, 2046, 2047] {
        let c = cmdline_of_len(len).unwrap();
        assert_eq!(c.as_str().len(), len);
        let s = dracut_cmdline_section(&c);
        assert_eq!(s.len(), len + 3);
        assert_eq!(check_dracut_cmdline_section(&s, &c), Ok(()), "{len}");
    }
    assert!(matches!(
        cmdline_of_len(2048),
        Err(CmdlineError::TooLong {
            len: 2048,
            max: 2047
        })
    ));
    // Interaction with the unchanged structural check, which trims only trailing whitespace and
    // NULs: it counts the leading framing space. A framed 2046-byte E passes every check; a framed
    // 2047-byte E passes the framing check but the existing length check reports 2048 bytes.
    // Conservative: fail closed.
    let (k, b) = (kver(), build());
    for (len, too_long) in [(2046_usize, false), (2047, true)] {
        let c = cmdline_of_len(len).unwrap();
        let img = uki_with(&dracut_cmdline_section(&c), None);
        let probs = check_structure(&img, &Expectations::new(&k, &b).with_exact_cmdline(&c));
        let expected: Vec<Problem> = if too_long {
            vec![Problem::Cmdline(CmdlineError::TooLong {
                len: 2048,
                max: 2047,
            })]
        } else {
            Vec::new()
        };
        assert_eq!(probs, expected, "{len}");
    }
}

#[test]
fn existing_behaviour_is_unchanged_without_an_expected_cmdline() {
    let (k, b) = (kver(), build());
    // The objcopy fixture has an unframed .cmdline: still valid without the new expectation …
    let img = UkiImage::parse(UKI_VALID.to_vec()).unwrap();
    assert_eq!(check_structure(&img, &Expectations::new(&k, &b)), []);
    assert_eq!(inspect(&img, &InspectOptions::default()).problems, []);
    // … and rejected with it.
    let c = KernelCmdline::parse(&format!(
        "root=UUID=00000000-0000-0000-0000-000000000000 ro rhgb quiet ruki.uki={FIXTURE_BUILD}"
    ))
    .unwrap();
    assert_eq!(
        check_structure(&img, &Expectations::new(&k, &b).with_exact_cmdline(&c)),
        [Problem::CmdlineFramingMismatch(CmdlineFramingMismatch {
            expected_len: c.as_str().len() + 3,
            found_len: c.as_str().len(),
            first_difference: Some(0),
        })]
    );
    // inspect never applies the exact check, and keeps reporting the leading space as before.
    let c = e();
    let framed_img = uki_with(&dracut_cmdline_section(&c), None);
    let r = inspect(&framed_img, &InspectOptions::default());
    assert_eq!(r.problems, []);
    assert_eq!(
        r.cmdline.as_deref(),
        Some(format!(" {}", c.as_str()).as_str())
    );
    let wrong = uki_with(&framed(&[b"  ", c.as_str().as_bytes(), b" \0"]), None);
    assert_eq!(inspect(&wrong, &InspectOptions::default()).problems, []);
    // Structural problems still come first and are kept alongside the framing problem.
    let mut bld = PeBuilder::uki(FIXTURE_KVER, FIXTURE_BUILD);
    bld.machine = 0x14c;
    let s = bld.sections.iter_mut().find(|s| s.is(".cmdline")).unwrap();
    s.data = dracut_cmdline_section(&c);
    s.data.insert(0, b' ');
    let img = UkiImage::parse(bld.build()).unwrap();
    let probs = check_structure(&img, &Expectations::new(&k, &b).with_exact_cmdline(&c));
    assert_eq!(probs.len(), 2);
    assert_eq!(probs[0], Problem::NotX86_64 { machine: 0x14c });
    assert!(matches!(probs[1], Problem::CmdlineFramingMismatch(_)));
    assert_eq!(probs[1].code(), "cmdline_framing_mismatch");
    // The message reveals lengths and an offset, not the command line.
    let msg = probs[1].to_string();
    assert!(!msg.contains("UUID"), "{msg}");
}

fn arb_cmdline() -> impl Strategy<Value = KernelCmdline> {
    proptest::collection::vec("[a-z][a-z0-9._-]{0,8}(=[A-Za-z0-9/._,:-]{0,12})?", 1..8).prop_map(
        |tokens| {
            KernelCmdline::from_etc_kernel_cmdline(&tokens.join(" "))
                .unwrap()
                .with_build(&build(), &[])
                .unwrap()
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// t18: the framing of any valid E is accepted; every single-byte insertion, deletion or
    /// substitution anywhere in it is rejected.
    #[test]
    fn single_byte_mutations_are_rejected(
        c in arb_cmdline(),
        pos in any::<prop::sample::Index>(),
        byte in any::<u8>(),
        kind in 0_u8..3,
    ) {
        let good = dracut_cmdline_section(&c);
        prop_assert_eq!(check_dracut_cmdline_section(&good, &c), Ok(()));
        let mut bad = good.clone();
        match kind {
            0 => bad.insert(pos.index(good.len() + 1), byte),
            1 => { bad.remove(pos.index(good.len())); }
            _ => {
                let i = pos.index(good.len());
                if bad[i] == byte { bad[i] = byte.wrapping_add(1); } else { bad[i] = byte; }
            }
        }
        prop_assert_ne!(&bad, &good);
        prop_assert!(check_dracut_cmdline_section(&bad, &c).is_err());
    }

    /// t18: arbitrary section contents are accepted only if they are exactly the framing.
    #[test]
    fn arbitrary_contents_accepted_only_when_exact(
        c in arb_cmdline(),
        s in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let ok = check_dracut_cmdline_section(&s, &c).is_ok();
        prop_assert_eq!(ok, s == dracut_cmdline_section(&c));
    }
}
