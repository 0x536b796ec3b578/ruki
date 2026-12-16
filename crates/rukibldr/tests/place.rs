// ESP placement in a temporary directory, or, with `RUKI_PLACE_TEST_DIR` set, inside that
// directory (for example a loop-mounted vfat image) to run the same assertions on real FAT.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};

use std::path::{Path, PathBuf};

use rukibldr::Sha256Digest;
use rukibldr::place::*;

struct Esp {
    dir: tempfile::TempDir,
    device: (u32, u32),
}

fn esp() -> Esp {
    let dir = match std::env::var_os("RUKI_PLACE_TEST_DIR") {
        Some(base) => tempfile::tempdir_in(base).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    fs::create_dir(dir.path().join("EFI")).unwrap();
    let dev = fs::metadata(dir.path()).unwrap().dev();
    let device = (rustix::fs::major(dev), rustix::fs::minor(dev));
    Esp { dir, device }
}

/// A source artifact outside the ESP (always on the default temp filesystem).
fn source(bytes: &[u8]) -> (tempfile::TempDir, PathBuf, Sha256Digest) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("signed.efi");
    fs::write(&p, bytes).unwrap();
    (d, p, Sha256Digest::of_bytes(bytes))
}

fn req<'a>(e: &'a Esp, src: &'a Path, sha: Sha256Digest) -> PlaceRequest<'a> {
    PlaceRequest {
        esp_mount: e.dir.path(),
        esp_device: e.device,
        source: src,
        final_name: "tok-7.3.6-300.fc45.x86_64-0123.efi",
        tmp_name: ".tmp-0123",
        expected_sha256: sha,
        reserve_bytes: 0,
    }
}

fn ruki_dir(e: &Esp) -> PathBuf {
    e.dir.path().join("EFI/ruki")
}

fn data() -> Vec<u8> {
    // Larger than two 1 MiB copy blocks, so partial copies are real.
    (0..(2 * 1024 * 1024 + 1234))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect()
}

#[test]
fn places_creates_the_directory_and_re_verifies() {
    let e = esp();
    let bytes = data();
    let (_s, src, sha) = source(&bytes);
    let r = req(&e, &src, sha);
    let pre = preflight(&r).unwrap();
    assert!(!pre.ruki_dir_exists);
    assert_eq!(pre.size, bytes.len() as u64);
    let placed = place(&r).unwrap();
    assert_eq!(placed.sha256, sha);
    assert_eq!(placed.size, bytes.len() as u64);
    assert_eq!(fs::read(&placed.path).unwrap(), bytes);
    assert!(
        !ruki_dir(&e).join(".tmp-0123").exists(),
        "temporary file left behind"
    );
    assert_eq!(
        observe(e.dir.path(), e.device, r.final_name),
        EspFile::Present {
            sha256: sha,
            size: bytes.len() as u64
        }
    );
}

#[test]
fn an_existing_file_is_never_replaced() {
    let e = esp();
    let (_s, src, sha) = source(&data());
    fs::create_dir(ruki_dir(&e)).unwrap();
    let target = ruki_dir(&e).join("tok-7.3.6-300.fc45.x86_64-0123.efi");
    fs::write(&target, b"someone else's file").unwrap();
    let err = place(&req(&e, &src, sha)).unwrap_err();
    assert_eq!(err.code(), "destination_exists");
    assert!(err.is_refusal());
    assert_eq!(fs::read(&target).unwrap(), b"someone else's file");
    assert!(!ruki_dir(&e).join(".tmp-0123").exists());
}

#[test]
fn a_leftover_temporary_file_is_refused_and_kept() {
    let e = esp();
    let (_s, src, sha) = source(&data());
    fs::create_dir(ruki_dir(&e)).unwrap();
    fs::write(ruki_dir(&e).join(".tmp-0123"), b"partial").unwrap();
    assert_eq!(place(&req(&e, &src, sha)).unwrap_err().code(), "tmp_exists");
    assert_eq!(
        fs::read(ruki_dir(&e).join(".tmp-0123")).unwrap(),
        b"partial"
    );
}

#[test]
fn identity_and_layout_are_checked_before_anything_is_written() {
    let e = esp();
    let (_s, src, sha) = source(&data());
    let mut r = req(&e, &src, sha);
    r.esp_device = (e.device.0, e.device.1.wrapping_add(1));
    assert_eq!(place(&r).unwrap_err().code(), "esp_device_mismatch");
    assert!(!ruki_dir(&e).exists());

    let e2 = esp();
    fs::remove_dir(e2.dir.path().join("EFI")).unwrap();
    assert_eq!(
        place(&req(&e2, &src, sha)).unwrap_err().code(),
        "esp_layout_invalid"
    );

    // A symbolic link in place of \EFI\ruki is refused, never followed.
    let e3 = esp();
    let elsewhere = tempfile::tempdir().unwrap();
    if symlink(elsewhere.path(), ruki_dir(&e3)).is_ok() {
        assert_eq!(
            place(&req(&e3, &src, sha)).unwrap_err().code(),
            "esp_layout_invalid"
        );
        assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }
}

#[test]
fn invalid_sources_and_names_are_refused() {
    let e = esp();
    let (_s, src, sha) = source(&data());
    let empty = tempfile::tempdir().unwrap();
    let p = empty.path().join("empty.efi");
    fs::write(&p, b"").unwrap();
    assert_eq!(
        place(&req(&e, &p, sha)).unwrap_err().code(),
        "source_invalid"
    );
    assert_eq!(
        place(&req(&e, empty.path(), sha)).unwrap_err().code(),
        "source_invalid"
    );
    let link = empty.path().join("link.efi");
    symlink(&src, &link).unwrap();
    assert_eq!(
        place(&req(&e, &link, sha)).unwrap_err().code(),
        "source_invalid"
    );
    for bad in ["", ".", "..", "a/b", "a b", "a\\b"] {
        let mut r = req(&e, &src, sha);
        r.final_name = bad;
        assert_eq!(place(&r).unwrap_err().code(), "invalid_name", "{bad:?}");
    }
    let mut r = req(&e, &src, sha);
    r.tmp_name = r.final_name;
    assert_eq!(place(&r).unwrap_err().code(), "invalid_name");
}

#[test]
fn a_source_that_is_not_the_verified_artifact_leaves_nothing() {
    let e = esp();
    let (_s, src, _) = source(&data());
    let err = place(&req(&e, &src, Sha256Digest::of_bytes(b"other"))).unwrap_err();
    assert_eq!(err.code(), "source_changed");
    assert!(!ruki_dir(&e).join(".tmp-0123").exists());
    assert!(
        !ruki_dir(&e)
            .join("tok-7.3.6-300.fc45.x86_64-0123.efi")
            .exists()
    );
}

#[test]
fn insufficient_space_is_refused_before_writing() {
    let e = esp();
    let (_s, src, sha) = source(&data());
    let mut r = req(&e, &src, sha);
    r.reserve_bytes = u64::MAX / 2;
    let err = place(&r).unwrap_err();
    assert_eq!(err.code(), "insufficient_space");
    assert!(!ruki_dir(&e).exists());
}

#[test]
fn interruptions_leave_recoverable_state() {
    let bytes = data();
    let (_s, src, sha) = source(&bytes);
    for (step, tmp_left, final_left) in [
        (PlaceStep::TmpPartial, true, false),
        (PlaceStep::TmpWritten, true, false),
        (PlaceStep::Renamed, false, true),
    ] {
        let e = esp();
        let r = req(&e, &src, sha);
        assert_eq!(
            place_until(&r, Some(step)).unwrap_err().code(),
            "interrupted"
        );
        assert_eq!(
            ruki_dir(&e).join(".tmp-0123").exists(),
            tmp_left,
            "{step:?}"
        );
        assert_eq!(
            ruki_dir(&e).join(r.final_name).exists(),
            final_left,
            "{step:?}"
        );
        // Recovery as the journal rules prescribe: remove the recorded tmp; adopt a final file
        // only if its hash is the expected one.
        assert_eq!(
            discard_tmp(e.dir.path(), e.device, r.tmp_name).unwrap(),
            tmp_left
        );
        assert!(!ruki_dir(&e).join(".tmp-0123").exists());
        match observe(e.dir.path(), e.device, r.final_name) {
            EspFile::Present { sha256, .. } => assert!(final_left && sha256 == sha),
            EspFile::Absent => {
                assert!(!final_left);
                // A clean retry succeeds.
                place(&r).unwrap();
            }
            other => panic!("{step:?}: {other:?}"),
        }
    }
}

#[test]
fn discard_tmp_never_removes_anything_but_a_regular_file_of_that_name() {
    let e = esp();
    fs::create_dir(ruki_dir(&e)).unwrap();
    fs::create_dir(ruki_dir(&e).join(".tmp-dir")).unwrap();
    assert_eq!(
        discard_tmp(e.dir.path(), e.device, ".tmp-dir")
            .unwrap_err()
            .code(),
        "esp_layout_invalid"
    );
    assert!(ruki_dir(&e).join(".tmp-dir").is_dir());
    assert!(!discard_tmp(e.dir.path(), e.device, ".tmp-absent").unwrap());
    assert_eq!(
        discard_tmp(e.dir.path(), e.device, "../x")
            .unwrap_err()
            .code(),
        "invalid_name"
    );
}

#[test]
fn remove_owned_removes_only_the_file_with_the_recorded_hash() {
    let e = esp();
    let bytes = data();
    let (_s, src, sha) = source(&bytes);
    let r = req(&e, &src, sha);
    // No \EFI\ruki yet: nothing to remove.
    assert!(!remove_owned(e.dir.path(), e.device, r.final_name, &sha).unwrap());
    place(&r).unwrap();
    fs::write(ruki_dir(&e).join("other.efi"), b"keep").unwrap();
    // Another hash: refused, file kept.
    let wrong = Sha256Digest::of_bytes(b"something else");
    let err = remove_owned(e.dir.path(), e.device, r.final_name, &wrong).unwrap_err();
    assert_eq!(err.code(), "file_not_owned");
    assert!(ruki_dir(&e).join(r.final_name).exists());
    // The recorded hash: removed, and only that file.
    assert!(remove_owned(e.dir.path(), e.device, r.final_name, &sha).unwrap());
    assert!(!ruki_dir(&e).join(r.final_name).exists());
    assert_eq!(fs::read(ruki_dir(&e).join("other.efi")).unwrap(), b"keep");
    // Repeating is harmless.
    assert!(!remove_owned(e.dir.path(), e.device, r.final_name, &sha).unwrap());
    // A symbolic link or a directory is never removed.
    symlink("other.efi", ruki_dir(&e).join("link.efi")).unwrap();
    assert!(remove_owned(e.dir.path(), e.device, "link.efi", &sha).is_err());
    assert!(fs::symlink_metadata(ruki_dir(&e).join("link.efi")).is_ok());
    fs::create_dir(ruki_dir(&e).join("d.efi")).unwrap();
    assert!(remove_owned(e.dir.path(), e.device, "d.efi", &sha).is_err());
    assert!(ruki_dir(&e).join("d.efi").is_dir());
    // Invalid names and a wrong device are refused.
    assert!(remove_owned(e.dir.path(), e.device, "../x", &sha).is_err());
    assert!(remove_owned(e.dir.path(), (0, 0), "other.efi", &sha).is_err());
}
