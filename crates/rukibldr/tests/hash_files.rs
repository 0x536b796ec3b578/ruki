//! File hashing against real files (fixture files cannot be written from `src/`).

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;

use rukibldr::Sha256Digest;
use rukibldr::hash::HashError;

#[test]
fn file_and_reader_agree_with_bytes() {
    let data: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(&data).unwrap();
    let want = Sha256Digest::of_bytes(&data);
    assert_eq!(Sha256Digest::of_file(f.path()).unwrap(), want);
    assert_eq!(Sha256Digest::of_reader(&mut data.as_slice()).unwrap(), want);
}

#[test]
fn unreadable_file_is_open_error_when_permissions_apply() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(b"secret").unwrap();
    std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root bypasses permission bits; the test is only meaningful for an unprivileged user.
    if File::open(f.path()).is_ok() {
        eprintln!("skipped: running with privileges that bypass file permissions");
        return;
    }
    let err = Sha256Digest::of_file(f.path()).unwrap_err();
    assert!(
        matches!(err, HashError::Open { ref source, .. } if source.kind() == io::ErrorKind::PermissionDenied),
        "{err}"
    );
}
