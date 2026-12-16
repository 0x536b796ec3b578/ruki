//! `kernel::discover` against fixture module trees.

use std::fs;
use std::io;

use rukibldr::KernelRelease;
use rukibldr::kernel::{DiscoveredKernel, ImageState, discover};

#[test]
fn lists_releases_with_their_image_state_and_ignores_the_rest() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    fs::create_dir_all(root.join("7.3.6-300.fc45.x86_64")).unwrap();
    fs::write(root.join("7.3.6-300.fc45.x86_64/vmlinuz"), b"k").unwrap();
    fs::create_dir_all(root.join("7.2.0-100.fc45.x86_64")).unwrap();
    fs::create_dir_all(root.join("7.1.0-1.fc45.x86_64/vmlinuz")).unwrap();
    fs::write(root.join("stray-file"), b"").unwrap();
    fs::create_dir_all(root.join("bad name")).unwrap();
    let found = discover(root).unwrap();
    let release = |s: &str| s.parse::<KernelRelease>().unwrap();
    assert_eq!(found.len(), 5);
    assert!(found.contains(&DiscoveredKernel::Release {
        release: release("7.3.6-300.fc45.x86_64"),
        image: root.join("7.3.6-300.fc45.x86_64/vmlinuz"),
        image_state: ImageState::Present,
    }));
    assert!(found.iter().any(|k| matches!(k, DiscoveredKernel::Release { release: r, image_state: ImageState::Missing, .. } if r.as_str() == "7.2.0-100.fc45.x86_64")));
    assert!(found.iter().any(|k| matches!(
        k,
        DiscoveredKernel::Release {
            image_state: ImageState::NotRegular,
            ..
        }
    )));
    assert!(
        found
            .iter()
            .any(|k| matches!(k, DiscoveredKernel::Ignored { name, .. } if name == "bad name"))
    );
    assert!(found.iter().any(|k| matches!(k, DiscoveredKernel::Ignored { name, reason: "not a directory" } if name == "stray-file")));
}

#[test]
fn a_missing_root_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(
        discover(&d.path().join("absent")).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}
