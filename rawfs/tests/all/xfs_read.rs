//! Reads the fixtures the Linux kernel filled (tools/make_test_images_xfs.sh)
//! and compares every entry with the manifest the kernel's view produced:
//! type, mode, owner, link count, size, content hash or link target and
//! extended attributes.

use std::path::Path;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

fn fixture_matches(name: &str) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let img = dir.join(format!("xfs-{name}.img"));
    let Some(want) = read_manifest(&dir.join(format!("xfs-{name}.manifest"))) else {
        eprintln!("skipping: fixture xfs-{name} missing (tools/make_test_images_xfs.sh)");
        return;
    };
    let src = FileSource::open(img.to_str().unwrap()).expect("open fixture");
    let opened = XfsFs::open(Box::new(src), 0, false).expect("open");
    assert!(
        opened.warnings().is_empty(),
        "{name}: {:?}",
        opened.warnings()
    );
    let got = manifest_of(&opened);
    same_manifest(&got, &want, name);
    let info = opened.info();
    assert!(
        info.block_count > 0 && info.free_blocks < info.block_count,
        "{name}"
    );
}

#[test]
fn xfs_read_fixture_v5() {
    fixture_matches("v5");
}

#[test]
fn xfs_read_fixture_v4() {
    fixture_matches("v4");
}

#[test]
fn xfs_read_fixture_1k() {
    fixture_matches("1k");
}

#[test]
fn xfs_read_fixture_4kn() {
    fixture_matches("4kn");
}

#[test]
fn xfs_read_fixture_nrext64() {
    fixture_matches("nrext64");
}

#[test]
fn xfs_read_fixture_plain() {
    fixture_matches("plain");
}

/// The V4 fixture is written and stays clean for the checker.
#[test]
fn xfs_v4_fixture_is_writable() {
    let Some(img) = Img::fixture("xfs-v4.img") else {
        return;
    };
    let mut fs = img.open_rw();
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    let mut r: &[u8] = b"hello v4";
    fs.write_from("/new", 8, &mut r).unwrap();
    drop(fs);
    repair_ok(img.path(), "after writing the V4 fixture");
    assert_eq!(img.open_ro().read_file_all("/new", 100).unwrap(), b"hello v4");
}

/// A volume shut down with committed transactions in its log (inode items
/// and all): it opens, reads, and the first write recovers it.
#[test]
fn xfs_dirty_fixture() {
    let Some(img) = Img::fixture("xfs-dirty.img") else {
        return;
    };
    let before = img.bytes();
    let mut fs = img.open_rw();
    assert!(fs.needs_recovery());
    assert!(fs.writable());
    assert!(!fs.warnings().is_empty());
    assert!(fs.list("/after").unwrap().len() == 50);
    assert!(img.bytes() == before, "reading changed the image");
    fs.make_dir("/x").unwrap();
    drop(fs);
    if have_repair() {
        repair_ok(img.path(), "dirty fixture after the first write");
    }
    let fs = img.open_ro();
    assert!(!fs.needs_recovery());
    assert_eq!(fs.list("/after").unwrap().len(), 50);
    // The data of these files was never written (delayed allocation): the
    // kernel recovers them empty too.
    assert_eq!(fs.read_file_all("/after/f7", 10).unwrap(), b"");
    assert!(fs.lookup("/x").is_ok());
}

/// Group or project quota accounting is not kept by the writer: reads
/// only. (The volume is the kernel's user-quota image with the flag for
/// group accounting turned on.)
#[test]
fn xfs_group_quota_accounting_is_read_only() {
    let Some(img) = Img::fixture("xfs-quota.img") else {
        return;
    };
    let (ok, text) = run(
        "xfs_db",
        &["-x", "-c", "sb 0", "-c", "write qflags 0x47", img.path().to_str().unwrap()],
    );
    assert!(ok, "xfs_db: {text}");
    let before = img.bytes();
    let mut fs = img.open_rw();
    assert!(!fs.writable());
    assert!(
        fs.write_refusal().unwrap().contains("quota"),
        "{:?}",
        fs.write_refusal()
    );
    assert_eq!(fs.read_file_all("/q", 100).unwrap(), b"q\n");
    assert!(fs.make_dir("/x").is_err());
    drop(fs);
    assert!(img.bytes() == before);
}
