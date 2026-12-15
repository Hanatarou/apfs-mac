//! ReiserFS 3.5 and 3.6: volumes written by the Linux kernel driver
//! (tools/make_reiserfs_linux.sh) and a fresh one made by mkreiserfs.

use crate::smallfs_util::{
    assert_read_only, blank, check_fixture, fixture, open_kind, probe, run, tool_missing,
};

#[test]
fn the_kernel_volume_3_6_reads_back_and_is_found_by_the_probe() {
    let Some(img) = fixture("reiserfs-a.img", "reiserfs-a") else { return };
    assert_eq!(probe(&img.0).as_deref(), Some("reiserfs"));
    let mut fs = open_kind("reiserfs", &img.0);
    let info = fs.info();
    assert_eq!(info.kind, "reiserfs");
    assert_eq!(info.label, "Reisera");
    assert!(info.features.iter().any(|f| f == "format 3.6"), "{:?}", info.features);
    let n = check_fixture(fs.as_ref(), "reiserfs-a", "kernel volume a");
    assert!(n > 300, "{n} files");
    // the hard link is the same object, the attribute store is not listed
    assert_eq!(fs.lookup("/Docs/hard.txt").unwrap().inode, fs.lookup("/Docs/readme.txt").unwrap().inode);
    let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    assert!(!names.iter().any(|n| n == ".reiserfs_priv"), "{names:?}");
    // a file over 4 GiB reads at its end
    let e = fs.lookup("/sparse.bin").unwrap();
    assert_eq!(e.size, 5u64 << 30);
    let mut tail = [0u8; 3];
    assert_eq!(fs.read_file("/sparse.bin", e.size - 3, &mut tail).unwrap(), 3);
    assert_eq!(&tail, b"end");
    // extended attributes
    let attrs = rawfscore::fs_engine::Engine::attributes(fs.as_ref(), "/Docs/readme.txt").unwrap();
    assert!(attrs.iter().any(|(k, v)| k == "user.comment" && v == b"hello"), "{attrs:?}");
    assert!(attrs.iter().any(|(k, _)| k == "system.posix_acl_access"), "{attrs:?}");
    assert_read_only(fs.as_mut());
}

#[test]
fn the_kernel_volume_3_5_reads_back() {
    let Some(img) = fixture("reiserfs-b.img", "reiserfs-b") else { return };
    let fs = open_kind("reiserfs", &img.0);
    assert!(fs.info().features.iter().any(|f| f == "format 3.5"), "{:?}", fs.info().features);
    let n = check_fixture(fs.as_ref(), "reiserfs-b", "kernel volume b");
    assert!(n > 300, "{n} files");
}

#[test]
fn a_fresh_mkreiserfs_volume_opens_empty() {
    let img = blank("reiserfs-fresh", 64);
    match run("mkreiserfs", &["-f", "-q", "-l", "Fresh", img.0.to_str().unwrap()]) {
        Some((true, _)) => {}
        Some((false, t)) => panic!("mkreiserfs: {t}"),
        None => return tool_missing("mkreiserfs"),
    }
    assert_eq!(probe(&img.0).as_deref(), Some("reiserfs"));
    let mut fs = open_kind("reiserfs", &img.0);
    assert_eq!(fs.info().label, "Fresh");
    assert!(fs.list("/").unwrap().is_empty());
    assert!(fs.lookup("/nothing").is_err());
    assert_read_only(fs.as_mut());
}

#[test]
fn a_blank_image_is_not_reiserfs() {
    let img = blank("reiserfs-blank", 1);
    assert_ne!(probe(&img.0).as_deref(), Some("reiserfs"));
    let src = rawfscore::disk::FileSource::open(img.0.to_str().unwrap()).unwrap();
    let r = rawfscore::fs_engine::open("reiserfs", Box::new(src), 0, false).unwrap();
    assert!(r.is_err());
}
