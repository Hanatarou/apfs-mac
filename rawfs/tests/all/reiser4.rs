//! Reiser4: volumes written by the Linux kernel driver
//! (tools/make_reiser4_linux.sh) and a fresh one made by mkfs.reiser4.

use crate::smallfs_util::{
    assert_read_only, blank, check_fixture, fixture, open_kind, probe, run, tool_missing,
};

#[test]
fn the_kernel_volume_reads_back_and_is_found_by_the_probe() {
    let Some(img) = fixture("reiser4-a.img", "reiser4-a") else { return };
    assert_eq!(probe(&img.0).as_deref(), Some("reiser4"));
    let mut fs = open_kind("reiser4", &img.0);
    let info = fs.info();
    assert_eq!(info.kind, "reiser4");
    assert_eq!(info.label, "Reiser4a");
    let n = check_fixture(fs.as_ref(), "reiser4-a", "kernel volume a");
    assert!(n > 300, "{n} files");
    assert_eq!(fs.lookup("/Docs/hard.txt").unwrap().inode, fs.lookup("/Docs/readme.txt").unwrap().inode);
    assert_read_only(fs.as_mut());
}

#[test]
fn the_kernel_volume_with_node41_reads_back() {
    let Some(img) = fixture("reiser4-b.img", "reiser4-b") else { return };
    let fs = open_kind("reiser4", &img.0);
    assert!(fs.info().features.iter().any(|f| f == "node41"), "{:?}", fs.info().features);
    let n = check_fixture(fs.as_ref(), "reiser4-b", "kernel volume b");
    assert!(n > 300, "{n} files");
}

#[test]
fn a_fresh_mkfs_reiser4_volume_opens_empty() {
    let img = blank("reiser4-fresh", 128);
    match run("mkfs.reiser4", &["-yf", "-L", "Fresh", img.0.to_str().unwrap()]) {
        Some((true, _)) => {}
        Some((false, t)) => panic!("mkfs.reiser4: {t}"),
        None => return tool_missing("mkfs.reiser4"),
    }
    assert_eq!(probe(&img.0).as_deref(), Some("reiser4"));
    let mut fs = open_kind("reiser4", &img.0);
    assert_eq!(fs.info().label, "Fresh");
    assert!(fs.list("/").unwrap().is_empty());
    assert!(fs.lookup("/nothing").is_err());
    assert_read_only(fs.as_mut());
}

#[test]
fn a_blank_image_is_not_reiser4() {
    let img = blank("reiser4-blank", 1);
    assert_ne!(probe(&img.0).as_deref(), Some("reiser4"));
    let src = rawfscore::disk::FileSource::open(img.0.to_str().unwrap()).unwrap();
    let r = rawfscore::fs_engine::open("reiser4", Box::new(src), 0, false).unwrap();
    assert!(r.is_err());
}
