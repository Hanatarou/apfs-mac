//! Allocation: groups mkfs never initialized, fragmented free space and
//! content streamed from a reader.

use std::io::Read;

use rawfscore::fs_core::FileSystem;

use crate::ext4_safety::{Image, have_tools, pattern};

#[test]
fn uses_groups_left_uninitialized() {
    if !have_tools() {
        return;
    }
    let img = Image::new("uninit", 1024, &[]);
    let len = 700u64 << 20;
    {
        let mut fs = img.open();
        fs.write_from("/huge", len, &mut std::io::repeat(0xA7).take(len))
            .expect("most of the volume");
    }
    img.assert_clean("a file across uninitialized groups");
    let fs = img.open();
    let mut tail = [0u8; 4096];
    assert_eq!(
        fs.read_file("/huge", len - 4096, &mut tail).expect("read"),
        4096
    );
    assert!(tail.iter().all(|&b| b == 0xA7));
}

#[test]
fn uses_inode_groups_left_uninitialized() {
    if !have_tools() {
        return;
    }
    // 1 KiB blocks: eight groups, a few hundred inodes each.
    let img = Image::new("inodes", 64, &["-b", "1024", "-N", "4096"]);
    {
        let mut fs = img.open();
        for i in 0..1500 {
            fs.write_file(&format!("/f{i:05}"), b"x").expect("create");
        }
    }
    img.assert_clean("files beyond the first inode group");
}

#[test]
fn very_fragmented_file_gets_a_deeper_tree() {
    if !have_tools() {
        return;
    }
    for mkfs in [
        &["-b", "1024"][..],
        &["-b", "1024", "-O", "^metadata_csum,^64bit"][..],
    ] {
        let img = Image::new("frag", 16, mkfs);
        // Fill the volume with one-block files, then free every other one.
        let mut count = 0;
        {
            let mut fs = img.open();
            while fs
                .write_file(&format!("/s{count:05}"), &pattern(1024, 9))
                .is_ok()
            {
                count += 1;
            }
            for i in (0..count).step_by(2) {
                fs.delete(&format!("/s{i:05}"), false).expect("delete");
            }
        }
        img.assert_clean("holes");
        let big = pattern(1500 * 1024, 4);
        {
            let mut fs = img.open();
            fs.write_file("/fragmented", &big).expect("fragmented");
        }
        img.assert_clean("a file in many pieces");
        assert!(img.debugfs("dump_extents /fragmented").contains("2/ 2"));
        assert_eq!(
            img.open()
                .read_file_all("/fragmented", 1 << 24)
                .expect("read"),
            big
        );
        {
            let mut fs = img.open();
            fs.write_file("/fragmented", b"short").expect("overwrite");
        }
        img.assert_clean("the tree was released");
        img.open().delete("/fragmented", false).expect("delete");
        img.assert_clean("delete");
    }
}

#[test]
fn a_failing_source_leaves_the_volume_alone() {
    if !have_tools() {
        return;
    }
    let img = Image::new("shortsrc", 64, &[]);
    {
        let mut fs = img.open();
        fs.write_file("/a", b"before").expect("create");
        // The source ends before the announced size.
        assert!(
            fs.write_from("/a", 1 << 20, &mut std::io::repeat(1).take(1000))
                .is_err()
        );
        assert!(
            fs.write_from("/b", 1 << 20, &mut std::io::repeat(1).take(1000))
                .is_err()
        );
    }
    img.assert_clean("a source that failed");
    let fs = img.open();
    assert_eq!(fs.read_file_all("/a", 100).expect("read"), b"before");
    assert!(fs.lookup("/b").is_err());
}
