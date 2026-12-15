//! Writes the format allows but the engine once refused, with `e2fsck -fn`
//! as the judge: a `bigalloc` volume without `extents` (the writer turns the
//! feature on, as `tune2fs -O extents` would, because the kernel cannot
//! mount such a volume read-write and e2fsck flags every block-mapped inode
//! on it), attribute values that need `ea_inode` on a volume that lacks it,
//! and byte ranges written into the middle of a file.
//!
//! Skipped when e2fsprogs is not installed.

use std::process::Command;

use rawfscore::fs_core::FileSystem;

use crate::ext4_safety::{Image, have_tools, pattern};

fn features(img: &Image) -> String {
    let o = Command::new("dumpe2fs")
        .arg("-h")
        .arg(img.path())
        .output()
        .expect("dumpe2fs");
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .find(|l| l.starts_with("Filesystem features:"))
        .unwrap_or("")
        .to_string()
}

/// `dumpe2fs` spells the feature `extent` (`debugfs` and `mke2fs` accept `extents`).
fn has(img: &Image, feature: &str) -> bool {
    features(img).split_whitespace().any(|f| f == feature)
}

/// A volume with clusters whose `extents` feature is off, as a tool that
/// cannot make one would leave it (the inodes of mkfs keep their extent maps).
fn clusters_without_extents(name: &str, features: &str, mkfs: &[&str]) -> Image {
    let features = format!("bigalloc,^64bit{features}");
    let mut args = vec!["-O", features.as_str()];
    args.extend_from_slice(mkfs);
    let img = Image::new(name, 256, &args);
    img.debugfs("feature ^extents");
    assert!(!has(&img, "extent"), "{name}: extents is off");
    img
}

#[test]
fn bigalloc_without_extents_is_written() {
    if !have_tools() {
        return;
    }
    for (name, features, mkfs) in [
        ("cl-16k", "", &["-C", "16384"][..]),
        ("cl-64k-nocsum", ",^metadata_csum", &["-C", "65536"][..]),
        ("cl-1k", "", &["-b", "1024", "-C", "8192"][..]),
    ] {
        let img = clusters_without_extents(name, features, mkfs);
        let (free_blocks, free_inodes) = {
            let fs = img.open();
            assert!(fs.writable(), "{name}: opens for writing");
            assert!(fs.write_blockers().is_empty(), "{name}: nothing blocks writing");
            (fs.info().free_blocks, fs.info().free_inodes)
        };
        {
            let mut fs = img.open();
            fs.make_dir("/many").expect("mkdir");
            for i in 0..300 {
                fs.write_file(
                    &format!("/many/a-rather-long-file-name-{i:05}"),
                    &pattern(i % 9000 + 1, i as u8),
                )
                .expect("write");
            }
            fs.write_file("/exact", &pattern(16384, 1)).expect("one cluster");
            fs.write_file("/huge", &pattern(20 << 20, 3)).expect("huge");
            fs.symlink("/short", "/exact").expect("short link");
            fs.symlink("/long", &"q".repeat(300)).expect("long link");
            fs.set_attribute("/exact", "user.a", Some(&pattern(300, 4)))
                .expect("attribute");
        }
        assert!(has(&img, "extent"), "{name}: the feature is on once something is written");
        img.assert_clean(&format!("{name}: written"));
        {
            let mut fs = img.open();
            assert_eq!(fs.read_file_all("/huge", 64 << 20).unwrap(), pattern(20 << 20, 3));
            assert_eq!(fs.list("/many").unwrap().len(), 300);
            fs.write_file("/huge", &pattern(100_000, 9)).expect("shrink");
            for i in 0..150 {
                fs.delete(&format!("/many/a-rather-long-file-name-{i:05}"), false)
                    .expect("delete");
            }
        }
        img.assert_clean(&format!("{name}: shrunk and deleted"));
        img.open().delete("/many", true).expect("recursive");
        {
            let mut fs = img.open();
            for p in ["/exact", "/huge", "/short", "/long"] {
                fs.delete(p, false).expect("delete");
            }
        }
        img.assert_clean(&format!("{name}: emptied"));
        let fs = img.open();
        assert_eq!(fs.info().free_blocks, free_blocks, "{name}: blocks given back");
        assert_eq!(fs.info().free_inodes, free_inodes, "{name}: inodes given back");
    }
}

/// Files and folders that a tool made with block maps are still read,
/// replaced, grown (a folder gets an extent tree) and removed, and once none
/// is left e2fsck has nothing to say.
#[test]
fn block_mapped_content_on_clusters_is_taken_over() {
    if !have_tools() {
        return;
    }
    let img = clusters_without_extents("cl-mapped", "", &["-C", "16384"]);
    let big = pattern(300_000, 7);
    let host = img.path().with_extension("src");
    std::fs::write(&host, &big).unwrap();
    img.debugfs(&format!("write {} /m", host.display()));
    img.debugfs("mkdir /md");
    std::fs::write(&host, b"inside").unwrap();
    img.debugfs(&format!("write {} /md/s", host.display()));
    let _ = std::fs::remove_file(&host);

    let mut fs = img.open();
    assert_eq!(fs.read_file_all("/m", 1 << 20).unwrap(), big);
    assert_eq!(fs.read_file_all("/md/s", 100).unwrap(), b"inside");
    // the mapped folder grows past one block
    for i in 0..300 {
        fs.write_file(&format!("/md/a-rather-long-file-name-{i:05}"), b"x")
            .expect("grow");
    }
    assert_eq!(fs.list("/md").unwrap().len(), 301);
    fs.write_file("/m", &pattern(70_000, 2)).expect("replace");
    fs.delete("/md/s", false).expect("delete a mapped file");
    fs.rename("/md/a-rather-long-file-name-00001", "/moved").expect("rename");
    drop(fs);
    img.assert_clean("block-mapped content taken over");
    let fs = img.open();
    assert_eq!(fs.read_file_all("/m", 1 << 20).unwrap(), pattern(70_000, 2));
    assert_eq!(fs.read_file_all("/moved", 10).unwrap(), b"x");
}

fn set(fs: &mut rawfscore::fs_ext4::Ext4Fs, path: &str, name: &str, v: &[u8]) {
    fs.set_attribute(path, name, Some(v))
        .unwrap_or_else(|e| panic!("{path} {name} ({} bytes): {e}", v.len()));
}

#[test]
fn ea_inode_is_turned_on_when_a_value_needs_it() {
    if !have_tools() {
        return;
    }
    for (name, mkfs) in [
        ("eaon-csum", &["-I", "256"][..]),
        ("eaon-nocsum", &["-O", "^metadata_csum", "-I", "256"][..]),
        ("eaon-1k", &["-I", "256", "-b", "1024"][..]),
        // no extents: the value inode is block-mapped
        (
            "eaon-mapped",
            &["-O", "^extents,^64bit,^flex_bg,^huge_file,^metadata_csum", "-I", "256"][..],
        ),
        ("eaon-quota", &["-O", "quota", "-I", "256", "-E", "quotatype=usrquota:grpquota"][..]),
    ] {
        let img = Image::new(name, 64, mkfs);
        assert!(!has(&img, "ea_inode"), "{name}: mkfs left it off");
        let (free_blocks, free_inodes) = {
            let fs = img.open();
            (fs.info().free_blocks, fs.info().free_inodes)
        };
        let mut fs = img.open();
        fs.write_file("/w", b"data").expect("write");
        // a small value does not turn it on
        set(&mut fs, "/w", "user.tiny", b"x");
        drop(fs);
        assert!(!has(&img, "ea_inode"), "{name}: not needed yet");

        let mut fs = img.open();
        let (v1, v2) = (pattern(60_000, 5), pattern(9_000, 6));
        set(&mut fs, "/w", "user.one", &v1);
        set(&mut fs, "/w", "user.two", &v2);
        // the limit of the kernel: 64 KiB, and not one byte more
        set(&mut fs, "/w", "user.limit", &pattern(65_536, 3));
        assert!(
            fs.set_attribute("/w", "user.over", Some(&pattern(65_537, 3))).is_err(),
            "{name}: past XATTR_SIZE_MAX"
        );
        drop(fs);
        assert!(has(&img, "ea_inode"), "{name}: the feature is on");
        img.assert_clean(&format!("{name}: large values written"));

        let mut fs = img.open();
        let got = fs.attributes("/w").unwrap();
        let value = |n: &str| got.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        assert_eq!(value("user.one"), Some(v1.clone()), "{name}");
        assert_eq!(value("user.two"), Some(v2.clone()), "{name}");
        assert_eq!(value("user.limit"), Some(pattern(65_536, 3)), "{name}");
        assert_eq!(value("user.tiny"), Some(b"x".to_vec()), "{name}");
        assert!(value("user.over").is_none());
        // many middle-sized values: more than a block, so some go to inodes
        fs.write_file("/many", b"d").expect("write");
        for i in 0..14 {
            set(&mut fs, "/many", &format!("user.k{i:02}"), &pattern(400, i as u8));
        }
        drop(fs);
        img.assert_clean(&format!("{name}: spilled values"));
        let mut fs = img.open();
        let got = fs.attributes("/many").unwrap();
        for i in 0..14 {
            let v = got.iter().find(|(k, _)| *k == format!("user.k{i:02}")).map(|(_, v)| v.clone());
            assert_eq!(v, Some(pattern(400, i as u8)), "{name}: value {i}");
        }
        // change, shrink, remove, delete: the books balance
        set(&mut fs, "/w", "user.one", &pattern(33_333, 9));
        set(&mut fs, "/w", "user.two", b"small now");
        fs.set_attribute("/w", "user.limit", None).expect("remove");
        fs.set_attribute("/many", "user.k03", None).expect("remove one");
        drop(fs);
        img.assert_clean(&format!("{name}: changed"));
        let mut fs = img.open();
        fs.delete("/w", false).expect("delete");
        fs.delete("/many", false).expect("delete");
        drop(fs);
        img.assert_clean(&format!("{name}: deleted"));
        let fs = img.open();
        assert_eq!(fs.info().free_blocks, free_blocks, "{name}: blocks given back");
        assert_eq!(fs.info().free_inodes, free_inodes, "{name}: inodes given back");
    }
}

/// Bytes written into the middle of a file, past its end, and over a block
/// edge, on volumes with 1 KiB and 4 KiB blocks and with clusters.
#[test]
fn byte_ranges_are_written_in_place_of_the_old_content() {
    if !have_tools() {
        return;
    }
    for (name, mkfs) in [
        ("rng-4k", &["-I", "256"][..]),
        ("rng-1k", &["-b", "1024"][..]),
        ("rng-cl", &["-O", "bigalloc,^64bit", "-C", "16384"][..]),
        ("rng-mapped", &["-O", "^extents,^64bit,^flex_bg,^huge_file"][..]),
    ] {
        let img = Image::new(name, 128, mkfs);
        let mut fs = img.open();
        let mut model = pattern(10_000, 1);
        fs.write_file("/f", &model).expect("write");
        for (i, (off, len)) in [(5usize, 7usize), (4090, 20), (1000, 9000), (0, 1), (12_345, 3000), (70_000, 17), (8191, 2)]
            .into_iter()
            .enumerate()
        {
            let patch = pattern(len, 50 + i as u8);
            fs.write_range("/f", off as u64, &patch).expect("range");
            if model.len() < off + len {
                model.resize(off + len, 0);
            }
            model[off..off + len].copy_from_slice(&patch);
            assert_eq!(fs.read_file_all("/f", 1 << 20).unwrap(), model, "{name}: range {i}");
        }
        // a range that is not in a file, or in a folder, is refused
        assert!(fs.write_range("/nothing", 0, b"x").is_err());
        fs.make_dir("/d").unwrap();
        assert!(fs.write_range("/d", 0, b"x").is_err());
        drop(fs);
        img.assert_clean(&format!("{name}: ranges"));
        let fs = img.open();
        assert_eq!(fs.read_file_all("/f", 1 << 20).unwrap(), model, "{name}: after reopening");
    }
}
