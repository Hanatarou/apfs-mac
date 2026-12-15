//! Writes on fresh volumes, judged by `fsck.hfsplus` and read back.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::hfsplus_util::{Image, fsck, pattern};

fn put(fs: &mut dyn Engine, path: &str, data: &[u8]) {
    fs.write_from(path, data.len() as u64, &mut &data[..])
        .unwrap_or_else(|e| panic!("write {path}: {e}"));
}

#[test]
fn hfsplus_basic_roundtrip() {
    let Some(img) = Image::new("rt", 64, &["-J", "-v", "RT"]) else {
        return;
    };
    let small = pattern(5000, 1);
    {
        let mut fs = img.open(true);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
        put(&mut fs, "/a.txt", b"hello");
        fs.make_dir("/d").unwrap();
        put(&mut fs, "/d/small", &small);
        put(&mut fs, "/d/empty", b"");
    }
    fsck(img.path(), "after basic writes");
    let fs = img.open(false);
    assert_eq!(fs.read_file_all("/a.txt", 1 << 20).unwrap(), b"hello");
    assert_eq!(fs.read_file_all("/d/small", 1 << 20).unwrap(), small);
    assert_eq!(fs.read_file_all("/d/empty", 1 << 20).unwrap(), b"");
    let names: Vec<String> = fs.list("/d").unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, ["empty", "small"]);
}

/// Every kind of change on one volume, with fsck after each round.
fn everything(img: &Image, what: &str) {
    let big = pattern(3 << 20, 7);
    let mid = pattern(70_000, 8);
    {
        let mut fs = img.open(true);
        assert!(fs.writable(), "{what}: {:?}", fs.info().warnings);
        // Enough entries for several levels of catalog nodes.
        fs.make_dir("/many").unwrap();
        for i in 0..600 {
            put(
                &mut fs,
                &format!("/many/file-with-a-longish-name-{i:04}"),
                &pattern(i * 7, i as u32),
            );
        }
        put(&mut fs, "/big", &big);
        // Fragment the free space: every other small file goes away.
        for i in (0..600).step_by(2) {
            fs.delete(&format!("/many/file-with-a-longish-name-{i:04}"), false)
                .unwrap();
        }
        put(&mut fs, "/mid", &mid);
        // Deep tree.
        let mut p = String::new();
        for i in 0..20 {
            p.push_str(&format!("/level{i}"));
            fs.make_dir(&p).unwrap();
        }
        put(&mut fs, &format!("{p}/deep"), b"deep");
        // Unicode names: decomposed on disk, found in any form.
        put(&mut fs, "/caf\u{e9}", b"composed");
        put(&mut fs, "/\u{d55c}\u{ad6d}\u{c5b4}", b"hangul");
        put(&mut fs, "/a:b", b"colon");
        // Rename and move.
        fs.rename("/mid", "/many/mid-moved").unwrap();
        fs.make_dir("/r").unwrap();
        put(&mut fs, "/r/x", b"x");
        put(&mut fs, "/r/y", b"y");
        fs.rename_over("/r/x", "/r/y").unwrap();
        fs.rename("/r", "/r2").unwrap();
        // Links.
        fs.symlink("/sl", "many/mid-moved").unwrap();
        put(&mut fs, "/h1", b"linked content");
        fs.hard_link("/h1", "/r2/h2").unwrap();
        fs.hard_link("/h1", "/h3").unwrap();
        // Owners, modes, flags.
        fs.set_permissions("/a:b", 0o600).unwrap();
        fs.set_owner("/a:b", 501, 20).unwrap();
        fs.set_protection("/r2/y", true, false).unwrap();
        // Attributes, small and large, and the resource fork.
        fs.set_attribute("/big", "user.small", Some(b"v")).unwrap();
        fs.set_attribute("/big", "user.large", Some(&pattern(20_000, 3)))
            .unwrap();
        fs.set_attribute("/big", "com.apple.ResourceFork", Some(&pattern(9000, 4)))
            .unwrap();
        fs.set_attribute("/r2", "user.dir", Some(b"on a folder"))
            .unwrap();
    }
    fsck(img.path(), &format!("{what}: first round"));
    {
        let fs = img.open(false);
        assert_eq!(fs.read_file_all("/big", 1 << 24).unwrap(), big);
        assert_eq!(fs.read_file_all("/many/mid-moved", 1 << 24).unwrap(), mid);
        assert!(fs.lookup("/mid").is_err());
        assert_eq!(fs.list("/many").unwrap().len(), 301);
        for i in (1..600).step_by(2) {
            let p = format!("/many/file-with-a-longish-name-{i:04}");
            assert_eq!(
                fs.read_file_all(&p, 1 << 20).unwrap(),
                pattern(i * 7, i as u32),
                "{p}"
            );
        }
        assert_eq!(
            fs.read_file_all("/level0/level1/level2/level3/level4/level5/level6/level7/level8/level9/level10/level11/level12/level13/level14/level15/level16/level17/level18/level19/deep", 99).unwrap(),
            b"deep"
        );
        assert_eq!(fs.read_file_all("/cafe\u{301}", 99).unwrap(), b"composed");
        if fs.info().features.iter().any(|f| f == "case-sensitive") {
            assert!(fs.lookup("/CAF\u{c9}").is_err());
        } else {
            assert_eq!(fs.read_file_all("/CAF\u{c9}", 99).unwrap(), b"composed");
        }
        assert_eq!(
            fs.read_file_all("/\u{d55c}\u{ad6d}\u{c5b4}", 99).unwrap(),
            b"hangul"
        );
        assert_eq!(fs.read_file_all("/a:b", 99).unwrap(), b"colon");
        assert_eq!(fs.read_file_all("/r2/y", 99).unwrap(), b"x");
        assert!(fs.lookup("/r2/x").is_err());
        let sl = fs.lookup("/sl").unwrap();
        assert!(sl.is_symlink);
        assert_eq!(fs.read_file_all("/sl", 99).unwrap(), b"many/mid-moved");
        for p in ["/h1", "/r2/h2", "/h3"] {
            assert_eq!(fs.read_file_all(p, 99).unwrap(), b"linked content", "{p}");
        }
        assert_eq!(
            fs.lookup("/h1").unwrap().inode,
            fs.lookup("/h3").unwrap().inode
        );
        assert_eq!(fs.ownership("/a:b").unwrap(), (0o600, 501, 20));
        assert_eq!(fs.protection("/r2/y").unwrap(), (true, false));
        let attrs = fs.attributes("/big").unwrap();
        let get = |n: &str| attrs.iter().find(|a| a.0 == n).map(|a| a.1.clone());
        assert_eq!(get("user.small").unwrap(), b"v");
        assert_eq!(get("user.large").unwrap(), pattern(20_000, 3));
        assert_eq!(get("com.apple.ResourceFork").unwrap(), pattern(9000, 4));
        assert_eq!(
            fs.attributes("/r2").unwrap(),
            [("user.dir".to_string(), b"on a folder".to_vec())]
        );
    }
    // Second round: undo most of it.
    {
        let mut fs = img.open(true);
        assert!(
            fs.set_attribute("/r2/y", "user.x", Some(b"1")).is_err(),
            "immutable"
        );
        assert!(fs.delete("/r2/y", false).is_err(), "immutable");
        fs.set_protection("/r2/y", false, false).unwrap();
        fs.delete("/h1", false).unwrap();
        assert_eq!(fs.read_file_all("/h3", 99).unwrap(), b"linked content");
        put(&mut fs, "/h3", b"new linked content");
        assert_eq!(
            fs.read_file_all("/r2/h2", 99).unwrap(),
            b"new linked content"
        );
        fs.set_attribute("/big", "user.large", None).unwrap();
        fs.set_attribute("/big", "com.apple.ResourceFork", None)
            .unwrap();
        put(&mut fs, "/big", &mid);
        fs.delete("/many", true).unwrap();
        fs.delete("/level0", true).unwrap();
        fs.rename("/r2", "/caf\u{e9}-dir").unwrap();
    }
    fsck(img.path(), &format!("{what}: second round"));
    {
        let fs = img.open(false);
        assert_eq!(fs.read_file_all("/big", 1 << 24).unwrap(), mid);
        assert_eq!(
            fs.read_file_all("/caf\u{e9}-dir/h2", 99).unwrap(),
            b"new linked content"
        );
        assert!(fs.lookup("/many").is_err());
        let attrs = fs.attributes("/big").unwrap();
        assert_eq!(attrs.len(), 1, "{attrs:?}");
    }
    {
        let mut fs = img.open(true);
        fs.delete("/h3", false).unwrap();
        fs.delete("/caf\u{e9}-dir", true).unwrap();
    }
    fsck(img.path(), &format!("{what}: third round"));
}

#[test]
fn hfsplus_everything_journaled() {
    if let Some(img) = Image::new("all", 128, &["-J", "-v", "All"]) {
        everything(&img, "hfs+ 4k");
    }
}

#[test]
fn hfsplus_everything_hfsx() {
    if let Some(img) = Image::new("allx", 128, &["-J", "-s", "-v", "AllX"]) {
        everything(&img, "hfsx");
    }
}

#[test]
fn hfsplus_everything_small_blocks() {
    if let Some(img) = Image::new("all512", 128, &["-J", "-b", "512", "-v", "Small"]) {
        everything(&img, "512-byte blocks");
    }
}

#[test]
fn hfsplus_everything_wrapped() {
    if let Some(img) = Image::new("allw", 128, &["-J", "-w", "-v", "Wrap"]) {
        everything(&img, "hfs wrapper");
    }
}

/// Changes on volumes the Linux kernel filled (random iNode numbers, no
/// link chains, long names, resource forks, many files).
fn on_kernel_made(file: &str) {
    let Some(img) = Image::fixture(file, &format!("k-{file}")) else {
        return;
    };
    let mut fs = img.open(true);
    assert!(fs.writable(), "{file}: {:?}", fs.info().warnings);
    let new = pattern(300_000, 21);
    put(&mut fs, "/added", &new);
    put(&mut fs, "/many/entry-new", b"new entry");
    // More links to a kernel-made link set; remove one of the old ones.
    fs.hard_link("/links/target", "/links/hard4").unwrap();
    fs.delete("/links/hard2", false).unwrap();
    assert_eq!(
        fs.read_file_all("/hard3", 99).unwrap(),
        b"hard linked content\n"
    );
    assert_eq!(
        fs.read_file_all("/links/hard4", 99).unwrap(),
        b"hard linked content\n"
    );
    // Rename and replace over a file.
    fs.rename("/sizes/s4097", "/sizes/s4096x").unwrap();
    fs.rename("/text.txt", "/sizes/s511").unwrap_err(); // append-only target
    fs.set_attribute("/text.txt", "user.small", None).unwrap();
    fs.set_attribute("/text.txt", "user.new", Some(&pattern(9000, 2)))
        .unwrap();
    fs.set_protection("/sizes/s1", false, false).unwrap();
    fs.delete("/sizes/s1", false).unwrap();
    fs.delete("/frag", true).unwrap();
    fs.delete("/many", true).unwrap();
    put(&mut fs, "/after-delete", &pattern(1 << 20, 3));
    drop(fs);
    fsck(img.path(), file);
    let fs = img.open(false);
    assert_eq!(fs.read_file_all("/added", 1 << 20).unwrap(), new);
    assert!(fs.lookup("/many").is_err());
    assert_eq!(
        fs.read_file_all("/after-delete", 1 << 21).unwrap(),
        pattern(1 << 20, 3)
    );
}

#[test]
fn hfsplus_changes_on_kernel_made_volumes() {
    for f in [
        "hfsplus-linux-j.img",
        "hfsplus-linux-w.img",
        "hfsplus-linux-512.img",
        "hfsplus-linux-16k.img",
    ] {
        on_kernel_made(f);
    }
}
