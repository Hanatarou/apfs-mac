//! Writes through the engine on images made by mkfs.xfs, judged by
//! xfs_repair -n and read back with a fresh open.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;

/// Every mkfs layout the writer is meant to keep.
pub const LAYOUTS: &[(&str, &[&str])] = &[
    ("v5", &[]),
    (
        "plain",
        &[
            "-m",
            "finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0",
            "-i",
            "sparse=0",
        ],
    ),
    ("1k", &["-b", "size=1024", "-n", "size=8192"]),
    ("4kn", &["-s", "size=4096"]),
    ("nrext64", &["-i", "nrext64=1"]),
    ("ag4", &["-d", "agcount=4"]),
];

fn write(fs: &mut dyn Engine, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
        .unwrap_or_else(|e| panic!("write {path}: {e}"));
}

fn sorted_names(fs: &dyn Engine, path: &str) -> Vec<String> {
    let mut v: Vec<String> = fs
        .list(path)
        .expect("list")
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

/// A batch of every kind of change, then checks.
fn exercise(name: &str, args: &[&str]) {
    let Some(img) = Img::new(name, 128, args) else {
        return;
    };
    if !have_repair() {
        return;
    }
    let small = pattern(3000, 1);
    let big = pattern(5 << 20, 2);
    {
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{name}: {:?}", fs.write_refusal());
        write(&mut fs, "/small", &small);
        write(&mut fs, "/big", &big);
        fs.make_dir("/d").expect("mkdir");
        // Enough names to walk a directory through block, leaf and node forms.
        for k in 0..600 {
            write(
                &mut fs,
                &format!("/d/file-with-a-long-name-{k:05}"),
                &pattern(k * 7 % 900, k as u32),
            );
        }
        fs.make_dir("/d/sub").expect("mkdir sub");
        fs.symlink("/d/sub/short", "../small").expect("symlink");
        let long_target = "x/".repeat(400);
        fs.symlink("/d/sub/long", &long_target)
            .expect("long symlink");
        fs.hard_link("/small", "/d/sub/hard").expect("link");
        fs.set_permissions("/small", 0o600).expect("chmod");
        fs.set_owner("/small", 1000, 100).expect("chown");
        fs.set_attribute("/small", "user.a", Some(b"one"))
            .expect("xattr");
        fs.set_attribute("/small", "trusted.b", Some(&[7u8; 200]))
            .expect("xattr");
        for k in 0..40 {
            fs.set_attribute("/big", &format!("user.k{k:03}"), Some(&pattern(100, k)))
                .expect("xattr many");
        }
        fs.set_attribute("/big", "user.huge", Some(&pattern(20000, 9)))
            .expect("xattr remote");
        fs.rename("/d/file-with-a-long-name-00003", "/moved")
            .expect("rename");
        fs.rename("/d/sub", "/sub2").expect("rename dir");
        fs.rename_over("/d/file-with-a-long-name-00004", "/moved")
            .expect("rename over");
        for k in (10..600).step_by(3) {
            fs.delete(&format!("/d/file-with-a-long-name-{k:05}"), false)
                .expect("delete");
        }
        fs.set_protection("/sub2/hard", true, false)
            .expect("chattr");
    }
    repair_ok(img.path(), &format!("{name} after the writes"));
    let fs = img.open_ro();
    assert_eq!(fs.read_file_all("/small", 1 << 30).unwrap(), small);
    assert_eq!(fs.read_file_all("/big", 1 << 30).unwrap(), big);
    assert_eq!(fs.read_file_all("/sub2/hard", 1 << 30).unwrap(), small);
    assert_eq!(
        fs.read_file_all("/moved", 1 << 30).unwrap(),
        pattern(4 * 7, 4)
    );
    assert_eq!(fs.read_link("/sub2/short").unwrap(), "../small");
    assert_eq!(fs.read_link("/sub2/long").unwrap(), "x/".repeat(400));
    assert_eq!(fs.ownership("/small").unwrap(), (0o100600, 1000, 100));
    assert_eq!(fs.protection("/sub2/hard").unwrap(), (true, false));
    assert_eq!(fs.link_count("/small").unwrap(), 2);
    let attrs = fs.attributes("/big").unwrap();
    assert_eq!(attrs.len(), 41);
    assert!(
        attrs
            .iter()
            .any(|(n, v)| n == "user.huge" && *v == pattern(20000, 9))
    );
    let a = fs.attributes("/small").unwrap();
    assert!(a.contains(&("user.a".to_string(), b"one".to_vec())));
    let names = sorted_names(&fs, "/d");
    let mut want: Vec<String> = (0..600)
        .filter(|k| !(*k >= 10 && (*k - 10) % 3 == 0) && *k != 3 && *k != 4)
        .map(|k| format!("file-with-a-long-name-{k:05}"))
        .collect();
    want.sort();
    assert_eq!(names, want);
    for k in [0usize, 5, 11, 599] {
        let p = format!("/d/file-with-a-long-name-{k:05}");
        assert_eq!(
            fs.read_file_all(&p, 1 << 30).unwrap(),
            pattern(k * 7 % 900, k as u32),
            "{p}"
        );
    }
    // Now tear it all down again.
    drop(fs);
    {
        let mut fs = img.open_rw();
        fs.set_protection("/sub2/hard", false, false)
            .expect("chattr off");
        fs.delete("/d", true).expect("rm -r");
        fs.delete("/sub2", true).expect("rm -r");
        fs.set_attribute("/big", "user.huge", None)
            .expect("rm xattr");
        for k in 0..40 {
            fs.set_attribute("/big", &format!("user.k{k:03}"), None)
                .expect("rm xattr");
        }
        fs.delete("/big", false).expect("rm");
        write(&mut fs, "/small", b"short now");
    }
    repair_ok(img.path(), &format!("{name} after the deletes"));
    let fs = img.open_ro();
    assert_eq!(sorted_names(&fs, "/"), vec!["moved", "small"]);
    assert_eq!(fs.read_file_all("/small", 100).unwrap(), b"short now");
}

#[test]
fn xfs_roundtrip_v5() {
    exercise("rt-v5", LAYOUTS[0].1);
}

#[test]
fn xfs_roundtrip_plain() {
    exercise("rt-plain", LAYOUTS[1].1);
}

#[test]
fn xfs_roundtrip_1k() {
    exercise("rt-1k", LAYOUTS[2].1);
}

#[test]
fn xfs_roundtrip_4kn() {
    exercise("rt-4kn", LAYOUTS[3].1);
}

#[test]
fn xfs_roundtrip_nrext64() {
    exercise("rt-nrext64", LAYOUTS[4].1);
}

#[test]
fn xfs_roundtrip_ag4() {
    exercise("rt-ag4", LAYOUTS[5].1);
}

/// A symlink needing two blocks (1 KiB blocks).
#[test]
fn xfs_symlink_two_blocks() {
    let Some(img) = Img::new("sym2", 64, &["-b", "size=1024"]) else {
        return;
    };
    {
        let mut fs = img.open_rw();
        fs.symlink("/sym-max", &"x".repeat(1023)).unwrap();
        fs.symlink("/sym-mid", &"y".repeat(700)).unwrap();
    }
    repair_ok(img.path(), "two-block symlink");
    let fs = img.open_ro();
    assert_eq!(fs.read_link("/sym-max").unwrap(), "x".repeat(1023));
}

#[test]
fn xfs_roundtrip_v4() {
    exercise("v4", &["-m", "crc=0", "-n", "ftype=0"]);
}

#[test]
fn xfs_roundtrip_v4_ftype() {
    exercise("v4f", &["-m", "crc=0", "-n", "ftype=1"]);
}

/// POSIX ACLs go in as Linux xattrs, are kept in the XFS layout on disk
/// (root namespace, big endian) and come back unchanged; the checker agrees.
#[test]
fn xfs_posix_acl_roundtrip() {
    let Some(img) = Img::new("acl", 64, &[]) else {
        return;
    };
    if !have_repair() {
        return;
    }
    // user::rw-, user:1000:r--, group::r--, mask::r--, other::---
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1u16, 6u16, u32::MAX),
        (2, 4, 1000),
        (4, 4, u32::MAX),
        (0x10, 4, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perm.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    {
        let mut fs = img.open_rw();
        write(&mut fs, "/f", b"x");
        fs.make_dir("/d").unwrap();
        fs.set_attribute("/f", "system.posix_acl_access", Some(&acl))
            .unwrap();
        fs.set_attribute("/d", "system.posix_acl_default", Some(&acl))
            .unwrap();
        assert!(
            fs.set_attribute("/f", "system.posix_acl_access", Some(b"junk"))
                .is_err()
        );
    }
    repair_ok(img.path(), "after setting ACLs");
    let fs = img.open_ro();
    let got = fs.attributes("/f").unwrap();
    assert!(got.contains(&("system.posix_acl_access".to_string(), acl.clone())));
    assert!(
        fs.attributes("/d")
            .unwrap()
            .contains(&("system.posix_acl_default".to_string(), acl.clone()))
    );
    drop(fs);
    let mut fs = img.open_rw();
    fs.set_attribute("/f", "system.posix_acl_access", None).unwrap();
    drop(fs);
    repair_ok(img.path(), "after removing the ACL");
    assert!(img.open_ro().attributes("/f").unwrap().is_empty());
}

/// ASCII-CI volumes (`mkfs.xfs -n version=ci`): names that differ only in
/// the case of ASCII letters are one name, in short, block, leaf and node
/// directories; the stored case is kept; xfs_repair agrees with the hashes.
fn ascii_ci(args: &[&str], tag: &str) {
    let Some(img) = Img::new(tag, 128, args) else {
        return;
    };
    let mut fs = img.open_rw();
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    fs.make_dir("/Dir").unwrap();
    fs.write_from("/Dir/Hello.TXT", 2, &mut std::io::Cursor::new(b"hi"))
        .unwrap();
    assert!(fs.make_dir("/dir").is_err(), "same name, other case");
    assert!(fs.make_dir("/DIR/hello.txt").is_err(), "same name, other case");
    assert_eq!(fs.read_file_all("/DIR/hello.txt", 10).unwrap(), b"hi");
    fs.write_from("/dIr/HELLO.txt", 3, &mut std::io::Cursor::new(b"new"))
        .expect("overwrite through another case");
    // grows through every directory form
    for i in 0..700 {
        let n = format!("/Dir/File-{i:04}-Name");
        fs.write_from(&n, 1, &mut std::io::Cursor::new(b"x")).unwrap();
    }
    for i in (0..700).step_by(3) {
        fs.delete(&format!("/DIR/FILE-{i:04}-NAME"), false).unwrap();
    }
    fs.rename("/Dir/File-0001-Name", "/Dir/RENAMED").unwrap();
    assert!(fs.write_from("/dir/file-0002-name", 1, &mut std::io::Cursor::new(b"y")).is_ok());
    drop(fs);
    repair_ok(img.path(), "after case-insensitive writes");
    let fs = img.open_ro();
    assert_eq!(fs.read_file_all("/dir/hello.TXT", 10).unwrap(), b"new");
    assert!(fs.lookup("/DIR/file-0000-name").is_err(), "deleted");
    assert!(fs.lookup("/dir/FILE-0004-NAME").unwrap().size == 1);
    assert!(fs.lookup("/dir/renamed").is_ok());
    let names: Vec<String> = fs.list("/Dir").unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"Hello.TXT".to_string()), "stored case kept");
    assert!(names.contains(&"RENAMED".to_string()));
}

#[test]
fn xfs_ascii_ci_v4() {
    ascii_ci(&["-m", "crc=0", "-n", "version=ci,ftype=0"], "ci4");
}

#[test]
fn xfs_ascii_ci_v4_ftype() {
    ascii_ci(&["-m", "crc=0", "-n", "version=ci,ftype=1"], "ci4f");
}

/// User quota accounting (a kernel-made volume with `uquota`): every kind
/// of change keeps the per-user inode and block counts, and xfs_repair
/// recomputes them from the inodes and finds them exact. A user without a
/// dquot yet (a hole in the quota file) gets a new dquot block.
#[test]
fn xfs_user_quota_counts_follow_every_change() {
    let Some(img) = Img::fixture("xfs-quota.img") else {
        return;
    };
    repair_ok(img.path(), "fixture");
    let mut fs = img.open_rw();
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    fs.make_dir("/d").unwrap();
    fs.write_from("/d/small", 5, &mut std::io::Cursor::new(b"small"))
        .unwrap();
    let big = pattern(3_000_000, 1);
    fs.write_from("/d/big", big.len() as u64, &mut &big[..]).unwrap();
    fs.symlink("/d/link", "small").unwrap();
    // a fragmented file: many extents, so the block map becomes a tree
    for i in 0..40 {
        let p = format!("/d/f{i}");
        fs.write_from(&p, 4096, &mut &pattern(4096, i)[..]).unwrap();
    }
    fs.set_attribute("/d/small", "user.k", Some(&vec![7u8; 6000])).unwrap();
    drop(fs);
    repair_ok(img.path(), "after creating");
    let mut fs = img.open_rw();
    // other owners: user 1000 (first dquot block), user 5000 (another one)
    fs.set_owner("/d/small", 1000, 1000).unwrap();
    fs.set_owner("/d/big", 5000, 0).unwrap();
    fs.set_owner("/d", 1000, 0).unwrap();
    drop(fs);
    repair_ok(img.path(), "after chown to new users");
    let mut fs = img.open_rw();
    fs.write_from("/d/big", 10, &mut std::io::Cursor::new(b"0123456789"))
        .unwrap();
    fs.rename("/d/small", "/d/renamed").unwrap();
    fs.hard_link("/d/renamed", "/d/hard").unwrap();
    fs.delete("/d/hard", false).unwrap();
    for i in (0..40).step_by(2) {
        fs.delete(&format!("/d/f{i}"), false).unwrap();
    }
    drop(fs);
    repair_ok(img.path(), "after resizing, renaming, deleting");
    let mut fs = img.open_rw();
    fs.delete("/d", true).unwrap();
    drop(fs);
    repair_ok(img.path(), "after deleting everything");
}

/// A power cut at any write of an operation that charges a new user's
/// dquot (allocating the dquot block): after the log replay the counts
/// match the inodes, whether the operation made it or not.
#[test]
fn xfs_user_quota_survives_power_cuts() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let Some(base) = Img::fixture("xfs-quota.img") else {
        return;
    };
    let op = |fs: &mut dyn Engine| {
        let _ = fs.write_from("/cut-file", 20_000, &mut &pattern(20_000, 9)[..]);
        let _ = fs.set_owner("/cut-file", 4242, 0);
    };
    // how many writes the operations make
    let total = {
        let img = base.copy_to("cnt");
        let left = Arc::new(AtomicUsize::new(1 << 30));
        let s = crate::cut::shared_cut_source(img.path(), &left);
        let mut fs = rawfscore::fs_xfs::XfsFs::open(Box::new(s), 0, true).unwrap();
        op(&mut fs);
        (1usize << 30) - left.load(Ordering::SeqCst)
    };
    assert!(total > 10, "{total}");
    let step = (total / 60).max(1);
    let mut cut = 0;
    while cut < total {
        let img = base.copy_to("cut");
        {
            let mut fs = open_cut(img.path(), cut);
            op(&mut fs);
        }
        let mut fs = img.open_rw();
        fs.recover_log().unwrap_or_else(|e| panic!("cut {cut}: {e}"));
        drop(fs);
        repair_ok(img.path(), &format!("quota cut {cut}"));
        cut += step;
    }
}
