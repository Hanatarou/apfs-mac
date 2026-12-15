//! ZFS datasets with quotas, reservations, refreservations and clones: the
//! kernel-made image `zfs-w-quota.img` (see `tools/make_zfs_quota_linux.sh`)
//! and the engine writing into it.

use crate::zfs_common::*;

#[test]
fn zfs_quota_kernel_accounting_follows_the_rules() {
    let Some(p) = fixture(&["zfs-w-quota.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    let bad = fs.accounting_problems();
    assert!(bad.is_empty(), "the kernel's own pool breaks the rules: {bad:#?}");
}

fn rnd(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

use rawfscore::fs_engine::Engine;

fn put(fs: &mut rawfscore::fs_zfs::ZfsFs, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

/// Writes, rewrites and deletes in datasets with quotas, reservations and
/// refreservations (alone, nested, with a snapshot): the accounting of every
/// directory keeps the kernel's rules and zdb accepts the pool.
#[test]
fn zfs_quota_writes_keep_the_accounting() {
    let Some(s) = Scratch::new("zq", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    let sets = [
        "/res", "/res/sub", "/res/deep", "/quota", "/quota/inner", "/refq", "/refr", "/refrs",
        "/all", "/base", "/acl", "",
    ];
    for (i, d) in sets.iter().enumerate() {
        put(&mut fs, &format!("{d}/zz-new-{i}.bin"), &rnd(100 + i as u64, 150_000 + i * 31_000));
        let bad = fs.accounting_problems();
        assert!(bad.is_empty(), "after writing into '{d}': {bad:#?}");
    }
    s.judge("after writing into every dataset");
    // rewrite and delete what the kernel wrote (blocks the snapshots hold
    // go on the dead lists)
    for (d, f, size) in [
        ("/res", "a.bin", 50_000),
        ("/res/deep", "c.bin", 400_000),
        ("/quota", "a.bin", 10),
        ("/refr", "a.bin", 2_000_000),
        ("/refrs", "a.bin", 20_000),
        ("/all", "a.bin", 700_000),
        ("/base", "old.bin", 5_000),
    ] {
        put(&mut fs, &format!("{d}/{f}"), &rnd(7, size));
        let bad = fs.accounting_problems();
        assert!(bad.is_empty(), "after rewriting {d}/{f}: {bad:#?}");
    }
    s.judge("after rewrites");
    for p in [
        "/res/sub/b.bin",
        "/quota/inner/i.bin",
        "/refrs/after.bin",
        "/refrs/a.bin",
        "/base/old2.bin",
        "/all/a.bin",
        "/refr/a.bin",
    ] {
        fs.delete(p, false).unwrap_or_else(|e| panic!("delete {p}: {e}"));
        let bad = fs.accounting_problems();
        assert!(bad.is_empty(), "after deleting {p}: {bad:#?}");
    }
    s.judge("after deletes");
    drop(fs);
    let fs = s.open_ro();
    assert!(fs.accounting_problems().is_empty());
    assert_eq!(
        read_stepped(&fs, "/res/zz-new-0.bin"),
        rnd(100, 150_000)
    );
}

/// A clone with a live list and no snapshot of its own is written (what it
/// allocates and frees goes on the live list); a clone with a snapshot of
/// its own is refused.
#[test]
fn zfs_clone_with_livelist_is_written_unless_it_has_snapshots() {
    let Some(s) = Scratch::new("zqc", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    let r = fs.write_from("/clone2/x.bin", 1, &mut &b"x"[..]);
    assert!(r.is_err(), "/clone2 has a snapshot of its own and was written");
    put(&mut fs, "/clone/x.bin", &rnd(5, 300_000));
    put(&mut fs, "/clone/own.bin", &rnd(6, 90_000));
    fs.delete("/clone/x.bin", false).unwrap();
    let bad = fs.accounting_problems();
    assert!(bad.is_empty(), "after writing into the clone: {bad:#?}");
    s.judge("after writing into a clone with a live list");
}

/// Writes the pool the kernel judge destroys the clone of
/// (`tools/judge_zfs_livelist.sh`): new files, a rewrite of a block born in
/// the clone, a delete of one, a rewrite of a block of the origin.
#[test]
#[ignore]
fn zfs_livelist_judge_prepare() {
    let Ok(dir) = std::env::var("ZFS_JUDGE_DIR") else {
        return;
    };
    let Some(s) = Scratch::new("zll", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut expect = String::new();
    {
        let mut fs = s.open_rw();
        assert!(fs.writable(), "{:?}", fs.write_refusal());
        for (i, size) in [300_000usize, 40_000, 1_500_000, 5_000].into_iter().enumerate() {
            let d = rnd(70 + i as u64, size);
            put(&mut fs, &format!("/clone/new{i}.bin"), &d);
            expect += &format!("/clone/new{i}.bin {}\n", sha(&d));
        }
        // born in the clone: rewritten, then another deleted
        let d = rnd(80, 123_456);
        put(&mut fs, "/clone/own.bin", &d);
        expect += &format!("/clone/own.bin {}\n", sha(&d));
        fs.delete("/clone/new1.bin", false).unwrap();
        expect = expect.lines().filter(|l| !l.contains("new1.bin")).map(|l| format!("{l}\n")).collect();
        // born in the origin: rewritten (the old block stays with the origin)
        let d = rnd(81, 77_777);
        put(&mut fs, "/clone/old.bin", &d);
        expect += &format!("/clone/old.bin {}\n", sha(&d));
    }
    let d = std::path::Path::new(&dir);
    std::fs::create_dir_all(d.join("engine")).unwrap();
    std::fs::create_dir_all(d.join("base")).unwrap();
    copy_sparse(&s.members[0], &d.join("engine/zll.img"));
    // the untouched pool: destroying its clone must leak nothing either
    let pristine = fixture(&["zfs-w-quota.img"]).unwrap();
    copy_sparse(&pristine[0], &d.join("base/zll.img"));
    std::fs::write(d.join("zll.expect"), expect).unwrap();
}

/// Clones without a live list: writes, rewrites of blocks born before the
/// origin snapshot (they stay with the origin) and deletes keep the
/// accounting and zdb happy; the origin keeps its own files.
#[test]
fn zfs_clone_writes_keep_the_accounting() {
    let Some(s) = Scratch::new("zc", &["zfs-w-clone.img"], "rfwc") else {
        return;
    };
    assert!(s.open_ro().accounting_problems().is_empty());
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    let old = read_stepped(&fs, "/base/old.bin");
    for (i, d) in ["/clone", "/clone2", "/clone3", "/base"].iter().enumerate() {
        put(&mut fs, &format!("{d}/zz-new.bin"), &rnd(300 + i as u64, 200_000));
        let bad = fs.accounting_problems();
        assert!(bad.is_empty(), "after writing into {d}: {bad:#?}");
    }
    s.judge("after writing into clones");
    // rewrite a file that came from the origin snapshot, delete another
    put(&mut fs, "/clone/old.bin", &rnd(9, 80_000));
    put(&mut fs, "/clone3/old.bin", &rnd(10, 90_000));
    fs.delete("/clone/old2.bin", false).unwrap();
    fs.delete("/clone2/own.bin", false).unwrap();
    fs.delete("/clone3/own3.bin", false).unwrap();
    let bad = fs.accounting_problems();
    assert!(bad.is_empty(), "after rewrites in clones: {bad:#?}");
    s.judge("after rewrites in clones");
    drop(fs);
    let fs = s.open_ro();
    assert!(fs.accounting_problems().is_empty());
    assert_eq!(read_stepped(&fs, "/base/old.bin"), old);
    assert_eq!(read_stepped(&fs, "/clone/old.bin"), rnd(9, 80_000));
    assert_eq!(
        read_stepped(&fs, "/base/.zfs/snapshot/s/old.bin"),
        old
    );
}

fn acl_value(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(&perm.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
    }
    v
}

/// POSIX ACLs on a dataset with `acltype=posix`: the kernel's own ACLs are
/// read as `system.posix_acl_*`, and ACLs set by the engine come back
/// unchanged, next to other attributes, with zdb happy.
#[test]
fn zfs_posix_acl_round_trip() {
    use rawfscore::fs_core::FileSystem;
    let Some(s) = Scratch::new("zacl", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let fs = s.open_ro();
    let a = fs.attributes("/acl/d/f.txt").unwrap();
    let access = a
        .iter()
        .find(|(n, _)| n == "system.posix_acl_access")
        .unwrap_or_else(|| panic!("no access ACL in {a:?}"));
    // getfacl of the kernel: user::rw- user:1234:rwx group::r-- group:5678:r-x mask::rwx other::r--
    let want = acl_value(&[
        (1, 6, u32::MAX),
        (2, 7, 1234),
        (4, 4, u32::MAX),
        (8, 5, 5678),
        (0x10, 7, u32::MAX),
        (0x20, 4, u32::MAX),
    ]);
    assert_eq!(access.1, want);
    let d = fs.attributes("/acl/d").unwrap();
    assert!(d.iter().any(|(n, _)| n == "system.posix_acl_default"), "{d:?}");
    drop(fs);

    let mut fs = s.open_rw();
    let mine = acl_value(&[
        (1, 6, u32::MAX),
        (2, 4, 1000),
        (4, 4, u32::MAX),
        (8, 5, 50),
        (0x10, 5, u32::MAX),
        (0x20, 0, u32::MAX),
    ]);
    put(&mut fs, "/acl/f", b"x");
    fs.make_dir("/acl/dd").unwrap();
    fs.set_attribute("/acl/f", "system.posix_acl_access", Some(&mine)).unwrap();
    fs.set_attribute("/acl/dd", "system.posix_acl_default", Some(&mine)).unwrap();
    fs.set_attribute("/acl/f", "user.k", Some(b"v")).unwrap();
    s.judge("after ACLs");
    // the mode follows the mask, as chmod/setfacl do in the kernel
    let st = fs.lookup("/acl/f").unwrap();
    assert_eq!(st.mode & 0o7777, 0o650, "mode follows the mask");
    // an ACL that only says what the mode says is not kept
    let trivial = acl_value(&[(1, 7, u32::MAX), (4, 5, u32::MAX), (0x20, 5, u32::MAX)]);
    fs.set_attribute("/acl/f", "system.posix_acl_access", Some(&trivial)).unwrap();
    assert_eq!(fs.lookup("/acl/f").unwrap().mode & 0o7777, 0o755);
    fs.set_attribute("/acl/f", "system.posix_acl_access", Some(&mine)).unwrap();
    assert_eq!(fs.lookup("/acl/f").unwrap().mode & 0o7777, 0o650);
    s.judge("after ACLs and mode");
    drop(fs);
    let fs = s.open_ro();
    let f = fs.attributes("/acl/f").unwrap();
    assert!(f.contains(&("system.posix_acl_access".to_string(), mine.clone())), "{f:?}");
    assert!(f.contains(&("user.k".to_string(), b"v".to_vec())));
}
