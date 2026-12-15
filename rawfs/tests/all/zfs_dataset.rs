//! Creating, snapshotting, cloning and destroying datasets, and the hard
//! quotas of the writer: the kernel-made image `zfs-w-quota.img` (see
//! `tools/make_zfs_quota_linux.sh`), the engine writing into it, `zdb` and
//! the accounting rules of the kernel as the judge.

use crate::zfs_common::*;
use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::{DatasetKind, Engine};

fn put(fs: &mut rawfscore::fs_zfs::ZfsFs, p: &str, d: &[u8]) -> Result<(), FsError> {
    fs.write_from(p, d.len() as u64, &mut &d[..])
}

fn sound(fs: &rawfscore::fs_zfs::ZfsFs, when: &str) {
    let bad = fs.accounting_problems();
    assert!(bad.is_empty(), "{when}: {bad:#?}");
}

/// A new filesystem with properties: it shows up, can be written, and the
/// pool passes zdb.
#[test]
fn zfs_dataset_create_and_use() {
    let Some(s) = Scratch::new("zdc", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    let props = vec![
        ("compression".to_string(), "lz4".to_string()),
        ("atime".to_string(), "off".to_string()),
        ("recordsize".to_string(), "64K".to_string()),
        ("quota".to_string(), "50M".to_string()),
        ("reservation".to_string(), "1M".to_string()),
    ];
    fs.create_dataset("/", "fresh", &props).expect("create");
    sound(&fs, "after create");
    s.judge("after creating a dataset");
    let info = fs.dataset_info("/fresh").expect("the new dataset is a dataset");
    assert_eq!(info.kind, DatasetKind::Filesystem);
    put(&mut fs, "/fresh/hello.txt", b"hello dataset").expect("write");
    sound(&fs, "after writing into the new dataset");
    s.judge("after writing into it");
    // a child dataset with a refreservation
    fs.create_dataset(
        "/fresh",
        "child",
        &[("refreservation".to_string(), "2M".to_string())],
    )
    .expect("child");
    sound(&fs, "after a child with a refreservation");
    s.judge("after a child");
    assert!(fs.create_dataset("/", "fresh", &[]).is_err(), "exists");
    assert!(fs.create_dataset("/", "bad name", &[]).is_err());
    assert!(fs
        .create_dataset("/", "x", &[("compression".into(), "nope".into())])
        .is_err());
}

/// Snapshots (also recursive), a clone of one, and destroying everything
/// again: the accounting holds at every step and zdb accepts the pool.
#[test]
fn zfs_dataset_snapshot_clone_destroy() {
    let Some(s) = Scratch::new("zds", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    fs.create_dataset("/", "snapme", &[]).expect("create");
    put(&mut fs, "/snapme/a.bin", &vec![7u8; 300_000]).expect("write");
    fs.snapshot_dataset("/snapme", "one", false).expect("snapshot one");
    sound(&fs, "after the first snapshot");
    s.judge("after the first snapshot");
    put(&mut fs, "/snapme/a.bin", &vec![9u8; 100_000]).expect("rewrite");
    fs.snapshot_dataset("/snapme", "two", false).expect("snapshot two");
    put(&mut fs, "/snapme/b.bin", &vec![1u8; 50_000]).expect("write b");
    sound(&fs, "after two snapshots");
    s.judge("after two snapshots and writes");
    let snap = fs
        .dataset_info("/snapme/.zfs/snapshot/one")
        .expect("snapshot folder");
    assert_eq!(snap.kind, DatasetKind::Snapshot);
    fs.clone_snapshot("/snapme/.zfs/snapshot/one", "/", "cloned", &[])
        .expect("clone");
    sound(&fs, "after the clone");
    s.judge("after the clone");
    put(&mut fs, "/cloned/c.bin", &vec![3u8; 80_000]).expect("write into the clone");
    s.judge("after writing into the clone");
    // a snapshot with a clone stays
    assert!(fs.destroy_dataset("/snapme/.zfs/snapshot/one", false).is_err());
    // the middle snapshot goes, then the clone, then the rest
    fs.destroy_dataset("/snapme/.zfs/snapshot/two", false).expect("destroy two");
    sound(&fs, "after destroying a snapshot");
    s.judge("after destroying a snapshot");
    fs.destroy_dataset("/cloned", false).expect("destroy the clone");
    sound(&fs, "after destroying the clone");
    s.judge("after destroying the clone");
    fs.destroy_dataset("/snapme", true).expect("destroy the dataset");
    sound(&fs, "after destroying the dataset");
    s.judge("after destroying the dataset");
    assert!(fs.dataset_info("/snapme").is_none() || fs.dataset_info("/snapme").unwrap().name != "rfwq/snapme");
}

/// Recursive snapshots, then a recursive destroy of the tree.
#[test]
fn zfs_dataset_recursive() {
    let Some(s) = Scratch::new("zdr", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    fs.create_dataset("/", "tree", &[]).expect("tree");
    fs.create_dataset("/tree", "leaf", &[]).expect("leaf");
    put(&mut fs, "/tree/leaf/f.bin", &vec![5u8; 120_000]).expect("write");
    fs.snapshot_dataset("/tree", "all", true).expect("recursive snapshot");
    sound(&fs, "after a recursive snapshot");
    s.judge("after a recursive snapshot");
    fs.destroy_dataset("/tree", true).expect("destroy the tree");
    sound(&fs, "after destroying the tree");
    s.judge("after destroying the tree");
}

/// A dataset quota stops a write that would exceed it; deleting still works.
#[test]
fn zfs_quota_is_enforced_for_the_writer() {
    let Some(s) = Scratch::new("zqe", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    fs.create_dataset("/", "capped", &[("quota".into(), "1M".into())])
        .expect("create");
    put(&mut fs, "/capped/small.bin", &vec![1u8; 100_000]).expect("fits");
    let big = put(&mut fs, "/capped/big.bin", &vec![2u8; 3_000_000]);
    match big {
        Err(FsError::WriteRefused(m)) => assert!(m.contains("quota"), "{m}"),
        other => panic!("the quota did not stop the write: {other:?}"),
    }
    sound(&fs, "after the refused write");
    fs.delete("/capped/small.bin", false).expect("delete under quota");
    s.judge("after the quota checks");
}

/// Case folding and normalization at creation, a long snapshot name, and
/// holds with a deferred destroy; zdb is the judge after each step.
#[test]
fn zfs_dataset_folding_long_names_and_holds() {
    let Some(s) = Scratch::new("zdf", &["zfs-w-quota.img"], "rfwq") else {
        return;
    };
    let mut fs = s.open_rw();
    assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
    let props = vec![
        ("casesensitivity".to_string(), "insensitive".to_string()),
        ("normalization".to_string(), "formD".to_string()),
    ];
    fs.create_dataset("/", "folded", &props).expect("create folded");
    put(&mut fs, "/folded/Hello.TXT", b"x").expect("write");
    s.judge("after creating the folding dataset");
    assert!(put(&mut fs, "/folded/h\u{e9}llo.txt", b"y").is_err(), "non-ASCII needs the Unicode tables");
    let long = "s".repeat(80);
    fs.snapshot_dataset("/folded", &long, false).expect("long snapshot name");
    sound(&fs, "after the long snapshot name");
    s.judge("after the long snapshot name");
    let path = format!("/folded/.zfs/snapshot/{long}");
    fs.hold_snapshot(&path, "keep").expect("hold");
    assert!(fs.destroy_dataset(&path, false).is_err(), "a held snapshot is busy");
    assert!(!fs.destroy_snapshot_deferred(&path).expect("deferred destroy"));
    s.judge("after the deferred destroy mark");
    assert!(fs.release_snapshot(&path, "keep").expect("release"), "the release finishes the destroy");
    sound(&fs, "after the release");
    s.judge("after the release");
}

/// A new encryption root (passphrase and hex key): it is written while its
/// key is loaded, opens again with the same secret and no other, and is
/// snapshotted and destroyed with its key locked (the block pointers of the
/// encrypted dnode blocks lie in the clear). zdb judges every step.
#[test]
fn zfs_dataset_new_encryption_root_and_locked_destroy() {
    use rawfscore::fs_core::FileSystem;
    let Some(s) = Scratch::new("zde", &["crypt/zfs-enc.img"], "rfenc") else {
        return;
    };
    let pass = "a long enough passphrase";
    let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    {
        let mut fs = s.open_rw();
        assert!(fs.writable(), "not writable: {:?}", fs.write_refusal());
        let p1 = vec![
            ("encryption".to_string(), "aes-256-gcm".to_string()),
            ("keyformat".to_string(), "passphrase".to_string()),
            ("pbkdf2iters".to_string(), "100000".to_string()),
        ];
        // without the secret nothing is made
        assert!(fs.create_dataset("/", "rootp", &p1).is_err());
        fs.create_encrypted_dataset("/", "rootp", &p1, pass).expect("create passphrase root");
        let p2 = vec![
            ("encryption".to_string(), "aes-128-ccm".to_string()),
            ("keyformat".to_string(), "hex".to_string()),
        ];
        fs.create_encrypted_dataset("/", "rooth", &p2, hex).expect("create hex root");
        put(&mut fs, "/rootp/a.bin", &vec![5u8; 200_000]).expect("write into the new root");
        put(&mut fs, "/rooth/b.bin", &vec![6u8; 70_000]).expect("write into the hex root");
        sound(&fs, "after creating encryption roots");
    }
    s.judge("after creating encryption roots");
    {
        // Reopened: both are locked, the right secret opens them.
        let mut fs = s.open_rw();
        assert!(fs.unlock("zfs:rfenc/rootp", "not the passphrase!").is_err());
        fs.unlock("zfs:rfenc/rootp", pass).expect("unlock passphrase root");
        fs.unlock("zfs:rfenc/rooth", hex).expect("unlock hex root");
        let mut got = vec![0u8; 200_000];
        let n = fs.read_file("/rootp/a.bin", 0, &mut got).expect("read back");
        assert_eq!(n, 200_000);
        assert_eq!(got, vec![5u8; 200_000]);
        // A child inherits the keys of the root.
        fs.create_dataset("/rootp", "kid", &[]).expect("child of the new root");
        put(&mut fs, "/rootp/kid/c.bin", b"child").expect("write into the child");
        sound(&fs, "after the child");
    }
    s.judge("after the child of the new root");
    {
        // Locked: a snapshot and the destroys need no key.
        let mut fs = s.open_rw();
        fs.snapshot_dataset("/rooth", "locked", false).expect("snapshot of a locked root");
        s.judge("after the snapshot of a locked dataset");
        fs.destroy_dataset("/rooth/.zfs/snapshot/locked", false).expect("destroy the locked snapshot");
        fs.destroy_dataset("/rooth", true).expect("destroy the locked root");
        fs.destroy_dataset("/rootp", true).expect("destroy the other locked root and its child");
        sound(&fs, "after the locked destroys");
    }
    s.judge("after destroying the locked datasets");
}
