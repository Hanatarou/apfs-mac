//! XFS quota accounting on V4 volumes (crc=0, version 2 inodes, no dquot
//! checksums), made by the kernel with `uquota,gquota` and `uquota,pquota`
//! (a V4 superblock has one inode field for group and project quota, so the
//! two cannot be on together). Judge: `xfs_repair -n`, which recomputes
//! every kind of quota from the inodes and compares.

use crate::xfs_common::*;
use rawfscore::fs_engine::Engine;

fn churn(img: &Img, with_proj: bool) {
    repair_ok(img.path(), "fixture");
    let mut fs = img.open_rw();
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    fs.make_dir("/d").unwrap();
    for i in 0..30 {
        fs.write_from(&format!("/d/f{i}"), 4096, &mut &pattern(4096, i)[..]).unwrap();
    }
    let big = pattern(2_000_000, 3);
    fs.write_from("/d/big", big.len() as u64, &mut &big[..]).unwrap();
    fs.make_dir("/sgid/sub").unwrap();
    fs.write_from("/sgid/sub/y", 9_000, &mut &pattern(9_000, 6)[..]).unwrap();
    fs.symlink("/d/ln", "f1").unwrap();
    if with_proj {
        fs.make_dir("/proj/sub").unwrap();
        fs.write_from("/proj/sub/x", 70_000, &mut &pattern(70_000, 5)[..]).unwrap();
    }
    drop(fs);
    repair_ok(img.path(), "after creating");
    let mut fs = img.open_rw();
    fs.set_owner("/d/f1", 1000, 3000).unwrap();
    fs.set_owner("/d/f2", 4000, 80_000).unwrap();
    fs.set_owner("/d/big", 5000, 123_456).unwrap();
    drop(fs);
    repair_ok(img.path(), "after chown");
    let mut fs = img.open_rw();
    fs.write_from("/d/big", 10, &mut std::io::Cursor::new(b"0123456789")).unwrap();
    fs.rename("/d/f3", "/d/renamed").unwrap();
    fs.hard_link("/d/renamed", "/d/hard").unwrap();
    fs.delete("/d/hard", false).unwrap();
    for i in (4..30).step_by(2) {
        fs.delete(&format!("/d/f{i}"), false).unwrap();
    }
    drop(fs);
    repair_ok(img.path(), "after resizing, renaming, deleting");
    let mut fs = img.open_rw();
    fs.delete("/d", true).unwrap();
    fs.delete("/sgid/sub", true).unwrap();
    if with_proj {
        fs.delete("/proj/sub", true).unwrap();
    }
    drop(fs);
    repair_ok(img.path(), "after deleting");
}

#[test]
fn xfs_v4_user_and_group_quota_follow_every_change() {
    let Some(img) = Img::fixture("xfs-quota-v4-ug.img") else {
        return;
    };
    churn(&img, false);
}

#[test]
fn xfs_v4_user_and_project_quota_follow_every_change() {
    let Some(img) = Img::fixture("xfs-quota-v4-up.img") else {
        return;
    };
    churn(&img, true);
}

/// The judge notices a wrong count on a V4 volume.
#[test]
fn xfs_v4_quota_judge_notices_a_wrong_count() {
    let Some(img) = Img::fixture("xfs-quota-v4-ug.img") else {
        return;
    };
    repair_ok(img.path(), "fixture");
    let (ok, t) = run("xfs_db", &["-r", "-c", "sb 0", "-c", "p uquotino gquotino", img.path().to_str().unwrap()]);
    assert!(ok, "{t}");
    let ino = |name: &str| -> u64 {
        t.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} = ")))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("{name} in {t}"))
    };
    for (qino, word) in [(ino("uquotino"), "user quota id 0"), (ino("gquotino"), "group quota id 0")] {
        let bad = img.copy_to("bad");
        let (ok, t) = run(
            "xfs_db",
            &[
                "-x", "-c", &format!("inode {qino}"), "-c", "dblock 0", "-c", "type dqblk",
                "-c", "write diskdq.icount 12345", bad.path().to_str().unwrap(),
            ],
        );
        assert!(ok, "{t}");
        let (ok, t) = run("xfs_repair", &["-n", bad.path().to_str().unwrap()]);
        assert!(!ok && t.contains(word), "{word}: {t}");
    }
}
