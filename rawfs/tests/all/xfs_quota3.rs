//! XFS quota accounting for groups and projects (and users), on a volume
//! the kernel made with `uquota,gquota,pquota`. Judge: `xfs_repair -n`,
//! which recomputes every kind of quota from the inodes and compares.

use crate::xfs_common::*;
use rawfscore::fs_engine::Engine;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const FIX: &str = "xfs-quota-ugp.img";

/// Every kind of change keeps the counts of the three kinds exact.
#[test]
fn xfs_group_and_project_quota_counts_follow_every_change() {
    let Some(img) = Img::fixture(FIX) else {
        return;
    };
    repair_ok(img.path(), "fixture");
    let mut fs = img.open_rw();
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    // Plain things.
    fs.make_dir("/d").unwrap();
    for i in 0..30 {
        let p = format!("/d/f{i}");
        fs.write_from(&p, 4096, &mut &pattern(4096, i)[..]).unwrap();
    }
    let big = pattern(2_000_000, 3);
    fs.write_from("/d/big", big.len() as u64, &mut &big[..]).unwrap();
    // Inside the folder that hands its project (77) down, and inside the
    // set-group-id folder (group 2000).
    fs.make_dir("/proj/sub").unwrap();
    fs.write_from("/proj/sub/x", 70_000, &mut &pattern(70_000, 5)[..]).unwrap();
    fs.symlink("/proj/ln", "sub/x").unwrap();
    fs.make_dir("/sgid/sub").unwrap();
    fs.write_from("/sgid/sub/y", 9_000, &mut &pattern(9_000, 6)[..]).unwrap();
    drop(fs);
    repair_ok(img.path(), "after creating");

    // The new things took the project / group of their folder.
    for (p, want_proj, want_gid) in [
        ("/proj/sub", "77", "0"),
        ("/proj/sub/x", "77", "0"),
        ("/proj/ln", "77", "0"),
        ("/sgid/sub", "0", "2000"),
        ("/sgid/sub/y", "0", "2000"),
        ("/d/big", "0", "0"),
    ] {
        let (ok, t) = run(
            "xfs_db",
            &["-r", "-c", &format!("path {p}"), "-c", "p core.projid_lo core.gid", img.path().to_str().unwrap()],
        );
        assert!(ok, "{t}");
        assert!(t.contains(&format!("core.projid_lo = {want_proj}")), "{p}: {t}");
        assert!(t.contains(&format!("core.gid = {want_gid}")), "{p}: {t}");
    }

    let mut fs = img.open_rw();
    // other owners: new groups in different dquot blocks
    fs.set_owner("/d/f1", 1000, 3000).unwrap();
    fs.set_owner("/d/f2", 4000, 80_000).unwrap();
    fs.set_owner("/d/big", 5000, 123_456).unwrap();
    fs.set_owner("/proj/sub/x", 1001, 2000).unwrap();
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
    // a folder that hands its project down takes in only things of that
    // project (the kernel's EXDEV); a file may leave it
    fs.rename("/proj/sub/x", "/proj/moved").unwrap();
    assert!(fs.rename("/d/f1", "/proj/in").is_err());
    assert!(fs.hard_link("/d/f1", "/proj/hl").is_err());
    fs.rename("/proj/moved", "/d/out").unwrap();
    drop(fs);
    repair_ok(img.path(), "after resizing, renaming, deleting");
    let mut fs = img.open_rw();
    fs.delete("/d", true).unwrap();
    fs.delete("/proj/sub", true).unwrap();
    fs.delete("/sgid/sub", true).unwrap();
    drop(fs);
    repair_ok(img.path(), "after deleting");
}

/// Negative control: a wrong count of any kind is noticed by the judge (it
/// compares the dquots with the inodes), so a clean verdict means something.
#[test]
fn xfs_quota_judge_notices_a_wrong_count() {
    let Some(img) = Img::fixture(FIX) else {
        return;
    };
    repair_ok(img.path(), "fixture");
    for (ino, field, word) in [
        (131, "icount", "user quota id 0"),
        (132, "icount", "group quota id 0"),
        (133, "bcount", "project quota id 0"),
    ] {
        let bad = img.copy_to("bad");
        let (ok, t) = run(
            "xfs_db",
            &[
                "-x", "-c", &format!("inode {ino}"), "-c", "dblock 0", "-c", "type dqblk",
                "-c", &format!("write diskdq.{field} 12345"), bad.path().to_str().unwrap(),
            ],
        );
        assert!(ok, "{t}");
        let (ok, t) = run("xfs_repair", &["-n", bad.path().to_str().unwrap()]);
        assert!(!ok && t.contains(word), "{word}: {t}");
    }
}

/// A power cut at any write of operations that charge new group and project
/// dquots: after the replay the counts match the inodes.
#[test]
fn xfs_group_project_quota_survives_power_cuts() {
    let Some(base) = Img::fixture(FIX) else {
        return;
    };
    let op = |fs: &mut dyn Engine| {
        let _ = fs.write_from("/proj/cut", 20_000, &mut &pattern(20_000, 9)[..]);
        let _ = fs.write_from("/cut-file", 20_000, &mut &pattern(20_000, 9)[..]);
        let _ = fs.set_owner("/cut-file", 4242, 90_000);
    };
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
        repair_ok(img.path(), &format!("group/project quota cut {cut}"));
        cut += step;
    }
}
