//! ZFS intent log replay. `fixtures/zfs-zil.img` is a pool that was copied
//! while it was live, with sync=always and a transaction group timer far
//! away: its datasets carry a log of 54 records (create, mkdir, write inline
//! and indirect, setattr with a size, mode and owner, link, symlink, rename,
//! remove, rmdir) and none of it is in the pool proper. The kernel replayed
//! a second copy of the image; its tree is `zfs-zil.manifest`. The engine,
//! asked to change the pool, replays the log first and must arrive at the
//! same tree; `zdb -bcc` judges the result.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::zfs_common::*;

const IMG: &[&str] = &["zfs-zil.img"];

#[test]
fn a_pending_log_is_reported_and_not_applied_to_reads() {
    let Some(s) = Scratch::new("zil-ro", IMG, "zlp") else {
        return;
    };
    let fs = s.open_ro();
    let info = fs.info();
    assert!(info.needs_journal_recovery, "the pending log is not noticed");
    // Read-only: the pool as the last transaction group left it.
    assert!(fs.stat("/d1/n00.txt").is_err());
}

#[test]
fn the_log_is_replayed_to_the_tree_the_kernel_makes() {
    let Some(s) = Scratch::new("zil-rw", IMG, "zlp") else {
        return;
    };
    {
        let mut fs = s.open_rw_forced();
        // The first change brings the dataset up to date, then does its own.
        fs.make_dir("/after-replay").unwrap();
    }
    s.judge("after the replay");
    let fs = s.open_ro();
    assert!(!fs.info().needs_journal_recovery, "the log header was not cleared");
    let n = compare(&fs, "/", "zfs-zil", &[]);
    assert!(n >= 20, "only {n} entries compared");
    assert!(fs.stat("/after-replay").is_ok());
}

#[test]
fn a_replayed_pool_takes_more_changes() {
    let Some(s) = Scratch::new("zil-more", IMG, "zlp") else {
        return;
    };
    {
        let mut fs = s.open_rw_forced();
        fs.write_from("/d1/new.bin", 6, &mut &b"abcdef"[..]).unwrap();
        fs.delete("/d1/sub", true).unwrap();
        fs.rename("/empty.txt", "/d1/empty-moved.txt").unwrap();
    }
    s.judge("after replay and changes");
    let fs = s.open_ro();
    assert_eq!(read_stepped(&fs, "/d1/new.bin"), b"abcdef");
    assert!(fs.stat("/d1/sub").is_err());
    assert!(fs.stat("/d1/n05.txt").is_ok());
}

/// Writes the pool as the engine leaves it after the replay into
/// `$ZFS_JUDGE_DIR` (for `tools/judge_zfs_zil.sh`, where the kernel imports it).
#[test]
#[ignore]
fn zfs_zil_judge_prepare() {
    let Ok(dir) = std::env::var("ZFS_JUDGE_DIR") else {
        return;
    };
    let Some(s) = Scratch::new("zil-judge", IMG, "zlp") else {
        return;
    };
    {
        let mut fs = s.open_rw_forced();
        fs.make_dir("/after-replay").unwrap();
    }
    let d = std::path::Path::new(&dir);
    copy_sparse(&s.members[0], &d.join("zlp.img"));
    std::fs::copy(fixtures().join("zfs-zil.manifest"), d.join("zlp.expect.manifest")).unwrap();
}
