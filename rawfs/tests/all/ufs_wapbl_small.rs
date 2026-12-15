//! NetBSD WAPBL logs under 128 KiB (fixtures made by
//! tools/make_ufs_wapbl_small_netbsd.sh): "wapbl_small" has a clean 64 KiB
//! log, "wapbl_small_dirty" a log with committed transactions and a list of
//! unlinked inodes (a file deleted while open). The kernel accepts any log
//! of at least MAXPHYS (64 KiB) in `wapbl_start` and replays any log
//! `wapbl_replay_start` can read; the engine does the same, and cleans the
//! unlinked inodes in the same sequence as the replay. NetBSD's fsck_ffs is
//! the judge. Skips without the fixtures.

use crate::ufs_util::*;

#[test]
fn a_log_under_128_kib_reads_and_writes() {
    let Some(img) = fixture("wapbl_small") else { return };
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    fs.write_from("/s_big", data.len() as u64, &mut &data[..]).unwrap();
    fs.make_dir("/sd").unwrap();
    fs.write_from("/sd/a", 3, &mut &b"abc"[..]).unwrap();
    fs.rename("/sd/a", "/sd/b").unwrap();
    fs.delete("/sd/b", false).unwrap();
    drop(fs);
    netbsd_fsck_clean(img.path(), "small log after writes");
    let fs = open_ro(&img);
    assert_eq!(fs.read_file_all("/s_big", 1 << 20).unwrap(), data);
}

#[test]
fn a_dirty_small_log_is_replayed_and_its_orphans_cleaned_at_once() {
    let Some(img) = fixture("wapbl_small_dirty") else { return };
    let ro = open_ro(&img);
    assert!(ro.info().needs_journal_recovery);
    drop(ro);
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    fs.write_from("/after_replay", 2, &mut &b"ok"[..]).unwrap();
    drop(fs);
    netbsd_fsck_clean(img.path(), "small log after replay and a write");
    let fs = open_ro(&img);
    assert!(!fs.info().needs_journal_recovery);
}

#[test]
fn a_cut_at_any_write_leaves_a_small_replayable_log() {
    for left in [1usize, 2, 3, 5, 8, 13, 21, 34, 55, 89] {
        let Some(img) = fixture("wapbl_small_dirty") else { return };
        {
            // The replay and the orphan cleanup are cut at every kind of point.
            // A cut inside the replay done by the open ends the run there.
            if let Some(mut fs) = try_open_cut(img.path(), left) {
                let _ = fs.write_from("/c", 90_000, &mut &vec![4u8; 90_000][..]);
            }
        }
        {
            let fs = open_rw(&img);
            drop(fs);
        }
        let r = check(&img.bytes());
        assert!(r.fatal.is_empty(), "cut after {left}: {:?}", r.fatal);
        netbsd_fsck_clean(img.path(), &format!("small log cut after {left}"));
    }
}
