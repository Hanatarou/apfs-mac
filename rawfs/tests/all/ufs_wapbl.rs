//! NetBSD WAPBL journals (fixtures made by tools/make_ufs_wapbl_netbsd.sh):
//! "wapbl" has a clean (empty) log, "wapbl_dirty" a log with committed
//! transactions not yet written home. The engine replays a dirty log and
//! writes every change as one WAPBL transaction; NetBSD's fsck_ffs
//! (RAWFS_NBSD_FSCK) is the judge and must find the log replayable.

use crate::ufs_util::*;

#[test]
fn a_clean_wapbl_volume_reads_and_writes() {
    let Some(img) = fixture("wapbl") else { return };
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    assert!(fs.info().features.iter().any(|f| f == "netbsd-wapbl"));
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
    fs.write_from("/w_big", data.len() as u64, &mut &data[..]).unwrap();
    fs.make_dir("/wd").unwrap();
    fs.write_from("/wd/a", 3, &mut &b"abc"[..]).unwrap();
    fs.rename("/wd/a", "/wd/b").unwrap();
    fs.delete("/wd/b", false).unwrap();
    drop(fs);
    export(img.path(), "wapbl-written");
    netbsd_fsck_clean(img.path(), "wapbl after writes");
    let fs = open_ro(&img);
    assert_eq!(fs.read_file_all("/w_big", 1 << 20).unwrap(), data);
    assert!(fs.lookup("/wd/b").is_err());
}

#[test]
fn a_dirty_log_is_replayed_before_the_first_write() {
    let Some(img) = fixture("wapbl_dirty") else { return };
    // Read only: the log is shown as already applied.
    let ro = open_ro(&img);
    assert!(ro.info().needs_journal_recovery);
    let seen: Vec<String> = ro.list("/").unwrap().into_iter().map(|e| e.name).collect();
    drop(ro);
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    fs.write_from("/after_replay", 2, &mut &b"ok"[..]).unwrap();
    drop(fs);
    netbsd_fsck_clean(img.path(), "wapbl after replay and a write");
    let fs = open_ro(&img);
    assert!(!fs.info().needs_journal_recovery);
    let now: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    for n in seen {
        assert!(now.contains(&n), "{n} lost by the replay");
    }
}

#[test]
fn a_cut_at_any_write_leaves_a_replayable_journal() {
    let Some(base) = fixture("wapbl") else { return };
    drop(base);
    for left in [1usize, 2, 3, 4, 6, 9, 14, 22, 35, 60] {
        let img = fixture("wapbl").unwrap();
        {
            let mut fs = open_cut(img.path(), left);
            let _ = fs.write_from("/c", 120_000, &mut &vec![4u8; 120_000][..]);
            let _ = fs.make_dir("/cd");
        }
        // After the cut a writable open replays whatever was committed.
        {
            let fs = open_rw(&img);
            drop(fs);
        }
        let r = check(&img.bytes());
        assert!(r.fatal.is_empty(), "cut after {left}: {:?}", r.fatal);
        netbsd_fsck_clean(img.path(), &format!("wapbl cut after {left}"));
    }
}
