//! Interrupted resumable receives (`zfs receive -s`) and redaction: the
//! resume fields of a dataset's ZAP, the hidden `%recv` child, and what the
//! engine does with them. The in-memory tests need nothing; the pool test
//! needs `fixtures/zfs-w-resume.img` (tools/make_zfs_resume_linux.sh) and
//! skips without it.

use rawfscore::fs_zfs::dmu::ZapEntry;
use rawfscore::fs_zfs::resume::*;

fn num(name: &str, v: u64) -> ZapEntry {
    ZapEntry {
        name: name.as_bytes().to_vec(),
        int_len: 8,
        values: vec![v],
        bytes: v.to_be_bytes().to_vec(),
        cd: 0,
        hash: 0,
    }
}

fn arr(name: &str, v: &[u64]) -> ZapEntry {
    ZapEntry {
        name: name.as_bytes().to_vec(),
        int_len: 8,
        values: v.to_vec(),
        bytes: v.iter().flat_map(|x| x.to_be_bytes()).collect(),
        cd: 0,
        hash: 0,
    }
}

fn text(name: &str, s: &str) -> ZapEntry {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    ZapEntry {
        name: name.as_bytes().to_vec(),
        int_len: 1,
        values: b.iter().map(|&x| u64::from(x)).collect(),
        bytes: b,
        cd: 0,
        hash: 0,
    }
}

#[test]
fn zfs_resume_state_decodes_a_receive_begin() {
    let e = vec![
        num(RESUME_FROMGUID, 0xAAAA),
        num(RESUME_TOGUID, 0xBBBB),
        text(RESUME_TONAME, "tank/fs@s2"),
        num(RESUME_OBJECT, 4),
        num(RESUME_OFFSET, 8192),
        num(RESUME_BYTES, 1_500_000),
        num(RESUME_EMBEDOK, 1),
        num(RESUME_RAWOK, 1),
        arr(RESUME_REDACT_BOOKMARK_SNAPS, &[1, 2]),
    ];
    let s = ResumeState::from_entries(&e).expect("state");
    assert_eq!((s.from_guid, s.to_guid), (0xAAAA, 0xBBBB));
    assert_eq!(s.to_name, "tank/fs@s2");
    assert_eq!((s.object, s.offset, s.bytes), (4, 8192, 1_500_000));
    assert!(s.embed_data && s.raw && !s.large_blocks && !s.compressed);
    assert_eq!(s.redact_book_snaps, vec![1, 2]);
}

#[test]
fn zfs_leftover_resume_flags_are_not_a_receive_in_progress() {
    // dmu_recv_end_sync keeps the four *ok flags of a finished receive; only
    // resume_toguid says that a receive is unfinished.
    let e = vec![num(RESUME_LARGEBLOCK, 1), num(RESUME_COMPRESSOK, 1)];
    assert!(ResumeState::from_entries(&e).is_none());
    assert!(is_resume_field(RESUME_LARGEBLOCK));
    assert!(RESUME_FIELDS.iter().all(|f| is_resume_field(f)));
    assert!(!is_resume_field("com.delphix:bookmarks"));
    assert_eq!(RECV_CLONE, "%recv");
}

#[test]
fn zfs_interrupted_receives_are_listed_and_destroyed_cleanly() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/zfs-w-resume.img");
    if !p.exists() {
        eprintln!("skipping: {} missing (tools/make_zfs_resume_linux.sh)", p.display());
        return;
    }
    use crate::zfs_common::Scratch;
    use rawfscore::fs_engine::Engine;
    let Some(sc) = Scratch::new("resume", &["zfs-w-resume.img"], "rfwr") else {
        return;
    };
    {
        let fs = sc.open_ro();
        // The full receive keeps its fields in the dataset, the incremental
        // one in the hidden child.
        let full = fs.resume_state("/full").expect("full").expect("a state");
        assert!(full.to_name.starts_with("rfwr/src@"));
        let inc = fs.resume_state("/done").expect("incremental").expect("a state");
        assert_eq!(inc.to_name, "rfwr/src@s2");
        assert!(fs.resume_state("/src").unwrap().is_none());
    }
    {
        let mut fs = sc.open_rw();
        // The finished datasets are snapshotted and cloned like any other.
        fs.snapshot_dataset("/src", "again", false).expect("snapshot");
        // An interrupted one is not (EBUSY in the kernel).
        assert!(fs.snapshot_dataset("/full", "x", false).is_err());
        // Destroying the filesystem takes its %recv child with it.
        fs.destroy_dataset("/done", true).expect("destroy with %recv");
        fs.destroy_dataset("/full", false).expect("destroy interrupted");
        assert!(fs.accounting_problems().is_empty(), "{:?}", fs.accounting_problems());
    }
    sc.judge("after destroying the interrupted receives");
}
