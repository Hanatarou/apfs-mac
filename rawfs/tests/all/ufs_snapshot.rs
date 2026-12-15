//! UFS volumes with snapshots (FreeBSD `mksnap_ffs`, fixture "snap"): the
//! engine writes them, copying a block into every snapshot before the block
//! changes and giving the blocks of deleted files to the snapshots, so the
//! snapshots keep showing the volume as it was. FreeBSD's fsck_ffs is the
//! judge (tools/judge_ufs_snap.sh).

use crate::ufs_util::*;

fn snapshot_names(fs: &dyn rawfscore::fs_engine::Engine) -> Vec<String> {
    fs.list("/.snap")
        .map(|v| v.into_iter().map(|e| e.name).collect())
        .unwrap_or_default()
}

#[test]
fn a_volume_with_a_snapshot_is_writable() {
    let Some(img) = fixture("snap") else { return };
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    assert!(fs.info().features.iter().any(|f| f.contains("snapshot")));
    assert!(!snapshot_names(fs.as_ref()).is_empty());
    let data = vec![0x5au8; 200_000];
    fs.write_from("/later2", data.len() as u64, &mut &data[..]).unwrap();
    fs.write_from("/kept", 4, &mut &b"new!"[..]).unwrap();
    fs.delete("/later", false).unwrap();
    drop(fs);
    export(img.path(), "snap-written");
    assert_clean(img.path(), "after writing a volume with a snapshot");
    let fs = open_ro(&img);
    assert_eq!(fs.read_file_all("/later2", 1 << 20).unwrap(), data);
    assert_eq!(fs.read_file_all("/kept", 16).unwrap(), b"new!");
}

#[test]
fn the_snapshot_keeps_the_old_contents() {
    let Some(img) = fixture("snap") else { return };
    let before = {
        let fs = open_ro(&img);
        let name = snapshot_names(fs.as_ref()).into_iter().next().expect("a snapshot");
        let size = fs.lookup(&format!("/.snap/{name}")).unwrap().size;
        (name, size)
    };
    {
        let mut fs = open_rw(&img);
        fs.write_from("/kept", 3, &mut &b"abc"[..]).unwrap();
        fs.delete("/kept", false).unwrap();
        fs.write_from("/other", 1, &mut &b"x"[..]).unwrap();
    }
    let fs = open_ro(&img);
    let size = fs.lookup(&format!("/.snap/{}", before.0)).unwrap().size;
    assert_eq!(size, before.1, "a snapshot never changes its size");
    assert_clean(img.path(), "snapshot after copy-on-write");
}

#[test]
fn removing_a_snapshot_frees_what_it_held() {
    let Some(img) = fixture("snap") else { return };
    let mut fs = open_rw(&img);
    let names = snapshot_names(fs.as_ref());
    assert!(!names.is_empty());
    let data = vec![1u8; 100_000];
    fs.write_from("/big", data.len() as u64, &mut &data[..]).unwrap();
    fs.delete("/big", false).unwrap();
    for n in names {
        fs.delete(&format!("/.snap/{n}"), false).unwrap();
    }
    drop(fs);
    assert_clean(img.path(), "after removing the snapshots");
    let fs = open_ro(&img);
    assert!(snapshot_names(fs.as_ref()).is_empty());
}

#[test]
fn a_cut_during_copy_on_write_leaves_a_checkable_volume() {
    let Some(base) = fixture("snap") else { return };
    let ok = base.bytes();
    for left in [1usize, 2, 3, 5, 8, 13, 21, 40] {
        let img = fixture("snap").unwrap();
        assert!(img.bytes() == ok);
        {
            let mut fs = open_cut(img.path(), left);
            let _ = fs.write_from("/kept", 50_000, &mut &vec![9u8; 50_000][..]);
            let _ = fs.delete("/later", false);
        }
        let r = check(&img.bytes());
        assert!(r.fatal.is_empty(), "cut after {left} writes: {:?}", r.fatal);
    }
}
