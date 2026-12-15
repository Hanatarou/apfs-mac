//! ZFS vdev and block features that used to be refused or only read: dRAID,
//! RAID-Z expansion, device removal (indirect vdevs), block cloning (BRT),
//! deduplication (legacy table and `fast_dedup`), a finished device rebuild,
//! redacted datasets and allocation classes. The pools are made by the
//! kernel (`tools/make_zfs_feat_linux.sh`, which needs an OpenZFS build with
//! the features); each test reads the pool against the kernel's manifest,
//! changes a scratch copy and lets `zdb -bcc` judge it. A fixture that was
//! not built skips its tests (`RAWFS_REQUIRE_FIXTURES` makes that an error).

use rawfscore::fs_engine::Engine;

use crate::zfs_common::*;

fn members(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}-{i}.img")).collect()
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(|s| s.as_str()).collect()
}

/// Bytes that no block shares with another (so that nothing dedups).
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// The first regular file of the kernel's manifest (deleted by the write
/// checks, which then compare everything else).
fn victim(manifest_name: &str) -> Option<String> {
    manifest(manifest_name)?
        .into_iter()
        .find(|i| i.kind == 'f' && i.size > 0)
        .map(|i| i.path)
}

/// Reads the pool against its manifest.
fn read_check(prefix: &str, n: usize, manifest_name: &str) {
    read_named(&members(prefix, n), manifest_name);
}

fn read_named(m: &[String], manifest_name: &str) {
    let Some(paths) = fixture(&refs(m)) else {
        return;
    };
    let fs = open_ro(&paths);
    let c = compare(&fs, "/", manifest_name, &[]);
    assert!(c >= 5, "{manifest_name}: only {c} entries compared");
}

/// Writes a scratch copy (a new file, a directory, a removal) and has zdb
/// judge the result, then reads it back.
fn write_check(tag: &str, prefix: &str, n: usize, pool: &str, manifest_name: &str) {
    write_named(tag, &members(prefix, n), pool, manifest_name);
}

fn write_named(tag: &str, m: &[String], pool: &str, manifest_name: &str) {
    let Some(s) = Scratch::new(tag, &refs(m), pool) else {
        return;
    };
    let gone = victim(manifest_name);
    let big = noise(7, 1_300_000);
    let small = noise(8, 3_000);
    {
        let mut fs = s.open_rw();
        fs.make_dir("/feat-dir").unwrap();
        fs.write_from("/feat-dir/big.bin", big.len() as u64, &mut &big[..])
            .unwrap();
        fs.write_from("/feat-dir/small.bin", small.len() as u64, &mut &small[..])
            .unwrap();
        if let Some(g) = &gone {
            fs.delete(&format!("/{g}"), false).unwrap();
        }
    }
    s.judge("after the changes");
    let fs = s.open_ro();
    assert_eq!(read_stepped(&fs, "/feat-dir/big.bin"), big);
    assert_eq!(read_stepped(&fs, "/feat-dir/small.bin"), small);
    let skip: Vec<&str> = gone.iter().map(|g| g.as_str()).collect();
    let c = compare(&fs, "/", manifest_name, &skip);
    assert!(c >= 4, "{manifest_name}: only {c} entries compared after the changes");
}

// ---- dRAID -----------------------------------------------------------------------

#[test]
fn draid_is_read() {
    read_check("zfs-draid", 5, "zfs-draid");
}

#[test]
fn draid_is_written() {
    write_check("draid", "zfs-draid", 5, "rfdr", "zfs-draid");
}

#[test]
fn draid_two_parity_is_read_and_written() {
    read_check("zfs-draid2", 7, "zfs-draid2");
    write_check("draid2", "zfs-draid2", 7, "rfdr2", "zfs-draid2");
}

#[test]
fn draid_reads_with_a_device_missing() {
    let m = members("zfs-draid", 5);
    let Some(mut paths) = fixture(&refs(&m)) else {
        return;
    };
    paths.remove(2);
    let fs = open_ro(&paths);
    let c = compare(&fs, "/", "zfs-draid", &[]);
    assert!(c >= 5, "only {c} entries compared with a device missing");
}

// ---- RAID-Z expansion -----------------------------------------------------------

#[test]
fn raidz_expansion_is_read_across_the_reflow() {
    // Data written before the expansion (old width) and after it (new width).
    read_check("zfs-rzx", 4, "zfs-rzx");
}

#[test]
fn raidz_expansion_is_written() {
    write_check("rzx", "zfs-rzx", 4, "rfrzx", "zfs-rzx");
}

#[test]
fn raidz_expansion_reads_with_a_device_missing() {
    let m = members("zfs-rzx", 4);
    let Some(mut paths) = fixture(&refs(&m)) else {
        return;
    };
    paths.remove(1);
    let fs = open_ro(&paths);
    let c = compare(&fs, "/", "zfs-rzx", &[]);
    assert!(c >= 5, "only {c} entries compared with a device missing");
}

// ---- device removal ---------------------------------------------------------------

#[test]
fn removed_device_data_is_read_through_the_mapping() {
    read_check("zfs-rm", 2, "zfs-rm");
}

#[test]
fn a_pool_with_a_removed_device_is_written() {
    write_check("rm", "zfs-rm", 2, "rfrm", "zfs-rm");
}

#[test]
fn a_removed_device_is_not_needed_any_more() {
    // The removed disk (index 1) may be gone altogether.
    let m = members("zfs-rm", 2);
    let Some(mut paths) = fixture(&refs(&m)) else {
        return;
    };
    paths.remove(1);
    let fs = open_ro(&paths);
    let c = compare(&fs, "/", "zfs-rm", &[]);
    assert!(c >= 5, "only {c} entries compared without the removed disk");
}

// ---- block cloning ---------------------------------------------------------------

#[test]
fn cloned_blocks_are_read() {
    read_check("zfs-brt", 1, "zfs-brt");
}

/// Deleting the original of a clone, then the clone, must keep the data
/// until the last reference is gone and then free it (zdb checks the BRT
/// counts and the space maps).
#[test]
fn deleting_cloned_files_settles_the_reference_table() {
    let m = members("zfs-brt", 1);
    let Some(s) = Scratch::new("brt", &refs(&m), "rfbrt") else {
        return;
    };
    {
        let mut fs = s.open_rw();
        fs.delete("/orig.bin", false).unwrap();
    }
    s.judge("after deleting the original");
    {
        let fs = s.open_ro();
        let data = read_stepped(&fs, "/clone1.bin");
        assert!(!data.is_empty());
        let it = manifest("zfs-brt")
            .unwrap()
            .into_iter()
            .find(|i| i.path == "clone1.bin")
            .unwrap();
        assert_eq!(sha(&data), it.hash, "the clone lost its data");
    }
    {
        let mut fs = s.open_rw();
        fs.delete("/clone1.bin", false).unwrap();
    }
    s.judge("after deleting a clone");
    {
        let mut fs = s.open_rw();
        // An overwrite of a cloned block is a free of a reference as well.
        let new = noise(21, 400_000);
        fs.write_from("/clone2.bin", new.len() as u64, &mut &new[..]).unwrap();
    }
    s.judge("after overwriting a clone");
    let fs = s.open_ro();
    assert_eq!(read_stepped(&fs, "/clone2.bin"), noise(21, 400_000));
}

#[test]
fn a_pool_with_clones_takes_new_files() {
    write_check("brtw", "zfs-brt", 1, "rfbrt", "zfs-brt");
}

// ---- deduplication ------------------------------------------------------------------

#[test]
fn deduplicated_blocks_are_read() {
    read_check("zfs-dd", 1, "zfs-dd");
}

#[test]
fn deleting_deduplicated_files_drops_references() {
    let m = members("zfs-dd", 1);
    let Some(s) = Scratch::new("dd", &refs(&m), "rfdd") else {
        return;
    };
    {
        let mut fs = s.open_rw();
        fs.delete("/same1.bin", false).unwrap();
    }
    s.judge("after dropping one reference");
    {
        let fs = s.open_ro();
        let it = manifest("zfs-dd")
            .unwrap()
            .into_iter()
            .find(|i| i.path == "same2.bin")
            .unwrap();
        assert_eq!(sha(&read_stepped(&fs, "/same2.bin")), it.hash);
    }
    {
        let mut fs = s.open_rw();
        fs.delete("/same2.bin", false).unwrap();
        fs.delete("/same3.bin", false).unwrap();
    }
    s.judge("after dropping the last references");
}

#[test]
fn fast_dedup_blocks_are_read() {
    read_check("zfs-fdt", 1, "zfs-fdt");
}

#[test]
fn deleting_fast_dedup_files_updates_the_table() {
    let m = members("zfs-fdt", 1);
    let Some(s) = Scratch::new("fdt", &refs(&m), "rffdt") else {
        return;
    };
    {
        let mut fs = s.open_rw();
        fs.delete("/same1.bin", false).unwrap();
    }
    s.judge("after dropping one reference");
    {
        let mut fs = s.open_rw();
        fs.delete("/same2.bin", false).unwrap();
        fs.delete("/same3.bin", false).unwrap();
    }
    s.judge("after dropping the last references");
}

/// A pool whose dedup log still holds entries: the first free merges the log
/// into the table and empties it.
#[test]
fn an_unflushed_dedup_log_is_merged() {
    let m = members("zfs-fdtl", 1);
    let Some(s) = Scratch::new("fdtl", &refs(&m), "rffdl") else {
        return;
    };
    {
        let mut fs = s.open_rw();
        fs.delete("/same1.bin", false).unwrap();
    }
    s.judge("after merging the log and dropping one reference");
    {
        let fs = s.open_ro();
        let it = manifest("zfs-fdtl")
            .unwrap()
            .into_iter()
            .find(|i| i.path == "same2.bin")
            .unwrap();
        assert_eq!(sha(&read_stepped(&fs, "/same2.bin")), it.hash);
    }
    {
        let mut fs = s.open_rw();
        fs.delete("/same2.bin", false).unwrap();
        fs.delete("/same3.bin", false).unwrap();
    }
    s.judge("after dropping the last references");
}

// ---- device rebuild ------------------------------------------------------------------

#[test]
fn a_finished_rebuild_leaves_a_writable_pool() {
    // The old member was detached after the rebuild: images 0 and 2 remain.
    let m = vec!["zfs-rb-0.img".to_string(), "zfs-rb-2.img".to_string()];
    read_named(&m, "zfs-rb");
    write_named("rb", &m, "rfrb", "zfs-rb");
}

// ---- allocation classes -------------------------------------------------------------

#[test]
fn small_blocks_and_metadata_go_to_the_special_vdev() {
    let Some(s) = Scratch::new(
        "spc",
        &["zfs-cl-0.img", "zfs-cl-1.img", "zfs-cl-2.img"],
        "rfcl",
    ) else {
        return;
    };
    {
        let mut fs = s.open_rw();
        for i in 0..30u64 {
            let d = noise(100 + i, 4_000 + i as usize);
            fs.write_from(&format!("/small{i}.bin"), d.len() as u64, &mut &d[..])
                .unwrap();
        }
        let big = noise(5, 900_000);
        fs.write_from("/big-after.bin", big.len() as u64, &mut &big[..]).unwrap();
    }
    s.judge("after small and large files");
    let fs = s.open_ro();
    assert_eq!(read_stepped(&fs, "/small7.bin"), noise(107, 4_007));
    assert_eq!(read_stepped(&fs, "/big-after.bin"), noise(5, 900_000));
}

// ---- redacted datasets ------------------------------------------------------------------

/// `zfs-rd.redacted` lists (one path a line, below the pool root) the files
/// whose blocks the redaction list covers. A kernel that receives a redacted
/// stream processes the redaction records as frees (`receive_redact` in
/// dmu_recv.c), so the received snapshot holds those ranges as holes, with
/// the size the file had: they read as zeros, not as an error (the BP type
/// "redacted" that answers EIO is only made by `dmu_redact`, never by a
/// receive). The other files read as the manifest says; the redacted
/// dataset itself is never written (next test).
#[test]
fn redacted_ranges_of_a_received_dataset_read_as_holes() {
    let m = members("zfs-rd", 1);
    let Some(paths) = fixture(&refs(&m)) else {
        return;
    };
    let Ok(list) = std::fs::read_to_string(fixtures().join("zfs-rd.redacted")) else {
        eprintln!("skipping: zfs-rd.redacted missing");
        crate::strict::missing("zfs-rd.redacted");
        return;
    };
    let fs = open_ro(&paths);
    let mut seen = 0;
    for p in list.lines().filter(|l| !l.is_empty()) {
        let (_, _, _, _, size) = fs.stat(p).unwrap_or_else(|e| panic!("stat {p}: {e}"));
        assert!(size > 0, "{p}: no size");
        let data = read_stepped(&fs, p);
        assert_eq!(data.len() as u64, size, "{p}: length");
        assert!(data.iter().all(|&b| b == 0), "{p}: redacted ranges are holes");
        seen += 1;
    }
    assert!(seen > 0, "no redacted file listed");
    // The files that were sent are intact.
    let c = compare(&fs, "/", "zfs-rd", &["recv"]);
    assert!(c >= 5, "only {c} entries compared");
}

#[test]
fn a_redacted_dataset_is_not_written() {
    let m = members("zfs-rd", 1);
    let Some(s) = Scratch::new("rd", &refs(&m), "rfrd") else {
        return;
    };
    let Ok(list) = std::fs::read_to_string(fixtures().join("zfs-rd.redacted")) else {
        return;
    };
    let Some(first) = list.lines().find(|l| !l.is_empty()) else {
        return;
    };
    // The dataset that holds the redacted file refuses changes.
    let dir = first.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
    let mut fs = s.open_rw();
    let r = fs.make_dir(&format!("{}/not-here", dir.trim_end_matches('/')));
    assert!(r.is_err(), "a redacted dataset took a change");
}
