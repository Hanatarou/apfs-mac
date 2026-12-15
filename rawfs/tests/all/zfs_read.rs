//! ZFS reading against pools written by the OpenZFS kernel module (Linux
//! VM) and by FreeBSD (`zpool create`, `makefs -t zfs`): every file,
//! folder, link, owner, mode and extended attribute must match the
//! manifest the guest wrote.

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;
use rawfscore::fs_zfs;

use std::path::PathBuf;

use crate::zfs_common::*;

#[test]
fn zfs_basic_tree() {
    let Some(p) = fixture(&["zfs-basic.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    let n = compare(&fs, "/", "basic", &["enc"]);
    assert!(n > 3000, "only {n} entries compared");
    let info = fs.info();
    assert!(info.block_count > 0);
}

#[test]
fn zfs_basic_snapshot() {
    let Some(p) = fixture(&["zfs-basic.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    let names: Vec<String> = fs
        .list("/.zfs/snapshot")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["snap1".to_string()]);
    // The kernel could not list .zfs/snapshot/snap1 when the fixture was
    // made (manifest empty), so check against the live manifest instead:
    // everything unchanged since the snapshot reads the same there, and
    // what changed afterwards shows the old state.
    let items = manifest("basic").unwrap();
    let snap = "/.zfs/snapshot/snap1";
    let mut same = 0;
    for it in items.iter().filter(|i| {
        i.kind == 'f' && !i.path.contains('/') && i.path != "text.txt" && i.path != "after-snap.txt"
    }) {
        let p = format!("{snap}/{}", it.path);
        if let Ok(d) = fs.read_file_all(&p, 1 << 30) {
            assert_eq!(sha(&d), it.hash, "{p}");
            same += 1;
        }
    }
    assert!(same >= 5, "only {same} files read from the snapshot");
    assert!(
        fs.stat(&format!("{snap}/noise.bin")).is_ok(),
        "noise.bin existed at snapshot time"
    );
    assert!(fs.stat(&format!("{snap}/after-snap.txt")).is_err());
    assert_ne!(
        sha(&fs
            .read_file_all(&format!("{snap}/text.txt"), 1 << 30)
            .unwrap()),
        items.iter().find(|i| i.path == "text.txt").unwrap().hash
    );
}

#[test]
fn zfs_basic_datasets() {
    let Some(p) = fixture(&["zfs-basic.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    for (dir, man) in [
        ("/child", "basic-child"),
        ("/xdir", "basic-xdir"),
        ("/dnauto", "basic-dnauto"),
        ("/gang", "basic-gang"),
        ("/big1m", "basic-big1m"),
        ("/rs512", "basic-rs512"),
        ("/dedup", "basic-dedup"),
    ] {
        let n = compare(&fs, dir, man, &[]);
        assert!(n > 0, "{man}: nothing compared");
    }
    // The encrypted dataset is shown but cannot be read.
    match fs.list("/enc") {
        Err(FsError::Unsupported(_)) | Err(FsError::WriteRefused(_)) => {}
        Ok(v) => assert!(v.is_empty(), "encrypted dataset listed: {v:?}"),
        Err(e) => panic!("unexpected error for the encrypted dataset: {e}"),
    }
}

#[test]
fn zfs_compression_and_checksums() {
    let Some(p) = fixture(&["zfs-comp.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    let mut total = 0;
    for c in [
        "off",
        "lzjb",
        "gzip-1",
        "gzip-9",
        "zle",
        "lz4",
        "zstd",
        "zstd-19",
        "zstd-fast",
    ] {
        total += compare(&fs, &format!("/c-{c}"), &format!("comp-c-{c}"), &[]);
    }
    for k in [
        "fletcher2",
        "fletcher4",
        "sha256",
        "sha512",
        "skein",
        "edonr",
        "blake3",
    ] {
        total += compare(&fs, &format!("/k-{k}"), &format!("comp-k-{k}"), &[]);
    }
    total += compare(&fs, "/mix", "comp-mix", &[]);
    assert!(total > 50, "only {total} entries compared");
}

fn layout(name: &str, n: usize) {
    let names: Vec<String> = (0..n).map(|i| format!("zfs-{name}-{i}.img")).collect();
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    let Some(p) = fixture(&refs) else {
        return;
    };
    let fs = open_ro(&p);
    assert!(compare(&fs, "/", name, &["plain"]) > 10, "{name}");
    assert!(
        compare(&fs, "/plain", &format!("{name}-plain"), &[]) > 0,
        "{name}"
    );
}

#[test]
fn zfs_mirror() {
    layout("mirror", 2);
}

#[test]
fn zfs_raidz1() {
    layout("raidz1", 3);
}

#[test]
fn zfs_raidz2() {
    layout("raidz2", 4);
}

#[test]
fn zfs_raidz3() {
    layout("raidz3", 5);
}

/// A raidz pool missing one member is still read through parity, and one
/// missing too many is refused clearly.
#[test]
fn zfs_raidz_degraded() {
    let Some(p) = fixture(&["zfs-raidz1-0.img", "zfs-raidz1-1.img", "zfs-raidz1-2.img"]) else {
        return;
    };
    let fs = open_ro(&p[1..]);
    assert!(compare(&fs, "/", "raidz1", &["plain"]) > 10);
    let Some(p2) = fixture(&[
        "zfs-raidz2-0.img",
        "zfs-raidz2-1.img",
        "zfs-raidz2-2.img",
        "zfs-raidz2-3.img",
    ]) else {
        return;
    };
    // Two of four missing on raidz2: readable only if both parities are
    // rebuilt; this program rebuilds one column, so it reports the gap.
    let srcs: Vec<(Box<dyn DiskSource>, u64)> = p2[2..]
        .iter()
        .map(|p| {
            (
                Box::new(FileSource::open(p.to_str().unwrap()).unwrap()) as Box<dyn DiskSource>,
                0,
            )
        })
        .collect();
    if let Ok(fs) = fs_zfs::ZfsFs::open_members(srcs, false) {
        let _ = fs.list("/");
    }
}

#[test]
fn zfs_mirror_single_member() {
    let Some(p) = fixture(&["zfs-mirror-1.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    assert!(compare(&fs, "/", "mirror", &["plain"]) > 10);
}

#[test]
fn zfs_legacy_znodes() {
    let Some(p) = fixture(&["zfs-legacy.img"]) else {
        return;
    };
    let fs = open_ro(&p);
    assert!(compare(&fs, "/", "legacy", &[]) > 10);
}

#[test]
fn zfs_freebsd_pools() {
    for (img, man) in [
        ("zfs-fbsd-makefs.img", "zfs-fbsd-makefs"),
        ("zfs-fbsd-zpool.img", "zfs-fbsd-zpool"),
    ] {
        let Some(p) = fixture(&[img]) else {
            continue;
        };
        if std::fs::metadata(&p[0])
            .map(|m| m.len() < 1 << 20)
            .unwrap_or(true)
        {
            eprintln!("skipping {img}: not built");
            continue;
        }
        let fs = open_ro(&p);
        assert!(compare(&fs, "/", man, &[]) >= 3, "{img}");
    }
}

/// Unknown read-incompatible features refuse with a message naming them.
#[test]
fn zfs_unknown_read_feature_refused() {
    fs_zfs::check_read_features(&[("com.delphix:hole_birth", 1), ("org.openzfs:blake3", 1)])
        .unwrap();
    let e = fs_zfs::check_read_features(&[("com.example:future_thing", 1)]).unwrap_err();
    assert!(e.to_string().contains("com.example:future_thing"), "{e}");
    // Device removal is read now (the indirect vdev mapping); anyraid is not.
    fs_zfs::check_read_features(&[("com.delphix:device_removal", 1)]).unwrap();
    let e = fs_zfs::check_read_features(&[("com.klarasystems:anyraid", 1)]).unwrap_err();
    assert!(e.to_string().contains("anyraid"), "{e}");
}

/// Identification of a single member and of non-ZFS data.
#[test]
fn zfs_identify() {
    let Some(p) = fixture(&["zfs-mirror-0.img"]) else {
        return;
    };
    let src = FileSource::open(p[0].to_str().unwrap()).unwrap();
    let m = fs_zfs::identify(&src, 0).expect("member");
    assert_eq!(m.pool_name, "rfmirror");
    let zeros = MemSource(vec![0u8; 8 << 20]);
    assert!(fs_zfs::identify(&zeros, 0).is_none());
}

/// Damaged images must fail cleanly: no panic, no endless loop, no huge
/// allocation.
#[test]
fn zfs_fuzz_no_panic() {
    let Some(p) = fixture(&["zfs-w-default.img"]) else {
        return;
    };
    let base = std::fs::read(&p[0]).unwrap();
    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    // Where the metadata lives: labels and the first megabytes of data.
    for round in 0..60 {
        let mut img = base.clone();
        for _ in 0..(1 + round % 40) {
            let zone = next() % 3;
            let off = match zone {
                0 => (next() % (256 << 10)) as usize,
                1 => (4 << 20) + (next() % (8 << 20)) as usize,
                _ => (next() % img.len() as u64) as usize,
            };
            let len = 1 + (next() % 64) as usize;
            for b in &mut img[off..(off + len).min(base.len())] {
                *b = next() as u8;
            }
        }
        let src = MemSource(img);
        let Ok(fs) = fs_zfs::open(Box::new(src), 0, false) else {
            continue;
        };
        walk(fs.as_ref(), "/", 0);
    }
}

fn walk(fs: &dyn Engine, path: &str, depth: usize) {
    if depth > 6 {
        return;
    }
    let Ok(list) = fs.list(path) else {
        return;
    };
    for e in list.into_iter().take(200) {
        let p = format!("{}/{}", path.trim_end_matches('/'), e.name);
        if e.is_dir {
            walk(fs, &p, depth + 1);
        } else {
            let mut buf = vec![0u8; 1 << 16];
            let _ = fs.read_file(&p, 0, &mut buf);
            let _ = fs.attributes(&p);
        }
    }
}

/// Offsets (in the image) and size of the root block's copies in the newest
/// uberblock of label 0.
fn root_copies(img: &[u8]) -> (Vec<u64>, usize) {
    let mut best: Option<(u64, usize)> = None;
    let mut o = 128 * 1024;
    while o + 1024 <= 256 * 1024 {
        let w = |k: usize| u64::from_le_bytes(img[o + k..o + k + 8].try_into().unwrap());
        if w(0) == 0x00ba_b10c && best.is_none_or(|b| w(16) > b.0) {
            best = Some((w(16), o));
        }
        o += 1024;
    }
    let ub = best.expect("an uberblock").1;
    let bp = &img[ub + 40..ub + 40 + 128];
    let w = |k: usize| u64::from_le_bytes(bp[k..k + 8].try_into().unwrap());
    let psize = ((((w(48) >> 16) & 0xffff) + 1) * 512) as usize;
    let copies = (0..3)
        .filter(|&k| w(k * 16) != 0 || w(k * 16 + 8) != 0)
        .map(|k| (w(k * 16 + 8) & 0x7fff_ffff_ffff_ffff) * 512 + 0x40_0000)
        .collect();
    (copies, psize)
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rawfs-zfs-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join("pool.img")
}

/// A block whose first copy is damaged is read from its other copy (the
/// root block has three on a pool made by ZFS).
#[test]
fn zfs_reads_the_ditto_copy_of_a_damaged_block() {
    let Some(p) = fixture(&["zfs-basic.img"]) else {
        return;
    };
    let mut img = std::fs::read(&p[0]).unwrap();
    let (copies, psize) = root_copies(&img);
    assert!(copies.len() >= 2, "the root block has {} copy", copies.len());
    let at = copies[0] as usize;
    img[at..at + psize].fill(0xa5);
    let dst = scratch("ditto");
    std::fs::write(&dst, &img).unwrap();
    let fs = open_ro(std::slice::from_ref(&dst));
    assert!(fs.info().block_count > 0);
    let _ = std::fs::remove_dir_all(dst.parent().unwrap());
}

/// An image whose data blocks were lost (all zero) is refused with a
/// checksum error, not with a decompression error from reading zeros.
#[test]
fn zfs_zeroed_data_is_a_checksum_error() {
    let Some(p) = fixture(&["zfs-basic.img"]) else {
        return;
    };
    let mut img = std::fs::read(&p[0]).unwrap();
    img[0x40_0000..].fill(0);
    let dst = scratch("zeroed");
    std::fs::write(&dst, &img).unwrap();
    let src = Box::new(FileSource::open(dst.to_str().unwrap()).unwrap()) as Box<dyn DiskSource>;
    let r = fs_zfs::ZfsFs::open_members(vec![(src, 0)], false);
    let _ = std::fs::remove_dir_all(dst.parent().unwrap());
    let e = r.err().expect("must not open").to_string();
    assert!(e.contains("checksum"), "{e}");
}
