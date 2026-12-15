//! Integration tests for the btrfs read/write engine.
//!
//! Skipped automatically when the fixture image is missing; build it with
//! `tools/make_test_images.sh` (needs btrfs-progs). When `btrfs check` is on
//! the PATH, every write is validated against it — the same oracle used in
//! development.

use std::path::PathBuf;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

fn fixture(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    if p.exists() {
        Some(p)
    } else {
        crate::strict::missing(name);
        None
    }
}

fn scratch(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("rawfsmanager-{name}-{}", std::process::id()));
    p
}

fn oracle_ok(img: &PathBuf) -> bool {
    crate::verdict::judge("btrfs", img).is_ok()
}

#[test]
fn btrfs_read_and_write_roundtrip() {
    let Some(src) = fixture("btrfs.img") else {
        eprintln!("skipping: fixture fixtures/btrfs.img missing (run tools/make_test_images.sh)");
        return;
    };
    let img = scratch("btrfs");
    std::fs::copy(&src, &img).expect("copy fixture");
    assert!(oracle_ok(&img), "fixture must be clean before writes");

    // --- read: list and read a file ---
    {
        let s = FileSource::open(img.to_str().unwrap()).expect("open");
        let fs = BtrfsFs::open(Box::new(s), 0).expect("open btrfs");
        let entries = fs.list("/").expect("list");
        assert!(entries.iter().any(|e| e.name == "leiame.txt"));
        let data = fs.read_file_all("/leiame.txt", 1 << 20).expect("read");
        assert!(!data.is_empty());
    }

    // --- write: mkdir + inline + regular extents + delete ---
    {
        let s = FileSource::open_rw(img.to_str().unwrap()).expect("open rw");
        let mut fs = BtrfsFs::open_with_opts(Box::new(s), 0, &OpenOptions { writable: true })
            .expect("open btrfs rw");
        fs.make_dir("/test-dir").expect("mkdir");
        fs.write_file("/test-dir/inline.txt", b"inline data round trip")
            .expect("write inline");
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs.write_file("/test-dir/big.bin", &big)
            .expect("write regular");
        fs.delete("/leiame.txt", false).expect("delete file");
        fs.delete("/test-dir", true).expect("delete dir");
    }

    // --- read back through a fresh handle ---
    {
        let s = FileSource::open(img.to_str().unwrap()).expect("reopen");
        let fs = BtrfsFs::open(Box::new(s), 0).expect("reopen btrfs");
        let entries = fs.list("/").expect("list");
        assert!(!entries.iter().any(|e| e.name == "leiame.txt"));
        assert!(!entries.iter().any(|e| e.name == "test-dir"));
    }

    // --- oracle: btrfs check must stay clean ---
    assert!(oracle_ok(&img), "btrfs check failed after write operations");

    let _ = std::fs::remove_file(&img);
}

#[test]
fn btrfs_write_refuses_read_only_source() {
    let Some(src) = fixture("btrfs.img") else {
        eprintln!("skipping: fixture fixtures/btrfs.img missing");
        return;
    };
    let s = FileSource::open(src.to_str().unwrap()).expect("open");
    let mut fs = BtrfsFs::open_with_opts(Box::new(s), 0, &OpenOptions { writable: false })
        .expect("open read-only");
    assert!(fs.write_file("/nope.txt", b"x").is_err());
    assert!(fs.make_dir("/nope").is_err());
}
