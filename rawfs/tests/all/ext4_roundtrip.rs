//! Integration tests for the ext4 read/write engine.
//!
//! Skipped automatically when the fixture image is missing; build it with
//! `tools/make_test_images.sh` (needs e2fsprogs). When `e2fsck` is on the
//! PATH, every write is additionally validated against it.

use std::path::PathBuf;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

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

#[test]
fn ext4_read_and_write_roundtrip() {
    let Some(src) = fixture("ext4.img") else {
        eprintln!("skipping: fixture fixtures/ext4.img missing (run tools/make_test_images.sh)");
        return;
    };
    let img = scratch("ext4");
    std::fs::copy(&src, &img).expect("copy fixture");

    // --- read: list the root and read a file back ---
    {
        let s = FileSource::open(img.to_str().unwrap()).expect("open");
        let fs = Ext4Fs::open(
            Box::new(s),
            0,
            &OpenOptions {
                allow_dirty: false,
                writable: false,
            },
        )
        .expect("open ext4");
        let entries = fs.list("/").expect("list");
        assert!(
            entries.iter().any(|e| e.name == "leiame.txt"),
            "demo file missing"
        );
        let data = fs.read_file_all("/leiame.txt", 1 << 20).expect("read");
        assert!(!data.is_empty());
    }

    // --- write: mkdir + put + delete ---
    {
        let s = FileSource::open_rw(img.to_str().unwrap()).expect("open rw");
        let mut fs = Ext4Fs::open(
            Box::new(s),
            0,
            &OpenOptions {
                allow_dirty: false,
                writable: true,
            },
        )
        .expect("open ext4 rw");
        fs.make_dir("/test-dir").expect("mkdir");
        fs.write_file("/test-dir/hello.txt", b"hello from Raw FS Manager")
            .expect("write");
        fs.delete("/leiame.txt", false).expect("delete");
        let entries = fs.list("/").expect("list");
        assert!(!entries.iter().any(|e| e.name == "leiame.txt"));
    }

    // --- read back through a fresh handle ---
    {
        let s = FileSource::open(img.to_str().unwrap()).expect("reopen");
        let fs = Ext4Fs::open(
            Box::new(s),
            0,
            &OpenOptions {
                allow_dirty: false,
                writable: false,
            },
        )
        .expect("reopen ext4");
        let data = fs
            .read_file_all("/test-dir/hello.txt", 1 << 20)
            .expect("read back");
        assert_eq!(data, b"hello from Raw FS Manager");
        let _ = fs.list("/test-dir").expect("list dir");
    }

    // --- oracle: the verdict module (e2fsck, cached by image hash) ---
    crate::verdict::assert_clean("ext4", &img, "after ext4 writes");

    let _ = std::fs::remove_file(&img);
}
