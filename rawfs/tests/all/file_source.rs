//! Integration tests for the raw source layer (`FileSource`).
//!
//! These cover the size-detection ladder in `finish()`: regular files take
//! the metadata path, and the fallbacks (device ioctl on Windows, seek) must
//! keep working for anything metadata does not answer. Raw device handles
//! cannot be exercised on a Linux CI host, but the ladder is shared code:
//! a regular file exercises `open`/`open_rw`/`read_at`/`write_at` end to end.

use std::io::Write;

use rawfscore::disk::{DiskSource, FileSource};

/// The pattern written to the image, and how many times: the file size is
/// derived from both, so changing the text never breaks the size checks.
const BLOCK: &[u8] = b"RawFSManager-source-test-0123456789ABCDEF";
const REPEATS: u64 = 1598;

fn scratch(name: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("rawfsmanager-{name}-{}", std::process::id()));
    p
}

#[test]
fn file_source_size_and_positions() {
    let img = scratch("source");
    {
        let mut f = std::fs::File::create(&img).expect("create");
        // 64 KiB pattern so reads at the tail prove real positioning.
        for _ in 0..REPEATS {
            f.write_all(BLOCK).expect("write pattern");
        }
        f.write_all(b"tail").expect("write tail");
        f.sync_all().expect("sync");
    }
    let expected = REPEATS * BLOCK.len() as u64 + 4;

    // --- read-only open: size and absolute reads ---
    let src = FileSource::open(img.to_str().unwrap()).expect("open");
    assert_eq!(
        src.size().expect("size"),
        expected,
        "size via metadata path"
    );

    let mut buf = [0u8; 4];
    let n = src.read_at(expected - 4, &mut buf).expect("read tail");
    assert_eq!(n, 4);
    assert_eq!(&buf, b"tail");
    let n = src.read_at(0, &mut buf).expect("read head");
    assert_eq!(n, 4);
    assert_eq!(&buf, b"RawF");
    // read past EOF returns 0, not an error
    let n = src
        .read_at(expected + 1024, &mut buf)
        .expect("read past eof");
    assert_eq!(n, 0);
    assert!(!src.writable());
    drop(src);

    // --- open_rw: writable, absolute writes stick ---
    let src = FileSource::open_rw(img.to_str().unwrap()).expect("open rw");
    assert!(src.writable());
    src.write_at(expected - 4, b"TAIN").expect("write tail");
    let mut back = [0u8; 4];
    src.read_at(expected - 4, &mut back).expect("read back");
    assert_eq!(&back, b"TAIN");
    drop(src);

    // --- reopen read-only: the write is really there ---
    let src = FileSource::open(img.to_str().unwrap()).expect("reopen");
    let mut back = [0u8; 4];
    src.read_at(expected - 4, &mut back).expect("read back");
    assert_eq!(&back, b"TAIN");
    drop(src);

    let _ = std::fs::remove_file(&img);
}

#[test]
fn file_source_missing_path_is_a_clean_error() {
    let img = scratch("does-not-exist");
    let _ = std::fs::remove_file(&img);
    let err = match FileSource::open(img.to_str().unwrap()) {
        Err(e) => e,
        Ok(_) => panic!("missing path must fail"),
    };
    assert_eq!(err.raw_os_error(), Some(2), "os error 2 = path not found");
}

#[test]
fn read_cache_serves_blocks_and_forgets_on_write() {
    let img = scratch("cache");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&img, &data).expect("write");
    let path = img.to_string_lossy().into_owned();
    let src = FileSource::open(&path).expect("open").cached(true);
    // Small reads inside a block, across blocks and at the end.
    for (off, len) in [
        (0usize, 100usize),
        (65_530, 20),
        (131_000, 5_000),
        (299_990, 50),
    ] {
        let mut buf = vec![0u8; len];
        let n = src.read_at(off as u64, &mut buf).expect("read");
        let want = len.min(data.len() - off);
        assert_eq!(n, want, "offset {off}");
        assert_eq!(&buf[..n], &data[off..off + n], "offset {off}");
    }
    // Asked again, from the cache, with the same answer.
    let mut again = vec![0u8; 5_000];
    assert_eq!(src.read_at(131_000, &mut again).expect("read"), 5_000);
    assert_eq!(&again[..], &data[131_000..136_000]);
    // A write through another handle must not leave the old bytes behind.
    let rw = FileSource::open_rw(&path).expect("rw");
    rw.write_at(131_100, b"NEW-BYTES").expect("write");
    let mut after = vec![0u8; 5_000];
    src.read_at(131_000, &mut after).expect("read");
    assert_eq!(&after[100..109], b"NEW-BYTES");
    let _ = std::fs::remove_file(img);
}
