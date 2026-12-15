//! Disk images (`rawfscore::imaging`): a copy of a file used as a device, the
//! bytes and the SHA-256 that come out, a split image read back as one source,
//! the refusal to write over the source, and a cancelled copy that leaves no
//! file. The Windows volume locks (`volume_lock`) are only exercised for what
//! they must do without a device: nothing.

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rawfscore::app::Progress;
use rawfscore::disk::{DiskSource, FileSource, read_exact_at};
use rawfscore::imaging::{ImageError, ImageOptions, create_image};
use rawfscore::volume_lock;
use sha2::{Digest, Sha256};

struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Work {
        let dir = std::env::temp_dir().join(format!("rawfs-imaging-it-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("work dir");
        Work(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample(n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = (0..n).map(|i| ((i * 131 + i / 13) % 253) as u8).collect();
    // Zeros in the middle: skipped in a sparse image, still in the data.
    let (a, b) = (n / 3, n / 3 + 300_000);
    v[a..b.min(n)].fill(0);
    v
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_volume_range_is_copied_with_its_hash_and_verified() {
    let w = Work::new("range");
    let data = sample(3_500_000);
    let src = w.file("disk.img");
    std::fs::write(&src, &data).expect("source");
    let dest = w.file("copy.img");
    let (base, len) = (65_536u64, 2_000_000u64);
    let opts = ImageOptions { verify: true, split_mib: 0 };
    let r = create_image(&src, base, len, &dest, &opts, &Progress::default()).expect("image");
    let want = &data[base as usize..(base + len) as usize];
    assert_eq!(std::fs::read(&dest).expect("image file"), want);
    assert_eq!(r.sha256, hex(&Sha256::digest(want)));
    assert_eq!(r.verified, Some(true));
    assert_eq!(r.bad_sectors, 0);
    assert!(!std::path::Path::new(&format!("{dest}.part")).exists());
}

#[test]
fn a_whole_source_with_len_zero() {
    let w = Work::new("whole");
    let data = sample(1_234_567);
    let src = w.file("a.img");
    std::fs::write(&src, &data).expect("source");
    let dest = w.file("b.img");
    let r = create_image(&src, 0, 0, &dest, &ImageOptions::default(), &Progress::default()).expect("image");
    assert_eq!(r.bytes, data.len() as u64);
    assert_eq!(std::fs::read(&dest).expect("image file"), data);
}

#[test]
fn split_parts_open_as_one_source_and_replace_older_parts() {
    let w = Work::new("split");
    let data = sample(3_300_000);
    let src = w.file("s.img");
    std::fs::write(&src, &data).expect("source");
    let dest = w.file("out.img");
    // An older, longer split image of the same name: its tail must not survive.
    for i in 1..=6 {
        std::fs::write(format!("{dest}.{i:03}"), b"old").expect("old part");
    }
    let opts = ImageOptions { verify: true, split_mib: 1 };
    let r = create_image(&src, 0, 0, &dest, &opts, &Progress::default()).expect("image");
    assert_eq!(r.files.len(), 4);
    assert!(!std::path::Path::new(&format!("{dest}.005")).exists());
    let read = FileSource::open(&format!("{dest}.001")).expect("open the first part");
    assert_eq!(read.size().expect("size"), data.len() as u64);
    let mut back = vec![0u8; data.len()];
    read_exact_at(&read, 0, &mut back).expect("read all");
    assert_eq!(back, data);
    // A split image is read-only.
    assert!(FileSource::open_rw(&format!("{dest}.001")).is_err());
}

#[test]
fn the_image_is_refused_over_its_own_source() {
    let w = Work::new("same");
    let src = w.file("x.img");
    std::fs::write(&src, vec![7u8; 100_000]).expect("source");
    let err = create_image(&src, 0, 0, &src, &ImageOptions::default(), &Progress::default())
        .expect_err("must refuse");
    assert!(matches!(err, ImageError::SameFile), "{err}");
    assert_eq!(std::fs::read(&src).expect("source"), vec![7u8; 100_000]);
}

#[test]
fn a_cancelled_copy_keeps_no_file() {
    let w = Work::new("cancel");
    let src = w.file("c.img");
    std::fs::write(&src, sample(2_000_000)).expect("source");
    let dest = w.file("c-copy.img");
    let p = Progress::default();
    p.cancel.store(true, Ordering::Relaxed);
    let r = create_image(&src, 0, 0, &dest, &ImageOptions { verify: true, split_mib: 1 }, &p)
        .expect("a cancel is not an error");
    assert!(r.cancelled);
    let left: Vec<_> = std::fs::read_dir(&w.0).expect("dir").flatten().map(|e| e.file_name()).collect();
    assert_eq!(left.len(), 1, "{left:?}");
}

#[test]
fn a_range_outside_the_source_is_an_error() {
    let w = Work::new("range-err");
    let src = w.file("r.img");
    std::fs::write(&src, vec![1u8; 4096]).expect("source");
    let err = create_image(&src, 2048, 4096, &w.file("o.img"), &ImageOptions::default(), &Progress::default())
        .expect_err("outside");
    assert!(matches!(err, ImageError::BadRange(_)), "{err}");
}

#[test]
fn volume_locks_need_nothing_for_image_files() {
    let w = Work::new("locks");
    let img = w.file("v.img");
    std::fs::write(&img, vec![0u8; 4096]).expect("image");
    assert_eq!(volume_lock::acquire(&img, 0, 0).ok(), Some(0));
    assert_eq!(volume_lock::held_count(), 0);
    assert!(volume_lock::in_use(&img, 0, 0).is_empty());
    volume_lock::release_all();
}
