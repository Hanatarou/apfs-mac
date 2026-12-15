//! What the reader returns, compared with what the Linux kernel wrote.
//! Skipped without btrfs-progs or without the right to mount (root).

use std::path::Path;
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::BtrfsFs;
use rawfscore::fs_core::FileSystem;

use crate::btrfs_safety::Image;

fn noise(len: usize, mut seed: u32) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed >> 8) as u8
        })
        .collect()
}

fn text(len: usize) -> Vec<u8> {
    (0..)
        .flat_map(|i: u32| format!("line {i} of a file that compresses well\n").into_bytes())
        .take(len)
        .collect()
}

/// Files of every shape: inline, compressed, overwritten in the middle (items
/// that start inside an extent), preallocated, sparse and incompressible.
fn fill(dir: &Path) {
    use std::io::{Seek, SeekFrom, Write};
    std::fs::write(dir.join("tiny"), b"hello").unwrap();
    std::fs::write(dir.join("inline"), text(1500)).unwrap();
    std::fs::write(dir.join("text"), text(900_000)).unwrap();
    std::fs::write(dir.join("noise"), noise(700_000, 7)).unwrap();
    for (name, base) in [("patched", noise(600_000, 9)), ("patchedz", text(600_000))] {
        std::fs::write(dir.join(name), base).unwrap();
        let _ = Command::new("sync").status();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join(name))
            .unwrap();
        f.seek(SeekFrom::Start(40_960)).unwrap();
        f.write_all(&noise(8192, 11)).unwrap();
    }
    let ok = Command::new("fallocate")
        .args(["-l", "300000"])
        .arg(dir.join("prealloc"))
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("prealloc"))
        .unwrap();
    f.seek(SeekFrom::Start(100_000)).unwrap();
    f.write_all(b"in the middle").unwrap();
    let mut s = std::fs::File::create(dir.join("sparse")).unwrap();
    s.seek(SeekFrom::Start(500_000)).unwrap();
    s.write_all(b"tail").unwrap();
    for i in 0..400 {
        std::fs::write(dir.join(format!("many-{i:04}")), format!("{i}")).unwrap();
    }
}

fn compare(image: &Image, expected: &[(String, Vec<u8>)], what: &str) {
    let src = FileSource::open(image.path().to_str().unwrap()).unwrap();
    let fs = BtrfsFs::open(Box::new(src), 0).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(fs.list("/").unwrap().len(), expected.len(), "{what}");
    for (name, want) in expected {
        let path = format!("/{name}");
        let mut got = Vec::new();
        // An odd step, to start in the middle of sectors and extents.
        let mut buf = vec![0u8; 70_001];
        loop {
            let n = fs
                .read_file(&path, got.len() as u64, &mut buf)
                .unwrap_or_else(|e| panic!("{what} {name}: {e}"));
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), want.len(), "{what} {name}: size");
        let bad = got.iter().zip(want).position(|(a, b)| a != b);
        assert_eq!(bad, None, "{what} {name}: first difference");
    }
}

fn snapshot_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn reads_every_checksum_and_compression() {
    let cases = [
        ("crc32c", ""),
        ("crc32c", ",compress-force=zlib"),
        ("crc32c", ",compress-force=lzo"),
        ("crc32c", ",compress-force=zstd"),
        ("xxhash", ""),
        ("sha256", ",compress=zstd"),
        ("blake2", ""),
    ];
    for (i, (csum, options)) in cases.into_iter().enumerate() {
        let Some(image) = Image::new(&format!("read{i}"), 256, &["--csum", csum]) else {
            return;
        };
        let expected = image
            .mounted(options, |dir| {
                fill(dir);
                let _ = Command::new("sync").status();
                snapshot_of(dir)
            })
            .expect("mount");
        compare(&image, &expected, &format!("{csum}{options}"));
    }
}

#[test]
fn damaged_data_is_reported() {
    let Some(image) = Image::new("damaged", 256, &["-d", "single"]) else {
        return;
    };
    let content = noise(200_000, 3);
    image
        .mounted("", |dir| std::fs::write(dir.join("f"), &content).unwrap())
        .expect("mount");
    let mut raw = std::fs::read(image.path()).unwrap();
    let at = raw
        .windows(64)
        .position(|w| w == &content[8192..8256])
        .expect("data on disk");
    raw[at] ^= 0xFF;
    std::fs::write(image.path(), raw).unwrap();
    let src = FileSource::open(image.path().to_str().unwrap()).unwrap();
    let fs = BtrfsFs::open(Box::new(src), 0).unwrap();
    let error = fs.read_file_all("/f", 1 << 20).expect_err("damaged");
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
}
