//! Zoned btrfs (`mkfs.btrfs -O zoned`, zones emulated on a regular file):
//! space is only handed out at the end of a block group, new chunks are one
//! whole zone per stripe on a zone boundary, and nothing is ever reused
//! below the last used byte. Judged by `btrfs check --check-data-csum`.

use std::path::{Path, PathBuf};

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

use crate::btrfs_squota::tool;

fn open(img: &Path) -> BtrfsFs {
    let s = FileSource::open_rw(img.to_str().unwrap()).expect("open image");
    BtrfsFs::open_with_opts(Box::new(s), 0, &OpenOptions { writable: true }).expect("open btrfs")
}

fn check(img: &Path, when: &str) {
    let o = tool("btrfs")
        .args(["check", "--check-data-csum"])
        .arg(img)
        .output()
        .expect("btrfs check");
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{when}: btrfs check:\n{text}");
}

fn data(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

/// A zoned volume (emulated zones of 256 MiB) with a few files.
pub fn image(name: &str, feature: &str) -> Option<PathBuf> {
    if !crate::btrfs_squota::tools() {
        eprintln!("skipping: btrfs-progs missing");
        crate::strict::missing("btrfs-progs");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("rawfs-zn-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("top.txt"), b"top").unwrap();
    std::fs::write(dir.join("mid.bin"), data(500_000, 3)).unwrap();
    let img = dir.with_extension("img");
    let f = std::fs::File::create(&img).unwrap();
    f.set_len(4 << 30).unwrap();
    drop(f);
    // mkfs refuses --rootdir on a zoned volume: the files go in afterwards
    let o = tool("mkfs.btrfs")
        .args(["-q", "-f", "-O", feature])
        .arg(&img)
        .output()
        .expect("mkfs.btrfs");
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr).to_string();
        eprintln!("skipping: mkfs.btrfs -O {feature}: {e}");
        crate::strict::missing("btrfs-progs with zoned support");
        return None;
    }
    let _ = std::fs::remove_dir_all(&dir);
    {
        let mut fs = open(&img);
        fs.write_file("/top.txt", b"top").unwrap();
        fs.write_file("/mid.bin", &data(500_000, 3)).unwrap();
    }
    Some(img)
}

#[test]
fn a_zoned_volume_is_written_in_order_and_survives_check() {
    let Some(img) = image("main", "zoned") else { return };
    check(&img, "fixture");
    {
        let mut fs = open(&img);
        fs.write_file("/a.bin", &data(900_000, 1)).unwrap();
        fs.make_dir("/d").unwrap();
        for i in 0..60 {
            fs.write_file(&format!("/d/f{i}"), &data(2000 + i * 211, i as u8)).unwrap();
        }
    }
    check(&img, "after writes");
    {
        // Space below the last extent is never reused; freeing and writing
        // again keeps working (the tail is used, and a new zone when full).
        let mut fs = open(&img);
        fs.delete("/a.bin", false).unwrap();
        fs.delete("/d", true).unwrap();
        fs.write_file("/b.bin", &data(3_000_000, 2)).unwrap();
        fs.write_file("/mid.bin", &data(20_000, 8)).unwrap();
    }
    check(&img, "after delete and rewrite");
    {
        let mut fs = open(&img);
        fs.make_subvolume("/sv").unwrap();
        fs.write_file("/sv/x.bin", &data(700_000, 4)).unwrap();
    }
    check(&img, "after a subvolume");
    let _ = std::fs::remove_file(&img);
}

#[test]
fn a_zoned_volume_gets_new_zones_when_one_is_full() {
    let Some(img) = image("zones", "zoned") else { return };
    let before = chunk_lengths(&img);
    {
        let mut fs = open(&img);
        // more than one 256 MiB zone of data
        for i in 0..10 {
            fs.write_file(&format!("/big{i}.bin"), &data(60 << 20, i as u8)).unwrap();
        }
    }
    check(&img, "after filling zones");
    let after = chunk_lengths(&img);
    assert!(after.len() > before.len(), "no zone was added: {before:?} {after:?}");
    assert!(after.iter().all(|l| l % (256 << 20) == 0), "chunks are whole zones: {after:?}");
    {
        let fs = open(&img);
        for i in 0..10 {
            assert_eq!(fs.read_file_all(&format!("/big{i}.bin"), u64::MAX).unwrap().len(), 60 << 20);
        }
    }
    let _ = std::fs::remove_file(&img);
}

/// Lengths of all chunks, from `btrfs inspect-internal dump-tree -t chunk`.
fn chunk_lengths(img: &Path) -> Vec<u64> {
    let o = tool("btrfs")
        .args(["inspect-internal", "dump-tree", "-t", "chunk"])
        .arg(img)
        .output()
        .expect("dump-tree");
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("length "))
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect()
}

/// Prepares an image for `tools/judge_btrfs_zoned.sh`.
#[test]
#[ignore]
fn zoned_judge_prepare() {
    let Ok(out) = std::env::var("RAWFS_JUDGE_IMG") else { return };
    let Some(img) = image("judge", "zoned") else { return };
    {
        let mut fs = open(&img);
        fs.write_file("/a.bin", &data(900_000, 1)).unwrap();
        fs.make_subvolume("/sv").unwrap();
        fs.write_file("/sv/x.bin", &data(250_000, 2)).unwrap();
        fs.make_dir("/d").unwrap();
        for i in 0..30 {
            fs.write_file(&format!("/d/f{i}"), &data(2000 + i * 131, i as u8)).unwrap();
        }
        fs.delete("/d/f4", false).unwrap();
        for i in 0..5 {
            fs.write_file(&format!("/big{i}.bin"), &data(70 << 20, i as u8)).unwrap();
        }
    }
    std::fs::copy(&img, out).unwrap();
    let _ = std::fs::remove_file(img);
}
