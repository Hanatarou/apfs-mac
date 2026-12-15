//! Orphans left by an unclean session (files deleted while open): the
//! writer finishes them, as the kernel does at mount, and e2fsck agrees.

use rawfscore::fs_core::FileSystem;

use crate::ext4_safety::{Image, have_tools, pattern};

fn ino_of(img: &Image, path: &str) -> u32 {
    let t = img.debugfs(&format!("stat {path}"));
    let first = t.lines().next().unwrap_or_default().to_string();
    first
        .split_whitespace()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or_else(|| panic!("no inode in {first:?}"))
}

#[test]
fn ext4_orphan_list_is_finished_before_writing() {
    if !have_tools() {
        return;
    }
    let img = Image::new("orph-list", 64, &["-O", "^orphan_file"]);
    {
        let mut fs = img.open();
        fs.write_file("/a", &pattern(2 << 20, 1)).unwrap();
        fs.write_file("/b", &pattern(300_000, 2)).unwrap();
        fs.write_file("/keep", b"keep").unwrap();
        fs.make_dir("/dir").unwrap();
        fs.write_file("/dir/inner", &pattern(50_000, 3)).unwrap();
    }
    let (a, b) = (ino_of(&img, "/a"), ino_of(&img, "/b"));
    // a and b are unlinked but still open: links 0, chained on the list
    img.debugfs("unlink /a");
    img.debugfs("unlink /b");
    img.debugfs(&format!("sif <{a}> links_count 0"));
    img.debugfs(&format!("sif <{b}> links_count 0"));
    img.debugfs(&format!("sif <{a}> dtime {b}"));
    img.debugfs(&format!("sif <{b}> dtime 0"));
    img.debugfs(&format!("ssv last_orphan {a}"));
    let free_before = img.debugfs("stats");
    let free_of = |t: &str| -> u64 {
        t.lines()
            .find_map(|l| l.strip_prefix("Free blocks:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    let before = free_of(&free_before);
    {
        let mut fs = img.open();
        assert_eq!(fs.read_file_all("/keep", 16).unwrap(), b"keep");
        fs.write_file("/after", b"written after the cleanup").unwrap();
    }
    img.assert_clean("after the orphans were finished");
    let after = free_of(&img.debugfs("stats"));
    assert!(after > before + 500, "blocks were freed: {before} -> {after}");
}

/// With the orphan_file feature the entries live in a file of their own.
#[test]
fn ext4_orphan_file_is_finished_before_writing() {
    if !have_tools() {
        return;
    }
    let img = Image::new("orph-file", 64, &["-b", "4096", "-O", "orphan_file,metadata_csum"]);
    let feats = std::process::Command::new("dumpe2fs")
        .arg("-h")
        .arg(img.path())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&feats.stdout).into_owned();
    if !text.contains("orphan_file") {
        eprintln!("skipping: this mke2fs has no orphan_file");
        return;
    }
    {
        let mut fs = img.open();
        fs.write_file("/a", &pattern(1 << 20, 4)).unwrap();
        fs.write_file("/keep", b"keep").unwrap();
    }
    let a = ino_of(&img, "/a");
    let oinum: u32 = text
        .lines()
        .find_map(|l| l.strip_prefix("Orphan file inode:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("orphan file inode");
    let bmap = img.debugfs(&format!("bmap <{oinum}> 0"));
    let blk: u64 = bmap.trim().parse().expect("orphan file block");
    img.debugfs("unlink /a");
    img.debugfs(&format!("sif <{a}> links_count 0"));
    // entry 0 of the first block names the orphan
    let bs = 4096u64;
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
        f.seek(SeekFrom::Start(blk * bs)).unwrap();
        f.write_all(&a.to_le_bytes()).unwrap();
    }
    {
        let mut fs = img.open();
        assert_eq!(fs.read_file_all("/keep", 16).unwrap(), b"keep");
        fs.write_file("/after", b"x").unwrap();
    }
    img.assert_clean("after the orphan file was emptied");
}

/// A truncate that was cut short leaves a linked inode on the orphan list
/// with the new i_size and the old blocks. The writer finishes it: blocks
/// past i_size are freed, the tail of the last block reads as zeros.
#[test]
fn ext4_interrupted_truncate_is_finished() {
    if !have_tools() {
        return;
    }
    let img = Image::new("orph-trunc", 64, &["-b", "4096", "-O", "^orphan_file,metadata_csum"]);
    let data = pattern(2 << 20, 9);
    {
        let mut fs = img.open();
        fs.write_file("/big", &data).unwrap();
        fs.write_file("/keep", b"keep").unwrap();
    }
    let big = ino_of(&img, "/big");
    let new_size: u64 = 300_001;
    // the page cache of the dirty block still holds the old tail
    let last = img.debugfs(&format!("bmap <{big}> {}", new_size / 4096));
    let last_blk: u64 = last.trim().parse().expect("physical block of the last kept block");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
        f.seek(SeekFrom::Start(last_blk * 4096 + new_size % 4096)).unwrap();
        f.write_all(&[0xEE; 64]).unwrap();
    }
    img.debugfs(&format!("sif <{big}> size {new_size}"));
    img.debugfs(&format!("sif <{big}> dtime 0"));
    img.debugfs(&format!("ssv last_orphan {big}"));
    let free_of = |t: &str| -> u64 {
        t.lines()
            .find_map(|l| l.strip_prefix("Free blocks:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    let before = free_of(&img.debugfs("stats"));
    {
        let mut fs = img.open();
        assert_eq!(fs.read_file_all("/keep", 16).unwrap(), b"keep");
        fs.write_file("/after", b"written after the truncate was finished").unwrap();
        let got = fs.read_file_all("/big", 4 << 20).unwrap();
        assert_eq!(got.len() as u64, new_size);
        assert_eq!(got[..], data[..new_size as usize]);
    }
    img.assert_clean("after the interrupted truncate was finished");
    let after = free_of(&img.debugfs("stats"));
    let freed = (2u64 << 20) / 4096 - new_size.div_ceil(4096);
    assert!(after + 4 >= before + freed, "blocks were freed: {before} -> {after}, want +{freed}");
    // the tail of the last kept block is zero again
    let raw = std::fs::read(img.path()).unwrap();
    let at = (last_blk * 4096 + new_size % 4096) as usize;
    assert!(raw[at..at + 64].iter().all(|&b| b == 0), "tail not zeroed");
    let s = img.debugfs(&format!("stat <{big}>"));
    assert!(s.contains(&format!("Size: {new_size}")), "{s}");
}

/// The same interrupted truncate on a file mapped by blocks (direct,
/// indirect and double indirect pointers): the data past the new size and
/// the pointer blocks that end up empty are freed.
#[test]
fn ext4_interrupted_truncate_of_a_block_mapped_file() {
    if !have_tools() {
        return;
    }
    for (k, new_size) in [600_001u64, 5_000, 12_288 + 1, 1_000_000, 70_000].into_iter().enumerate() {
        let img = Image::new(
            &format!("orph-map{k}"),
            64,
            &["-b", "1024", "-O", "^extent,^64bit,^metadata_csum,^orphan_file,^huge_file"],
        );
        let data = pattern(8 << 20, 11 + k as u8);
        {
            let mut fs = img.open();
            fs.write_file("/big", &data).unwrap();
            fs.write_file("/keep", b"keep").unwrap();
        }
        let big = ino_of(&img, "/big");
        let last = img.debugfs(&format!("bmap <{big}> {}", (new_size - 1) / 1024));
        let last_blk: u64 = last.trim().parse().expect("physical block of the last kept block");
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
            f.seek(SeekFrom::Start(last_blk * 1024 + new_size % 1024)).unwrap();
            f.write_all(&[0xEE; 8]).unwrap();
        }
        img.debugfs(&format!("sif <{big}> size {new_size}"));
        img.debugfs(&format!("sif <{big}> dtime 0"));
        img.debugfs(&format!("ssv last_orphan {big}"));
        {
            let mut fs = img.open();
            fs.write_file("/after", b"written after the truncate was finished").unwrap();
            let got = fs.read_file_all("/big", 16 << 20).unwrap();
            assert_eq!(got.len() as u64, new_size, "size {new_size}");
            assert_eq!(got[..], data[..new_size as usize], "content {new_size}");
        }
        img.assert_clean(&format!("block-mapped truncate to {new_size}"));
        let s = img.debugfs(&format!("stat <{big}>"));
        assert!(s.contains(&format!("Size: {new_size}")), "{s}");
    }
}

/// The same with a file that reaches the triple indirect pointer (1 KiB
/// blocks: 12 direct, 256 indirect, 65536 double, then triple at ~64 MiB):
/// a cut that keeps part of the triple tree and one that frees all of it.
#[test]
fn ext4_interrupted_truncate_of_a_file_with_a_triple_indirect_tree() {
    if !have_tools() {
        return;
    }
    for (k, new_size) in [(68u64 << 20) + 5, (40u64 << 20) + 3].into_iter().enumerate() {
        let img = Image::new(
            &format!("orph-tri{k}"),
            160,
            &["-b", "1024", "-O", "^extent,^64bit,^metadata_csum,^orphan_file,^huge_file"],
        );
        let data = pattern(72 << 20, 21 + k as u8);
        {
            let mut fs = img.open();
            fs.write_file("/big", &data).unwrap();
            fs.write_file("/keep", b"keep").unwrap();
        }
        let big = ino_of(&img, "/big");
        assert!(img.debugfs(&format!("stat <{big}>")).contains("(TIND)"), "the file must use the triple indirect tree");
        let last = img.debugfs(&format!("bmap <{big}> {}", (new_size - 1) / 1024));
        let last_blk: u64 = last.trim().parse().expect("physical block of the last kept block");
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
            f.seek(SeekFrom::Start(last_blk * 1024 + new_size % 1024)).unwrap();
            f.write_all(&[0xEE; 8]).unwrap();
        }
        img.debugfs(&format!("sif <{big}> size {new_size}"));
        img.debugfs(&format!("sif <{big}> dtime 0"));
        img.debugfs(&format!("ssv last_orphan {big}"));
        {
            let mut fs = img.open();
            fs.write_file("/after", b"written after the truncate was finished").unwrap();
            let got = fs.read_file_all("/big", 80 << 20).unwrap();
            assert_eq!(got.len() as u64, new_size, "size {new_size}");
            assert_eq!(got[..], data[..new_size as usize], "content {new_size}");
        }
        img.assert_clean(&format!("triple indirect truncate to {new_size}"));
    }
}
