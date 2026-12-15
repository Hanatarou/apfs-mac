//! Recovery of deleted files on ext2, ext3 and ext4: the content that comes
//! out must equal what went in.
//!
//! Two kinds of tests: images made by `mkfs.ext4` and `debugfs` (skipped when
//! e2fsprogs is missing, a failure with `RAWFS_REQUIRE_TOOLS` set), and
//! images built byte by byte in memory, which need no tools.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_ext4::undel::{
    Candidate, Origin, Scan, State, Step, NOTE_CIPHERTEXT, NOTE_REMNANTS, NOTE_SIZE_ESTIMATED,
};
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

use crate::ext4_safety::{have_tools, pattern, Image};

// ------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------

fn tools_ok() -> bool {
    if have_tools() {
        return true;
    }
    assert!(
        std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none_or(|v| v == "0"),
        "e2fsprogs missing (RAWFS_REQUIRE_TOOLS is set)"
    );
    eprintln!("skipping: e2fsprogs not installed");
    false
}

fn scan_of(fs: &Ext4Fs) -> Scan {
    let mut go = |_: Step| true;
    fs.undelete_scan(&mut go).expect("scan")
}

fn find<'a>(scan: &'a Scan, name: &str) -> &'a Candidate {
    scan.candidates
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| {
            let names: Vec<&str> = scan.candidates.iter().map(|c| c.name.as_str()).collect();
            panic!("{name} not found among {names:?}")
        })
}

/// What `undelete_write` puts in a file for `c`.
fn recover(fs: &Ext4Fs, c: &Candidate, tag: &str) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!("rawfs-undel-{}-{tag}.out", std::process::id()));
    let mut f = std::fs::File::create(&path).expect("create out");
    fs.undelete_write(c, &mut f, &|| false, &mut |_| {}).expect("write out");
    drop(f);
    let data = std::fs::read(&path).expect("read out");
    let _ = std::fs::remove_file(&path);
    data
}

fn open_read_only(path: &Path) -> Ext4Fs {
    let s = FileSource::open(path.to_str().expect("path")).expect("open ro");
    let opts = OpenOptions { allow_dirty: false, writable: false };
    Ext4Fs::open(Box::new(s), 0, &opts).expect("open ext")
}

/// Runs debugfs commands one after the other on the image.
fn script(img: &Image, lines: &[String]) -> String {
    let file = img.path().with_extension("cmds");
    std::fs::write(&file, lines.join("\n") + "\n").expect("script");
    let o = Command::new("debugfs")
        .arg("-w")
        .arg("-f")
        .arg(&file)
        .arg(img.path())
        .output()
        .expect("debugfs");
    let _ = std::fs::remove_file(&file);
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn host_file(img: &Image, ext: &str, data: &[u8]) -> PathBuf {
    let p = img.path().with_extension(ext);
    std::fs::write(&p, data).expect("host file");
    p
}

/// The number of the inode of `path`.
fn ino_of(img: &Image, path: &str) -> u32 {
    let out = img.debugfs(&format!("stat {path}"));
    let rest = out.split("Inode: ").nth(1).expect("stat output");
    rest.split_whitespace().next().expect("number").parse().expect("inode number")
}

// ------------------------------------------------------------------------------------------------
// Images of mkfs and debugfs
// ------------------------------------------------------------------------------------------------

/// debugfs `rm` leaves the pointers and the size in the inode, as the old
/// kernels did; the name stays in the slack of the folder block.
fn rm_and_recover(name: &str, mkfs: &[&str], size: usize) {
    if !tools_ok() {
        return;
    }
    let img = Image::new(name, 16, mkfs);
    let data = pattern(size, 7);
    let host = host_file(&img, "data", &data);
    script(
        &img,
        &[
            "mkdir docs".into(),
            "cd docs".into(),
            format!("write {} report.bin", host.display()),
            "rm report.bin".into(),
        ],
    );
    let _ = std::fs::remove_file(&host);
    let fs = open_read_only(img.path());
    let scan = scan_of(&fs);
    let c = find(&scan, "report.bin");
    assert_eq!(c.dir.as_deref(), Some("/docs"), "folder rebuilt");
    assert_eq!(c.size, size as u64);
    assert_eq!(c.state, State::Recoverable, "{c:?}");
    assert_eq!(c.origin, Origin::InodeTable);
    assert!(c.confidence >= 80);
    assert_eq!(recover(&fs, c, name), data);
}

#[test]
fn ext4_extents_deleted_file() {
    rm_and_recover("undel-ext4", &["-t", "ext4", "-b", "1024"], 40_000);
}

#[test]
fn ext3_indirect_blocks_deleted_file() {
    // Past the 12 direct blocks and the single indirect one: double indirect.
    rm_and_recover("undel-ext3", &["-t", "ext3", "-b", "1024"], 400_000);
}

#[test]
fn ext2_classic_undelete() {
    rm_and_recover("undel-ext2", &["-t", "ext2", "-b", "1024"], 400_000);
}

#[test]
fn ext4_overwritten_block_is_not_good() {
    if !tools_ok() {
        return;
    }
    let img = Image::new("undel-part", 16, &["-t", "ext4", "-b", "1024"]);
    let data = pattern(40_000, 9);
    let host = host_file(&img, "data", &data);
    script(&img, &[format!("write {} f.bin", host.display())]);
    let _ = std::fs::remove_file(&host);
    let blocks = img.debugfs("blocks /f.bin");
    let first: u64 = blocks.split_whitespace().next().expect("blocks").parse().expect("number");
    script(&img, &["rm /f.bin".into(), format!("setb {first}")]);
    let fs = open_read_only(img.path());
    let scan = scan_of(&fs);
    let c = find(&scan, "f.bin");
    assert_eq!(c.state, State::Partial, "{c:?}");
    assert_eq!(c.blocks_lost, 1);
    assert!(c.confidence < 60);
    let mut expect = data.clone();
    expect[..1024].fill(0);
    assert_eq!(recover(&fs, c, "part"), expect, "the taken block is not passed off as data");
}

#[test]
fn ext4_emptied_inode_keeps_only_the_name() {
    if !tools_ok() {
        return;
    }
    let img = Image::new("undel-meta", 16, &["-t", "ext4", "-b", "1024"]);
    let host = host_file(&img, "data", &pattern(20_000, 3));
    script(&img, &[format!("write {} gone.bin", host.display())]);
    let _ = std::fs::remove_file(&host);
    let ino = ino_of(&img, "/gone.bin");
    // What a current kernel leaves: no size, no blocks, no extents.
    let mut lines: Vec<String> = vec!["rm /gone.bin".into()];
    for i in 0..15 {
        lines.push(format!("sif <{ino}> block[{i}] 0"));
    }
    lines.push(format!("sif <{ino}> size 0"));
    lines.push(format!("sif <{ino}> blocks 0"));
    script(&img, &lines);
    let fs = open_read_only(img.path());
    let scan = scan_of(&fs);
    let c = find(&scan, "gone.bin");
    assert_eq!(c.state, State::MetadataOnly, "{c:?}");
    assert_eq!(c.confidence, 0);
}

/// The journal still holds the inode table block from before the deletion;
/// the inode in the table is cleared.
fn journal_old_inode(name: &str, mkfs: &[&str], size: usize) {
    if !tools_ok() {
        return;
    }
    let img = Image::new(name, 16, mkfs);
    let data = pattern(size, 5);
    let host = host_file(&img, "data", &data);
    script(&img, &[format!("write {} f.bin", host.display())]);
    let _ = std::fs::remove_file(&host);
    let ino = ino_of(&img, "/f.bin");
    let imap = img.debugfs(&format!("imap <{ino}>"));
    let at = imap.split("located at block ").nth(1).expect("imap output");
    let blk: u64 = at.split(',').next().expect("block").trim().parse().expect("block number");
    let old = std::fs::read(img.path()).expect("image")[(blk * 1024) as usize..((blk + 1) * 1024) as usize].to_vec();
    let copy = host_file(&img, "blk", &old);
    script(
        &img,
        &[
            "rm /f.bin".into(),
            format!("clri <{ino}>"),
            "jo".into(),
            format!("jw -b {blk} {}", copy.display()),
            "jc".into(),
            "feature ^needs_recovery".into(),
        ],
    );
    let _ = std::fs::remove_file(&copy);
    if !img.debugfs("logdump").contains(&format!("FS block {blk} logged")) {
        assert!(
            std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none_or(|v| v == "0"),
            "debugfs could not write the journal (RAWFS_REQUIRE_TOOLS is set)"
        );
        eprintln!("skipping: this debugfs does not write the journal");
        return;
    }
    let fs = open_read_only(img.path());
    let scan = scan_of(&fs);
    let c = find(&scan, "f.bin");
    assert_eq!(c.origin, Origin::Journal, "{c:?}");
    assert_eq!(c.state, State::Recoverable, "{c:?}");
    assert_eq!(c.size, size as u64);
    assert_eq!(recover(&fs, c, name), data);
}

#[test]
fn ext4_journal_holds_the_old_inode() {
    journal_old_inode("undel-j4", &["-t", "ext4", "-b", "1024"], 60_000);
}

#[test]
fn ext3_journal_holds_the_old_inode() {
    journal_old_inode("undel-j3", &["-t", "ext3", "-b", "1024"], 300_000);
}

// ------------------------------------------------------------------------------------------------
// Images built in memory
// ------------------------------------------------------------------------------------------------

struct Mem(Vec<u8>);

impl DiskSource for Mem {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - at);
        buf[..n].copy_from_slice(&self.0[at..at + n]);
        Ok(n)
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.0.len() as u64)
    }
}

const BS: usize = 1024;
const BLOCKS: usize = 128;
const ITABLE: usize = 5;
const ROOT_BLK: usize = 9;
const SUB_BLK: usize = 10;
const JOURNAL_BLK: usize = 60;
const JOURNAL_LEN: usize = 12;
const DTIME: u32 = 1_700_000_000;

fn p16(d: &mut [u8], at: usize, v: u16) {
    d[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn p32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn b32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// A small ext2 volume (one group of 128 blocks of 1 KiB, 32 inodes of 128
/// bytes) with the folder `/sub` and room to put deleted files in.
struct Build {
    d: Vec<u8>,
}

impl Build {
    fn new(journal: bool) -> Build {
        let mut d = vec![0u8; BLOCKS * BS];
        {
            let sb = &mut d[BS..2 * BS];
            p32(sb, 0x00, 32); // inodes
            p32(sb, 0x04, BLOCKS as u32);
            p32(sb, 0x0C, 60); // free blocks
            p32(sb, 0x10, 20); // free inodes
            p32(sb, 0x14, 1); // first data block
            p32(sb, 0x18, 0); // 1 KiB blocks
            p32(sb, 0x1C, 0);
            p32(sb, 0x20, 8192);
            p32(sb, 0x24, 8192);
            p32(sb, 0x28, 32);
            p16(sb, 0x38, 0xEF53);
            p16(sb, 0x3A, 1); // clean
            p32(sb, 0x4C, 1); // dynamic revision
            p32(sb, 0x54, 11);
            p16(sb, 0x58, 128);
            p32(sb, 0x5C, if journal { 4 } else { 0 }); // has_journal
            p32(sb, 0x60, 0x42); // filetype, extents
            p32(sb, 0xE0, if journal { 8 } else { 0 });
        }
        {
            let gd = &mut d[2 * BS..2 * BS + 32];
            p32(gd, 0, 3); // block bitmap
            p32(gd, 4, 4); // inode bitmap
            p32(gd, 8, ITABLE as u32);
            p16(gd, 12, 60);
            p16(gd, 14, 20);
            p16(gd, 16, 2);
        }
        let mut b = Build { d };
        // Blocks 1..=10 and the journal are in use, and the bits past the end.
        for blk in 1..=SUB_BLK {
            b.mark_block(blk, true);
        }
        for bit in BLOCKS - 1..8192 {
            b.d[3 * BS + bit / 8] |= 1 << (bit % 8);
        }
        if journal {
            for blk in JOURNAL_BLK..JOURNAL_BLK + JOURNAL_LEN {
                b.mark_block(blk, true);
            }
        }
        for ino in 1..=12 {
            b.mark_inode(ino, true);
        }
        for bit in 32..8192 {
            b.d[4 * BS + bit / 8] |= 1 << (bit % 8);
        }
        b.inode(2, 0x41ED, 1024, 3, 0, &[ROOT_BLK as u32], 0);
        b.inode(12, 0x41ED, 1024, 2, 0, &[SUB_BLK as u32], 0);
        b.entry(ROOT_BLK, 0, 2, 12, ".", 2);
        b.entry(ROOT_BLK, 12, 2, 12, "..", 2);
        b.entry(ROOT_BLK, 24, 12, 1000, "sub", 2);
        b.entry(SUB_BLK, 0, 12, 12, ".", 2);
        b
    }

    fn mark_block(&mut self, blk: usize, used: bool) {
        let bit = blk - 1;
        let byte = &mut self.d[3 * BS + bit / 8];
        if used {
            *byte |= 1 << (bit % 8);
        } else {
            *byte &= !(1 << (bit % 8));
        }
    }

    fn mark_inode(&mut self, ino: usize, used: bool) {
        let bit = ino - 1;
        let byte = &mut self.d[4 * BS + bit / 8];
        if used {
            *byte |= 1 << (bit % 8);
        } else {
            *byte &= !(1 << (bit % 8));
        }
    }

    fn entry(&mut self, blk: usize, off: usize, ino: u32, rec: u16, name: &str, ftype: u8) {
        let e = &mut self.d[blk * BS + off..blk * BS + off + 8 + name.len().next_multiple_of(4)];
        e.fill(0);
        p32(e, 0, ino);
        p16(e, 4, rec);
        e[6] = name.len() as u8;
        e[7] = ftype;
        e[8..8 + name.len()].copy_from_slice(name.as_bytes());
    }

    /// An inode with the pointers `ptrs` (zero-padded to 15).
    fn inode(&mut self, ino: usize, mode: u16, size: u32, links: u16, dtime: u32, ptrs: &[u32], blocks512: u32) {
        let at = ITABLE * BS + (ino - 1) * 128;
        let i = &mut self.d[at..at + 128];
        i.fill(0);
        p16(i, 0, mode);
        p16(i, 2, 1000);
        p32(i, 4, size);
        p32(i, 8, 1_650_000_000);
        p32(i, 12, 1_650_000_100);
        p32(i, 16, 1_650_000_200);
        p32(i, 20, dtime);
        p16(i, 24, 100);
        p16(i, 26, links);
        p32(i, 28, blocks512);
        for (k, p) in ptrs.iter().enumerate() {
            p32(i, 40 + 4 * k, *p);
        }
    }

    fn put(&mut self, blk: usize, data: &[u8]) {
        for (k, chunk) in data.chunks(BS).enumerate() {
            self.d[(blk + k) * BS..(blk + k) * BS + chunk.len()].copy_from_slice(chunk);
        }
    }

    fn open(&self) -> Ext4Fs {
        let opts = OpenOptions { allow_dirty: false, writable: false };
        Ext4Fs::open(Box::new(Mem(self.d.clone())), 0, &opts).expect("open built image")
    }
}

const SIZE_A: usize = 3000;
const SIZE_B: usize = 14 * 1024 - 100;
const SIZE_C: usize = 3 * 1024;

/// Three deleted files whose pointers were left in the inodes, with their
/// names in the slack of `/sub`: a short one, one that needs an indirect
/// block and one with the remnants of an extent header.
fn old_style() -> (Build, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut b = Build::new(false);
    let (a, big, c) = (pattern(SIZE_A, 1), pattern(SIZE_B, 3), pattern(SIZE_C, 5));
    b.put(20, &a);
    let direct: Vec<u32> = (30..42).collect();
    b.put(30, &big[..12 * BS]);
    b.put(43, &big[12 * BS..]);
    let mut ind = vec![0u8; BS];
    p32(&mut ind, 0, 43);
    p32(&mut ind, 4, 44);
    b.put(42, &ind);
    b.put(50, &c);
    b.inode(13, 0x81A4, SIZE_A as u32, 0, DTIME, &[20, 21, 22], 6);
    let mut ptrs = direct;
    ptrs.push(42);
    b.inode(14, 0x81A4, SIZE_B as u32, 0, DTIME, &ptrs, 30);
    // An emptied extent header whose entry is still there; no size.
    b.inode(15, 0x81A4, 0, 0, DTIME, &[], 0);
    let at = ITABLE * BS + 14 * 128;
    b.d[at + 32..at + 36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    p16(&mut b.d[at + 40..at + 60], 0, 0xF30A);
    p16(&mut b.d[at + 40..at + 60], 2, 0); // entries: zeroed
    p16(&mut b.d[at + 40..at + 60], 4, 4); // max
    p32(&mut b.d[at + 52..at + 64], 0, 0); // first block
    p16(&mut b.d[at + 52..at + 64], 4, 3); // length
    p32(&mut b.d[at + 52..at + 64], 8, 50); // start
    // The folder after the unlinks: `..` swallowed the three entries, whose
    // bytes are in its slack.
    b.entry(SUB_BLK, 12, 2, 1012, "..", 2);
    b.entry(SUB_BLK, 24, 13, 16, "gone.txt", 1);
    b.entry(SUB_BLK, 40, 14, 16, "big.bin", 1);
    b.entry(SUB_BLK, 56, 15, 968, "ext.bin", 1);
    (b, a, big, c)
}

#[test]
fn built_ext2_names_from_folder_slack_and_pointers_from_inodes() {
    let (b, a, big, c) = old_style();
    let fs = b.open();
    let scan = scan_of(&fs);
    let ga = find(&scan, "gone.txt");
    assert_eq!(ga.dir.as_deref(), Some("/sub"));
    assert_eq!((ga.size, ga.uid, ga.gid, ga.dtime), (SIZE_A as u64, 1000, 100, DTIME));
    assert_eq!(ga.state, State::Recoverable, "{ga:?}");
    assert_eq!(recover(&fs, ga, "b-a"), a);
    let gb = find(&scan, "big.bin");
    assert_eq!(gb.size, SIZE_B as u64);
    assert_eq!(gb.state, State::Recoverable, "{gb:?}");
    assert_eq!(recover(&fs, gb, "b-b"), big);
    // The extent header was emptied: the entry is read from the slot, the
    // size is estimated and both are said.
    let gc = find(&scan, "ext.bin");
    assert!(gc.has_note(NOTE_REMNANTS) && gc.has_note(NOTE_SIZE_ESTIMATED), "{gc:?}");
    assert!(!gc.has_note(NOTE_CIPHERTEXT));
    assert_eq!(gc.state, State::Recoverable, "{gc:?}");
    assert_eq!(recover(&fs, gc, "b-c"), c);
    assert!(gc.confidence < ga.confidence, "a guessed size is less sure");
}

#[test]
fn built_ext2_allocated_blocks_are_reported_not_passed_off() {
    let (mut b, a, big, _) = old_style();
    b.mark_block(21, true); // taken by something else since
    b.mark_block(36, true);
    let fs = b.open();
    let scan = scan_of(&fs);
    let ga = find(&scan, "gone.txt");
    assert_eq!((ga.state, ga.blocks_lost), (State::Partial, 1), "{ga:?}");
    let mut expect = a.clone();
    expect[BS..2 * BS].fill(0);
    assert_eq!(recover(&fs, ga, "p-a"), expect);
    let gb = find(&scan, "big.bin");
    assert_eq!((gb.state, gb.blocks_lost), (State::Partial, 1), "{gb:?}");
    let mut expect = big.clone();
    expect[6 * BS..7 * BS].fill(0);
    assert_eq!(recover(&fs, gb, "p-b"), expect);
    assert!(ga.confidence < 60 && gb.confidence < 60);
}

#[test]
fn built_ext2_live_file_taking_the_blocks_is_reported() {
    let (mut b, _, _, _) = old_style();
    // A live file now owns block 22 (the bitmap says so too).
    b.inode(11, 0x81A4, 1024, 1, 0, &[22], 2);
    b.mark_inode(11, true);
    b.mark_block(22, true);
    let fs = b.open();
    let scan = scan_of(&fs);
    let ga = find(&scan, "gone.txt");
    assert_eq!(ga.state, State::Partial, "{ga:?}");
    assert!(ga.blocks_lost >= 1);
    assert!(scan.candidates.iter().all(|c| c.ino != 11), "a live file is not a candidate");
}

#[test]
fn built_ext2_only_the_dead_are_candidates() {
    let (b, _, _, _) = old_style();
    let fs = b.open();
    let scan = scan_of(&fs);
    let mut names: Vec<&str> = scan.candidates.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["big.bin", "ext.bin", "gone.txt"]);
    assert!(scan.journal.is_none());
}

/// A journal made by hand: one committed transaction that holds the inode
/// table block and the folder block as they were before the deletion.
#[test]
fn built_ext3_journal_gives_the_old_inode_and_name() {
    let mut b = Build::new(true);
    let a = pattern(SIZE_A, 2);
    b.put(20, &a);
    // Before the deletion.
    b.inode(13, 0x81A4, SIZE_A as u32, 1, 0, &[20, 21, 22], 6);
    b.mark_inode(13, true);
    b.entry(SUB_BLK, 12, 2, 12, "..", 2);
    b.entry(SUB_BLK, 24, 13, 1000, "gone.txt", 1);
    let table_blk = ITABLE + (12 * 128) / BS;
    let before_table = b.d[table_blk * BS..(table_blk + 1) * BS].to_vec();
    let before_dir = b.d[SUB_BLK * BS..(SUB_BLK + 1) * BS].to_vec();
    // After: the kernel emptied the inode and the entry went into `..`.
    b.inode(13, 0x81A4, 0, 0, DTIME, &[], 0);
    b.mark_inode(13, false);
    b.d[SUB_BLK * BS + 12..(SUB_BLK + 1) * BS].fill(0);
    b.entry(SUB_BLK, 12, 2, 1012, "..", 2);
    // The journal inode and the log: superblock, descriptor, two blocks, commit.
    let ptrs: Vec<u32> = (JOURNAL_BLK..JOURNAL_BLK + JOURNAL_LEN).map(|x| x as u32).collect();
    b.inode(8, 0x8180, (JOURNAL_LEN * BS) as u32, 1, 0, &ptrs, (JOURNAL_LEN * 2) as u32);
    let j = JOURNAL_BLK * BS;
    b32(&mut b.d, j, 0xC03B_3998);
    b32(&mut b.d, j + 4, 4); // superblock v2
    b32(&mut b.d, j + 12, BS as u32);
    b32(&mut b.d, j + 16, JOURNAL_LEN as u32);
    b32(&mut b.d, j + 20, 1); // first log block
    b32(&mut b.d, j + 24, 2); // next sequence
    b32(&mut b.d, j + 28, 0); // start: clean
    b32(&mut b.d, j + 0x40, 1);
    let desc = j + BS;
    b32(&mut b.d, desc, 0xC03B_3998);
    b32(&mut b.d, desc + 4, 1);
    b32(&mut b.d, desc + 8, 1);
    b32(&mut b.d, desc + 12, table_blk as u32); // first tag, with a uuid after it
    b.d[desc + 12 + 7] = 0;
    b32(&mut b.d, desc + 12 + 24, SUB_BLK as u32);
    b.d[desc + 12 + 24 + 7] = 2 | 8; // same uuid, last tag
    b.d[j + 2 * BS..j + 3 * BS].copy_from_slice(&before_table);
    b.d[j + 3 * BS..j + 4 * BS].copy_from_slice(&before_dir);
    let commit = j + 4 * BS;
    b32(&mut b.d, commit, 0xC03B_3998);
    b32(&mut b.d, commit + 4, 2);
    b32(&mut b.d, commit + 8, 1);
    let fs = b.open();
    let scan = scan_of(&fs);
    assert_eq!(scan.journal.expect("journal read").transactions, 1);
    let c = find(&scan, "gone.txt");
    assert_eq!(c.origin, Origin::Journal, "{c:?}");
    assert_eq!(c.dir.as_deref(), Some("/sub"));
    assert_eq!(c.size, SIZE_A as u64);
    assert_eq!(c.state, State::Recoverable, "{c:?}");
    assert_eq!(recover(&fs, c, "j-a"), a);
}
