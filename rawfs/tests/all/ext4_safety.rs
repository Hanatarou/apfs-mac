//! Writes on images built on the spot, with `e2fsck -fn` as the judge.
//!
//! Skipped when e2fsprogs is not installed.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

pub fn have_tools() -> bool {
    Command::new("mkfs.ext4").arg("-V").output().is_ok()
        && Command::new("debugfs").arg("-V").output().is_ok()
}

pub struct Image(PathBuf);

impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Image {
    pub fn new(name: &str, mib: u64, mkfs: &[&str]) -> Image {
        let p = std::env::temp_dir().join(format!("rawfs-{name}-{}.img", std::process::id()));
        let f = std::fs::File::create(&p).expect("create");
        f.set_len(mib << 20).expect("size");
        let ok = Command::new("mkfs.ext4")
            .args(["-q", "-F"])
            .args(mkfs)
            .arg(&p)
            .status()
            .expect("mkfs")
            .success();
        assert!(ok, "mkfs.ext4 {mkfs:?}");
        Image(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn debugfs(&self, request: &str) -> String {
        let o = Command::new("debugfs")
            .args(["-w", "-R", request])
            .arg(&self.0)
            .output()
            .expect("debugfs");
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    /// Copies `data` into the image with the Linux tools.
    fn put(&self, path: &str, data: &[u8]) {
        let host = self.0.with_extension("src");
        std::fs::write(&host, data).expect("host file");
        self.debugfs(&format!("write {} {path}", host.display()));
        let _ = std::fs::remove_file(host);
    }

    pub fn open(&self) -> Ext4Fs {
        let s = FileSource::open_rw(self.path().to_str().unwrap()).expect("open rw");
        let opts = OpenOptions {
            allow_dirty: false,
            writable: true,
        };
        Ext4Fs::open(Box::new(s), 0, &opts).expect("open ext4")
    }

    pub fn assert_clean(&self, when: &str) {
        let o = Command::new("e2fsck")
            .args(["-f", "-n"])
            .arg(&self.0)
            .output()
            .expect("e2fsck");
        assert!(
            o.status.success(),
            "e2fsck after {when}:\n{}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
}

pub use crate::data::stride as pattern;

/// The everyday operations, each followed by the checker.
fn exercise(name: &str, mib: u64, mkfs: &[&str]) {
    if !have_tools() {
        eprintln!("skipping: e2fsprogs not installed");
        return;
    }
    let img = Image::new(name, mib, mkfs);
    img.assert_clean("mkfs");
    let big = pattern(3 << 20, 1);
    {
        let mut fs = img.open();
        fs.make_dir("/d").expect("mkdir");
        fs.write_file("/d/small", b"abc").expect("small");
        fs.write_file("/d/big", &big).expect("big");
        fs.write_file("/d/empty", b"").expect("empty");
        for i in 0..300 {
            fs.write_file(&format!("/d/file-with-a-long-name-{i:04}"), b"x")
                .expect("many");
        }
    }
    img.assert_clean(&format!("{name}: create"));
    {
        let mut fs = img.open();
        fs.write_file("/d/big", &pattern(1 << 20, 2))
            .expect("shrink");
        fs.write_file("/d/small", &big).expect("grow");
        assert_eq!(fs.read_file_all("/d/small", 1 << 24).expect("read"), big);
        for i in 0..150 {
            fs.delete(&format!("/d/file-with-a-long-name-{i:04}"), false)
                .expect("delete");
        }
    }
    img.assert_clean(&format!("{name}: overwrite and delete"));
    img.open().delete("/d", true).expect("recursive");
    img.assert_clean(&format!("{name}: recursive delete"));
}

#[test]
fn ext4_bigalloc() {
    exercise("bigalloc", 256, &["-O", "bigalloc", "-C", "16384"]);
    exercise(
        "bigalloc-nocsum",
        256,
        &["-O", "bigalloc,^metadata_csum", "-C", "65536"],
    );
    exercise(
        "bigalloc-1k",
        128,
        &["-b", "1024", "-O", "bigalloc", "-C", "8192"],
    );
}

#[test]
fn ext4_default_features() {
    exercise("default", 64, &[]);
}

#[test]
fn ext4_small_blocks() {
    exercise("1k", 64, &["-b", "1024"]);
}

#[test]
fn ext4_without_checksums() {
    exercise("nocsum", 64, &["-O", "^metadata_csum,^64bit"]);
}

#[test]
fn ext4_old_descriptors_in_many_groups() {
    // 32-byte descriptors, where s_desc_size is zero, and several groups.
    for (name, features) in [
        ("gd32", "^metadata_csum,^64bit"),
        ("gd16", "^metadata_csum,^64bit,uninit_bg"),
    ] {
        exercise(name, 64, &["-b", "1024", "-O", features]);
    }
}

#[test]
fn ext4_new_upstream_features() {
    exercise("seed", 64, &["-O", "metadata_csum_seed,orphan_file"]);
}

#[test]
fn ext4_many_groups() {
    exercise("groups", 1024, &[]);
}

#[test]
fn ext4_small_inodes() {
    exercise("inode128", 64, &["-I", "128"]);
}

#[test]
fn ext4_quota_usage_follows_the_changes() {
    if !have_tools() {
        return;
    }
    for mkfs in [
        &["-O", "quota"][..],
        &[
            "-O",
            "quota,project",
            "-E",
            "quotatype=usrquota:grpquota:prjquota",
        ][..],
        &["-O", "quota", "-b", "1024"][..],
    ] {
        let img = Image::new("quota", 64, mkfs);
        let check = |when: &str| {
            let o = Command::new("e2fsck")
                .args(["-f", "-n"])
                .arg(img.path())
                .output()
                .expect("e2fsck");
            let text = String::from_utf8_lossy(&o.stdout);
            assert!(
                o.status.success() && !text.contains("QUOTA"),
                "{when}:\n{text}"
            );
        };
        {
            let mut fs = img.open();
            fs.make_dir("/d").expect("mkdir");
            fs.write_file("/d/f", &pattern(2 << 20, 1)).expect("write");
            for i in 0..200 {
                fs.write_file(&format!("/d/{i:040}"), b"x").expect("many");
            }
            fs.set_attribute("/d/f", "user.big", Some(&[1; 500]))
                .expect("xattr");
        }
        check("creating");
        {
            let mut fs = img.open();
            fs.write_file("/d/f", b"small").expect("shrink");
            fs.delete("/d/0000000000000000000000000000000000000001", false)
                .expect("delete");
        }
        check("shrinking");
        img.open().delete("/d", true).expect("recursive");
        check("deleting");
    }
}

#[test]
fn many_deletions_in_one_inode_block() {
    if !have_tools() {
        return;
    }
    for size in ["128", "256"] {
        let img = Image::new(&format!("del{size}"), 64, &["-I", size]);
        let mut fs = img.open();
        fs.make_dir("/d").expect("mkdir");
        for i in 0..64 {
            fs.write_file(&format!("/d/f{i:02}"), b"x").expect("create");
        }
        for i in 0..64 {
            fs.delete(&format!("/d/f{i:02}"), false).expect("delete");
            img.assert_clean(&format!("deletion {i} with {size}-byte inodes"));
        }
    }
}

#[test]
fn creating_on_a_nearly_full_volume() {
    if !have_tools() {
        return;
    }
    let img = Image::new("nearfull", 8, &["-O", "^has_journal", "-b", "1024"]);
    {
        let mut fs = img.open();
        for i in 0..4000 {
            if fs
                .write_file(
                    &format!("/a-rather-long-file-name-{i:05}"),
                    &pattern(3000, 1),
                )
                .is_err()
            {
                break;
            }
        }
        let _ = fs.make_dir("/one-more");
        let _ = fs.write_file("/tiny", b"");
    }
    img.assert_clean("filling the volume");
}

#[test]
fn each_format_is_named() {
    if !have_tools() {
        return;
    }
    // mkfs.ext4 -t picks the format of the image
    for kind in ["ext2", "ext3", "ext4"] {
        let img = Image::new(kind, 32, &["-t", kind]);
        let source = FileSource::open(img.path().to_str().unwrap()).expect("open");
        let opts = OpenOptions {
            allow_dirty: false,
            writable: false,
        };
        let fs = Ext4Fs::open(Box::new(source), 0, &opts).expect(kind);
        assert_eq!(fs.kind_name(), kind);
    }
}

#[test]
fn external_attribute_block() {
    if !have_tools() {
        return;
    }
    let img = Image::new("xattr", 32, &["-I", "128"]);
    img.put("/a", &pattern(10_000, 3));
    img.put("/b", &pattern(10_000, 4));
    img.debugfs("ea_set /a user.note hello");
    img.debugfs("ea_set /b user.note hello");
    img.assert_clean("setup");
    img.open()
        .write_file("/a", &pattern(20_000, 5))
        .expect("overwrite");
    img.assert_clean("overwrite of a file with an attribute block");
    assert!(img.debugfs("ea_list /a").contains("user.note"));
    img.open().delete("/a", false).expect("delete a");
    img.open().delete("/b", false).expect("delete b");
    img.assert_clean("delete of files with an attribute block");
}

#[test]
fn indexed_directory() {
    if !have_tools() {
        return;
    }
    let img = Image::new("htree", 64, &["-b", "1024"]);
    {
        let mut fs = img.open();
        fs.make_dir("/d").expect("mkdir");
        for i in 0..400 {
            fs.write_file(&format!("/d/entry-number-{i:05}"), b"x")
                .expect("create");
        }
    }
    // The checker's optimiser builds the hash index.
    let _ = Command::new("e2fsck")
        .args(["-f", "-y", "-D"])
        .arg(img.path())
        .output();
    assert!(img.debugfs("htree_dump /d").contains("Root node dump"));
    img.assert_clean("indexing");
    {
        let mut fs = img.open();
        fs.delete("/d/entry-number-00007", false).expect("delete");
        for i in 0..100 {
            fs.write_file(&format!("/d/new-entry-{i:05}"), b"y")
                .expect("add");
        }
    }
    img.assert_clean("changes in an indexed directory");
}

#[test]
fn immutable_and_append_only_are_honoured() {
    if !have_tools() {
        return;
    }
    let img = Image::new("flags", 32, &[]);
    img.debugfs("mkdir /d");
    img.put("/d/locked", b"keep me");
    img.put("/d/log", b"line");
    img.put("/d/free", b"free");
    // EXT4_EXTENTS_FL plus immutable (0x10) or append-only (0x20).
    img.debugfs("set_inode_field /d/locked flags 0x80010");
    img.debugfs("set_inode_field /d/log flags 0x80020");
    {
        let mut fs = img.open();
        assert!(fs.write_file("/d/locked", b"new").is_err());
        assert!(fs.write_file("/d/log", b"new").is_err());
        assert!(fs.delete("/d/locked", false).is_err());
        assert!(fs.delete("/d/log", false).is_err());
        // Refused as a whole: nothing inside may be gone.
        assert!(fs.delete("/d", true).is_err());
        assert_eq!(fs.list("/d").expect("list").len(), 3);
    }
    img.assert_clean("refused changes");
    {
        // The marks can be taken off, and then the changes go through.
        let mut fs = img.open();
        assert_eq!(fs.protection("/d/locked").expect("marks"), (true, false));
        fs.set_protection("/d/locked", false, false)
            .expect("unlock");
        fs.set_protection("/d/log", false, false).expect("unlock");
        fs.write_file("/d/locked", b"new").expect("write");
        fs.delete("/d", true).expect("delete");
    }
    img.assert_clean("unprotected");
}

#[test]
fn casefold_directory_compares_ignoring_case() {
    if !have_tools() {
        return;
    }
    let img = Image::new("casefold", 32, &["-O", "casefold"]);
    img.debugfs("mkdir /d");
    // EXT4_EXTENTS_FL plus EXT4_CASEFOLD_FL.
    img.debugfs("set_inode_field /d flags 0x40080000");
    {
        let mut fs = img.open();
        fs.write_file("/d/Name", b"x").expect("ascii");
        // Writing under another spelling replaces the file that is there.
        fs.write_file("/d/name", b"y").expect("same file");
        assert_eq!(fs.read_file_all("/d/NAME", 8).expect("read"), b"y");
        assert_eq!(fs.list("/d").expect("list").len(), 1, "no second entry");
        assert!(fs.make_dir("/d/NAME").is_err(), "same name");
        // Unicode names fold with the Unicode 12.1 rules, as the kernel does.
        fs.write_file("/d/ação", b"x").expect("accented");
        assert!(fs.make_dir("/d/AÇÃO").is_err(), "same name, other case");
        fs.make_dir("/d/sub").expect("sub");
        assert!(fs.write_file("/d/sub/A", b"x").is_ok());
        assert!(fs.make_dir("/d/sub/a").is_err(), "inherited");
    }
    img.assert_clean("casefold");
}

#[test]
fn full_volume_overwrite_keeps_the_old_content() {
    if !have_tools() {
        return;
    }
    let img = Image::new("full", 16, &["-O", "^has_journal"]);
    let old = pattern(1 << 20, 6);
    {
        let mut fs = img.open();
        fs.write_file("/f", &old).expect("first");
        assert!(fs.write_file("/f", &pattern(32 << 20, 7)).is_err());
        assert_eq!(fs.read_file_all("/f", 1 << 24).expect("read"), old);
    }
    img.assert_clean("refused overwrite");
}

/// The grace timers of the quota records follow the usage like the kernel's:
/// crossing a soft limit starts one (now + the grace time of the file), going
/// back under it clears it. The limits are set by patching the quota file.
#[test]
fn ext4_quota_soft_limit_timers() {
    if !have_tools() {
        return;
    }
    let img = Image::new("qtimer", 64, &["-O", "quota", "-b", "1024"]);
    let debugfs = |cmd: &str| -> String {
        let o = Command::new("debugfs")
            .args(["-R", cmd])
            .arg(img.path())
            .output()
            .expect("debugfs");
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    // the record of uid 1234 appears with the first file it owns
    {
        let mut fs = img.open();
        fs.write_file("/a", b"x").expect("write");
        fs.set_owner("/a", 1234, 1234).expect("owner");
    }
    let record_at = |img: &Image| -> (u64, usize) {
        let data = std::fs::read(img.path()).expect("image");
        for n in 0..64u64 {
            let out = debugfs(&format!("bmap <3> {n}"));
            let Ok(phys) = out.trim().parse::<u64>() else {
                continue;
            };
            let base = phys as usize * 1024;
            for k in 0..14 {
                let p = base + 16 + k * 72;
                if p + 72 > data.len() {
                    break;
                }
                let id = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
                let used = u64::from_le_bytes(data[p + 24..p + 32].try_into().unwrap());
                if id == 1234 && used > 0 {
                    return (phys, 16 + k * 72);
                }
            }
        }
        panic!("record of uid 1234 not found");
    };
    let (phys, at) = record_at(&img);
    let read = |img: &Image| -> (u64, u64, u64) {
        let data = std::fs::read(img.path()).expect("image");
        let p = phys as usize * 1024 + at;
        let f = |o: usize| u64::from_le_bytes(data[p + o..p + o + 8].try_into().unwrap());
        (f(24), f(56), f(64)) // curinodes, btime, itime
    };
    let grace = {
        let data = std::fs::read(img.path()).expect("image");
        let hdr = debugfs("bmap <3> 0").trim().parse::<u64>().expect("header block") as usize;
        u32::from_le_bytes(data[hdr * 1024 + 12..hdr * 1024 + 16].try_into().unwrap())
    };
    // soft limit of one inode (isoft at 16)
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(img.path())
            .expect("image");
        f.seek(SeekFrom::Start(phys * 1024 + at as u64 + 16)).unwrap();
        f.write_all(&1u64.to_le_bytes()).unwrap();
    }
    img.assert_clean("limit set");
    assert_eq!(read(&img).2, 1, "no timer yet (1 marks a record in use)");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut fs = img.open();
        fs.write_file("/b", b"y").expect("write");
        fs.set_owner("/b", 1234, 1234).expect("owner");
    }
    let (inodes, _, itime) = read(&img);
    assert_eq!(inodes, 2);
    assert!(
        itime >= before + u64::from(grace) && itime <= before + u64::from(grace) + 120,
        "timer {itime} for grace {grace} (started after {before})"
    );
    img.assert_clean("over the soft limit");
    {
        let mut fs = img.open();
        fs.write_file("/c", b"z").expect("write");
        fs.set_owner("/c", 1234, 1234).expect("owner");
    }
    assert_eq!(read(&img).2, itime, "a running timer is left alone");
    {
        let mut fs = img.open();
        fs.delete("/b", false).expect("delete");
        fs.delete("/c", false).expect("delete");
    }
    let (inodes, _, itime) = read(&img);
    assert_eq!(inodes, 1);
    assert_eq!(itime, 0, "back under the limit: the timer stops");
    img.assert_clean("under the limit again");
}

/// The same for the soft limit of space (blocks): the block timer.
/// The grace timers of the quota records follow the usage like the kernel's:
/// crossing a soft limit starts one (now + the grace time of the file), going
/// back under it clears it. The limits are set by patching the quota file.
#[test]
fn ext4_quota_soft_block_limit_timers() {
    if !have_tools() {
        return;
    }
    let img = Image::new("qtimerb", 64, &["-O", "quota", "-b", "1024"]);
    let debugfs = |cmd: &str| -> String {
        let o = Command::new("debugfs")
            .args(["-R", cmd])
            .arg(img.path())
            .output()
            .expect("debugfs");
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    // the record of uid 1234 appears with the first file it owns
    {
        let mut fs = img.open();
        fs.write_file("/a", b"x").expect("write");
        fs.set_owner("/a", 1234, 1234).expect("owner");
    }
    let record_at = |img: &Image| -> (u64, usize) {
        let data = std::fs::read(img.path()).expect("image");
        for n in 0..64u64 {
            let out = debugfs(&format!("bmap <3> {n}"));
            let Ok(phys) = out.trim().parse::<u64>() else {
                continue;
            };
            let base = phys as usize * 1024;
            for k in 0..14 {
                let p = base + 16 + k * 72;
                if p + 72 > data.len() {
                    break;
                }
                let id = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
                let used = u64::from_le_bytes(data[p + 24..p + 32].try_into().unwrap());
                if id == 1234 && used > 0 {
                    return (phys, 16 + k * 72);
                }
            }
        }
        panic!("record of uid 1234 not found");
    };
    let (phys, at) = record_at(&img);
    let read = |img: &Image| -> (u64, u64, u64) {
        let data = std::fs::read(img.path()).expect("image");
        let p = phys as usize * 1024 + at;
        let f = |o: usize| u64::from_le_bytes(data[p + o..p + o + 8].try_into().unwrap());
        (f(48), f(56), f(64)) // curspace, btime, itime
    };
    let grace = {
        let data = std::fs::read(img.path()).expect("image");
        let hdr = debugfs("bmap <3> 0").trim().parse::<u64>().expect("header block") as usize;
        u32::from_le_bytes(data[hdr * 1024 + 8..hdr * 1024 + 12].try_into().unwrap())
    };
    // soft limit of 4096 bytes of space (bsoft at 40)
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(img.path())
            .expect("image");
        f.seek(SeekFrom::Start(phys * 1024 + at as u64 + 40)).unwrap();
        f.write_all(&4u64.to_le_bytes()).unwrap(); // in 1 KiB quota blocks
    }
    img.assert_clean("limit set");
    assert!(read(&img).1 <= 1, "no block timer yet");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut fs = img.open();
        fs.write_file("/b", &vec![7u8; 8192]).expect("write");
        fs.set_owner("/b", 1234, 1234).expect("owner");
    }
    let (space, itime, _) = read(&img);
    assert!(space > 4096, "space {space}");
    assert!(
        itime >= before + u64::from(grace) && itime <= before + u64::from(grace) + 120,
        "timer {itime} for grace {grace} (started after {before})"
    );
    img.assert_clean("over the soft limit");
    {
        let mut fs = img.open();
        fs.write_file("/c", b"z").expect("write");
        fs.set_owner("/c", 1234, 1234).expect("owner");
    }
    assert_eq!(read(&img).1, itime, "a running timer is left alone");
    {
        let mut fs = img.open();
        fs.delete("/b", false).expect("delete");
        fs.delete("/c", false).expect("delete");
    }
    let (space, btime, _) = read(&img);
    assert!(space <= 4096, "space {space}");
    assert_eq!(btime, 0, "back under the limit: the timer stops");
    img.assert_clean("under the limit again");
}
