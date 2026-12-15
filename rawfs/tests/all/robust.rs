//! Item 20: corrupted images must give errors, never a crash; very large
//! volumes; a matrix of formatting options.

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions as BtrfsOptions};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions as Ext4Options};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool(name: &str, args: &[&str]) -> (bool, String) {
    match Command::new(name).args(args).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn format(name: &str, bytes: u64, mkfs: &str, args: &[&str]) -> Option<PathBuf> {
    let path = std::env::temp_dir().join(format!("rawfs-robust-{}-{name}", std::process::id()));
    let file = std::fs::File::create(&path).ok()?;
    file.set_len(bytes).ok()?;
    let mut all = vec!["-q", if mkfs == "mkfs.btrfs" { "-f" } else { "-F" }];
    all.extend_from_slice(args);
    all.push(path.to_str()?);
    let (ok, text) = tool(mkfs, &all);
    if !ok {
        eprintln!("skipping {name}: {text}");
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(path)
}

fn source(path: &Path) -> Box<FileSource> {
    Box::new(FileSource::open_rw(path.to_str().unwrap()).expect("open"))
}

enum Volume {
    Ext(Box<Ext4Fs>),
    Btrfs(Box<BtrfsFs>),
}

macro_rules! each {
    ($v:expr, $fs:ident => $call:expr) => {
        match $v {
            Volume::Ext($fs) => $call,
            Volume::Btrfs($fs) => $call,
        }
    };
}

fn open(path: &Path, btrfs: bool) -> rawfscore::fs_core::Result<Volume> {
    Ok(if btrfs {
        Volume::Btrfs(Box::new(BtrfsFs::open_with_opts(
            source(path),
            0,
            &BtrfsOptions { writable: true },
        )?))
    } else {
        Volume::Ext(Box::new(Ext4Fs::open(
            source(path),
            0,
            &Ext4Options {
                allow_dirty: true,
                writable: true,
            },
        )?))
    })
}

/// Every kind of entry and operation; the results are returned, not assumed.
fn write_everything(v: &mut Volume) -> rawfscore::fs_core::Result<()> {
    each!(v, fs => {
        fs.make_dir("/d")?;
        fs.make_dir("/d/sub")?;
        fs.write_file("/d/small", b"abc")?;
        fs.write_file("/d/big", &vec![7u8; 300_000])?;
        for i in 0..60 {
            fs.write_file(&format!("/d/sub/file-with-a-longer-name-{i:03}"), b"x")?;
        }
        fs.rename("/d/small", "/d/sub/moved")?;
        fs.hard_link("/d/big", "/d/again")?;
        fs.symlink("/d/link", "sub/moved")?;
        fs.set_permissions("/d/big", 0o600)?;
        fs.set_owner("/d/big", 1000, 1000)?;
        fs.set_attribute("/d/big", "user.note", Some(b"hello"))?;
        fs.delete("/d/again", false)?;
        Ok(())
    })
}

fn read_everything(v: &Volume, path: &str, depth: u32, budget: &mut u32) {
    let list = each!(v, fs => fs.list(path));
    let Ok(list) = list else { return };
    for e in list {
        if *budget == 0 || e.name == "." || e.name == ".." {
            continue;
        }
        *budget -= 1;
        let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
        if e.is_dir {
            if depth < 8 {
                read_everything(v, &child, depth + 1, budget);
            }
        } else {
            let mut buf = vec![0u8; 65536];
            let _ = each!(v, fs => fs.read_file(&child, 0, &mut buf));
        }
        let _ = each!(v, fs => fs.attributes(&child));
        let _ = each!(v, fs => fs.ownership(&child));
    }
}

/// Damages bytes where the metadata is and uses the volume. Any error is
/// fine; a panic fails the test.
fn fuzz(name: &str, btrfs: bool, bytes: u64, mkfs: &str, args: &[&str], rounds: u64) {
    let Some(base) = format(name, bytes, mkfs, args) else {
        return;
    };
    {
        let mut v = open(&base, btrfs).expect("open");
        write_everything(&mut v).expect("fill");
    }
    let good = std::fs::read(&base).expect("read");
    // the 4 KiB pages holding anything: that is where damage matters
    let used: Vec<usize> = (0..good.len() / 4096)
        .filter(|&p| good[p * 4096..][..4096].iter().any(|&b| b != 0))
        .collect();
    let work = base.with_extension("fuzz");
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for round in 0..rounds {
        let mut bad = good.clone();
        for _ in 0..1 + next(24) {
            let page = used[next(used.len() as u64) as usize];
            // mostly the headers at the start of a block
            let span = if next(2) == 0 { 128 } else { 4096 };
            let at = page * 4096 + next(span) as usize;
            let value = match next(4) {
                0 => 0,
                1 => 0xFF,
                _ => next(256) as u8,
            };
            for b in bad.iter_mut().skip(at).take(1 + next(4) as usize) {
                *b = value;
            }
        }
        std::fs::write(&work, &bad).expect("write");
        let outcome = std::panic::catch_unwind(|| {
            let Ok(mut v) = open(&work, btrfs) else {
                return;
            };
            let mut budget = 500;
            read_everything(&v, "/", 0, &mut budget);
            let _ = each!(&mut v, fs => fs.write_file("/fuzz-new", &[1u8; 9000]));
            let _ = each!(&mut v, fs => fs.write_file("/d/big", &[2u8; 5000]));
            let _ = each!(&mut v, fs => fs.rename("/d/sub/moved", "/moved"));
            let _ = each!(&mut v, fs => fs.delete("/d", true));
        });
        assert!(
            outcome.is_ok(),
            "{name}: panic in round {round} (image kept at {})",
            work.display()
        );
    }
    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&work);
}

fn rounds() -> u64 {
    std::env::var("RAWFS_FUZZ_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150)
}

#[test]
fn damaged_ext4_images_do_not_crash() {
    fuzz("fz4", false, 16 << 20, "mkfs.ext4", &[], rounds());
}

#[test]
fn damaged_ext4_images_without_checksums_do_not_crash() {
    let args = ["-O", "^metadata_csum,inline_data"];
    fuzz("fz4n", false, 16 << 20, "mkfs.ext4", &args, rounds());
}

#[test]
fn damaged_ext2_images_do_not_crash() {
    fuzz("fz2", false, 16 << 20, "mkfs.ext2", &[], rounds());
}

#[test]
fn damaged_btrfs_images_do_not_crash() {
    // Checksums reject most damage; the superblock and data still reach
    // the code behind them.
    fuzz("fzb", true, 128 << 20, "mkfs.btrfs", &[], rounds() / 3);
}

/// A volume filled by Linux with content kept in the inodes, then changed.
#[test]
fn inline_data_is_written() {
    for (name, args) in [
        ("in256", &["-O", "inline_data"][..]),
        ("in1k", &["-O", "inline_data", "-I", "1024"]),
    ] {
        let Some(path) = format(name, 32 << 20, "mkfs.ext4", args) else {
            return;
        };
        let script = r#"
import os, sys
os.chdir(sys.argv[1])
for n in ("f1", "f2", "f3"):
    open(n, "w").write("short")
open("f4", "wb").write(bytes(100))
for d in ("d1", "d2", "d3", "d1/in"):
    os.mkdir(d)
open("d1/a", "w").close()
open("d2/b", "w").close()
"#;
        if crate::ext4_meta::kernel(&path, script).is_none() {
            return;
        }
        {
            let Volume::Ext(mut fs) = open(&path, false).expect("open") else {
                unreachable!()
            };
            fs.write_file("/f1", &[5u8; 7000])
                .expect("overwrite inline file");
            fs.delete("/f2", false).expect("delete inline file");
            fs.rename("/f3", "/d1/f3").expect("into inline folder");
            fs.set_attribute("/f4", "user.k", Some(b"v"))
                .expect("xattr");
            fs.write_file("/d3/new", b"n")
                .expect("new in inline folder");
            fs.rename("/d1/in", "/d2/in").expect("move inline folder");
            fs.delete("/d2", true).expect("delete inline tree");
        }
        let (ok, text) = tool("e2fsck", &["-fn", path.to_str().unwrap()]);
        assert!(ok, "{name}: {text}");
        let out = crate::ext4_meta::kernel(
            &path,
            r#"
import os, sys
os.chdir(sys.argv[1])
print(open("d1/f3").read())
print(os.stat("f1").st_size, os.stat("f4").st_size, os.getxattr("f4", "user.k").decode())
print(open("d3/new").read())
print(not os.path.exists("d2"))
"#,
        )
        .expect("mount");
        assert_eq!(out.trim(), "short\n7000 100 v\nn\nTrue", "{name}");
        let _ = std::fs::remove_file(&path);
    }
}

/// Enough groups that the descriptors spread over several meta groups.
#[test]
fn meta_bg_with_many_groups() {
    let args = [
        "-O",
        "meta_bg,^resize_inode,^flex_bg",
        "-b",
        "1024",
        "-g",
        "256",
    ];
    let Some(path) = format("mbg", 64 << 20, "mkfs.ext4", &args) else {
        return;
    };
    {
        let Volume::Ext(mut fs) = open(&path, false).expect("open") else {
            unreachable!()
        };
        // enough content to reach groups past the first sets
        for i in 0..40 {
            fs.write_file(&format!("/f{i}"), &vec![i as u8; 1 << 20])
                .expect("fill");
        }
        for i in 0..40 {
            if i % 3 == 0 {
                fs.delete(&format!("/f{i}"), false).expect("delete");
            }
        }
    }
    let (ok, text) = tool("e2fsck", &["-fn", path.to_str().unwrap()]);
    assert!(ok, "{text}");
    let _ = std::fs::remove_file(&path);
}

/// Owners the volume has never seen get quota records.
#[test]
fn quota_records_are_created() {
    for (name, block) in [("q1k", "1024"), ("q4k", "4096")] {
        let args = ["-O", "quota", "-b", block];
        let Some(path) = format(name, 64 << 20, "mkfs.ext4", &args) else {
            return;
        };
        {
            let Volume::Ext(mut fs) = open(&path, false).expect("open") else {
                unreachable!()
            };
            // many owners: new tree blocks and new record blocks
            for i in 0..60u32 {
                let file = format!("/f{i}");
                fs.write_file(&file, &[1u8; 3000]).expect("write");
                let id = if i < 45 { 1000 + i } else { i * 0x0101_0007 };
                fs.set_owner(&file, id, id).expect("owner");
            }
            fs.delete("/f3", false).expect("delete");
        }
        let (ok, text) = tool("e2fsck", &["-fn", path.to_str().unwrap()]);
        assert!(ok && !text.contains("QUOTA"), "{name}: {text}");
        let _ = std::fs::remove_file(&path);
    }
}

/// Writes, checks with the Linux tool and reads back.
fn exercise(name: &str, btrfs: bool, bytes: u64, mkfs: &str, args: &[&str]) {
    let Some(path) = format(name, bytes, mkfs, args) else {
        return;
    };
    {
        let mut v = open(&path, btrfs).unwrap_or_else(|e| panic!("{name}: open: {e}"));
        write_everything(&mut v).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let file = path.to_str().unwrap();
    let (ok, text) = if btrfs {
        tool("btrfs", &["check", "--check-data-csum", file])
    } else {
        tool("e2fsck", &["-fn", file])
    };
    assert!(ok, "{name}: check:\n{text}");
    let v = open(&path, btrfs).expect("reopen");
    let mut buf = [0u8; 16];
    let n = each!(&v, fs => fs.read_file("/d/sub/moved", 0, &mut buf)).expect("read");
    assert_eq!(&buf[..n], b"abc", "{name}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn ext_format_matrix() {
    let cases: &[(&str, &str, &[&str])] = &[
        ("b1k", "mkfs.ext4", &["-b", "1024"]),
        ("b2k", "mkfs.ext4", &["-b", "2048"]),
        ("i128", "mkfs.ext4", &["-I", "128"]),
        ("i1024", "mkfs.ext4", &["-I", "1024"]),
        ("nojournal", "mkfs.ext4", &["-O", "^has_journal"]),
        ("no64", "mkfs.ext4", &["-O", "^64bit"]),
        ("noflex", "mkfs.ext4", &["-O", "^flex_bg"]),
        ("metabg", "mkfs.ext4", &["-O", "meta_bg,^resize_inode"]),
        ("inline", "mkfs.ext4", &["-O", "inline_data"]),
        ("sparse2", "mkfs.ext4", &["-O", "sparse_super2"]),
        ("quota", "mkfs.ext4", &["-O", "quota"]),
        ("largedir", "mkfs.ext4", &["-O", "large_dir"]),
        ("ext3-1k", "mkfs.ext3", &["-b", "1024"]),
        ("ext2", "mkfs.ext2", &[]),
    ];
    for (name, mkfs, args) in cases {
        exercise(name, false, 64 << 20, mkfs, args);
    }
}

#[test]
fn btrfs_format_matrix() {
    let cases: &[(&str, &[&str])] = &[
        ("n4k", &["--nodesize", "4096"]),
        ("n64k", &["--nodesize", "65536"]),
        ("dup", &["-m", "dup", "-d", "dup"]),
        ("single", &["-m", "single", "-d", "single"]),
        ("mixed", &["--mixed"]),
        ("xxhash", &["--csum", "xxhash"]),
        ("blake2", &["--csum", "blake2"]),
        ("noholes-off", &["-O", "^no-holes"]),
    ];
    for (name, args) in cases {
        exercise(name, true, 256 << 20, "mkfs.btrfs", args);
    }
}

#[test]
fn very_large_volumes() {
    // sparse images: only what is written takes space
    exercise(
        "huge4",
        false,
        4 << 40,
        "mkfs.ext4",
        &["-E", "lazy_itable_init=1,nodiscard", "-i", "4194304"],
    );
    exercise("hugeb", true, 8 << 40, "mkfs.btrfs", &["-K"]);
}
