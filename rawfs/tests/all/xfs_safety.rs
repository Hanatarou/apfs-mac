//! Refusals: dirty logs, features the writer does not keep, read-only
//! sources and full volumes. Every refusal leaves the image byte-identical.

use rawfscore::disk::FileSource;
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

fn write(fs: &mut dyn Engine, path: &str, data: &[u8]) -> Result<(), FsError> {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
}

/// Every kind of write, each expected to fail.
fn all_writes_fail(fs: &mut XfsFs) {
    assert!(write(fs, "/new", b"data").is_err());
    assert!(write(fs, "/f", b"other").is_err());
    assert!(fs.make_dir("/nd").is_err());
    assert!(fs.delete("/f", false).is_err());
    assert!(fs.rename("/f", "/g").is_err());
    assert!(fs.hard_link("/f", "/h").is_err());
    assert!(fs.symlink("/s", "f").is_err());
    assert!(fs.set_permissions("/f", 0o600).is_err());
    assert!(fs.set_owner("/f", 1, 1).is_err());
    assert!(fs.set_protection("/f", true, false).is_err());
    assert!(fs.set_attribute("/f", "user.a", Some(b"b")).is_err());
}

fn base(name: &str, args: &[&str]) -> Option<Img> {
    let img = Img::new(name, 64, args)?;
    let mut fs = img.open_rw();
    if fs.writable() {
        write(&mut fs, "/f", b"content").unwrap();
    }
    Some(img)
}

/// Sets superblock bits and fixes its checksum.
fn patch_sb(img: &Img, at: usize, or: u32) {
    let mut b = img.bytes();
    let v = u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) | or;
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
    let sect = u16::from_be_bytes([b[102], b[103]]) as usize;
    b[224..228].fill(0);
    let crc = crc32c(&b[..sect]);
    b[224..228].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(img.path(), &b).unwrap();
}

fn crc32c(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in d {
        c ^= u32::from(x);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// A volume whose log holds a committed transaction (power cut right
/// after the log write) is recovered by the first write, like the kernel
/// does at mount; reads before that show the recovered state.
#[test]
fn xfs_dirty_log_is_recovered_by_the_first_write() {
    let Some(img) = base("dirty", &[]) else {
        return;
    };
    let mut cut = 0;
    let dirty = loop {
        let copy = img.copy_to(&format!("d{cut}"));
        {
            let mut fs = open_cut(copy.path(), cut);
            let _ = fs.make_dir("/made");
        }
        let fs = copy.open_ro();
        if fs.needs_recovery() && fs.lookup("/made").is_ok() {
            break copy;
        }
        cut += 1;
        assert!(cut < 100, "no cut point leaves a committed transaction");
    };
    let before = dirty.bytes();
    let mut fs = dirty.open_rw();
    assert!(fs.writable());
    // Reads show the state log recovery would give, and change nothing.
    assert!(fs.lookup("/made").unwrap().is_dir);
    assert_eq!(fs.read_file_all("/f", 100).unwrap(), b"content");
    assert!(dirty.bytes() == before, "reading changed the image");
    fs.make_dir("/x").unwrap();
    drop(fs);
    repair_ok(dirty.path(), "after recovery by the first write");
    let fs = dirty.open_ro();
    assert!(!fs.needs_recovery());
    assert!(fs.lookup("/made").unwrap().is_dir);
    assert!(fs.lookup("/x").unwrap().is_dir);
}

/// V4 (no CRC) volumes are written, and the userspace checker agrees.
#[test]
fn xfs_v4_is_writable() {
    let Some(img) = base("v4", &["-m", "crc=0", "-n", "ftype=0"]) else {
        return;
    };
    let mut fs = img.open_rw();
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    fs.make_dir("/v4dir").unwrap();
    drop(fs);
    repair_ok(img.path(), "after a V4 write");
    assert!(img.open_ro().lookup("/v4dir").unwrap().is_dir);
}

#[test]
fn xfs_external_log_and_realtime_are_read_only() {
    for (name, args) in [
        ("extlog", vec!["-l", "logdev=__LOG__,size=16m"]),
        ("rt", vec!["-r", "rtdev=__LOG__,size=16m"]),
    ] {
        let side =
            std::env::temp_dir().join(format!("rawfs-x-{name}-side-{}.img", std::process::id()));
        std::fs::File::create(&side)
            .unwrap()
            .set_len(32 << 20)
            .unwrap();
        let side_s = side.to_str().unwrap().to_string();
        let args: Vec<String> = args.iter().map(|a| a.replace("__LOG__", &side_s)).collect();
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let img = Img::new(name, 64, &a);
        let _side = Img(side);
        let Some(img) = img else { continue };
        let before = img.bytes();
        let mut fs = img.open_rw();
        assert!(!fs.writable(), "{name}");
        eprintln!("{name}: {:?}", fs.write_refusal());
        all_writes_fail(&mut fs);
        fs.list("/").unwrap();
        drop(fs);
        assert!(img.bytes() == before, "{name}");
    }
}

#[test]
fn xfs_unknown_features() {
    // An unknown read-only-compatible bit: reads, no writes.
    let Some(img) = base("ro-compat", &[]) else {
        return;
    };
    patch_sb(&img, 212, 1 << 20);
    let before = img.bytes();
    let mut fs = img.open_rw();
    assert!(!fs.writable());
    assert_eq!(fs.read_file_all("/f", 100).unwrap(), b"content");
    all_writes_fail(&mut fs);
    drop(fs);
    assert!(img.bytes() == before);
    // An unknown incompatible bit: not even read.
    let Some(img) = base("incompat", &[]) else {
        return;
    };
    patch_sb(&img, 216, 1 << 28);
    let src = FileSource::open_rw(img.path().to_str().unwrap()).unwrap();
    assert!(matches!(
        XfsFs::open(Box::new(src), 0, true),
        Err(FsError::Unsupported(_))
    ));
}

#[test]
fn xfs_read_only_source() {
    let Some(img) = base("rosrc", &[]) else {
        return;
    };
    let before = img.bytes();
    // Writable engine over a source that cannot write.
    let src = FileSource::open(img.path().to_str().unwrap()).unwrap();
    let mut fs = XfsFs::open(Box::new(src), 0, true).unwrap();
    all_writes_fail(&mut fs);
    drop(fs);
    assert!(img.bytes() == before);
    // Read-only open.
    let mut fs = img.open_ro();
    assert!(!fs.writable());
    all_writes_fail(&mut fs);
    drop(fs);
    assert!(img.bytes() == before);
}

#[test]
fn xfs_full_volume() {
    if !have_repair() {
        return;
    }
    let Some(img) = base("full", &[]) else { return };
    let before = img.bytes();
    let mut fs = img.open_rw();
    // Far more than the volume holds: refused before anything changes.
    let huge = 200u64 << 20;
    let mut zero = std::io::repeat(0).take(huge);
    assert!(fs.write_from("/huge", huge, &mut zero).is_err());
    drop(fs);
    assert!(img.bytes() == before, "a refused write changed the image");
    // Fill it file by file until it refuses; then it must still be sound.
    let mut fs = img.open_rw();
    let chunk = pattern(4 << 20, 3);
    let mut n = 0;
    while write(&mut fs, &format!("/fill{n}"), &chunk).is_ok() {
        n += 1;
        assert!(n < 100);
    }
    let mut small = 0;
    while write(&mut fs, &format!("/small{small}"), &pattern(20000, small)).is_ok() {
        small += 1;
        assert!(small < 10000);
    }
    drop(fs);
    repair_ok(img.path(), "full volume");
    let fs = img.open_ro();
    for k in 0..n {
        assert_eq!(
            fs.read_file_all(&format!("/fill{k}"), 1 << 30).unwrap(),
            chunk
        );
    }
    // Space comes back after deletes.
    drop(fs);
    let mut fs = img.open_rw();
    for k in 0..n {
        fs.delete(&format!("/fill{k}"), false).unwrap();
    }
    write(&mut fs, "/again", &chunk).unwrap();
    drop(fs);
    repair_ok(img.path(), "after freeing");
}

use std::io::Read as _;
