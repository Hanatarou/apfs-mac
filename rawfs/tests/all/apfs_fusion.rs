//! APFS Fusion containers (a main device and a tier 2 device), made by the
//! mkapfs of apfsprogs git (RAWFS_APFSPROGS_NEW, default
//! /home/claude/apfsb/src) and judged by its `apfsck -F`. The writer puts
//! data on the main device while it has room and spills to the tier 2
//! device after that.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_apfs;
use rawfscore::fs_core::FileSystem as _;
use rawfscore::fs_engine::Engine as _;

/// The apfsprogs of git: a source folder (RAWFS_APFSPROGS_NEW or
/// RAWFS_APFS_TOOL_DIR, one sub-folder per tool) or the installed ones.
/// Returns the paths of mkapfs and apfsck.
fn tools() -> Option<Tools> {
    for v in ["RAWFS_APFSPROGS_NEW", "RAWFS_APFS_TOOL_DIR"] {
        if let Ok(d) = std::env::var(v) {
            let (m, c) = (PathBuf::from(&d).join("mkapfs/mkapfs"), PathBuf::from(&d).join("apfsck/apfsck"));
            if m.exists() && c.exists() {
                return Some(Tools { mkapfs: m, apfsck: c });
            }
        }
    }
    let (m, c) = (crate::apfs_common::tool("mkapfs")?, crate::apfs_common::tool("apfsck")?);
    Some(Tools { mkapfs: m.into(), apfsck: c.into() })
}

struct Tools {
    mkapfs: PathBuf,
    apfsck: PathBuf,
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(11).wrapping_add(seed) ^ (i >> 10) as u8).collect()
}

fn judge(t: &Tools, d: &Dir, when: &str) {
    let o = Command::new(&t.apfsck)
        .args(["-F", d.0.join("t2.img").to_str().unwrap(), d.0.join("main.img").to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success() && text.trim().is_empty(), "{when}: {text}");
}

fn src(p: PathBuf, rw: bool) -> Box<dyn DiskSource> {
    Box::new(if rw { FileSource::open_rw(p.to_str().unwrap()) } else { FileSource::open(p.to_str().unwrap()) }.expect("open"))
}

#[test]
fn apfs_fusion_container_is_read_and_written_on_the_main_device() {
    let Some(t) = tools() else {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "apfsprogs of git missing");
        return;
    };
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-fusion-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    for (n, mb) in [("main.img", 200u64), ("t2.img", 100)] {
        std::fs::File::create(dir.0.join(n)).unwrap().set_len(mb << 20).unwrap();
    }
    let o = Command::new(&t.mkapfs)
        .args(["-F", "t2.img", "-B", "25600", "main.img"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    judge(&t, &dir, "fresh");
    // alone, the container is refused: it needs its second device
    let alone = fs_apfs::open(src(dir.0.join("main.img"), false), 0, false);
    assert!(alone.is_err());
    let before = std::fs::read(dir.0.join("t2.img")).unwrap();
    {
        let mut fs = fs_apfs::open_fusion(
            src(dir.0.join("main.img"), true),
            0,
            src(dir.0.join("t2.img"), true),
            0,
            true,
        )
        .expect("open");
        assert!(fs.writable(), "not writable");
        fs.make_dir("/d").unwrap();
        for k in 0..12usize {
            let d = data(30_000 + k * 7919, k as u8);
            let mut r = &d[..];
            fs.write_from(&format!("/d/f{k}"), d.len() as u64, &mut r).unwrap();
        }
        let big = data(60 << 20, 9);
        let mut r = &big[..];
        fs.write_from("/d/big", big.len() as u64, &mut r).unwrap();
        fs.delete("/d/f3", false).unwrap();
    }
    judge(&t, &dir, "after writes");
    let after = std::fs::read(dir.0.join("t2.img")).unwrap();
    assert!(before[4096..] == after[4096..], "the tier 2 device was written");
    let fs = fs_apfs::open_fusion(src(dir.0.join("main.img"), false), 0, src(dir.0.join("t2.img"), false), 0, false).expect("reopen");
    assert!(fs.read_file_all("/d/big", 100 << 20).unwrap() == data(60 << 20, 9));
    assert_eq!(fs.read_file_all("/d/f7", 1 << 20).unwrap(), data(30_000 + 7 * 7919, 7));
}

/// A main device too small for the data: the rest goes to the tier 2 device
/// (addresses from 0x4000000000000000 / block size), `apfsck -F` checks the
/// bitmaps of both devices, and the files read back whole.
#[test]
fn apfs_fusion_data_spills_to_the_tier_2_device() {
    let Some(t) = tools() else {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "apfsprogs of git missing");
        return;
    };
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-fusion-spill-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    for (n, mb) in [("main.img", 48u64), ("t2.img", 160)] {
        std::fs::File::create(dir.0.join(n)).unwrap().set_len(mb << 20).unwrap();
    }
    let o = Command::new(&t.mkapfs)
        .args(["-F", "t2.img", "-B", "40960", "main.img"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    judge(&t, &dir, "fresh");
    let before = std::fs::read(dir.0.join("t2.img")).unwrap();
    let open = |rw: bool| {
        fs_apfs::open_fusion(src(dir.0.join("main.img"), rw), 0, src(dir.0.join("t2.img"), rw), 0, rw).expect("open")
    };
    {
        let mut fs = open(true);
        fs.make_dir("/d").unwrap();
        for k in 0..4usize {
            let d = data(25 << 20, k as u8);
            let mut r = &d[..];
            fs.write_from(&format!("/d/big{k}"), d.len() as u64, &mut r).unwrap_or_else(|e| panic!("big{k}: {e:?}"));
            // checked at the end
        }
        fs.delete("/d/big1", false).unwrap();
        let d = data(30 << 20, 77);
        let mut r = &d[..];
        fs.write_from("/d/again", d.len() as u64, &mut r).unwrap();
    }
    judge(&t, &dir, "after writes");
    let after = std::fs::read(dir.0.join("t2.img")).unwrap();
    assert!(before[4096..] != after[4096..], "nothing went to the tier 2 device");
    let fs = open(false);
    for k in [0usize, 2, 3] {
        assert!(fs.read_file_all(&format!("/d/big{k}"), 100 << 20).unwrap() == data(25 << 20, k as u8), "big{k}");
    }
    assert!(fs.read_file_all("/d/again", 100 << 20).unwrap() == data(30 << 20, 77));
    drop(fs);
    // An independent reader (tools/apfsread.cpp on the apfs-fuse library) reads
    // the same container, tier 2 included, and every file must match.
    if let Some(reader) = std::env::var_os("RAWFS_APFSREAD") {
        let out = dir.0.join("out");
        let o = Command::new(reader)
            .args(["main.img", "t2.img"])
            .arg(&out)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success() && text.contains("DONE") && !text.contains("FAILED"), "apfs-fuse reader: {text}");
        for (name, d) in [
            ("big0", data(25 << 20, 0)),
            ("big2", data(25 << 20, 2)),
            ("big3", data(25 << 20, 3)),
            ("again", data(30 << 20, 77)),
        ] {
            let got = std::fs::read(out.join("d").join(name)).unwrap();
            assert!(got == d, "apfs-fuse reads {name} differently");
        }
        assert!(!out.join("d/big1").exists());
    } else {
        eprintln!("RAWFS_APFSREAD not set: tier 2 reads not checked by the apfs-fuse library");
    }
    // The real apfs-fuse driver mounts the pair (-f names the tier 2 device)
    // and the files are read through the kernel.
    if let Some(drv) = std::env::var_os("RAWFS_APFSFUSE") {
        let mnt = dir.0.join("mnt");
        std::fs::create_dir_all(&mnt).unwrap();
        let o = Command::new(&drv)
            .args(["-f", "t2.img", "main.img"])
            .arg(&mnt)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(o.status.success(), "apfs-fuse mount: {}", String::from_utf8_lossy(&o.stderr));
        let mut all = true;
        let mut why = String::new();
        for (name, d) in [("big0", data(25 << 20, 0)), ("big2", data(25 << 20, 2)), ("again", data(30 << 20, 77))] {
            // the volume sits under root/ in the mount
            match std::fs::read(mnt.join("root/d").join(name)) {
                Ok(got) if got == d => {}
                Ok(_) => {
                    all = false;
                    why.push_str(&format!("{name} differs; "));
                }
                Err(e) => {
                    all = false;
                    why.push_str(&format!("{name}: {e}; "));
                }
            }
        }
        let _ = Command::new("fusermount3").arg("-u").arg(&mnt).output();
        assert!(all, "apfs-fuse driver: {why}");
    } else {
        eprintln!("RAWFS_APFSFUSE not set: the apfs-fuse driver did not mount the pair");
    }
}

fn fletcher64(block: &[u8]) -> [u8; 8] {
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in block[8..].chunks_exact(4) {
        s1 = (s1 + u64::from(u32::from_le_bytes(w.try_into().unwrap()))) % 0xffff_ffff;
        s2 = (s2 + s1) % 0xffff_ffff;
    }
    let c1 = 0xffff_ffff - ((s1 + s2) % 0xffff_ffff);
    let c2 = 0xffff_ffff - ((s1 + c1) % 0xffff_ffff);
    let mut o = [0u8; 8];
    o[..4].copy_from_slice(&(c1 as u32).to_le_bytes());
    o[4..].copy_from_slice(&(c2 as u32).to_le_bytes());
    o
}

/// Adds `bits` to the internal flags of inode `ino` (a child of the root
/// folder) in every live copy of its record, fixing the block checksums:
/// how a test pins a file, since nothing in the program does.
fn add_inode_flags(img: &Path, ino: u64, bits: u64) -> usize {
    let mut d = std::fs::read(img).unwrap();
    let mut pat = 2u64.to_le_bytes().to_vec();
    pat.extend_from_slice(&ino.to_le_bytes());
    let (mut n, mut pos) = (0, 0);
    while let Some(i) = d[pos..].windows(16).position(|w| w == &pat[..]).map(|x| x + pos) {
        pos = i + 1;
        let b = i / 4096 * 4096;
        if i + 56 > b + 4096 || d[b..b + 8] != fletcher64(&d[b..b + 4096]) {
            continue;
        }
        let f = u64::from_le_bytes(d[i + 48..i + 56].try_into().unwrap());
        d[i + 48..i + 56].copy_from_slice(&(f | bits).to_le_bytes());
        let c = fletcher64(&d[b..b + 4096]);
        d[b..b + 8].copy_from_slice(&c);
        n += 1;
    }
    std::fs::write(img, d).unwrap();
    n
}

/// Files pinned to a device of a Fusion container stay on it: pinned to the
/// tier 2 device they go there although the main one has room, pinned to the
/// main one they never spill over (the write fails when it is full) while an
/// unpinned file of the same size spills.
#[test]
fn apfs_fusion_pinned_files_keep_to_their_device() {
    let Some(t) = tools() else {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "apfsprogs of git missing");
        return;
    };
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-fusion-pin-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    for (n, mb) in [("main.img", 48u64), ("t2.img", 160)] {
        std::fs::File::create(dir.0.join(n)).unwrap().set_len(mb << 20).unwrap();
    }
    let o = Command::new(&t.mkapfs).args(["-F", "t2.img", "-B", "40960", "main.img"]).current_dir(&dir.0).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let open = |rw: bool| fs_apfs::ApfsFs::open_with(src(dir.0.join("main.img"), rw), 0, Some((src(dir.0.join("t2.img"), rw), 0)), rw).expect("open");
    let put = |fs: &mut fs_apfs::ApfsFs, p: &str, d: &[u8]| {
        let mut r = d;
        fs.write_from(p, d.len() as u64, &mut r)
    };
    let ino = |fs: &fs_apfs::ApfsFs, p: &str| u64::from(fs.lookup(p).unwrap().inode);
    let (ia, ib) = {
        let mut fs = open(true);
        put(&mut fs, "/a", &data(4096, 1)).unwrap();
        put(&mut fs, "/b", &data(4096, 2)).unwrap();
        (ino(&fs, "/a"), ino(&fs, "/b"))
    };
    assert!(add_inode_flags(&dir.0.join("main.img"), ia, 0x2000) >= 1, "/a record not found");
    assert!(add_inode_flags(&dir.0.join("main.img"), ib, 0x1000) >= 1, "/b record not found");
    let before = std::fs::read(dir.0.join("t2.img")).unwrap();
    {
        let mut fs = open(true);
        assert_eq!(fs.inode_flags("/a").unwrap() & 0x3000, 0x2000);
        // 3 MiB pinned to tier 2: the main device has room, the data still go to tier 2
        put(&mut fs, "/a", &data(3 << 20, 3)).unwrap();
    }
    let mid = std::fs::read(dir.0.join("t2.img")).unwrap();
    assert!(before[4096..] != mid[4096..], "a file pinned to tier 2 did not go there");
    {
        let mut fs = open(true);
        // pinned to main, 60 MiB do not fit its 48 MiB: no spilling
        let big = data(60 << 20, 4);
        assert!(put(&mut fs, "/b", &big).is_err(), "a file pinned to main spilled to tier 2");
        // the same size unpinned spills and is written
        put(&mut fs, "/c", &big).unwrap();
    }
    let fs = open(false);
    assert!(fs.read_file_all("/a", 100 << 20).unwrap() == data(3 << 20, 3));
    assert!(fs.read_file_all("/c", 100 << 20).unwrap() == data(60 << 20, 4));
    assert_eq!(fs.read_file_all("/b", 1 << 20).unwrap(), data(4096, 2), "the failed write left /b as it was");
}
