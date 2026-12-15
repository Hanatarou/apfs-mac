//! F2FS write safety: volumes the writer cannot keep consistent open
//! read-only, every write is refused, and the image stays byte-identical.

use std::io::Cursor;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::Engine;

use crate::f2fs_util::*;

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn crc(data: &[u8]) -> u32 {
    let mut c = 0xF2F5_2010u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    c
}

/// Every kind of change, each of which must fail with `want`, leaving the
/// image as it was.
fn assert_refuses(img: &Image, fs: &mut dyn Engine, want: fn(&FsError) -> bool, when: &str) {
    let before = std::fs::read(img.path()).expect("read image");
    assert!(!fs.writable(), "{when}: writable");
    let data = pattern(10_000, 1);
    let results = [
        fs.write_from("/new", data.len() as u64, &mut Cursor::new(&data)),
        fs.make_dir("/newdir"),
        fs.delete("/keep", false),
        fs.rename("/keep", "/renamed"),
        fs.hard_link("/keep", "/hard"),
        fs.symlink("/sym", "keep"),
        fs.set_permissions("/keep", 0o600),
        fs.set_owner("/keep", 1, 1),
        fs.set_protection("/keep", true, false),
        fs.set_attribute("/keep", "user.x", Some(b"y")),
    ];
    for (i, r) in results.into_iter().enumerate() {
        match r {
            Err(e) if want(&e) => {}
            other => panic!("{when}: change {i} gave {other:?}"),
        }
    }
    // Reading still works.
    assert_eq!(
        fs.read_file_all("/keep", 1 << 20).expect("read"),
        pattern(5000, 4)
    );
    assert!(
        std::fs::read(img.path()).expect("read image") == before,
        "{when}: image changed"
    );
}

fn refused(e: &FsError) -> bool {
    matches!(e, FsError::WriteRefused(_))
}

fn dirty(e: &FsError) -> bool {
    matches!(e, FsError::Dirty(_))
}

fn with_file(name: &str, args: &[&str]) -> Option<Image> {
    let img = Image::new(name, 64, args)?;
    let mut fs = img.open_rw();
    let d = pattern(5000, 4);
    fs.write_from("/keep", d.len() as u64, &mut Cursor::new(&d))
        .expect("setup");
    drop(fs);
    img.assert_clean("setup");
    Some(img)
}

#[test]
fn f2fs_refuses_read_only_sources() {
    let Some(img) = with_file("ro", &[]) else {
        return;
    };
    let src = FileSource::open(img.path_str()).expect("open");
    let mut fs = rawfscore::fs_f2fs::open(Box::new(src), 0, true).expect("open");
    assert_refuses(&img, &mut *fs, refused, "read-only source");
    let mut fs = img.open_ro();
    assert_refuses(&img, &mut *fs, refused, "read-only mode");
}

/// Changes a superblock (both copies), fixing its checksum.
fn patch_super(img: &Image, f: impl Fn(&mut [u8])) {
    let mut all = std::fs::read(img.path()).unwrap();
    for copy in 0..2 {
        let sb = &mut all[copy * 4096 + 1024..copy * 4096 + 4096];
        f(sb);
        let off = le32(sb, 0x20) as usize;
        if le32(sb, 0x884) & 0x800 != 0 && off + 4 <= sb.len() {
            let c = crc(&sb[..off]);
            sb[off..off + 4].copy_from_slice(&c.to_le_bytes());
        }
    }
    std::fs::write(img.path(), all).unwrap();
}

/// Changes the newest checkpoint (both of its copies), fixing checksums.
fn patch_checkpoint(img: &Image, f: impl Fn(&mut [u8])) {
    let mut all = std::fs::read(img.path()).unwrap();
    let sb = &all[1024..4096];
    let cp_blk = le32(sb, 0x4C) as usize;
    let log_bps = le32(sb, 0x14);
    let ver = |b: &[u8]| u64::from_le_bytes(b[..8].try_into().unwrap());
    let a = cp_blk * 4096;
    let b = (cp_blk + (1 << log_bps)) * 4096;
    let start = if ver(&all[b..]) > ver(&all[a..]) {
        b
    } else {
        a
    };
    let total = le32(&all[start..], 136) as usize;
    for at in [start, start + (total - 1) * 4096] {
        let blk = &mut all[at..at + 4096];
        f(blk);
        let off = le32(blk, 164) as usize;
        let c = crc(&blk[..off]);
        blk[off..off + 4].copy_from_slice(&c.to_le_bytes());
    }
    std::fs::write(img.path(), all).unwrap();
}

#[test]
fn f2fs_refuses_unknown_features() {
    for (k, args) in [
        &[][..],
        &["-O", "extra_attr,inode_checksum,sb_checksum"][..],
    ]
    .iter()
    .enumerate()
    {
        let Some(img) = with_file(&format!("unk{k}"), args) else {
            return;
        };
        patch_super(&img, |sb| {
            let f = le32(sb, 0x884) | 0x4000_0000;
            sb[0x884..0x888].copy_from_slice(&f.to_le_bytes());
        });
        let mut fs = img.open_rw();
        assert!(!fs.info().unknown_features.is_empty());
        assert_refuses(&img, &mut *fs, refused, "unknown feature");
    }
}

#[test]
fn f2fs_quota_usage_follows_the_changes() {
    for (k, mkfs) in [
        &["-O", "extra_attr,project_quota,inode_checksum,sb_checksum"][..],
        &["-O", "extra_attr,project_quota,quota"][..],
    ]
    .into_iter()
    .enumerate()
    {
        let Some(img) = Image::new(&format!("quota{k}"), 64, mkfs) else {
            return;
        };
        let mut fs = img.open_rw();
        assert!(fs.writable(), "quota volumes are written now");
        fs.make_dir("/d").unwrap();
        fs.write_from("/d/big", 3 << 20, &mut std::io::Read::take(std::io::repeat(7), 3 << 20))
            .unwrap();
        for i in 0..150 {
            let n = format!("/d/{i:040}");
            fs.write_from(&n, 1, &mut &b"x"[..]).unwrap();
        }
        fs.write_from("/small", 10, &mut &b"0123456789"[..]).unwrap();
        fs.symlink("/ln", "/small").unwrap();
        drop(fs);
        img.assert_clean(&format!("{k}: creating"));

        let mut fs = img.open_rw();
        fs.set_owner("/d/big", 1000, 2000).unwrap();
        fs.set_owner("/small", 1000, 0).unwrap();
        fs.hard_link("/d/big", "/d/big2").unwrap();
        drop(fs);
        img.assert_clean(&format!("{k}: owners and a link"));

        let mut fs = img.open_rw();
        fs.write_from("/d/big", 5, &mut &b"short"[..]).unwrap();
        fs.rename("/small", "/d/small").unwrap();
        fs.set_attribute("/d/small", "user.k", Some(&[1; 300])).unwrap();
        fs.delete("/d/0000000000000000000000000000000000000001", false)
            .unwrap();
        drop(fs);
        img.assert_clean(&format!("{k}: replacing, moving, deleting"));

        let mut fs = img.open_rw();
        fs.delete("/d", true).unwrap();
        fs.delete("/ln", false).unwrap();
        drop(fs);
        img.assert_clean(&format!("{k}: deleting everything"));
    }
}

#[test]
fn f2fs_refuses_volumes_that_need_fsck() {
    // CP_ERROR_FLAG (0x8) and CP_FSCK_FLAG (0x10): the kernel saw an error.
    for (k, flag) in [0x8u32, 0x10].into_iter().enumerate() {
        let Some(img) = with_file(&format!("err{k}"), &[]) else {
            return;
        };
        patch_checkpoint(&img, |cp| {
            let f = le32(cp, 132) | flag;
            cp[132..136].copy_from_slice(&f.to_le_bytes());
        });
        let mut fs = img.open_rw();
        assert_refuses(&img, &mut *fs, dirty, "error flag");
    }
}

#[test]
fn f2fs_recovers_unclean_kernel_volumes() {
    // Written by the kernel with fsync and then shut down without a
    // checkpoint (tools/make_test_images_f2fs.sh): roll-forward recovery
    // is still due.
    let Some(img) = Image::fixture("f2fs-fsync-pending.img") else {
        return;
    };
    let mut fs = rawfscore::fs_f2fs::open(
        Box::new(FileSource::open_rw(img.path_str()).unwrap()),
        0,
        true,
    )
    .expect("open");
    // Roll-forward recovery runs at the first change.
    assert!(fs.writable());
    fs.make_dir("/x").unwrap();
    drop(fs);
    img.assert_clean("recovery of the fsync-pending fixture");
    let fs = img.open_ro();
    assert_eq!(
        fs.read_file_all("/fsynced.txt", 1 << 20).unwrap(),
        b"after the checkpoint\n".repeat(100)
    );
    assert_eq!(fs.read_file_all("/before.txt", 100).unwrap(), b"before\n");
}

#[test]
fn f2fs_full_volume_refusal_changes_nothing() {
    let Some(img) = with_file("full", &[]) else {
        return;
    };
    let mut fs = img.open_rw();
    let mut k = 0;
    loop {
        let d = pattern(1 << 20, k as u8);
        if fs
            .write_from(&format!("/fill{k}"), d.len() as u64, &mut Cursor::new(&d))
            .is_err()
        {
            break;
        }
        k += 1;
        assert!(k < 200);
    }
    drop(fs);
    img.assert_clean("filled");
    let before = std::fs::read(img.path()).unwrap();
    let mut fs = img.open_rw();
    for size in [8 << 20, 2 << 20, 1 << 20] {
        let d = pattern(size, 9);
        let r = fs.write_from("/fill0", d.len() as u64, &mut Cursor::new(&d));
        if r.is_ok() {
            continue;
        }
        assert!(matches!(r, Err(FsError::WriteRefused(_))), "{r:?}");
        assert!(
            std::fs::read(img.path()).unwrap() == before,
            "image changed by a refused {size}-byte write"
        );
        assert_eq!(
            fs.read_file_all("/fill0", 1 << 24).unwrap(),
            pattern(1 << 20, 0)
        );
    }
}

#[test]
fn f2fs_immutable_and_append_only_are_honoured() {
    let Some(img) = with_file("prot", &[]) else {
        return;
    };
    let mut fs = img.open_rw();
    fs.set_protection("/keep", true, false).expect("immutable");
    let before = std::fs::read(img.path()).unwrap();
    assert!(fs.delete("/keep", false).is_err());
    assert!(fs.rename("/keep", "/k2").is_err());
    assert!(fs.write_from("/keep", 1, &mut Cursor::new(b"x")).is_err());
    assert!(fs.set_permissions("/keep", 0o600).is_err());
    assert!(std::fs::read(img.path()).unwrap() == before);
    fs.set_protection("/keep", false, true)
        .expect("append only");
    assert!(fs.write_from("/keep", 1, &mut Cursor::new(b"x")).is_err());
    assert!(fs.delete("/keep", false).is_err());
    drop(fs);
    img.assert_clean("protection");
}

/// The grace timers of the quota records follow the usage: crossing a soft
/// limit starts one (now + the grace time of the file), going back under it
/// stops it. The limit is set by patching the quota file.
#[test]
fn f2fs_quota_soft_limit_timers() {
    let Some(img) = Image::new("qtimer", 64, &["-O", "extra_attr,project_quota,quota,inode_checksum"])
    else {
        return;
    };
    {
        let mut fs = img.open_rw();
        fs.write_from("/a", 1, &mut &b"x"[..]).unwrap();
        fs.set_owner("/a", 1234, 1234).unwrap();
    }
    // The pages of the user quota file move at every change: the list of
    // them is read again each time. Returns (position of the record of uid
    // 1234 in the image, grace time of inodes).
    let find = |img: &Image| -> (usize, u32) {
        let text = String::from_utf8_lossy(
            &std::process::Command::new("dump.f2fs")
                .args(["-i", "4", img.path_str()])
                .output()
                .expect("dump.f2fs")
                .stdout,
        )
        .into_owned();
        let addrs: Vec<usize> = text
            .lines()
            .filter(|l| l.starts_with("i_addr["))
            .filter_map(|l| l.split("[0x").nth(2))
            .filter_map(|v| v.split_whitespace().next())
            .filter_map(|v| usize::from_str_radix(v, 16).ok())
            .filter(|&a| a != 0)
            .collect();
        let d = std::fs::read(img.path()).unwrap();
        let grace = u32::from_le_bytes(d[addrs[0] * 4096 + 12..addrs[0] * 4096 + 16].try_into().unwrap());
        for a in &addrs {
            for kb in 0..4usize {
                for k in 0..14 {
                    let q = a * 4096 + kb * 1024 + 16 + k * 72;
                    let id = u32::from_le_bytes(d[q..q + 4].try_into().unwrap());
                    let used = u64::from_le_bytes(d[q + 24..q + 32].try_into().unwrap());
                    if id == 1234 && used > 0 {
                        return (q, grace);
                    }
                }
            }
        }
        panic!("record of uid 1234 not found in {addrs:?}");
    };
    let (p, grace) = find(&img);
    let read = |img: &Image| -> (u64, u64) {
        let (q, _) = find(img);
        let d = std::fs::read(img.path()).unwrap();
        let f = |o: usize| u64::from_le_bytes(d[q + o..q + o + 8].try_into().unwrap());
        (f(24), f(64))
    };
    // soft limit of one inode: the record is patched where the engine will
    // read it from
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
        f.seek(SeekFrom::Start(p as u64 + 16)).unwrap();
        f.write_all(&1u64.to_le_bytes()).unwrap();
    }
    img.assert_clean("limit set");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut fs = img.open_rw();
        fs.write_from("/b", 1, &mut &b"y"[..]).unwrap();
        fs.set_owner("/b", 1234, 1234).unwrap();
    }
    let (inodes, itime) = read(&img);
    assert_eq!(inodes, 2);
    assert!(
        itime >= before + u64::from(grace) && itime <= before + u64::from(grace) + 120,
        "timer {itime}, grace {grace}, start {before}"
    );
    img.assert_clean("over the soft limit");
    {
        let mut fs = img.open_rw();
        fs.delete("/b", false).unwrap();
    }
    let (inodes, itime) = read(&img);
    assert_eq!(inodes, 1);
    assert_eq!(itime, 0, "back under the limit");
    img.assert_clean("under the limit again");
}

/// The same for the soft limit of space (blocks): the block timer.
/// The grace timers of the quota records follow the usage: crossing a soft
/// limit starts one (now + the grace time of the file), going back under it
/// stops it. The limit is set by patching the quota file.
#[test]
fn f2fs_quota_soft_block_limit_timers() {
    let Some(img) = Image::new("qtimerb", 64, &["-O", "extra_attr,project_quota,quota,inode_checksum"])
    else {
        return;
    };
    {
        let mut fs = img.open_rw();
        fs.write_from("/a", 1, &mut &b"x"[..]).unwrap();
        fs.set_owner("/a", 1234, 1234).unwrap();
    }
    // The pages of the user quota file move at every change: the list of
    // them is read again each time. Returns (position of the record of uid
    // 1234 in the image, grace time of blocks).
    let find = |img: &Image| -> (usize, u32) {
        let text = String::from_utf8_lossy(
            &std::process::Command::new("dump.f2fs")
                .args(["-i", "4", img.path_str()])
                .output()
                .expect("dump.f2fs")
                .stdout,
        )
        .into_owned();
        let addrs: Vec<usize> = text
            .lines()
            .filter(|l| l.starts_with("i_addr["))
            .filter_map(|l| l.split("[0x").nth(2))
            .filter_map(|v| v.split_whitespace().next())
            .filter_map(|v| usize::from_str_radix(v, 16).ok())
            .filter(|&a| a != 0)
            .collect();
        let d = std::fs::read(img.path()).unwrap();
        let grace = u32::from_le_bytes(d[addrs[0] * 4096 + 8..addrs[0] * 4096 + 12].try_into().unwrap());
        for a in &addrs {
            for kb in 0..4usize {
                for k in 0..14 {
                    let q = a * 4096 + kb * 1024 + 16 + k * 72;
                    let id = u32::from_le_bytes(d[q..q + 4].try_into().unwrap());
                    let used = u64::from_le_bytes(d[q + 24..q + 32].try_into().unwrap());
                    if id == 1234 && used > 0 {
                        return (q, grace);
                    }
                }
            }
        }
        panic!("record of uid 1234 not found in {addrs:?}");
    };
    let (p, grace) = find(&img);
    let read = |img: &Image| -> (u64, u64) {
        let (q, _) = find(img);
        let d = std::fs::read(img.path()).unwrap();
        let f = |o: usize| u64::from_le_bytes(d[q + o..q + o + 8].try_into().unwrap());
        (f(48), f(56))
    };
    // soft limit of 4 KiB of space: the record is patched where the engine will
    // read it from
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
        f.seek(SeekFrom::Start(p as u64 + 40)).unwrap();
        f.write_all(&4u64.to_le_bytes()).unwrap(); // 1 KiB quota blocks
    }
    img.assert_clean("limit set");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut fs = img.open_rw();
        fs.write_from("/b", 12288, &mut &vec![7u8; 12288][..]).unwrap();
        fs.set_owner("/b", 1234, 1234).unwrap();
    }
    let (space, itime) = read(&img);
    assert!(space > 4096, "space {space}");
    assert!(
        itime >= before + u64::from(grace) && itime <= before + u64::from(grace) + 120,
        "timer {itime}, grace {grace}, start {before}"
    );
    img.assert_clean("over the soft limit");
    {
        let mut fs = img.open_rw();
        fs.delete("/b", false).unwrap();
    }
    let (space, itime) = read(&img);
    assert!(space <= 4096, "space {space}");
    assert_eq!(itime, 0, "back under the limit");
    img.assert_clean("under the limit again");
}
