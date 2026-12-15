//! UFS1 in the 4.2BSD layout (`newfs -O 0`, superblock `fs_old_inodefmt`
//! = FS_42INODEFMT): 16-bit owners at inode offset 4 and directory entries
//! without a type byte. Made by NetBSD's makefs with `-o version=0`
//! (see tools/ufs42.md); fsck_ffs of FreeBSD and the Linux `ufstype=old`
//! driver read the same image (tools/judge_ufs42.sh).
//! The engine writes these volumes too; NetBSD's fsck_ffs (the only checker
//! that knows the layout) judges the result.

use std::collections::BTreeMap;

use crate::ufs_util::*;

#[test]
fn a_4_2bsd_volume_reads_back_what_makefs_stored() {
    let Some(img) = fixture("ufs42") else { return };
    let fs = open_ro(&img);
    let text = std::fs::read_to_string(fixture_dir().join("ufs42.sha")).expect("ufs42.sha");
    let mut n = 0;
    for l in text.lines() {
        let (sha, path) = l.split_once("  ").expect("sha line");
        let path = path.trim_start_matches('.');
        assert_eq!(file_sha256(fs.as_ref(), path), sha, "{path}");
        n += 1;
    }
    assert!(n >= 100, "{n} files");
    // Directories, links and owners come back in the old layout.
    let names: BTreeMap<String, bool> = fs
        .list("/d")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.is_symlink))
        .collect();
    assert_eq!(names.get("fast"), Some(&true));
    assert_eq!(names.get("slow"), Some(&true));
    assert!(names.contains_key("fifo") && names.contains_key("sub"));
    assert_eq!(fs.list("/d/sub").unwrap().len(), 120);
    let a = fs.lookup("/d/f512").unwrap();
    assert_eq!(a.size, 512);
    assert_eq!(a.mode & 0o7777, 0o4755);
    assert_eq!(fs.ownership("/d/f512").unwrap().1, 0);
    // The 16-bit owner at inode offset 4 (a root-only tree would hide it).
    let (_, uid, gid) = fs.ownership("/d/f511").unwrap();
    assert_eq!((uid, gid), (1001, 2002));
    assert_eq!(fs.lookup("/d/f1").unwrap().mode & 0o7777, 0o600);
    assert_eq!(fs.read_file_all("/d/fast", 100).unwrap(), b"f100000");
    assert!(fs.read_file_all("/d/slow", 300).unwrap().starts_with(b"long-target-"));
}

/// NetBSD's fsck_ffs (built for Linux, see tools/judge_ufs42.sh): the one
/// checker that knows the 4.2BSD layout (FreeBSD refuses such a superblock,
/// Linux mounts it read-only). `None` when it is not around.
fn netbsd_fsck() -> Option<std::path::PathBuf> {
    match nbsd_fsck() {
        Some(p) => Some(p.into()),
        None => {
            eprintln!("skipping: RAWFS_NBSD_FSCK (NetBSD fsck_ffs) not set");
            assert!(
                std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
                "NetBSD fsck_ffs missing"
            );
            None
        }
    }
}

fn fsck_clean(tool: &std::path::Path, img: &std::path::Path, when: &str) {
    let out = std::process::Command::new(tool)
        .args(["-n", "-f"])
        .arg(img)
        .output()
        .expect("run fsck_ffs");
    let text = String::from_utf8_lossy(&out.stdout).to_string()
        + &String::from_utf8_lossy(&out.stderr);
    let bad = text.contains("UNRESOLVED")
        || text.contains("BAD")
        || text.contains("INCORRECT")
        || text.contains("EXPECTED")
        || text.contains("DUP")
        || text.contains("UNREF");
    assert!(!bad && out.status.success(), "{when}: fsck_ffs {:?} says\n{text}", out.status);
}

#[test]
fn the_netbsd_fsck_accepts_the_fixture_and_notices_damage() {
    let Some(tool) = netbsd_fsck() else { return };
    let Some(img) = fixture("ufs42") else { return };
    fsck_clean(&tool, img.path(), "fixture");
    // Control: one directory's link count off by one is reported.
    let mut raw = img.bytes();
    let ino_tbl = {
        let sb = &raw[8192..8192 + 1380];
        let iblkno = i32::from_le_bytes(sb[16..20].try_into().unwrap()) as usize;
        let fsize = u32::from_le_bytes(sb[52..56].try_into().unwrap()) as usize;
        iblkno * fsize
    };
    // inode 2 (root): nlink at offset 2 of the 128-byte inode.
    let at = ino_tbl + 2 * 128 + 2;
    raw[at] = raw[at].wrapping_add(3);
    let bad = std::env::temp_dir().join(format!("rawfs-u42-bad-{}.img", std::process::id()));
    std::fs::write(&bad, &raw).unwrap();
    let out = std::process::Command::new(&tool).args(["-n", "-f"]).arg(&bad).output().unwrap();
    let _ = std::fs::remove_file(&bad);
    let text = String::from_utf8_lossy(&out.stdout).to_string()
        + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("LINK COUNT") || text.contains("UNRESOLVED"), "{text}");
}

#[test]
fn writes_on_a_4_2bsd_volume_pass_the_netbsd_fsck() {
    let Some(tool) = netbsd_fsck() else { return };
    let Some(img) = fixture("ufs42") else { return };
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    fs.write_from("/d/new_big", data.len() as u64, &mut &data[..]).unwrap();
    fs.write_from("/d/new_small", 5, &mut &b"hello"[..]).unwrap();
    fs.make_dir("/d/newdir").unwrap();
    fs.make_dir("/d/newdir/inner").unwrap();
    fs.write_from("/d/newdir/inner/f", 3, &mut &b"abc"[..]).unwrap();
    fs.symlink("/d/newdir/short", "../new_small").unwrap();
    fs.symlink("/d/newdir/long", &"l".repeat(100)).unwrap();
    fs.hard_link("/d/new_small", "/d/newdir/hard").unwrap();
    fs.set_owner("/d/new_small", 1234, 4321).unwrap();
    fs.set_permissions("/d/new_small", 0o640).unwrap();
    fs.rename("/d/newdir/inner", "/d/inner_moved").unwrap();
    fs.delete("/d/f4097", false).unwrap();
    fs.delete("/d/sub/entry-with-a-longer-name-7", false).unwrap();
    for i in 0..60 {
        fs.write_from(&format!("/d/sub/grow-{i:03}-with-a-long-name"), 1, &mut &b"x"[..]).unwrap();
    }
    drop(fs);
    if let Some(k) = std::env::var_os("RAWFS_UFS42_KEEP") {
        std::fs::copy(img.path(), k).unwrap();
    }
    fsck_clean(&tool, img.path(), "after writes");
    // The engine reads back what it wrote, owners in the 16-bit slots.
    let fs = open_ro(&img);
    assert_eq!(fs.read_file_all("/d/new_big", 1 << 20).unwrap(), data);
    assert_eq!(fs.read_file_all("/d/inner_moved/f", 10).unwrap(), b"abc");
    let (mode, uid, gid) = fs.ownership("/d/new_small").unwrap();
    assert_eq!((mode & 0o777, uid, gid), (0o640, 1234, 4321));
    assert!(fs.lookup("/d/f4097").is_err());
    // Bytes at the 4.4 owner slots stay zero (a 4.2 reader ignores them).
    let raw = img.bytes();
    assert_eq!(i32::from_le_bytes(raw[8192 + 1324..8192 + 1328].try_into().unwrap()), -1);
}
