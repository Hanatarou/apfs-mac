//! A container made by the real macOS (26.7, `hdiutil create -fs APFS`, the
//! script in tools/macos-sample): ACLs (deny listed before allow, as macOS
//! orders them), clones, hard links, a compressed file, a sparse file, a
//! resource fork and extended attributes. `fsck_apfs` of that macOS accepted
//! it. The expected contents come from apfs-fuse reading the same image.

use std::path::PathBuf;
use std::process::Command;

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{fsck, open_ro, open_rw, sha256};

/// An unpacked image: removed when the test ends, passed or not.
struct Unpacked(PathBuf);

impl std::ops::Deref for Unpacked {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for Unpacked {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn image(tag: &str) -> Option<Unpacked> {
    gz_image("macos-misc.bin.gz", &format!("misc-{tag}"))
}

fn manifest() -> Vec<(char, String, String, String)> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/apfs-mac/macos-misc.manifest");
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.splitn(4, ' ').collect();
            (
                f[0].chars().next().unwrap(),
                f[1].to_string(),
                f.get(2).unwrap_or(&"").to_string(),
                f.get(3).unwrap_or(&"").to_string(),
            )
        })
        .collect()
}

/// Every file reads back with the size and SHA-256 apfs-fuse gives, the
/// compressed file included.
#[test]
fn apfs_macos_misc_reads_like_apfs_fuse() {
    let Some(p) = image("r") else { return };
    let fs = open_ro(&p);
    for (kind, path, a, b) in manifest() {
        if kind == 'F' {
            let got = fs.read_file_all(&path, 1 << 30).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(got.len().to_string(), a, "{path} size");
            assert_eq!(sha256(&got), b, "{path} sha256");
        } else {
            assert!(fs.lookup(&path).is_ok(), "{path} symlink missing");
        }
    }
}

/// What the engine says about the ACL and the extended attributes macOS wrote.
#[test]
fn apfs_macos_misc_attributes() {
    let Some(p) = image("a") else { return };
    let fs = open_ro(&p);
    for f in ["/acl/a1", "/acl/a2", "/acl/a3", "/acl/a5", "/acl/d4", "/files/text", "/files/withrsrc"] {
        let a = fs.attributes(f).unwrap();
        eprintln!("{f}: {:?}", a.iter().map(|(n, v)| (n.clone(), v.len())).collect::<Vec<_>>());
    }
    let user = fs.attributes("/files/text").unwrap();
    assert!(user.iter().any(|(n, v)| n == "user.test" && v == b"hello"), "{user:?}");
}

/// Writes on the macOS container: what apfsck cannot judge (the resource
/// compressed file) is deleted first, then every change must leave a
/// container apfsck accepts, and what macOS wrote must still read back.
#[test]
fn apfs_macos_misc_writes_are_judged() {
    let Some(p) = image("w") else { return };
    if crate::apfs_common::checkers().is_empty() {
        return;
    }
    {
        let mut fs = open_rw(&p);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
        fs.delete("/files/text-compressed", false).unwrap();
    }
    fsck(&p, "after deleting what apfsck cannot judge");
    let data = crate::apfs_roundtrip::pattern(300_000, 5);
    {
        let mut fs = open_rw(&p);
        let mut r = &data[..];
        fs.write_from("/files/new.bin", data.len() as u64, &mut r).unwrap();
        fs.make_dir("/files/newdir").unwrap();
        fs.rename("/files/hard1", "/files/newdir/hard1-moved").unwrap();
        fs.hard_link("/files/big", "/files/newdir/second").unwrap();
        fs.set_attribute("/files/big", "user.added", Some(b"v")).unwrap();
        fs.delete("/acl/a1", false).unwrap();
        fs.make_dir("/acl/d4/in").unwrap();
        // The access list macOS wrote for a3, put on a new file.
        let acl = fs
            .attributes("/acl/a3")
            .unwrap()
            .into_iter()
            .find(|(n, _)| n == "com.apple.system.Security")
            .unwrap()
            .1;
        let mut r = &b"acl"[..];
        fs.write_from("/acl/copy3", 3, &mut r).unwrap();
        fs.set_attribute("/acl/copy3", "com.apple.system.Security", Some(&acl)).unwrap();
    }
    fsck(&p, "after changes");
    let fs = open_ro(&p);
    for (kind, path, _, h) in manifest() {
        if kind == 'F' && !path.ends_with("text-compressed") && !path.ends_with("/a1") && path != "/files/hard1" {
            let got = fs.read_file_all(&path, 1 << 30).unwrap();
            assert_eq!(sha256(&got), h, "{path}");
        }
    }
    assert_eq!(sha256(&fs.read_file_all("/files/newdir/hard1-moved", 1 << 30).unwrap()), sha256(&fs.read_file_all("/files/big", 1 << 30).unwrap()));
    keep_for_macos_judge(&p, "misc-written");
}

fn dirstats_image(tag: &str) -> Option<Unpacked> {
    gz_image("macos-dirstats.bin.gz", &format!("dirstats-{tag}"))
}

/// A real macOS volume where /pJ002w has directory statistics on (the
/// record says: 1 child, 8192 bytes, generation 6; fsck_apfs accepted it).
/// The engine reads it and keeps those statistics exact when it writes.
#[test]
fn apfs_macos_dirstats_read_and_write() {
    let Some(p) = dirstats_image("d") else { return };
    {
        let fs = open_ro(&p);
        let got = fs.read_file_all("/pJ002w/f", 1 << 20).unwrap();
        assert_eq!(got.len(), 5000);
        assert!(fs.read_file_all("/pA000r/f", 1 << 20).is_ok());
        let s = fs.dir_stats("/pJ002w").unwrap().unwrap();
        assert_eq!((s.0, s.1, s.2, s.3), (1, 8192, 0, 6));
        assert!(fs.dir_stats("/pA000r").unwrap().is_none());
    }
    {
        let mut fs = open_rw(&p);
        let mut r = &b"x"[..];
        fs.write_from("/pJ002w/new", 1, &mut r).unwrap();
        fs.make_dir("/pJ002w/sub").unwrap();
        let s = fs.dir_stats("/pJ002w").unwrap().unwrap();
        assert_eq!((s.0, s.1), (3, 8192 + 4096));
        fs.delete("/pJ002w/f", false).unwrap();
        let s = fs.dir_stats("/pJ002w").unwrap().unwrap();
        assert_eq!((s.0, s.1), (2, 4096));
        assert!(s.3 > 6);
    }
    keep_for_macos_judge(&p, "dirstats-simple-written");
}

fn nested_image(tag: &str) -> Option<Unpacked> {
    gz_image("macos-dirstats-nested.bin.gz", &format!("dsnested-{tag}"))
}

fn random(len: usize, seed: u64) -> Vec<u8> {
    // No block of zeros: every block is data, so the size counted is the
    // allocated size, rounded up to blocks.
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((x >> 33) as u8) | 1
        })
        .collect()
}

fn blocks(len: u64) -> i64 {
    (len.div_ceil(4096) * 4096) as i64
}

/// The folder statistics macOS keeps (here /on, with /on/n keeping its own
/// below it) stay exact through every kind of change; the records are those
/// of a real macOS volume (fsck_apfs of Apple accepted it). The result is
/// judged by Apple's fsck_apfs too (tools/macos-sample, apfs-judge).
#[test]
fn apfs_macos_dirstats_are_maintained() {
    let Some(p) = nested_image("m") else { return };
    let mut fs = open_rw(&p);
    let st = |fs: &rawfscore::fs_apfs::ApfsFs, path: &str| fs.dir_stats(path).unwrap().unwrap_or_else(|| panic!("{path} has no stats"));
    let (on0, n0) = (st(&fs, "/on"), st(&fs, "/on/n"));
    assert_eq!((on0.0, on0.1, on0.2), (16, 3166208, 0));
    // /on/n chains to the record of /on: its own record id differs, the
    // chained key is the id of /on's record (18 on this image).
    assert_eq!((n0.0, n0.1, n0.2), (4, 20480, 18));
    let mut on = (on0.0 as i64, on0.1 as i64);
    let mut n = (n0.0 as i64, n0.1 as i64);
    macro_rules! expect {
        ($what:expr) => {{
            let (a, b) = (st(&fs, "/on"), st(&fs, "/on/n"));
            assert_eq!((a.0 as i64, a.1 as i64), on, "/on after {}", $what);
            assert_eq!((b.0 as i64, b.1 as i64), n, "/on/n after {}", $what);
            assert!(a.3 > on0.3, "generation must advance");
        }};
    }
    let put = |fs: &mut rawfscore::fs_apfs::ApfsFs, path: &str, len: usize, seed: u64| {
        let d = random(len, seed);
        let mut r = &d[..];
        fs.write_from(path, len as u64, &mut r).unwrap_or_else(|e| panic!("{path}: {e}"));
    };
    // a new file in /on
    put(&mut fs, "/on/new1", 10000, 1);
    on.0 += 1; on.1 += blocks(10000);
    expect!("new file");
    // folder and file inside the nested origin: both records
    fs.make_dir("/on/n/dd").unwrap();
    on.0 += 1; n.0 += 1;
    expect!("new folder in the nested one");
    put(&mut fs, "/on/n/m/z", 5000, 2);
    on.0 += 1; on.1 += blocks(5000); n.0 += 1; n.1 += blocks(5000);
    expect!("new file in the nested one");
    fs.symlink("/on/sl2", "new1").unwrap();
    on.0 += 1;
    expect!("symlink");
    // overwrite and grow
    put(&mut fs, "/on/new1", 30000, 3);
    on.1 += blocks(30000) - blocks(10000);
    expect!("overwrite");
    // out of the statistics, and back in
    let before = fs.read_file_all("/on/sub/s1", 1 << 20).unwrap();
    fs.rename("/on/sub/s1", "/off/s1x").unwrap();
    on.0 -= 1; on.1 -= blocks(before.len() as u64);
    expect!("rename out");
    assert!(fs.dir_stats("/off/s1x").unwrap().is_none());
    put(&mut fs, "/off/p", 3000, 4);
    fs.rename("/off/p", "/on/sub/p").unwrap();
    on.0 += 1; on.1 += blocks(3000);
    expect!("rename in");
    assert!(fs.dir_stats("/on/sub/p").unwrap().is_some());
    // from the outer origin into the nested one, and back
    fs.rename("/on/f4", "/on/n/f4in").unwrap();
    let f4 = fs.read_file_all("/on/n/f4in", 1 << 20).unwrap().len() as u64;
    n.0 += 1; n.1 += blocks(f4);
    expect!("rename into the nested origin");
    fs.rename("/on/n/f4in", "/on/f4").unwrap();
    n.0 -= 1; n.1 -= blocks(f4);
    expect!("rename out of the nested origin");
    // a folder with contents moves out and in
    fs.rename("/on/n/m", "/off/m").unwrap();
    on.0 -= 3; on.1 -= blocks(3000) + blocks(5000);
    n.0 -= 3; n.1 -= blocks(3000) + blocks(5000);
    expect!("folder out");
    fs.rename("/off/m", "/on/sub/m").unwrap();
    on.0 += 3; on.1 += blocks(3000) + blocks(5000);
    expect!("folder in");
    // delete
    let x = fs.read_file_all("/on/n/x", 1 << 20).unwrap().len() as u64;
    fs.delete("/on/n/x", false).unwrap();
    on.0 -= 1; on.1 -= blocks(x);
    n.0 -= 1; n.1 -= blocks(x);
    expect!("delete");
    // a hard link counts once, in the statistics of the folder of its
    // primary (first) name: another name in the same statistics, or in
    // folders whose statistics differ, changes no record
    fs.hard_link("/on/new1", "/on/sub/new1-link").unwrap();
    expect!("hard link inside");
    fs.hard_link("/on/new1", "/off/new1-link").unwrap();
    expect!("hard link to folders without statistics");
    fs.hard_link("/on/new1", "/on/n/new1-nested").unwrap();
    expect!("hard link into the nested origin");
    assert_eq!(
        fs.read_file_all("/off/new1-link", 1 << 20).unwrap(),
        fs.read_file_all("/on/new1", 1 << 20).unwrap()
    );
    // removing names: the file counts where its first remaining name is
    fs.delete("/on/new1", false).unwrap();
    expect!("first name removed, the next one is in the same statistics");
    fs.delete("/on/sub/new1-link", false).unwrap();
    // the first remaining name is now /off/new1-link: the file leaves /on
    on.0 -= 1; on.1 -= blocks(30000);
    expect!("first name moves out of the statistics");
    assert!(fs.dir_stats("/off/new1-link").unwrap().is_none());
    fs.delete("/off/new1-link", false).unwrap();
    // the first remaining name is /on/n/new1-nested: the file counts in the
    // record of the nested origin and in that of /on
    on.0 += 1; on.1 += blocks(30000);
    n.0 += 1; n.1 += blocks(30000);
    expect!("first name moves into both records");
    assert!(fs.dir_stats("/on/n/new1-nested").unwrap().is_some());
    fs.delete("/on/n/new1-nested", false).unwrap();
    on.0 -= 1; on.1 -= blocks(30000);
    n.0 -= 1; n.1 -= blocks(30000);
    expect!("last name removed");
    // a folder that keeps statistics of its own moves out, keeping its
    // record, and back in: both chains are updated
    let (cn0, sn0) = (n.0, n.1);
    fs.rename("/on/n", "/off/n").unwrap();
    on.0 -= cn0 + 1; on.1 -= sn0;
    let a = st(&fs, "/on");
    assert_eq!((a.0 as i64, a.1 as i64), on, "/on after the nested origin left");
    let moved = st(&fs, "/off/n");
    assert_eq!((moved.0 as i64, moved.1 as i64, moved.2), (cn0, sn0, 0), "its own record chains to nothing outside");
    fs.rename("/off/n", "/on/sub/n").unwrap();
    on.0 += cn0 + 1; on.1 += sn0;
    let a = st(&fs, "/on");
    assert_eq!((a.0 as i64, a.1 as i64), on, "/on after the nested origin came back");
    let back = st(&fs, "/on/sub/n");
    assert_eq!((back.0 as i64, back.1 as i64, back.2), (cn0, sn0, n0.2), "chained to the record of /on again");
    fs.rename("/on/sub/n", "/on/n").unwrap();
    assert_eq!(st(&fs, "/on").0 as i64, on.0);
    // the image with a hard link set that spans the statistics, a folder
    // that moved out and back, is judged by Apple's fsck_apfs too
    keep_for_macos_judge(&p, "dirstats-nested-moved");
    // it can be deleted with everything in it
    let (cn, sn) = (n.0, n.1);
    fs.delete("/on/n", true).unwrap();
    on.0 -= cn + 1; on.1 -= sn;
    let a = st(&fs, "/on");
    assert_eq!((a.0 as i64, a.1 as i64), on, "/on after deleting the nested origin");
    drop(fs);
    keep_for_macos_judge(&p, "dirstats-nested-written");
}

/// With RAWFS_JUDGE_OUT=DIR the written image is kept there, to be judged by
/// Apple's own fsck_apfs (tools/judge_apfs_macos.sh).
pub fn keep_for_macos_judge(p: &std::path::Path, name: &str) {
    if let Ok(d) = std::env::var("RAWFS_JUDGE_OUT") {
        let _ = std::fs::create_dir_all(&d);
        let to = std::path::Path::new(&d).join(format!("{name}.bin"));
        // sparse, so a big container with little in it stays small
        let _ = Command::new("cp").arg("--sparse=always").arg(p).arg(&to).status();
    }
}

fn purge_image(tag: &str) -> Option<Unpacked> {
    gz_image("macos-purgeable.bin.gz", &format!("purge-{tag}"))
}

/// Files marked purgeable by `apfs.util -m` on a real Mac: the engine reads
/// the flags the way `apfs.util -Z` printed them, keeps them through changes
/// that leave the data alone, and does what macOS did for the others (an
/// overwrite clears the mark, a second name adds one, deleting removes the
/// record). The image is then judged by the real checkers and kept for
/// Apple's `fsck_apfs`.
#[test]
fn apfs_macos_purgeable_files_follow_macos() {
    let Some(p) = purge_image("w") else { return };
    let mut fs = open_rw(&p);
    // as `apfs.util -Z` printed them on the Mac
    for (n, f) in [("ren", 0x200), ("hl2", 0x404), ("hl3", 0x807), ("dsu", 0x8000), ("dsc", 0x20c), ("dfa", 0x300), ("dpd", 0x2200), ("pd", 0x200)] {
        assert_eq!(fs.purgeable(&format!("/{n}")).unwrap(), Some(f), "{n}");
    }
    assert_eq!(fs.purgeable("/ren").unwrap(), Some(0x200));
    // changes that leave the data alone keep the mark
    fs.rename("/ren", "/ren2").unwrap();
    fs.rename("/mov", "/sub/mov").unwrap();
    fs.set_permissions("/chm", 0o600).unwrap();
    fs.set_owner("/own", 501, 20).unwrap();
    fs.set_attribute("/xat", "user.k", Some(b"v")).unwrap();
    for n in ["/ren2", "/sub/mov", "/chm", "/own", "/xat"] {
        assert_eq!(fs.purgeable(n).unwrap(), Some(0x200), "{n} after a change that keeps the data");
    }
    // overwrite and truncation end the mark
    for n in ["/trunc", "/ovr", "/app"] {
        let d = random(100, 7);
        let mut r = &d[..];
        fs.write_from(n, 100, &mut r).unwrap();
        assert_eq!(fs.purgeable(n).unwrap(), None, "{n} after writing it");
    }
    // a second name: the record gets 0x1000, and the second name goes away again
    fs.hard_link("/hl", "/hl-link").unwrap();
    fs.hard_link("/hl2", "/hl2-link").unwrap();
    assert_eq!(fs.purgeable("/hl").unwrap(), Some(0x1200));
    assert_eq!(fs.purgeable("/hl-link").unwrap(), Some(0x1200));
    assert_eq!(fs.purgeable("/hl2-link").unwrap(), Some(0x1404));
    // and the inode says so too, as the macOS image of the same step does
    assert_eq!(fs.purgeable_inode("/hl").unwrap(), Some((true, Some(0x10200))));
    assert_eq!(fs.purgeable_inode("/hl2").unwrap(), Some((true, Some(0x10404))));
    assert_eq!(fs.purgeable_inode("/hl3").unwrap(), Some((false, None)));
    fs.delete("/hl2-link", false).unwrap();
    assert_eq!(fs.purgeable("/hl2").unwrap(), Some(0x404));
    // deleting the last name takes the record along
    fs.delete("/unl", false).unwrap();
    fs.delete("/hl", false).unwrap();
    fs.delete("/hl-link", false).unwrap();
    fs.delete("/pd", true).unwrap();
    assert!(fs.lookup("/unl").is_err());
    assert_eq!(fs.purgeable_inode("/hl2").unwrap(), Some((false, None)));
    drop(fs);
    keep_for_macos_judge(&p, "purgeable-written");
    let fs = open_ro(&p);
    assert_eq!(fs.purgeable("/hl3").unwrap(), Some(0x807));
    assert_eq!(fs.purgeable("/dsc").unwrap(), Some(0x20c));
}

/// What the Mac itself wrote for the same steps (rename, hard link, clone,
/// truncate, overwrite, append): the image after them, read back.
#[test]
fn apfs_macos_purgeable_ops_as_macos_left_them() {
    let gz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/apfs-mac/macos-purgeable-ops.bin.gz");
    if !gz.exists() {
        crate::strict::missing("apfs-mac/macos-purgeable-ops.bin.gz");
        return;
    }
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = Unpacked(dir.join(format!("macos-purge-ops-{}.img", std::process::id())));
    assert!(Command::new("sh").args(["-c", &format!("gunzip -c '{}' > '{}'", gz.display(), p.display())]).status().unwrap().success());
    let fs = open_ro(&p);
    for (n, f) in [("/ren2", 0x200), ("/hl", 0x1200), ("/hl-link", 0x1200), ("/hl2", 0x1404), ("/hl2-link", 0x1404), ("/clo", 0x4200), ("/hl3", 0x807), ("/own", 0x200)] {
        assert_eq!(fs.purgeable(n).unwrap(), Some(f), "{n}");
    }
    for n in ["/trunc", "/ovr", "/app", "/clo-copy"] {
        assert_eq!(fs.purgeable(n).unwrap(), None, "{n}");
    }
    assert_eq!(fs.purgeable_inode("/hl").unwrap(), Some((true, Some(0x10200))));
    assert_eq!(fs.purgeable_inode("/hl2-link").unwrap(), Some((true, Some(0x10404))));
    assert_eq!(fs.purgeable_inode("/ren2").unwrap(), Some((false, None)));
}

/// Volumes with a role, made by macOS (`diskutil apfs addVolume -role`):
/// everything created in Preboot and VM volumes is pinned to the main device
/// (flag 0x1000), the Recovery volume's is not. The writer keeps the flag
/// through overwrites, renames and links, and gives it to what it creates
/// there, as macOS does. Judged by Apple's fsck_apfs (tools/macos-sample).
#[test]
fn apfs_macos_role_volumes_pin_what_they_hold() {
    let gz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/apfs-mac/macos-roles.bin.gz");
    if !gz.exists() {
        crate::strict::missing("apfs-mac/macos-roles.bin.gz");
        return;
    }
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = Unpacked(dir.join(format!("macos-roles-{}.img", std::process::id())));
    assert!(Command::new("sh")
        .args(["-c", &format!("gunzip -c '{}' | dd of='{}' bs=1M conv=sparse 2>/dev/null", gz.display(), p.display())])
        .status()
        .unwrap()
        .success());
    let mut fs = open_rw(&p);
    for v in ["roleB", "roleV"] {
        assert_eq!(fs.inode_flags(&format!("/{v}/f1")).unwrap() & 0x3000, 0x1000, "{v}/f1 pinned by macOS");
        assert_eq!(fs.inode_flags(&format!("/{v}/d")).unwrap() & 0x3000, 0x1000, "{v}/d pinned by macOS");
        assert_eq!(fs.inode_flags(&format!("/{v}/d/f2")).unwrap() & 0x3000, 0x1000);
    }
    assert_eq!(fs.inode_flags("/roleR/f1").unwrap() & 0x3000, 0);
    let put = |fs: &mut rawfscore::fs_apfs::ApfsFs, path: &str, len: usize, seed: u64| {
        let d = random(len, seed);
        let mut r = &d[..];
        fs.write_from(path, len as u64, &mut r).unwrap_or_else(|e| panic!("{path}: {e}"));
        d
    };
    // new things get the pin in Preboot and VM, not in Recovery or a plain volume
    for v in ["roleB", "roleV", "roleR", "base"] {
        let want = if v == "roleB" || v == "roleV" { 0x1000 } else { 0 };
        put(&mut fs, &format!("/{v}/new"), 12000, 5);
        fs.make_dir(&format!("/{v}/nd")).unwrap();
        fs.symlink(&format!("/{v}/nd/sl"), "../new").unwrap();
        assert_eq!(fs.inode_flags(&format!("/{v}/new")).unwrap() & 0x3000, want, "{v}/new");
        assert_eq!(fs.inode_flags(&format!("/{v}/nd")).unwrap() & 0x3000, want, "{v}/nd");
        assert_eq!(fs.inode_flags(&format!("/{v}/nd/sl")).unwrap() & 0x3000, want, "{v}/nd/sl");
    }
    // a pinned file keeps its pin through an overwrite, a rename and a hard link
    let d = put(&mut fs, "/roleB/f1", 50000, 6);
    fs.rename("/roleB/f1", "/roleB/nd/f1x").unwrap();
    fs.hard_link("/roleB/nd/f1x", "/roleB/f1-link").unwrap();
    assert_eq!(fs.inode_flags("/roleB/nd/f1x").unwrap() & 0x3000, 0x1000);
    assert_eq!(fs.read_file_all("/roleB/f1-link", 1 << 20).unwrap(), d);
    fs.delete("/roleB/nd/f1x", false).unwrap();
    fs.delete("/roleV/d", true).unwrap();
    drop(fs);
    keep_for_macos_judge(&p, "roles-written");
    let fs = open_ro(&p);
    assert_eq!(fs.inode_flags("/roleB/f1-link").unwrap() & 0x3000, 0x1000);
    assert!(fs.lookup("/roleV/d").is_err());
}

fn acl_image(tag: &str) -> Option<Unpacked> {
    gz_image("macos-acl.bin.gz", &format!("acl-{tag}"))
}

fn attr(fs: &dyn Engine, path: &str, name: &str) -> Option<Vec<u8>> {
    fs.attributes(path).unwrap().into_iter().find(|(n, _)| n == name).map(|x| x.1)
}

/// ACLs made by `chmod +a` on a real Mac: the stored records decode, the
/// POSIX view says who may read, write and execute, and writing a POSIX ACL
/// makes the entries macOS itself would write for it. Whether macOS agrees
/// is checked by `tools/macos-sample/acl_check.sh` (`ls -le` and real access
/// as the user), and the image by Apple's fsck_apfs.
#[test]
fn apfs_macos_acls_translate_to_posix_and_back() {
    use rawfscore::fs_kauth::*;
    let Some(p) = acl_image("w") else { return };
    let mut fs = open_rw(&p);
    // a2: user:daemon allow read,write,append,execute (daemon is uid 1)
    let raw = attr(&fs, "/a2", "com.apple.system.Security").unwrap();
    let a = decode(&raw).unwrap();
    assert_eq!(a.aces.len(), 1);
    assert_eq!(a.aces[0].who(), Some(Who::User(1)));
    assert_eq!(a.aces[0].rights, 0x2e);
    assert_eq!(encode(&a), raw, "re-encoding gives macOS' bytes");
    let px = attr(&fs, "/a2", "system.posix_acl_access").unwrap();
    // user::rw- user:1:rwx group::r-- group mask rwx other::r--
    assert_eq!(&px[4..12], &[1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(&px[12..20], &[2, 0, 7, 0, 1, 0, 0, 0]);
    // a3: a deny of a group is more than POSIX says; the raw record stays
    assert!(attr(&fs, "/a3", "system.posix_acl_access").is_none());
    assert!(attr(&fs, "/a3", "com.apple.system.Security").is_some());
    // d1: the group staff is inherited by files and folders: a default ACL
    let d = attr(&fs, "/d1", "system.posix_acl_default").unwrap();
    assert!(d.windows(8).any(|w| w == [8, 0, 7, 0, 20, 0, 0, 0]), "group 20 rwx");
    // writing a POSIX ACL gives macOS' own encodings
    fs.write_from("/w1", 1, &mut &b"x"[..]).unwrap();
    let acl = |e: &[(u16, u16, u32)]| {
        let mut o = 2u32.to_le_bytes().to_vec();
        for (t, pm, id) in e {
            o.extend_from_slice(&t.to_le_bytes());
            o.extend_from_slice(&pm.to_le_bytes());
            o.extend_from_slice(&id.to_le_bytes());
        }
        o
    };
    let n = u32::MAX;
    fs.set_attribute("/w1", "system.posix_acl_access", Some(&acl(&[(1, 6, n), (2, 7, 1), (4, 4, n), (8, 6, 70), (0x10, 7, n), (0x20, 0, n)]))).unwrap();
    let got = decode(&attr(&fs, "/w1", "com.apple.system.Security").unwrap()).unwrap();
    assert_eq!(got.aces.len(), 2);
    assert_eq!(got.aces[0], Ace { guid: user_guid(1), flags: PERMIT, rights: 0x2e });
    assert_eq!(got.aces[1], Ace { guid: group_guid(70), flags: PERMIT, rights: 0x26 });
    assert_eq!(fs.ownership("/w1").unwrap().0 & 0o777, 0o640);
    // user 1 gets r-x but the mask is rw-: what is left is read only
    fs.write_from("/w2", 1, &mut &b"x"[..]).unwrap();
    fs.set_attribute("/w2", "system.posix_acl_access", Some(&acl(&[(1, 6, n), (2, 5, 1), (4, 4, n), (0x10, 6, n), (0x20, 0, n)]))).unwrap();
    // a named user with the owning group's rights
    fs.write_from("/w3", 1, &mut &b"x"[..]).unwrap();
    fs.set_attribute("/w3", "system.posix_acl_access", Some(&acl(&[(1, 6, n), (2, 6, 1), (4, 6, n), (0x10, 6, n), (0x20, 0, n)]))).unwrap();
    fs.make_dir("/wd").unwrap();
    fs.set_attribute("/wd", "system.posix_acl_default", Some(&acl(&[(1, 7, n), (2, 7, 1), (4, 5, n), (0x10, 7, n), (0x20, 5, n)]))).unwrap();
    let got = decode(&attr(&fs, "/wd", "com.apple.system.Security").unwrap()).unwrap();
    assert_eq!(got.aces[0].flags, PERMIT | FILE_INHERIT | DIR_INHERIT);
    assert_eq!(got.aces[0].rights, 0x6e);
    // what POSIX cannot say stays when a POSIX ACL is set: a3 has a deny for a group
    fs.set_attribute("/a3", "system.posix_acl_access", Some(&acl(&[(1, 6, n), (2, 4, 5), (4, 0, n), (0x10, 4, n), (0x20, 0, n)]))).unwrap();
    let got = decode(&attr(&fs, "/a3", "com.apple.system.Security").unwrap()).unwrap();
    assert_eq!(got.aces.len(), 3);
    assert!(got.aces.iter().any(|e| e.who() == Some(Who::Group(20)) && e.kind() == 2 && e.rights == 0x24), "group deny kept");
    assert!(got.aces.iter().any(|e| e.who() == Some(Who::User(5)) && e.rights == 0x2));
    fs.set_attribute("/a3", "system.posix_acl_access", None).unwrap();
    assert_eq!(decode(&attr(&fs, "/a3", "com.apple.system.Security").unwrap()).unwrap().aces.len(), 1);
    // a5 only has attribute rights: the POSIX view shows nothing, and removing it keeps them
    assert!(attr(&fs, "/a5", "system.posix_acl_access").is_none());
    fs.set_attribute("/a5", "system.posix_acl_access", None).unwrap();
    assert_eq!(decode(&attr(&fs, "/a5", "com.apple.system.Security").unwrap()).unwrap().aces.len(), 1);
    // removing them leaves nothing behind
    assert!(attr(&fs, "/w3", "com.apple.system.Security").is_some());
    fs.set_attribute("/w3", "system.posix_acl_access", None).unwrap();
    assert!(attr(&fs, "/w3", "com.apple.system.Security").is_none());
    drop(fs);
    keep_for_macos_judge(&p, "acl-written");
}

fn gz_image(gz_name: &str, tag: &str) -> Option<Unpacked> {
    let gz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/apfs-mac").join(gz_name);
    if !gz.exists() {
        eprintln!("skipping: {} missing", gz.display());
        crate::strict::missing(&format!("apfs-mac/{gz_name}"));
        return None;
    }
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("macos-{tag}-{}.img", std::process::id()));
    assert!(Command::new("sh").args(["-c", &format!("gunzip -c '{}' > '{}'", gz.display(), p.display())]).status().unwrap().success());
    Some(Unpacked(p))
}

/// Folders marked with `apfs.util -m -pdir` (flag 0x2000000): every verb,
/// as macOS made them in `macos-purgeable-folders` (the file `f` in each is
/// what macOS made), then what the engine makes in them. The flags of a file
/// made there are those macOS gave the one it made.
#[test]
fn apfs_macos_folder_marks_new_children_purgeable() {
    let Some(p) = gz_image("macos-purgeable-folders.bin.gz", "pfold") else { return };
    let mut fs = open_rw(&p);
    for i in 1..=16 {
        let want = fs.purgeable(&format!("/g{i}/f")).unwrap().unwrap_or_else(|| panic!("macOS marked g{i}/f"));
        assert_eq!(fs.inode_flags(&format!("/g{i}")).unwrap() & 0x0200_0000, 0x0200_0000, "g{i} flag");
        let d = random(3000, i as u64);
        fs.write_from(&format!("/g{i}/new"), 3000, &mut &d[..]).unwrap();
        assert_eq!(fs.purgeable(&format!("/g{i}/new")).unwrap(), Some(want), "g{i}: flags of a new file");
        assert_ne!(fs.inode_flags(&format!("/g{i}/new")).unwrap() & 0x80000, 0, "g{i}: inode flag");
        // folders, links and symbolic links are not marked
        fs.make_dir(&format!("/g{i}/sd")).unwrap();
        fs.symlink(&format!("/g{i}/sl"), "f").unwrap();
        assert_eq!(fs.purgeable(&format!("/g{i}/sd")).unwrap(), None);
        assert_eq!(fs.purgeable(&format!("/g{i}/sl")).unwrap(), None);
        assert_eq!(fs.inode_flags(&format!("/g{i}/sd")).unwrap() & 0x0200_0000, 0);
    }
    drop(fs);
    keep_for_macos_judge(&p, "purgeable-folders-written");
}

/// The same folder marks as macOS left them in `macos-purgeable-children`:
/// e0 (low), e1 (high), e2 (video), e3 (cleared, but the folder keeps marking).
#[test]
fn apfs_macos_folder_marks_follow_moves_and_writes() {
    let Some(p) = gz_image("macos-purgeable-children.bin.gz", "pchild") else { return };
    let mut fs = open_rw(&p);
    // what macOS made
    assert_eq!(fs.purgeable("/e0/t1").unwrap(), Some(0x200));
    assert_eq!(fs.purgeable("/e1/f").unwrap(), Some(0x800));
    assert_eq!(fs.purgeable("/e2/f").unwrap(), Some(0x207));
    assert_eq!(fs.purgeable("/e3/f").unwrap(), Some(0x200));
    assert_eq!(fs.purgeable("/e0/hl").unwrap(), None, "a hard link into the folder is not marked");
    assert_eq!(fs.purgeable("/e0/pur").unwrap(), Some(0x200), "moved in: the folder's flags replace its own");
    assert_eq!(fs.purgeable("/e0b/t2out").unwrap(), Some(0x200), "moved out keeps the mark");
    // what the engine does
    let d = random(900, 5);
    fs.write_from("/e0/new", 900, &mut &d[..]).unwrap();
    fs.write_from("/e1/new", 900, &mut &d[..]).unwrap();
    fs.write_from("/e2/new", 900, &mut &d[..]).unwrap();
    fs.write_from("/e0/empty", 0, &mut &d[..0]).unwrap();
    assert_eq!(fs.purgeable("/e0/new").unwrap(), Some(0x200));
    assert_eq!(fs.purgeable("/e1/new").unwrap(), Some(0x800));
    assert_eq!(fs.purgeable("/e2/new").unwrap(), Some(0x207));
    assert_eq!(fs.purgeable("/e0/empty").unwrap(), Some(0x200));
    fs.hard_link("/outside/hlsrc", "/e0/plain-link").unwrap();
    assert_eq!(fs.purgeable("/e0/plain-link").unwrap(), None);
    // moving in marks, moving between marked folders replaces the flags, moving out keeps them
    fs.rename("/outside/plain", "/e0/moved").unwrap();
    assert_eq!(fs.purgeable("/e0/moved").unwrap(), Some(0x200));
    fs.rename("/e2/f", "/e1/f2").unwrap();
    assert_eq!(fs.purgeable("/e1/f2").unwrap(), Some(0x800));
    fs.rename("/e1/new", "/outside/new-out").unwrap();
    assert_eq!(fs.purgeable("/outside/new-out").unwrap(), Some(0x800));
    // a file renamed inside its folder keeps its mark; writing over one ends it, as for any purgeable file
    fs.rename("/e0/t3", "/e0/t3-renamed").unwrap();
    assert_eq!(fs.purgeable("/e0/t3-renamed").unwrap(), Some(0x200));
    fs.write_from("/e0/t1", 900, &mut &d[..]).unwrap();
    assert_eq!(fs.purgeable("/e0/t1").unwrap(), None);
    assert_eq!(fs.inode_flags("/e0/t1").unwrap() & 0x80000, 0);
    // deleting removes the record
    fs.delete("/e0/new", false).unwrap();
    assert!(fs.purgeable("/e0/new").is_err());
    drop(fs);
    keep_for_macos_judge(&p, "purgeable-children-written");
}
