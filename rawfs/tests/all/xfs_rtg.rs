//! Volumes with realtime GROUPS (`metadir`, `rgsize=16m`, 6 groups) populated
//! by the Linux 6.19 kernel (Ubuntu mainline in the test VM; the files are in
//! fixtures/xfs/xfs-images-rtg.tar.xz): every file is read back and compared
//! with the sha256 the kernel's own mount produced.

use std::path::Path;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::Img;

fn fixture(n: &str) -> Option<(Img, Img, std::collections::BTreeMap<String, String>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let d = Img::fixture(&format!("xfs-rtg-{n}.data"))?;
    let r = Img::fixture(&format!("xfs-rtg-{n}.rt"))?;
    let sha = std::fs::read_to_string(root.join(format!("xfs-rtg-{n}.sha"))).ok()?;
    let m = sha
        .lines()
        .filter_map(|l| l.split_once("  "))
        .map(|(h, p)| (p.trim_start_matches('.').to_string(), h.to_string()))
        .collect();
    Some((d, r, m))
}

fn sha(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn open(d: &Path, r: &Path, rw: bool) -> XfsFs {
    let mk = |p: &Path| -> Box<dyn DiskSource> {
        Box::new(if rw {
            FileSource::open_rw(p.to_str().unwrap()).unwrap()
        } else {
            FileSource::open(p.to_str().unwrap()).unwrap()
        })
    };
    XfsFs::open_with_devices(mk(d), 0, None, Some((mk(r), 0)), rw).expect("open")
}

#[test]
fn xfs_realtime_group_files_written_by_the_kernel_read_back() {
    for n in ["a", "b"] {
        let Some((d, r, manifest)) = fixture(n) else { return };
        assert!(manifest.len() > 40, "{n}: manifest");
        let fs = open(d.path(), r.path(), false);
        for (path, want) in &manifest {
            let got = fs.read_file_all(path, 1 << 26).unwrap_or_else(|e| panic!("{n} {path}: {e}"));
            assert_eq!(&sha(&got), want, "{n} {path}");
        }
    }
}

fn newtools() -> Option<std::path::PathBuf> {
    let d = std::env::var_os("RAWFS_XFSPROGS_NEW")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/usr/local/sbin".into());
    d.join("xfs_repair").exists().then_some(d)
}

/// `xfs_repair -n -r` of xfsprogs >= 6.14 (the only one that understands
/// realtime groups): panics with its output when it complains.
fn repair_new(d: &Path, r: &Path, when: &str) {
    let Some(dir) = newtools() else { return };
    let o = std::process::Command::new(dir.join("xfs_repair"))
        .args(["-n", "-r"])
        .arg(r)
        .arg(d)
        .output()
        .expect("xfs_repair");
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success() && !text.contains("would") && !text.contains("bad") && !text.contains("corrupt"), "{when}:\n{text}");
}

fn pat(len: usize, seed: u32) -> Vec<u8> {
    crate::xfs_common::pattern(len, seed)
}

fn put(fs: &mut XfsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r).unwrap_or_else(|e| panic!("write {path}: {e}"));
}

#[test]
fn xfs_realtime_groups_are_written() {
    // Variant b (no reverse-mapping or reference-count trees in the groups).
    let Some((d, r, manifest)) = fixture("b") else { return };
    repair_new(d.path(), r.path(), "as made by the kernel");
    {
        let mut fs = open(d.path(), r.path(), true);
        assert!(fs.write_refusal().is_none(), "{:?}", fs.write_refusal());
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "as made by the kernel");
        // new files in the realtime folder are born realtime; one is larger
        // than a group, so it takes space in several of them
        put(&mut fs, "/rt/new-small.bin", &pat(70_000, 1));
        put(&mut fs, "/rt/new-big.bin", &pat(40_000_000, 2));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after a step");
        // bigger, smaller, empty, same size again
        put(&mut fs, "/rt/mid.bin", &pat(900_000, 3));
        put(&mut fs, "/rt/big1.bin", &pat(5_000, 4));
        put(&mut fs, "/rt/tiny.bin", b"");
        put(&mut fs, "/rt/late.bin", &pat(400_000, 5));
        put(&mut fs, "/plain/new.bin", &pat(150_000, 6));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after a step");
        fs.delete("/rt/f5.bin", false).unwrap();
        fs.delete("/rt/new-big.bin", false).unwrap();
        fs.delete("/rt/sub", true).unwrap();
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after a step");
        put(&mut fs, "/rt/again.bin", &pat(8_000_000, 7));
    }
    repair_new(d.path(), r.path(), "after writes");
    let fs = open(d.path(), r.path(), false);
    assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new());
    assert_eq!(fs.read_file_all("/rt/new-small.bin", 1 << 26).unwrap(), pat(70_000, 1));
    assert_eq!(fs.read_file_all("/rt/mid.bin", 1 << 26).unwrap(), pat(900_000, 3));
    assert_eq!(fs.read_file_all("/rt/big1.bin", 1 << 26).unwrap(), pat(5_000, 4));
    assert_eq!(fs.read_file_all("/rt/late.bin", 1 << 26).unwrap(), pat(400_000, 5));
    assert_eq!(fs.read_file_all("/plain/new.bin", 1 << 26).unwrap(), pat(150_000, 6));
    assert_eq!(fs.read_file_all("/rt/again.bin", 1 << 26).unwrap(), pat(8_000_000, 7));
    for (path, want) in manifest.iter().filter(|(p, _)| {
        p.starts_with("/rt/f") && !p.starts_with("/rt/f5.") && !p.starts_with("/rt/sub") && p.as_str() != "/rt/big1.bin"
    }) {
        assert_eq!(&sha(&fs.read_file_all(path, 1 << 26).unwrap()), want, "{path}");
    }
}

#[test]
fn xfs_realtime_groups_with_reverse_mapping_and_reflink_are_written() {
    // Variant a: every group has a reverse-mapping and a reference-count
    // tree, and the realtime files mid.bin and big2.bin have reflinked copies.
    let Some((d, r, manifest)) = fixture("a") else { return };
    repair_new(d.path(), r.path(), "as made by the kernel");
    {
        let mut fs = open(d.path(), r.path(), true);
        assert!(fs.write_refusal().is_none(), "{:?}", fs.write_refusal());
        put(&mut fs, "/rt/new-small.bin", &pat(70_000, 1));
        put(&mut fs, "/rt/new-big.bin", &pat(30_000_000, 2));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after a step");
        repair_new(d.path(), r.path(), "after new files");
        // a shared file rewritten: its copy keeps the old content
        put(&mut fs, "/rt/mid.bin", &pat(300_000, 3));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after a step");
        repair_new(d.path(), r.path(), "after rewriting a shared file");
        // a shared file deleted: the copy stays
        fs.delete("/rt/big2.bin", false).unwrap();
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after a step");
        repair_new(d.path(), r.path(), "after deleting a shared file");
        // the last holder deleted: the space comes back
        fs.delete("/rt/big2-clone.bin", false).unwrap();
        fs.delete("/rt/new-big.bin", false).unwrap();
        put(&mut fs, "/rt/again.bin", &pat(8_000_000, 7));
    }
    repair_new(d.path(), r.path(), "after writes");
    let fs = open(d.path(), r.path(), false);
    assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new());
    assert_eq!(fs.read_file_all("/rt/mid.bin", 1 << 26).unwrap(), pat(300_000, 3));
    assert_eq!(fs.read_file_all("/rt/again.bin", 1 << 26).unwrap(), pat(8_000_000, 7));
    assert_eq!(fs.read_file_all("/rt/new-small.bin", 1 << 26).unwrap(), pat(70_000, 1));
    assert_eq!(
        sha(&fs.read_file_all("/rt/mid-clone.bin", 1 << 26).unwrap()),
        manifest["/rt/mid-clone.bin"],
        "the copy of a rewritten shared file changed"
    );
}

#[test]
fn xfs_realtime_groups_with_many_files_grow_the_reverse_mapping_tree_to_levels() {
    // Variant a. Far more files than the root of a tree holds (about 13
    // records): the tree gets blocks below the root, grows and shrinks again.
    let Some((d, r, manifest)) = fixture("a") else { return };
    {
        let mut fs = open(d.path(), r.path(), true);
        for n in 0..90u32 {
            put(&mut fs, &format!("/rt/many-{n}.bin"), &pat(60_000 + n as usize * 7, 100 + n));
            if n == 20 || n == 55 {
                assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after {n}");
                repair_new(d.path(), r.path(), &format!("after {n} files"));
            }
        }
        repair_new(d.path(), r.path(), "after 90 files");
        let deep = (0..6).filter_map(|g| fs.rt_tree_levels(g, "rmap").unwrap()).max().unwrap_or(0);
        assert!(deep >= 1, "the tree should have levels now (deepest {deep})");
        // rewrite some bigger, delete a third
        for n in (0..90u32).step_by(7) {
            put(&mut fs, &format!("/rt/many-{n}.bin"), &pat(300_000, 500 + n));
        }
        for n in (0..90u32).step_by(3) {
            fs.delete(&format!("/rt/many-{n}.bin"), false).unwrap();
        }
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after deletes");
        repair_new(d.path(), r.path(), "after rewrites and deletes");
        // all the rest gone: the tree is back in the inode
        for n in 0..90u32 {
            if n % 3 != 0 {
                fs.delete(&format!("/rt/many-{n}.bin"), false).unwrap();
            }
        }
        repair_new(d.path(), r.path(), "after deleting them all");
        let deep = (0..6).filter_map(|g| fs.rt_tree_levels(g, "rmap").unwrap()).max().unwrap_or(0);
        assert!(deep <= 1, "deepest {deep}");
        put(&mut fs, "/rt/after.bin", &pat(1_000_000, 9));
    }
    repair_new(d.path(), r.path(), "end");
    let fs = open(d.path(), r.path(), false);
    assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new());
    assert_eq!(fs.read_file_all("/rt/after.bin", 1 << 26).unwrap(), pat(1_000_000, 9));
    for (path, want) in manifest.iter().filter(|(p, _)| p.starts_with("/rt/f") && !p.contains("sub")) {
        assert_eq!(&sha(&fs.read_file_all(path, 1 << 26).unwrap()), want, "{path}");
    }
}

#[test]
fn xfs_realtime_groups_with_many_shared_ranges_keep_the_reference_count_tree() {
    // Variant c: 60 separate shared ranges, so the reference-count tree
    // of a group has blocks below the root. Writes and deletes keep it exact.
    let Some((d, r, manifest)) = fixture("c") else { return };
    repair_new(d.path(), r.path(), "as made by the kernel");
    {
        let mut fs = open(d.path(), r.path(), true);
        assert!(fs.write_refusal().is_none(), "{:?}", fs.write_refusal());
        let deep = (0..6).filter_map(|g| fs.rt_tree_levels(g, "refcount").unwrap()).max().unwrap_or(0);
        assert!(deep >= 1, "the kernel's tree should have levels (deepest {deep})");
        put(&mut fs, "/rt/new.bin", &pat(500_000, 1));
        repair_new(d.path(), r.path(), "after a new file");
        // the source is rewritten: its shared ranges keep one holder (the clone)
        put(&mut fs, "/rt/part-src.bin", &pat(2_000_000, 2));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new());
        repair_new(d.path(), r.path(), "after rewriting the source");
        // the clone goes: nothing is shared any more
        fs.delete("/rt/part-clone.bin", false).unwrap();
        repair_new(d.path(), r.path(), "after deleting the clone");
        fs.delete("/rt/big2.bin", false).unwrap();
        fs.delete("/rt/big2-clone.bin", false).unwrap();
        put(&mut fs, "/rt/again.bin", &pat(3_000_000, 3));
    }
    repair_new(d.path(), r.path(), "end");
    let fs = open(d.path(), r.path(), false);
    assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new());
    assert_eq!(fs.read_file_all("/rt/part-src.bin", 1 << 26).unwrap(), pat(2_000_000, 2));
    assert_eq!(fs.read_file_all("/rt/again.bin", 1 << 26).unwrap(), pat(3_000_000, 3));
    assert_eq!(sha(&fs.read_file_all("/rt/mid-clone.bin", 1 << 26).unwrap()), manifest["/rt/mid-clone.bin"]);
}

struct Shared {
    inner: FileSource,
    left: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl DiskSource for Shared {
    fn read_at(&self, o: u64, b: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_at(o, b)
    }
    fn write_at(&self, o: u64, b: &[u8]) -> std::io::Result<usize> {
        use std::sync::atomic::Ordering;
        if b.is_empty() {
            return self.inner.write_at(o, b);
        }
        if self.left.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err() {
            return Err(std::io::Error::other("power cut"));
        }
        self.inner.write_at(o, b)
    }
    fn flush(&self) -> std::io::Result<()> {
        self.inner.flush()
    }
    fn size(&self) -> std::io::Result<u64> {
        self.inner.size()
    }
}

/// A power cut after any write of a rewrite, a delete and a creation that
/// moves realtime space between groups: after log recovery the volume is
/// consistent (xfs_repair 6.17) and holds the old or the new content.
#[test]
fn xfs_realtime_groups_cut_anywhere() {
    cut_anywhere("b");
}

#[test]
fn xfs_realtime_groups_with_trees_of_levels_cut_anywhere() {
    cut_anywhere("c");
}

#[test]
fn xfs_realtime_groups_with_reverse_mapping_cut_anywhere() {
    cut_anywhere("a");
}

fn cut_anywhere(variant: &str) {
    use std::sync::{Arc, atomic::AtomicUsize};
    let Some((d, r, _)) = fixture(variant) else { return };
    if newtools().is_none() {
        return;
    }
    let (wd, wr) = (d.path().with_extension("cutd"), r.path().with_extension("cutr"));
    let mut cut = 0;
    loop {
        for (from, to) in [(d.path(), &wd), (r.path(), &wr)] {
            assert!(std::process::Command::new("cp").arg("--sparse=always").arg(from).arg(to).status().unwrap().success());
        }
        let left = Arc::new(AtomicUsize::new(cut));
        let mk = |p: &Path| -> Box<dyn DiskSource> {
            Box::new(Shared { inner: FileSource::open_rw(p.to_str().unwrap()).unwrap(), left: left.clone() })
        };
        let done = match XfsFs::open_with_devices(mk(&wd), 0, None, Some((mk(&wr), 0)), true) {
            Ok(mut fs) => {
                let mut r = &pat(700_000, 31)[..];
                let a = fs.write_from("/rt/mid.bin", 700_000, &mut r).is_ok();
                let b = a && fs.delete("/rt/late.bin", false).is_ok();
                let mut r = &pat(9_000_000, 32)[..];
                let c = b && fs.write_from("/rt/spread.bin", 9_000_000, &mut r).is_ok();
                // variant c: the source of 60 shared ranges is rewritten and
                // its clone deleted (trees with levels change and shrink)
                if variant == "c" {
                    let mut r = &pat(1_500_000, 33)[..];
                    c && fs.write_from("/rt/part-src.bin", 1_500_000, &mut r).is_ok()
                        && fs.delete("/rt/part-clone.bin", false).is_ok()
                } else {
                    c
                }
            }
            Err(_) => false,
        };
        let when = format!("cut after {cut} writes");
        {
            let mut fs = open(&wd, &wr, true);
            fs.recover_log().unwrap_or_else(|e| panic!("{when}: {e}"));
        }
        repair_new(&wd, &wr, &when);
        let fs = open(&wd, &wr, false);
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "{when}");
        let got = fs.read_file_all("/rt/mid.bin", 1 << 24).unwrap();
        assert!(got == pat(700_000, 31) || got.len() == 300_000, "{when}: mixed content");
        if done {
            break;
        }
        cut += if cut < 60 { 1 } else { 9 };
        assert!(cut < 3000, "never completes");
    }
    let _ = std::fs::remove_file(&wd);
    let _ = std::fs::remove_file(&wr);
}

/// Prepares an engine-written volume with realtime groups for the kernel
/// judge (tools/judge_xfs_rtg.sh): DIR/d.img, DIR/r.img, DIR/expect.
#[test]
#[ignore]
fn xfs_rtg_judge_prepare() {
    let Ok(dir) = std::env::var("XFS_JUDGE_DIR") else { return };
    let variant = std::env::var("XFS_JUDGE_VARIANT").unwrap_or("b".into());
    let Some((d, r, manifest)) = fixture(&variant) else { return };
    let mut expect = String::new();
    {
        let mut fs = open(d.path(), r.path(), true);
        assert!(fs.write_refusal().is_none());
        for (p, seed, len) in [
            ("/rt/new-small.bin", 1u32, 70_000usize),
            ("/rt/new-big.bin", 2, 40_000_000),
            ("/rt/mid.bin", 3, 900_000),
            ("/rt/big1.bin", 4, 5_000),
            ("/rt/late.bin", 5, 400_000),
            ("/plain/new.bin", 6, 150_000),
        ] {
            put(&mut fs, p, &pat(len, seed));
            expect += &format!("{} {p}\n", sha(&pat(len, seed)));
        }
        fs.delete("/rt/f5.bin", false).unwrap();
        fs.delete("/rt/sub", true).unwrap();
        if variant == "a" || variant == "c" {
            fs.delete("/rt/big2.bin", false).unwrap();
        }
        if variant == "c" {
            // many files: the reverse-mapping trees get levels
            for n in 0..60u32 {
                let (p, len) = (format!("/rt/many-{n}.bin"), 60_000 + n as usize * 7);
                put(&mut fs, &p, &pat(len, 100 + n));
                expect += &format!("{} {p}\n", sha(&pat(len, 100 + n)));
            }
        }
        put(&mut fs, "/rt/again.bin", &pat(8_000_000, 7));
        expect += &format!("{} /rt/again.bin\n", sha(&pat(8_000_000, 7)));
    }
    for (path, want) in manifest.iter().filter(|(p, _)| {
        (p.starts_with("/rt/f") && !p.starts_with("/rt/f5.") && !p.starts_with("/rt/sub"))
            || p.as_str() == "/rt/mid-clone.bin"
            || p.as_str() == "/rt/big2-clone.bin"
            || p.starts_with("/rt/part-")
    }) {
        expect += &format!("{want} {path}\n");
    }
    let o = Path::new(&dir);
    std::fs::create_dir_all(o).unwrap();
    for (from, to) in [(d.path(), "d.img"), (r.path(), "r.img")] {
        assert!(std::process::Command::new("cp").arg("--sparse=always").arg(from).arg(o.join(to)).status().unwrap().success());
    }
    std::fs::write(o.join("expect"), expect).unwrap();
}
