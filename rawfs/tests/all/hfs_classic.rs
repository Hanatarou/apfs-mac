//! Classic HFS (Mac OS Standard): reading a volume made by the Linux kernel
//! driver (tools/make_hfs_linux.sh), and writing judged by Apple's
//! `fsck.hfs` (hfsprogs) and by the cut-after-every-write check.

use std::path::{Path, PathBuf};

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfs::{Hfs, mac_to_string};
use sha2::{Digest, Sha256};

use crate::hfsplus_util::{pattern, run};

struct Img(PathBuf);

impl Drop for Img {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("rawfs-hfs-{name}-{}.img", std::process::id()))
}

fn tools_missing(tool: &str) {
    eprintln!("skipping: {tool} not installed");
    assert!(
        std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none_or(|v| v == "0"),
        "{tool} missing (RAWFS_REQUIRE_TOOLS is set)"
    );
}

/// A fresh volume made by `mkfs.hfs`.
fn fresh(name: &str, mib: u64) -> Option<Img> {
    let p = scratch(name);
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(mib << 20).unwrap();
    drop(f);
    let img = Img(p);
    match run("mkfs.hfs", &["-v", "Test", img.0.to_str().unwrap()]) {
        Some((true, _)) => Some(img),
        Some((false, t)) => panic!("mkfs.hfs: {t}"),
        None => {
            tools_missing("mkfs.hfs");
            None
        }
    }
}

fn fixture(file: &str, name: &str) -> Option<Img> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(file);
    if !src.exists() {
        eprintln!("skipping: fixture {file} missing (tools/make_hfs_linux.sh)");
        crate::strict::missing(file);
        return None;
    }
    let p = scratch(name);
    std::fs::copy(&src, &p).unwrap();
    Some(Img(p))
}

/// `fsck.hfs -n`: the volume must be clean. False when fsck is missing.
fn fsck(p: &Path, when: &str) -> bool {
    match run("fsck.hfs", &["-n", p.to_str().unwrap()]) {
        Some((ok, text)) => {
            if !(ok && text.contains("appears to be OK"))
                && let Some(dir) = std::env::var_os("RAWFS_KEEP_FAILED") {
                    let _ = std::fs::copy(p, Path::new(&dir).join("hfs-failed.img"));
                }
            assert!(ok && text.contains("appears to be OK"), "fsck.hfs {when}:\n{text}");
            true
        }
        None => {
            tools_missing("fsck.hfs");
            false
        }
    }
}

fn open(p: &Path, writable: bool) -> Hfs {
    let s = p.to_str().unwrap();
    let src = if writable { FileSource::open_rw(s) } else { FileSource::open(s) }.unwrap();
    Hfs::open(Box::new(src), 0, writable).unwrap_or_else(|e| panic!("open: {e}"))
}

fn put(fs: &mut Hfs, path: &str, data: &[u8]) {
    fs.write_from(path, data.len() as u64, &mut &data[..])
        .unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn get(fs: &Hfs, path: &str) -> Vec<u8> {
    fs.read_file_all(path, 1 << 28).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// The manifest of the kernel's volume, and the folders.
fn check_fixture(fs: &Hfs, name: &str, what: &str) -> usize {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let manifest = std::fs::read_to_string(base.join(format!("{name}.manifest"))).unwrap();
    let mut n = 0;
    for l in manifest.lines() {
        let mut it = l.split('\t');
        let path = mac_path(&unhex(it.next().unwrap()));
        let size: u64 = it.next().unwrap().parse().unwrap();
        let hash = it.next().unwrap();
        let e = fs.lookup(&path).unwrap_or_else(|e| panic!("{what}: {path}: {e}"));
        assert_eq!(e.size, size, "{what}: {path}");
        assert_eq!(sha(&get(fs, &path)), hash, "{what}: {path}: content differs");
        n += 1;
    }
    for l in std::fs::read_to_string(base.join(format!("{name}.dirs"))).unwrap().lines() {
        let path = mac_path(&unhex(l));
        assert!(fs.lookup(&path).unwrap().is_dir, "{what}: {path}");
    }
    n
}

fn mac_path(b: &[u8]) -> String {
    let s: Vec<String> = b
        .split(|&c| c == b'/')
        .map(mac_to_string)
        .collect();
    let s = s.join("/");
    if s == "." { "/".into() } else { format!("/{}", s.trim_start_matches("./")) }
}

#[test]
fn the_kernel_volume_reads_back_and_is_found_by_the_probe() {
    let Some(img) = fixture("hfs-a.img", "read-a") else { return };
    let src = FileSource::open(img.0.to_str().unwrap()).unwrap();
    assert_eq!(rawfscore::disk::probe::probe_fs_at(&src, 0).as_deref(), Some("hfs"));
    let fs = open(&img.0, false);
    let n = check_fixture(&fs, "hfs-a", "kernel volume a");
    assert!(n > 50, "{n} files");
    let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n == "Äpfel"), "{names:?}");
    // The names compare without regard to case (also the accented ones).
    assert!(fs.lookup("/ÄPFEL").is_ok() && fs.lookup("/ZEBRA").is_ok());
    // (The kernel driver leaves its alternate MDB and next id behind, so
    // fsck has a minor note on it; the kernel volume is not judged raw.)
}

#[test]
fn the_big_kernel_volume_reads_back() {
    let Some(img) = fixture("hfs-b.img", "read-b") else { return };
    let fs = open(&img.0, false);
    let n = check_fixture(&fs, "hfs-b", "kernel volume b");
    assert!(n > 50, "{n} files");
}

#[test]
fn a_fresh_volume_takes_files_folders_renames_and_deletes() {
    let Some(img) = fresh("basic", 16) else { return };
    let mut fs = open(&img.0, true);
    fs.make_dir("/Docs").unwrap();
    fs.make_dir("/Docs/Sub").unwrap();
    let sizes = [0usize, 1, 511, 512, 513, 4096, 70_000, 1_500_000];
    for (i, &n) in sizes.iter().enumerate() {
        put(&mut fs, &format!("/Docs/f{i}"), &pattern(n, i as u32 + 1));
    }
    put(&mut fs, "/Docs/Sub/Äpfel", b"apples");
    put(&mut fs, "/résumé", b"cv");
    drop(fs);
    if !fsck(&img.0, "after the writes") {
        return;
    }
    let mut fs = open(&img.0, true);
    for (i, &n) in sizes.iter().enumerate() {
        assert!(get(&fs, &format!("/Docs/f{i}")) == pattern(n, i as u32 + 1), "f{i}");
    }
    assert_eq!(get(&fs, "/DOCS/sub/äpfel"), b"apples");
    // Replace, shrink, grow.
    put(&mut fs, "/Docs/f7", &pattern(10, 99));
    put(&mut fs, "/Docs/f1", &pattern(900_000, 98));
    fs.rename("/Docs/f2", "/Docs/Sub/moved").unwrap();
    fs.rename("/Docs/Sub", "/Docs/Renamed").unwrap();
    assert!(fs.rename("/Docs", "/Docs/Renamed/inside").is_err());
    assert!(fs.rename("/Docs/f3", "/Docs/f4").is_err());
    fs.rename_over("/Docs/f3", "/Docs/f4").unwrap();
    fs.delete("/résumé", false).unwrap();
    assert!(fs.delete("/Docs", false).is_err());
    drop(fs);
    fsck(&img.0, "after the changes");
    let mut fs = open(&img.0, true);
    assert_eq!(get(&fs, "/Docs/f7"), pattern(10, 99));
    assert!(get(&fs, "/Docs/f1") == pattern(900_000, 98));
    assert_eq!(get(&fs, "/Docs/Renamed/moved").len(), 511);
    assert!(get(&fs, "/Docs/f4") == pattern(512, 4));
    assert!(fs.lookup("/Docs/f3").is_err() && fs.lookup("/résumé").is_err());
    fs.delete("/Docs", true).unwrap();
    assert!(fs.list("/").unwrap().is_empty());
    drop(fs);
    fsck(&img.0, "after deleting the tree");
}

#[test]
fn a_big_catalog_and_fragmented_free_space() {
    let Some(img) = fresh("many", 64) else { return };
    let mut fs = open(&img.0, true);
    for d in 0..6 {
        fs.make_dir(&format!("/d{d}")).unwrap();
    }
    // 1800 files: the catalog gets several index levels worth of leaves.
    for i in 0..1800 {
        put(&mut fs, &format!("/d{}/file number {i:05}", i % 6), &pattern(i % 700, i as u32));
    }
    drop(fs);
    if !fsck(&img.0, "1800 files") {
        return;
    }
    let mut fs = open(&img.0, true);
    for i in (0..1800).step_by(2) {
        fs.delete(&format!("/d{}/file number {i:05}", i % 6), false).unwrap();
    }
    // A file in the holes needs overflow extents.
    let big = pattern(2_500_000, 7);
    put(&mut fs, "/d0/fragmented", &big);
    drop(fs);
    fsck(&img.0, "fragmented file");
    let fs = open(&img.0, false);
    assert!(get(&fs, "/d0/fragmented") == big);
    for i in (1..1800).step_by(2) {
        assert!(get(&fs, &format!("/d{}/file number {i:05}", i % 6)) == pattern(i % 700, i as u32), "{i}");
    }
    assert_eq!(fs.list("/d1").unwrap().len(), 300);
}

#[test]
fn the_kernel_volume_takes_writes_on_top() {
    let Some(img) = fixture("hfs-a.img", "write-a") else { return };
    let mut fs = open(&img.0, true);
    put(&mut fs, "/Docs/new.bin", &pattern(300_000, 5));
    put(&mut fs, "/Docs/many-extents.bin", &pattern(100, 6));
    fs.delete("/Apps", true).unwrap();
    fs.make_dir("/Ünï/more").unwrap();
    drop(fs);
    if !fsck(&img.0, "after writes on the kernel volume") {
        return;
    }
    let fs = open(&img.0, false);
    assert!(get(&fs, "/Docs/new.bin") == pattern(300_000, 5));
    assert_eq!(get(&fs, "/Docs/many-extents.bin"), pattern(100, 6));
    assert!(fs.lookup("/Apps").is_err());
}

#[test]
fn locks_finder_info_and_the_resource_fork() {
    let Some(img) = fresh("attr", 8) else { return };
    let mut fs = open(&img.0, true);
    put(&mut fs, "/doc", b"data fork");
    fs.set_protection("/doc", true, false).unwrap();
    assert!(fs.protection("/doc").unwrap().0);
    let mut info = vec![0u8; 32];
    info[..4].copy_from_slice(b"TEXT");
    info[4..8].copy_from_slice(b"ttxt");
    fs.set_attribute("/doc", "com.apple.FinderInfo", Some(&info)).unwrap();
    let rsrc = pattern(5000, 3);
    fs.set_attribute("/doc", "com.apple.ResourceFork", Some(&rsrc)).unwrap();
    fs.make_dir("/folder").unwrap();
    fs.set_attribute("/folder", "com.apple.FinderInfo", Some(&info)).unwrap();
    assert!(fs.set_attribute("/doc", "user.x", Some(b"1")).is_err());
    drop(fs);
    if !fsck(&img.0, "after attributes") {
        return;
    }
    let mut fs = open(&img.0, true);
    let attrs = fs.attributes("/doc").unwrap();
    let find = |n: &str| attrs.iter().find(|a| a.0 == n).map(|a| a.1.clone());
    assert_eq!(find("com.apple.FinderInfo").unwrap(), info);
    assert!(find("com.apple.ResourceFork").unwrap() == rsrc);
    assert_eq!(get(&fs, "/doc"), b"data fork");
    fs.set_protection("/doc", false, false).unwrap();
    fs.set_attribute("/doc", "com.apple.ResourceFork", None).unwrap();
    drop(fs);
    fsck(&img.0, "after removing the fork");
}

#[test]
fn the_volume_is_full_and_stays_clean() {
    let Some(img) = fresh("full", 4) else { return };
    let mut fs = open(&img.0, true);
    let mut n = 0;
    loop {
        let d = pattern(300_000, n);
        if fs.write_from(&format!("/f{n}"), d.len() as u64, &mut &d[..]).is_err() {
            break;
        }
        n += 1;
        assert!(n < 100);
    }
    assert!(n > 5);
    drop(fs);
    if !fsck(&img.0, "full volume") {
        return;
    }
    let mut fs = open(&img.0, true);
    for i in 0..n {
        assert!(get(&fs, &format!("/f{i}")) == pattern(300_000, i));
    }
    fs.delete("/f0", false).unwrap();
    put(&mut fs, "/again", &pattern(200_000, 1));
    drop(fs);
    fsck(&img.0, "after reuse");
}

/// Runs `work` on copies of the volume, cutting the power after every write;
/// the volume must be clean and hold the old or the new state.
fn cut_everywhere(img: &Img, what: &str, work: impl Fn(&mut Hfs) -> bool, judge: impl Fn(&Hfs, &str)) {
    let copy = img.0.with_extension("cut");
    let mut cuts = 0;
    crate::cut::until_done(what, 10_000, |cut, when| {
        let done = crate::cut::cut_round(
            &img.0,
            &copy,
            cut,
            |p, c| Hfs::open(Box::new(crate::cut::cut_source(p, c)), 0, true).unwrap(),
            |fs| work(fs),
        );
        // Raw, a cut may leave blocks marked used that nothing refers to
        // (the next writable open returns them); nothing else may be wrong.
        match run("fsck.hfs", &["-n", copy.to_str().unwrap()]) {
            Some((ok, text)) => assert!(
                (ok && text.contains("appears to be OK"))
                    || (text.contains("orphaned blocks")
                        && !text.contains("Invalid")
                        && !text.contains("out of order")
                        && !text.contains("Overlapped")),
                "fsck.hfs {when}:\n{text}"
            ),
            None => {
                tools_missing("fsck.hfs");
                return true;
            }
        }
        {
            let fs = open(&copy, false);
            judge(&fs, when);
        }
        // A writable open gives back what the cut left.
        drop(open(&copy, true));
        fsck(&copy, &format!("{when}, after a writable open"));
        cuts += 1;
        done
    });
    let _ = std::fs::remove_file(&copy);
    assert!(cuts > 3, "{what}: only {cuts} cut points");
}

#[test]
fn power_cut_after_every_write() {
    let Some(img) = fresh("cut", 8) else { return };
    {
        let mut fs = open(&img.0, true);
        fs.make_dir("/keep").unwrap();
        put(&mut fs, "/keep/old", &pattern(20_000, 1));
        put(&mut fs, "/swap", &pattern(9000, 2));
    }
    cut_everywhere(
        &img,
        "replace and add",
        |fs| {
            let a = pattern(70_000, 3);
            let b = pattern(30_000, 4);
            fs.write_from("/swap", a.len() as u64, &mut &a[..]).is_ok()
                && fs.write_from("/keep/new", b.len() as u64, &mut &b[..]).is_ok()
        },
        |fs, when| {
            assert_eq!(get(fs, "/keep/old"), pattern(20_000, 1), "{when}");
            let s = get(fs, "/swap");
            assert!(s == pattern(9000, 2) || s == pattern(70_000, 3), "{when}: swap is neither");
            if let Ok(n) = fs.lookup("/keep/new") {
                assert_eq!(n.size, 30_000, "{when}");
                assert!(get(fs, "/keep/new") == pattern(30_000, 4), "{when}");
            }
        },
    );
    cut_everywhere(
        &img,
        "rename and delete",
        |fs| fs.rename("/swap", "/keep/swapped").is_ok() && fs.delete("/keep/old", false).is_ok(),
        |fs, when| {
            let at = ["/swap", "/keep/swapped"].iter().filter(|p| fs.lookup(p).is_ok()).count();
            assert_eq!(at, 1, "{when}: the file is in two places or none");
        },
    );
}

#[test]
fn a_volume_that_was_not_unmounted_cleanly_is_not_written() {
    let Some(img) = fresh("dirty", 4) else { return };
    // Clear "unmounted cleanly" (bit 8 of the attributes at 1024 + 10).
    let mut d = std::fs::read(&img.0).unwrap();
    d[1024 + 10] &= !0x01;
    std::fs::write(&img.0, &d).unwrap();
    let mut fs = open(&img.0, true);
    assert!(fs.write_from("/x", 1, &mut &b"x"[..]).is_err());
    assert!(fs.make_dir("/y").is_err());
    drop(fs);
    assert_eq!(std::fs::read(&img.0).unwrap(), d, "the volume was changed");
}

#[test]
fn damaged_volumes_are_refused_not_written() {
    let Some(img) = fresh("bad", 4) else { return };
    let d0 = std::fs::read(&img.0).unwrap();
    // A catalog that names a block outside the volume.
    let mut d = d0.clone();
    d[1024 + 150..1024 + 152].copy_from_slice(&0xFFF0u16.to_be_bytes());
    std::fs::write(&img.0, &d).unwrap();
    let src = FileSource::open(img.0.to_str().unwrap()).unwrap();
    assert!(Hfs::open(Box::new(src), 0, false).is_err());
    // The signature gone.
    let mut d = d0;
    d[1024] = 0;
    std::fs::write(&img.0, &d).unwrap();
    let src = FileSource::open(img.0.to_str().unwrap()).unwrap();
    assert!(Hfs::open(Box::new(src), 0, false).is_err());
}

#[test]
fn every_byte_of_a_name_sorts_the_way_apple_does() {
    let Some(img) = fresh("order", 8) else { return };
    let mut fs = open(&img.0, true);
    let mut names = Vec::new();
    for b in 0x20u8..=0xFF {
        // ':' cannot be in a name; '/' is shown as ':'; a leading '.' is fine.
        if b == 0x3A || b == 0x2F || b == 0x7F {
            continue;
        }
        let c = mac_to_string(&[b]);
        for n in [c.to_string(), format!("a{c}z"), format!("Q{c}")] {
            names.push(n);
        }
    }
    let mut made = 0;
    for n in &names {
        // Names that are the same under the comparison are one file.
        if fs.lookup(&format!("/{n}")).is_ok() {
            continue;
        }
        put(&mut fs, &format!("/{n}"), n.as_bytes());
        made += 1;
    }
    assert!(made > 400, "{made}");
    drop(fs);
    if !fsck(&img.0, "every byte") {
        return;
    }
    let fs = open(&img.0, false);
    for n in &names {
        assert!(fs.lookup(&format!("/{n}")).is_ok(), "{n}");
    }
}

#[test]
fn the_engine_registry_opens_hfs_volumes() {
    let Some(img) = fresh("registry", 4) else { return };
    let src = FileSource::open_rw(img.0.to_str().unwrap()).unwrap();
    assert!(rawfscore::fs_engine::handles("hfs"));
    let mut e = rawfscore::fs_engine::open("hfs", Box::new(src), 0, true).unwrap().unwrap();
    assert_eq!(e.kind_name(), "hfs");
    assert!(e.writable());
    e.write_from("/hello", 5, &mut &b"hello"[..]).unwrap();
    assert_eq!(e.read_file_all("/hello", 10).unwrap(), b"hello");
    // Links and owners do not exist on this format: refused, not faked.
    assert!(e.symlink("/l", "hello").is_err());
    assert!(e.hard_link("/hello", "/h2").is_err());
    assert!(e.set_permissions("/hello", 0o600).is_err());
    drop(e);
    fsck(&img.0, "through the registry");
}
