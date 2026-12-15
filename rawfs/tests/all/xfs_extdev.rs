//! XFS volumes with their log (and, below, their realtime data) on other
//! devices. Images by mkfs.xfs; xfs_repair -n -l / -r is the judge.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

pub struct Set {
    pub data: Img,
    pub log: Option<Img>,
    pub rt: Option<Img>,
}

fn blank(name: &str, mib: u64) -> Img {
    let p = std::env::temp_dir().join(format!("rawfs-x-{name}-{}.img", std::process::id()));
    std::fs::File::create(&p).unwrap().set_len(mib << 20).unwrap();
    Img(p)
}

pub fn make(name: &str, with_log: bool, with_rt: bool, extra: &[&str]) -> Option<Set> {
    if !have_repair() {
        return None;
    }
    let data = blank(&format!("{name}-d"), 300);
    let log = with_log.then(|| blank(&format!("{name}-l"), 32));
    let rt = with_rt.then(|| blank(&format!("{name}-r"), 64));
    let mut args: Vec<String> = vec!["-q".into(), "-f".into()];
    let mut dev = Vec::new();
    if let Some(l) = &log {
        dev.push(format!("logdev={},size=20m", l.path().display()));
    }
    if let Some(r) = &rt {
        dev.push(format!("rtdev={}", r.path().display()));
    }
    if !dev.is_empty() {
        // -l logdev=..; -r rtdev=..
        for d in &dev {
            if d.starts_with("logdev") {
                args.extend(["-l".into(), d.clone()]);
            } else {
                args.extend(["-r".into(), d.clone()]);
            }
        }
    }
    args.extend(extra.iter().map(|s| s.to_string()));
    args.push(data.path().to_str().unwrap().into());
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, text) = run("mkfs.xfs", &a);
    if !ok {
        eprintln!("skipping: mkfs.xfs: {text}");
        return None;
    }
    Some(Set { data, log, rt })
}

pub fn judge(set_paths: (&Path, Option<&Path>, Option<&Path>), when: &str) {
    let mut args = vec!["-n"];
    let (d, l, r) = set_paths;
    if let Some(l) = l {
        args.extend(["-l", l.to_str().unwrap()]);
    }
    if let Some(r) = r {
        args.extend(["-r", r.to_str().unwrap()]);
    }
    args.push(d.to_str().unwrap());
    let (ok, text) = run("xfs_repair", &args);
    assert!(ok, "{when}:\n{text}");
}

impl Set {
    pub fn judge(&self, when: &str) {
        judge(
            (
                self.data.path(),
                self.log.as_ref().map(|i| i.path()),
                self.rt.as_ref().map(|i| i.path()),
            ),
            when,
        );
    }
}

struct Shared {
    inner: FileSource,
    left: Arc<AtomicUsize>,
}

impl DiskSource for Shared {
    fn read_at(&self, o: u64, b: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(o, b)
    }
    fn write_at(&self, o: u64, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() {
            return self.inner.write_at(o, b);
        }
        use std::sync::atomic::Ordering;
        if self
            .left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_err()
        {
            return Err(io::Error::other("power cut"));
        }
        self.inner.write_at(o, b)
    }
    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

pub fn open(data: &Path, log: Option<&Path>, writes: usize) -> Result<XfsFs, rawfscore::fs_core::FsError> {
    let left = Arc::new(AtomicUsize::new(writes));
    let mk = |p: &Path| Shared {
        inner: FileSource::open_rw(p.to_str().unwrap()).expect("rw"),
        left: left.clone(),
    };
    XfsFs::open_with_log(
        Box::new(mk(data)),
        0,
        log.map(|l| (Box::new(mk(l)) as Box<dyn DiskSource>, 0)),
        true,
    )
}

fn put(fs: &mut dyn Engine, path: &str, data: &[u8]) -> bool {
    let mut r = data;
    match fs.write_from(path, data.len() as u64, &mut r) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("write {path}: {e}");
            false
        }
    }
}

#[test]
fn xfs_external_log_writes_pass_xfs_repair() {
    let Some(set) = make("elw", true, false, &[]) else {
        return;
    };
    set.judge("fresh");
    {
        let mut fs = open(set.data.path(), Some(set.log.as_ref().unwrap().path()), usize::MAX)
            .expect("open with the log device");
        assert!(fs.write_refusal().is_none(), "{:?}", fs.write_refusal());
        assert!(put(&mut fs, "/a", &pattern(300_000, 1)));
        fs.make_dir("/d").unwrap();
        for k in 0..40 {
            assert!(put(&mut fs, &format!("/d/f{k:02}"), &pattern(200, k)));
        }
        fs.delete("/a", false).unwrap();
    }
    set.judge("after writes");
    let fs = open(set.data.path(), Some(set.log.as_ref().unwrap().path()), usize::MAX).unwrap();
    assert_eq!(fs.read_file_all("/d/f07", 1 << 20).unwrap(), pattern(200, 7));
}

#[test]
fn xfs_external_log_without_the_device_is_read_only() {
    let Some(set) = make("elr", true, false, &[]) else {
        return;
    };
    let fs = open(set.data.path(), None, usize::MAX).expect("open");
    assert!(fs.write_refusal().is_some());
}

#[test]
fn xfs_external_log_cut_anywhere() {
    let Some(set) = make("elc", true, false, &[]) else {
        return;
    };
    let log = set.log.as_ref().unwrap();
    {
        let mut fs = open(set.data.path(), Some(log.path()), usize::MAX).unwrap();
        assert!(put(&mut fs, "/keep", &pattern(70_000, 1)));
        fs.make_dir("/d").unwrap();
    }
    let (wd, wl): (PathBuf, PathBuf) = (
        set.data.path().with_extension("cut"),
        log.path().with_extension("cut"),
    );
    let mut cut = 0;
    loop {
        std::fs::copy(set.data.path(), &wd).unwrap();
        std::fs::copy(log.path(), &wl).unwrap();
        let done = match open(&wd, Some(&wl), cut) {
            Ok(mut fs) => {
                let a = put(&mut fs, "/new", &pattern(90_000, 2));
                let b = a && fs.make_dir("/d/sub").is_ok();
                b && fs.delete("/keep", false).is_ok()
            }
            Err(_) => false,
        };
        let when = format!("cut after {cut} writes");
        {
            let mut fs = open(&wd, Some(&wl), usize::MAX).expect("reopen");
            fs.recover_log().unwrap_or_else(|e| panic!("{when}: replay: {e}"));
        }
        judge((&wd, Some(&wl), None), &when);
        if done {
            break;
        }
        cut += 1;
        assert!(cut < 5000, "never completes");
    }
    let _ = std::fs::remove_file(&wd);
    let _ = std::fs::remove_file(&wl);
}

// ---------------------------------------------------------------- realtime

fn rt_fixture(n: &str) -> Option<(Img, Img, std::collections::BTreeMap<String, String>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let d = Img::fixture(&format!("xfs-rt-{n}.data"))?;
    let r = Img::fixture(&format!("xfs-rt-{n}.rt"))?;
    let sha = std::fs::read_to_string(root.join(format!("xfs-rt-{n}.sha"))).ok()?;
    let m = sha
        .lines()
        .filter_map(|l| l.split_once("  "))
        .map(|(h, p)| (p.trim_start_matches('.').to_string(), h.to_string()))
        .collect();
    Some((d, r, m))
}

fn open_rt(d: &Path, r: &Path, writable: bool) -> XfsFs {
    let mk = |p: &Path| -> Box<dyn DiskSource> {
        Box::new(if writable {
            FileSource::open_rw(p.to_str().unwrap()).unwrap()
        } else {
            FileSource::open(p.to_str().unwrap()).unwrap()
        })
    };
    XfsFs::open_with_devices(mk(d), 0, None, Some((mk(r), 0)), writable).expect("open")
}

fn sha(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn xfs_realtime_files_read_back() {
    for n in ["a", "b"] {
        let Some((d, r, manifest)) = rt_fixture(n) else {
            return;
        };
        let fs = open_rt(d.path(), r.path(), false);
        assert!(!manifest.is_empty());
        for (path, want) in &manifest {
            let got = fs.read_file_all(path, 1 << 24).unwrap_or_else(|e| panic!("{n} {path}: {e}"));
            assert_eq!(&sha(&got), want, "{n} {path}");
        }
        // without the device the data cannot be read, and the error says so
        let ro = XfsFs::open(
            Box::new(FileSource::open(d.path().to_str().unwrap()).unwrap()),
            0,
            false,
        )
        .unwrap();
        assert!(ro.read_file_all("/rt/big.bin", 1 << 24).is_err());
        assert!(ro.read_file_all("/plain/data.bin", 1 << 24).is_ok());
    }
}

#[test]
fn xfs_realtime_bitmap_matches_the_kernel_summary() {
    for n in ["a", "b"] {
        let Some((d, r, _)) = rt_fixture(n) else {
            return;
        };
        let fs = open_rt(d.path(), r.path(), false);
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "{n}");
    }
}

#[test]
fn xfs_realtime_files_are_rewritten_and_freed() {
    for n in ["a", "b"] {
        let Some((d, r, manifest)) = rt_fixture(n) else {
            return;
        };
        {
            let mut fs = open_rt(d.path(), r.path(), true);
            assert!(fs.write_refusal().is_none(), "{:?}", fs.write_refusal());
            fs.make_dir("/plain/new").unwrap();
            assert!(put(&mut fs, "/plain/new/a.bin", &pattern(150_000, 9)));
            fs.set_attribute("/rt/big.bin", "user.k", Some(b"v")).unwrap();
            // bigger, smaller, empty, and the same size again
            assert!(put(&mut fs, "/rt/mid.bin", &pattern(900_000, 21)));
            assert!(put(&mut fs, "/rt/big.bin", &pattern(5_000, 22)));
            assert!(put(&mut fs, "/rt/tiny.bin", b""));
            assert!(put(&mut fs, "/rt/late.bin", &pattern(400_000, 23)));
            assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "{n}: after rewrites");
            fs.delete("/rt/f5.bin", false).unwrap();
            fs.delete("/rt/sub", true).unwrap();
            assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "{n}: after deletes");
        }
        judge((d.path(), None, Some(r.path())), &format!("{n}: after writes"));
        let fs = open_rt(d.path(), r.path(), false);
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new());
        assert_eq!(fs.read_file_all("/rt/mid.bin", 1 << 24).unwrap(), pattern(900_000, 21));
        assert_eq!(fs.read_file_all("/rt/big.bin", 1 << 24).unwrap(), pattern(5_000, 22));
        assert_eq!(fs.read_file_all("/rt/late.bin", 1 << 24).unwrap(), pattern(400_000, 23));
        assert_eq!(fs.read_file_all("/plain/new/a.bin", 1 << 20).unwrap(), pattern(150_000, 9));
        for (path, want) in manifest.iter().filter(|(p, _)| {
            p.starts_with("/rt/f") && !p.starts_with("/rt/f5.") && p.as_str() != "/rt/sub/in.bin"
        }) {
            assert_eq!(&sha(&fs.read_file_all(path, 1 << 24).unwrap()), want, "{n} {path}");
        }
    }
}

#[test]
fn xfs_realtime_cut_anywhere() {
    let Some((d, r, _)) = rt_fixture("b") else {
        return;
    };
    let (wd, wr) = (d.path().with_extension("cutd"), r.path().with_extension("cutr"));
    let mut cut = 0;
    loop {
        for (from, to) in [(d.path(), &wd), (r.path(), &wr)] {
            assert!(
                std::process::Command::new("cp")
                    .args(["--sparse=always"])
                    .arg(from)
                    .arg(to)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let left = Arc::new(AtomicUsize::new(cut));
        let mk = |p: &Path| -> Box<dyn DiskSource> {
            Box::new(Shared {
                inner: FileSource::open_rw(p.to_str().unwrap()).unwrap(),
                left: left.clone(),
            })
        };
        let done = match XfsFs::open_with_devices(mk(&wd), 0, None, Some((mk(&wr), 0)), true) {
            Ok(mut fs) => {
                put(&mut fs, "/rt/mid.bin", &pattern(700_000, 31))
                    && fs.delete("/rt/late.bin", false).is_ok()
            }
            Err(_) => false,
        };
        let when = format!("cut after {cut} writes");
        {
            let mut fs = open_rt(&wd, &wr, true);
            fs.recover_log().unwrap_or_else(|e| panic!("{when}: {e}"));
        }
        judge((&wd, None, Some(&wr)), &when);
        let fs = open_rt(&wd, &wr, false);
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "{when}");
        let got = fs.read_file_all("/rt/mid.bin", 1 << 24).unwrap();
        assert!(got == pattern(700_000, 31) || got.len() == 300_000, "{when}: mixed content");
        if done {
            break;
        }
        cut += 1;
        assert!(cut < 3000);
    }
    let _ = std::fs::remove_file(&wd);
    let _ = std::fs::remove_file(&wr);
}

#[test]
fn xfs_new_files_in_a_realtime_inherit_folder_are_born_realtime() {
    let Some(set) = make("rtinh", false, true, &["-d", "rtinherit=1"]) else {
        return;
    };
    set.judge("before");
    let (d, r) = (set.data.path(), set.rt.as_ref().unwrap().path());
    // A fresh volume already has realtime extents in use: xfsprogs 6.13+
    // makes realtime groups, whose first block holds the group's
    // superblock copy.
    let in_use = || {
        let (_, sb) = run("xfs_db", &["-r", "-c", "sb 0", "-c", "p rblocks frextents", d.to_str().unwrap()]);
        let num = |k: &str| -> u64 {
            sb.lines()
                .find_map(|l| l.strip_prefix(k).and_then(|x| x.trim_start_matches([' ', '=']).trim().parse().ok()))
                .unwrap_or_else(|| panic!("{k} not in {sb}"))
        };
        num("rblocks") - num("frextents")
    };
    let base = in_use();
    {
        let mut fs = open_rt(d, r, true);
        fs.make_dir("/sub").unwrap();
        assert!(put(&mut fs, "/new.bin", &pattern(300_000, 31)));
        assert!(put(&mut fs, "/sub/deep.bin", &pattern(70_000, 32)));
        assert!(put(&mut fs, "/sub/empty.bin", b""));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after creates");
        fs.delete("/new.bin", false).unwrap();
        assert!(put(&mut fs, "/again.bin", &pattern(5_000, 33)));
        assert_eq!(fs.rt_problems().unwrap(), Vec::<String>::new(), "after delete");
    }
    set.judge("after");
    let fs = open_rt(d, r, false);
    assert_eq!(fs.read_file_all("/sub/deep.bin", 1 << 20).unwrap(), pattern(70_000, 32));
    assert_eq!(fs.read_file_all("/again.bin", 1 << 20).unwrap(), pattern(5_000, 33));
    // The data really sits on the realtime device: the free realtime
    // extents dropped (70000 + 5000 bytes live = 18 + 2 blocks).
    let used = in_use() - base;
    assert_eq!(used, 20, "realtime extents in use beyond the fresh volume");
}
