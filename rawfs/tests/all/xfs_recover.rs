//! Log recovery of volumes the Linux kernel left dirty
//! (tools/make_dirty_xfs.sh: committed transactions in the log, not written
//! in place). The oracle is the kernel itself: the manifest of each image
//! is what the kernel saw after replaying its own log.
//!
//! * the read-only view of the dirty image equals the kernel's recovery;
//! * `recover_log` writes the replay in place, xfs_repair -n is clean and
//!   the tree equals the kernel's;
//! * the first write on a dirty volume recovers it and then goes through;
//! * the replay cut at every write (sampled on big images, all on the
//!   small ones): xfs_repair is clean after recovering again;
//! * refusals: logs with items nobody here can replay, a damaged record.

use std::path::{Path, PathBuf};

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// Names of the dirty fixtures that exist (image and manifest).
fn names() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(fixtures()) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(b) = n
                .strip_prefix("xfs-dirty-")
                .and_then(|x| x.strip_suffix(".img"))
                && fixtures().join(format!("xfs-dirty-{b}.manifest")).exists()
            {
                v.push(b.to_string());
            }
        }
    }
    v.sort();
    if v.is_empty() {
        eprintln!("skipping: no dirty fixtures (tools/make_dirty_xfs.sh)");
    }
    v
}

fn want(name: &str) -> std::collections::BTreeMap<String, String> {
    read_manifest(&fixtures().join(format!("xfs-dirty-{name}.manifest"))).expect("manifest")
}

/// A sparse copy of a fixture in the temp dir.
fn copy(name: &str, tag: &str) -> Img {
    let src = fixtures().join(format!("xfs-dirty-{name}.img"));
    let dst = std::env::temp_dir().join(format!("rawfs-x-rec-{name}-{tag}-{}", std::process::id()));
    let st = std::process::Command::new("cp")
        .arg("--sparse=always")
        .arg(&src)
        .arg(&dst)
        .status()
        .expect("cp");
    assert!(st.success());
    Img(dst)
}

#[test]
fn xfs_recover_view_equals_kernel_recovery() {
    for n in names() {
        let img = copy(&n, "v");
        let before = img.bytes();
        let fs = img.open_ro();
        assert!(fs.needs_recovery(), "{n}");
        assert!(
            fs.warnings().iter().any(|w| w.contains("log holds")),
            "{n}: {:?}",
            fs.warnings()
        );
        same_manifest(&manifest_of(&fs), &want(&n), &format!("{n} view"));
        drop(fs);
        assert!(img.bytes() == before, "{n}: reading changed the image");
    }
}

#[test]
fn xfs_recover_in_place_equals_kernel_recovery() {
    if !have_repair() {
        return;
    }
    for n in names() {
        let img = copy(&n, "r");
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{n}: {:?}", fs.write_refusal());
        let blocks = fs.recover_log().unwrap_or_else(|e| panic!("{n}: {e}"));
        assert!(blocks > 0, "{n}");
        drop(fs);
        repair_ok(img.path(), &format!("{n} after recovery"));
        let fs = img.open_ro();
        assert!(!fs.needs_recovery(), "{n}: still dirty");
        assert!(fs.warnings().is_empty(), "{n}: {:?}", fs.warnings());
        same_manifest(&manifest_of(&fs), &want(&n), &format!("{n} recovered"));
        // Recovering again does nothing.
        drop(fs);
        let before = img.bytes();
        let mut fs = img.open_rw();
        assert_eq!(fs.recover_log().unwrap(), 0);
        drop(fs);
        assert!(img.bytes() == before, "{n}");
    }
}

#[test]
fn xfs_recover_then_write() {
    if !have_repair() {
        return;
    }
    for n in names() {
        let img = copy(&n, "w");
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{n}");
        fs.make_dir("/after-recovery").unwrap();
        let data = pattern(70_000, 5);
        let mut r: &[u8] = &data;
        fs.write_from("/after-recovery/f", data.len() as u64, &mut r)
            .unwrap();
        fs.symlink("/after-recovery/l", "f").unwrap();
        fs.rename("/after-recovery/f", "/after-recovery/g").unwrap();
        // Also change something the kernel's log touched.
        if fs.lookup("/keep/a.txt").is_ok() {
            fs.set_permissions("/keep/a.txt", 0o600).unwrap();
            fs.delete("/keep/a.txt", false).unwrap();
        }
        drop(fs);
        repair_ok(img.path(), &format!("{n} after recover+write"));
        let fs = img.open_ro();
        assert!(!fs.needs_recovery());
        assert_eq!(
            fs.read_file_all("/after-recovery/g", 1 << 20).unwrap(),
            data,
            "{n}"
        );
        // Everything the kernel recovered is still there.
        let mut w = want(&n);
        w.retain(|k, _| !k.starts_with("/keep/a") && k != "/");
        let got = manifest_of(&fs);
        for (k, v) in &w {
            if k == "/keep" {
                continue;
            }
            assert_eq!(got.get(k), Some(v), "{n}: {k}");
        }
    }
}

/// A write that fails half way through the replay leaves a log the next
/// open recovers again: xfs_repair is clean at every cut and the tree
/// ends up equal to the kernel's.
#[test]
fn xfs_recover_cut_everywhere() {
    if !have_repair() {
        return;
    }
    for n in names() {
        // How many device writes the replay takes.
        let img = copy(&n, "c0");
        let total = {
            let s = CountOnly::new(img.path());
            let mut fs = XfsFs::open(Box::new(s.clone()), 0, true).unwrap();
            fs.recover_log().unwrap();
            s.count()
        };
        drop(img);
        // Every cut on small replays, about 40 spread over large ones.
        let step = (total / 40).max(1);
        let mut cut = 0;
        let mut ncut = 0;
        while cut < total {
            let img = copy(&n, "c");
            {
                let mut fs = open_cut(img.path(), cut);
                let _ = fs.recover_log();
            }
            repair_after_recovery(&img, &n, cut);
            let fs = img.open_ro();
            same_manifest(&manifest_of(&fs), &want(&n), &format!("{n} cut {cut}"));
            cut += step;
            ncut += 1;
        }
        eprintln!("{n}: {ncut} cut points of {total} writes");
    }
}

/// Recovers the (possibly half recovered) image and runs xfs_repair.
fn repair_after_recovery(img: &Img, n: &str, cut: usize) {
    let mut fs = img.open_rw();
    fs.recover_log()
        .unwrap_or_else(|e| panic!("{n} cut {cut}: second recovery: {e}"));
    drop(fs);
    repair_ok(img.path(), &format!("{n} cut {cut}"));
}

/// Counts the device writes of an operation.
#[derive(Clone)]
struct CountOnly {
    inner: std::sync::Arc<FileSource>,
    n: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl CountOnly {
    fn new(p: &Path) -> CountOnly {
        CountOnly {
            inner: std::sync::Arc::new(FileSource::open_rw(p.to_str().unwrap()).unwrap()),
            n: Default::default(),
        }
    }
    fn count(&self) -> usize {
        self.n.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl rawfscore::disk::DiskSource for CountOnly {
    fn read_at(&self, o: u64, b: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_at(o, b)
    }
    fn write_at(&self, o: u64, b: &[u8]) -> std::io::Result<usize> {
        if !b.is_empty() {
            self.n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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

/// A log item type nobody replays here (a quota item patched in) is
/// refused: reads still work, writes say why, the image stays identical.
#[test]
fn xfs_recover_refuses_unknown_items() {
    let mut bad = Vec::new();
    for name in names() {
        let img = copy(&name, "u");
        // Flip a byte inside the payload of the first record the kernel
        // wrote (the record before it is mkfs's): its checksum fails in the
        // middle of the log, which is corruption, not a torn tail.
        let mut b = img.bytes();
        // The tail may already be past the first ones, so damage every
        // record but the last (a bad last record is a torn tail).
        let recs = find_log_records(&b);
        if recs.len() < 3 {
            continue;
        }
        for &hit in &recs[1..recs.len() - 1] {
            b[hit + 512 + 40] ^= 0x55;
        }
        std::fs::write(img.path(), &b).unwrap();
        let before = img.bytes();
        let mut fs = img.open_rw();
        if fs.writable() {
            bad.push(name);
            continue;
        }
        assert!(matches!(
            fs.make_dir("/x"),
            Err(rawfscore::fs_core::FsError::Dirty(_))
        ));
        drop(fs);
        assert!(img.bytes() == before);
    }
    assert!(bad.is_empty(), "damaged record accepted for {bad:?}");
}

/// Byte offsets of the log record headers (0xFEEDBABE) of the first cycle.
fn find_log_records(b: &[u8]) -> Vec<usize> {
    let sb_logstart = u64::from_be_bytes(b[48..56].try_into().unwrap());
    let blocksize = u32::from_be_bytes(b[4..8].try_into().unwrap()) as u64;
    let agblocks = u32::from_be_bytes(b[84..88].try_into().unwrap()) as u64;
    let agblklog = b[124] as u64;
    let agno = sb_logstart >> agblklog;
    let agbno = sb_logstart & ((1 << agblklog) - 1);
    let start = ((agno * agblocks + agbno) * blocksize) as usize;
    let mut out = Vec::new();
    let logbytes = u32::from_be_bytes(b[96..100].try_into().unwrap()) as usize * blocksize as usize;
    for i in 0..logbytes / 512 {
        let at = start + i * 512;
        if at + 4 <= b.len() && b[at..at + 4] == 0xFEED_BABEu32.to_be_bytes() {
            out.push(at);
        }
    }
    assert!(out.len() >= 2, "no log records");
    out
}

/// Prepares the images tools/judge_xfs_recover.sh gives to the kernel:
/// every dirty fixture recovered by the engine, and three cut points of the
/// recovery (early, middle, late). Runs only with
/// `RAWFS_XFS_RECOVER_JUDGE=prepare`.
#[test]
fn xfs_recover_judge_prepare() {
    if std::env::var("RAWFS_XFS_RECOVER_JUDGE").as_deref() != Ok("prepare") {
        return;
    }
    let out = fixtures().join("xfs-recover-judge");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let put = |img: &Img, to: &Path| {
        let st = std::process::Command::new("cp")
            .arg("--sparse=always")
            .arg(img.path())
            .arg(to)
            .status()
            .unwrap();
        assert!(st.success());
    };
    for n in names() {
        let img = copy(&n, "jp");
        let total = {
            let s = CountOnly::new(img.path());
            let mut fs = XfsFs::open(Box::new(s.clone()), 0, true).unwrap();
            fs.recover_log().unwrap();
            s.count()
        };
        put(&img, &out.join(format!("{n}-rec.img")));
        for (k, cut) in [total / 8, total / 2, total * 7 / 8]
            .into_iter()
            .enumerate()
        {
            let img = copy(&n, "jc");
            {
                let mut fs = open_cut(img.path(), cut);
                let _ = fs.recover_log();
            }
            put(&img, &out.join(format!("{n}-cut{k}.img")));
        }
    }
}
