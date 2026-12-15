//! F2FS on a zoned device (host-managed, sequential-write-required zones):
//! a regular device with the metadata plus a zoned one, written by the
//! kernel (null_blk, see tools/make_f2fs_zoned_linux.sh). The zoned device
//! is a file here, wrapped so that it behaves like the zones do: a write
//! must land exactly on the write pointer of its zone, a write at the start
//! of a zone that holds data is a reset (the kernel discards freed zones).
//! fsck.f2fs is the judge; tools/judge_f2fs_zoned.sh gives the images back
//! to a real null_blk device and lets the kernel mount and use them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_f2fs::F2fsFs;

use crate::f2fs_util::{fixtures, pattern};

const ZONE_BLOCKS: u64 = 16384;
const BS: u64 = 4096;

pub struct Dir(pub PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        if std::env::var_os("RAWFS_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// A zoned device in a file, with its write pointers.
pub struct Wp {
    inner: FileSource,
    state: Arc<Mutex<State>>,
}

pub struct State {
    pub wp: Vec<u64>,
    pub resets: u32,
    pub appends: u64,
}

impl DiskSource for Wp {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return self.inner.write_at(offset, buf);
        }
        let mut s = self.state.lock().unwrap();
        let blk = offset / BS;
        let zone = (blk / ZONE_BLOCKS) as usize;
        let at = blk % ZONE_BLOCKS;
        let n = buf.len() as u64 / BS;
        assert_eq!(offset % BS, 0);
        assert_eq!(buf.len() as u64 % BS, 0);
        if at == 0 && s.wp[zone] != 0 {
            s.wp[zone] = 0;
            s.resets += 1;
        }
        assert_eq!(
            at, s.wp[zone],
            "write to zone {zone} at block {at}, but its write pointer is at {}",
            s.wp[zone]
        );
        assert!(at + n <= ZONE_BLOCKS, "write past the end of zone {zone}");
        s.wp[zone] += n;
        s.appends += n;
        drop(s);
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> std::io::Result<()> {
        self.inner.flush()
    }
    fn size(&self) -> std::io::Result<u64> {
        self.inner.size()
    }
}

pub struct Set {
    pub dir: Dir,
    pub state: Arc<Mutex<State>>,
}

impl Set {
    pub fn meta(&self) -> PathBuf {
        self.dir.0.join("m.img")
    }
    pub fn dev(&self) -> PathBuf {
        self.dir.0.join("d1.img")
    }
    pub fn open(&self, rw: bool) -> F2fsFs {
        let open = |p: PathBuf| -> Box<dyn DiskSource> {
            let s = if rw {
                FileSource::open_rw(p.to_str().unwrap())
            } else {
                FileSource::open(p.to_str().unwrap())
            }
            .expect("open");
            Box::new(s)
        };
        let m = open(self.meta());
        let d: Box<dyn DiskSource> = Box::new(Wp {
            inner: FileSource::open_rw(self.dev().to_str().unwrap()).expect("open"),
            state: self.state.clone(),
        });
        F2fsFs::open_devices(vec![(m, 0), (d, 0)], rw).expect("open zoned volume")
    }
    /// The write pointers, as fsck of the kernel's mount sees them: a file
    /// with one number per zone.
    pub fn save_wp(&self) {
        let s = self.state.lock().unwrap();
        let text: String = s.wp.iter().map(|w| format!("{w}\n")).collect();
        std::fs::write(self.dir.0.join("d1.wp"), text).unwrap();
    }
    pub fn fsck(&self, when: &str) {
        let o = Command::new("fsck.f2fs")
            .args(["-f", "--dry-run", "m.img"])
            .current_dir(&self.dir.0)
            .output()
            .expect("fsck.f2fs");
        let text =
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        let bad = text.lines().any(|l| {
            l.contains("[ERROR]")
                || l.contains("[Fail]")
                || l.contains("[ASSERT]")
                || l.contains("[FIX]")
                || l.contains("Fixing")
        });
        assert!(!bad && o.status.success(), "{when}: fsck.f2fs\n{text}");
    }
}

pub fn make(name: &str) -> Option<Set> {
    let root = fixtures();
    for f in ["f2fs-zoned.meta.img", "f2fs-zoned.dev1.img", "f2fs-zoned.wp", "f2fs-zoned.manifest"] {
        if !root.join(f).exists() {
            eprintln!("skipping: fixtures/{f} missing");
            crate::strict::missing(f);
            return None;
        }
    }
    if Command::new("fsck.f2fs").arg("-V").output().is_err() {
        crate::strict::missing("fsck.f2fs");
        return None;
    }
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-f2z-{name}-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).ok()?;
    for (from, to) in [("f2fs-zoned.meta.img", "m.img"), ("f2fs-zoned.dev1.img", "d1.img")] {
        let ok = Command::new("cp")
            .args(["--sparse=always"])
            .arg(root.join(from))
            .arg(dir.0.join(to))
            .status()
            .ok()?
            .success();
        assert!(ok, "cp {from}");
    }
    // The superblock names the devices as the kernel saw them; fsck.f2fs
    // looks for those names, so the copies get ours (both superblocks).
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(dir.0.join("m.img")).ok()?;
        for sb in [1024u64, 1024 + 4096] {
            for (i, n) in ["m.img", "d1.img"].iter().enumerate() {
                let mut name = [0u8; 64];
                name[..n.len()].copy_from_slice(n.as_bytes());
                f.seek(SeekFrom::Start(sb + 0x899 + i as u64 * 68)).ok()?;
                f.write_all(&name).ok()?;
            }
        }
    }
    let wp: Vec<u64> = std::fs::read_to_string(root.join("f2fs-zoned.wp"))
        .ok()?
        .lines()
        .map(|l| l.trim().parse().unwrap())
        .collect();
    Some(Set {
        dir,
        state: Arc::new(Mutex::new(State { wp, resets: 0, appends: 0 })),
    })
}

fn put(fs: &mut F2fsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn manifest() -> Vec<(String, String, u64, String)> {
    std::fs::read_to_string(Path::new(&fixtures()).join("f2fs-zoned.manifest"))
        .unwrap()
        .lines()
        .map(|l| {
            let p: Vec<&str> = l.splitn(4, '|').collect();
            (p[0].trim_start_matches('.').to_string(), p[1].to_string(), p[2].parse().unwrap(), p[3].to_string())
        })
        .collect()
}

fn sha(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn check_kernel_tree(fs: &F2fsFs, when: &str) {
    for (p, kind, size, h) in manifest() {
        if kind == "regular file" {
            let d = fs.read_file_all(&p, u64::MAX).unwrap_or_else(|e| panic!("{when}: {p}: {e}"));
            assert_eq!(d.len() as u64, size, "{when}: {p}");
            assert_eq!(sha(&d), h, "{when}: {p}");
        }
    }
}

#[test]
fn a_zoned_volume_is_read() {
    let Some(set) = make("read") else { return };
    let fs = set.open(false);
    check_kernel_tree(&fs, "read");
    set.fsck("fixture");
}

#[test]
fn a_zoned_volume_is_written_in_zone_order() {
    let Some(set) = make("write") else { return };
    {
        let mut fs = set.open(true);
        fs.make_dir("/probe").unwrap_or_else(|e| panic!("write refused: {e}"));
        fs.make_dir("/new").unwrap();
        put(&mut fs, "/new/a.bin", &pattern(2_000_000, 1));
        put(&mut fs, "/new/b.bin", &pattern(300_000, 2));
        put(&mut fs, "/hello.txt", b"changed");
        put(&mut fs, "/small/a.bin", &pattern(5000, 3));
        fs.delete("/many", true).unwrap();
        fs.delete("/big/one.bin", false).unwrap();
    }
    set.fsck("after writes");
    let fs = set.open(false);
    assert_eq!(fs.read_file_all("/new/a.bin", u64::MAX).unwrap(), pattern(2_000_000, 1));
    assert_eq!(fs.read_file_all("/new/b.bin", u64::MAX).unwrap(), pattern(300_000, 2));
    assert_eq!(fs.read_file_all("/hello.txt", u64::MAX).unwrap(), b"changed");
    let s = set.state.lock().unwrap();
    assert!(s.appends > 0);
}

#[test]
fn a_zoned_volume_moves_to_new_zones_when_one_is_full() {
    let Some(set) = make("fill") else { return };
    {
        let mut fs = set.open(true);
        for i in 0..8 {
            put(&mut fs, &format!("/f{i}.bin"), &pattern(30_000_000, i as u8));
        }
    }
    set.fsck("after filling zones");
    let fs = set.open(false);
    for i in 0..8 {
        assert_eq!(fs.read_file_all(&format!("/f{i}.bin"), u64::MAX).unwrap(), pattern(30_000_000, i as u8), "f{i}");
    }
    check_kernel_tree(&fs, "after");
    let s = set.state.lock().unwrap();
    let used = s.wp.iter().filter(|&&w| w != 0).count();
    assert!(used >= 4, "only {used} zones in use");
}

/// Space is given back: files are rewritten and deleted over and over, zones
/// of dead data are reset and used again.
#[test]
fn a_zoned_volume_reuses_zones_it_freed() {
    let Some(set) = make("churn") else { return };
    {
        let mut fs = set.open(true);
        for round in 0..90u8 {
            put(&mut fs, "/churn.bin", &pattern(40_000_000, round));
            if round % 3 == 2 {
                fs.delete("/churn.bin", false).unwrap();
            }
        }
        put(&mut fs, "/last.bin", &pattern(1_000_000, 99));
    }
    set.fsck("after churn");
    let fs = set.open(false);
    assert_eq!(fs.read_file_all("/last.bin", u64::MAX).unwrap(), pattern(1_000_000, 99));
    check_kernel_tree(&fs, "after churn");
    let s = set.state.lock().unwrap();
    assert!(s.resets > 0, "no zone was ever reused");
}

/// Leaves the images (and the write pointers) for tools/judge_f2fs_zoned.sh.
#[test]
#[ignore]
fn zoned_judge_prepare() {
    let Some(set) = make("judge") else { return };
    let out = PathBuf::from(std::env::var("RAWFS_JUDGE_DIR").expect("RAWFS_JUDGE_DIR"));
    {
        let mut fs = set.open(true);
        fs.make_dir("/engine").unwrap();
        put(&mut fs, "/engine/a.bin", &pattern(3_000_000, 5));
        put(&mut fs, "/engine/b.bin", &pattern(70_000_000, 6));
        put(&mut fs, "/hello.txt", b"engine was here");
        fs.delete("/many", true).unwrap();
        for round in 0..6u8 {
            put(&mut fs, "/engine/churn.bin", &pattern(30_000_000, round));
        }
    }
    set.fsck("judge image");
    set.save_wp();
    // What the kernel has to find: path|size|sha256 of every file left.
    {
        let fs = set.open(false);
        let mut lines = Vec::new();
        for p in ["/engine/a.bin", "/engine/b.bin", "/engine/churn.bin", "/hello.txt", "/big/two.bin", "/small/a.bin", "/small/b.bin"] {
            let d = fs.read_file_all(p, u64::MAX).unwrap();
            lines.push(format!("{p}|{}|{}", d.len(), sha(&d)));
        }
        std::fs::write(set.dir.0.join("d1.manifest"), lines.join("\n") + "\n").unwrap();
    }
    for f in ["m.img", "d1.img", "d1.wp", "d1.manifest"] {
        let ok = Command::new("cp")
            .arg("--sparse=always")
            .arg(set.dir.0.join(f))
            .arg(out.join(f))
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }
}
