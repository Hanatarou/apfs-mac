//! Shared helpers of the HFS+ tests: images made by `mkfs.hfsplus`, the
//! `fsck.hfsplus` judge, and a source that loses power.
//!
//! Tests skip (with a message) when hfsprogs is missing.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_hfsplus::HfsPlus;

pub fn run(tool: &str, args: &[&str]) -> Option<(bool, String)> {
    match Command::new(tool).args(args).output() {
        Ok(o) => Some((
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        )),
        Err(_) => None,
    }
}

/// A scratch image deleted on drop.
pub struct Image(pub PathBuf);

impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("rawfs-hfsplus-{name}-{}.img", std::process::id()))
}

impl Image {
    /// A fresh volume of `mib` MiB: `mkfs.hfsplus ARGS`.
    pub fn new(name: &str, mib: u64, args: &[&str]) -> Option<Image> {
        let p = scratch(name);
        let f = std::fs::File::create(&p).expect("create");
        f.set_len(mib << 20).expect("size");
        drop(f);
        let img = Image(p);
        let mut a: Vec<&str> = args.to_vec();
        a.push(img.0.to_str().unwrap());
        match run("mkfs.hfsplus", &a) {
            Some((true, _)) => Some(img),
            Some((false, t)) => panic!("mkfs.hfsplus {args:?}: {t}"),
            None => {
                eprintln!("skipping: mkfs.hfsplus not installed");
                None
            }
        }
    }

    /// A copy of a fixture, or None (with a message) when it is missing.
    pub fn fixture(file: &str, name: &str) -> Option<Image> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(file);
        if !src.exists() {
            eprintln!("skipping: fixture {file} missing (tools/make_test_images_hfsplus.sh)");
            crate::strict::missing(file);
            return None;
        }
        let p = scratch(name);
        std::fs::copy(&src, &p).expect("copy fixture");
        Some(Image(p))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn open(&self, writable: bool) -> HfsPlus {
        let p = self.0.to_str().unwrap();
        let src = if writable {
            FileSource::open_rw(p)
        } else {
            FileSource::open(p)
        }
        .expect("open source");
        HfsPlus::open(Box::new(src), 0, writable).expect("open hfs+")
    }

    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.0).expect("read image")
    }
}

/// `fsck.hfsplus -f -n`: panics with its output when it finds a problem.
/// False when fsck is not installed.
pub fn fsck(path: &Path, when: &str) -> bool {
    match run("fsck.hfsplus", &["-f", "-n", path.to_str().unwrap()]) {
        Some((ok, text)) => {
            assert!(
                ok && text.contains("appears to be OK"),
                "fsck {when}:\n{text}"
            );
            true
        }
        None => {
            eprintln!("skipping fsck: fsck.hfsplus not installed");
            false
        }
    }
}

pub fn open_cut(path: &Path, left: usize) -> HfsPlus {
    let source = crate::cut::cut_source(path, left);
    HfsPlus::open(Box::new(source), 0, true).expect("open")
}

/// Deterministic test data.
pub use crate::data::xorshift as pattern;

/// Whether the journal of the (unwrapped) image holds a transaction that
/// was not checkpointed.
pub fn journal_pending(path: &Path) -> bool {
    let d = std::fs::read(path).expect("read image");
    let be32 = |o: usize| u32::from_be_bytes(d[o..o + 4].try_into().unwrap());
    let be64 = |o: usize| u64::from_be_bytes(d[o..o + 8].try_into().unwrap());
    let vh = 1024;
    if be32(vh + 4) & 0x2000 == 0 {
        return false;
    }
    let bs = be32(vh + 40) as usize;
    let jib = be32(vh + 12) as usize * bs;
    if be32(jib) & 4 != 0 {
        return false;
    }
    let j = be64(jib + 36) as usize;
    let little = u32::from_le_bytes(d[j + 4..j + 8].try_into().unwrap()) == 0x1234_5678;
    let get = |o: usize| {
        let b: [u8; 8] = d[j + o..j + o + 8].try_into().unwrap();
        if little {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };
    get(8) != get(16)
}

/// An image in memory.
pub struct Mem(pub std::sync::Mutex<Vec<u8>>);

impl Mem {
    pub fn new(d: Vec<u8>) -> Mem {
        Mem(std::sync::Mutex::new(d))
    }
}

impl DiskSource for Mem {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let d = self.0.lock().unwrap();
        let at = (offset as usize).min(d.len());
        let n = buf.len().min(d.len() - at);
        buf[..n].copy_from_slice(&d[at..at + n]);
        Ok(n)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        let mut d = self.0.lock().unwrap();
        let at = offset as usize;
        if at + buf.len() > d.len() {
            return Err(io::Error::other("past the end"));
        }
        d[at..at + buf.len()].copy_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
    }
}
