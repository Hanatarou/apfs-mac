//! Shared helpers of the RomFS, ReiserFS 3 and Reiser4 tests: fixtures made
//! by tools/make_*_linux.sh, images made by the mkfs tools, and the manifest
//! check (path, size, sha256) the other kernel-volume tests use.

use std::path::{Path, PathBuf};

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use sha2::{Digest, Sha256};

pub use crate::hfsplus_util::run;

/// A scratch image deleted on drop.
pub struct Img(pub PathBuf);

impl Drop for Img {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("rawfs-small-{name}-{}.img", std::process::id()))
}

/// Skips a test whose tool is missing, or fails it with RAWFS_REQUIRE_TOOLS.
pub fn tool_missing(tool: &str) {
    eprintln!("skipping: {tool} not installed");
    assert!(
        std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none_or(|v| v == "0"),
        "{tool} missing (RAWFS_REQUIRE_TOOLS is set)"
    );
}

/// A copy of the fixture `file` of the fixtures folder, or None (skipped).
pub fn fixture(file: &str, name: &str) -> Option<Img> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(file);
    if !src.exists() {
        eprintln!("skipping: fixture {file} missing (tools/make_*_linux.sh)");
        crate::strict::missing(file);
        return None;
    }
    let p = scratch(name);
    std::fs::copy(&src, &p).unwrap();
    Some(Img(p))
}

/// An empty file of `mib` MiB.
pub fn blank(name: &str, mib: u64) -> Img {
    let p = scratch(name);
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(mib << 20).unwrap();
    Img(p)
}

/// Opens the image through the engine registry as `kind`.
pub fn open_kind(kind: &str, p: &Path) -> Box<dyn Engine> {
    let src: Box<dyn DiskSource> = Box::new(FileSource::open(p.to_str().unwrap()).unwrap());
    rawfscore::fs_engine::open(kind, src, 0, false)
        .unwrap_or_else(|| panic!("{kind} is not in the engine registry"))
        .unwrap_or_else(|e| panic!("open {kind}: {e}"))
}

/// What the probe says the image at `p` is.
pub fn probe(p: &Path) -> Option<String> {
    let src = FileSource::open(p.to_str().unwrap()).unwrap();
    rawfscore::disk::probe::probe_fs_at(&src, 0)
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn path_of(hex: &str) -> String {
    let raw = String::from_utf8_lossy(&unhex(hex)).into_owned();
    if raw == "." { "/".into() } else { format!("/{}", raw.trim_start_matches("./")) }
}

/// Reads a file in 1 MiB pieces and hashes it (also for files over 4 GiB).
fn sha_of_file(fs: &dyn FileSystem, path: &str, size: u64) -> String {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    while off < size {
        let n = fs.read_file(path, off, &mut buf).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(n > 0, "{path}: read stopped at {off} of {size}");
        h.update(&buf[..n]);
        off += n as u64;
    }
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// The manifest, the folders and the symbolic links the make_*_linux.sh
/// scripts wrote next to the image. Returns the number of files checked.
pub fn check_fixture(fs: &dyn FileSystem, name: &str, what: &str) -> usize {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let manifest = std::fs::read_to_string(base.join(format!("{name}.manifest"))).unwrap();
    let mut n = 0;
    for l in manifest.lines() {
        let mut it = l.split('\t');
        let path = path_of(it.next().unwrap());
        let size: u64 = it.next().unwrap().parse().unwrap();
        let hash = it.next().unwrap();
        let e = fs.lookup(&path).unwrap_or_else(|e| panic!("{what}: {path}: {e}"));
        assert_eq!(e.size, size, "{what}: {path}");
        assert_eq!(sha_of_file(fs, &path, size), hash, "{what}: {path}: content differs");
        n += 1;
    }
    for l in std::fs::read_to_string(base.join(format!("{name}.dirs"))).unwrap().lines() {
        let path = path_of(l);
        assert!(fs.lookup(&path).unwrap().is_dir, "{what}: {path}");
    }
    if let Ok(links) = std::fs::read_to_string(base.join(format!("{name}.links"))) {
        for l in links.lines() {
            let mut it = l.split('\t');
            let path = path_of(it.next().unwrap());
            let target = unhex(it.next().unwrap());
            let e = fs.lookup(&path).unwrap_or_else(|e| panic!("{what}: {path}: {e}"));
            assert!(e.is_symlink, "{what}: {path} is not a symbolic link");
            assert_eq!(fs.read_file_all(&path, 1 << 20).unwrap(), target, "{what}: {path}");
        }
    }
    n
}

/// A read-only engine must say so, everywhere it is asked to write.
pub fn assert_read_only(fs: &mut dyn Engine) {
    assert!(!fs.writable());
    assert!(!fs.write_blockers().is_empty(), "no write blocker is reported");
    assert!(fs.make_dir("/new").is_err());
    assert!(fs.write_from("/new", 1, &mut &b"x"[..]).is_err());
    assert!(fs.delete("/new", false).is_err());
    assert!(fs.rename("/a", "/b").is_err());
    assert!(fs.set_permissions("/a", 0o600).is_err());
}
