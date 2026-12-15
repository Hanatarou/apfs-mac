//! Shared helpers of the XFS tests: images made by mkfs.xfs, the engine
//! opened on them, and xfs_repair as the judge.
//!
//! Tests that need xfsprogs skip (with a message) when it is missing.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

use rawfscore::disk::FileSource;
use rawfscore::fs_xfs::XfsFs;

pub fn run(tool: &str, args: &[&str]) -> (bool, String) {
    let mut c = Command::new(tool);
    c.args(args);
    // mkfs.xfs refuses volumes under 300 MB unless it believes it runs
    // inside the xfstests suite.
    c.env("TEST_DIR", "/tmp")
        .env("TEST_DEV", "/dev/x")
        .env("QA_CHECK_FS", "1");
    match c.output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// A temporary image file, removed on drop.
pub struct Img(pub PathBuf);

impl Drop for Img {
    fn drop(&mut self) {
        if std::env::var_os("RAWFS_KEEP").is_some() {
            eprintln!("kept {}", self.0.display());
            return;
        }
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Img {
    /// A new image of `mib` MiB made by mkfs.xfs with `args`; None (and a
    /// message) when mkfs.xfs is not there.
    pub fn new(name: &str, mib: u64, args: &[&str]) -> Option<Img> {
        let p = std::env::temp_dir().join(format!("rawfs-x-{name}-{}.img", std::process::id()));
        let f = std::fs::File::create(&p).expect("create");
        f.set_len(mib << 20).expect("size");
        let img = Img(p);
        let mut a = vec!["-q", "-f"];
        a.extend_from_slice(args);
        a.push(img.0.to_str().unwrap());
        let (ok, text) = run("mkfs.xfs", &a);
        if !ok {
            eprintln!("skipping: mkfs.xfs failed or missing: {text}");
            return None;
        }
        Some(img)
    }

    /// A copy of a fixture (None when it is missing).
    pub fn fixture(name: &str) -> Option<Img> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name);
        if !src.exists() {
            eprintln!(
                "skipping: fixture {} missing (tools/make_test_images_xfs.sh)",
                src.display()
            );
            crate::strict::missing(name);
            return None;
        }
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("rawfs-x-fx-{name}-{}-{n}", std::process::id()));
        std::fs::copy(&src, &p).expect("copy fixture");
        Some(Img(p))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn copy_to(&self, ext: &str) -> Img {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = self.0.with_extension(format!("{}-{n}.{ext}", std::process::id()));
        std::fs::copy(&self.0, &p).expect("copy");
        Img(p)
    }

    pub fn open_rw(&self) -> XfsFs {
        XfsFs::open(
            Box::new(FileSource::open_rw(self.0.to_str().unwrap()).expect("rw")),
            0,
            true,
        )
        .expect("open rw")
    }

    pub fn open_ro(&self) -> XfsFs {
        XfsFs::open(
            Box::new(FileSource::open(self.0.to_str().unwrap()).expect("ro")),
            0,
            false,
        )
        .expect("open ro")
    }

    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.0).expect("read image")
    }
}

/// xfs_repair -n on the image: panics with its output when it complains.
pub fn repair_ok(p: &Path, when: &str) {
    crate::verdict::assert_clean("xfs", p, when);
}

/// Whether xfs_repair is there (tests print a skip message otherwise).
pub fn have_repair() -> bool {
    let ok = Command::new("xfs_repair").arg("-V").output().is_ok();
    if !ok {
        eprintln!("skipping: xfs_repair missing");
    }
    ok
}

pub fn open_cut(p: &Path, left: usize) -> XfsFs {
    let s = crate::cut::cut_source(p, left);
    XfsFs::open(Box::new(s), 0, true).expect("open")
}

/// Simple deterministic bytes.
pub use crate::data::xorshift as pattern;

/// One manifest line per entry, keyed by path, in the format of
/// tools/make_test_images_xfs.sh:
/// path, type, mode, uid, gid, nlink, size, sha256|target, xattrs.
pub fn manifest_of(fs: &XfsFs) -> std::collections::BTreeMap<String, String> {
    use rawfscore::fs_core::FileSystem;
    use rawfscore::fs_engine::Engine;
    use sha2::{Digest, Sha256};
    let mut out = std::collections::BTreeMap::new();
    let mut todo = vec!["/".to_string()];
    while let Some(p) = todo.pop() {
        let (mode, uid, gid) = fs.ownership(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
        let e = fs.lookup(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
        let kind = mode & 0o170000;
        let (t, what) = match kind {
            0o120000 => ("l", fs.read_link(&p).unwrap_or_else(|e| panic!("{p}: {e}"))),
            0o040000 => ("d", String::new()),
            0o100000 => {
                let mut h = Sha256::new();
                let mut buf = vec![0u8; 1 << 20];
                let mut off = 0u64;
                loop {
                    let n = fs
                        .read_file(&p, off, &mut buf)
                        .unwrap_or_else(|e| panic!("{p}: {e}"));
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                    off += n as u64;
                }
                let d = h.finalize();
                ("f", d.iter().map(|b| format!("{b:02x}")).collect())
            }
            _ => ("o", String::new()),
        };
        let mut xs: Vec<String> = fs
            .attributes(&p)
            .unwrap_or_else(|e| panic!("{p}: {e}"))
            .into_iter()
            .map(|(n, v)| {
                format!(
                    "{n}={}",
                    v.iter().map(|b| format!("{b:02x}")).collect::<String>()
                )
            })
            .collect();
        xs.sort();
        let nlink = fs.link_count(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
        let size = if t == "d" {
            "-".to_string()
        } else {
            e.size.to_string()
        };
        let line = [
            p.clone(),
            t.to_string(),
            format!("0o{:o}", mode & 0o7777),
            uid.to_string(),
            gid.to_string(),
            nlink.to_string(),
            size,
            what,
            xs.join(","),
        ]
        .join("\t");
        if t == "d" {
            for c in fs.list(&p).unwrap_or_else(|e| panic!("{p}: {e}")) {
                let base = if p == "/" { String::new() } else { p.clone() };
                todo.push(format!("{base}/{}", c.name));
            }
        }
        out.insert(p, line);
    }
    out
}

/// Reads a manifest file (directory sizes are not compared).
pub fn read_manifest(path: &Path) -> Option<std::collections::BTreeMap<String, String>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut out = std::collections::BTreeMap::new();
    for l in text.lines() {
        let mut f: Vec<String> = l.split('\t').map(str::to_string).collect();
        while f.len() < 9 {
            f.push(String::new());
        }
        if f[1] == "d" {
            f[6] = "-".into();
        }
        // Python prints 0o0 as "0o0"; keep as is.
        out.insert(f[0].clone(), f.join("\t"));
    }
    Some(out)
}

/// Compares two manifests and panics with the differences.
pub fn same_manifest(
    got: &std::collections::BTreeMap<String, String>,
    want: &std::collections::BTreeMap<String, String>,
    when: &str,
) {
    let mut diffs = Vec::new();
    for (k, v) in want {
        match got.get(k) {
            None => diffs.push(format!("missing {k}")),
            Some(g) if g != v => diffs.push(format!("differs:\n  want {v}\n  got  {g}")),
            _ => {}
        }
    }
    for k in got.keys() {
        if !want.contains_key(k) {
            diffs.push(format!("extra {k}"));
        }
    }
    assert!(
        diffs.is_empty(),
        "{when}: {} differences:\n{}",
        diffs.len(),
        diffs
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
