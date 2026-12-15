//! Shared helpers of the F2FS tests: images made by mkfs.f2fs (and filled by
//! sload.f2fs), fsck.f2fs as the judge, and tree comparison.
//!
//! Every test skips (with a message) when the f2fs-tools are missing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_engine::Engine;

pub fn run(tool: &str, args: &[&str]) -> (bool, String) {
    match Command::new(tool).args(args).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// A temporary image file, removed on drop.
pub struct Image(pub PathBuf);

impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Image {
    /// A fresh volume of `mib` MiB made by mkfs.f2fs with `args`.
    pub fn new(name: &str, mib: u64, args: &[&str]) -> Option<Image> {
        let p = std::env::temp_dir().join(format!("rawfs-f2fs-{name}-{}.img", std::process::id()));
        let f = std::fs::File::create(&p).expect("create");
        f.set_len(mib << 20).expect("size");
        drop(f);
        let img = Image(p);
        let mut all = vec!["-q", "-f"];
        all.extend_from_slice(args);
        all.push(img.path_str());
        let (ok, text) = run("mkfs.f2fs", &all);
        if !ok {
            eprintln!("skipping: mkfs.f2fs unavailable: {text}");
            return None;
        }
        Some(img)
    }

    /// A copy of a fixture file, when it exists.
    pub fn fixture(name: &str) -> Option<Image> {
        let src = fixtures().join(name);
        if !src.exists() {
            eprintln!(
                "skipping: fixture fixtures/{name} missing (run tools/make_test_images_f2fs.sh)"
            );
            crate::strict::missing(name);
            return None;
        }
        let p = std::env::temp_dir().join(format!(
            "rawfs-f2fs-fx-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::copy(&src, &p).expect("copy fixture");
        Some(Image(p))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn path_str(&self) -> &str {
        self.0.to_str().unwrap()
    }

    /// Fills the volume from a host folder with sload.f2fs.
    pub fn sload(&self, dir: &Path, extra: &[&str]) -> bool {
        let mut args = vec!["-f", dir.to_str().unwrap()];
        args.extend_from_slice(extra);
        args.push(self.path_str());
        let (ok, text) = run("sload.f2fs", &args);
        if ok {
            return true;
        }
        eprintln!("sload.f2fs failed: {text}");
        false
    }

    pub fn open_rw(&self) -> Box<dyn Engine> {
        let src = FileSource::open_rw(self.path_str()).expect("open rw");
        rawfscore::fs_f2fs::open(Box::new(src), 0, true).expect("open f2fs")
    }

    pub fn open_ro(&self) -> Box<dyn Engine> {
        let src = FileSource::open(self.path_str()).expect("open");
        rawfscore::fs_f2fs::open(Box::new(src), 0, false).expect("open f2fs")
    }

    /// fsck.f2fs over the whole volume, without changing it.
    pub fn fsck(&self) -> Result<(), String> {
        fsck_path(self.path())
    }

    pub fn assert_clean(&self, when: &str) {
        if let Err(e) = self.fsck() {
            panic!("fsck.f2fs after {when}:\n{e}");
        }
    }
}

/// Judges a volume with `fsck.f2fs -f --dry-run`: the exit code and the
/// output (any failed check, assertion or fix is a failure).
pub fn fsck_path(path: &Path) -> Result<(), String> {
    let ver = run("fsck.f2fs", &["-V"]).1;
    // "q2": the judge also reads the quota messages
    crate::verdict::cached("f2fs", &format!("{ver} q2"), path, &|| fsck_run(path))
}

pub fn fsck_run(path: &Path) -> Result<(), String> {
    let (ok, text) = run("fsck.f2fs", &["-f", "--dry-run", path.to_str().unwrap()]);
    // An unfinished checkpoint pack (power cut before its last block) is
    // reported as "Invalid CP CRC offset" and skipped, as it should be.
    let bad = text
        .lines()
        .filter(|l| !l.contains("Invalid CP CRC offset"))
        .any(|l| {
            l.contains("Fixing Quota")
                || l.contains("[ERROR]")
                || l.contains("[Fail]")
                || l.contains("[ASSERT]")
                || l.contains("[FIX]")
                || l.contains("Error")
                || l.contains("Invalid")
                || l.contains("Wrong")
                || l.contains("not match")
        });
    if ok && !bad && text.contains("[FSCK] other corrupted bugs") {
        Ok(())
    } else {
        Err(text)
    }
}

pub fn have_tools() -> bool {
    run("fsck.f2fs", &["-V"]).1.contains("fsck.f2fs")
}

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

pub use crate::data::stride as pattern;

/// What a tree holds: path to (kind, content or link target).
pub type Tree = BTreeMap<String, (char, Vec<u8>)>;

/// The tree of a host folder.
pub fn host_tree(root: &Path) -> Tree {
    let mut out = Tree::new();
    fn walk(root: &Path, dir: &Path, out: &mut Tree) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let rel = format!("/{}", p.strip_prefix(root).unwrap().to_str().unwrap());
            let t = e.file_type().unwrap();
            if t.is_symlink() {
                let to = std::fs::read_link(&p).unwrap();
                out.insert(rel, ('l', to.to_str().unwrap().as_bytes().to_vec()));
            } else if t.is_dir() {
                out.insert(rel, ('d', Vec::new()));
                walk(root, &p, out);
            } else {
                out.insert(rel, ('-', std::fs::read(&p).unwrap()));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

/// The tree the engine shows (lost+found left out).
pub fn engine_tree(fs: &dyn Engine) -> Tree {
    let mut out = Tree::new();
    fn walk(fs: &dyn Engine, dir: &str, out: &mut Tree) {
        for e in fs
            .list(if dir.is_empty() { "/" } else { dir })
            .expect("list")
        {
            let p = format!("{dir}/{}", e.name);
            if p == "/lost+found" {
                continue;
            }
            if e.is_symlink {
                out.insert(
                    p.clone(),
                    ('l', fs.read_file_all(&p, 1 << 32).expect("link")),
                );
            } else if e.is_dir {
                out.insert(p.clone(), ('d', Vec::new()));
                walk(fs, &p, out);
            } else {
                let data = fs
                    .read_file_all(&p, 1 << 32)
                    .unwrap_or_else(|e| panic!("{p}: {e}"));
                assert_eq!(data.len() as u64, e.size, "{p}");
                out.insert(p, ('-', data));
            }
        }
    }
    walk(fs, "", &mut out);
    out
}

pub fn assert_same(a: &Tree, b: &Tree, when: &str) {
    let ka: Vec<&String> = a.keys().collect();
    let kb: Vec<&String> = b.keys().collect();
    assert_eq!(ka, kb, "{when}: names differ");
    for (k, v) in a {
        let w = &b[k];
        assert_eq!(v.0, w.0, "{when}: kind of {k}");
        assert!(
            v.1 == w.1,
            "{when}: content of {k} differs ({} vs {} bytes)",
            v.1.len(),
            w.1.len()
        );
    }
}

/// A host folder with every layout: empty, inline-sized and multi-block
/// files, a sparse file, symlinks (short and long), deep folders, a big
/// folder (hashed levels) and names of every length.
pub fn make_host_tree(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(root.join("deep/a/b/c/d/e")).unwrap();
    std::fs::write(root.join("empty"), b"").unwrap();
    std::fs::write(root.join("small.txt"), b"hello f2fs\n").unwrap();
    std::fs::write(root.join("inline-max"), pattern(3000, 1)).unwrap();
    std::fs::write(root.join("block4k"), pattern(4096, 2)).unwrap();
    std::fs::write(root.join("medium"), pattern(300_000, 3)).unwrap();
    // Beyond the inode's slots and the two direct nodes: indirect nodes.
    std::fs::write(root.join("big"), pattern(13 << 20, 4)).unwrap();
    std::fs::write(root.join("deep/a/b/c/d/e/leaf"), b"leaf").unwrap();
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::File::create(root.join("sparse")).unwrap();
        f.write_all(b"start").unwrap();
        f.seek(SeekFrom::Start(9 << 20)).unwrap();
        f.write_all(b"end").unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("small.txt", root.join("link")).unwrap();
    #[cfg(unix)]
    let long = "x/".repeat(600) + "target";
    #[cfg(unix)]
    std::os::unix::fs::symlink(&long, root.join("longlink")).unwrap();
    std::fs::create_dir(root.join("many")).unwrap();
    for i in 0..1500 {
        let name = format!("{}-{i}", "n".repeat(1 + i % 60));
        std::fs::write(root.join("many").join(name), format!("{i}")).unwrap();
    }
    std::fs::write(root.join("many").join("x".repeat(255)), b"longest name").unwrap();
    std::fs::write(root.join("ünïcødé-名前.txt"), b"utf8").unwrap();
}

pub fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("rawfs-f2fs-tree-{name}-{}", std::process::id()))
}

/// The source tree of the kernel fixtures, rebuilt by the fixture script.
pub fn fixture_tree() -> Option<(PathBuf, Tree)> {
    let dir = temp_dir(&format!("fxtree-{:?}", std::thread::current().id()));
    let _ = std::fs::remove_dir_all(&dir);
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/make_test_images_f2fs.sh");
    let (ok, text) = run(
        "bash",
        &[script.to_str().unwrap(), "--tree", dir.to_str().unwrap()],
    );
    if !ok {
        eprintln!("skipping: cannot rebuild the fixture tree: {text}");
        return None;
    }
    let tree = host_tree(&dir);
    Some((dir, tree))
}

/// The inode flags of `ino` as dump.f2fs shows them, with i_compr_blocks.
pub fn dump_inode(img: &Image, ino: u32) -> Option<String> {
    let (ok, text) = run("dump.f2fs", &["-i", &ino.to_string(), img.path_str()]);
    let _ = ok;
    Some(text)
}
