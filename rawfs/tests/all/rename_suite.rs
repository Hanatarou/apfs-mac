//! `rename_over` (atomic replace) on every engine: one suite, run by each
//! format's test file with its own image maker, opener and checker.

use std::path::{Path, PathBuf};

use rawfscore::disk::DiskSource;
use rawfscore::fs_core::{FileSystem, FsError, Result};
use rawfscore::fs_engine::Engine;

/// A scratch image that is removed when it goes out of scope.
pub struct Img(pub PathBuf);

impl Drop for Img {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A source that is cut after `writes` writes (`usize::MAX`: never), boxed
/// for the engines.
pub fn boxed_cut(path: &Path, writes: usize) -> Box<dyn DiskSource> {
    Box::new(crate::cut::cut_source(path, writes))
}

/// The calls the suite needs, the same for every engine.
pub trait Vol {
    fn put(&mut self, p: &str, d: &[u8]) -> Result<()>;
    fn mkdir(&mut self, p: &str) -> Result<()>;
    fn ren(&mut self, a: &str, b: &str) -> Result<()>;
    fn over(&mut self, a: &str, b: &str) -> Result<()>;
    fn link(&mut self, a: &str, b: &str) -> Result<()>;
    fn sym(&mut self, p: &str, to: &str) -> Result<()>;
    fn chmod(&mut self, p: &str, mode: u16) -> Result<()>;
    fn protect(&mut self, p: &str, imm: bool, app: bool) -> Result<()>;
    fn setx(&mut self, p: &str, name: &str, v: &[u8]) -> Result<()>;
    fn getx(&self, p: &str) -> Vec<(String, Vec<u8>)>;
    fn mode(&self, p: &str) -> Option<u16>;
    fn data(&self, p: &str) -> Option<Vec<u8>>;
    fn kind(&self, p: &str) -> Option<char>;
    fn free(&self) -> u64;
    fn names(&self, p: &str) -> Vec<(String, char)>;
}

macro_rules! vol_common {
    () => {
        fn getx(&self, p: &str) -> Vec<(String, Vec<u8>)> {
            self.attributes(p).unwrap_or_default()
        }
        fn mode(&self, p: &str) -> Option<u16> {
            self.ownership(p).ok().map(|o| o.0 & 0o7777)
        }
        fn data(&self, p: &str) -> Option<Vec<u8>> {
            let e = self.lookup(p).ok()?;
            if e.is_dir || e.is_symlink {
                return None;
            }
            self.read_file_all(p, 1 << 28).ok()
        }
        fn kind(&self, p: &str) -> Option<char> {
            self.lookup(p).ok().map(|e| e.type_char())
        }
        fn free(&self) -> u64 {
            self.info().free_blocks
        }
        fn names(&self, p: &str) -> Vec<(String, char)> {
            self.list(p)
                .unwrap_or_default()
                .into_iter()
                .map(|e| (e.name.clone(), e.type_char()))
                .collect()
        }
    };
}

impl Vol for Box<dyn Engine> {
    fn put(&mut self, p: &str, d: &[u8]) -> Result<()> {
        self.write_from(p, d.len() as u64, &mut &d[..])
    }
    fn mkdir(&mut self, p: &str) -> Result<()> {
        self.make_dir(p)
    }
    fn ren(&mut self, a: &str, b: &str) -> Result<()> {
        self.rename(a, b)
    }
    fn over(&mut self, a: &str, b: &str) -> Result<()> {
        self.rename_over(a, b)
    }
    fn link(&mut self, a: &str, b: &str) -> Result<()> {
        self.hard_link(a, b)
    }
    fn sym(&mut self, p: &str, to: &str) -> Result<()> {
        self.symlink(p, to)
    }
    fn chmod(&mut self, p: &str, m: u16) -> Result<()> {
        self.set_permissions(p, m)
    }
    fn protect(&mut self, p: &str, i: bool, a: bool) -> Result<()> {
        self.set_protection(p, i, a)
    }
    fn setx(&mut self, p: &str, n: &str, v: &[u8]) -> Result<()> {
        self.set_attribute(p, n, Some(v))
    }
    vol_common!();
}

impl Vol for rawfscore::fs_ext4::Ext4Fs {
    fn put(&mut self, p: &str, d: &[u8]) -> Result<()> {
        self.write_file(p, d)
    }
    fn mkdir(&mut self, p: &str) -> Result<()> {
        self.make_dir(p)
    }
    fn ren(&mut self, a: &str, b: &str) -> Result<()> {
        self.rename(a, b)
    }
    fn over(&mut self, a: &str, b: &str) -> Result<()> {
        self.rename_over(a, b)
    }
    fn link(&mut self, a: &str, b: &str) -> Result<()> {
        self.hard_link(a, b)
    }
    fn sym(&mut self, p: &str, to: &str) -> Result<()> {
        self.symlink(p, to)
    }
    fn chmod(&mut self, p: &str, m: u16) -> Result<()> {
        self.set_permissions(p, m)
    }
    fn protect(&mut self, p: &str, i: bool, a: bool) -> Result<()> {
        self.set_protection(p, i, a)
    }
    fn setx(&mut self, p: &str, n: &str, v: &[u8]) -> Result<()> {
        self.set_attribute(p, n, Some(v))
    }
    vol_common!();
}

impl Vol for rawfscore::fs_btrfs::BtrfsFs {
    fn put(&mut self, p: &str, d: &[u8]) -> Result<()> {
        self.write_file(p, d)
    }
    fn mkdir(&mut self, p: &str) -> Result<()> {
        self.make_dir(p)
    }
    fn ren(&mut self, a: &str, b: &str) -> Result<()> {
        self.rename(a, b)
    }
    fn over(&mut self, a: &str, b: &str) -> Result<()> {
        self.rename_over(a, b)
    }
    fn link(&mut self, a: &str, b: &str) -> Result<()> {
        self.hard_link(a, b)
    }
    fn sym(&mut self, p: &str, to: &str) -> Result<()> {
        self.symlink(p, to)
    }
    fn chmod(&mut self, p: &str, m: u16) -> Result<()> {
        self.set_permissions(p, m)
    }
    fn protect(&mut self, p: &str, i: bool, a: bool) -> Result<()> {
        self.set_protection(p, i, a)
    }
    fn setx(&mut self, p: &str, n: &str, v: &[u8]) -> Result<()> {
        self.set_attribute(p, n, Some(v))
    }
    vol_common!();
}

/// What a format's test file supplies.
pub struct Harness<V> {
    pub name: &'static str,
    /// A fresh, empty, writable image; `None` where the tools are missing.
    pub make: fn() -> Option<Img>,
    /// Opens for writing, cutting the power after `writes` writes.
    pub open_rw: fn(&Path, usize) -> Option<V>,
    /// The official checker.
    pub check: fn(&Path, &str),
    /// Whether the format has immutable / append-only marks.
    pub protect: bool,
    /// Extended attribute name that works on the format.
    pub xattr: Option<&'static str>,
    /// Whether an empty folder may replace an empty folder.
    pub dir_over_empty: bool,
    /// Whether the checker needs the volume to be cut-tested at every write
    /// (very slow checkers can set this to a stride).
    pub cut_stride: usize,
    /// Whether the cut test applies (not for ext4 without a journal).
    pub cut: bool,
    /// Whether a no-op leaves the image byte-identical (a copy-on-write
    /// commit may still bump its generation).
    pub noop_exact: bool,
    /// What the kernel's mount would do after a cut (log replay) where the
    /// engine itself does not replay.
    pub recover: Option<fn(&Path)>,
    /// Ordered-write formats (UFS) may show the moved file under both
    /// names after a cut, with the destination already the new file.
    pub both_names: bool,
    /// How to look at a cut image when the engine will not write to it
    /// until the native fsck has run (UFS): a read-only open.
    pub open_ro: Option<fn(&Path) -> V>,
    /// Hands an image to the native judge (name without extension).
    pub export: Option<fn(&Path, &str)>,
    /// Copies an image (sparse where the images are large).
    pub copy: fn(&Path, &Path),
    /// Empties a fixture that is not blank.
    pub prep: Option<fn(&Path)>,
}

/// The plain copy.
pub fn plain_copy(from: &Path, to: &Path) {
    std::fs::copy(from, to).expect("copy");
}

fn pat(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ seed ^ (i / 4096) as u8)
        .collect()
}

fn same_image(a: &Path, b: &Path) -> bool {
    std::fs::read(a).expect("read") == std::fs::read(b).expect("read")
}

fn refusal<T>(r: Result<T>, what: &str, needle: &str) {
    match r {
        Err(FsError::WriteRefused(m)) => {
            assert!(
                m.to_lowercase().contains(&needle.to_lowercase()),
                "{what}: wrong refusal text: {m}"
            );
        }
        Err(e) => panic!("{what}: expected a refusal, got {e}"),
        Ok(_) => panic!("{what}: expected a refusal, it was done"),
    }
}

/// Builds the volume every test of the suite starts from.
fn populate<V: Vol>(h: &Harness<V>, v: &mut V) {
    v.mkdir("/dir").expect("mkdir");
    v.mkdir("/dir/sub").expect("mkdir");
    v.put("/s", &pat(200_000, 1)).expect("put s");
    v.chmod("/s", 0o600).expect("chmod");
    v.put("/d", &pat(100_000, 2)).expect("put d");
    v.chmod("/d", 0o644).expect("chmod");
    if let Some(x) = h.xattr {
        v.setx("/s", x, b"from-source").expect("xattr s");
        v.setx("/d", x, b"from-dest").expect("xattr d");
    }
    v.put("/dir/inner", b"inner").expect("put");
    v.put("/dir/d2", &pat(30_000, 9)).expect("put");
    v.put("/hs", &pat(50_000, 3)).expect("put");
    v.put("/h1", &pat(70_000, 4)).expect("put");
    v.link("/h1", "/h2").expect("link");
    v.put("/ff", b"file").expect("put");
    v.sym("/ln", "/s").expect("sym");
    v.sym("/ln2", "/dir/inner").expect("sym");
    v.mkdir("/empty1").expect("mkdir");
    v.mkdir("/empty2").expect("mkdir");
    v.mkdir("/full").expect("mkdir");
    v.put("/full/x", b"x").expect("put");
    if h.protect {
        v.put("/imm", b"immutable").expect("put");
        v.put("/app", b"append").expect("put");
        v.protect("/imm", true, false).expect("chattr");
        v.protect("/app", false, true).expect("chattr");
    }
}

pub fn run_suite<V: Vol>(h: &Harness<V>) {
    let Some(img) = (h.make)() else {
        eprintln!("{}: skipping, tools or images missing", h.name);
        return;
    };
    if let Some(prep) = h.prep {
        prep(&img.0);
    }
    {
        let Some(mut v) = (h.open_rw)(&img.0, usize::MAX) else {
            panic!("{}: cannot open for writing", h.name);
        };
        populate(h, &mut v);
    }
    (h.check)(&img.0, &format!("{}: populate", h.name));
    let keep = Img(img.0.with_extension("keep"));
    (h.copy)(&img.0, &keep.0);
    let open = |path: &Path| (h.open_rw)(path, usize::MAX).expect("reopen");

    // --- strict rename never replaces
    {
        let mut v = open(&img.0);
        refusal(v.ren("/s", "/d"), "rename onto a file", "already exists");
        refusal(v.ren("/s", "/ln"), "rename onto a link", "already exists");
        refusal(
            v.ren("/s", "/empty1"),
            "rename onto a folder",
            "already exists",
        );
        assert_eq!(v.data("/d"), Some(pat(100_000, 2)));
    }
    assert!(
        same_image(&img.0, &keep.0),
        "strict rename touched the image"
    );

    // --- every refusal leaves the image byte for byte as it was
    {
        let mut v = open(&img.0);
        refusal(v.over("/s", "/dir"), "file over folder", "folder");
        refusal(v.over("/s", "/empty1"), "file over empty folder", "folder");
        refusal(v.over("/dir", "/d"), "folder over file", "file");
        refusal(v.over("/empty1", "/d"), "empty folder over file", "file");
        refusal(
            v.over("/empty1", "/full"),
            "folder over non-empty",
            "not empty",
        );
        refusal(
            v.over("/dir", "/full"),
            "folder over non-empty 2",
            "not empty",
        );
        refusal(v.over("/dir", "/dir/sub"), "folder into itself", "itself");
        refusal(
            v.over("/dir", "/dir/sub/x"),
            "folder into subtree",
            "itself",
        );
        assert!(v.over("/missing", "/d").is_err(), "missing source");
        if h.protect {
            refusal(v.over("/s", "/imm"), "immutable destination", "immutable");
            refusal(v.over("/s", "/app"), "append-only destination", "append");
            refusal(v.over("/imm", "/d"), "immutable source", "immutable");
        }
    }
    assert!(same_image(&img.0, &keep.0), "a refusal touched the image");
    (h.check)(&img.0, &format!("{}: after the refusals", h.name));

    // --- the same file under two names, and onto itself: nothing happens
    {
        let mut v = open(&img.0);
        v.over("/s", "/s").expect("onto itself");
        v.over("/h1", "/h2").expect("two names of one file");
        v.over("/h2", "/h1").expect("two names of one file");
        assert_eq!(v.data("/h1"), Some(pat(70_000, 4)));
        assert_eq!(v.data("/h2"), Some(pat(70_000, 4)));
        assert_eq!(v.data("/s"), Some(pat(200_000, 1)));
    }
    if h.noop_exact {
        assert!(same_image(&img.0, &keep.0), "a no-op touched the image");
    }
    (h.check)(&img.0, &format!("{}: no-ops", h.name));
    (h.copy)(&img.0, &keep.0);

    // --- a missing destination: it is a plain rename
    {
        let mut v = open(&img.0);
        v.over("/ff", "/ff-new").expect("over a free name");
        assert_eq!(v.data("/ff-new"), Some(b"file".to_vec()));
        assert!(v.kind("/ff").is_none());
        v.ren("/ff-new", "/ff").expect("back");
    }
    (h.check)(&img.0, &format!("{}: free name", h.name));

    // --- replace a file: content, mode and xattrs are the source's
    {
        let mut v = open(&img.0);
        let before = v.free();
        v.over("/s", "/d").expect("replace file");
        assert!(v.kind("/s").is_none(), "source still there");
        assert_eq!(v.data("/d"), Some(pat(200_000, 1)));
        assert_eq!(v.mode("/d"), Some(0o600));
        if let Some(x) = h.xattr {
            let a = v.getx("/d");
            assert!(
                a.iter().any(|(n, val)| n == x && val == b"from-source"),
                "xattr follows the source: {a:?}"
            );
            assert!(!a.iter().any(|(_, val)| val == b"from-dest"));
        }
        // The 100 KB of the old destination are free again (the source's
        // name changed, not its blocks); copy-on-write formats may hold
        // them until the next commit, so only check it did not grow.
        assert!(v.free() >= before, "space of the replaced file not freed");
    }
    (h.check)(&img.0, &format!("{}: replace file", h.name));
    {
        let v = open(&img.0);
        assert_eq!(v.data("/d"), Some(pat(200_000, 1)));
        assert!(v.kind("/s").is_none());
        assert_eq!(v.data("/dir/d2"), Some(pat(30_000, 9)), "bystander");
    }

    // --- replace a link by a file, a file by a link, a link by a link
    {
        let mut v = open(&img.0);
        v.over("/ff", "/ln").expect("file over link");
        assert_eq!(v.kind("/ln"), Some('-'));
        assert_eq!(v.data("/ln"), Some(b"file".to_vec()));
        v.sym("/newlink", "/target-x").expect("sym");
        v.over("/newlink", "/dir/d2").expect("link over file");
        assert_eq!(v.kind("/dir/d2"), Some('l'));
        v.sym("/newlink2", "/target-y").expect("sym");
        v.over("/newlink2", "/ln2").expect("link over link");
        assert_eq!(v.kind("/ln2"), Some('l'));
        assert_eq!(v.data("/dir/inner"), Some(b"inner".to_vec()), "bystander");
    }
    (h.check)(&img.0, &format!("{}: replace link", h.name));

    // --- a hard-linked destination only loses one name
    {
        let mut v = open(&img.0);
        v.over("/hs", "/h1").expect("over a hard-linked name");
        assert_eq!(v.data("/h1"), Some(pat(50_000, 3)));
        assert_eq!(v.data("/h2"), Some(pat(70_000, 4)), "other name kept");
        assert!(v.kind("/hs").is_none());
    }
    (h.check)(&img.0, &format!("{}: hard-linked destination", h.name));
    {
        let mut v = open(&img.0);
        // now the last name goes
        v.put("/last", b"last").expect("put");
        v.over("/last", "/h2").expect("last name replaced");
        assert_eq!(v.data("/h2"), Some(b"last".to_vec()));
    }
    (h.check)(&img.0, &format!("{}: last name replaced", h.name));

    // --- across folders, and folders over empty folders
    {
        let mut v = open(&img.0);
        v.put("/dir/sub/moved", &pat(10_000, 5)).expect("put");
        v.put("/dir/target", b"old").expect("put");
        v.over("/dir/sub/moved", "/dir/target")
            .expect("across folders");
        assert_eq!(v.data("/dir/target"), Some(pat(10_000, 5)));
        if h.dir_over_empty {
            v.put("/empty1/in", b"in").expect("put");
            v.over("/empty1", "/empty2")
                .expect("folder over empty folder");
            assert_eq!(v.data("/empty2/in"), Some(b"in".to_vec()));
            assert!(v.kind("/empty1").is_none());
        }
    }
    (h.check)(&img.0, &format!("{}: across folders", h.name));

    if let Ok(dir) = std::env::var("RAWFS_KEEP_DIR") {
        let tag = h.name.replace(' ', "-");
        std::fs::create_dir_all(&dir).expect("keep dir");
        if let Some(export) = h.export {
            export(&img.0, &format!("ren-{}", h.name.replace(' ', "-")));
        }
        std::fs::copy(&img.0, format!("{dir}/{tag}.img")).expect("keep image");
        let v = open(&img.0);
        let mut lines = Vec::new();
        manifest(&v, "", &mut lines);
        lines.sort();
        std::fs::write(format!("{dir}/{tag}.manifest"), lines.join("\n") + "\n").expect("manifest");
    }

    // --- cut at every write
    let base = Img(img.0.with_extension("base"));
    {
        let mut v = open(&img.0);
        v.put("/c-src", &pat(150_000, 7)).expect("put");
        v.put("/c-dst", &pat(90_000, 8)).expect("put");
        v.put("/c-hs", &pat(20_000, 6)).expect("put");
        v.put("/c-h1", &pat(40_000, 5)).expect("put");
        v.link("/c-h1", "/c-h2").expect("link");
        v.sym("/c-ln", "/somewhere").expect("sym");
        v.put("/c-lsrc", b"for-the-link").expect("put");
        v.mkdir("/c-dir").expect("mkdir");
        v.put("/c-dir/t", &pat(60_000, 4)).expect("put");
        v.put("/c-last", &pat(33_000, 3)).expect("put");
    }
    (h.copy)(&img.0, &base.0);
    let cases: Vec<(&str, &str, &str, Vec<u8>, Vec<u8>)> = vec![
        ("/c-src", "/c-dst", "file", pat(150_000, 7), pat(90_000, 8)),
        ("/c-lsrc", "/c-ln", "link", b"for-the-link".to_vec(), vec![]),
        (
            "/c-hs",
            "/c-h1",
            "hard-linked",
            pat(20_000, 6),
            pat(40_000, 5),
        ),
        (
            "/c-last",
            "/c-dir/t",
            "across",
            pat(33_000, 3),
            pat(60_000, 4),
        ),
    ];
    let work_copy = Img(img.0.with_extension("cut"));
    for (src, dst, what, new, old) in cases.iter().filter(|_| h.cut) {
        let mut cut = 0usize;
        loop {
            (h.copy)(&base.0, &work_copy.0);
            let done = match (h.open_rw)(&work_copy.0, cut) {
                Some(mut v) => v.over(src, dst).is_ok(),
                None => false,
            };
            let when = format!("{}: replace {what}, cut after {cut} writes", h.name);
            if let Some(recover) = h.recover {
                recover(&work_copy.0);
            }
            let v = match h.open_ro {
                Some(ro) => ro(&work_copy.0),
                None => open(&work_copy.0),
            };
            let at_dst = v.data(dst);
            let src_there = v.kind(src).is_some();
            let dst_kind = v.kind(dst);
            if src_there {
                // old state (or, where allowed, both names of the new file)
                assert!(dst_kind.is_some(), "{when}: destination vanished");
                assert_eq!(
                    v.data(src).as_deref(),
                    Some(&new[..]),
                    "{when}: source changed"
                );
                let both = h.both_names && at_dst.as_deref() == Some(&new[..]);
                if *what != "link" && !both {
                    assert_eq!(at_dst.as_deref(), Some(&old[..]), "{when}: old state wrong");
                }
            } else {
                assert!(dst_kind.is_some(), "{when}: neither name left");
                assert_eq!(at_dst.as_deref(), Some(&new[..]), "{when}: new state wrong");
            }
            if *what == "hard-linked" {
                assert_eq!(v.data("/c-h2"), Some(pat(40_000, 5)), "{when}: other name");
            }
            drop(v);
            (h.check)(&work_copy.0, &format!("{when}, after reopening"));
            if let Some(export) = h.export {
                let tag = h.name.replace(' ', "-");
                export(&work_copy.0, &format!("cut-ren-{tag}-{what}-{cut:03}"));
            }
            if done {
                eprintln!("{}: replace {what}: {cut} cut points checked", h.name);
                break;
            }
            cut += 1 + (h.cut_stride - 1) * usize::from(cut > 0);
            assert!(cut < 100_000, "never finishes");
        }
    }
}

/// "path TAB type TAB sha256" for the whole tree: what the kernel judge
/// must see.
pub fn manifest<V: Vol>(v: &V, at: &str, out: &mut Vec<String>) {
    use sha2::{Digest, Sha256};
    for (name, kind) in v.names(if at.is_empty() { "/" } else { at }) {
        if name == "." || name == ".." || name == "lost+found" {
            continue;
        }
        let path = format!("{at}/{name}");
        match kind {
            'd' => {
                out.push(format!("{path}\td\t-"));
                manifest(v, &path, out);
            }
            'l' => out.push(format!("{path}\tl\t-")),
            _ => {
                let data = v.data(&path).unwrap_or_default();
                let sha: String = Sha256::digest(&data)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                out.push(format!("{path}\tf\t{sha}"));
            }
        }
    }
}
