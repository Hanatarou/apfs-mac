//! btrfs images built on the spot, with the Linux kernel and `btrfs check`
//! as judges.
//!
//! Skipped without btrfs-progs or without the right to mount (root).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

/// Loop devices are shared: one mount at a time.
pub static MOUNT: Mutex<()> = Mutex::new(());

fn run(tool: &str, args: &[&str]) -> (bool, String) {
    match Command::new(tool).args(args).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => (false, e.to_string()),
    }
}

pub struct Image(PathBuf);

impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = run("umount", &[self.0.to_str().unwrap()]);
        let _ = std::fs::remove_dir(&self.0);
    }
}

impl Image {
    pub fn new(name: &str, mib: u64, mkfs: &[&str]) -> Option<Image> {
        let p = std::env::temp_dir().join(format!("rawfs-b-{name}-{}.img", std::process::id()));
        let f = std::fs::File::create(&p).expect("create");
        f.set_len(mib << 20).expect("size");
        let img = Image(p);
        let mut args = vec!["-q", "-f"];
        args.extend_from_slice(mkfs);
        args.push(img.0.to_str().unwrap());
        let (ok, text) = run("mkfs.btrfs", &args);
        if !ok {
            eprintln!("skipping: mkfs.btrfs unavailable: {text}");
            return None;
        }
        // Mounting is the only way to fill the image the way Linux does.
        if img.mounted("", |_| {}).is_none() {
            eprintln!("skipping: this user cannot mount");
            return None;
        }
        Some(img)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Mounts the image, runs `work` on the mount point and unmounts.
    pub fn mounted<R>(&self, options: &str, work: impl FnOnce(&Path) -> R) -> Option<R> {
        let _one = MOUNT.lock().unwrap_or_else(|e| e.into_inner());
        let dir = self.0.with_extension("mnt");
        std::fs::create_dir_all(&dir).ok()?;
        let mut args = vec!["-o".to_string(), format!("loop{options}")];
        args.push(self.0.display().to_string());
        args.push(dir.display().to_string());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if !run("mount", &args).0 {
            let _ = std::fs::remove_dir(&dir);
            return None;
        }
        // Unmounted on the way out, also when `work` panics.
        let mounted = Mounted(dir);
        Some(work(&mounted.0))
    }

    fn source(&self) -> Box<FileSource> {
        Box::new(FileSource::open_rw(self.path().to_str().unwrap()).expect("open rw"))
    }

    pub fn open_rw(&self) -> rawfscore::fs_core::Result<BtrfsFs> {
        BtrfsFs::open_with_opts(self.source(), 0, &OpenOptions { writable: true })
    }

    pub fn open_ro(&self) -> BtrfsFs {
        BtrfsFs::open(self.source(), 0).expect("open read-only")
    }

    pub fn assert_clean(&self, when: &str) {
        let (ok, text) = run(
            "btrfs",
            &["check", "--check-data-csum", self.path().to_str().unwrap()],
        );
        assert!(ok, "btrfs check after {when}:\n{text}");
    }
}

pub use crate::data::stride as pattern;

fn exercise(name: &str, mib: u64, mkfs: &[&str]) {
    let Some(img) = Image::new(name, mib, mkfs) else {
        return;
    };
    let big = pattern(3 << 20, 1);
    {
        let mut fs = img.open_rw().expect("open rw");
        fs.make_dir("/d").expect("mkdir");
        fs.write_file("/d/small", b"abc").expect("small");
        fs.write_file("/d/empty", b"").expect("empty");
        // around the inline limit and the sector size
        for len in [2047, 4095, 4096, 4097, 7679, 7680] {
            fs.write_file(&format!("/d/len-{len}"), &pattern(len, 8))
                .expect("boundary");
        }
        fs.write_file("/d/big", &big).expect("big");
        for i in 0..40 {
            fs.write_file(&format!("/d/file-{i:03}"), b"x")
                .expect("many");
        }
        fs.write_file("/d/small", &pattern(100_000, 2))
            .expect("grow");
        fs.write_file("/d/gone", &big).expect("gone");
        fs.delete("/d/gone", false).expect("delete");
    }
    img.assert_clean(name);
    img.mounted("", |m| {
        assert_eq!(std::fs::read(m.join("d/big")).expect("big"), big);
        assert_eq!(
            std::fs::read(m.join("d/small")).expect("small"),
            pattern(100_000, 2)
        );
        let (ok, text) = run(
            "btrfs",
            &["scrub", "start", "-B", "-r", m.to_str().unwrap()],
        );
        assert!(ok && text.contains("no errors found"), "scrub: {text}");
        std::fs::write(m.join("from-linux"), b"still writable").expect("linux write");
    })
    .expect("mount after writes");
    img.open_rw()
        .expect("reopen")
        .delete("/d", true)
        .expect("recursive");
    img.assert_clean("recursive delete");
}

#[test]
fn btrfs_default_features() {
    exercise("default", 300, &[]);
}

#[test]
fn btrfs_large_enough_for_a_second_superblock() {
    exercise("mirror", 1024, &[]);
    let Some(img) = Image::new("mirror2", 1024, &[]) else {
        return;
    };
    img.open_rw().expect("open").make_dir("/d").expect("mkdir");
    let bytes = std::fs::read(img.path()).expect("image");
    let generation =
        |at: usize| u64::from_le_bytes(bytes[at + 0x48..at + 0x50].try_into().unwrap());
    assert_eq!(generation(0x1_0000), generation(0x400_0000));
}

#[test]
fn other_checksum_types_are_written() {
    for kind in ["xxhash", "sha256", "blake2"] {
        exercise(kind, 300, &["--csum", kind]);
    }
}

#[test]
fn block_group_tree_is_written() {
    exercise("bgt", 300, &["-O", "block-group-tree"]);
    let Some(img) = Image::new("bgt-grow", 2048, &["-O", "block-group-tree"]) else {
        return;
    };
    let big = pattern(600 << 20, 9);
    img.open_rw()
        .expect("open rw")
        .write_file("/big", &big)
        .expect("new chunks");
    img.assert_clean("chunks on a block group tree");
    img.mounted("", |m| {
        assert_eq!(std::fs::read(m.join("big")).expect("big"), big);
    });
}

#[test]
fn quota_is_left_to_be_rescanned() {
    let Some(img) = Image::new("quota", 300, &[]) else {
        return;
    };
    img.mounted("", |m| {
        assert!(run("btrfs", &["quota", "enable", m.to_str().unwrap()]).0);
        std::fs::write(m.join("before"), pattern(100_000, 1)).unwrap();
    });
    {
        let mut fs = img.open_rw().expect("open rw");
        fs.write_file("/after", &pattern(1 << 20, 2))
            .expect("write");
        fs.delete("/before", false).expect("delete");
    }
    img.assert_clean("writing with quota");
    img.mounted("", |m| {
        let (ok, text) = run("btrfs", &["quota", "rescan", "-w", m.to_str().unwrap()]);
        assert!(ok, "{text}");
    });
    img.assert_clean("rescan");
}

/// What a tree looks like from Linux: every path and its content.
fn snapshot_of(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            let name = path.strip_prefix(base).expect("inside").to_path_buf();
            if path.is_dir() {
                out.insert(name, Vec::new());
                walk(base, &path, out);
            } else {
                out.insert(name, std::fs::read(&path).expect("read"));
            }
        }
    }
    let mut out = Default::default();
    walk(dir, dir, &mut out);
    out
}

/// Snapshots share blocks with their source: changing either side must leave
/// the other as it was, and Linux must be able to drop them afterwards.
#[test]
fn writing_with_snapshots() {
    for (name, files) in [("snap-leaf", 5), ("snap-deep", 900)] {
        let Some(img) = Image::new(name, 500, &["-n", "4096"]) else {
            return;
        };
        let (live, kept) = img
            .mounted("", |m| {
                let btrfs = |a: &[&str]| assert!(run("btrfs", a).0, "{a:?}");
                std::fs::create_dir(m.join("d")).unwrap();
                for i in 0..files {
                    let len = if i % 40 == 0 { 70_000 } else { 100 + i % 3000 };
                    std::fs::write(m.join(format!("d/f{i:05}")), pattern(len, 3)).unwrap();
                }
                btrfs(&["subvolume", "create", m.join("sub").to_str().unwrap()]);
                std::fs::write(m.join("sub/inner"), pattern(200_000, 4)).unwrap();
                btrfs(&[
                    "subvolume",
                    "snapshot",
                    m.to_str().unwrap(),
                    m.join("whole").to_str().unwrap(),
                ]);
                btrfs(&[
                    "subvolume",
                    "snapshot",
                    m.join("sub").to_str().unwrap(),
                    m.join("sub-rw").to_str().unwrap(),
                ]);
                btrfs(&[
                    "subvolume",
                    "snapshot",
                    "-r",
                    m.join("sub").to_str().unwrap(),
                    m.join("sub-ro").to_str().unwrap(),
                ]);
                (snapshot_of(&m.join("d")), snapshot_of(&m.join("whole/d")))
            })
            .expect("mount");
        assert_eq!(live, kept);
        let new = pattern(150_000, 7);
        let mut expect_live = live.clone();
        {
            let mut fs = img.open_rw().expect("open rw");
            // the top level, which a snapshot shares
            fs.write_file("/d/new", &new).expect("new file");
            expect_live.insert("new".into(), new.clone());
            for i in (0..files).step_by(3) {
                fs.delete(&format!("/d/f{i:05}"), false).expect("delete");
                expect_live.remove(Path::new(&format!("f{i:05}")));
            }
            fs.write_file("/d/f00001", b"replaced").expect("replace");
            expect_live.insert("f00001".into(), b"replaced".to_vec());
            // inside subvolumes and snapshots
            fs.write_file("/sub/added", &new).expect("subvolume");
            fs.delete("/sub-rw/inner", false).expect("snapshot");
            let refused = fs.write_file("/sub-ro/x", b"no").expect_err("read-only");
            assert!(refused.to_string().contains("read-only"), "{refused}");
        }
        img.assert_clean(name);
        img.mounted("", |m| {
            assert_eq!(snapshot_of(&m.join("d")), expect_live);
            assert_eq!(snapshot_of(&m.join("whole/d")), kept);
            assert_eq!(std::fs::read(m.join("sub/added")).unwrap(), new);
            assert_eq!(
                std::fs::read(m.join("sub/inner")).unwrap(),
                pattern(200_000, 4)
            );
            assert!(!m.join("sub-rw/inner").exists());
            assert_eq!(
                std::fs::read(m.join("sub-ro/inner")).unwrap(),
                pattern(200_000, 4)
            );
        })
        .expect("mount after writes");
        // writing into the older snapshot as well
        {
            let mut fs = img.open_rw().expect("reopen");
            fs.write_file("/whole/d/f00002", b"changed in the snapshot")
                .expect("older snapshot");
            fs.delete("/whole/d/f00000", false).expect("delete there");
        }
        img.assert_clean("older snapshot");
        // A subvolume whose blocks two snapshots still share goes away; the
        // snapshots keep what they hold.
        {
            let mut fs = img.open_rw().expect("reopen");
            assert!(fs.delete("/sub", false).is_err(), "needs recursive");
            fs.delete("/sub", true).expect("delete a shared subvolume");
            assert!(fs.lookup("/sub").is_err());
        }
        img.assert_clean("shared subvolume deleted by the engine");
        img.mounted("", |m| {
            assert!(!m.join("sub").exists());
            assert_eq!(
                std::fs::read(m.join("sub-ro/inner")).unwrap(),
                pattern(200_000, 4)
            );
            assert!(!m.join("sub-rw/inner").exists());
            assert_eq!(snapshot_of(&m.join("d")), expect_live);
        })
        .expect("mount after deleting a subvolume");
        img.mounted("", |m| {
            assert_eq!(snapshot_of(&m.join("d")), expect_live);
            for sub in ["whole", "sub-rw", "sub-ro"] {
                let (ok, text) = run(
                    "btrfs",
                    &["subvolume", "delete", "-c", m.join(sub).to_str().unwrap()],
                );
                assert!(ok, "{text}");
            }
            let (ok, text) = run("btrfs", &["subvolume", "sync", m.to_str().unwrap()]);
            assert!(ok, "{text}");
            assert_eq!(snapshot_of(&m.join("d")), expect_live);
        })
        .expect("mount");
        img.assert_clean("snapshots dropped by Linux");
        // and the volume keeps working after Linux has been there
        img.open_rw()
            .expect("reopen")
            .delete("/d", true)
            .expect("delete all");
        img.assert_clean("deleted after the snapshots");
    }
}

#[test]
fn subvolumes_are_listed_and_read() {
    let Some(img) = Image::new("subvol", 300, &[]) else {
        return;
    };
    img.mounted("", |m| {
        let sub = |a: &[&str]| assert!(run("btrfs", a).0, "{a:?}");
        let home = m.join("home");
        sub(&["subvolume", "create", home.to_str().unwrap()]);
        std::fs::write(home.join("note"), b"inside the subvolume").unwrap();
        sub(&["subvolume", "create", home.join("nested").to_str().unwrap()]);
        std::fs::write(home.join("nested/deep"), b"deep").unwrap();
        std::fs::write(m.join("top"), b"top level").unwrap();
        sub(&[
            "subvolume",
            "snapshot",
            home.to_str().unwrap(),
            m.join("snap").to_str().unwrap(),
        ]);
        std::fs::write(home.join("note"), b"changed afterwards").unwrap();
    });
    let fs = img.open_ro();
    let read = |p: &str| fs.read_file_all(p, 1 << 20).expect(p);
    let names =
        |p: &str| -> Vec<String> { fs.list(p).expect(p).into_iter().map(|e| e.name).collect() };
    assert_eq!(names("/"), ["home", "snap", "top"]);
    assert_eq!(names("/home"), ["nested", "note"]);
    assert_eq!(read("/home/note"), b"changed afterwards");
    assert_eq!(read("/home/nested/deep"), b"deep");
    assert_eq!(read("/snap/note"), b"inside the subvolume");
    // Linux shows a nested subvolume inside a snapshot as an empty folder.
    assert!(names("/snap/nested").is_empty());
    drop(fs);
    img.open_rw()
        .expect("writing next to subvolumes")
        .write_file("/home/nested/deep", b"deeper")
        .expect("nested");
    img.assert_clean("nested subvolume written");
}

#[test]
fn immutable_and_nodatacow_files() {
    let Some(img) = Image::new("flags", 300, &[]) else {
        return;
    };
    img.mounted("", |m| {
        std::fs::write(m.join("locked"), b"keep").unwrap();
        assert!(run("chattr", &["+i", m.join("locked").to_str().unwrap()]).0);
        std::fs::create_dir(m.join("nocow")).unwrap();
        assert!(run("chattr", &["+C", m.join("nocow").to_str().unwrap()]).0);
        std::fs::write(m.join("nocow/disk"), pattern(200_000, 3)).unwrap();
    });
    {
        let mut fs = img.open_rw().expect("open rw");
        assert!(fs.write_file("/locked", b"new").is_err());
        assert!(fs.delete("/locked", false).is_err());
        fs.write_file("/nocow/disk", &pattern(300_000, 4))
            .expect("overwrite a nodatacow file");
    }
    img.assert_clean("flags");
}

#[test]
fn compressed_files_can_be_replaced_and_deleted() {
    let Some(img) = Image::new("zstd", 300, &[]) else {
        return;
    };
    img.mounted(",compress-force=zstd", |m| {
        std::fs::write(m.join("a"), vec![7u8; 1 << 20]).unwrap();
        std::fs::write(m.join("b"), vec![9u8; 1 << 20]).unwrap();
    });
    {
        let mut fs = img.open_rw().expect("open rw");
        fs.write_file("/a", b"plain").expect("overwrite");
        fs.delete("/b", false).expect("delete");
    }
    img.assert_clean("compressed extents released");
}

#[test]
fn reflinked_and_hard_linked_files() {
    let Some(img) = Image::new("links", 300, &[]) else {
        return;
    };
    let data = pattern(500_000, 5);
    img.mounted("", |m| {
        std::fs::write(m.join("a"), &data).unwrap();
        assert!(
            run(
                "cp",
                &[
                    "--reflink=always",
                    m.join("a").to_str().unwrap(),
                    m.join("b").to_str().unwrap()
                ]
            )
            .0
        );
        std::fs::write(m.join("h1"), &data).unwrap();
        std::fs::hard_link(m.join("h1"), m.join("h2")).unwrap();
    });
    {
        let mut fs = img.open_rw().expect("open rw");
        fs.delete("/a", false).expect("delete the original");
        assert_eq!(fs.read_file_all("/b", 1 << 20).expect("copy"), data);
        fs.delete("/h1", false).expect("delete one name");
        assert_eq!(fs.read_file_all("/h2", 1 << 20).expect("other"), data);
    }
    img.assert_clean("shared extents and links");
}

#[test]
fn btrfs_other_layouts() {
    exercise("n4k", 300, &["-n", "4096"]);
    exercise("single", 300, &["-m", "single"]);
    exercise("mixed", 200, &["--mixed"]);
    exercise("holes", 300, &["-O", "^no-holes"]);
}

/// Enough files for trees of several levels, in many transactions.
#[test]
fn many_small_transactions() {
    let Some(img) = Image::new("many", 400, &["-n", "4096"]) else {
        return;
    };
    {
        let mut fs = img.open_rw().expect("open rw");
        fs.make_dir("/d").expect("mkdir");
        for i in 0..600 {
            fs.write_file(&format!("/d/name-{i:05}"), &pattern(100 + i * 7 % 9000, 1))
                .expect("write");
        }
        for i in (0..600).step_by(2) {
            fs.delete(&format!("/d/name-{i:05}"), false)
                .expect("delete");
        }
    }
    img.assert_clean("many transactions");
    img.mounted("", |m| {
        assert_eq!(std::fs::read_dir(m.join("d")).unwrap().count(), 300);
        assert_eq!(
            std::fs::read(m.join("d/name-00599")).unwrap(),
            pattern(100 + 599 * 7, 1)
        );
    })
    .expect("mount");
}
