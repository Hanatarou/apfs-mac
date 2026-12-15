//! Tree log: images the Linux kernel left with a log (files and names
//! changed with fsync, volume copied while mounted). The kernel replayed a
//! copy of each; its tree is the manifest next to the image. Opening for
//! writing must replay the log into the trees: the kernel mounts the result
//! and sees that same tree, `btrfs check` is clean, the log is gone.

use std::path::PathBuf;
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

use crate::f2fs_util::fixtures;

const NAMES: [&str; 3] = ["btrfs-log-plain", "btrfs-log-zstd", "btrfs-log-n4k"];

struct Copy(PathBuf);
impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn copy_of(name: &str) -> Option<Copy> {
    let img = fixtures().join(format!("{name}.img"));
    if !img.exists() || !fixtures().join(format!("{name}.manifest")).exists() {
        eprintln!("skipping: fixture {name} missing (tools/make_btrfs_log_linux.sh)");
        crate::strict::missing(name);
        return None;
    }
    let p = std::env::temp_dir().join(format!(
        "rawfs-btl-{}-{name}-{:?}.img",
        std::process::id(),
        std::thread::current().id()
    ));
    let ok = Command::new("cp")
        .args(["--sparse=always"])
        .arg(&img)
        .arg(&p)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok, "copy");
    Some(Copy(p))
}

fn open(p: &PathBuf, writable: bool) -> rawfscore::fs_core::Result<BtrfsFs> {
    let src = if writable {
        FileSource::open_rw(p.to_str().unwrap())?
    } else {
        FileSource::open(p.to_str().unwrap())?
    };
    BtrfsFs::open_with_opts(Box::new(src), 0, &OpenOptions { writable })
}

fn log_root(p: &PathBuf) -> u64 {
    let d = std::fs::read(p).unwrap();
    u64::from_le_bytes(d[0x10000 + 0x60..0x10000 + 0x68].try_into().unwrap())
}

fn have_tools() -> bool {
    let ok = Command::new("btrfs").arg("--version").output().is_ok();
    if !ok {
        crate::strict::missing("btrfs");
    }
    ok
}

/// The tree the kernel shows when it mounts `p`, in tree_manifest.py's format.
fn kernel_tree(p: &PathBuf) -> Option<Vec<String>> {
    let mnt = std::env::temp_dir().join(format!(
        "rawfs-btl-mnt-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&mnt).unwrap();
    let ok = Command::new("mount")
        .args(["-o", "loop,ro"])
        .arg(p)
        .arg(&mnt)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        let _ = std::fs::remove_dir(&mnt);
        eprintln!("skipping: the kernel cannot mount the image here");
        crate::strict::missing("loop mount");
        return None;
    }
    let tool = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/tree_manifest.py");
    let out = Command::new("python3").arg(&tool).arg(&mnt).output().expect("python3");
    let _ = Command::new("umount").arg(&mnt).status();
    let _ = std::fs::remove_dir(&mnt);
    let mut v: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(String::from).collect();
    v.sort();
    Some(v)
}

fn wanted(name: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string(fixtures().join(format!("{name}.manifest")))
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    v.sort();
    v
}

fn check(p: &PathBuf, what: &str) {
    let o = Command::new("btrfs")
        .args(["check", "--check-data-csum"])
        .arg(p)
        .output()
        .expect("btrfs check");
    assert!(
        o.status.success(),
        "{what}: btrfs check:\n{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn the_log_is_replayed_into_what_the_kernel_shows() {
    if !have_tools() {
        return;
    }
    for n in NAMES {
        let Some(img) = copy_of(n) else { continue };
        assert_ne!(log_root(&img.0), 0, "{n}: the fixture has a log");
        let fs = open(&img.0, true).unwrap_or_else(|e| panic!("{n}: {e}"));
        assert!(fs.writable());
        // names and contents, through the engine itself
        let a = fs.attributes("/a").unwrap();
        assert!(a.iter().any(|(k, v)| k == "user.keep" && v == b"1"), "{n}: {a:?}");
        assert!(!a.iter().any(|(k, _)| k == "user.drop"), "{n}: {a:?}");
        let b = fs.attributes("/b").unwrap();
        assert!(b.iter().any(|(k, v)| k == "user.new" && v == b"hello"), "{n}: {b:?}");
        drop(fs);
        assert_eq!(log_root(&img.0), 0, "{n}: the log is gone");
        check(&img.0, n);
        let Some(seen) = kernel_tree(&img.0) else { return };
        assert_eq!(seen, wanted(n), "{n}: what the kernel sees after this program replayed");
    }
}

#[test]
fn reading_leaves_the_log_alone() {
    for n in NAMES {
        let Some(img) = copy_of(n) else { continue };
        let before = std::fs::read(&img.0).unwrap();
        let fs = open(&img.0, false).expect("open");
        assert!(fs.list("/").unwrap().iter().any(|e| e.name == "a"));
        drop(fs);
        assert_eq!(before, std::fs::read(&img.0).unwrap(), "{n}");
    }
}

use crate::cut::counted_cut_source;

/// Power fails while the log is being replayed: the volume is either still
/// the one with the log or the replayed one, and a second open ends up with
/// the kernel's tree.
#[test]
fn a_cut_during_the_replay_loses_nothing() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    if !have_tools() {
        return;
    }
    let n = NAMES[0];
    let Some(probe) = copy_of(n) else { return };
    let count = Arc::new(AtomicUsize::new(0));
    let src = counted_cut_source(&probe.0, usize::MAX, &count);
    drop(BtrfsFs::open_with_opts(Box::new(src), 0, &OpenOptions { writable: true }).unwrap());
    let total = count.load(SeqCst);
    assert!(total > 10, "{total} writes");
    let steps = 12;
    for i in 0..steps {
        let at = i * total / steps;
        let Some(img) = copy_of(n) else { return };
        let src = counted_cut_source(&img.0, at, &Arc::new(AtomicUsize::new(0)));
        let _ = BtrfsFs::open_with_opts(Box::new(src), 0, &OpenOptions { writable: true });
        let fs = open(&img.0, true).unwrap_or_else(|e| panic!("cut at {at}: {e}"));
        drop(fs);
        assert_eq!(log_root(&img.0), 0, "cut at {at}");
        check(&img.0, &format!("cut at {at}"));
        let Some(seen) = kernel_tree(&img.0) else { return };
        assert_eq!(seen, wanted(n), "cut at {at}");
    }
}
