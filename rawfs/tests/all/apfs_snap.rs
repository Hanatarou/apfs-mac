//! APFS volumes with snapshots (made by the linux-apfs-rw kernel module,
//! `tools/make_test_images_apfs_snap.sh`): reading every snapshot, and
//! writing the live volume without disturbing them.

use std::path::Path;

use crate::apfs_common::{fixture, fsck, open_ro};
use crate::apfs_judge::{compare, engine_manifest_at, parse_manifest};

fn fixtures() -> Option<std::path::PathBuf> {
    fixture("apfs-snap.img")
}

/// Every state (live, s1, s2) as the kernel saw it.
fn check_states(img: &Path, live: &str, when: &str) {
    let fs = open_ro(img);
    for (root, tsv) in [
        ("", live),
        ("/.snapshots/s1", "apfs-snap.s1.tsv"),
        ("/.snapshots/s2", "apfs-snap.s2.tsv"),
    ] {
        let want = parse_manifest(&fixture(tsv).expect("manifest"));
        compare(
            &want,
            &engine_manifest_at(&fs, root),
            &format!("{when}: {root:?}"),
        );
    }
}

#[test]
fn apfs_reads_kernel_snapshots() {
    let Some(img) = fixtures() else { return };
    check_states(&img, "apfs-snap.live.tsv", "as made");
    fsck(&img, "kernel snapshot fixture");
}

// ---------------------------------------------------------------- writes

use rawfscore::fs_apfs::ApfsFs;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::open_rw;
use crate::apfs_roundtrip::pattern;

/// A scratch copy of the snapshot fixture.
struct Copy(std::path::PathBuf);
impl Copy {
    fn new(tag: &str) -> Option<Copy> {
        let img = fixtures()?;
        let dir = std::env::temp_dir().join("rawfs-apfs-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("snap-{tag}-{}.img", std::process::id()));
        std::fs::copy(img, &p).unwrap();
        Some(Copy(p))
    }
}
impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn put(fs: &mut ApfsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
        .unwrap_or_else(|e| panic!("{path}: {e}"));
}

/// The snapshots must hold exactly what the kernel saw; apfsck judges the rest.
fn snapshots_intact(img: &Path, when: &str, full: bool) {
    fsck(img, when);
    if !full {
        return;
    }
    let fs = open_ro(img);
    for (root, tsv) in [
        ("/.snapshots/s1", "apfs-snap.s1.tsv"),
        ("/.snapshots/s2", "apfs-snap.s2.tsv"),
        ("/.snapshots/s3", "apfs-snap.s3.tsv"),
    ] {
        let want = parse_manifest(&fixture(tsv).expect("manifest"));
        compare(
            &want,
            &engine_manifest_at(&fs, root),
            &format!("{when}: {root}"),
        );
    }
}

#[test]
fn apfs_writes_live_volume_beside_snapshots() {
    let Some(c) = Copy::new("ops") else { return };
    let img = c.0.as_path();
    {
        let fs = open_rw(img);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
    }
    let steps: Vec<(&str, Box<dyn Fn(&mut ApfsFs)>)> = vec![
        (
            "overwrite bigger",
            Box::new(|fs| put(fs, "/d/f5000", &pattern(90_000, 1))),
        ),
        (
            "overwrite smaller",
            Box::new(|fs| put(fs, "/d/f4096", b"tiny")),
        ),
        (
            "delete big file",
            Box::new(|fs| fs.delete("/n/moved", false).unwrap()),
        ),
        (
            "delete in-place modified file",
            Box::new(|fs| fs.delete("/keep/k2", false).unwrap()),
        ),
        (
            "new file",
            Box::new(|fs| put(fs, "/fresh", &pattern(700_000, 2))),
        ),
        ("new folder", Box::new(|fs| fs.make_dir("/d/nd").unwrap())),
        (
            "rename folder",
            Box::new(|fs| fs.rename("/d/sub", "/d/sub2").unwrap()),
        ),
        (
            "hard link",
            Box::new(|fs| fs.hard_link("/d/f100", "/d/f100b").unwrap()),
        ),
        (
            "symlink",
            Box::new(|fs| fs.symlink("/d/sl", "f100").unwrap()),
        ),
        (
            "xattr",
            Box::new(|fs| fs.set_attribute("/d/f100", "a", Some(b"third")).unwrap()),
        ),
        (
            "xattr big",
            Box::new(|fs| {
                fs.set_attribute("/d/f1", "big", Some(&pattern(20_000, 3)))
                    .unwrap()
            }),
        ),
        (
            "chmod",
            Box::new(|fs| fs.set_permissions("/d/f100", 0o600).unwrap()),
        ),
        ("delete tree", Box::new(|fs| fs.delete("/d", true).unwrap())),
        (
            "delete everything left",
            Box::new(|fs| {
                fs.delete("/keep", true).unwrap();
                fs.delete("/n", true).unwrap();
                fs.delete("/many", true).unwrap();
                fs.delete("/fresh", false).unwrap();
            }),
        ),
    ];
    // apfsck judges every step; the snapshot contents (about 3500 files read
    // back) are compared after the steps that touch the most.
    let last = steps.len() - 1;
    for (i, (name, step)) in steps.iter().enumerate() {
        let mut fs = open_rw(img);
        step(&mut fs);
        drop(fs);
        snapshots_intact(img, name, matches!(i, 0 | 4 | 8 | 12) || i == last);
    }
    // After everything went, the volume is empty and still consistent.
    let fs = open_ro(img);
    assert!(
        fs.list("/").unwrap().iter().all(|e| e.name == ".snapshots"),
        "live volume not empty"
    );
}

#[test]
fn apfs_snapshot_blocks_are_never_reused() {
    let Some(c) = Copy::new("fill") else { return };
    let img = c.0.as_path();
    let mut fs = open_rw(img);
    fs.delete("/d", true).unwrap();
    fs.delete("/keep", true).unwrap();
    fs.delete("/n", true).unwrap();
    // Fill the container with new data until it says no.
    let mut n = 0;
    loop {
        let data = pattern(3 << 20, 100 + n);
        let mut r: &[u8] = &data;
        if fs
            .write_from(&format!("/fill{n}"), data.len() as u64, &mut r)
            .is_err()
        {
            break;
        }
        n += 1;
        assert!(n < 200);
    }
    assert!(n > 5, "only {n} files fit");
    drop(fs);
    snapshots_intact(img, "container filled", true);
    let fs = open_ro(img);
    for i in 0..n {
        assert!(
            fs.read_file_all(&format!("/fill{i}"), 1 << 30).unwrap() == pattern(3 << 20, 100 + i)
        );
    }
}

/// The macOS-made volume with 512 snapshots and extended snapshot metadata:
/// changes to the live volume leave every snapshot as it was.
#[test]
fn apfs_writes_macos_volume_with_512_snapshots() {
    let Some(src) = fixture("apfs-mac/snapshot.bin") else {
        return;
    };
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join(format!("macsnap-{}.img", std::process::id()));
    std::fs::copy(&src, &img).unwrap();
    let sample = [
        "Snapshot 0",
        "Snapshot 17",
        "Snapshot 255",
        "Snapshot 510",
        "Snapshot 511",
    ];
    let snaps = |p: &Path| {
        let fs = open_ro(p);
        sample
            .iter()
            .map(|s| engine_manifest_at(&fs, &format!("/.snapshots/{s}")))
            .collect::<Vec<_>>()
    };
    let want = snaps(&img);
    assert!(
        want.iter().any(|m| m.len() > 100),
        "the snapshots should hold the event files"
    );
    let check = |when: &str| {
        fsck(&img, when);
        assert!(snaps(&img) == want, "{when}: a snapshot changed");
    };
    let steps: Vec<(&str, Box<dyn Fn(&mut ApfsFs)>)> = vec![
        ("new file", Box::new(|fs| put(fs, "/hello.txt", b"hello"))),
        ("new folder", Box::new(|fs| fs.make_dir("/dd").unwrap())),
        (
            "big file",
            Box::new(|fs| put(fs, "/dd/big", &pattern(3 << 20, 4))),
        ),
        (
            "rename",
            Box::new(|fs| fs.rename("/dd/big", "/dd/big2").unwrap()),
        ),
        (
            "xattr",
            Box::new(|fs| fs.set_attribute("/hello.txt", "k", Some(b"v")).unwrap()),
        ),
        (
            "delete the event files",
            Box::new(|fs| fs.delete("/.fseventsd", true).unwrap()),
        ),
        (
            "delete all",
            Box::new(|fs| {
                fs.delete("/dd", true).unwrap();
                fs.delete("/hello.txt", false).unwrap();
            }),
        ),
    ];
    for (name, step) in &steps {
        let mut fs = open_rw(&img);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
        step(&mut fs);
        drop(fs);
        check(name);
    }
    let _ = std::fs::remove_file(&img);
}

/// Cloned files (`cp --reflink`) whose extents are also held by snapshots:
/// rewriting or deleting one side leaves the other side and the snapshots
/// exactly as they were.
#[test]
fn apfs_writes_cloned_files_beside_snapshots() {
    let Some(c) = Copy::new("clone") else { return };
    let img = c.0.as_path();
    let read = |p: &str| open_ro(img).read_file_all(p, 1 << 30).unwrap();
    let (k2, k2c, c70) = (read("/keep/k2"), read("/keep/k2c"), read("/d/f70000c"));
    assert_eq!(
        k2,
        k2c.iter()
            .enumerate()
            .map(|(i, b)| if i < 4096 { k2[i] } else { *b })
            .collect::<Vec<_>>()
    );
    let mut fs = open_rw(img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    // Overwrite the clone: the original must not change.
    put(&mut fs, "/keep/k2c", &pattern(300_000, 9));
    drop(fs);
    snapshots_intact(img, "overwrite clone", true);
    assert_eq!(read("/keep/k2"), k2);
    assert_eq!(read("/keep/k2c"), pattern(300_000, 9));
    // Delete the original: the clone keeps its data.
    let mut fs = open_rw(img);
    fs.delete("/keep/k2", false).unwrap();
    drop(fs);
    snapshots_intact(img, "delete original", false);
    // The clone whose original is gone; its extents are shared with snapshots.
    let mut fs = open_rw(img);
    put(&mut fs, "/d/f70000c", &pattern(1000, 5));
    drop(fs);
    snapshots_intact(img, "rewrite lone clone", true);
    assert_eq!(read("/d/f70000c"), pattern(1000, 5));
    assert_ne!(c70, pattern(1000, 5));
    let mut fs = open_rw(img);
    fs.delete("/d/f70000c", false).unwrap();
    fs.delete("/d/f300000c", false).unwrap();
    drop(fs);
    snapshots_intact(img, "delete clones", true);
}
