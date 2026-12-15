//! APFS write refusals: each must leave the container byte for byte as it
//! was, and the engine must still open it for reading.

use std::path::{Path, PathBuf};

use rawfscore::disk::FileSource;
use rawfscore::fs_apfs::ApfsFs;
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{Scratch, fixture, fsck, open_ro, open_rw, sha256};
use crate::apfs_roundtrip::pattern;

fn digest(p: &Path) -> String {
    sha256(&std::fs::read(p).unwrap())
}

fn copy_of(src: &Path, name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("safety-{name}-{}.img", std::process::id()));
    std::fs::copy(src, &p).unwrap();
    p
}

fn refused<T: std::fmt::Debug>(r: Result<T, FsError>, what: &str) -> String {
    match r {
        Err(FsError::WriteRefused(m)) => m,
        other => panic!("{what}: expected a refusal, got {other:?}"),
    }
}

/// Every kind of write, each expected to be refused.
fn try_everything(fs: &mut ApfsFs, what: &str) {
    let mut r: &[u8] = b"data";
    refused(fs.write_from("/new", 4, &mut r), what);
    refused(fs.make_dir("/newdir"), what);
    refused(fs.symlink("/sl", "x"), what);
    for p in ["/", "/x"] {
        let _ = fs
            .set_permissions(p, 0o700)
            .map(|_| panic!("{what}: chmod accepted"));
    }
}

/// A container refused for writing: opens read-only, says why, and is
/// left untouched by every attempt.
fn assert_refused(p: &Path, what: &str, why: &str) {
    let before = digest(p);
    {
        let mut fs = open_rw(p);
        assert!(!fs.writable(), "{what}: writable");
        let warn = fs.info().warnings.join(" ");
        assert!(warn.contains(why), "{what}: '{why}' not in {warn}");
        try_everything(&mut fs, what);
        match fs.list("/") {
            Ok(_) | Err(FsError::Unsupported(_)) => {}
            Err(e) => panic!("{what}: unreadable: {e}"),
        }
    }
    assert_eq!(digest(p), before, "{what}: image changed");
}

#[test]
fn apfs_read_only_source_is_never_written() {
    let Some(img) = Scratch::new("ro", 32, &[]) else {
        return;
    };
    let before = digest(img.path());
    let src = FileSource::open(img.path().to_str().unwrap()).unwrap();
    let mut fs = ApfsFs::open(Box::new(src), 0, false).unwrap();
    assert!(!fs.writable());
    try_everything(&mut fs, "read-only");
    drop(fs);
    assert_eq!(digest(img.path()), before);
}

#[test]
fn apfs_refuses_unsafe_macos_containers() {
    for (name, why) in [
        ("encrypted", "encrypt"),
        // snapshot.bin is written now (its snapshots are accounted for):
        // apfs_snap::apfs_writes_macos_volume_with_512_snapshots.
        ("corrupt", "checkpoint"),
        ("jhfs_converted", "shorter"),
        ("case_sensitive_beta", "pre-release"),
    ] {
        let Some(src) = fixture(&format!("apfs-mac/{name}.bin")) else {
            continue;
        };
        let p = copy_of(&src, name);
        assert_refused(&p, name, why);
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn apfs_refuses_an_uncleanly_unmounted_container() {
    let Some(img) = Scratch::new("unclean", 32, &[]) else {
        return;
    };
    let p = img.path();
    let block0 = std::fs::read(p).unwrap()[..4096].to_vec();
    open_rw(p).make_dir("/d").unwrap();
    // Block zero still describes the checkpoint before the change.
    let mut all = std::fs::read(p).unwrap();
    all[..4096].copy_from_slice(&block0);
    std::fs::write(p, &all).unwrap();
    assert_refused(p, "unclean", "not unmounted cleanly");
    // Reading uses the newest checkpoint.
    assert!(open_ro(p).lookup("/d").is_ok());
}

#[test]
fn apfs_refuses_fusion_containers() {
    let Some(img) = Scratch::new("fusion-main", 32, &[]) else {
        return;
    };
    let tier2 = img.path().with_extension("tier2");
    let f = std::fs::File::create(&tier2).unwrap();
    f.set_len(64 << 20).unwrap();
    drop(f);
    let Some(mk) = crate::apfs_common::tool("mkapfs") else {
        eprintln!("skipped: mkapfs missing");
        return;
    };
    let ok = std::process::Command::new(mk)
        .arg("-F")
        .arg(&tier2)
        .arg(img.path())
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok {
        let before = digest(img.path());
        let src = FileSource::open_rw(img.path().to_str().unwrap()).unwrap();
        match ApfsFs::open(Box::new(src), 0, true) {
            Err(FsError::Unsupported(m)) => assert!(m.to_lowercase().contains("fusion"), "{m}"),
            Err(e) => panic!("fusion: {e}"),
            Ok(_) => panic!("fusion container opened"),
        }
        assert_eq!(digest(img.path()), before);
    } else {
        eprintln!("skipped: mkapfs -F failed");
    }
    let _ = std::fs::remove_file(tier2);
}

#[test]
fn apfs_refusals_inside_a_writable_container() {
    let Some(img) = Scratch::new("inside", 32, &[]) else {
        return;
    };
    let p = img.path();
    {
        let mut fs = open_rw(p);
        fs.make_dir("/d").unwrap();
        let mut r: &[u8] = b"x";
        fs.write_from("/d/f", 1, &mut r).unwrap();
        fs.make_dir("/locked").unwrap();
        let mut r: &[u8] = b"y";
        fs.write_from("/locked/g", 1, &mut r).unwrap();
        fs.set_protection("/locked", true, false).unwrap();
        fs.set_protection("/d/f", true, false).unwrap();
    }
    fsck(p, "setup");
    let before = digest(p);
    {
        let mut fs = open_rw(p);
        assert!(fs.writable());
        // Too big for the free space: refused before any block is written.
        let free = fs.info().free_blocks * 4096;
        let mut zeros = std::io::repeat(1).take(free + (1 << 20));
        refused(fs.write_from("/huge", free + (1 << 20), &mut zeros), "full");
        let mut r: &[u8] = b"z";
        refused(fs.write_from("/d/f", 1, &mut r), "immutable file");
        refused(fs.delete("/d/f", false), "immutable file");
        refused(fs.delete("/d", true), "immutable inside");
        refused(fs.make_dir("/locked/new"), "immutable folder");
        refused(fs.delete("/locked/g", false), "immutable folder");
        refused(fs.delete("/d", false), "not empty");
        refused(fs.make_dir("/d"), "exists");
        refused(fs.rename("/d", "/d/inner"), "into itself");
        refused(fs.hard_link("/d", "/dl"), "folder link");
        refused(
            fs.set_attribute("/locked", "com.apple.fs.symlink", Some(b"x")),
            "system attribute",
        );
        refused(fs.symlink("/s", ""), "empty target");
        refused(fs.make_dir(&format!("/{}", "n".repeat(256))), "long name");
        assert!(matches!(
            fs.delete("/missing", false),
            Err(FsError::NotFound(_))
        ));
    }
    assert_eq!(digest(p), before, "refusals changed the image");
    {
        let mut fs = open_rw(p);
        fs.set_protection("/d/f", false, false).unwrap();
        fs.set_protection("/locked", false, false).unwrap();
        fs.delete("/d", true).unwrap();
        fs.delete("/locked", true).unwrap();
        let data = pattern(1 << 20, 4);
        let mut r: &[u8] = &data;
        fs.write_from("/after", data.len() as u64, &mut r).unwrap();
    }
    fsck(p, "after lifting the marks");
}

use std::io::Read as _;
