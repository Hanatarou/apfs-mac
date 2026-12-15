//! A write interrupted at every point: what was on the volume before must
//! survive, and the checker must accept the result.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

use crate::btrfs_safety::Image;

fn open(path: &Path, left: &Arc<AtomicUsize>) -> BtrfsFs {
    let source = crate::cut::shared_cut_source(path, left);
    BtrfsFs::open_with_opts(Box::new(source), 0, &OpenOptions { writable: true }).expect("open")
}

fn check(path: &Path, when: &str) {
    let o = std::process::Command::new("btrfs")
        .args(["check", "--check-data-csum"])
        .arg(path)
        .output()
        .expect("btrfs check");
    assert!(
        o.status.success(),
        "{when}:\n{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Runs `work` on copies of the image, cutting the power after every write.
fn cut_everywhere(
    img: &Image,
    what: &str,
    work: impl Fn(&mut BtrfsFs) -> bool,
    judge: impl Fn(&BtrfsFs, &str),
) {
    let copy = img.path().with_extension("cut");
    crate::cut::until_done(what, 10_000, |cut, when| {
        let done = crate::cut::cut_round(
            img.path(),
            &copy,
            cut,
            |p, c| open(p, &Arc::new(AtomicUsize::new(c))),
            |fs| work(fs),
        );
        check(&copy, when);
        let source = FileSource::open(copy.to_str().unwrap()).expect("open");
        judge(&BtrfsFs::open(Box::new(source), 0).expect("reopen"), when);
        done
    });
    let _ = std::fs::remove_file(copy);
}

#[test]
fn btrfs_new_chunks_interrupted_anywhere() {
    let Some(img) = Image::new("cutchunk", 256, &[]) else {
        return;
    };
    let old = vec![0x11u8; 1 << 20];
    open(img.path(), &Arc::new(AtomicUsize::new(usize::MAX)))
        .write_file("/f", &old)
        .expect("setup");
    let big = vec![0x33u8; 24 << 20];
    cut_everywhere(
        &img,
        "chunk allocation",
        |fs| fs.write_file("/g", &big).is_ok(),
        |fs, when| {
            assert_eq!(
                fs.read_file_all("/f", 1 << 24).expect("read"),
                old,
                "{when}"
            );
        },
    );
}

#[test]
fn btrfs_changes_interrupted_anywhere() {
    let Some(img) = Image::new("cut", 256, &[]) else {
        return;
    };
    let old = vec![0x11u8; 2 << 20];
    let new = vec![0x22u8; 2 << 20];
    {
        let plenty = Arc::new(AtomicUsize::new(usize::MAX));
        let mut fs = open(img.path(), &plenty);
        fs.write_file("/f", &old).expect("setup");
        fs.make_dir("/d").expect("setup");
        for i in 0..200 {
            fs.write_file(&format!("/d/{i:03}"), b"small")
                .expect("setup");
        }
    }
    let whole = |fs: &BtrfsFs, when: &str| {
        let read = fs.read_file_all("/f", 1 << 24).expect("read");
        assert!(read == old || read == new, "mixed content, {when}");
    };
    cut_everywhere(
        &img,
        "overwrite",
        |fs| fs.write_file("/f", &new).is_ok(),
        whole,
    );
    cut_everywhere(&img, "delete", |fs| fs.delete("/d", true).is_ok(), whole);
    cut_everywhere(&img, "new folder", |fs| fs.make_dir("/e").is_ok(), whole);
}

#[test]
fn btrfs_makes_chunks_for_a_large_file() {
    use std::io::Read;
    let Some(img) = Image::new("stream", 1024, &["-d", "single"]) else {
        return;
    };
    let len = (300u64 << 20) + 12345;
    let plenty = Arc::new(AtomicUsize::new(usize::MAX));
    let result = open(img.path(), &plenty).write_from("/big", len, &mut io::repeat(0x5A).take(len));
    check(img.path(), "large file");
    result.expect("large write");
    // The kernel must accept the new chunks and keep working on the volume.
    let found = img.mounted("", |dir| {
        let found = std::fs::read(dir.join("big")).expect("kernel read");
        std::fs::write(dir.join("after"), vec![7u8; 20 << 20]).expect("kernel write");
        found
    });
    let found = found.expect("mount");
    assert_eq!(found.len() as u64, len);
    assert!(found.iter().all(|&b| b == 0x5A));
    check(img.path(), "kernel write afterwards");
}

#[test]
fn btrfs_fills_the_device_chunk_by_chunk() {
    let Some(img) = Image::new("fill", 512, &[]) else {
        return;
    };
    let piece = vec![0x44u8; 12 << 20];
    let mut count = 0;
    {
        let plenty = Arc::new(AtomicUsize::new(usize::MAX));
        let mut fs = open(img.path(), &plenty);
        while count < 100 && fs.write_file(&format!("/p{count}"), &piece).is_ok() {
            count += 1;
        }
        // Metadata growth: many small files.
        for i in 0..400 {
            let _ = fs.write_file(&format!("/s{i}"), &[1; 3000]);
        }
        fs.delete("/p0", false).expect("delete on a full volume");
    }
    // 512 MiB less system, metadata (DUP) and the reserved areas.
    assert!(count >= 20, "only {count} pieces fitted");
    check(img.path(), "filling the device");
    img.mounted("", |dir| {
        for i in 1..count {
            let found = std::fs::read(dir.join(format!("p{i}"))).expect("kernel read");
            assert!(found == piece, "p{i}");
        }
    })
    .expect("mount");
}

/// A volume with a file, a folder and a snapshot-free tree to change.
fn with_files(name: &str) -> Option<Image> {
    let img = Image::new(name, 256, &[])?;
    let plenty = Arc::new(AtomicUsize::new(usize::MAX));
    let mut fs = open(img.path(), &plenty);
    fs.write_file("/f", &[0x11u8; 300_000]).expect("setup");
    fs.make_dir("/d").expect("setup");
    fs.write_file("/d/inner", b"inner").expect("setup");
    fs.set_attribute("/f", "user.old", Some(b"old"))
        .expect("setup");
    Some(img)
}

/// What a name is: present or not.
fn has(fs: &BtrfsFs, path: &str) -> bool {
    fs.read_file_all(path, 1 << 24).is_ok() || fs.list(path).is_ok()
}

#[test]
fn btrfs_names_and_links_interrupted_anywhere() {
    let Some(img) = with_files("cutnames") else {
        return;
    };
    // A rename is whole: the old name or the new one, never both or neither.
    cut_everywhere(
        &img,
        "rename",
        |fs| fs.rename("/f", "/d/moved").is_ok(),
        |fs, when| {
            assert!(has(fs, "/f") != has(fs, "/d/moved"), "{when}");
            let p = if has(fs, "/f") { "/f" } else { "/d/moved" };
            assert_eq!(
                fs.read_file_all(p, 1 << 24).expect("read").len(),
                300_000,
                "{when}"
            );
        },
    );
    cut_everywhere(
        &img,
        "hard link",
        |fs| fs.hard_link("/f", "/d/link").is_ok(),
        |fs, when| {
            assert!(has(fs, "/f"), "{when}");
            if has(fs, "/d/link") {
                assert_eq!(
                    fs.read_file_all("/d/link", 1 << 24).expect("read").len(),
                    300_000,
                    "{when}"
                );
            }
        },
    );
    cut_everywhere(
        &img,
        "symbolic link",
        |fs| fs.symlink("/sym", "f").is_ok(),
        |fs, when| {
            assert!(has(fs, "/f"), "{when}");
            // Whole or not there; a half-made link would not pass the checker.
            let root = fs.list("/").expect("list");
            if let Some(e) = root.iter().find(|e| e.name == "sym") {
                assert!(e.is_symlink, "{when}");
            }
        },
    );
}

#[test]
fn btrfs_attributes_and_modes_interrupted_anywhere() {
    let Some(img) = with_files("cutattrs") else {
        return;
    };
    let kept = |fs: &BtrfsFs, when: &str| {
        assert_eq!(
            fs.read_file_all("/f", 1 << 24).expect("read").len(),
            300_000,
            "{when}"
        );
    };
    let big = vec![0x5Au8; 9000];
    cut_everywhere(
        &img,
        "attribute",
        |fs| fs.set_attribute("/f", "user.new", Some(&big)).is_ok(),
        |fs, when| {
            kept(fs, when);
            let all = fs.attributes("/f").expect("attributes");
            let old = all.iter().find(|(k, _)| k == "user.old");
            assert_eq!(old.map(|(_, v)| v.as_slice()), Some(&b"old"[..]), "{when}");
            if let Some((_, v)) = all.iter().find(|(k, _)| k == "user.new") {
                assert_eq!(v, &big, "{when}");
            }
        },
    );
    cut_everywhere(
        &img,
        "attribute removal",
        |fs| fs.set_attribute("/f", "user.old", None).is_ok(),
        kept,
    );
    cut_everywhere(
        &img,
        "permissions",
        |fs| fs.set_permissions("/f", 0o600).is_ok(),
        |fs, when| {
            kept(fs, when);
            let (mode, _, _) = fs.ownership("/f").expect("ownership");
            assert!(mode == 0o644 || mode == 0o600, "{when}: {mode:o}");
        },
    );
    cut_everywhere(
        &img,
        "owner",
        |fs| fs.set_owner("/f", 1000, 1000).is_ok(),
        |fs, when| {
            kept(fs, when);
            let (_, uid, gid) = fs.ownership("/f").expect("ownership");
            assert!(
                (uid, gid) == (0, 0) || (uid, gid) == (1000, 1000),
                "{when}: {uid}:{gid}"
            );
        },
    );
    cut_everywhere(
        &img,
        "protection marks",
        |fs| fs.set_protection("/f", true, false).is_ok(),
        kept,
    );
}

/// A volume with a folder, a subvolume and three snapshots made by Linux.
fn with_snapshots(name: &str) -> Option<Image> {
    let img = Image::new(name, 256, &["-n", "4096"])?;
    let made = img.mounted("", |m| {
        let btrfs = |a: &[&str]| {
            std::process::Command::new("btrfs")
                .args(a)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        std::fs::create_dir(m.join("d")).unwrap();
        for i in 0..40usize {
            let len = if i % 10 == 0 { 70_000 } else { 100 + i * 7 };
            std::fs::write(m.join(format!("d/f{i:02}")), vec![i as u8; len]).unwrap();
        }
        let sub = m.join("sub");
        let ok = btrfs(&["subvolume", "create", sub.to_str().unwrap()]);
        std::fs::write(sub.join("inner"), vec![9u8; 200_000]).unwrap();
        ok && btrfs(&[
            "subvolume",
            "snapshot",
            m.to_str().unwrap(),
            m.join("whole").to_str().unwrap(),
        ]) && btrfs(&[
            "subvolume",
            "snapshot",
            sub.to_str().unwrap(),
            m.join("sub-rw").to_str().unwrap(),
        ]) && btrfs(&[
            "subvolume",
            "snapshot",
            "-r",
            sub.to_str().unwrap(),
            m.join("sub-ro").to_str().unwrap(),
        ])
    });
    (made == Some(true)).then_some(img)
}

/// What a snapshot holds must never change when its source is changed, and
/// the other way round, whatever moment the power goes.
#[test]
fn btrfs_snapshots_interrupted_anywhere() {
    let Some(img) = with_snapshots("cutsnap") else {
        return;
    };
    let kept = |fs: &BtrfsFs, when: &str| {
        for i in 0..40usize {
            let len = if i % 10 == 0 { 70_000 } else { 100 + i * 7 };
            let found = fs
                .read_file_all(&format!("/whole/d/f{i:02}"), 1 << 24)
                .unwrap_or_else(|e| panic!("{when}: snapshot file {i}: {e}"));
            assert_eq!(found, vec![i as u8; len], "{when}: snapshot file {i}");
        }
        for snap in ["/sub-ro/inner", "/sub/inner"] {
            let found = fs.read_file_all(snap, 1 << 24);
            if snap == "/sub-ro/inner" {
                assert_eq!(
                    found.expect("read-only snapshot"),
                    vec![9u8; 200_000],
                    "{when}"
                );
            }
        }
    };
    // Changes to the tree a snapshot shares.
    cut_everywhere(
        &img,
        "shared tree",
        |fs| {
            fs.write_file("/d/new", &[5u8; 150_000]).is_ok()
                && fs.delete("/d/f01", false).is_ok()
                && fs.write_file("/d/f02", b"replaced").is_ok()
        },
        |fs, when| {
            kept(fs, when);
            if let Ok(new) = fs.read_file_all("/d/new", 1 << 24) {
                assert_eq!(new, vec![5u8; 150_000], "{when}");
            }
        },
    );
    // Changes inside a writable snapshot of a subvolume.
    cut_everywhere(
        &img,
        "writable snapshot",
        |fs| {
            fs.write_file("/sub-rw/added", &[6u8; 100_000]).is_ok()
                && fs.delete("/sub-rw/inner", false).is_ok()
        },
        |fs, when| {
            kept(fs, when);
            assert_eq!(
                fs.read_file_all("/sub/inner", 1 << 24).expect("source"),
                vec![9u8; 200_000],
                "{when}: the source of the snapshot"
            );
            if let Ok(added) = fs.read_file_all("/sub-rw/added", 1 << 24) {
                assert_eq!(added, vec![6u8; 100_000], "{when}");
            }
        },
    );
}
