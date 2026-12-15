//! Writes cut off after every single device write. After each cut the
//! volume must hold the old or the new state, as seen three ways: by this
//! engine read-only (journal replayed in memory), by this engine after a
//! writable open (journal replayed on disk) and `fsck.hfsplus -f -n`, and
//! raw, by `fsck.hfsplus -f -n`, whenever the journal holds nothing to
//! replay (before the commit point and after the checkpoint).

use std::path::Path;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfsplus::HfsPlus;

use crate::hfsplus_util::{Image, fsck, journal_pending, open_cut, pattern};

fn put(fs: &mut dyn Engine, path: &str, data: &[u8]) -> bool {
    fs.write_from(path, data.len() as u64, &mut &data[..])
        .is_ok()
}

fn open_ro(path: &Path) -> HfsPlus {
    HfsPlus::open(
        Box::new(FileSource::open(path.to_str().unwrap()).unwrap()),
        0,
        false,
    )
    .expect("reopen")
}

/// Runs `work` on copies of the image, cutting the power after every write.
fn cut_everywhere(
    img: &Image,
    what: &str,
    work: impl Fn(&mut HfsPlus) -> bool,
    judge: impl Fn(&HfsPlus, &str),
) {
    let copy = img.path().with_extension("cut");
    let second = img.path().with_extension("cut2");
    let mut cuts = 0;
    let mut pending = 0;
    crate::cut::until_done(what, 100_000, |cut, when| {
        let done = crate::cut::cut_round(img.path(), &copy, cut, open_cut, |fs| work(fs));
        std::fs::copy(&copy, &second).expect("copy");
        // 1. Read-only: the journal replayed in memory.
        judge(&open_ro(&copy), &format!("{when} (read-only)"));
        // 2. Replayed on disk by this engine.
        {
            let fs = img_open_rw(&copy);
            judge(&fs, &format!("{when} (replayed)"));
        }
        fsck(&copy, &format!("{when} (replayed by the engine)"));
        judge(&open_ro(&copy), &format!("{when} (after replay)"));
        // 3. Without a replay (Linux fsck.hfsplus and the Linux kernel do
        // not replay the journal): untouched home blocks until the commit,
        // and back to consistent once the transaction is checkpointed.
        if journal_pending(&second) {
            pending += 1;
        } else {
            fsck(&second, &format!("{when} (no replay needed)"));
            judge(&open_ro(&second), &format!("{when} (no replay)"));
        }
        cuts += 1;
        done
    });
    eprintln!("{what}: {cuts} cut points, {pending} of them with a journal to replay");
    let _ = std::fs::remove_file(copy);
    let _ = std::fs::remove_file(second);
}

fn img_open_rw(path: &Path) -> HfsPlus {
    HfsPlus::open(
        Box::new(FileSource::open_rw(path.to_str().unwrap()).unwrap()),
        0,
        true,
    )
    .expect("open rw")
}

#[test]
fn hfsplus_first_write_interrupted_anywhere() {
    // A fresh volume: the journal is set up by the first write.
    let Some(img) = Image::new("cut0", 32, &["-J", "-v", "Cut"]) else {
        return;
    };
    let data = pattern(100_000, 5);
    cut_everywhere(
        &img,
        "first write",
        |fs| put(fs, "/f", &data),
        |fs, when| match fs.read_file_all("/f", 1 << 20) {
            Ok(d) => assert_eq!(d, data, "{when}"),
            Err(_) => assert!(fs.list("/").unwrap().is_empty(), "{when}"),
        },
    );
}

#[test]
fn hfsplus_changes_interrupted_anywhere() {
    let Some(img) = Image::new("cut1", 32, &["-J", "-v", "Cut"]) else {
        return;
    };
    let old = pattern(300_000, 1);
    let new = pattern(200_000, 2);
    {
        let mut fs = img.open(true);
        assert!(put(&mut fs, "/f", &old));
        fs.make_dir("/d").unwrap();
        for i in 0..150 {
            assert!(put(&mut fs, &format!("/d/entry-{i:03}"), b"small"));
        }
        fs.set_attribute("/f", "user.a", Some(&pattern(5000, 9)))
            .unwrap();
    }
    let whole = |fs: &HfsPlus, when: &str| {
        let read = fs.read_file_all("/f", 1 << 24).expect("read");
        assert!(read == old || read == new, "mixed content, {when}");
    };
    cut_everywhere(&img, "overwrite", |fs| put(fs, "/f", &new), whole);
    cut_everywhere(
        &img,
        "new file in a full catalog node",
        |fs| put(fs, "/d/entry-0755", b"n"),
        |fs, when| {
            let n = fs.list("/d").unwrap().len();
            assert!(n == 150 || n == 151, "{when}: {n}");
        },
    );
    cut_everywhere(
        &img,
        "recursive delete",
        |fs| fs.delete("/d", true).is_ok(),
        |fs, when| {
            if let Ok(l) = fs.list("/d") {
                // One transaction for the whole tree.
                assert_eq!(l.len(), 150, "{when}");
            }
            assert_eq!(fs.read_file_all("/f", 1 << 24).unwrap(), old, "{when}");
        },
    );
    cut_everywhere(
        &img,
        "rename",
        |fs| fs.rename("/f", "/d/moved").is_ok(),
        |fs, when| {
            let a = fs.lookup("/f").is_ok();
            let b = fs.lookup("/d/moved").is_ok();
            assert!(a != b, "{when}: {a} {b}");
        },
    );
    cut_everywhere(
        &img,
        "hard link",
        |fs| fs.hard_link("/f", "/d/link").is_ok(),
        |fs, when| {
            assert_eq!(fs.read_file_all("/f", 1 << 24).unwrap(), old, "{when}");
            if let Ok(d) = fs.read_file_all("/d/link", 1 << 24) {
                assert_eq!(d, old, "{when}");
            }
        },
    );
    cut_everywhere(
        &img,
        "large attribute",
        |fs| {
            fs.set_attribute("/f", "user.b", Some(&pattern(40_000, 11)))
                .is_ok()
        },
        |fs, when| {
            let a = fs.attributes("/f").unwrap();
            assert!(a.len() == 1 || a.len() == 2, "{when}");
            if let Some(b) = a.iter().find(|x| x.0 == "user.b") {
                assert_eq!(b.1, pattern(40_000, 11), "{when}");
            }
        },
    );
}

/// Rewriting and replacing compressed files: the old compressed file or
/// the new plain one, never a mix (the decmpfs attribute, the resource
/// fork and the flag change together in one transaction).
#[test]
fn hfsplus_compressed_changes_interrupted_anywhere() {
    let Some(img) = Image::fixture("hfsplus-decmpfs.img", "cut-dec") else {
        return;
    };
    let text: Vec<u8> = (0..6000)
        .flat_map(|i| format!("line {i:06} of a compressible file\n").into_bytes())
        .collect();
    let new = pattern(50_000, 3);
    cut_everywhere(
        &img,
        "rewrite a compressed file",
        |fs| put(fs, "/t4", &new),
        |fs, when| {
            let r = fs.read_file_all("/t4", 1 << 24).expect("read");
            assert!(r == text || r == new, "mixed content, {when}");
        },
    );
    cut_everywhere(
        &img,
        "replace a compressed file by a compressed one",
        |fs| fs.rename_over("/t12", "/t10").is_ok(),
        |fs, when| {
            assert_eq!(
                fs.read_file_all("/t10", 1 << 24).expect("read"),
                text,
                "{when}"
            );
        },
    );
    cut_everywhere(
        &img,
        "delete a compressed file",
        |fs| fs.delete("/t8", false).is_ok(),
        |fs, when| {
            if fs.lookup("/t8").is_ok() {
                assert_eq!(
                    fs.read_file_all("/t8", 1 << 24).expect("read").len(),
                    65536 + 3000,
                    "{when}"
                );
            }
        },
    );
}

/// Directory hard links: creating the first and second name, renaming and
/// deleting names, each cut after every write.
#[test]
fn hfsplus_dir_links_interrupted_anywhere() {
    let Some(img) = Image::new("cut-dl", 32, &["-J", "-v", "Cut"]) else {
        return;
    };
    let data = pattern(30_000, 4);
    {
        let mut fs = img.open(true);
        fs.make_dir("/a").unwrap();
        assert!(put(&mut fs, "/a/f", &data));
        fs.make_dir("/b").unwrap();
        fs.make_dir("/c").unwrap();
        fs.link_directory("/a", "/b/l1").unwrap();
    }
    let reads = |fs: &HfsPlus, p: &str| fs.read_file_all(&format!("{p}/f"), 1 << 20).ok();
    cut_everywhere(
        &img,
        "second name of a linked folder",
        |fs| fs.link_directory("/a", "/c/l2").is_ok(),
        |fs, when| {
            assert_eq!(reads(fs, "/a").as_deref(), Some(&data[..]), "{when}");
            assert_eq!(reads(fs, "/b/l1").as_deref(), Some(&data[..]), "{when}");
            if fs.lookup("/c/l2").is_ok() {
                assert_eq!(reads(fs, "/c/l2").as_deref(), Some(&data[..]), "{when}");
            }
        },
    );
    cut_everywhere(
        &img,
        "rename a name of a linked folder",
        |fs| fs.rename("/b/l1", "/c/moved").is_ok(),
        |fs, when| {
            assert_eq!(reads(fs, "/a").as_deref(), Some(&data[..]), "{when}");
            let a = reads(fs, "/b/l1").is_some();
            let b = reads(fs, "/c/moved").is_some();
            assert!(a != b, "{when}: {a} {b}");
        },
    );
    cut_everywhere(
        &img,
        "delete a name of a linked folder",
        |fs| fs.delete("/b/l1", true).is_ok(),
        |fs, when| {
            assert_eq!(reads(fs, "/a").as_deref(), Some(&data[..]), "{when}");
        },
    );
    // Both names gone: the last one takes the content.
    cut_everywhere(
        &img,
        "delete the last name",
        |fs| fs.delete("/a", true).is_ok() && fs.delete("/b/l1", true).is_ok(),
        |fs, when| {
            let a = reads(fs, "/a").is_some();
            let b = reads(fs, "/b/l1").is_some();
            if a || b {
                assert_eq!(
                    reads(fs, if a { "/a" } else { "/b/l1" }).as_deref(),
                    Some(&data[..]),
                    "{when}"
                );
            }
        },
    );
}
