//! APFS writes interrupted after every single block write: apfsck must
//! accept the container and it must hold either the old or the new state.

use std::path::Path;

use rawfscore::fs_apfs::ApfsFs;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{Scratch, fsck, open_ro};
use crate::apfs_roundtrip::pattern;


fn open(path: &Path, left: usize) -> ApfsFs {
    let source = crate::cut::cut_source(path, left);
    let fs = ApfsFs::open(Box::new(source), 0, true).expect("open");
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    fs
}

/// Runs `work` on copies of the image, cutting the power after every
/// write, until it gets through.
fn cut_everywhere(
    img: &Path,
    what: &str,
    work: impl Fn(&mut ApfsFs) -> bool,
    judge: impl Fn(&ApfsFs, bool, &str),
) {
    let copy = img.with_extension("cut");
    crate::cut::until_done(what, 100_000, |cut, when| {
        let done = crate::cut::cut_round(img, &copy, cut, open, |fs| work(fs));
        fsck(&copy, when);
        let fs = open_ro(&copy);
        judge(&fs, done, when);
        done
    });
    let _ = std::fs::remove_file(copy);
}

#[test]
fn apfs_changes_interrupted_anywhere() {
    let Some(img) = Scratch::new("cut", 64, &[]) else {
        return;
    };
    let old = pattern(300_000, 1);
    let new = pattern(500_000, 2);
    {
        let mut fs = open(img.path(), usize::MAX);
        let mut r: &[u8] = &old;
        fs.write_from("/f", old.len() as u64, &mut r)
            .expect("setup");
        fs.make_dir("/d").expect("setup");
        for i in 0..300 {
            let mut r: &[u8] = b"small";
            fs.write_from(&format!("/d/{i:03}"), 5, &mut r)
                .expect("setup");
        }
        fs.set_attribute("/f", "user.big", Some(&pattern(10_000, 5)))
            .expect("setup");
    }
    fsck(img.path(), "setup");
    let whole = |fs: &ApfsFs, done: bool, when: &str| {
        let read = fs.read_file_all("/f", 1 << 24).expect("read");
        assert!(read == old || read == new, "mixed content, {when}");
        if done {
            assert!(read == new, "{when}");
        }
    };
    cut_everywhere(
        img.path(),
        "overwrite",
        |fs| {
            let mut r: &[u8] = &new;
            fs.write_from("/f", new.len() as u64, &mut r).is_ok()
        },
        whole,
    );
    cut_everywhere(
        img.path(),
        "recursive delete",
        |fs| fs.delete("/d", true).is_ok(),
        |fs, done, when| {
            if let Ok(l) = fs.list("/d") {
                assert!(!done && l.len() == 300, "{when}: {} left", l.len())
            }
            assert_eq!(
                fs.read_file_all("/f", 1 << 24).expect("read"),
                old,
                "{when}"
            );
        },
    );
    cut_everywhere(
        img.path(),
        "rename and link",
        |fs| fs.rename("/d/007", "/moved").is_ok(),
        |fs, done, when| {
            let moved = fs.lookup("/moved").is_ok();
            assert!(moved || !done, "{when}");
            assert_eq!(fs.lookup("/d/007").is_ok(), !moved, "{when}");
        },
    );
    cut_everywhere(
        img.path(),
        "hard link",
        |fs| fs.hard_link("/f", "/d/f2").is_ok(),
        |fs, done, when| {
            let linked = fs.lookup("/d/f2").is_ok();
            assert!(linked || !done, "{when}");
            if linked {
                assert_eq!(
                    fs.lookup("/d/f2").unwrap().inode,
                    fs.lookup("/f").unwrap().inode,
                    "{when}"
                );
            }
        },
    );
    cut_everywhere(
        img.path(),
        "attribute",
        |fs| fs.set_attribute("/f", "user.big", None).is_ok(),
        |fs, done, when| {
            let gone = fs.attributes("/f").expect("attrs").is_empty();
            assert!(gone || !done, "{when}");
        },
    );
}
