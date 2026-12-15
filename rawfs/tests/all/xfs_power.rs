//! Writes interrupted after every single device write. Each cut image must
//! show either the old or the new state once its log is replayed, and
//! xfs_repair must accept it.
//!
//! xfs_repair cannot replay a log, so the cut image's log is replayed by
//! the engine's own `recover_log` (buffer items only) before the check;
//! tools/judge_xfs.sh has the Linux kernel replay such images as well.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

fn write(fs: &mut dyn Engine, path: &str, data: &[u8]) -> bool {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r).is_ok()
}

/// Runs `work` on copies of `img`, cutting the power after 0, 1, 2...
/// writes until the work completes. `judge` sees each recovered copy.
fn cut_everywhere(
    img: &Img,
    what: &str,
    work: impl Fn(&mut XfsFs) -> bool,
    judge: impl Fn(&XfsFs, &str),
) -> usize {
    let copy = img.copy_to("cut");
    crate::cut::until_done(what, 5000, |cut, when| {
        let done = crate::cut::cut_round(img.path(), copy.path(), cut, open_cut, |fs| work(fs));
        {
            let mut fs = copy.open_rw();
            fs.recover_log()
                .unwrap_or_else(|e| panic!("{when}: replay: {e}"));
        }
        repair_ok(copy.path(), when);
        let fs = copy.open_ro();
        assert!(fs.warnings().is_empty(), "{when}: {:?}", fs.warnings());
        judge(&fs, when);
        done
    })
}

fn setup(name: &str, args: &[&str]) -> Option<Img> {
    if !have_repair() {
        return None;
    }
    let img = Img::new(name, 64, args)?;
    {
        let mut fs = img.open_rw();
        assert!(write(&mut fs, "/keep", &pattern(70000, 1)));
        fs.make_dir("/d").unwrap();
        for k in 0..60 {
            assert!(write(
                &mut fs,
                &format!("/d/entry-{k:03}"),
                &pattern(100, k)
            ));
        }
        fs.set_attribute("/keep", "user.x", Some(b"v")).unwrap();
        fs.make_dir("/t").unwrap();
        for k in 0..3 {
            assert!(write(
                &mut fs,
                &format!("/t/entry-{k:03}"),
                &pattern(100, k)
            ));
        }
    }
    Some(img)
}

fn either(fs: &XfsFs, path: &str, old: Option<&[u8]>, new: Option<&[u8]>, when: &str) -> bool {
    let got = fs.read_file_all(path, 1 << 30).ok();
    let is_old = got.as_deref() == old;
    let is_new = got.as_deref() == new;
    assert!(is_old || is_new, "{when}: {path} is neither old nor new");
    is_new
}

#[test]
fn xfs_power_cut_write_file() {
    let Some(img) = setup("pc-write", &[]) else {
        return;
    };
    let old = pattern(70000, 1);
    let new = pattern(300_000, 2);
    let n = cut_everywhere(
        &img,
        "replace a file",
        |fs| write(fs, "/keep", &new),
        |fs, when| {
            either(fs, "/keep", Some(&old), Some(&new), when);
        },
    );
    eprintln!("replace a file: {n} cut points");
    let n = cut_everywhere(
        &img,
        "new file",
        |fs| write(fs, "/d/new", &new),
        |fs, when| {
            either(fs, "/d/new", None, Some(&new), when);
            assert_eq!(fs.read_file_all("/keep", 1 << 30).unwrap(), old, "{when}");
        },
    );
    eprintln!("new file: {n} cut points");
}

#[test]
fn xfs_power_cut_dir_ops() {
    let Some(img) = setup("pc-dir", &[]) else {
        return;
    };
    cut_everywhere(
        &img,
        "rename over",
        |fs| fs.rename_over("/d/entry-001", "/d/entry-002").is_ok(),
        |fs, when| {
            let a = fs.read_file_all("/d/entry-001", 1000).ok();
            let b = fs.read_file_all("/d/entry-002", 1000).unwrap();
            let moved = a.is_none();
            assert_eq!(
                b,
                if moved {
                    pattern(100, 1)
                } else {
                    pattern(100, 2)
                },
                "{when}"
            );
        },
    );
    cut_everywhere(
        &img,
        "delete tree",
        |fs| fs.delete("/t", true).is_ok(),
        |fs, when| {
            // Each entry goes in its own transaction: any prefix is fine,
            // and what is left reads back whole.
            if let Ok(list) = fs.list("/t") {
                for e in list {
                    let k: u32 = e.name[6..].parse().unwrap();
                    assert_eq!(
                        fs.read_file_all(&format!("/t/{}", e.name), 1000).unwrap(),
                        pattern(100, k),
                        "{when}"
                    );
                }
            }
        },
    );
    cut_everywhere(
        &img,
        "mkdir and symlink",
        |fs| fs.make_dir("/n").is_ok() && fs.symlink("/n/l", &"t/".repeat(300)).is_ok(),
        |fs, when| {
            if fs.lookup("/n/l").is_ok() {
                assert_eq!(fs.read_link("/n/l").unwrap(), "t/".repeat(300), "{when}");
            }
        },
    );
}

#[test]
fn xfs_power_cut_attributes() {
    let Some(img) = setup("pc-attr", &[]) else {
        return;
    };
    let big = pattern(30000, 5);
    cut_everywhere(
        &img,
        "remote attribute",
        |fs| fs.set_attribute("/keep", "user.big", Some(&big)).is_ok(),
        |fs, when| {
            let a = fs.attributes("/keep").unwrap();
            assert!(a.contains(&("user.x".into(), b"v".to_vec())), "{when}");
            if let Some((_, v)) = a.iter().find(|(n, _)| n == "user.big") {
                assert_eq!(*v, big, "{when}");
            }
        },
    );
}
