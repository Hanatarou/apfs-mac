//! F2FS writes interrupted at every point: fsck.f2fs must accept the
//! volume, and it must hold either the old or the new state.

use std::io::Cursor;

use rawfscore::fs_engine::Engine;

use crate::f2fs_roundtrip::{model_remove, model_rename};
use crate::f2fs_util::*;


fn open_cut(path: &std::path::Path, left: usize) -> Box<dyn Engine> {
    let source = crate::cut::cut_source(path, left);
    rawfscore::fs_f2fs::open(Box::new(source), 0, true).expect("open")
}

/// Runs `work` on copies of the image, cutting the power after every
/// write; after each cut the copy must pass fsck and hold `old` or `new`
/// (or, with `partial`, any state `judge` accepts).
fn cut_everywhere(
    img: &Image,
    what: &str,
    work: impl Fn(&mut dyn Engine) -> bool,
    judge: impl Fn(&Tree, &str),
) -> usize {
    let copy = Image(img.path().with_extension("cut"));
    crate::cut::until_done(what, 5000, |cut, when| {
        let done = crate::cut::cut_round(img.path(), copy.path(), cut, open_cut, |fs| {
            work(&mut **fs)
        });
        if std::env::var_os("F2FS_CUT_TRACE").is_some() {
            eprintln!("{when}: done={done}");
        }
        copy.assert_clean(when);
        let fs = copy.open_ro();
        judge(&engine_tree(&*fs), when);
        // The volume must take further changes after the cut.
        drop(fs);
        let mut fs = copy.open_rw();
        assert!(fs.writable(), "{when}: writable after the cut");
        fs.write_from("/after-cut", 3, &mut Cursor::new(b"abc"))
            .unwrap_or_else(|e| panic!("{when}: write after cut: {e}"));
        drop(fs);
        copy.assert_clean(&format!("{when}, then a write"));
        done
    })
}

fn either(old: Tree, new: Tree) -> impl Fn(&Tree, &str) {
    move |got: &Tree, when: &str| {
        if *got != old {
            assert_same(&new, got, &format!("{when} (neither old nor new)"));
        }
    }
}

fn setup(name: &str) -> Option<(Image, Tree)> {
    let img = Image::new(
        name,
        64,
        &[
            "-O",
            "extra_attr,inode_checksum,flexible_inline_xattr,sb_checksum",
        ],
    )?;
    let mut fs = img.open_rw();
    let put = |fs: &mut Box<dyn Engine>, p: &str, d: Vec<u8>| {
        fs.write_from(p, d.len() as u64, &mut Cursor::new(&d))
            .expect("setup");
    };
    put(&mut fs, "/f", pattern(2 << 20, 1));
    put(&mut fs, "/small", pattern(100, 2));
    fs.make_dir("/d").expect("setup");
    for i in 0..12 {
        put(&mut fs, &format!("/d/{i:03}"), pattern(i * 1000, i as u8));
    }
    drop(fs);
    let tree = engine_tree(&*img.open_ro());
    Some((img, tree))
}

#[test]
fn f2fs_overwrite_interrupted_anywhere() {
    const NAME: &str = "cut-ow";
    let Some((img, old)) = setup(NAME) else {
        return;
    };
    let data = pattern((200 << 10) + 5000, 9);
    let mut new = old.clone();
    new.insert("/f".into(), ('-', data.clone()));
    let n = cut_everywhere(
        &img,
        "overwrite",
        |fs| {
            fs.write_from("/f", data.len() as u64, &mut Cursor::new(&data))
                .is_ok()
        },
        either(old.clone(), new),
    );
    eprintln!("overwrite: {n} writes");
}

#[test]
fn f2fs_metadata_changes_interrupted_anywhere() {
    const NAME: &str = "cut-meta";
    let Some((img, old)) = setup(NAME) else {
        return;
    };
    let mut new = old.clone();
    new.insert("/e".into(), ('d', Vec::new()));
    cut_everywhere(
        &img,
        "mkdir",
        |fs| fs.make_dir("/e").is_ok(),
        either(old.clone(), new),
    );

    let mut new = old.clone();
    model_rename(&mut new, "/d/003", "/moved");
    cut_everywhere(
        &img,
        "rename",
        |fs| fs.rename("/d/003", "/moved").is_ok(),
        either(old.clone(), new),
    );

    let mut new = old.clone();
    new.insert("/d/link".into(), ('l', b"../f".to_vec()));
    cut_everywhere(
        &img,
        "symlink",
        |fs| fs.symlink("/d/link", "../f").is_ok(),
        either(old.clone(), new),
    );

    let mut new = old.clone();
    model_remove(&mut new, "/f");
    cut_everywhere(
        &img,
        "delete",
        |fs| fs.delete("/f", false).is_ok(),
        either(old.clone(), new),
    );

    let mut new = old.clone();
    new.insert("/small".into(), ('-', pattern(100, 2)));
    cut_everywhere(
        &img,
        "xattr",
        |fs| {
            fs.set_attribute("/small", "user.k", Some(&[5u8; 2000]))
                .is_ok()
        },
        either(old.clone(), new),
    );

    // A recursive delete checkpoints once per child: any prefix is fine,
    // as long as /f survives and what is left of /d is unchanged.
    cut_everywhere(
        &img,
        "recursive delete",
        |fs| fs.delete("/d", true).is_ok(),
        |got, when| {
            for (k, v) in got {
                if k == "/after-cut" {
                    continue;
                }
                assert_eq!(old.get(k), Some(v), "{when}: {k}");
            }
            assert!(got.contains_key("/f"), "{when}");
        },
    );
}

/// On a nearly full volume the logs reuse holes in old segments (SSR);
/// cut the power in the middle of that too.
#[test]
fn f2fs_overwrite_in_reused_segments_interrupted_anywhere() {
    let Some(img) = Image::new("cut-ssr", 48, &["-O", "extra_attr,inode_checksum"]) else {
        return;
    };
    {
        let mut fs = img.open_rw();
        // Fill, then punch holes into every segment.
        let mut k = 0;
        loop {
            let d = pattern(64 << 10, k as u8);
            if fs
                .write_from(&format!("/p{k}"), d.len() as u64, &mut Cursor::new(&d))
                .is_err()
            {
                break;
            }
            k += 1;
        }
        for j in (0..k).step_by(2) {
            fs.delete(&format!("/p{j}"), false).expect("punch");
        }
    }
    img.assert_clean("holes");
    let old = engine_tree(&*img.open_ro());
    let victim = old.keys().find(|k| k.starts_with("/p")).unwrap().clone();
    let data = pattern(90 << 10, 77);
    let mut new = old.clone();
    new.insert(victim.clone(), ('-', data.clone()));
    let n = cut_everywhere(
        &img,
        "SSR overwrite",
        |fs| {
            fs.write_from(&victim, data.len() as u64, &mut Cursor::new(&data))
                .is_ok()
        },
        either(old.clone(), new),
    );
    eprintln!("SSR overwrite: {n} writes");
}
