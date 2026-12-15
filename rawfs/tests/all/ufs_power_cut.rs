//! Every operation interrupted after each of its writes: the checker must
//! find nothing worse than what `fsck_ffs -p` repairs silently, and the
//! tree must show the old or the new state. With `UFS_JUDGE_DIR` set,
//! every cut image is kept for FreeBSD's `fsck_ffs -p` (tools/judge_ufs.sh).

use std::path::Path;

use rawfscore::fs_engine::Engine;

use crate::ufs_roundtrip::content;
use crate::ufs_util::*;

fn cut_everywhere(
    img: &Img,
    what: &str,
    work: impl Fn(&mut dyn Engine) -> bool,
    judge: impl Fn(&dyn Engine, &str),
) -> usize {
    let copy = img.path().with_extension(format!("cut-{what}"));
    let last = crate::cut::until_done(what, 10_000, |cut, when| {
        let done = crate::cut::cut_round(img.path(), &copy, cut, open_cut, |fs| work(fs.as_mut()));
        let rep = assert_preen_ok(&copy, when);
        if done {
            assert!(rep.clean(), "{when}: finished but {:#?}", rep);
        }
        let src = rawfscore::disk::FileSource::open(copy.to_str().unwrap()).unwrap();
        let fs = rawfscore::fs_ufs::open(Box::new(src), 0, false).expect(when);
        judge(fs.as_ref(), when);
        export(
            &copy,
            &format!("cut-{}-{what}-{cut:03}", file_tag(img.path())),
        );
        done
    });
    let _ = std::fs::remove_file(copy);
    last + 1
}

fn file_tag(p: &Path) -> String {
    p.file_name()
        .unwrap()
        .to_string_lossy()
        .split('-')
        .nth(3)
        .unwrap_or("x")
        .to_string()
}

fn prepare(name: &str) -> Option<Img> {
    let img = fixture(name)?;
    let mut fs = open_rw(&img);
    fs.write_from("/keep", 70_000, &mut &content(70_000, 1)[..])
        .unwrap();
    fs.write_from("/f", 20_000, &mut &content(20_000, 2)[..])
        .unwrap();
    fs.write_from("/g", 300, &mut &content(300, 3)[..]).unwrap();
    fs.make_dir("/d").unwrap();
    fs.make_dir("/d/e").unwrap();
    fs.make_dir("/other").unwrap();
    // What fsck leaves on every real volume; without it a non-soft-updates
    // volume cannot be preened after a cut inside mkdir/rmdir.
    fs.make_dir("/lost+found").unwrap();
    fs.write_from("/other/t", 500, &mut &content(500, 9)[..])
        .unwrap();
    for i in 0..40 {
        fs.write_from(&format!("/d/{i:02}"), 3000, &mut &content(3000, 10 + i)[..])
            .unwrap();
    }
    fs.write_from("/d/e/x", 10, &mut &b"0123456789"[..])
        .unwrap();
    // A folder that ends exactly where its direct blocks end, full of
    // names of one file.
    fs.make_dir("/big").unwrap();
    let mut i = 0;
    loop {
        let e = fs.lookup("/big").unwrap();
        if e.size >= 12 * 4096 && i >= 900 {
            break;
        }
        fs.hard_link(
            "/keep",
            &format!("/big/{i:04}-padding-the-name-to-sixty-bytes-xxxxxxxxxxxxxxx"),
        )
        .unwrap();
        i += 1;
        assert!(i < 20000);
    }
    drop(fs);
    assert_clean(img.path(), name);
    Some(img)
}

fn one_of(fs: &dyn Engine, p: &str, choices: &[Option<Vec<u8>>], when: &str) {
    let got = fs.read_file_all(p, 1 << 30).ok();
    assert!(choices.contains(&got), "{when}: {p} is in neither state");
}

fn run_all(name: &str) {
    let Some(img) = prepare(name) else { return };
    let keep = Some(content(70_000, 1));
    let f_old = Some(content(20_000, 2));
    let f_new = Some(content(150_000, 4));
    let g = Some(content(300, 3));
    let t_old = Some(content(500, 9));
    let kept = |fs: &dyn Engine, when: &str| one_of(fs, "/keep", std::slice::from_ref(&keep), when);
    let mut total = 0;
    total += cut_everywhere(
        &img,
        "overwrite",
        |fs| {
            fs.write_from("/f", 150_000, &mut &content(150_000, 4)[..])
                .is_ok()
        },
        |fs, w| {
            kept(fs, w);
            one_of(fs, "/f", &[f_old.clone(), f_new.clone()], w);
        },
    );
    total += cut_everywhere(
        &img,
        "create",
        |fs| {
            fs.write_from("/new", 150_000, &mut &content(150_000, 4)[..])
                .is_ok()
        },
        |fs, w| {
            kept(fs, w);
            one_of(fs, "/new", &[None, f_new.clone()], w);
        },
    );
    total += cut_everywhere(
        &img,
        "mkdir",
        |fs| fs.make_dir("/nd").is_ok(),
        |fs, w| {
            kept(fs, w);
            if let Ok(e) = fs.lookup("/nd") {
                assert!(e.is_dir && fs.list("/nd").unwrap().is_empty(), "{w}");
            }
        },
    );
    total += cut_everywhere(
        &img,
        "delete",
        |fs| fs.delete("/f", false).is_ok(),
        |fs, w| {
            kept(fs, w);
            one_of(fs, "/f", &[None, f_old.clone()], w);
        },
    );
    total += cut_everywhere(
        &img,
        "rmtree",
        |fs| fs.delete("/d", true).is_ok(),
        |fs, w| {
            kept(fs, w);
            if fs.lookup("/d").is_ok() {
                for e in fs.list("/d").unwrap() {
                    if !e.is_dir {
                        let i: u32 = e.name.parse().unwrap();
                        one_of(
                            fs,
                            &format!("/d/{}", e.name),
                            &[Some(content(3000, 10 + i))],
                            w,
                        );
                    }
                }
            }
        },
    );
    total += cut_everywhere(
        &img,
        "rename-over",
        |fs| fs.rename_over("/g", "/f").is_ok(),
        |fs, w| {
            kept(fs, w);
            // Both names live in one directory chunk: one write decides.
            let f = fs.read_file_all("/f", 1 << 30).ok();
            let gg = fs.read_file_all("/g", 1 << 30).ok();
            assert!(
                (f == f_old && gg == g) || (f == g && gg.is_none()),
                "{w}: rename-over is not atomic"
            );
        },
    );
    // Different directories: the worst case is both names (one file with
    // two names and a matching link count), never neither.
    total += cut_everywhere(
        &img,
        "rename-over-across",
        |fs| fs.rename_over("/g", "/other/t").is_ok(),
        |fs, w| {
            kept(fs, w);
            let t = fs.read_file_all("/other/t", 1 << 30).ok();
            let gg = fs.read_file_all("/g", 1 << 30).ok();
            assert!(
                (t == t_old && gg == g) || (t == g && (gg.is_none() || gg == g)),
                "{w}: rename-over across folders is in neither state"
            );
        },
    );
    total += cut_everywhere(
        &img,
        "rename-across",
        |fs| fs.rename("/g", "/other/g2").is_ok(),
        |fs, w| {
            kept(fs, w);
            one_of(fs, "/other/g2", &[None, g.clone()], w);
        },
    );
    total += cut_everywhere(
        &img,
        "move-dir",
        |fs| fs.rename("/d/e", "/other/e").is_ok(),
        |fs, w| {
            kept(fs, w);
            let a = fs.lookup("/d/e/x").is_ok();
            let b = fs.lookup("/other/e/x").is_ok();
            assert!(a || b, "{w}: the folder vanished");
        },
    );
    total += cut_everywhere(
        &img,
        "links",
        |fs| {
            fs.hard_link("/keep", "/other/k").is_ok()
                && fs.symlink("/other/s", &"y".repeat(300)).is_ok()
        },
        |fs, w| {
            kept(fs, w);
            one_of(fs, "/other/k", &[None, keep.clone()], w);
        },
    );
    total += cut_everywhere(
        &img,
        "grow-dir",
        |fs| {
            (0..12).all(|i| {
                fs.hard_link(
                    "/g",
                    &format!("/other/n{i:03}-padding-the-name-a-bit-longer"),
                )
                .is_ok()
            })
        },
        kept,
    );
    total += cut_everywhere(
        &img,
        "grow-dir-indirect",
        |fs| {
            (0..12).all(|i| {
                fs.hard_link(
                    "/g",
                    &format!("/big/m{i:03}-padding-the-name-a-bit-longer-still"),
                )
                .is_ok()
            })
        },
        |fs, w| {
            kept(fs, w);
            assert!(fs.list("/big").unwrap().len() >= 900, "{w}");
        },
    );
    if name.starts_with("e2") {
        total += cut_everywhere(
            &img,
            "xattr",
            |fs| {
                fs.set_attribute("/keep", "user.a", Some(&[5u8; 5000]))
                    .is_ok()
            },
            |fs, w| {
                kept(fs, w);
                let a = fs.attributes("/keep").unwrap();
                assert!(
                    a.is_empty() || a == vec![("user.a".to_string(), vec![5u8; 5000])],
                    "{w}"
                );
            },
        );
    }
    eprintln!("{name}: {total} interrupted states checked");
}

#[test]
fn ufs_power_cut_ufs2_soft_updates() {
    run_all("e2tiny");
}

#[test]
fn ufs_power_cut_ufs1() {
    run_all("e1tiny");
}

#[test]
fn ufs_power_cut_ufs2_su_journal() {
    run_all("e2j");
}
