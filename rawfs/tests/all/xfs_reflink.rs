//! XFS volumes with reflink (the default of a current mkfs.xfs): files whose
//! extents are shared with other files (made by the kernel with
//! `cp --reflink`) can be overwritten, replaced, renamed over and deleted
//! without disturbing the files that share them; xfs_repair -n is the judge
//! (refcount btree, rmap btree and free-space counters must stay exact).

use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

const A_B: &str = "8dd817d7ce4ac753cddab42154305a9e311ab9f4e28efc0c24080191db7bc973";
const C: &str = "81f47fa7d127ce7b6b442258a3b894d47d81fd643bbba1ed763151081629cb41";

fn sha_of(fs: &dyn Engine, p: &str) -> Option<String> {
    fs.read_file_all(p, 1 << 30).ok().map(|d| sha(&d))
}

fn put(fs: &mut dyn Engine, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

#[test]
fn xfs_reflink_shared_extents_survive_changes() {
    if !have_repair() {
        return;
    }
    let Some(base) = Img::fixture("xfs-v5.img") else {
        return;
    };
    repair_ok(base.path(), "fixture");
    {
        let fs = base.open_ro();
        assert_eq!(sha_of(&fs, "/reflink-a").as_deref(), Some(A_B), "fixture a");
    }
    let steps: Vec<(&str, Box<dyn Fn(&mut dyn Engine)>)> = vec![
        (
            "delete a",
            Box::new(|fs| fs.delete("/reflink-a", false).unwrap()),
        ),
        (
            "overwrite b with less",
            Box::new(|fs| put(fs, "/reflink-b", &vec![9u8; 300_000])),
        ),
        (
            "overwrite a with more",
            Box::new(|fs| put(fs, "/reflink-a", &vec![7u8; 3_000_000])),
        ),
        (
            "rename b over c",
            Box::new(|fs| fs.rename_over("/reflink-b", "/reflink-c").unwrap()),
        ),
        (
            "rename c over a",
            Box::new(|fs| fs.rename_over("/reflink-c", "/reflink-a").unwrap()),
        ),
        (
            "delete all three",
            Box::new(|fs| {
                for n in ["a", "b", "c"] {
                    fs.delete(&format!("/reflink-{n}"), false).unwrap();
                }
            }),
        ),
    ];
    for (what, step) in &steps {
        let img = base.copy_to("rl");
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{what}: not writable: {:?}", fs.warnings());
        step(&mut fs);
        drop(fs);
        repair_ok(img.path(), what);
        let fs = img.open_ro();
        match *what {
            "delete a" => {
                assert_eq!(sha_of(&fs, "/reflink-b").as_deref(), Some(A_B), "{what}");
                assert_eq!(sha_of(&fs, "/reflink-c").as_deref(), Some(C), "{what}");
            }
            "overwrite b with less" => {
                assert_eq!(sha_of(&fs, "/reflink-a").as_deref(), Some(A_B), "{what}");
                assert_eq!(sha_of(&fs, "/reflink-c").as_deref(), Some(C), "{what}");
                assert_eq!(sha_of(&fs, "/reflink-b"), Some(sha(&vec![9u8; 300_000])));
            }
            "overwrite a with more" => {
                assert_eq!(sha_of(&fs, "/reflink-b").as_deref(), Some(A_B), "{what}");
                assert_eq!(sha_of(&fs, "/reflink-c").as_deref(), Some(C), "{what}");
            }
            "rename b over c" => {
                assert_eq!(sha_of(&fs, "/reflink-a").as_deref(), Some(A_B), "{what}");
                assert_eq!(sha_of(&fs, "/reflink-c").as_deref(), Some(A_B), "{what}");
                assert!(sha_of(&fs, "/reflink-b").is_none());
            }
            "rename c over a" => {
                assert_eq!(sha_of(&fs, "/reflink-a").as_deref(), Some(C), "{what}");
                assert_eq!(sha_of(&fs, "/reflink-b").as_deref(), Some(A_B), "{what}");
            }
            _ => {
                for n in ["a", "b", "c"] {
                    assert!(sha_of(&fs, &format!("/reflink-{n}")).is_none(), "{what}");
                }
            }
        }
    }
}

/// Writes that free or split shared extents, cut at sampled points (about
/// 30 per step, always the first and the last ones): after the log is
/// replayed xfs_repair is clean (refcount and rmap btrees exact) and the
/// three files hold either their old or their new content.
#[test]
fn xfs_reflink_cut_everywhere() {
    if !have_repair() {
        return;
    }
    let Some(shared) = Img::fixture("xfs-v5.img") else {
        return;
    };
    // The fixture copy is named after the process: tests running side by
    // side would delete each other's, so work on a private one.
    let base = shared.copy_to("rlbase");
    type Step = (&'static str, fn(&mut dyn Engine));
    let steps: [Step; 3] = [
        ("overwrite b with less", |fs| {
            put(fs, "/reflink-b", &vec![9u8; 300_000])
        }),
        ("delete a", |fs| fs.delete("/reflink-a", false).unwrap()),
        ("rename c over a", |fs| {
            fs.rename_over("/reflink-c", "/reflink-a").unwrap()
        }),
    ];
    let state = |fs: &dyn Engine| -> (Option<String>, Option<String>, Option<String>) {
        (
            sha_of(fs, "/reflink-a"),
            sha_of(fs, "/reflink-b"),
            sha_of(fs, "/reflink-c"),
        )
    };
    let old = (
        Some(A_B.to_string()),
        Some(A_B.to_string()),
        Some(C.to_string()),
    );
    for (what, step) in steps {
        // The writes the whole step takes.
        let total = {
            let img = base.copy_to("rlc");
            let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut n = 0;
            loop {
                let probe = base.copy_to("rlp");
                let done = {
                    let mut fs = open_cut(probe.path(), n);
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        step(&mut fs);
                    }));
                    r.is_ok()
                };
                drop(probe);
                if done {
                    break;
                }
                n += 1;
                assert!(n < 400, "{what}: never completes");
            }
            let _ = (img, count);
            n
        };
        let stride = (total / 30).max(1);
        let mut points: Vec<usize> = (0..total).step_by(stride).collect();
        points.push(total);
        let mut seen_new = false;
        for cut in points {
            let img = base.copy_to("rlx");
            {
                let mut fs = open_cut(img.path(), cut);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step(&mut fs)));
            }
            {
                let mut fs = img.open_rw();
                fs.recover_log()
                    .unwrap_or_else(|e| panic!("{what} cut {cut}: replay: {e}"));
            }
            repair_ok(img.path(), &format!("{what}: cut after {cut} writes"));
            let fs = img.open_ro();
            let now = state(&fs);
            if now != old {
                seen_new = true;
                match what {
                    "overwrite b with less" => {
                        assert_eq!(now.0, old.0, "{what} cut {cut}");
                        assert_eq!(now.2, old.2, "{what} cut {cut}");
                        assert_eq!(now.1, Some(sha(&vec![9u8; 300_000])), "{what} cut {cut}");
                    }
                    "delete a" => {
                        assert_eq!((now.0, now.1, now.2), (None, old.1.clone(), old.2.clone()))
                    }
                    _ => assert_eq!((now.0, now.1, now.2), (old.2.clone(), old.1.clone(), None)),
                }
            }
        }
        assert!(
            seen_new || total == 0,
            "{what}: the new state never appeared"
        );
        eprintln!("{what}: {total} writes, stride {stride}");
    }
}
