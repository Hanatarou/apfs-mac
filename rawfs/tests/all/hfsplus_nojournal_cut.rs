//! Evidence for refusing HFS+ volumes without a journal. A journaled
//! transaction ends with its blocks written "home" in place. On a volume
//! without a journal the engine would have to do exactly that, with no log
//! to finish or undo it. This test takes every power-cut state of a
//! journaled write, throws the journal away (journaled bit cleared in both
//! volume headers, as if the volume never had one) and lets `fsck.hfsplus
//! -f -n` judge the in-place state. It reports how many states are damaged;
//! the assertion is that damage exists, which is why those volumes stay
//! read-only.

use crate::hfsplus_util::{Image, open_cut, pattern, run};
use rawfscore::fs_engine::Engine;

fn strip_journal(path: &std::path::Path) {
    let mut d = std::fs::read(path).unwrap();
    let n = d.len();
    for off in [1024usize, n - 1024] {
        let a = u32::from_be_bytes(d[off + 4..off + 8].try_into().unwrap()) & !0x2000;
        d[off + 4..off + 8].copy_from_slice(&a.to_be_bytes());
    }
    std::fs::write(path, d).unwrap();
}

fn survey(img: &Image, what: &str, work: impl Fn(&mut dyn Engine) -> bool) -> (usize, usize) {
    let copy = img.path().with_extension("nj");
    let mut states = 0;
    let mut bad = 0;
    let mut first_bad = None;
    for cut in 0.. {
        std::fs::copy(img.path(), &copy).unwrap();
        let done = {
            let mut fs = open_cut(&copy, cut);
            work(&mut fs)
        };
        strip_journal(&copy);
        let Some((ok, text)) = run("fsck.hfsplus", &["-f", "-n", copy.to_str().unwrap()]) else {
            eprintln!("skipping: fsck.hfsplus not installed");
            return (0, 0);
        };
        states += 1;
        if !(ok && text.contains("appears to be OK")) {
            bad += 1;
            if first_bad.is_none() {
                let errs: Vec<&str> = text
                    .lines()
                    .filter(|l| {
                        !l.starts_with("** ")
                            && !l.contains("Executing")
                            && !l.contains("volume name")
                    })
                    .take(4)
                    .collect();
                first_bad = Some((cut, errs.join(" | ")));
            }
        }
        if done {
            break;
        }
        assert!(cut < 100_000);
    }
    let _ = std::fs::remove_file(&copy);
    eprintln!("{what}: {states} in-place states, {bad} damaged; first: {first_bad:?}");
    (states, bad)
}

#[test]
fn hfsplus_without_journal_in_place_states_are_damaged() {
    let Some(img) = Image::new("nojcut", 32, &["-J", "-v", "Cut"]) else {
        return;
    };
    {
        let mut fs = img.open(true);
        fs.make_dir("/d").unwrap();
        for i in 0..150 {
            fs.write_from(&format!("/d/entry-{i:03}"), 5, &mut &b"small"[..])
                .unwrap();
        }
        fs.write_from("/f", 100_000, &mut &pattern(100_000, 1)[..])
            .unwrap();
    }
    let mut total = 0;
    let mut bad = 0;
    for (what, f) in [
        ("create in a full catalog node (split)", 0),
        ("rename", 1),
        ("delete tree", 2),
        ("overwrite", 3),
    ] {
        let (s, b) = survey(&img, what, |fs| match f {
            0 => fs.write_from("/d/entry-0755", 1, &mut &b"n"[..]).is_ok(),
            1 => fs.rename("/f", "/d/moved").is_ok(),
            2 => fs.delete("/d", true).is_ok(),
            _ => fs
                .write_from("/f", 50_000, &mut &pattern(50_000, 2)[..])
                .is_ok(),
        });
        total += s;
        bad += b;
    }
    eprintln!("without a journal: {bad} of {total} in-place states fail fsck.hfsplus");
    if total > 0 {
        assert!(
            bad * 2 > total,
            "the in-place states are not damaged any more?"
        );
    }
}
