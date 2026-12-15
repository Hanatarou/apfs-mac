//! Compares what FreeBSD and Linux read on the images the engine wrote
//! (results of `tools/judge_ufs.sh`) with what the engine reads, and reads
//! back what the FreeBSD kernel wrote on them. Skipped unless
//! `UFS_JUDGE_RESULTS` names the judge's work folder.

use std::path::PathBuf;

use crate::ufs_util::*;

fn unpack(gz: &std::path::Path, tag: &str) -> Img {
    let raw = gunzip(&std::fs::read(gz).unwrap());
    let p = std::env::temp_dir().join(format!("rawfs-ufs-judge-{}-{tag}.img", std::process::id()));
    std::fs::write(&p, raw).unwrap();
    Img(p)
}

#[test]
fn ufs_judge_results() {
    let Ok(w) = std::env::var("UFS_JUDGE_RESULTS") else {
        eprintln!("skipping: UFS_JUDGE_RESULTS not set (tools/judge_ufs.sh)");
        return;
    };
    let w = PathBuf::from(w);
    let res = w.join("job/res");
    let mut freebsd = 0;
    let mut kernel = 0;
    let mut linux = 0;
    for entry in std::fs::read_dir(w.join("job/imgs")).unwrap() {
        let gz = entry.unwrap().path();
        let n = gz
            .file_name()
            .unwrap()
            .to_string_lossy()
            .trim_end_matches(".img.gz")
            .to_string();
        if n.starts_with("cut-") {
            continue;
        }
        let img = unpack(&gz, &n);
        let fs = open_ro(&img);
        // FreeBSD's view
        let text = std::fs::read_to_string(res.join(format!("{n}.manifest")))
            .unwrap_or_else(|_| panic!("{n}: no FreeBSD manifest"));
        let m = parse_manifest(&text);
        for it in &m.items {
            let path = it.path.as_str();
            let e = fs
                .lookup(path)
                .unwrap_or_else(|e| panic!("{n}: {path}: {e}"));
            assert_eq!(e.mode, it.mode, "{n}: {path}");
            assert_eq!(e.size, it.size, "{n}: {path}");
            assert_eq!(e.inode, it.ino, "{n}: {path}");
            if it.kind == "Regular File" && it.size < 256 << 20 && path != "/.sujournal" {
                assert_eq!(file_sha256(fs.as_ref(), path), it.sha256, "{n}: {path}");
            }
            if it.kind == "Symbolic Link" {
                let d = fs.read_file_all(path, 1 << 20).unwrap();
                assert_eq!(String::from_utf8_lossy(&d), it.link, "{n}: {path}");
            }
            freebsd += 1;
        }
        // Linux's view
        if let Ok(sums) = std::fs::read_to_string(w.join(format!("linux/res/{n}.sums"))) {
            for line in sums.lines() {
                let (p, h) = line.rsplit_once('|').unwrap();
                let q = p.trim_start_matches('.');
                assert_eq!(file_sha256(fs.as_ref(), q), h, "{n}: {p} (linux)");
                linux += 1;
            }
        }
        // What the FreeBSD kernel wrote afterwards
        let kw = res.join(format!("kw-{n}.img.gz"));
        if kw.exists() {
            let k = unpack(&kw, &format!("kw-{n}"));
            assert_clean(k.path(), &format!("kw-{n}"));
            let kfs = open_ro(&k);
            let z = kfs.read_file_all("/kernel-dir/zeros", 1 << 30).unwrap();
            assert!(z.len() == 20 << 16 && z.iter().all(|&b| b == 0), "{n}");
            assert!(
                kfs.read_file_all("/kernel-dir/copyright", 1 << 20)
                    .unwrap()
                    .len()
                    > 1000
            );
            assert!(kfs.lookup("/w/d0").is_err(), "{n}");
            kernel += 1;
        }
    }
    eprintln!(
        "judge: {freebsd} objects as FreeBSD sees them, {linux} files as Linux sees them, {kernel} images written on by the FreeBSD kernel"
    );
    assert!(freebsd > 0);
}
