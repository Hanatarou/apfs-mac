//! Images for the kernel judge (tools/judge_f2fs.sh). These run only when
//! F2FS_JUDGE_DIR names the folder the judge works in.

use std::io::Cursor;
use std::path::PathBuf;

use rawfscore::disk::FileSource;
use rawfscore::fs_engine::Engine;

use crate::f2fs_util::*;

fn judge_dir() -> Option<PathBuf> {
    match std::env::var_os("F2FS_JUDGE_DIR") {
        Some(d) => Some(PathBuf::from(d)),
        None => {
            eprintln!("skipping: F2FS_JUDGE_DIR not set (tools/judge_f2fs.sh sets it)");
            None
        }
    }
}

fn mkfs(path: &std::path::Path, mib: u64, features: &str) {
    let f = std::fs::File::create(path).unwrap();
    f.set_len(mib << 20).unwrap();
    drop(f);
    let mut args = vec!["-q", "-f"];
    if !features.is_empty() {
        args.extend(["-O", features]);
    }
    args.push(path.to_str().unwrap());
    let (ok, text) = run("mkfs.f2fs", &args);
    assert!(ok, "{text}");
}

fn open_rw(path: &std::path::Path) -> Box<dyn Engine> {
    let src = FileSource::open_rw(path.to_str().unwrap()).unwrap();
    rawfscore::fs_f2fs::open(Box::new(src), 0, true).unwrap()
}

/// Writes `tree` through the engine, plus the extras the judge checks.
fn fill(fs: &mut dyn Engine, tree: &Tree) {
    for (k, (kind, data)) in tree {
        match kind {
            'd' => fs.make_dir(k).expect("mkdir"),
            'l' => fs
                .symlink(k, std::str::from_utf8(data).unwrap())
                .expect("symlink"),
            _ => fs
                .write_from(k, data.len() as u64, &mut Cursor::new(data))
                .expect("write"),
        }
    }
    fs.set_attribute("/small", "user.small", Some(b"value"))
        .unwrap();
    fs.set_attribute("/small", "user.big", Some(&pattern(3000, 1)))
        .unwrap();
    fs.set_attribute("/medium", "trusted.t", Some(b"trusted"))
        .unwrap();
    fs.make_dir("/extra").unwrap();
    fs.hard_link("/medium", "/extra/medium-hard").unwrap();
    fs.set_permissions("/inline-max", 0o640).unwrap();
    fs.set_owner("/inline-max", 1234, 5678).unwrap();
    fs.write_from("/extra/immutable", 3, &mut Cursor::new(b"imm"))
        .unwrap();
    fs.set_protection("/extra/immutable", true, false).unwrap();
}


#[test]
fn f2fs_judge_prepare() {
    let Some(dir) = judge_dir() else {
        return;
    };
    let tree_dir = dir.join("tree");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/make_test_images_f2fs.sh");
    let _ = std::fs::remove_dir_all(&tree_dir);
    let (ok, text) = run(
        "bash",
        &[
            script.to_str().unwrap(),
            "--tree",
            tree_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "{text}");
    let tree = host_tree(&tree_dir);
    for (name, features) in [
        (
            "judge-rich",
            "extra_attr,inode_checksum,sb_checksum,flexible_inline_xattr,inode_crtime,lost_found",
        ),
        ("judge-plain", ""),
        ("judge-comp", "extra_attr,compression,inode_checksum"),
    ] {
        let p = dir.join(format!("{name}.img"));
        mkfs(&p, 128, features);
        let mut fs = open_rw(&p);
        fill(&mut *fs, &tree);
        drop(fs);
        fsck_path(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    // Churned: many rewrites on a small volume, so that SSR and segment
    // reuse are part of what the kernel sees.
    let p = dir.join("judge-churn.img");
    mkfs(&p, 128, "extra_attr,inode_checksum,flexible_inline_xattr");
    let mut fs = open_rw(&p);
    for round in 0..8u8 {
        for k in 0..30 {
            let d = pattern(((k * 7919 + round as usize * 1301) % 700) * 1000, round);
            fs.write_from(&format!("/c{k}"), d.len() as u64, &mut Cursor::new(&d))
                .unwrap();
        }
    }
    let i = fs.info();
    eprintln!(
        "churned: {} of {} blocks free",
        i.free_blocks, i.block_count
    );
    fill(&mut *fs, &tree);
    drop(fs);
    fsck_path(&p).unwrap();
    // Power cuts in the middle of an overwrite of /big: the kernel must
    // see the old or the new content.
    let base = dir.join("cut-base.img");
    mkfs(&base, 64, "extra_attr,inode_checksum");
    let old = pattern(3 << 20, 1);
    let new = pattern((3 << 20) + 777, 2);
    let mut fs = open_rw(&base);
    fs.write_from("/big", old.len() as u64, &mut Cursor::new(&old))
        .unwrap();
    drop(fs);
    std::fs::write(dir.join("cut-old"), &old).unwrap();
    std::fs::write(dir.join("cut-new"), &new).unwrap();
    let mut cut = 0;
    loop {
        let p = dir.join(format!("cut-{cut}.img"));
        std::fs::copy(&base, &p).unwrap();
        let src = crate::cut::cut_source(&p, cut);
        let mut fs = rawfscore::fs_f2fs::open(Box::new(src), 0, true).unwrap();
        let done = fs
            .write_from("/big", new.len() as u64, &mut Cursor::new(&new))
            .is_ok();
        drop(fs);
        fsck_path(&p).unwrap();
        if done {
            break;
        }
        cut += 1;
    }
    let _ = std::fs::remove_file(base);
}

/// After the kernel copied the tree into /kcopy of each image, the engine
/// must read the kernel's writes back.
#[test]
fn f2fs_judge_readback() {
    let Some(dir) = judge_dir() else {
        return;
    };
    let tree_dir = dir.join("tree");
    if !tree_dir.exists() {
        eprintln!("skipping: run f2fs_judge_prepare first");
        return;
    }
    let tree = host_tree(&tree_dir);
    for name in ["judge-rich", "judge-plain", "judge-comp", "judge-churn"] {
        let p = dir.join(format!("{name}.img"));
        let src = FileSource::open(p.to_str().unwrap()).unwrap();
        let fs = rawfscore::fs_f2fs::open(Box::new(src), 0, false).unwrap();
        let got = engine_tree(&*fs);
        let mut kcopy = Tree::new();
        for (k, v) in &got {
            if let Some(rest) = k.strip_prefix("/kcopy")
                && !rest.is_empty()
            {
                kcopy.insert(rest.to_string(), v.clone());
            }
        }
        assert_same(&tree, &kcopy, &format!("{name}: the kernel's copy"));
        assert!(!got.contains_key("/deep0"), "{name}: the kernel's delete");
        assert_eq!(
            fs.read_file_all("/kernel-note", 100).unwrap(),
            b"written by linux\n"
        );
        eprintln!("{name}: the engine reads the kernel's writes back");
    }
}
