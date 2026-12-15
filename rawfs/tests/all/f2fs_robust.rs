//! F2FS robustness: long random sequences of changes checked by fsck.f2fs,
//! and damaged images that must never make the engine panic or hang.

use std::io::Cursor;
use std::sync::mpsc;
use std::time::Duration;

use rawfscore::disk::FileSource;
use rawfscore::fs_engine::Engine;

use crate::f2fs_roundtrip::{model_remove, model_rename, verify};
use crate::f2fs_util::*;

use crate::data::Rng;

#[test]
fn f2fs_random_changes_stay_consistent() {
    for (seed, features) in [
        (1u64, ""),
        (
            7,
            "extra_attr,inode_checksum,flexible_inline_xattr,inode_crtime,sb_checksum",
        ),
    ] {
        let Some(img) = Image::new(
            &format!("rand{seed}"),
            96,
            &["-O", features][..if features.is_empty() { 0 } else { 2 }],
        ) else {
            return;
        };
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut model = engine_tree(&*img.open_ro());
        let mut fs = img.open_rw();
        let sizes = [
            0u64,
            1,
            50,
            3000,
            3500,
            4096,
            9000,
            70_000,
            900_000,
            4 << 20,
        ];
        for step in 0..400 {
            let dirs: Vec<String> = std::iter::once(String::new())
                .chain(
                    model
                        .iter()
                        .filter(|(_, v)| v.0 == 'd')
                        .map(|(k, _)| k.clone()),
                )
                .collect();
            let files: Vec<String> = model
                .iter()
                .filter(|(_, v)| v.0 == '-')
                .map(|(k, _)| k.clone())
                .collect();
            let dir = dirs[rng.pick(dirs.len())].clone();
            let name = format!("{dir}/n{}", rng.below(60));
            let exists = model.contains_key(&name);
            match rng.below(10) {
                0..=3 => {
                    let n = sizes[rng.pick(sizes.len())] + rng.below(100);
                    let data = pattern(n as usize, step as u8);
                    let r = fs.write_from(&name, n, &mut Cursor::new(&data));
                    if let Err(e) = &r
                        && e.to_string().contains("free space")
                    {
                        // A full volume: the refusal changed nothing.
                        continue;
                    }
                    if !exists || model[&name].0 == '-' {
                        r.unwrap_or_else(|e| panic!("step {step}: write {name}: {e}"));
                        // Every name of the inode sees the new content.
                        let ino = fs.lookup(&name).expect("lookup").inode;
                        for f in &files {
                            if fs.lookup(f).expect("lookup").inode == ino {
                                model.insert(f.clone(), ('-', data.clone()));
                            }
                        }
                        model.insert(name, ('-', data));
                    } else {
                        assert!(r.is_err());
                    }
                }
                4 => {
                    let r = fs.make_dir(&name);
                    if exists {
                        assert!(r.is_err());
                    } else {
                        r.unwrap_or_else(|e| panic!("step {step}: mkdir {name}: {e}"));
                        model.insert(name, ('d', Vec::new()));
                    }
                }
                5 if !files.is_empty() => {
                    let f = &files[rng.pick(files.len())];
                    fs.delete(f, false)
                        .unwrap_or_else(|e| panic!("step {step}: delete {f}: {e}"));
                    model_remove(&mut model, f);
                }
                6 if dirs.len() > 1 && rng.below(4) == 0 => {
                    let d = &dirs[1 + rng.below(dirs.len() as u64 - 1) as usize];
                    fs.delete(d, true)
                        .unwrap_or_else(|e| panic!("step {step}: rm -r {d}: {e}"));
                    model_remove(&mut model, d);
                }
                7 if !files.is_empty() => {
                    let f = files[rng.pick(files.len())].clone();
                    let target_is_dir = exists && model[&name].0 == 'd';
                    let same = exists
                        && !target_is_dir
                        && fs.lookup(&f).expect("lookup").inode
                            == fs.lookup(&name).expect("lookup").inode;
                    let r = fs.rename_over(&f, &name);
                    if same {
                        // Two names of one inode: POSIX rename does nothing.
                        r.unwrap_or_else(|e| panic!("step {step}: rename {f} {name}: {e}"));
                    } else if target_is_dir || f == name {
                        let _ = r;
                        if f != name && r.is_ok() {
                            panic!("step {step}: rename {f} over a folder {name}");
                        }
                    } else {
                        r.unwrap_or_else(|e| panic!("step {step}: rename {f} {name}: {e}"));
                        model_rename(&mut model, &f, &name);
                    }
                }
                8 if !files.is_empty() && !exists => {
                    let f = &files[rng.pick(files.len())];
                    fs.hard_link(f, &name)
                        .unwrap_or_else(|e| panic!("step {step}: link {f} {name}: {e}"));
                    let v = model[f].clone();
                    model.insert(name, v);
                }
                9 if !exists => {
                    let to = "t".repeat(rng.below(200) as usize + 1);
                    fs.symlink(&name, &to)
                        .unwrap_or_else(|e| panic!("step {step}: symlink {name}: {e}"));
                    model.insert(name, ('l', to.into_bytes()));
                }
                _ if !files.is_empty() => {
                    let f = &files[rng.pick(files.len())];
                    let v = pattern(rng.below(400) as usize, 3);
                    fs.set_attribute(f, &format!("user.a{}", rng.below(5)), Some(&v))
                        .unwrap_or_else(|e| panic!("step {step}: xattr {f}: {e}"));
                    fs.set_permissions(f, (rng.below(0o777) as u16) | 0o400)
                        .unwrap_or_else(|e| panic!("step {step}: chmod {f}: {e}"));
                }
                _ => {}
            }
            // Hard links share content: rewrite the model for every name
            // of a rewritten inode by re-reading names that are files.
            if step % 25 == 24 {
                drop(fs);
                resync_links(&img, &mut model);
                verify(&img, &model, &format!("seed {seed} step {step}"));
                fs = img.open_rw();
            }
        }
        drop(fs);
        resync_links(&img, &mut model);
        verify(&img, &model, &format!("seed {seed} end"));
    }
}

/// Writes through one name of a hard-linked file change all its names; the
/// model keeps contents per name, so take file contents from the volume
/// for names that share an inode with another.
fn resync_links(img: &Image, model: &mut Tree) {
    let fs = img.open_ro();
    let mut by_ino: std::collections::HashMap<u32, Vec<String>> = Default::default();
    for (k, v) in model.iter() {
        if v.0 == '-' {
            let e = fs.lookup(k).expect("lookup");
            by_ino.entry(e.inode).or_default().push(k.clone());
        }
    }
    for names in by_ino.values().filter(|n| n.len() > 1) {
        let data = fs.read_file_all(&names[0], 1 << 30).expect("read");
        for n in names {
            model.insert(n.clone(), ('-', data.clone()));
        }
    }
}

/// Walks the whole tree within bounds; errors are fine, panics are not.
fn walk(fs: &dyn Engine, dir: &str, depth: usize, budget: &mut usize) {
    if depth > 40 || *budget == 0 {
        return;
    }
    let Ok(list) = fs.list(if dir.is_empty() { "/" } else { dir }) else {
        return;
    };
    for e in list.into_iter().take(5000) {
        *budget = budget.saturating_sub(1);
        if *budget == 0 {
            return;
        }
        let p = format!("{dir}/{}", e.name);
        if e.is_dir {
            walk(fs, &p, depth + 1, budget);
        } else {
            let _ = fs.read_file_all(&p, 1 << 22);
            let _ = fs.attributes(&p);
            let mut buf = [0u8; 100];
            let _ = fs.read_file(&p, e.size / 2, &mut buf);
        }
    }
}

#[test]
fn f2fs_damaged_images_never_panic() {
    let src = temp_dir("fuzz-src");
    make_host_tree(&src);
    // Keep the image small: drop the huge files.
    let _ = std::fs::remove_file(src.join("big"));
    let _ = std::fs::remove_file(src.join("sparse"));
    let Some(img) = Image::new(
        "fuzz",
        40,
        &[
            "-O",
            "extra_attr,inode_checksum,flexible_inline_xattr,inode_crtime",
        ],
    ) else {
        return;
    };
    {
        // Fill it through the engine, so that every structure is in use.
        let mut fs = img.open_rw();
        let tree = host_tree(&src);
        for (k, (kind, data)) in &tree {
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
        fs.set_attribute("/small", "user.x", Some(&[1; 3000]))
            .expect("xattr");
    }
    img.assert_clean("fuzz base");
    let base = std::fs::read(img.path()).unwrap();
    let _ = std::fs::remove_dir_all(&src);
    // Blocks that hold metadata: everything before the main area, plus
    // the node blocks found by a scan for node footers.
    let main = u32::from_le_bytes(base[1024 + 0x5C..1024 + 0x60].try_into().unwrap()) as usize;
    let mut meta: Vec<usize> = (0..main).collect();
    for b in main..base.len() / 4096 {
        let blk = &base[b * 4096..(b + 1) * 4096];
        let nid = u32::from_le_bytes(blk[4072..4076].try_into().unwrap());
        let ino = u32::from_le_bytes(blk[4076..4080].try_into().unwrap());
        if nid != 0 && ino != 0 && nid < 100_000 && ino < 100_000 {
            meta.push(b);
        }
    }
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let path = img.path().with_extension("fuzz");
    for case in 0..1500 {
        let mut damaged = base.clone();
        let flips = 1 + rng.below(8);
        for _ in 0..flips {
            let b = meta[rng.pick(meta.len())];
            let at = b * 4096 + rng.below(4096) as usize;
            match rng.below(3) {
                0 => damaged[at] ^= 1 << rng.below(8),
                1 => damaged[at] = 0xFF,
                _ => damaged[at] = rng.next() as u8,
            }
        }
        std::fs::write(&path, &damaged).unwrap();
        let p = path.clone();
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let src = FileSource::open_rw(p.to_str().unwrap()).expect("open");
            if let Ok(mut fs) = rawfscore::fs_f2fs::open(Box::new(src), 0, true) {
                let _ = fs.info();
                let mut budget = 20_000;
                walk(&*fs, "", 0, &mut budget);
                if case % 3 == 0 {
                    let _ = fs.write_from("/fz", 5000, &mut Cursor::new(vec![1u8; 5000]));
                    let _ = fs.make_dir("/fzd");
                    let _ = fs.delete("/deep", true);
                    let _ = fs.rename("/small", "/fzd/small");
                }
            }
            let _ = tx.send(());
        });
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let r = worker.join();
                panic!("case {case}: the engine panicked: {r:?}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("case {case}: the engine hangs"),
        }
        worker.join().expect("worker");
    }
    let _ = std::fs::remove_file(&path);
}
