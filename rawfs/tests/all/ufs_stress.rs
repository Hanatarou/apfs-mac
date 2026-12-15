//! Random operation sequences checked against a model and the checker, and
//! corrupted images that must give errors, never a panic or a hang.

use rawfscore::fs_engine::Engine;

use crate::ufs_roundtrip::{Model, content, verify};
use crate::ufs_util::*;

use crate::data::Rng;

fn random_ops(name: &str, seed: u64, rounds: usize) {
    let Some(img) = fixture(name) else { return };
    let mut rng = Rng(seed);
    let mut model = Model::new();
    let mut dirs = vec![String::new()];
    // Hard-linked names share one inode, so one content.
    let mut group: std::collections::HashMap<String, u32> = Default::default();
    let mut next_group = 1u32;
    for round in 0..rounds {
        {
            let mut fs = open_rw(&img);
            for _ in 0..40 {
                let files: Vec<String> = model
                    .iter()
                    .filter(|(_, v)| v.is_some())
                    .map(|(k, _)| k.clone())
                    .collect();
                match rng.below(7) {
                    0 | 1 => {
                        let d = &dirs[rng.pick(dirs.len())];
                        let p = format!("{d}/f{}", rng.below(60));
                        if model.get(&p).is_some_and(|v| v.is_none()) {
                            continue;
                        }
                        let n = [0, 1, 700, 5000, 40_000, 200_000][rng.below(6) as usize]
                            + rng.below(3000) as usize;
                        let data = content(n, rng.next() as u32);
                        fs.write_from(&p, n as u64, &mut &data[..]).unwrap();
                        if let Some(&g) = group.get(&p).filter(|_| model.contains_key(&p)) {
                            let same: Vec<String> = group
                                .iter()
                                .filter(|(k, v)| **v == g && model.contains_key(*k))
                                .map(|(k, _)| k.clone())
                                .collect();
                            for k in same {
                                model.insert(k, Some(data.clone()));
                            }
                        } else {
                            group.remove(&p);
                        }
                        model.insert(p, Some(data));
                    }
                    2 => {
                        let d = &dirs[rng.pick(dirs.len())];
                        let p = format!("{d}/d{}", rng.below(20));
                        if model.contains_key(&p) || dirs.len() > 40 {
                            continue;
                        }
                        fs.make_dir(&p).unwrap();
                        model.insert(p.clone(), None);
                        dirs.push(p);
                    }
                    3 if !files.is_empty() => {
                        let p = &files[rng.pick(files.len())];
                        fs.delete(p, false).unwrap();
                        model.remove(p);
                        group.remove(p);
                    }
                    4 if !files.is_empty() => {
                        let p = files[rng.pick(files.len())].clone();
                        let d = &dirs[rng.pick(dirs.len())];
                        let q = format!("{d}/r{}", rng.below(60));
                        if model.get(&q).is_some_and(|v| v.is_none()) || q == p {
                            continue;
                        }
                        fs.rename_over(&p, &q).unwrap();
                        let v = model.remove(&p).unwrap();
                        model.insert(q.clone(), v);
                        match group.remove(&p) {
                            Some(g) => group.insert(q, g),
                            None => group.remove(&q),
                        };
                    }
                    5 if !files.is_empty() => {
                        let p = files[rng.pick(files.len())].clone();
                        let q = format!("{p}-h{}", rng.below(1000));
                        if model.contains_key(&q) {
                            continue;
                        }
                        fs.hard_link(&p, &q).unwrap();
                        let v = model[&p].clone();
                        let g = *group.entry(p.clone()).or_insert_with(|| {
                            next_group += 1;
                            next_group
                        });
                        group.insert(q.clone(), g);
                        model.insert(q, v);
                    }
                    6 if dirs.len() > 1 => {
                        // remove a whole folder
                        let i = 1 + rng.below(dirs.len() as u64 - 1) as usize;
                        let d = dirs[i].clone();
                        fs.delete(&d, true).unwrap();
                        let pre = format!("{d}/");
                        model.retain(|k, _| *k != d && !k.starts_with(&pre));
                        dirs.retain(|x| *x != d && !x.starts_with(&pre));
                        group.retain(|k, _| model.contains_key(k));
                    }
                    _ => {}
                }
            }
            verify(fs.as_ref(), &model, &format!("{name} round {round}"));
        }
        assert_clean(img.path(), &format!("{name} round {round}"));
    }
    export(img.path(), &format!("stress-{name}"));
}

#[test]
fn ufs_stress_random_ufs2() {
    random_ops("e2b4k", 0x1234_5678_9abc_def1, 8);
}

#[test]
fn ufs_stress_random_ufs1() {
    random_ops("e1", 0x0fed_cba9_8765_4321, 6);
}

#[test]
fn ufs_stress_random_ufs2_no_su() {
    random_ops("e2", 0x5555_aaaa_1234_9999, 6);
}

/// Walks everything the engine can see, bounded.
fn walk(fs: &dyn Engine, p: &str, depth: u32, budget: &mut u32) {
    if depth > 20 || *budget == 0 {
        return;
    }
    *budget -= 1;
    let Ok(list) = fs.list(if p.is_empty() { "/" } else { p }) else {
        return;
    };
    for e in list.into_iter().take(200) {
        let q = format!("{p}/{}", e.name);
        let _ = fs.attributes(&q);
        let _ = fs.ownership(&q);
        if e.is_dir {
            walk(fs, &q, depth + 1, budget);
        } else {
            let _ = fs.read_file_all(&q, 1 << 22);
            let mut b = [0u8; 4096];
            let _ = fs.read_file(&q, e.size / 2, &mut b);
        }
    }
}

/// Random bytes flipped in the metadata areas: errors, never a panic.
#[test]
fn ufs_fuzzed_images() {
    for name in ["u2su", "u1b4k", "mk2be"] {
        let Some(img) = fixture(name) else { continue };
        let clean = img.bytes();
        let mut rng = Rng(0xC0FF_EE00 ^ name.len() as u64);
        for round in 0..60 {
            let mut b = clean.clone();
            // superblock, first groups and their inode blocks, directories
            for _ in 0..(1 + rng.below(40)) {
                let region = [65536u64, 0, 2 << 20][rng.below(3) as usize];
                let at = (region + rng.below(1 << 20)) as usize % b.len();
                b[at] = rng.next() as u8;
            }
            std::fs::write(img.path(), &b).unwrap();
            let src = rawfscore::disk::FileSource::open(img.s()).unwrap();
            if let Ok(fs) = rawfscore::fs_ufs::open(Box::new(src), 0, false) {
                let mut budget = 400;
                walk(fs.as_ref(), "", 0, &mut budget);
                let _ = fs.info();
            }
            let _ = round;
        }
    }
}
