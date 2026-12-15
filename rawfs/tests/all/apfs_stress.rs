//! APFS under random operation sequences (checked against a model and by
//! apfsck) and on damaged containers (no panic, no hang).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use rawfscore::disk::FileSource;
use rawfscore::fs_apfs::ApfsFs;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{Scratch, fsck, open_ro, open_rw};
use crate::apfs_roundtrip::pattern;

use crate::data::{Node, Rng};

fn write(fs: &mut ApfsFs, path: &str, data: &[u8]) -> rawfscore::fs_core::Result<()> {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
}

/// Compares the whole volume with the model.
fn verify(fs: &ApfsFs, model: &BTreeMap<String, Node>, when: &str) {
    for (p, n) in model {
        match n {
            Node::Dir => assert!(fs.lookup(p).unwrap().is_dir, "{when}: {p}"),
            Node::File(d) => assert!(fs.read_file_all(p, 1 << 26).unwrap() == *d, "{when}: {p}"),
            Node::Link(t) => assert_eq!(
                fs.read_file_all(p, 4096).unwrap(),
                t.as_bytes(),
                "{when}: {p}"
            ),
        }
    }
    // Nothing more than the model either.
    let mut stack = vec!["".to_string()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        for e in fs.list(if d.is_empty() { "/" } else { &d }).unwrap() {
            let p = format!("{d}/{}", e.name);
            assert!(model.contains_key(&p), "{when}: unexpected {p}");
            seen += 1;
            if e.is_dir {
                stack.push(p);
            }
        }
    }
    assert_eq!(seen, model.len(), "{when}");
}

fn random_ops(variant: &str, opts: &[&str], seed: u64, ops: usize) {
    let Some(img) = Scratch::new(&format!("stress-{variant}"), 128, opts) else {
        return;
    };
    let p = img.path();
    let mut rng = Rng(seed);
    let mut model: BTreeMap<String, Node> = BTreeMap::new();
    let mut linked: std::collections::HashSet<String> = Default::default();
    let mut fs = open_rw(p);
    for step in 0..ops {
        let dirs: Vec<String> = std::iter::once(String::new())
            .chain(
                model
                    .iter()
                    .filter(|(_, n)| **n == Node::Dir)
                    .map(|(k, _)| k.clone()),
            )
            .collect();
        let files: Vec<String> = model
            .iter()
            .filter(|(_, n)| matches!(n, Node::File(_)))
            .map(|(k, _)| k.clone())
            .collect();
        let dir = dirs[rng.pick(dirs.len())].clone();
        let fresh = format!("{dir}/n{}", rng.below(1000));
        let what = rng.below(10);
        let r = match what {
            0 | 1 => {
                let len = match rng.below(4) {
                    0 => 0,
                    1 => rng.below(5000),
                    2 => rng.below(300_000),
                    _ => rng.below(2 << 20),
                } as usize;
                let data = pattern(len, rng.next());
                let target = if !files.is_empty() && rng.below(2) == 0 {
                    files[rng.pick(files.len())].clone()
                } else {
                    fresh.clone()
                };
                if linked.contains(&target)
                    || model
                        .get(&target)
                        .is_some_and(|n| !matches!(n, Node::File(_)))
                {
                    continue;
                }
                let r = write(&mut fs, &target, &data);
                if r.is_ok() {
                    model.insert(target.clone(), Node::File(data));
                }
                (
                    format!("write {target}"),
                    r.is_ok() || model.contains_key(&target),
                )
            }
            2 => {
                let r = fs.make_dir(&fresh);
                let ok = r.is_ok() == !model.contains_key(&fresh);
                if r.is_ok() {
                    model.insert(fresh.clone(), Node::Dir);
                }
                (format!("mkdir {fresh}"), ok)
            }
            3 if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                let r = fs.delete(&f, false);
                model.remove(&f);
                linked.remove(&f);
                (format!("delete {f}"), r.is_ok())
            }
            4 if dirs.len() > 1 => {
                let d = dirs[1 + rng.below(dirs.len() as u64 - 1) as usize].clone();
                let r = fs.delete(&d, true);
                let pre = format!("{d}/");
                model.retain(|k, _| *k != d && !k.starts_with(&pre));
                linked.retain(|k| *k != d && !k.starts_with(&pre));
                (format!("delete tree {d}"), r.is_ok())
            }
            5 if !model.is_empty() => {
                let keys: Vec<&String> = model.keys().collect();
                let from = keys[rng.pick(keys.len())].clone();
                if linked.contains(&from) && linked.contains(&fresh) {
                    continue;
                }
                let r = fs.rename_over(&from, &fresh);
                let into_itself = fresh.starts_with(&format!("{from}/"));
                let target = model.get(&fresh).cloned();
                let src = model[&from].clone();
                let expect = !into_itself
                    && match (&src, &target) {
                        (_, None) => true,
                        (Node::Dir, Some(Node::Dir)) => {
                            let pre = format!("{fresh}/");
                            !model.keys().any(|k| k.starts_with(&pre))
                        }
                        (Node::Dir, Some(_)) | (_, Some(Node::Dir)) => false,
                        _ => true,
                    };
                if r.is_ok() {
                    let pre = format!("{from}/");
                    let moved: Vec<(String, Node)> = model
                        .iter()
                        .filter(|(k, _)| **k == from || k.starts_with(&pre))
                        .map(|(k, v)| (format!("{fresh}{}", &k[from.len()..]), v.clone()))
                        .collect();
                    model.retain(|k, _| *k != from && !k.starts_with(&pre));
                    model.remove(&fresh);
                    linked.remove(&fresh);
                    let relinked: Vec<String> = linked
                        .iter()
                        .filter(|k| **k == from || k.starts_with(&pre))
                        .cloned()
                        .collect();
                    for k in relinked {
                        linked.remove(&k);
                        linked.insert(format!("{fresh}{}", &k[from.len()..]));
                    }
                    model.extend(moved);
                }
                (format!("rename {from} {fresh}"), r.is_ok() == expect)
            }
            6 if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                let r = fs.hard_link(&f, &fresh);
                let ok = r.is_ok() == !model.contains_key(&fresh);
                if r.is_ok() {
                    // Both names show the same data; the model keeps copies
                    // and so never overwrites linked files later.
                    let d = model[&f].clone();
                    model.insert(fresh.clone(), d);
                    linked.insert(f.clone());
                    linked.insert(fresh.clone());
                }
                (format!("link {f} {fresh}"), ok)
            }
            7 => {
                let t = format!("target-{}", rng.below(100));
                let r = fs.symlink(&fresh, &t);
                let ok = r.is_ok() == !model.contains_key(&fresh);
                if r.is_ok() {
                    model.insert(fresh.clone(), Node::Link(t));
                }
                (format!("symlink {fresh}"), ok)
            }
            8 if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                let v = pattern(rng.below(8000) as usize, rng.next());
                let r = fs.set_attribute(&f, &format!("user.a{}", rng.below(3)), Some(&v));
                (format!("xattr {f}"), r.is_ok())
            }
            _ if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                let r = fs.set_permissions(&f, 0o600 + rng.below(0o100) as u16);
                (format!("chmod {f}"), r.is_ok())
            }
            _ => ("nothing".into(), true),
        };
        assert!(
            r.1,
            "{variant} step {step}: {} gave an unexpected result",
            r.0
        );
        if step % 60 == 59 {
            drop(fs);
            fsck(p, &format!("{variant} step {step}"));
            verify(&open_ro(p), &model, &format!("{variant} step {step}"));
            fs = open_rw(p);
        }
    }
    drop(fs);
    fsck(p, &format!("{variant} end"));
    verify(&open_ro(p), &model, &format!("{variant} end"));
}

#[test]
fn apfs_random_operations() {
    random_ops("ci", &[], 0x1234_5678_9abc_def1, 300);
    random_ops("cs", &["-s"], 0x0fed_cba9_8765_4321, 300);
}

#[test]
fn apfs_thousands_of_files() {
    let Some(img) = Scratch::new("many", 128, &[]) else {
        return;
    };
    let p = img.path();
    {
        let mut fs = open_rw(p);
        fs.make_dir("/many").unwrap();
        for i in 0..3000 {
            let name = format!("/many/file with a longish name {i:05}.txt");
            write(&mut fs, &name, format!("{i}").as_bytes()).unwrap();
        }
    }
    fsck(p, "3000 files");
    {
        let fs = open_ro(p);
        assert_eq!(fs.list("/many").unwrap().len(), 3000);
        assert_eq!(
            fs.read_file_all("/many/file with a longish name 01234.txt", 100)
                .unwrap(),
            b"1234"
        );
    }
    {
        let mut fs = open_rw(p);
        for i in (0..3000).step_by(3) {
            fs.delete(&format!("/many/file with a longish name {i:05}.txt"), false)
                .unwrap();
        }
    }
    fsck(p, "a third deleted");
    {
        let mut fs = open_rw(p);
        fs.rename("/many", "/renamed").unwrap();
        fs.delete("/renamed", true).unwrap();
    }
    fsck(p, "all deleted");
    let fs = open_ro(p);
    assert!(fs.list("/").unwrap().is_empty());
}

/// Reads everything a damaged container shows, in a thread that must end.
fn survive(p: &Path, write: bool) {
    let path = p.to_path_buf();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let src: Box<dyn rawfscore::disk::DiskSource> = if write {
            Box::new(FileSource::open_rw(path.to_str().unwrap()).unwrap())
        } else {
            Box::new(FileSource::open(path.to_str().unwrap()).unwrap())
        };
        if let Ok(mut fs) = ApfsFs::open(src, 0, write) {
            let _ = fs.info();
            let mut stack = vec!["/".to_string()];
            let mut n = 0;
            while let Some(d) = stack.pop() {
                if let Ok(list) = fs.list(&d) {
                    for e in list {
                        n += 1;
                        if n > 20_000 {
                            break;
                        }
                        let child = format!("{}/{}", d.trim_end_matches('/'), e.name);
                        if e.is_dir {
                            stack.push(child.clone());
                        } else {
                            let _ = fs.read_file_all(&child, 1 << 24);
                        }
                        let _ = fs.attributes(&child);
                    }
                }
            }
            if write {
                let mut r: &[u8] = b"after damage";
                let _ = fs.write_from("/fuzz", 12, &mut r);
                let _ = fs.delete("/d", true);
            }
        }
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(60))
        .unwrap_or_else(|_| panic!("{}: hung", p.display()));
}

#[test]
fn apfs_damaged_containers_never_panic() {
    let Some(img) = Scratch::new("fuzz", 16, &[]) else {
        return;
    };
    let p = img.path();
    {
        let mut fs = open_rw(p);
        fs.make_dir("/d").unwrap();
        for i in 0..40 {
            write(&mut fs, &format!("/d/f{i}"), &pattern(i * 3000, i as u64)).unwrap();
        }
        fs.set_attribute("/d/f3", "user.x", Some(&pattern(9000, 1)))
            .unwrap();
        fs.symlink("/d/s", "f1").unwrap();
        fs.hard_link("/d/f2", "/h").unwrap();
    }
    let clean = std::fs::read(p).unwrap();
    let bs = 4096;
    // The blocks that hold objects (a valid checksum).
    let objects: Vec<usize> = (0..clean.len() / bs)
        .filter(|&b| {
            let blk = &clean[b * bs..(b + 1) * bs];
            blk[8..16] != [0; 8] && fletcher_ok(blk)
        })
        .collect();
    assert!(objects.len() > 10);
    let copy = p.with_extension("fuzz");
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..300 {
        let mut img = clean.clone();
        let flips = 1 + rng.below(8);
        for _ in 0..flips {
            let b = objects[rng.pick(objects.len())];
            let off = b * bs + 8 + rng.below(bs as u64 - 8) as usize;
            img[off] ^= 1 << rng.below(8);
            // Most rounds fix the checksum, so the damage gets parsed.
            if round % 4 != 0 {
                let c = fletcher(&img[b * bs..(b + 1) * bs]);
                img[b * bs..b * bs + 8].copy_from_slice(&c.to_le_bytes());
            }
        }
        std::fs::write(&copy, &img).unwrap();
        survive(&copy, round % 3 == 0);
    }
    let _ = std::fs::remove_file(copy);
}

fn fletcher(block: &[u8]) -> u64 {
    let m = 0xffff_ffffu64;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in block[8..].chunks(4) {
        s1 = (s1 + u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]))) % m;
        s2 = (s2 + s1) % m;
    }
    let c1 = m - (s1 + s2) % m;
    let c2 = m - (s1 + c1) % m;
    (c2 << 32) | c1
}

fn fletcher_ok(block: &[u8]) -> bool {
    u64::from_le_bytes(block[..8].try_into().unwrap()) == fletcher(block)
}
