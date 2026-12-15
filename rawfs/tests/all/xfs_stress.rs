//! Random operation sequences checked against a model and by xfs_repair,
//! and damaged images that must never make the engine panic or hang.

use std::collections::BTreeMap;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

use crate::data::{Node, Rng};

fn run_sequence(name: &str, args: &[&str], seed: u64, ops: usize) {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new(name, 96, args) else {
        return;
    };
    let mut rng = Rng(seed);
    let mut model: BTreeMap<String, Node> = BTreeMap::new();
    model.insert("/".into(), Node::Dir);
    let mut attrs: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut fs = img.open_rw();
    for step in 0..ops {
        let dirs: Vec<String> = model
            .iter()
            .filter(|(_, n)| **n == Node::Dir)
            .map(|(p, _)| p.clone())
            .collect();
        let files: Vec<String> = model
            .iter()
            .filter(|(_, n)| matches!(n, Node::File(_)))
            .map(|(p, _)| p.clone())
            .collect();
        let dir = dirs[rng.pick(dirs.len())].clone();
        let join = |d: &str, n: &str| {
            if d == "/" {
                format!("/{n}")
            } else {
                format!("{d}/{n}")
            }
        };
        let fresh = join(
            &dir,
            &format!("n{}-{}", step, "z".repeat(rng.below(40) as usize)),
        );
        match rng.below(10) {
            0..=2 => {
                let size = match rng.below(4) {
                    0 => 0,
                    1 => rng.below(5000),
                    2 => rng.below(200_000),
                    _ => rng.below(3 << 20),
                } as usize;
                let data = pattern(size, step as u32);
                let target = if !files.is_empty() && rng.below(3) == 0 {
                    files[rng.pick(files.len())].clone()
                } else {
                    fresh
                };
                let mut r = &data[..];
                fs.write_from(&target, size as u64, &mut r)
                    .unwrap_or_else(|e| panic!("step {step} write {target}: {e}"));
                model.insert(target, Node::File(data));
            }
            3 => {
                fs.make_dir(&fresh)
                    .unwrap_or_else(|e| panic!("step {step} mkdir {fresh}: {e}"));
                model.insert(fresh, Node::Dir);
            }
            4 if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                fs.delete(&f, false)
                    .unwrap_or_else(|e| panic!("step {step} delete {f}: {e}"));
                model.remove(&f);
                attrs.remove(&f);
            }
            5 if dirs.len() > 1 && rng.below(4) == 0 => {
                let d = dirs[1 + rng.below(dirs.len() as u64 - 1) as usize].clone();
                fs.delete(&d, true)
                    .unwrap_or_else(|e| panic!("step {step} rm -r {d}: {e}"));
                let pre = format!("{d}/");
                model.retain(|p, _| *p != d && !p.starts_with(&pre));
                attrs.retain(|p, _| *p != d && !p.starts_with(&pre));
            }
            6 if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                // Over an existing file now and then.
                let to = if files.len() > 1 && rng.below(3) == 0 {
                    files[rng.pick(files.len())].clone()
                } else {
                    fresh
                };
                if to == f {
                    continue;
                }
                fs.rename_over(&f, &to)
                    .unwrap_or_else(|e| panic!("step {step} rename {f} {to}: {e}"));
                let n = model.remove(&f).unwrap();
                model.insert(to.clone(), n);
                let a = attrs.remove(&f);
                attrs.remove(&to);
                if let Some(a) = a {
                    attrs.insert(to, a);
                }
            }
            7 if dirs.len() > 1 => {
                let d = dirs[1 + rng.below(dirs.len() as u64 - 1) as usize].clone();
                if fresh.starts_with(&format!("{d}/")) {
                    continue;
                }
                fs.rename(&d, &fresh)
                    .unwrap_or_else(|e| panic!("step {step} move dir {d} {fresh}: {e}"));
                let pre = format!("{d}/");
                let moved: Vec<(String, Node)> = model
                    .iter()
                    .filter(|(p, _)| **p == d || p.starts_with(&pre))
                    .map(|(p, n)| (p.clone(), n.clone()))
                    .collect();
                for (p, n) in moved {
                    model.remove(&p);
                    let np = format!("{fresh}{}", &p[d.len()..]);
                    if let Some(a) = attrs.remove(&p) {
                        attrs.insert(np.clone(), a);
                    }
                    model.insert(np, n);
                }
            }
            8 => {
                let t = "t/".repeat(rng.below(300) as usize + 1);
                fs.symlink(&fresh, &t)
                    .unwrap_or_else(|e| panic!("step {step} symlink {fresh}: {e}"));
                model.insert(fresh, Node::Link(t));
            }
            _ if !files.is_empty() => {
                let f = files[rng.pick(files.len())].clone();
                let an = format!("user.a{}", rng.below(30));
                let a = attrs.entry(f.clone()).or_default();
                if rng.below(4) == 0 && !a.is_empty() {
                    let k = a.keys().next().unwrap().clone();
                    fs.set_attribute(&f, &k, None)
                        .unwrap_or_else(|e| panic!("step {step} rmattr {f}: {e}"));
                    a.remove(&k);
                } else {
                    let cap = if rng.below(5) == 0 { 9000 } else { 200 };
                    let v = pattern(rng.below(cap) as usize, step as u32);
                    fs.set_attribute(&f, &an, Some(&v))
                        .unwrap_or_else(|e| panic!("step {step} setattr {f}: {e}"));
                    a.insert(an, v);
                }
            }
            _ => {}
        }
        if step % 60 == 59 || step + 1 == ops {
            drop(fs);
            repair_ok(img.path(), &format!("{name} step {step}"));
            let ro = img.open_ro();
            check_model(&ro, &model, &attrs, &format!("{name} step {step}"));
            drop(ro);
            fs = img.open_rw();
        }
    }
}

fn check_model(
    fs: &XfsFs,
    model: &BTreeMap<String, Node>,
    attrs: &BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    when: &str,
) {
    for (p, n) in model {
        match n {
            Node::Dir => assert!(
                fs.lookup(p)
                    .unwrap_or_else(|e| panic!("{when} {p}: {e}"))
                    .is_dir,
                "{when} {p}"
            ),
            Node::File(d) => assert!(
                fs.read_file_all(p, 1 << 30)
                    .unwrap_or_else(|e| panic!("{when} {p}: {e}"))
                    == *d,
                "{when} {p}"
            ),
            Node::Link(t) => assert_eq!(fs.read_link(p).unwrap(), *t, "{when} {p}"),
        }
    }
    for (p, a) in attrs {
        if !model.contains_key(p) {
            continue;
        }
        let got: BTreeMap<String, Vec<u8>> = fs.attributes(p).unwrap().into_iter().collect();
        assert_eq!(&got, a, "{when} attributes of {p}");
    }
    // Nothing more than the model.
    let mut count = 0;
    let mut todo = vec!["/".to_string()];
    while let Some(d) = todo.pop() {
        for e in fs.list(&d).unwrap() {
            let p = if d == "/" {
                format!("/{}", e.name)
            } else {
                format!("{d}/{}", e.name)
            };
            assert!(model.contains_key(&p), "{when}: unexpected {p}");
            count += 1;
            if e.is_dir {
                todo.push(p);
            }
        }
    }
    assert_eq!(count + 1, model.len(), "{when}");
}

#[test]
fn xfs_stress_random_v5() {
    run_sequence("stress-v5", &[], 0x5EED_0001, 360);
}

#[test]
fn xfs_stress_random_1k_ag4() {
    run_sequence(
        "stress-1k",
        &["-b", "size=1024", "-d", "agcount=4"],
        0x5EED_0002,
        240,
    );
}

#[test]
fn xfs_stress_random_plain() {
    run_sequence(
        "stress-plain",
        &["-m", "finobt=0,rmapbt=0,reflink=0", "-i", "sparse=0"],
        0x5EED_0003,
        240,
    );
}

// ---- damaged images ------------------------------------------------------------

/// Recomputes the checksum of a V5 metadata block or inode at `off` so
/// that the damage reaches the parsers.
fn fix_crc(b: &mut [u8], off: usize, bs: usize, isz: usize) {
    let m32 = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
    let m16 = u16::from_be_bytes([b[off + 8], b[off + 9]]);
    let (len, at) = if &b[off..off + 2] == b"IN" {
        (isz, 100)
    } else {
        match m32 {
            0x5844_4233 | 0x5844_4433 | 0x5844_4633 => (bs, 4),
            0x424D_4133 => (bs, 64),
            0x4142_3342 | 0x4142_3343 | 0x4941_4233 | 0x4649_4233 | 0x524D_4233 | 0x5233_4643 => {
                (bs, 52)
            }
            0x5841_524D | 0x5853_4C4D => (bs, 12),
            _ => match m16 {
                0x3DF1 | 0x3DFF | 0x3BEE | 0x3EBE => (bs, 12),
                _ => return,
            },
        }
    };
    if off + len > b.len() {
        return;
    }
    let blk = &mut b[off..off + len];
    blk[at..at + 4].fill(0);
    let mut c = !0u32;
    for &x in blk.iter() {
        c ^= u32::from(x);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
    }
    blk[at..at + 4].copy_from_slice(&(!c).to_le_bytes());
}

/// Opens and walks everything (bounded reads); errors are fine, panics not.
fn walk(path: &std::path::Path) {
    let Ok(src) = FileSource::open(path.to_str().unwrap()) else {
        return;
    };
    let Ok(fs) = XfsFs::open(Box::new(src), 0, false) else {
        return;
    };
    let _ = fs.info();
    let mut todo = vec!["/".to_string()];
    let mut seen = 0;
    while let Some(d) = todo.pop() {
        let Ok(list) = fs.list(&d) else { continue };
        for e in list {
            seen += 1;
            if seen > 20000 {
                return;
            }
            let p = if d == "/" {
                format!("/{}", e.name)
            } else {
                format!("{d}/{}", e.name)
            };
            let _ = fs.attributes(&p);
            if e.is_dir {
                if todo.len() < 1000 {
                    todo.push(p);
                }
            } else if e.is_symlink {
                let _ = fs.read_link(&p);
            } else {
                let mut buf = vec![0u8; 1 << 16];
                let _ = fs.read_file(&p, 0, &mut buf);
                let _ = fs.read_file(&p, e.size.saturating_sub(100), &mut buf);
            }
        }
    }
}

#[test]
fn xfs_fuzzed_images_never_panic() {
    let Some(img) = Img::new("fuzz", 48, &["-b", "size=1024"]) else {
        return;
    };
    {
        let mut fs = img.open_rw();
        for k in 0..200u32 {
            let p = format!("/d{}/f-{k}-{}", k % 4, "q".repeat((k % 50) as usize));
            if k < 4 {
                fs.make_dir(&format!("/d{k}")).unwrap();
            }
            let data = pattern((k as usize * 977) % 70000, k);
            let mut r = &data[..];
            fs.write_from(&p, data.len() as u64, &mut r).unwrap();
            if k % 7 == 0 {
                fs.set_attribute(&p, "user.x", Some(&pattern((k as usize * 31) % 3000, k)))
                    .unwrap();
            }
            if k % 11 == 0 {
                fs.symlink(&format!("{p}-l"), &"s".repeat(k as usize * 5 % 900 + 1))
                    .unwrap();
            }
        }
    }
    let clean = img.bytes();
    // Metadata lives in the blocks used so far: find them by magic.
    let bs = 1024;
    let isz = 512;
    let mut meta = Vec::new();
    for off in (0..clean.len()).step_by(512) {
        let h = &clean[off..off + 4];
        if h == b"XFSB"
            || h == b"XAGF"
            || h == b"XAGI"
            || h == b"XAFL"
            || &h[..2] == b"IN"
            || h == b"XDB3"
            || h == b"XDD3"
            || h == b"XDF3"
            || h == b"BMA3"
            || h == b"AB3B"
            || h == b"AB3C"
            || h == b"IAB3"
            || h == b"FIB3"
            || h == b"RMB3"
            || h == b"R3FC"
            || h == b"XARM"
            || h == b"XSLM"
            || matches!(
                u16::from_be_bytes([clean[off + 8], clean[off + 9]]),
                0x3DF1 | 0x3DFF | 0x3BEE | 0x3EBE
            )
        {
            meta.push(off);
        }
    }
    assert!(meta.len() > 50);
    let mut rng = Rng(0xF022);
    let copy = img.copy_to("fz");
    for round in 0..300 {
        let mut b = clean.clone();
        let target = meta[rng.pick(meta.len())];
        let n = 1 + rng.below(8);
        let span = if &b[target..target + 2] == b"IN" {
            isz
        } else {
            bs
        };
        for _ in 0..n {
            let at = target + rng.below(span as u64) as usize;
            if at < b.len() {
                b[at] = rng.next() as u8;
            }
        }
        // Half the rounds keep valid checksums so the parsers see the damage.
        if round % 2 == 0 {
            fix_crc(&mut b, target, bs, isz);
        }
        std::fs::write(copy.path(), &b).unwrap();
        let r = std::panic::catch_unwind(|| walk(copy.path()));
        assert!(r.is_ok(), "round {round}: panic with damage at {target}");
    }
}
