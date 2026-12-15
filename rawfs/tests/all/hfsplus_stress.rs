//! Random operation sequences against a model of the tree, checked by
//! `fsck.hfsplus` and a full comparison; and damaged images, which must
//! give errors, never a panic or a hang.

use std::collections::BTreeMap;

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfsplus::HfsPlus;

use crate::hfsplus_util::{Image, Mem, fsck, pattern};

#[derive(Clone, Debug, PartialEq)]
enum Node {
    Dir,
    File(usize),
    Sym(String),
}

#[derive(Default)]
struct Model {
    nodes: BTreeMap<String, Node>,
    data: Vec<Vec<u8>>,
    attrs: Vec<BTreeMap<String, Vec<u8>>>,
}

use crate::data::Rng;

const NAMES: &[&str] = &[
    "a",
    "b",
    "c",
    "dd",
    "caf\u{e9}",
    "x y",
    "long-name-of-a-file",
    "n1",
    "n2",
    "z",
];

impl Model {
    fn dirs(&self) -> Vec<String> {
        let mut v = vec![String::new()];
        v.extend(
            self.nodes
                .iter()
                .filter(|(_, n)| **n == Node::Dir)
                .map(|(p, _)| p.clone()),
        );
        v
    }
    fn files(&self) -> Vec<String> {
        self.nodes
            .iter()
            .filter(|(_, n)| matches!(n, Node::File(_)))
            .map(|(p, _)| p.clone())
            .collect()
    }
    fn children(&self, dir: &str) -> Vec<String> {
        let pre = format!("{dir}/");
        self.nodes
            .keys()
            .filter(|p| p.starts_with(&pre) && !p[pre.len()..].contains('/'))
            .cloned()
            .collect()
    }
    fn remove_tree(&mut self, p: &str) {
        let pre = format!("{p}/");
        self.nodes.retain(|k, _| k != p && !k.starts_with(&pre));
    }
}

fn compare(fs: &HfsPlus, m: &Model, when: &str) {
    for dir in m.dirs() {
        let shown = if dir.is_empty() {
            "/".to_string()
        } else {
            dir.clone()
        };
        let mut got: Vec<String> = fs
            .list(&shown)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        let mut want: Vec<String> = m
            .children(&dir)
            .iter()
            .map(|p| p.rsplit('/').next().unwrap().to_string())
            .collect();
        // Names come back decomposed.
        want.iter_mut()
            .for_each(|n| *n = n.replace('\u{e9}', "e\u{301}"));
        got.sort();
        want.sort();
        assert_eq!(got, want, "{when}: listing of {shown}");
    }
    for (p, n) in &m.nodes {
        match n {
            Node::Dir => assert!(fs.lookup(p).unwrap().is_dir, "{when}: {p}"),
            Node::File(id) => {
                assert_eq!(
                    fs.read_file_all(p, 1 << 26).unwrap(),
                    m.data[*id],
                    "{when}: {p}"
                );
                let got: BTreeMap<String, Vec<u8>> = fs
                    .attributes(p)
                    .unwrap()
                    .into_iter()
                    .filter(|a| a.0.starts_with("user."))
                    .collect();
                assert_eq!(got, m.attrs[*id], "{when}: attributes of {p}");
            }
            Node::Sym(t) => {
                assert!(fs.lookup(p).unwrap().is_symlink, "{when}: {p}");
                assert_eq!(
                    fs.read_file_all(p, 4096).unwrap(),
                    t.as_bytes(),
                    "{when}: {p}"
                );
            }
        }
    }
}

fn step(fs: &mut HfsPlus, m: &mut Model, r: &mut Rng, i: usize) -> String {
    let dirs = m.dirs();
    let files = m.files();
    let dir = dirs[r.pick(dirs.len())].clone();
    let pick = r.pick(NAMES.len() + 60);
    let numbered = format!("entry number {pick:03}");
    let name = NAMES.get(pick).copied().unwrap_or(&numbered);
    let path = format!("{dir}/{name}");
    let free = !m.nodes.contains_key(&path);
    match r.pick(13) {
        0..=3 => {
            let len = match r.pick(10) {
                0 => 0,
                1 => 1 << 20 | r.pick(5000),
                _ => r.pick(90_000),
            };
            let data = pattern(len, i as u32);
            let res = fs.write_from(&path, len as u64, &mut &data[..]);
            match m.nodes.get(&path).cloned() {
                None => {
                    res.unwrap();
                    m.data.push(data);
                    m.attrs.push(BTreeMap::new());
                    m.nodes.insert(path.clone(), Node::File(m.data.len() - 1));
                }
                Some(Node::File(id)) => {
                    res.unwrap();
                    m.data[id] = data;
                }
                Some(_) => assert!(res.is_err()),
            }
            format!("write {path} {len}")
        }
        12 => {
            let res = fs.make_dir(&path);
            if free {
                res.unwrap();
                m.nodes.insert(path.clone(), Node::Dir);
            } else {
                assert!(res.is_err());
            }
            format!("mkdir {path}")
        }
        4 => {
            let Some(p) = m.nodes.keys().nth(r.pick(m.nodes.len().max(1))).cloned() else {
                return "nothing to delete".into();
            };
            if m.nodes[&p] == Node::Dir && r.pick(3) != 0 {
                return "kept a folder".into();
            }
            fs.delete(&p, true).unwrap();
            m.remove_tree(&p);
            format!("delete {p}")
        }
        5..=7 => {
            let Some(p) = m.nodes.keys().nth(r.pick(m.nodes.len().max(1))).cloned() else {
                return "nothing to rename".into();
            };
            let res = fs.rename_over(&p, &path);
            let src = m.nodes[&p].clone();
            let ok = if path == p {
                true
            } else if path.starts_with(&format!("{p}/")) {
                false
            } else {
                match (&src, m.nodes.get(&path)) {
                    (_, None) => true,
                    (Node::Dir, Some(Node::Dir)) => m.children(&path).is_empty(),
                    (Node::Dir, Some(_)) => false,
                    (_, Some(Node::Dir)) => false,
                    (_, Some(_)) => true,
                }
            };
            if !ok {
                assert!(res.is_err(), "rename {p} {path} should fail");
            } else {
                res.unwrap_or_else(|e| panic!("rename {p} {path}: {e}"));
                if path != p {
                    m.remove_tree(&path);
                    let pre = format!("{p}/");
                    let moved: Vec<(String, Node)> = m
                        .nodes
                        .iter()
                        .filter(|(k, _)| **k == p || k.starts_with(&pre))
                        .map(|(k, v)| (format!("{path}{}", &k[p.len()..]), v.clone()))
                        .collect();
                    m.remove_tree(&p);
                    m.nodes.extend(moved);
                }
            }
            format!("rename {p} {path}")
        }
        8 => {
            if files.is_empty() {
                return "nothing to link".into();
            }
            let f = files[r.pick(files.len())].clone();
            let res = fs.hard_link(&f, &path);
            if free {
                res.unwrap();
                let n = m.nodes[&f].clone();
                m.nodes.insert(path.clone(), n);
            } else {
                assert!(res.is_err());
            }
            format!("link {f} {path}")
        }
        9 => {
            let target = format!("target-{i}");
            let res = fs.symlink(&path, &target);
            if free {
                res.unwrap();
                m.nodes.insert(path.clone(), Node::Sym(target));
            } else {
                assert!(res.is_err());
            }
            format!("symlink {path}")
        }
        _ => {
            if files.is_empty() {
                return "no file for an attribute".into();
            }
            let f = files[r.pick(files.len())].clone();
            let Node::File(id) = m.nodes[&f] else {
                unreachable!()
            };
            let key = format!("user.k{}", r.pick(4));
            if r.pick(3) == 0 {
                let res = fs.set_attribute(&f, &key, None);
                if m.attrs[id].remove(&key).is_some() {
                    res.unwrap();
                } else {
                    assert!(res.is_err());
                }
                format!("rmattr {f} {key}")
            } else {
                let v = pattern(if r.pick(4) == 0 { 9000 } else { r.pick(300) }, i as u32);
                fs.set_attribute(&f, &key, Some(&v)).unwrap();
                m.attrs[id].insert(key.clone(), v);
                format!("setattr {f} {key}")
            }
        }
    }
}

fn random_ops(args: &[&str], seed: u64, rounds: usize) {
    let Some(img) = Image::new(&format!("stress{seed}"), 96, args) else {
        return;
    };
    let mut m = Model::default();
    let mut r = Rng(seed);
    let mut log = Vec::new();
    for round in 0..rounds {
        {
            let mut fs = img.open(true);
            for i in 0..150 {
                let n = round * 1000 + i;
                log.push(step(&mut fs, &mut m, &mut r, n));
            }
            compare(&fs, &m, &format!("seed {seed} round {round} (live)"));
        }
        let when = format!(
            "seed {seed} round {round}, last ops {:?}",
            &log[log.len().saturating_sub(5)..]
        );
        fsck(img.path(), &when);
        compare(&img.open(false), &m, &when);
    }
    let kinds = |w: &str| log.iter().filter(|l| l.starts_with(w)).count();
    eprintln!(
        "seed {seed:#x}: {} ops (write {}, mkdir {}, delete {}, rename {}, link {}, symlink {}, attr {}), {} nodes at the end",
        log.len(),
        kinds("write"),
        kinds("mkdir"),
        kinds("delete"),
        kinds("rename"),
        kinds("link"),
        kinds("symlink"),
        kinds("setattr") + kinds("rmattr"),
        m.nodes.len()
    );
}

#[test]
fn hfsplus_random_operations() {
    random_ops(&["-J", "-v", "Stress"], 0x9E37_79B9_7F4A_7C15, 8);
}

#[test]
fn hfsplus_random_operations_hfsx_small_nodes() {
    random_ops(
        &[
            "-J",
            "-s",
            "-b",
            "1024",
            "-n",
            "c=4096,e=1024,a=4096",
            "-v",
            "StressX",
        ],
        0xDEAD_BEEF_1234_5678,
        8,
    );
}

/// Damaged copies of a populated volume: every read must end with a value
/// or an error.
#[test]
fn hfsplus_fuzzed_images_never_panic() {
    let Some(img) = Image::new("fuzz", 8, &["-J", "-v", "Fuzz"]) else {
        return;
    };
    {
        let mut fs = img.open(true);
        fs.make_dir("/d").unwrap();
        for i in 0..120 {
            let data = pattern(i * 50, i as u32);
            fs.write_from(&format!("/d/file{i}"), data.len() as u64, &mut &data[..])
                .unwrap();
        }
        fs.set_attribute("/d/file3", "user.a", Some(&pattern(5000, 1)))
            .unwrap();
        fs.hard_link("/d/file4", "/hl").unwrap();
        fs.symlink("/sl", "d/file5").unwrap();
    }
    let clean = img.bytes();
    // Metadata lives in the first MiB and the journal region.
    let meta: Vec<usize> = (0..clean.len())
        .step_by(512)
        .filter(|&o| clean[o..o + 512].iter().any(|&b| b != 0))
        .collect();
    let mut r = Rng(42);
    for round in 0..400 {
        let mut d = clean.clone();
        for _ in 0..1 + r.pick(8) {
            let sector = meta[r.pick(meta.len())];
            let at = sector + r.pick(512);
            match r.pick(3) {
                0 => d[at] ^= 1 << r.pick(8),
                1 => d[at] = r.next() as u8,
                _ => {
                    let end = (at + 4).min(d.len());
                    d[at..end].fill(0xFF)
                }
            }
        }
        let src = Mem::new(d);
        let Ok(fs) = HfsPlus::open(Box::new(src), 0, round % 2 == 0) else {
            continue;
        };
        let _ = fs.info();
        walk(&fs, "/", 0);
        let _ = fs.read_file_all("/hl", 1 << 20);
        let _ = fs.attributes("/d/file3");
    }
}

fn walk(fs: &HfsPlus, dir: &str, depth: usize) {
    if depth > 8 {
        return;
    }
    let Ok(list) = fs.list(dir) else { return };
    for e in list.into_iter().take(300) {
        let p = format!("{}/{}", dir.trim_end_matches('/'), e.name);
        if e.is_dir {
            walk(fs, &p, depth + 1);
        } else {
            let _ = fs.read_file_all(&p, 1 << 22);
            let _ = fs.attributes(&p);
        }
    }
}
