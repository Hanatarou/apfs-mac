//! The kernel judge (tools/judge_apfs.sh), in two halves that only run when
//! asked through the environment:
//!
//! * `APFS_JUDGE_PREPARE=dir`: the engine fills fresh containers in `dir`
//!   and writes a manifest of each (`*.tsv`) for the Linux VM to compare.
//! * `APFS_JUDGE_VERIFY=dir`: after the VM mounted them, compared them and
//!   wrote more with the kernel (`*.after.tsv`), the engine reads them
//!   back, compares, writes again and apfsck judges.
//!
//! The manifest also serves the fixtures made by the kernel
//! (fixtures/apfs-kernel-*.tsv): see `apfs_reads_kernel_containers`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::fs_apfs::ApfsFs;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{fixture, fsck, open_ro, open_rw, sha256};
use crate::apfs_roundtrip::pattern;

/// One manifest line: kind (d, f, l, o), mode, uid, gid, links (files),
/// size, sha256 (files), link target, attributes (name=sha256;...).
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u64,
    sha: String,
    target: String,
    xattrs: String,
}

pub fn parse_manifest(p: &Path) -> BTreeMap<String, Item> {
    let text = std::fs::read_to_string(p).unwrap();
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "manifest line {line:?}");
        out.insert(
            f[0].to_string(),
            Item {
                kind: f[1].into(),
                mode: u32::from_str_radix(f[2], 8).unwrap(),
                uid: f[3].parse().unwrap(),
                gid: f[4].parse().unwrap(),
                nlink: f[5].parse().unwrap(),
                size: f[6].parse().unwrap(),
                sha: f[7].into(),
                target: f[8].into(),
                xattrs: f[9].into(),
            },
        );
    }
    out
}

/// The manifest of a volume as the engine reads it.
pub fn engine_manifest(fs: &ApfsFs) -> BTreeMap<String, Item> {
    engine_manifest_at(fs, "")
}

/// The manifest of the tree under `root` ("" = the volume, or e.g.
/// "/.snapshots/s1"); the keys are relative to `root`.
pub fn engine_manifest_at(fs: &ApfsFs, root: &str) -> BTreeMap<String, Item> {
    let mut out = BTreeMap::new();
    let mut inodes: HashMap<u32, Vec<String>> = HashMap::new();
    let mut stack = vec![root.to_string()];
    while let Some(d) = stack.pop() {
        let list = fs.list(if d.is_empty() { "/" } else { &d }).unwrap();
        for e in list {
            let p = format!("{d}/{}", e.name);
            if d == root && e.name == rawfscore::fs_apfs::SNAPSHOT_DIR {
                continue;
            }
            let (mode, uid, gid) = fs.ownership(&p).unwrap();
            let kind = match u32::from(mode) & 0o170000 {
                0o040000 => "d",
                0o100000 => "f",
                0o120000 => "l",
                _ => "o",
            };
            let mut item = Item {
                kind: kind.into(),
                mode: u32::from(mode),
                uid,
                gid,
                nlink: 0,
                size: 0,
                sha: String::new(),
                target: String::new(),
                xattrs: String::new(),
            };
            match kind {
                "d" => stack.push(p.clone()),
                "f" => {
                    let data = fs.read_file_all(&p, 1 << 30).unwrap();
                    item.size = data.len() as u64;
                    item.sha = sha256(&data);
                    inodes.entry(e.inode).or_default().push(p.clone());
                }
                "l" => {
                    item.target = String::from_utf8(fs.read_file_all(&p, 4096).unwrap()).unwrap()
                }
                _ => {}
            }
            let mut xs: Vec<String> = fs
                .attributes(&p)
                .unwrap()
                .into_iter()
                .map(|(n, v)| format!("{n}={}", sha256(&v)))
                .collect();
            xs.sort();
            item.xattrs = xs.join(";");
            out.insert(p, item);
        }
    }
    for paths in inodes.values() {
        for p in paths {
            out.get_mut(p).unwrap().nlink = paths.len() as u32;
        }
    }
    out.into_iter()
        .map(|(k, v)| (k[root.len()..].to_string(), v))
        .collect()
}

fn write_manifest(m: &BTreeMap<String, Item>, p: &Path) {
    let mut s = String::new();
    for (k, i) in m {
        s += &format!(
            "{k}\t{}\t{:o}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            i.kind, i.mode, i.uid, i.gid, i.nlink, i.size, i.sha, i.target, i.xattrs
        );
    }
    std::fs::write(p, s).unwrap();
}

/// Compares two manifests; the links of files are only compared when
/// `links` (the engine cannot see links the walk missed).
pub fn compare(want: &BTreeMap<String, Item>, got: &BTreeMap<String, Item>, when: &str) {
    for (k, w) in want {
        let g = got.get(k).unwrap_or_else(|| panic!("{when}: {k} missing"));
        let mut w = w.clone();
        let mut g = g.clone();
        if w.kind == "d" {
            // Folder sizes and link counts differ between implementations.
            w.nlink = 0;
            g.nlink = 0;
        }
        assert_eq!(g, w, "{when}: {k}");
    }
    for k in got.keys() {
        assert!(want.contains_key(k), "{when}: unexpected {k}");
    }
}

fn write(fs: &mut ApfsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
        .unwrap_or_else(|e| panic!("{path}: {e}"));
}

/// The engine's part of the judge: a container with every kind of thing.
fn fill(fs: &mut ApfsFs) {
    fs.make_dir("/docs").unwrap();
    fs.make_dir("/docs/sub").unwrap();
    fs.make_dir("/docs/sub/deeper").unwrap();
    for n in [0usize, 1, 100, 4095, 4096, 4097, 65537, 1_000_000, 5 << 20] {
        write(fs, &format!("/docs/size_{n}"), &pattern(n, n as u64));
    }
    let mut sparse = vec![0u8; 8 << 20];
    sparse.extend_from_slice(&pattern(5000, 9));
    sparse.extend_from_slice(&[0u8; 1 << 20]);
    write(fs, "/sparse.bin", &sparse);
    fs.make_dir("/many").unwrap();
    for i in 0..2000 {
        write(
            fs,
            &format!("/many/file_{i:05}_{}", "x".repeat(i % 40)),
            format!("{i}\n").as_bytes(),
        );
    }
    for name in [
        "café",
        "Ünïcödé",
        "日本語のファイル",
        "ẞig",
        "\u{1F600} smile",
        "ﬁ ligature",
        "nfd_te\u{301}st",
    ] {
        write(fs, &format!("/{name}"), name.as_bytes());
    }
    write(fs, "/hard_a", b"linked content\n");
    fs.hard_link("/hard_a", "/docs/hard_b").unwrap();
    fs.hard_link("/hard_a", "/docs/sub/hard_c").unwrap();
    fs.hard_link("/hard_a", "/hard_d").unwrap();
    fs.delete("/hard_a", false).unwrap();
    fs.symlink("/link_rel", "docs/size_100").unwrap();
    fs.symlink("/link_long", &format!("/nonexistent/{}", "t".repeat(900)))
        .unwrap();
    write(fs, "/xattrs", b"has attributes\n");
    fs.set_attribute("/xattrs", "small", Some(b"small value"))
        .unwrap();
    fs.set_attribute("/xattrs", "large", Some(&pattern(20000, 3)))
        .unwrap();
    fs.set_attribute("/docs", "on_dir", Some(b"dir attribute"))
        .unwrap();
    fs.set_permissions("/docs/size_1", 0o4751).unwrap();
    fs.set_owner("/docs/size_100", 1234, 5678).unwrap();
    fs.make_dir("/empty_dir").unwrap();
    // Changes that free space.
    write(fs, "/docs/size_65537", &pattern(30000, 77));
    fs.rename("/docs/sub/deeper", "/deeper_moved").unwrap();
    write(fs, "/deeper_moved/leaf.txt", b"deep leaf\n");
    for i in (0..2000).step_by(7) {
        fs.delete(&format!("/many/file_{i:05}_{}", "x".repeat(i % 40)), false)
            .unwrap();
    }
    write(fs, "/gone", &pattern(300_000, 1));
    fs.delete("/gone", false).unwrap();
}

const VARIANTS: [(&str, &[&str]); 3] = [("ci", &[]), ("cs", &["-s"]), ("csz", &["-s", "-z"])];

fn mkapfs(p: &Path, opts: &[&str], label: &str) {
    let f = std::fs::File::create(p).unwrap();
    f.set_len(256 << 20).unwrap();
    drop(f);
    let mk = crate::apfs_common::tool("mkapfs").expect("mkapfs (RAWFS_APFS_TOOL_DIR)");
    let ok = Command::new(mk)
        .args(["-L", label])
        .args(opts)
        .arg(p)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mkapfs");
}

#[test]
fn apfs_judge_prepare() {
    let Ok(dir) = std::env::var("APFS_JUDGE_PREPARE") else {
        return;
    };
    let dir = PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, opts) in VARIANTS {
        let p = dir.join(format!("engine-{name}.img"));
        mkapfs(&p, opts, &format!("Engine {name}"));
        {
            let mut fs = open_rw(&p);
            fill(&mut fs);
        }
        fsck(&p, &format!("judge prepare {name}"));
        write_manifest(&engine_manifest(&open_ro(&p)), &p.with_extension("tsv"));
    }
}

#[test]
fn apfs_judge_verify() {
    let Ok(dir) = std::env::var("APFS_JUDGE_VERIFY") else {
        return;
    };
    let dir = PathBuf::from(dir);
    for (name, _) in VARIANTS {
        let p = dir.join(format!("engine-{name}.img"));
        let after = p.with_extension("after.tsv");
        assert!(after.exists(), "{}: the VM did not finish", after.display());
        fsck(&p, &format!("judge {name} after the kernel wrote"));
        let want = parse_manifest(&after);
        compare(
            &want,
            &engine_manifest(&open_ro(&p)),
            &format!("judge {name}: kernel writes read by the engine"),
        );
        {
            let mut fs = open_rw(&p);
            assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
            fs.delete("/kernel", true).unwrap();
            write(&mut fs, "/after kernel", &pattern(2 << 20, 5));
            fs.rename("/docs", "/docs2").unwrap();
        }
        fsck(&p, &format!("judge {name}: engine writes after the kernel"));
        eprintln!(
            "judge {name}: {} entries match the kernel's view",
            want.len()
        );
    }
}

/// Containers filled by the Linux kernel module: everything as the kernel
/// saw it, then engine writes judged by apfsck.
#[test]
fn apfs_reads_kernel_containers() {
    for (name, _) in VARIANTS {
        let Some(img) = fixture(&format!("apfs-kernel-{name}.img")) else {
            continue;
        };
        let Some(tsv) = fixture(&format!("apfs-kernel-{name}.tsv")) else {
            continue;
        };
        let want = parse_manifest(&tsv);
        let fs = open_ro(&img);
        compare(&want, &engine_manifest(&fs), &format!("kernel {name}"));
        assert!(want.len() > 3000);
        drop(fs);
        // Writes on what the kernel made (free queues, kernel layouts).
        let dir = std::env::temp_dir().join("rawfs-apfs-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("kernel-{name}-{}.img", std::process::id()));
        std::fs::copy(&img, &p).unwrap();
        fsck(&p, &format!("kernel {name} as made"));
        {
            let mut fs = open_rw(&p);
            assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
            fs.delete("/many", true).unwrap();
            fs.delete("/big.bin", false).unwrap();
            write(&mut fs, "/sparse.bin", &pattern(100_000, 2));
            fs.hard_link("/dir/hard_b", "/hard_e").unwrap();
            fs.delete("/hard_a", false).unwrap();
            fs.rename("/dir", "/dir2").unwrap();
            fs.set_attribute("/xattrs", "large", None).unwrap();
        }
        fsck(&p, &format!("kernel {name} after engine writes"));
        let _ = std::fs::remove_file(&p);
    }
}
