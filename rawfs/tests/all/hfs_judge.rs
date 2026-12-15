//! Images for the Linux kernel judge (tools/judge_hfs.sh). Ignored in normal
//! runs: the script calls them with HFS_JUDGE_DIR set.
//!
//! `hfs_judge_make` writes a volume with this engine and a manifest of what it
//! must hold (paths as hex MacRoman bytes); the VM mounts it with the Linux
//! `hfs` driver, checks it, and changes it; `hfs_judge_check` reads the
//! kernel's changes back and writes more on top, judged by `fsck.hfs`.

use std::fmt::Write as _;
use std::path::PathBuf;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfs::{Hfs, string_to_mac};
use sha2::{Digest, Sha256};

use crate::hfsplus_util::{pattern, run};

fn dir() -> Option<PathBuf> {
    std::env::var_os("HFS_JUDGE_DIR").map(PathBuf::from)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn open(p: &std::path::Path, writable: bool) -> Hfs {
    let s = p.to_str().unwrap();
    let src = if writable { FileSource::open_rw(s) } else { FileSource::open(s) }.unwrap();
    Hfs::open(Box::new(src), 0, writable).unwrap()
}

fn put(fs: &mut Hfs, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..]).unwrap_or_else(|e| panic!("{p}: {e}"));
}

fn mac_hex(path: &str) -> String {
    let parts: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(|c| hex(&string_to_mac(c).unwrap()))
        .collect();
    parts.join("2f")
}

fn manifest(fs: &Hfs, at: &str, out: &mut String) {
    for e in fs.list(at).unwrap() {
        let p = format!("{}/{}", at.trim_end_matches('/'), e.name);
        if e.is_dir {
            writeln!(out, "D\t{}", mac_hex(&p)).unwrap();
            manifest(fs, &p, out);
        } else {
            let d = fs.read_file_all(&p, 1 << 28).unwrap();
            writeln!(out, "F\t{}\t{}\t{}", mac_hex(&p), hex(&Sha256::digest(&d)), d.len()).unwrap();
        }
    }
}

#[test]
#[ignore]
fn hfs_judge_make() {
    let Some(dir) = dir() else { return };
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("j.img");
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(96 << 20).unwrap();
    drop(f);
    let (ok, t) = run("mkfs.hfs", &["-v", "Judge", p.to_str().unwrap()]).expect("mkfs.hfs");
    assert!(ok, "{t}");
    let mut fs = open(&p, true);
    fs.make_dir("/many").unwrap();
    for i in 0..1200 {
        put(&mut fs, &format!("/many/f{i:04}"), &pattern(i % 700, i as u32));
    }
    for i in (0..1200).step_by(3) {
        fs.delete(&format!("/many/f{i:04}"), false).unwrap();
    }
    put(&mut fs, "/big", &pattern(5 << 20, 1));
    put(&mut fs, "/many/frag", &pattern(900_000, 2));
    put(&mut fs, "/empty", b"");
    let mut d = String::new();
    for i in 0..8 {
        d.push_str(&format!("/deep{i}"));
        fs.make_dir(&d).unwrap();
    }
    put(&mut fs, &format!("{d}/leaf"), b"leaf");
    for (i, n) in ["Äpfel", "ärger", "résumé", "École", "ÉCOLE2", "Œuvre", "ñandú", "Ünï", "çedilla", "ø", "Å"].iter().enumerate() {
        put(&mut fs, &format!("/{n}"), &pattern(300 + i, i as u32));
    }
    fs.rename("/many/f0001", "/renamed").unwrap();
    fs.rename("/deep0/deep1", "/moved-deep1").unwrap();
    put(&mut fs, "/big", &pattern(1 << 20, 9));
    drop(fs);
    let fs = open(&p, false);
    let mut m = String::new();
    manifest(&fs, "/", &mut m);
    std::fs::write(dir.join("j.manifest"), m).unwrap();
    let (ok, t) = run("fsck.hfs", &["-n", p.to_str().unwrap()]).expect("fsck.hfs");
    assert!(ok && t.contains("appears to be OK"), "{t}");
}

#[test]
#[ignore]
fn hfs_judge_check() {
    let Some(dir) = dir() else { return };
    let p = dir.join("j.img");
    let mut fs = open(&p, true);
    // What the kernel added and changed.
    let e = fs.lookup("/kernel").unwrap();
    assert!(e.is_dir);
    for (i, n) in [0usize, 1, 4096, 100_000, 3_000_000].iter().enumerate() {
        let src = std::fs::read(dir.join("kernel-src").join(format!("k{}", i + 1))).unwrap();
        assert_eq!(src.len(), *n);
        assert!(fs.read_file_all(&format!("/kernel/k{}", i + 1), 1 << 28).unwrap() == src, "k{}", i + 1);
    }
    assert!(fs.lookup("/many/f0002").is_err(), "the kernel deleted it");
    assert!(fs.lookup("/kernel-renamed").is_ok());
    // And on top of the kernel's work.
    put(&mut fs, "/after-kernel", &pattern(200_000, 3));
    fs.delete("/kernel/k4", false).unwrap();
    fs.make_dir("/kernel/sub").unwrap();
    put(&mut fs, "/kernel/sub/x", b"x");
    drop(fs);
    let (_, t) = run("fsck.hfs", &["-n", p.to_str().unwrap()]).expect("fsck.hfs");
    assert!(t.contains("appears to be OK"), "{t}");
    let fs = open(&p, false);
    assert_eq!(fs.read_file_all("/kernel/sub/x", 10).unwrap(), b"x");
}
