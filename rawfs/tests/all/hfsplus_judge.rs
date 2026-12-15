//! Images for the Linux kernel judge (tools/judge_hfsplus.sh). Ignored in
//! normal runs: the script calls them with HFSPLUS_JUDGE_DIR set.
//!
//! `hfsplus_judge_make` writes volumes with this engine and a manifest of
//! what each must hold; the VM checks them read-only, then changes them
//! with the kernel (rw,force); `hfsplus_judge_check` reads the kernel's
//! changes back and writes more on top.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfsplus::HfsPlus;
use sha2::{Digest, Sha256};

use crate::hfsplus_util::{fsck, pattern, run};

fn dir() -> Option<PathBuf> {
    std::env::var_os("HFSPLUS_JUDGE_DIR").map(PathBuf::from)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn open(p: &Path, writable: bool) -> HfsPlus {
    let s = p.to_str().unwrap();
    let src = if writable {
        FileSource::open_rw(s)
    } else {
        FileSource::open(s)
    }
    .unwrap();
    HfsPlus::open(Box::new(src), 0, writable).unwrap()
}

fn put(fs: &mut HfsPlus, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("{p}: {e}"));
}

/// The manifest: one line per fact, tab separated.
fn manifest(fs: &HfsPlus, at: &str, out: &mut String) {
    for e in fs.list(at).unwrap() {
        let p = format!("{}/{}", at.trim_end_matches('/'), e.name);
        let (mode, uid, gid) = fs.ownership(&p).unwrap();
        if e.is_symlink {
            let t = fs.read_file_all(&p, 4096).unwrap();
            writeln!(out, "L\t{p}\t{}", String::from_utf8(t).unwrap()).unwrap();
            continue;
        }
        if e.is_dir {
            writeln!(out, "D\t{p}\t{mode:o}\t{uid}\t{gid}").unwrap();
            manifest(fs, &p, out);
        } else {
            let d = fs.read_file_all(&p, 1 << 28).unwrap();
            writeln!(
                out,
                "F\t{p}\t{}\t{}\t{mode:o}\t{uid}\t{gid}\t{}",
                sha(&d),
                d.len(),
                e.inode
            )
            .unwrap();
        }
        let (imm, app) = fs.protection(&p).unwrap();
        if imm || app {
            writeln!(out, "P\t{p}\t{}\t{}", imm as u8, app as u8).unwrap();
        }
        for (name, v) in fs.attributes(&p).unwrap() {
            if name == "com.apple.ResourceFork" {
                writeln!(out, "R\t{p}\t{}", sha(&v)).unwrap();
            } else if name != "com.apple.FinderInfo" {
                writeln!(out, "X\t{p}\t{name}\t{}", hex(&v)).unwrap();
            }
        }
    }
}

fn fill(fs: &mut HfsPlus) {
    fs.make_dir("/many").unwrap();
    for i in 0..1500 {
        put(fs, &format!("/many/f{i:04}"), &pattern(i % 700, i as u32));
    }
    for i in (0..1500).step_by(3) {
        fs.delete(&format!("/many/f{i:04}"), false).unwrap();
    }
    put(fs, "/big", &pattern(5 << 20, 1));
    put(fs, "/many/frag", &pattern(600_000, 2));
    put(fs, "/empty", b"");
    let mut p = String::new();
    for i in 0..10 {
        p.push_str(&format!("/deep{i}"));
        fs.make_dir(&p).unwrap();
    }
    put(fs, &format!("{p}/leaf"), b"leaf");
    put(fs, "/caf\u{e9} \u{d55c}\u{ae00}", b"unicode");
    put(fs, "/with:colon", b"colon");
    fs.symlink("/rel", "big").unwrap();
    fs.symlink("/abs", "/nowhere/at/all").unwrap();
    put(fs, "/hl", b"hard linked\n");
    fs.hard_link("/hl", "/many/hl2").unwrap();
    fs.hard_link("/hl", "/deep0/hl3").unwrap();
    fs.set_permissions("/with:colon", 0o640).unwrap();
    fs.set_owner("/with:colon", 501, 20).unwrap();
    fs.set_permissions("/deep0", 0o700).unwrap();
    put(fs, "/locked", b"immutable");
    fs.set_protection("/locked", true, false).unwrap();
    fs.set_attribute("/big", "user.small", Some(b"small"))
        .unwrap();
    fs.set_attribute("/big", "user.large", Some(&pattern(30_000, 5)))
        .unwrap();
    fs.set_attribute("/big", "com.apple.ResourceFork", Some(&pattern(10_000, 6)))
        .unwrap();
    fs.set_attribute("/deep0", "user.folder", Some(b"on a folder"))
        .unwrap();
    fs.rename("/many/f0001", "/renamed").unwrap();
    fs.rename("/deep0/deep1/deep2", "/moved-deep2").unwrap();
}

#[test]
#[ignore]
fn hfsplus_judge_make() {
    let Some(dir) = dir() else { return };
    std::fs::create_dir_all(&dir).unwrap();
    let mut made = Vec::new();
    for (name, args) in [
        ("j4k", vec!["-J", "-v", "Judge"]),
        ("hfsx", vec!["-J", "-s", "-v", "JudgeX"]),
        ("wrap", vec!["-J", "-w", "-v", "JudgeW"]),
        ("b512", vec!["-J", "-b", "512", "-v", "Judge512"]),
    ] {
        let p = dir.join(format!("{name}.img"));
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(96 << 20).unwrap();
        drop(f);
        let mut a = args.clone();
        a.push(p.to_str().unwrap());
        assert!(run("mkfs.hfsplus", &a).unwrap().0);
        made.push(p);
    }
    // A volume the kernel filled, changed by this engine.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/hfsplus-linux-j.img");
    let filled = fixture.exists() && open(&fixture, false).lookup("/links/target").is_ok();
    if !filled {
        eprintln!("no kernel-made fixture: tools/make_test_images_hfsplus.sh");
    } else {
        let p = dir.join("kernelmade.img");
        std::fs::copy(&fixture, &p).unwrap();
        let mut fs = open(&p, true);
        put(&mut fs, "/added-by-engine", &pattern(100_000, 9));
        fs.hard_link("/links/target", "/links/hard4").unwrap();
        fs.delete("/hard3", false).unwrap();
        fs.delete("/many", true).unwrap();
        fs.rename("/sizes/big", "/big-moved").unwrap();
        fs.set_attribute("/text.txt", "user.small", None).unwrap();
        drop(fs);
        made.push(p);
    }
    for p in &made {
        if !p.ends_with("kernelmade.img") {
            let mut fs = open(p, true);
            fill(&mut fs);
        }
        fsck(p, &p.display().to_string());
        let mut m = String::new();
        manifest(&open(p, false), "/", &mut m);
        std::fs::write(p.with_extension("manifest"), m).unwrap();
    }
}

#[test]
#[ignore]
fn hfsplus_judge_check() {
    let Some(dir) = dir() else { return };
    let ksrc = dir.join("kernel-src");
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "img") {
            continue;
        }
        let what = p.display().to_string();
        fsck(&p, &format!("{what} after the kernel"));
        {
            let fs = open(&p, false);
            for k in std::fs::read_dir(&ksrc).unwrap() {
                let k = k.unwrap();
                let name = k.file_name().into_string().unwrap();
                let want = std::fs::read(k.path()).unwrap();
                assert!(
                    fs.read_file_all(&format!("/kernel/{name}"), 1 << 26)
                        .unwrap()
                        == want,
                    "{what}: kernel/{name}"
                );
            }
            assert!(
                fs.lookup("/empty").is_err(),
                "{what}: the kernel deleted /empty"
            );
            assert!(fs.lookup("/kernel-renamed").is_ok(), "{what}");
            assert_eq!(
                fs.read_file_all("/kernel-link", 99).unwrap(),
                fs.read_file_all("/renamed", 99).unwrap()
            );
            let a = fs.attributes("/kernel/k1").unwrap();
            assert!(
                a.iter()
                    .any(|x| x.0 == "user.kernel" && x.1 == b"set by linux"),
                "{what}: {a:?}"
            );
        }
        // More writes on top of the kernel's.
        {
            let mut fs = open(&p, true);
            assert!(fs.writable(), "{what}: {:?}", fs.info().warnings);
            put(&mut fs, "/kernel/after", &pattern(77_777, 4));
            fs.hard_link("/kernel/k1", "/kernel/k1-link").unwrap();
            fs.delete("/kernel/k2", false).unwrap();
            fs.rename("/kernel-renamed", "/kernel/renamed-again")
                .unwrap();
        }
        fsck(&p, &format!("{what} after the engine wrote on top"));
        let fs = open(&p, false);
        assert_eq!(
            fs.read_file_all("/kernel/after", 1 << 20).unwrap(),
            pattern(77_777, 4)
        );
        eprintln!("{what}: kernel changes read back, engine wrote on top, fsck OK");
    }
}

/// Part of the fixture build (tools/make_test_images_hfsplus.sh): the Linux
/// driver cannot create resource forks, so this engine adds the ones the
/// read tests expect, on the journaled images.
#[test]
#[ignore]
fn hfsplus_fixture_finish() {
    let Some(dir) = std::env::var_os("HFSPLUS_FIXTURE_DIR").map(PathBuf::from) else {
        return;
    };
    let tree = dir.join("hfsplus-tree");
    for img in ["j", "w", "512", "16k"] {
        let p = dir.join(format!("hfsplus-linux-{img}.img"));
        if !p.exists() {
            continue;
        }
        let mut fs = open(&p, true);
        assert!(fs.writable(), "{img}: {:?}", fs.info().warnings);
        fs.set_attribute(
            "/text.txt",
            "com.apple.ResourceFork",
            Some(b"the resource fork"),
        )
        .unwrap();
        let big = std::fs::read(tree.join("sizes/s65536")).unwrap();
        fs.set_attribute("/sizes/s4096", "com.apple.ResourceFork", Some(&big))
            .unwrap();
        drop(fs);
        fsck(&p, img);
    }
    if let Some(work) = std::env::var_os("HFSPLUS_WORK").map(PathBuf::from) {
        let p = dir.join("hfsplus-decmpfs.img");
        let mut fs = open(&p, true);
        assert!(fs.writable(), "decmpfs: {:?}", fs.info().warnings);
        for e in std::fs::read_dir(work.join("dec")).unwrap() {
            let f = e.unwrap().path();
            if f.extension().is_some_and(|x| x == "rsrc") {
                let name = f.file_stem().unwrap().to_str().unwrap();
                let d = std::fs::read(&f).unwrap();
                fs.set_attribute(&format!("/{name}"), "com.apple.ResourceFork", Some(&d))
                    .unwrap();
            }
        }
        drop(fs);
        fsck(&p, "decmpfs");
    }
}
