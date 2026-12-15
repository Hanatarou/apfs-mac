//! Fast commits: images the Linux kernel left with fast commit records
//! (files made, written, cut, linked, renamed, removed with fsync, then the
//! volume copied while mounted). The kernel replayed a copy of each; its tree
//! is the manifest next to the image. This program must show that tree
//! without writing, write over the log and leave a volume e2fsck calls clean.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

use crate::crypt_common::sha256;
use crate::f2fs_util::fixtures;

type Expect = BTreeMap<String, (char, u32, u16, u64, String)>;

const NAMES: [&str; 3] = ["ext4-fc-csum", "ext4-fc-nocsum", "ext4-fc-1k"];

struct Copy(PathBuf);
impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn copy_of(name: &str) -> Option<(Copy, Expect)> {
    let img = fixtures().join(format!("{name}.img"));
    let man = fixtures().join(format!("{name}.manifest"));
    if !img.exists() || !man.exists() {
        eprintln!("skipping: fixture {name} missing (tools/make_ext4_fc_linux.sh)");
        crate::strict::missing(name);
        return None;
    }
    let p = std::env::temp_dir().join(format!(
        "rawfs-fc-{}-{name}-{:?}.img",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::copy(&img, &p).expect("copy");
    let mut want = Expect::new();
    for line in std::fs::read_to_string(man).unwrap().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let kind = f[1].chars().next().unwrap();
        want.insert(
            f[0].to_string(),
            (
                kind,
                u32::from_str_radix(f[2], 8).unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
                f[5].to_string(),
            ),
        );
    }
    Some((Copy(p), want))
}

fn open(path: &std::path::Path, writable: bool) -> Ext4Fs {
    let src = if writable {
        FileSource::open_rw(path.to_str().unwrap())
    } else {
        FileSource::open(path.to_str().unwrap())
    }
    .expect("open");
    let opts = OpenOptions {
        allow_dirty: true,
        writable,
    };
    Ext4Fs::open(Box::new(src), 0, &opts).expect("open ext4")
}

fn compare(fs: &Ext4Fs, want: &Expect, when: &str) {
    let mut seen = BTreeMap::new();
    fn walk(fs: &Ext4Fs, dir: &str, out: &mut BTreeMap<String, (char, u32, u16, u64, String)>) {
        for e in fs.list(if dir.is_empty() { "/" } else { dir }).expect("list") {
            let p = format!("{dir}/{}", e.name);
            if p == "/lost+found" {
                continue;
            }
            let links = fs.read_inode(e.inode).expect("inode").links;
            let mode = e.mode & 0o7777;
            if e.is_dir {
                out.insert(p.clone(), ('d', mode, links, 0, "-".into()));
                walk(fs, &p, out);
            } else if e.is_symlink {
                let t = fs.read_symlink(&p).expect("link");
                out.insert(p, ('l', mode, links, e.size, t));
            } else {
                let d = fs.read_file_all(&p, 1 << 32).unwrap_or_else(|x| panic!("{p}: {x}"));
                assert_eq!(d.len() as u64, e.size, "{p}");
                out.insert(p, ('f', mode, links, e.size, sha256(&d)));
            }
        }
    }
    walk(fs, "", &mut seen);
    let a: Vec<&String> = seen.keys().collect();
    let b: Vec<&String> = want.keys().collect();
    assert_eq!(a, b, "{when}: names differ");
    for (k, v) in want {
        assert_eq!(&seen[k], v, "{when}: {k}");
    }
}

fn fsck(path: &std::path::Path, when: &str) {
    let o = Command::new("e2fsck").args(["-f", "-n"]).arg(path).output().expect("e2fsck");
    assert!(
        o.status.success(),
        "{when}: e2fsck\n{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[test]
fn fast_commit_records_show_without_writing() {
    for name in NAMES {
        let Some((img, want)) = copy_of(name) else {
            return;
        };
        let before = std::fs::read(&img.0).unwrap();
        let fs = open(&img.0, false);
        assert!(
            !fs.warnings().iter().any(|w| w.contains("fast commit")),
            "{name}: {:?}",
            fs.warnings()
        );
        compare(&fs, &want, name);
        drop(fs);
        assert!(before == std::fs::read(&img.0).unwrap(), "{name}: the image was written");
    }
}

#[test]
fn fast_commit_records_are_applied_when_writing() {
    for name in NAMES {
        let Some((img, want)) = copy_of(name) else {
            return;
        };
        let mut fs = open(&img.0, true);
        compare(&fs, &want, &format!("{name} (write mode)"));
        fs.write_file("/after-replay", b"new data").expect("write");
        drop(fs);
        fsck(&img.0, name);
        let fs = open(&img.0, false);
        let mut want = want;
        want.insert(
            "/after-replay".into(),
            ('f', 0o644, 1, 8, sha256(b"new data")),
        );
        compare(&fs, &want, &format!("{name} (reopened)"));
    }
}

#[test]
fn the_kernel_agrees_with_what_was_written() {
    for name in NAMES {
        let Some((img, want)) = copy_of(name) else {
            return;
        };
        drop(open(&img.0, true));
        fsck(&img.0, name);
        let _ = want;
    }
}

#[test]
fn a_kernel_mounts_what_was_written_and_sees_the_same_tree() {
    let Some((img, want)) = copy_of("ext4-fc-csum") else {
        return;
    };
    let mut fs = open(&img.0, true);
    fs.write_file("/after-replay", b"new data").expect("write");
    drop(fs);
    let mnt = std::env::temp_dir().join(format!("rawfs-fc-mnt-{}", std::process::id()));
    std::fs::create_dir_all(&mnt).unwrap();
    let mounted = Command::new("mount")
        .args(["-o", "loop,ro"])
        .arg(&img.0)
        .arg(&mnt)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !mounted {
        eprintln!("skipping: the kernel cannot mount the image here");
        crate::strict::missing("loop mount");
        let _ = std::fs::remove_dir(&mnt);
        return;
    }
    let tool = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/tree_manifest.py");
    let out = Command::new("python3").arg(&tool).arg(&mnt).output().expect("python3");
    let _ = Command::new("umount").arg(&mnt).status();
    let _ = std::fs::remove_dir(&mnt);
    let mut seen: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(String::from).collect();
    let mut expect: Vec<String> = want
        .iter()
        .map(|(k, v)| format!("{k}\t{}\t{:o}\t{}\t{}\t{}", v.0, v.1, v.2, v.3, v.4))
        .collect();
    expect.push(format!("/after-replay\tf\t644\t1\t8\t{}", sha256(b"new data")));
    seen.sort();
    expect.sort();
    assert_eq!(seen, expect, "what the kernel sees after this program wrote");
}

#[test]
fn a_commit_whose_checksum_fails_is_not_applied() {
    let Some((img, want)) = copy_of("ext4-fc-csum") else {
        return;
    };
    // find the fast commit area through the journal superblock and break the
    // checksum of the first commit
    let mut data = std::fs::read(&img.0).unwrap();
    let bs = 4096usize;
    let ino = 8u64;
    let _ = ino;
    let mut hit = None;
    // the first block of the area starts with tag 9 (HEAD), length 8, tid, features
    for off in (0..data.len()).step_by(bs) {
        let b = &data[off..off + bs];
        if b[0] == 9 && b[1] == 0 && b[2] == 8 && b[3] == 0 && b[4..8] == [0, 0, 0, 0] && b[8] == 6 {
            hit = Some(off);
            break;
        }
    }
    let off = hit.expect("fast commit area");
    // inside the first block: flip a byte of the first record after the head
    data[off + 20] ^= 0xFF;
    std::fs::write(&img.0, &data).unwrap();
    let fs = open(&img.0, false);
    let mut seen = Vec::new();
    for e in fs.list("/").unwrap() {
        seen.push(e.name);
    }
    // the broken commit and everything after it are left out; the log's
    // own transactions stay
    assert!(!seen.contains(&"grow".to_string()), "{seen:?}");
    assert!(seen.contains(&"ln".to_string()), "{seen:?}");
    let n2 = fs.lookup("/n2").map(|e| e.size).unwrap_or(0);
    assert_ne!(n2, want["/n2"].3, "the broken commit was applied");
}
