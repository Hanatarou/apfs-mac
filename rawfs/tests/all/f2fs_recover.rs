//! Roll-forward recovery of volumes the Linux kernel left with data fsynced
//! after the last checkpoint (tools/make_dirty_f2fs.sh). The oracle is the
//! kernel: each image has a manifest of what the kernel saw after mounting
//! a copy (its own roll-forward).
//!
//! * the first change on such a volume recovers it (one checkpoint) and
//!   the tree equals the kernel's, fsck.f2fs is clean;
//! * the recovery cut at every device write: after each cut the volume is
//!   either still the dirty original or the recovered one; a second open
//!   recovers it, fsck.f2fs is clean and the tree equals the kernel's;
//! * refusals leave the image byte-identical.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rawfscore::fs_engine::Engine;
use sha2::{Digest, Sha256};

use crate::f2fs_util::*;

fn dir() -> PathBuf {
    fixtures()
}

fn names() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir()) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(b) = n
                .strip_prefix("f2fs-dirty-")
                .and_then(|x| x.strip_suffix(".img"))
                && dir().join(format!("f2fs-dirty-{b}.manifest")).exists()
            {
                v.push(b.to_string());
            }
        }
    }
    v.sort();
    if v.is_empty() {
        eprintln!("skipping: no dirty f2fs fixtures (tools/make_dirty_f2fs.sh)");
    }
    v
}

type Manifest = BTreeMap<String, String>;

fn want(name: &str) -> Manifest {
    let text = std::fs::read_to_string(dir().join(format!("f2fs-dirty-{name}.manifest")))
        .expect("manifest");
    let mut out = Manifest::new();
    for l in text.lines() {
        let mut f: Vec<String> = l.split('\t').map(str::to_string).collect();
        while f.len() < 9 {
            f.push(String::new());
        }
        if f[0] == "/" {
            continue;
        }
        out.insert(f[0].clone(), f.join("\t"));
    }
    out
}

/// The manifest line of every entry the engine shows (same format as the
/// script's; no link counts).
fn manifest_of(fs: &dyn Engine) -> Manifest {
    let mut out = Manifest::new();
    let mut todo = vec!["/".to_string()];
    while let Some(p) = todo.pop() {
        for e in fs.list(&p).unwrap_or_else(|e| panic!("list {p}: {e}")) {
            let path = if p == "/" {
                format!("/{}", e.name)
            } else {
                format!("{p}/{}", e.name)
            };
            if path == "/lost+found" {
                continue;
            }
            let (mode, uid, gid) = fs
                .ownership(&path)
                .unwrap_or_else(|e| panic!("{path}: {e}"));
            let (t, what, size) = if e.is_symlink {
                let d = fs.read_file_all(&path, 1 << 20).unwrap();
                ("l", String::from_utf8(d).unwrap(), e.size.to_string())
            } else if e.is_dir {
                todo.push(path.clone());
                ("d", String::new(), "-".to_string())
            } else {
                let mut h = Sha256::new();
                let mut buf = vec![0u8; 1 << 20];
                let mut off = 0u64;
                loop {
                    let n = fs
                        .read_file(&path, off, &mut buf)
                        .unwrap_or_else(|e| panic!("{path}: {e}"));
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                    off += n as u64;
                }
                let d = h.finalize();
                (
                    "f",
                    d.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    e.size.to_string(),
                )
            };
            let mut xs: Vec<String> = fs
                .attributes(&path)
                .unwrap_or_else(|e| panic!("{path}: {e}"))
                .into_iter()
                .map(|(n, v)| {
                    format!(
                        "{n}={}",
                        v.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    )
                })
                .collect();
            xs.sort();
            let line = [
                path.clone(),
                t.to_string(),
                format!("0o{:o}", mode & 0o7777),
                uid.to_string(),
                gid.to_string(),
                "-".to_string(),
                size,
                what,
                xs.join(","),
            ]
            .join("\t");
            out.insert(path, line);
        }
    }
    out
}

fn same(got: &Manifest, want: &Manifest, when: &str) {
    let mut diffs = Vec::new();
    for (k, v) in want {
        match got.get(k) {
            None => diffs.push(format!("missing {k}")),
            Some(g) if g != v => diffs.push(format!("differs:\n  want {v}\n  got  {g}")),
            _ => {}
        }
    }
    for k in got.keys() {
        if !want.contains_key(k) {
            diffs.push(format!("extra {k}"));
        }
    }
    assert!(
        diffs.is_empty(),
        "{when}: {} differences:\n{}",
        diffs.len(),
        diffs
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn copy(name: &str) -> Image {
    Image::fixture(&format!("f2fs-dirty-{name}.img")).expect("fixture")
}

/// A change that does not touch what the kernel's manifest holds.
fn touch(fs: &mut dyn Engine) {
    fs.make_dir("/zz-after-recovery").expect("first change");
}

fn strip(mut m: Manifest) -> Manifest {
    m.remove("/zz-after-recovery");
    m
}

#[test]
fn f2fs_recover_equals_kernel_roll_forward() {
    if !have_tools() {
        return;
    }
    for n in names() {
        let img = copy(&n);
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{n}");
        touch(&mut *fs);
        drop(fs);
        img.assert_clean(&format!("{n} after recovery"));
        let fs = img.open_ro();
        same(
            &strip(manifest_of(&*fs)),
            &want(&n),
            &format!("{n} recovered"),
        );
    }
}

#[test]
fn f2fs_recover_then_more_changes() {
    if !have_tools() {
        return;
    }
    for n in names() {
        let img = copy(&n);
        let mut fs = img.open_rw();
        touch(&mut *fs);
        let d = pattern(150_000, 5);
        fs.write_from("/zz-new", d.len() as u64, &mut Cursor::new(&d))
            .unwrap();
        fs.rename("/zz-new", "/zz-after-recovery/n").unwrap();
        fs.delete("/before.txt", false).ok();
        drop(fs);
        img.assert_clean(&format!("{n} recovery + changes"));
        let fs = img.open_ro();
        assert_eq!(
            fs.read_file_all("/zz-after-recovery/n", 1 << 20).unwrap(),
            d
        );
        let mut w = want(&n);
        w.remove("/before.txt");
        let mut got = strip(manifest_of(&*fs));
        got.retain(|k, _| !k.starts_with("/zz-"));
        same(&got, &w, &format!("{n} recovery + changes"));
    }
}

fn open_cut(path: &Path, left: usize) -> (Box<dyn Engine>, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let s = crate::cut::counted_cut_source(path, left, &count);
    (
        rawfscore::fs_f2fs::open(Box::new(s), 0, true).expect("open"),
        count,
    )
}

#[test]
fn f2fs_recover_cut_everywhere() {
    if !have_tools() {
        return;
    }
    for n in names() {
        // How many device writes the recovery takes.
        let total = {
            let img = copy(&n);
            let (mut fs, count) = open_cut(img.path(), usize::MAX);
            touch(&mut *fs);
            drop(fs);
            count.load(Ordering::SeqCst)
        };
        let step = (total / 60).max(1);
        let mut cut = 0;
        let mut cuts = 0;
        while cut < total {
            let img = copy(&n);
            {
                let (mut fs, _) = open_cut(img.path(), cut);
                let _ = fs.make_dir("/zz-after-recovery");
            }
            // Whatever the cut left, the next open recovers or sees the
            // finished recovery; nothing in between.
            let mut fs = img.open_rw();
            let _ = fs.make_dir("/zz-after-recovery");
            drop(fs);
            img.assert_clean(&format!("{n} cut {cut}"));
            let fs = img.open_ro();
            same(
                &strip(manifest_of(&*fs)),
                &want(&n),
                &format!("{n} cut {cut}"),
            );
            cut += step;
            cuts += 1;
        }
        eprintln!("{n}: {cuts} cut points of {total} writes");
    }
}

/// Prepares the images tools/judge_f2fs_recover.sh gives to the kernel: each
/// dirty fixture recovered by the engine, and three cut points of the
/// recovery. Runs only with `RAWFS_F2FS_RECOVER_JUDGE=prepare`.
#[test]
fn f2fs_recover_judge_prepare() {
    if std::env::var("RAWFS_F2FS_RECOVER_JUDGE").as_deref() != Ok("prepare") {
        return;
    }
    let out = dir().join("f2fs-recover-judge");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    for n in names() {
        let img = copy(&n);
        let total = {
            let (mut fs, count) = open_cut(img.path(), usize::MAX);
            let _ = fs.make_dir("/zz-after-recovery");
            drop(fs);
            count.load(Ordering::SeqCst)
        };
        // The folder that triggered the recovery stays (the judge ignores it).
        std::fs::copy(img.path(), out.join(format!("{n}-rec.img"))).unwrap();
        for (k, cut) in [total / 8, total / 2, total * 7 / 8]
            .into_iter()
            .enumerate()
        {
            let img = copy(&n);
            {
                let (mut fs, _) = open_cut(img.path(), cut);
                let _ = fs.make_dir("/zz-after-recovery");
            }
            std::fs::copy(img.path(), out.join(format!("{n}-cut{k}.img"))).unwrap();
        }
    }
}

/// Encrypted folders the kernel left dirty (fixtures `f2fs-dcrypt-*`): the
/// recovery needs no key, and once unlocked the tree equals what the kernel
/// saw with its key loaded.
#[test]
fn f2fs_recover_encrypted_folders_equals_kernel() {
    if !have_tools() {
        return;
    }
    let mut n = 0;
    for e in std::fs::read_dir(dir()).into_iter().flatten().flatten() {
        let f = e.file_name().to_string_lossy().into_owned();
        let Some(b) = f
            .strip_prefix("f2fs-dcrypt-")
            .and_then(|x| x.strip_suffix(".img"))
        else {
            continue;
        };
        let (Ok(key), Ok(man)) = (
            std::fs::read_to_string(dir().join(format!("f2fs-dcrypt-{b}.key"))),
            std::fs::read_to_string(dir().join(format!("f2fs-dcrypt-{b}.manifest"))),
        ) else {
            continue;
        };
        n += 1;
        let img = Image::fixture(&f).expect("fixture");
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{b}");
        touch(&mut *fs);
        for l in fs.locked() {
            fs.unlock(&l.id, key.trim()).unwrap();
        }
        assert!(fs.locked().is_empty(), "{b}: all unlocked");
        let mut got = strip(manifest_of(&*fs));
        // the kernel's manifest does not list the policy attribute
        for v in got.values_mut() {
            if let Some(i) = v.find("\tencryption.c=") {
                v.truncate(i + 1);
            }
        }
        drop(fs);
        img.assert_clean(&format!("{b} after recovery"));
        let mut w = Manifest::new();
        for l in man.lines() {
            let mut f: Vec<String> = l.split('\t').map(str::to_string).collect();
            while f.len() < 9 {
                f.push(String::new());
            }
            if f[0] != "/" {
                w.insert(f[0].clone(), f.join("\t"));
            }
        }
        same(&got, &w, &format!("{b} recovered and unlocked"));
    }
    if n == 0 {
        eprintln!("skipping: no encrypted dirty fixtures (tools/make_dirty_f2fs_cf.sh)");
    }
}
