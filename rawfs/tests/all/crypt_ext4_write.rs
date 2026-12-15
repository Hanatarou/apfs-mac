//! Writing into encrypted ext4 folders: images the Linux kernel made, opened
//! for writing with their keys. New files, folders and links come out
//! encrypted with the folder's policy; the kernel's own names are found
//! again byte for byte (a rename of one proves the name cipher is exact);
//! policies never mix; a locked folder is refused; e2fsck (which checks the
//! policy of every entry against its folder) stays clean.

use crate::crypt_common::*;
use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};
use std::path::PathBuf;

fn copy(img: &str) -> Option<PathBuf> {
    let p = fixture(img)?;
    let tmp = std::env::temp_dir().join(format!(
        "rawfs-cw-{}-{}",
        std::process::id(),
        p.file_name()?.to_str()?
    ));
    std::fs::copy(&p, &tmp).ok()?;
    Some(tmp)
}

fn open_rw(p: &PathBuf) -> Ext4Fs {
    let src = FileSource::open_rw(p.to_str().unwrap()).unwrap();
    Ext4Fs::open(
        Box::new(src),
        0,
        &OpenOptions {
            allow_dirty: false,
            writable: true,
        },
    )
    .expect("open for writing")
}

fn open_ro(p: &PathBuf) -> Ext4Fs {
    let src = FileSource::open(p.to_str().unwrap()).unwrap();
    Ext4Fs::open(Box::new(src), 0, &OpenOptions::default()).expect("open")
}

fn blob(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8)
        .collect()
}

fn run(img: &str, man: &str) {
    let (Some(p), Some(m)) = (copy(img), manifest(man)) else {
        return;
    };
    let mut fs = open_rw(&p);
    assert!(fs.writable(), "an encrypted volume opens for writing");

    // Locked: nothing in an encrypted folder is changed.
    let first = &m.folders[0];
    assert!(fs.write_file(&format!("{}/zz-x.txt", first.path), b"x").is_err());
    assert!(fs.make_dir(&format!("{}/zz-nd", first.path)).is_err());

    for d in &m.folders {
        fs.unlock(&d.part, &d.key_hex).unwrap();
    }
    let big = blob(300_000, 7);
    for d in &m.folders {
        let base = &d.path;
        // A name the kernel made is found again: rename it there and back.
        let (old, _) = d
            .items
            .iter()
            .find(|(k, v)| v.kind == 'f' && k.matches('/').count() == base.matches('/').count() + 1)
            .map(|(k, v)| (k.clone(), v.clone()))
            .expect("a file in the folder");
        let tmp = format!("{base}/zz-renamed");
        fs.rename(&old, &tmp).unwrap_or_else(|e| panic!("rename {old}: {e}"));
        fs.rename(&tmp, &old).unwrap();

        fs.write_file(&format!("{base}/zz-new.bin"), &big).unwrap();
        fs.write_file(&format!("{base}/zz-tiny"), b"hello").unwrap();
        fs.make_dir(&format!("{base}/zz-nd")).unwrap();
        fs.write_file(&format!("{base}/zz-nd/deep"), &big[..9000]).unwrap();
        fs.symlink(&format!("{base}/zz-lnk"), "zz-tiny").unwrap();
        fs.symlink(
            &format!("{base}/zz-lnk-long"),
            &"a-rather-long-target/".repeat(8),
        )
        .unwrap();
        // many names: the folder grows and splits
        for i in 0..150 {
            fs.write_file(&format!("{base}/zz-many-{i:03}-with-a-longer-name"), b"m")
                .unwrap();
        }
        // overwrite of a kernel-made file
        fs.write_file(&old, &big[..5000]).unwrap();
        fs.rename(&format!("{base}/zz-tiny"), &format!("{base}/zz-nd/moved")).unwrap();
        fs.delete(&format!("{base}/zz-many-007-with-a-longer-name"), false).unwrap();
        // a plain name cannot enter, nor an encrypted one leave
        assert!(fs.set_attribute(&old, "user.k", Some(b"v")).is_ok());
    }
    // Entries of one policy cannot be linked or moved to a plain place.
    let d0 = &m.folders[0];
    let some = format!("{}/zz-new.bin", d0.path);
    assert!(fs.hard_link(&some, "/escaped").is_err());
    assert!(fs.rename(&some, "/escaped").is_err());
    drop(fs);

    crate::verdict::assert_clean("ext4", &p, "encrypted writes");

    let mut fs = open_ro(&p);
    for d in &m.folders {
        fs.unlock(&d.part, &d.key_hex).unwrap();
        let base = &d.path;
        assert_eq!(fs.read_file_all(&format!("{base}/zz-new.bin"), 1 << 20).unwrap(), big);
        assert_eq!(fs.read_file_all(&format!("{base}/zz-nd/deep"), 1 << 20).unwrap(), &big[..9000]);
        assert_eq!(fs.read_file_all(&format!("{base}/zz-nd/moved"), 100).unwrap(), b"hello");
        assert_eq!(fs.read_symlink(&format!("{base}/zz-lnk")).unwrap(), "zz-tiny");
        assert_eq!(
            fs.read_symlink(&format!("{base}/zz-lnk-long")).unwrap(),
            "a-rather-long-target/".repeat(8)
        );
        let names: Vec<String> = fs.list(base).unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"zz-many-149-with-a-longer-name".to_string()));
        assert!(!names.contains(&"zz-many-007-with-a-longer-name".to_string()));
        assert_eq!(names.iter().filter(|n| n.starts_with("zz-many-")).count(), 149);
        // the folder holds no placeholder: every name was decrypted
        assert!(names.iter().all(|n| !n.starts_with("<encrypted name ")));
    }
    // Without the key the new entries are placeholders, like the old ones.
    let fs = open_ro(&p);
    for d in &m.folders {
        for k in fs.list(&d.path).unwrap() {
            assert!(k.name.starts_with("<encrypted name "), "{}", k.name);
        }
    }
    let _ = std::fs::remove_file(&p);
}

#[test]
fn crypt_ext4_write_v1_and_v2_4k() {
    run("ext4-crypt.img", "ext4-crypt.manifest");
}

#[test]
fn crypt_ext4_write_1k_blocks() {
    run("ext4-crypt-1k.img", "ext4-crypt-1k.manifest");
}

#[test]
fn crypt_ext4_write_iv_ino_lblk() {
    run("ext4-crypt-ino.img", "ext4-crypt-ino.manifest");
}

/// Without the key the placeholder names (`<encrypted name ...>`) still
/// resolve: an entry, even a whole empty folder, is removed by its
/// placeholder, and e2fsck stays clean.
#[test]
fn crypt_ext4_remove_by_placeholder_without_the_key() {
    let (Some(p), Some(m)) = (copy("ext4-crypt.img"), manifest("ext4-crypt.manifest")) else {
        return;
    };
    let d = &m.folders[0];
    let names = |fs: &Ext4Fs| -> Vec<String> {
        fs.list(&d.path).unwrap().into_iter().map(|e| e.name).collect()
    };
    let orig = names(&open_ro(&p));
    {
        let mut fs = open_rw(&p);
        fs.unlock(&d.part, &d.key_hex).unwrap();
        fs.write_file(&format!("{}/zz-gone.bin", d.path), &blob(70_000, 3)).unwrap();
        fs.make_dir(&format!("{}/zz-gone-dir", d.path)).unwrap();
        fs.make_dir(&format!("{}/zz-full-dir", d.path)).unwrap();
        fs.write_file(&format!("{}/zz-full-dir/x", d.path), b"x").unwrap();
    }
    // the placeholders of the three new entries are known from a keyed read
    let keyed: Vec<(String, bool)> = {
        let mut fs = open_ro(&p);
        fs.unlock(&d.part, &d.key_hex).unwrap();
        fs.list(&d.path)
            .unwrap()
            .into_iter()
            .filter(|e| e.name.starts_with("zz-gone") || e.name == "zz-full-dir")
            .map(|e| (e.name, e.is_dir))
            .collect()
    };
    assert_eq!(keyed.len(), 3);
    let mut fs = open_rw(&p);
    // locked: the plain name is refused, the placeholder works
    assert!(fs.delete(&format!("{}/zz-gone.bin", d.path), false).is_err());
    let holders: Vec<(String, bool)> =
        fs.list(&d.path).unwrap().into_iter().map(|e| (e.name, e.is_dir)).collect();
    // delete every placeholder that was not there in the original image
    let fresh: Vec<&(String, bool)> = holders.iter().filter(|(n, _)| !orig.contains(n)).collect();
    assert_eq!(fresh.len(), 3, "{holders:?}");
    // the non-empty folder is refused, the rest go
    let mut removed = 0;
    for (n, is_dir) in &fresh {
        let path = format!("{}/{n}", d.path);
        match fs.delete(&path, false) {
            Ok(()) => removed += 1,
            Err(e) => assert!(*is_dir && e.to_string().contains("not empty"), "{path}: {e}"),
        }
    }
    assert_eq!(removed, 2);
    drop(fs);
    crate::verdict::assert_clean("ext4", &p, "removal by placeholder");
    let mut fs = open_ro(&p);
    fs.unlock(&d.part, &d.key_hex).unwrap();
    let left: Vec<String> = names(&fs);
    assert!(!left.contains(&"zz-gone.bin".to_string()));
    assert!(!left.contains(&"zz-gone-dir".to_string()));
    assert!(left.contains(&"zz-full-dir".to_string()));
    let _ = std::fs::remove_file(&p);
}

/// Byte ranges written into an encrypted file: they start and end anywhere
/// (inside a block, across blocks, past the end with a gap), each block is
/// enciphered with the tweak of its own number, and the kernel-made policy
/// reads back what was written (and e2fsck stays clean).
fn range_run(img: &str, man: &str) {
    let (Some(p), Some(m)) = (copy(img), manifest(man)) else {
        return;
    };
    let mut fs = open_rw(&p);
    for d in &m.folders {
        fs.unlock(&d.part, &d.key_hex).unwrap();
    }
    let mut models: Vec<(String, Vec<u8>)> = Vec::new();
    for d in &m.folders {
        let path = format!("{}/zz-range.bin", d.path);
        let mut model = blob(10_000, 11);
        fs.write_file(&path, &model).unwrap();
        // (offset, length): inside one block, over a block edge, over many
        // blocks, from the very start, and past the end with a gap.
        for (i, (off, len)) in [(5usize, 7usize), (4090, 20), (1000, 9000), (0, 1), (12_345, 3000), (40_000, 17), (8191, 2)]
            .into_iter()
            .enumerate()
        {
            let patch = blob(len, 40 + i as u8);
            fs.write_range(&path, off as u64, &patch).unwrap();
            if model.len() < off + len {
                model.resize(off + len, 0);
            }
            model[off..off + len].copy_from_slice(&patch);
            assert_eq!(
                fs.read_file_all(&path, 1 << 20).unwrap(),
                model,
                "{path}: after range {i} ({off}, {len})"
            );
        }
        models.push((path, model));
    }
    // A locked folder is not written into.
    drop(fs);
    let mut fs = open_rw(&p);
    assert!(fs.write_range(&models[0].0, 0, b"x").is_err());
    drop(fs);
    crate::verdict::assert_clean("ext4", &p, "encrypted byte ranges");
    let mut fs = open_ro(&p);
    for (d, (path, model)) in m.folders.iter().zip(&models) {
        fs.unlock(&d.part, &d.key_hex).unwrap();
        assert_eq!(&fs.read_file_all(path, 1 << 20).unwrap(), model);
    }
    let _ = std::fs::remove_file(&p);
}

#[test]
fn crypt_ext4_write_range_v1_and_v2_4k() {
    range_run("ext4-crypt.img", "ext4-crypt.manifest");
}

#[test]
fn crypt_ext4_write_range_1k_blocks() {
    range_run("ext4-crypt-1k.img", "ext4-crypt-1k.manifest");
}

#[test]
fn crypt_ext4_write_range_iv_ino_lblk() {
    range_run("ext4-crypt-ino.img", "ext4-crypt-ino.manifest");
}
