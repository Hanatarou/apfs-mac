//! Writing into encrypted F2FS folders: images the Linux kernel made, opened
//! for writing with their keys. New files, folders and links come out
//! encrypted with the folder's policy, kernel-made names are found again
//! byte for byte (renamed there and back), policies never mix, a locked
//! folder is refused, and fsck.f2fs (which hashes every stored name) agrees.

use crate::crypt_common::*;
use rawfscore::disk::FileSource;
use rawfscore::fs_engine::{self, Engine};
use std::path::PathBuf;

fn copy(img: &str) -> Option<PathBuf> {
    let p = fixture(img)?;
    let tmp = std::env::temp_dir().join(format!(
        "rawfs-cwf-{}-{}",
        std::process::id(),
        p.file_name()?.to_str()?
    ));
    std::fs::copy(&p, &tmp).ok()?;
    Some(tmp)
}

fn open(p: &PathBuf, writable: bool) -> Box<dyn Engine> {
    let src = if writable {
        FileSource::open_rw(p.to_str().unwrap()).unwrap()
    } else {
        FileSource::open(p.to_str().unwrap()).unwrap()
    };
    fs_engine::open("f2fs", Box::new(src), 0, writable)
        .unwrap()
        .expect("open")
}

fn blob(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed) ^ (i >> 8) as u8)
        .collect()
}

fn put(fs: &mut dyn Engine, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

fn run(img: &str, man: &str) {
    let (Some(p), Some(m)) = (copy(img), manifest(man)) else {
        return;
    };
    let mut fs = open(&p, true);
    assert!(fs.writable(), "an encrypted volume opens for writing");
    let first = &m.folders[0];
    assert!(
        fs.write_from(&format!("{}/zz-x", first.path), 1, &mut &b"x"[..])
            .is_err()
    );
    assert!(fs.make_dir(&format!("{}/zz-nd", first.path)).is_err());

    for d in &m.folders {
        fs.unlock(&d.part, &d.key_hex).unwrap();
    }
    let big = blob(300_000, 5);
    for d in &m.folders {
        let base = &d.path;
        let old = d
            .items
            .iter()
            .find(|(k, v)| v.kind == 'f' && k.matches('/').count() == base.matches('/').count() + 1)
            .map(|(k, _)| k.clone())
            .expect("a file in the folder");
        let tmp = format!("{base}/zz-renamed");
        fs.rename(&old, &tmp).unwrap_or_else(|e| panic!("rename {old}: {e}"));
        fs.rename(&tmp, &old).unwrap();

        put(&mut *fs, &format!("{base}/zz-new.bin"), &big);
        put(&mut *fs, &format!("{base}/zz-tiny"), b"hello");
        fs.make_dir(&format!("{base}/zz-nd")).unwrap();
        put(&mut *fs, &format!("{base}/zz-nd/deep"), &big[..9000]);
        fs.symlink(&format!("{base}/zz-lnk"), "zz-tiny").unwrap();
        for i in 0..150 {
            put(&mut *fs, &format!("{base}/zz-many-{i:03}-with-a-longer-name"), b"m");
        }
        put(&mut *fs, &old, &big[..5000]);
        fs.rename(&format!("{base}/zz-tiny"), &format!("{base}/zz-nd/moved")).unwrap();
        fs.delete(&format!("{base}/zz-many-007-with-a-longer-name"), false).unwrap();
        fs.hard_link(&format!("{base}/zz-new.bin"), &format!("{base}/zz-nd/hl")).unwrap();
    }
    let d0 = &m.folders[0];
    let some = format!("{}/zz-new.bin", d0.path);
    assert!(fs.hard_link(&some, "/escaped").is_err());
    assert!(fs.rename(&some, "/escaped").is_err());
    drop(fs);

    if let Err(e) = crate::f2fs_util::fsck_path(&p) {
        panic!("fsck.f2fs after encrypted writes:\n{e}");
    }

    let mut fs = open(&p, false);
    for d in &m.folders {
        fs.unlock(&d.part, &d.key_hex).unwrap();
        let base = &d.path;
        assert_eq!(fs.read_file_all(&format!("{base}/zz-new.bin"), 1 << 20).unwrap(), big);
        assert_eq!(fs.read_file_all(&format!("{base}/zz-nd/hl"), 1 << 20).unwrap(), big);
        assert_eq!(fs.read_file_all(&format!("{base}/zz-nd/deep"), 1 << 20).unwrap(), &big[..9000]);
        assert_eq!(fs.read_file_all(&format!("{base}/zz-nd/moved"), 100).unwrap(), b"hello");
        assert!(fs.lookup(&format!("{base}/zz-lnk")).unwrap().is_symlink);
        let names: Vec<String> = fs.list(base).unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"zz-many-149-with-a-longer-name".to_string()));
        assert!(!names.contains(&"zz-many-007-with-a-longer-name".to_string()));
        assert_eq!(names.iter().filter(|n| n.starts_with("zz-many-")).count(), 149);
        assert!(names.iter().all(|n| !n.starts_with("<encrypted name ")));
    }
    let fs = open(&p, false);
    for d in &m.folders {
        for k in fs.list(&d.path).unwrap() {
            assert!(k.name.starts_with("<encrypted name "), "{}", k.name);
        }
    }
    let _ = std::fs::remove_file(&p);
}

#[test]
fn crypt_f2fs_write_v1_and_v2() {
    run("f2fs-crypt.img", "f2fs-crypt.manifest");
}

#[test]
fn crypt_f2fs_write_iv_ino_lblk() {
    run("f2fs-crypt-ino.img", "f2fs-crypt-ino.manifest");
}

/// Without the key the placeholder names (`<encrypted name ...>`) still
/// resolve: entries, even an empty folder, are removed by placeholder, and
/// fsck.f2fs agrees.
#[test]
fn crypt_f2fs_remove_by_placeholder_without_the_key() {
    let (Some(p), Some(m)) = (copy("f2fs-crypt.img"), manifest("f2fs-crypt.manifest")) else {
        return;
    };
    let d = &m.folders[0];
    let names = |fs: &dyn Engine| -> Vec<String> {
        fs.list(&d.path).unwrap().into_iter().map(|e| e.name).collect()
    };
    let orig = names(&*open(&p, false));
    {
        let mut fs = open(&p, true);
        fs.unlock(&d.part, &d.key_hex).unwrap();
        put(&mut *fs, &format!("{}/zz-gone.bin", d.path), &blob(70_000, 3));
        fs.make_dir(&format!("{}/zz-gone-dir", d.path)).unwrap();
        fs.make_dir(&format!("{}/zz-full-dir", d.path)).unwrap();
        put(&mut *fs, &format!("{}/zz-full-dir/x", d.path), b"x");
    }
    let mut fs = open(&p, true);
    assert!(fs.delete(&format!("{}/zz-gone.bin", d.path), false).is_err());
    let fresh: Vec<(String, bool)> = fs
        .list(&d.path)
        .unwrap()
        .into_iter()
        .filter(|e| !orig.contains(&e.name))
        .map(|e| (e.name, e.is_dir))
        .collect();
    assert_eq!(fresh.len(), 3, "{fresh:?}");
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
    if let Err(e) = crate::f2fs_util::fsck_path(&p) {
        panic!("fsck.f2fs after removal by placeholder:\n{e}");
    }
    let mut fs = open(&p, false);
    fs.unlock(&d.part, &d.key_hex).unwrap();
    let left = names(&*fs);
    assert!(!left.contains(&"zz-gone.bin".to_string()));
    assert!(!left.contains(&"zz-gone-dir".to_string()));
    assert!(left.contains(&"zz-full-dir".to_string()));
    let _ = std::fs::remove_file(&p);
}
