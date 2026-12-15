//! F2FS writing: every change is checked by fsck.f2fs and read back, both
//! by the engine (after reopening) and against a model of the tree.

use std::io::Cursor;

use crate::f2fs_util::*;
use rawfscore::fs_engine::Engine;

pub const WRITE_FEATURES: &[&str] = &[
    "",
    "extra_attr,inode_checksum,sb_checksum,flexible_inline_xattr,inode_crtime,lost_found",
    "extra_attr,inode_checksum,flexible_inline_xattr,inode_crtime,compression,verity",
];

pub fn put(fs: &mut dyn Engine, model: &mut Tree, path: &str, data: Vec<u8>) {
    fs.write_from(path, data.len() as u64, &mut Cursor::new(&data))
        .unwrap_or_else(|e| panic!("write {path} ({} bytes): {e}", data.len()));
    model.insert(path.to_string(), ('-', data));
}

pub fn mkdir(fs: &mut dyn Engine, model: &mut Tree, path: &str) {
    fs.make_dir(path)
        .unwrap_or_else(|e| panic!("mkdir {path}: {e}"));
    model.insert(path.to_string(), ('d', Vec::new()));
}

/// Removes `path` and everything under it from the model.
pub fn model_remove(model: &mut Tree, path: &str) {
    let prefix = format!("{path}/");
    model.retain(|k, _| k != path && !k.starts_with(&prefix));
}

/// Moves `from` (and everything under it) to `to` in the model.
pub fn model_rename(model: &mut Tree, from: &str, to: &str) {
    model_remove(model, to);
    let prefix = format!("{from}/");
    let moved: Vec<(String, (char, Vec<u8>))> = model
        .iter()
        .filter(|(k, _)| *k == from || k.starts_with(&prefix))
        .map(|(k, v)| (format!("{to}{}", &k[from.len()..]), v.clone()))
        .collect();
    model_remove(model, from);
    model.extend(moved);
}

/// fsck must accept the volume, and a fresh open must see the model.
pub fn verify(img: &Image, model: &Tree, when: &str) {
    img.assert_clean(when);
    let fs = img.open_ro();
    assert_same(model, &engine_tree(&*fs), when);
}

const SIZES: &[usize] = &[
    0,
    1,
    100,
    3000,
    3400,
    4095,
    4096,
    4097,
    8192 + 17,
    923 * 4096 - 1,
    923 * 4096,
    923 * 4096 + 5000,
    (923 + 1018) * 4096 + 1,
    (923 + 2 * 1018) * 4096 + 3,
    (923 + 2 * 1018 + 1018 * 3) * 4096 + 7,
];

#[test]
fn f2fs_roundtrip_files_dirs_links() {
    for (i, features) in WRITE_FEATURES.iter().enumerate() {
        let mut args = Vec::new();
        if !features.is_empty() {
            args.extend(["-O", features]);
        }
        let Some(img) = Image::new(&format!("rt{i}"), 256, &args) else {
            return;
        };
        let when = |s: &str| format!("features '{features}': {s}");
        let mut model = {
            let fs = img.open_ro();
            engine_tree(&*fs)
        };
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{}", when("writable"));

        // Files of many sizes, across inline data, direct, indirect and
        // double indirect node levels.
        mkdir(&mut *fs, &mut model, "/sizes");
        for (k, &n) in SIZES.iter().enumerate() {
            put(
                &mut *fs,
                &mut model,
                &format!("/sizes/f{k}-{n}"),
                pattern(n, k as u8),
            );
        }
        drop(fs);
        verify(&img, &model, &when("sizes"));

        // Overwrite in place with other sizes (grow, shrink, inline <-> blocks).
        let mut fs = img.open_rw();
        for (k, &n) in SIZES.iter().enumerate() {
            let other = SIZES[(k + 5) % SIZES.len()];
            put(
                &mut *fs,
                &mut model,
                &format!("/sizes/f{k}-{n}"),
                pattern(other, 200 - k as u8),
            );
        }
        drop(fs);
        verify(&img, &model, &when("overwrite"));

        // A deep tree and a big directory (inline dentries, then hashed
        // levels).
        let mut fs = img.open_rw();
        let mut p = String::new();
        for d in 0..20 {
            p.push_str(&format!("/deep{d}"));
            mkdir(&mut *fs, &mut model, &p);
        }
        put(&mut *fs, &mut model, &format!("{p}/leaf"), pattern(5000, 9));
        mkdir(&mut *fs, &mut model, "/big");
        for k in 0..700 {
            let name = if k % 50 == 0 {
                format!("/big/{}-{k}", "n".repeat(240))
            } else {
                format!("/big/file-{k}")
            };
            put(&mut *fs, &mut model, &name, pattern(k % 300, k as u8));
        }
        drop(fs);
        verify(&img, &model, &when("deep and big"));

        // Delete half of the big directory, rename, move between folders,
        // replace an existing file, rename a directory.
        let mut fs = img.open_rw();
        for k in (0..700).step_by(2) {
            let name = if k % 50 == 0 {
                format!("/big/{}-{k}", "n".repeat(240))
            } else {
                format!("/big/file-{k}")
            };
            fs.delete(&name, false)
                .unwrap_or_else(|e| panic!("delete {name}: {e}"));
            model_remove(&mut model, &name);
        }
        fs.rename("/big/file-1", "/big/renamed").expect("rename");
        model_rename(&mut model, "/big/file-1", "/big/renamed");
        fs.rename("/big/file-3", "/sizes/moved").expect("move");
        model_rename(&mut model, "/big/file-3", "/sizes/moved");
        fs.rename_over("/big/file-5", "/big/file-7")
            .expect("replace");
        model_rename(&mut model, "/big/file-5", "/big/file-7");
        fs.rename("/deep0/deep1", "/big/deepmoved")
            .expect("move dir");
        model_rename(&mut model, "/deep0/deep1", "/big/deepmoved");
        assert!(
            fs.rename("/big", "/big/deepmoved/x").is_err(),
            "into itself"
        );
        assert!(fs.make_dir("/big/renamed").is_err(), "exists");
        assert!(fs.delete("/sizes", false).is_err(), "not empty");
        drop(fs);
        verify(&img, &model, &when("delete and rename"));

        // Links, permissions, owner, protection, attributes.
        let mut fs = img.open_rw();
        fs.hard_link("/big/renamed", "/sizes/hard")
            .expect("hard link");
        model.insert("/sizes/hard".into(), model["/big/renamed"].clone());
        fs.symlink("/sizes/sym", "../big/renamed").expect("symlink");
        model.insert("/sizes/sym".into(), ('l', b"../big/renamed".to_vec()));
        let long = "x/".repeat(1500);
        fs.symlink("/sizes/longsym", &long).expect("long symlink");
        model.insert("/sizes/longsym".into(), ('l', long.into_bytes()));
        fs.set_permissions("/sizes/hard", 0o640).expect("chmod");
        fs.set_owner("/sizes/hard", 1234, 5678).expect("chown");
        fs.set_attribute("/sizes/hard", "user.small", Some(b"value"))
            .expect("xattr");
        let bigval = pattern(3000, 1);
        fs.set_attribute("/sizes/hard", "user.big", Some(&bigval))
            .expect("big xattr");
        fs.set_protection("/sizes/moved", true, false)
            .expect("immutable");
        drop(fs);
        verify(&img, &model, &when("links and metadata"));
        let fs = img.open_rw();
        let (mode, uid, gid) = fs.ownership("/big/renamed").expect("ownership");
        assert_eq!((mode & 0o7777, uid, gid), (0o640, 1234, 5678));
        let attrs = fs.attributes("/sizes/hard").expect("attributes");
        assert!(
            attrs
                .iter()
                .any(|(n, v)| n == "user.small" && v == b"value")
        );
        assert!(attrs.iter().any(|(n, v)| n == "user.big" && *v == bigval));
        assert_eq!(fs.protection("/sizes/moved").expect("prot"), (true, false));
        let mut fs = fs;
        assert!(fs.delete("/sizes/moved", false).is_err(), "immutable");
        fs.set_protection("/sizes/moved", false, false)
            .expect("clear");
        fs.set_attribute("/sizes/hard", "user.big", None)
            .expect("rm xattr");
        // Unlinking one name keeps the other.
        fs.delete("/big/renamed", false).expect("unlink");
        model_remove(&mut model, "/big/renamed");
        // Recursive delete of a whole tree.
        fs.delete("/deep0", true).expect("rm -r");
        model_remove(&mut model, "/deep0");
        drop(fs);
        verify(&img, &model, &when("unlink and rm -r"));
        let fs = img.open_ro();
        let attrs = fs.attributes("/sizes/hard").expect("attributes");
        assert!(!attrs.iter().any(|(n, _)| n == "user.big"));
    }
}

/// Many small checkpoints: the logs move to new segments, segments empty
/// out and get reused, and the NAT/SIT journals overflow into their blocks.
#[test]
fn f2fs_roundtrip_churn() {
    let Some(img) = Image::new(
        "churn",
        64,
        &["-O", "extra_attr,inode_checksum,flexible_inline_xattr"],
    ) else {
        return;
    };
    let mut model = {
        let fs = img.open_ro();
        engine_tree(&*fs)
    };
    let mut fs = img.open_rw();
    for round in 0..6 {
        for k in 0..120 {
            let path = format!("/c{}", k % 40);
            let n = (k * 7919 + round * 104_729) % 200_000;
            put(&mut *fs, &mut model, &path, pattern(n, (k + round) as u8));
        }
        drop(fs);
        verify(&img, &model, &format!("churn round {round}"));
        fs = img.open_rw();
    }
    // Fill the volume until it refuses, then make sure the refusal left a
    // clean volume, and free space again.
    let mut k = 0;
    loop {
        let path = format!("/fill{k}");
        let data = pattern(3 << 20, k as u8);
        match fs.write_from(&path, data.len() as u64, &mut Cursor::new(&data)) {
            Ok(()) => {
                model.insert(path, ('-', data));
            }
            Err(_) => break,
        }
        k += 1;
        assert!(k < 100, "volume never filled");
    }
    drop(fs);
    verify(&img, &model, "full");
    let mut fs = img.open_rw();
    for j in 0..k {
        let path = format!("/fill{j}");
        fs.delete(&path, false).expect("delete fill");
        model_remove(&mut model, &path);
    }
    put(&mut *fs, &mut model, "/after", pattern(1 << 20, 3));
    drop(fs);
    verify(&img, &model, "after full");
}
