//! F2FS volumes written by the Linux kernel (tools/make_test_images_f2fs.sh):
//! read byte for byte, then changed by the engine and checked by fsck.

use std::io::Cursor;

use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::Engine;

use crate::f2fs_roundtrip::{model_remove, model_rename, verify};
use crate::f2fs_util::*;

/// What fill_common in the fixture script adds to the tree.
fn common_tree(tree: &Tree) -> Tree {
    let mut want = tree.clone();
    want.insert("/medium-hard".into(), tree["/medium"].clone());
    want.insert("/prot".into(), ('d', Vec::new()));
    want.insert("/prot/immutable".into(), ('-', b"immutable\n".to_vec()));
    want.insert("/prot/append".into(), ('-', b"append\n".to_vec()));
    want
}

fn has_attr(fs: &dyn Engine, path: &str, name: &str, value: Option<&[u8]>) -> bool {
    fs.attributes(path)
        .expect("attributes")
        .iter()
        .any(|(n, v)| n == name && value.is_none_or(|w| w == &v[..]))
}

#[test]
fn f2fs_reads_and_changes_kernel_volumes() {
    let Some((dir, tree)) = fixture_tree() else {
        return;
    };
    let want = common_tree(&tree);
    for name in ["f2fs-kernel.img", "f2fs-plain.img"] {
        let Some(img) = Image::fixture(name) else {
            continue;
        };
        let fs = img.open_ro();
        assert_same(&want, &engine_tree(&*fs), name);
        assert!(
            has_attr(&*fs, "/small", "user.small", Some(b"value")),
            "{name}"
        );
        let big: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        assert!(has_attr(&*fs, "/small", "user.big", Some(&big)), "{name}");
        assert!(
            has_attr(&*fs, "/medium", "trusted.t", Some(b"trusted value")),
            "{name}"
        );
        assert!(
            has_attr(&*fs, "/block4k", "system.posix_acl_access", None),
            "{name}: ACL"
        );
        let (mode, uid, gid) = fs.ownership("/inline-max").expect("ownership");
        assert_eq!((mode & 0o7777, uid, gid), (0o640, 1234, 5678), "{name}");
        assert_eq!(fs.protection("/prot/immutable").unwrap(), (true, false));
        assert_eq!(fs.protection("/prot/append").unwrap(), (false, true));
        assert_eq!(
            fs.lookup("/medium").unwrap().inode,
            fs.lookup("/medium-hard").unwrap().inode
        );
        drop(fs);

        // Change the kernel's volume.
        let mut model = want.clone();
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
        assert!(fs.delete("/prot/immutable", false).is_err());
        fs.delete("/many", true).expect("rm -r");
        model_remove(&mut model, "/many");
        fs.rename("/medium", "/deep0/medium").expect("move");
        model_rename(&mut model, "/medium", "/deep0/medium");
        let data = pattern(700_000, 42);
        fs.write_from("/medium-hard", data.len() as u64, &mut Cursor::new(&data))
            .expect("overwrite a hard link");
        model.insert("/medium-hard".into(), ('-', data.clone()));
        model.insert("/deep0/medium".into(), ('-', data));
        fs.set_attribute("/small", "user.big", None).expect("xattr");
        fs.make_dir("/new").expect("mkdir");
        model.insert("/new".into(), ('d', Vec::new()));
        drop(fs);
        verify(&img, &model, &format!("{name} changed"));
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn f2fs_reads_kernel_compressed_volumes() {
    let Some((dir, tree)) = fixture_tree() else {
        return;
    };
    let mut want = Tree::new();
    want.insert("/c".into(), ('d', Vec::new()));
    for (k, v) in &tree {
        want.insert(format!("/c{k}"), v.clone());
    }
    for alg in ["lzo", "lz4", "zstd", "lzo-rle"] {
        let name = format!("f2fs-comp-{alg}.img");
        let Some(img) = Image::fixture(&name) else {
            continue;
        };
        let fs = img.open_ro();
        eprintln!("reading {name}");
        assert_same(&want, &engine_tree(&*fs), &name);
        // Make sure the kernel really compressed the files.
        let ino = fs.lookup("/c/big").unwrap().inode;
        let dump = dump_inode(&img, ino).expect("dump.f2fs");
        let line = dump
            .lines()
            .find(|l| l.starts_with("i_compr_blocks"))
            .unwrap_or_default()
            .to_string();
        assert!(
            !line.is_empty() && !line.contains("[0x       0 : 0]"),
            "{name}: /c/big is not compressed: {line}"
        );
        drop(fs);
        // A compressed file that is rewritten is stored as it is from then
        // on; new files of a folder that compresses are stored as they are.
        let mut fs = img.open_rw();
        assert!(fs.writable());
        fs.write_from("/c/big", 3, &mut Cursor::new(b"abc"))
            .expect("rewrite a compressed file");
        fs.write_from("/c/new-in-compressed-folder", 300_000, &mut Cursor::new(vec![7u8; 300_000]))
            .expect("a new file in a compressing folder");
        fs.delete("/c/medium", false)
            .expect("delete a compressed file");
        fs.rename("/c/small", "/small")
            .expect("move a compressed file");
        drop(fs);
        let mut model = want.clone();
        model.insert("/c/big".into(), ('-', b"abc".to_vec()));
        model.insert(
            "/c/new-in-compressed-folder".into(),
            ('-', vec![7u8; 300_000]),
        );
        model_remove(&mut model, "/c/medium");
        model_rename(&mut model, "/c/small", "/small");
        verify(&img, &model, &format!("{name} changed"));
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn f2fs_casefold_folders() {
    let Some(img) = Image::fixture("f2fs-casefold.img") else {
        return;
    };
    let mut fs = img.open_rw();
    assert_eq!(fs.read_file_all("/cf/mixed.TXT", 100).unwrap(), b"mixed\n");
    assert_eq!(fs.read_file_all("/cf/file-299", 100).unwrap(), b"299\n");
    assert!(fs.lookup("/cf/subdir").unwrap().is_dir);
    assert!(
        fs.lookup("/PLAIN.txt").is_err(),
        "only +F folders ignore case"
    );
    // A name that differs only in case is the same name.
    assert!(fs.make_dir("/cf/SUBDIR").is_err());
    fs.write_from("/cf/MIXED.txt", 2, &mut Cursor::new(b"hi"))
        .expect("overwrite through another case");
    fs.write_from("/cf/New-File", 3, &mut Cursor::new(b"new"))
        .expect("new name");
    fs.delete("/cf/FILE-7", false)
        .expect("delete through another case");
    fs.rename("/cf/file-8", "/cf/Renamed").expect("rename");
    drop(fs);
    img.assert_clean("casefold changes");
    let fs = img.open_ro();
    assert_eq!(fs.read_file_all("/cf/mixed.txt", 100).unwrap(), b"hi");
    assert_eq!(fs.read_file_all("/cf/new-file", 100).unwrap(), b"new");
    assert!(fs.lookup("/cf/file-7").is_err());
    assert_eq!(fs.read_file_all("/cf/RENAMED", 100).unwrap(), b"8\n");
    let names: Vec<String> = fs
        .list("/cf")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.contains(&"MiXeD.txt".to_string()),
        "the stored case stays"
    );
    assert!(names.contains(&"New-File".to_string()));
}

#[test]
fn f2fs_locked_encrypted_folders_are_refused() {
    let Some(img) = Image::fixture("f2fs-encrypted.img") else {
        return;
    };
    let mut fs = img.open_rw();
    assert_eq!(fs.read_file_all("/clear.txt", 100).unwrap(), b"clear\n");
    let secret = fs.list("/secret");
    if secret.as_ref().is_ok_and(|l| l.is_empty()) {
        eprintln!("skipping: the fixture has no encrypted folder (see f2fs-fixtures.log)");
        return;
    }
    assert!(matches!(secret, Err(FsError::Unsupported(_))), "{secret:?}");
    let before = std::fs::read(img.path()).unwrap();
    assert!(
        fs.write_from("/secret/x", 1, &mut Cursor::new(b"x"))
            .is_err()
    );
    assert!(fs.rename("/clear.txt", "/secret/clear.txt").is_err());
    assert!(std::fs::read(img.path()).unwrap() == before);
    fs.write_from("/other.txt", 5, &mut Cursor::new(b"other"))
        .expect("write outside the encrypted folder");
    drop(fs);
    img.assert_clean("write next to an encrypted folder");
}

#[test]
fn f2fs_orphans_are_kept() {
    let Some(img) = Image::fixture("f2fs-orphan.img") else {
        return;
    };
    let mut fs = img.open_rw();
    assert_eq!(fs.read_file_all("/keep.txt", 100).unwrap(), b"keep\n");
    assert!(fs.lookup("/orphan").is_err());
    if fs.writable() {
        fs.write_from("/more", 4, &mut Cursor::new(b"more"))
            .expect("write");
        drop(fs);
        img.assert_clean("write with orphans present");
    } else {
        eprintln!("orphan volume opened read-only: {:?}", fs.info().warnings);
    }
}

/// Marks an inode as encrypted (i_advise bit 4) in place; the volume has
/// no inode checksums. Stands in for a kernel-made fscrypt policy.
fn mark_encrypted(img: &Image, ino: u32) {
    let mut all = std::fs::read(img.path()).unwrap();
    let mut best: Option<(u64, usize)> = None;
    for at in (0..all.len()).step_by(4096) {
        let f = &all[at + 4072..at + 4096];
        let nid = u32::from_le_bytes(f[0..4].try_into().unwrap());
        let i = u32::from_le_bytes(f[4..8].try_into().unwrap());
        let flag = u32::from_le_bytes(f[8..12].try_into().unwrap());
        let ver = u64::from_le_bytes(f[12..20].try_into().unwrap());
        if nid == ino && i == ino && flag >> 3 == 0 && best.is_none_or(|(v, _)| ver >= v) {
            best = Some((ver, at));
        }
    }
    let (_, at) = best.expect("inode block");
    all[at + 2] |= 0x04;
    std::fs::write(img.path(), all).unwrap();
}

#[test]
fn f2fs_locked_encrypted_inodes_are_refused() {
    let Some(img) = Image::new("enc", 64, &["-O", "extra_attr,encrypt"]) else {
        return;
    };
    let mut fs = img.open_rw();
    fs.make_dir("/secret").unwrap();
    fs.write_from("/secret/f", 3, &mut Cursor::new(b"abc"))
        .unwrap();
    fs.write_from("/file", 3, &mut Cursor::new(b"abc")).unwrap();
    fs.write_from("/plain", 3, &mut Cursor::new(b"abc"))
        .unwrap();
    let dir = fs.lookup("/secret").unwrap().inode;
    let file = fs.lookup("/file").unwrap().inode;
    drop(fs);
    mark_encrypted(&img, dir);
    mark_encrypted(&img, file);
    let mut fs = img.open_rw();
    assert!(matches!(fs.list("/secret"), Err(FsError::Unsupported(_))));
    assert!(matches!(
        fs.read_file_all("/file", 100),
        Err(FsError::Unsupported(_))
    ));
    assert_eq!(fs.read_file_all("/plain", 100).unwrap(), b"abc");
    let before = std::fs::read(img.path()).unwrap();
    assert!(
        fs.write_from("/secret/x", 1, &mut Cursor::new(b"x"))
            .is_err()
    );
    assert!(fs.write_from("/file", 1, &mut Cursor::new(b"x")).is_err());
    assert!(fs.rename("/plain", "/secret/plain").is_err());
    assert!(
        std::fs::read(img.path()).unwrap() == before,
        "refusals changed the image"
    );
    fs.write_from("/plain", 4, &mut Cursor::new(b"more"))
        .unwrap();
    drop(fs);
    img.assert_clean("write next to encrypted inodes");
}

/// Casefold is Unicode, not ASCII: accents, decomposed forms and full
/// folding (ß = ss) are the same name, and fsck.f2fs (which hashes the
/// folded names with its own tables) agrees with the stored hashes.
#[test]
fn f2fs_casefold_unicode_names() {
    let Some(img) = Image::fixture("f2fs-casefold.img") else {
        return;
    };
    let mut fs = img.open_rw();
    fs.write_from("/cf/\u{c4}rger.txt", 1, &mut Cursor::new(b"a"))
        .unwrap();
    fs.write_from("/cf/Stra\u{df}e", 1, &mut Cursor::new(b"s"))
        .unwrap();
    fs.make_dir("/cf/\u{3a3}IGMA").unwrap();
    // the same names in other forms
    assert!(fs.make_dir("/cf/\u{e4}RGER.TXT").is_err());
    assert!(fs.make_dir("/cf/A\u{308}rger.txt").is_err());
    assert!(fs.make_dir("/cf/STRASSE").is_err());
    assert!(fs.make_dir("/cf/\u{3c3}igma").is_err());
    fs.write_from("/cf/STRASSE", 2, &mut Cursor::new(b"s2"))
        .expect("replaces the same name");
    drop(fs);
    img.assert_clean("unicode casefold names");
    let fs = img.open_ro();
    assert_eq!(fs.read_file_all("/cf/\u{e4}rger.txt", 10).unwrap(), b"a");
    assert_eq!(fs.read_file_all("/cf/a\u{308}rger.TXT", 10).unwrap(), b"a");
    assert_eq!(fs.read_file_all("/cf/strasse", 10).unwrap(), b"s2");
    assert!(fs.lookup("/cf/\u{3c3}igma").unwrap().is_dir);
}
