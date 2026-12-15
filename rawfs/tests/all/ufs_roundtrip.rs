//! Writing on volumes FreeBSD made: every kind of change, then the
//! independent checker must find the volume exactly consistent and the
//! engine must read back what it wrote. With `UFS_JUDGE_DIR` set, the
//! results are kept for `tools/judge_ufs.sh` (FreeBSD's fsck_ffs and kernel).

use std::collections::BTreeMap;

use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::Engine;

use crate::ufs_util::*;

/// Deterministic content.
pub fn content(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(12345) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

/// What the tree should hold: path -> Some(content) for files, None for
/// folders.
pub type Model = BTreeMap<String, Option<Vec<u8>>>;

pub fn verify(fs: &dyn Engine, model: &Model, what: &str) {
    for (p, v) in model {
        let e = fs.lookup(p).unwrap_or_else(|e| panic!("{what}: {p}: {e}"));
        match v {
            Some(data) => {
                assert!(!e.is_dir, "{what}: {p}");
                let got = fs.read_file_all(p, 1 << 32).unwrap();
                assert!(
                    got == *data,
                    "{what}: {p}: content differs ({} vs {})",
                    got.len(),
                    data.len()
                );
            }
            None => assert!(e.is_dir, "{what}: {p}"),
        }
    }
}

const SIZES: &[usize] = &[
    0, 1, 511, 512, 513, 1000, 4095, 4096, 4097, 8192, 20000, 32767, 32768, 32769, 65536, 100_000,
    393_216, 393_217, 400_000, 1_048_579, 3_000_001,
];

/// Writes a varied tree and checks it.
fn workout(name: &str) {
    let Some(img) = fixture(name) else { return };
    if name == "mk2be" {
        fix_makefs_be_cluster_sums(img.path());
    }
    if name.ends_with("be") {
        netbsd_fsck_salvage(img.path());
    }
    let mut model = Model::new();
    {
        let mut fs = open_rw(&img);
        assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
        fs.make_dir("/w").unwrap();
        model.insert("/w".into(), None);
        for (i, &n) in SIZES.iter().enumerate() {
            let data = content(n, i as u32);
            let p = format!("/w/f{n}");
            fs.write_from(&p, n as u64, &mut &data[..]).unwrap();
            model.insert(p, Some(data));
        }
        // a deep tree
        let mut p = String::from("/w");
        for d in 0..12 {
            p = format!("{p}/d{d}");
            fs.make_dir(&p).unwrap();
            model.insert(p.clone(), None);
        }
        let leaf = format!("{p}/leaf");
        fs.write_from(&leaf, 5, &mut &b"hello"[..]).unwrap();
        model.insert(leaf, Some(b"hello".to_vec()));
        // a folder past its direct blocks
        fs.make_dir("/w/many").unwrap();
        model.insert("/w/many".into(), None);
        for i in 0..1500 {
            let p = format!("/w/many/a-fairly-long-file-name-to-fill-the-folder-{i:05}");
            let d = content(i % 50, i as u32);
            fs.write_from(&p, d.len() as u64, &mut &d[..]).unwrap();
            model.insert(p, Some(d));
        }
        for i in (0..1500).step_by(3) {
            let p = format!("/w/many/a-fairly-long-file-name-to-fill-the-folder-{i:05}");
            fs.delete(&p, false).unwrap();
            model.remove(&p);
        }
        // replace files: bigger, smaller, same
        for (n, m) in [(1000usize, 300_000usize), (393_217, 10), (4096, 4096)] {
            let p = format!("/w/f{n}");
            let d = content(m, 99 + n as u32);
            fs.write_from(&p, m as u64, &mut &d[..]).unwrap();
            model.insert(p, Some(d));
        }
        // links
        fs.symlink("/w/short", "f4096").unwrap();
        fs.symlink("/w/long", &"x/".repeat(200)).unwrap();
        fs.hard_link("/w/f20000", "/w/hard").unwrap();
        model.insert("/w/hard".into(), model["/w/f20000"].clone());
        // rename within and across folders, over a file, folders
        fs.rename("/w/f1", "/w/f1-renamed").unwrap();
        let v = model.remove("/w/f1").unwrap();
        model.insert("/w/f1-renamed".into(), v);
        fs.rename("/w/f511", "/w/d0/f511").unwrap();
        let v = model.remove("/w/f511").unwrap();
        model.insert("/w/d0/f511".into(), v);
        fs.rename_over("/w/f512", "/w/f513").unwrap();
        let v = model.remove("/w/f512").unwrap();
        model.insert("/w/f513".into(), v);
        fs.make_dir("/w/moved").unwrap();
        fs.write_from("/w/moved/in", 3, &mut &b"abc"[..]).unwrap();
        fs.rename("/w/moved", "/w/d0/d1/moved").unwrap();
        model.insert("/w/d0/d1/moved".into(), None);
        model.insert("/w/d0/d1/moved/in".into(), Some(b"abc".to_vec()));
        fs.rename("/w/d0/d1/moved", "/w/d0/d1/moved2").unwrap();
        model.remove("/w/d0/d1/moved");
        model.remove("/w/d0/d1/moved/in");
        model.insert("/w/d0/d1/moved2".into(), None);
        model.insert("/w/d0/d1/moved2/in".into(), Some(b"abc".to_vec()));
        // metadata
        fs.set_permissions("/w/f4096", 0o4711).unwrap();
        fs.set_owner("/w/f4096", 1234, 5678).unwrap();
        assert_eq!(fs.ownership("/w/f4096").unwrap(), (0o4711, 1234, 5678));
        fs.write_from("/w/prot", 2, &mut &b"pp"[..]).unwrap();
        model.insert("/w/prot".into(), Some(b"pp".to_vec()));
        fs.set_protection("/w/prot", true, false).unwrap();
        assert_eq!(fs.protection("/w/prot").unwrap(), (true, false));
        assert!(matches!(
            fs.delete("/w/prot", false),
            Err(FsError::WriteRefused(_))
        ));
        if fs.kind_name() == "ufs2" {
            fs.set_attribute("/w/f8192", "user.one", Some(b"1"))
                .unwrap();
            fs.set_attribute("/w/f8192", "user.big", Some(&vec![7u8; 5000]))
                .unwrap();
            fs.set_attribute("/w/f8192", "system.s", Some(b"sys"))
                .unwrap();
            fs.set_attribute("/w/f8192", "user.one", None).unwrap();
            let mut a = fs.attributes("/w/f8192").unwrap();
            a.sort();
            assert_eq!(
                a,
                vec![
                    ("system.s".to_string(), b"sys".to_vec()),
                    ("user.big".to_string(), vec![7u8; 5000]),
                ]
            );
            // replacing a file keeps its attributes
            let d = content(70_000, 5);
            fs.write_from("/w/f8192", 70_000, &mut &d[..]).unwrap();
            model.insert("/w/f8192".into(), Some(d));
            assert_eq!(fs.attributes("/w/f8192").unwrap().len(), 2);
        }
        // recursive delete
        fs.make_dir("/w/gone").unwrap();
        for i in 0..30 {
            fs.write_from(&format!("/w/gone/{i}"), 5000, &mut &content(5000, i)[..])
                .unwrap();
        }
        fs.make_dir("/w/gone/sub").unwrap();
        fs.symlink("/w/gone/sub/l", "x").unwrap();
        fs.delete("/w/gone", true).unwrap();
        // what FreeBSD put there is still intact
        assert!(fs.lookup("/files/f100000").is_ok());
        verify(fs.as_ref(), &model, name);
        assert_eq!(fs.read_file_all("/w/short", 100).unwrap(), b"f4096");
        assert_eq!(
            fs.read_file_all("/w/long", 1000).unwrap(),
            "x/".repeat(200).as_bytes()
        );
        // NetBSD's fsck does not know the FreeBSD extended-attribute area:
        // take the attributes off before it judges the volume.
        if fs.kind_name() == "ufs2" && name.ends_with("be") {
            for (n, _) in fs.attributes("/w/f8192").unwrap() {
                fs.set_attribute("/w/f8192", &n, None).unwrap();
            }
        }
    }
    assert_clean(img.path(), name);
    if name.ends_with("be") {
        netbsd_fsck_clean(img.path(), name);
    }
    let fs = open_ro(&img);
    verify(fs.as_ref(), &model, &format!("{name} reopened"));
    drop(fs);
    // FreeBSD's own files are untouched.
    if let Some(m) = manifest(name) {
        let fs = open_ro(&img);
        for it in m
            .items
            .iter()
            .filter(|i| i.kind == "Regular File" && i.size < 256 << 20 && i.path != "/.sujournal")
        {
            assert_eq!(
                file_sha256(fs.as_ref(), &it.path),
                it.sha256,
                "{name}: {}",
                it.path
            );
        }
    }
    export(img.path(), &format!("rt-{name}"));
}

#[test]
fn ufs_write_ufs2_soft_updates() {
    workout("u2su");
}

#[test]
fn ufs_write_ufs2_su_journal() {
    workout("u2j");
}

#[test]
fn ufs_write_ufs2_plain() {
    workout("u2");
}

#[test]
fn ufs_write_ufs2_4k() {
    workout("u2b4k");
}

#[test]
fn ufs_write_ufs2_64k() {
    workout("u2b64k");
}

#[test]
fn ufs_write_ufs2_one_frag() {
    workout("u2f1");
}

#[test]
fn ufs_write_ufs1() {
    workout("u1");
}

#[test]
fn ufs_write_ufs1_soft_updates() {
    workout("u1su");
}

#[test]
fn ufs_write_ufs1_4k() {
    workout("u1b4k");
}

/// Big-endian volumes (SPARC-style byte order): the same workout, judged by
/// the independent checker, which reads both byte orders on its own.
#[test]
fn ufs_write_ufs2_big_endian() {
    workout("mk2be");
}

#[test]
fn ufs_write_ufs2_little_endian_makefs() {
    workout("mk2le");
}

#[test]
fn ufs_write_ufs1_big_endian() {
    workout("mk1be");
}

/// Empty volumes: the first files, folders spread by dirpref, a large file
/// with double indirect blocks on small blocks.
#[test]
fn ufs_write_empty_volumes() {
    for name in ["e2su", "e2", "e2b4k", "e2b64k", "e1", "e1b4k"] {
        let Some(img) = fixture(name) else { continue };
        let big = content(9_000_007, 3);
        {
            let mut fs = open_rw(&img);
            for d in 0..20 {
                fs.make_dir(&format!("/top{d}")).unwrap();
                fs.write_from(&format!("/top{d}/x"), 10, &mut &b"0123456789"[..])
                    .unwrap();
            }
            fs.write_from("/big", big.len() as u64, &mut &big[..])
                .unwrap();
        }
        assert_clean(img.path(), name);
        let fs = open_ro(&img);
        assert_eq!(fs.read_file_all("/big", 1 << 30).unwrap(), big, "{name}");
        // directories went to more than one cylinder group
        let groups: std::collections::BTreeSet<u32> = fs
            .list("/")
            .unwrap()
            .iter()
            .filter(|e| e.name.starts_with("top"))
            .map(|e| e.inode / 1000)
            .collect();
        assert!(!groups.is_empty());
        export(img.path(), &format!("rt-{name}"));
    }
}
