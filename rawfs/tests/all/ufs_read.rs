//! Reading volumes FreeBSD made (newfs, the FreeBSD kernel, makefs), and
//! comparing every object with the manifest FreeBSD wrote for it.

use std::collections::BTreeSet;

use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::Engine;

use crate::ufs_util::*;

/// Compares the whole tree with the manifest. `exact_meta` also compares
/// owners, modes, flags and inode numbers (images the FreeBSD kernel
/// wrote; makefs copies are compared for content only).
fn compare(fs: &dyn Engine, m: &Manifest, exact_meta: bool, what: &str) -> usize {
    let mut checked = 0;
    for it in &m.items {
        let e = fs
            .lookup(&it.path)
            .unwrap_or_else(|err| panic!("{what}: lookup {}: {err}", it.path));
        let ctx = format!("{what}: {}", it.path);
        match it.kind.as_str() {
            // The journal file is rewritten by the kernel at unmount.
            "Regular File" if it.path == "/.sujournal" => {}
            "Regular File" => {
                assert!(!e.is_dir && !e.is_symlink, "{ctx}");
                assert_eq!(e.size, it.size, "{ctx}");
                // 3 GB sparse files are covered by ufs_read_sparse_far.
                if it.size < 256 << 20 {
                    assert_eq!(file_sha256(fs, &it.path), it.sha256, "{ctx}");
                }
                // Reads at odd offsets give the same bytes (small files only).
                let data = if it.size <= 8 << 20 {
                    fs.read_file_all(&it.path, 1 << 33).expect(&ctx)
                } else {
                    Vec::new()
                };
                if !data.is_empty() {
                    for &(off, len) in &[(1u64, 7usize), (4095, 3), (data.len() as u64 / 2, 70000)]
                    {
                        if off >= data.len() as u64 {
                            continue;
                        }
                        let mut buf = vec![0u8; len];
                        let n = fs.read_file(&it.path, off, &mut buf).expect(&ctx);
                        let end = (off as usize + n).min(data.len());
                        assert_eq!(&buf[..n], &data[off as usize..end], "{ctx} at {off}");
                    }
                }
            }
            "Directory" => {
                assert!(e.is_dir, "{ctx}");
                let names: BTreeSet<String> = fs
                    .list(&it.path)
                    .expect(&ctx)
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                let prefix = if it.path.is_empty() {
                    "/".to_string()
                } else {
                    format!("{}/", it.path)
                };
                let want: BTreeSet<String> = m
                    .items
                    .iter()
                    .filter_map(|x| x.path.strip_prefix(&prefix))
                    .filter(|r| !r.is_empty() && !r.contains('/'))
                    .map(String::from)
                    .collect();
                assert_eq!(names, want, "{ctx}");
            }
            "Symbolic Link" => {
                assert!(e.is_symlink, "{ctx}");
                let t = fs.read_file_all(&it.path, 1 << 20).expect(&ctx);
                assert_eq!(String::from_utf8_lossy(&t), it.link, "{ctx}");
                assert_eq!(e.size, it.size, "{ctx}");
            }
            _ => {
                // fifos and other special files: present with the right type
                assert_eq!(e.mode & 0o170000, it.mode & 0o170000, "{ctx}");
            }
        }
        if exact_meta {
            assert_eq!(e.mode, it.mode, "{ctx}: mode");
            assert_eq!(e.inode, it.ino, "{ctx}: inode");
            let (perm, uid, gid) = fs.ownership(&it.path).expect(&ctx);
            assert_eq!(u32::from(perm), it.mode & 0o7777, "{ctx}");
            assert_eq!((uid, gid), (it.uid, it.gid), "{ctx}");
            let (imm, app) = fs.protection(&it.path).expect(&ctx);
            assert_eq!(imm, it.flags & 0x0002_0002 != 0, "{ctx}: immutable");
            assert_eq!(app, it.flags & 0x0004_0004 != 0, "{ctx}: append");
            let mut want: Vec<(String, Vec<u8>)> = m
                .attrs
                .iter()
                .filter(|a| a.0 == it.path)
                .map(|a| (format!("{}.{}", a.1, a.2), a.3.clone()))
                .collect();
            let mut have = fs.attributes(&it.path).expect(&ctx);
            want.sort();
            have.sort();
            assert_eq!(have, want, "{ctx}: attributes");
        }
        checked += 1;
    }
    checked
}

fn read_fixture(name: &str, kind: &str) {
    let Some(img) = fixture(name) else { return };
    let Some(m) = manifest(name) else { return };
    let fs = open_ro(&img);
    assert_eq!(fs.kind_name(), kind);
    let n = compare(fs.as_ref(), &m, true, name);
    assert!(n > 1000, "{name}: only {n} objects");
    // The checker agrees with FreeBSD that the volume is consistent.
    assert_clean(img.path(), name);
}

#[test]
fn ufs_read_ufs2_soft_updates() {
    read_fixture("u2su", "ufs2");
}

#[test]
fn ufs_read_ufs2_plain() {
    read_fixture("u2", "ufs2");
}

#[test]
fn ufs_read_ufs2_journaled() {
    read_fixture("u2j", "ufs2");
}

#[test]
fn ufs_read_ufs2_4k_blocks_triple_indirect() {
    read_fixture("u2b4k", "ufs2");
}

#[test]
fn ufs_read_ufs2_64k_blocks() {
    read_fixture("u2b64k", "ufs2");
}

#[test]
fn ufs_read_ufs2_one_fragment_per_block() {
    read_fixture("u2f1", "ufs2");
}

#[test]
fn ufs_read_ufs1() {
    read_fixture("u1", "ufs1");
}

#[test]
fn ufs_read_ufs1_soft_updates() {
    read_fixture("u1su", "ufs1");
}

#[test]
fn ufs_read_ufs1_4k_blocks() {
    read_fixture("u1b4k", "ufs1");
}

/// FreeBSD's makefs, both byte orders and both versions.
#[test]
fn ufs_read_makefs_both_endians() {
    let Some(m) = manifest("mk") else {
        eprintln!("skipping: no makefs manifest");
        return;
    };
    for name in ["mk1le", "mk1be", "mk2le", "mk2be"] {
        let Some(img) = fixture(name) else { continue };
        let fs = open_ro(&img);
        let n = compare(fs.as_ref(), &m, false, name);
        assert!(n > 1000, "{name}");
        let info = fs.info();
        assert_eq!(
            info.features.iter().any(|f| f == "big-endian"),
            name.ends_with("be"),
            "{name}"
        );
        if name.ends_with("le") {
            assert_clean(img.path(), name);
        }
    }
}

/// Big sparse files read back as zeros in the holes, with the bytes
/// FreeBSD put past the double indirect range.
#[test]
fn ufs_read_sparse_far() {
    for name in ["u2b4k", "u1b4k", "u2"] {
        let Some(img) = fixture(name) else { continue };
        let fs = open_ro(&img);
        let mut buf = [0u8; 9];
        assert_eq!(fs.read_file("/sparse/far", 0, &mut buf).unwrap(), 9);
        assert_eq!(&buf, b"far-start");
        let mut buf = [0u8; 7];
        fs.read_file("/sparse/far", 2_999_999_993, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"far-end", "{name}");
        let mut buf = vec![1u8; 1 << 16];
        fs.read_file("/sparse/far", 1 << 30, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0), "{name}");
        assert_eq!(fs.lookup("/sparse/far").unwrap().size, 3_000_000_000);
    }
}

#[test]
fn ufs_read_info_and_features() {
    let Some(img) = fixture("u2su") else { return };
    let fs = open_ro(&img);
    let info = fs.info();
    assert_eq!(info.kind, "ufs2");
    assert!(
        info.features.iter().any(|f| f == "soft-updates"),
        "{:?}",
        info.features
    );
    assert!(info.unknown_features.is_empty());
    assert!(info.free_blocks > 0 && info.free_blocks < info.block_count);
    assert!(!fs.writable());
    let Some(img) = fixture("u2j") else { return };
    let fs = open_rw(&img);
    assert!(fs.info().features.iter().any(|f| f == "su-journal"));
    // Clean SU+J volumes are writable (see ufs_safety::ufs_su_journal_rules).
    assert!(fs.writable());
}

/// Unreadable things are errors, never wrong data.
#[test]
fn ufs_read_errors() {
    let Some(img) = fixture("u2su") else { return };
    let fs = open_ro(&img);
    assert!(matches!(fs.lookup("/nope"), Err(FsError::NotFound(_))));
    assert!(matches!(
        fs.read_file_all("/files", 10),
        Err(FsError::NotAFile(_))
    ));
    assert!(matches!(
        fs.list("/files/f1"),
        Err(FsError::NotADirectory(_))
    ));
    assert!(fs.read_file_all("/files/large", 10).is_err());
}

/// NetBSD's makefs (the host's `makefs -t ffs`), both versions: read back,
/// then written on and checked. (FreeBSD itself does not accept these
/// images, so they are judged here only by the checker.)
#[test]
fn ufs_netbsd_makefs_images() {
    use crate::ufs_roundtrip::content;
    let dir = std::env::temp_dir().join(format!("rawfs-ufs-nb-{}", std::process::id()));
    let tree = dir.join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..30)
        .map(|i| (format!("/sub/f{i}"), content(i * 7919, i as u32)))
        .collect();
    for (p, d) in &files {
        std::fs::write(tree.join(&p[1..]), d).unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("sub/f1", tree.join("link")).unwrap();
    for v in [1, 2] {
        let img = Img(dir.join(format!("nb{v}.img")));
        let o = std::process::Command::new("makefs")
            .args([
                "-t",
                "ffs",
                "-o",
                &format!("version={v},density=4096"),
                "-s",
                "16m",
            ])
            .arg(img.path())
            .arg(&tree)
            .output();
        if !o.is_ok_and(|o| o.status.success()) {
            eprintln!("skipping: makefs unavailable");
            return;
        }
        assert_clean(img.path(), "netbsd makefs");
        {
            let mut fs = open_rw(&img);
            for (p, d) in &files {
                assert_eq!(&fs.read_file_all(p, 1 << 30).unwrap(), d, "v{v} {p}");
            }
            assert_eq!(fs.read_file_all("/link", 100).unwrap(), b"sub/f1");
            fs.write_from("/new", 300_000, &mut &content(300_000, 77)[..])
                .unwrap();
            fs.rename("/sub/f3", "/f3").unwrap();
            fs.delete("/sub/f4", false).unwrap();
        }
        assert_clean(img.path(), "netbsd makefs after writes");
        let fs = open_ro(&img);
        assert_eq!(
            fs.read_file_all("/new", 1 << 30).unwrap(),
            content(300_000, 77)
        );
        assert_eq!(fs.read_file_all("/f3", 1 << 30).unwrap(), files[3].1);
    }
    let _ = std::fs::remove_dir_all(dir);
}
