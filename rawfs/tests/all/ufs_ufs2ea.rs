//! NetBSD's UFS2ea (UFS2 with extended attributes, its own superblock
//! magic): the layout is UFS2's, so the writer treats it as UFS2. The
//! volumes here are makefs UFS2 images whose magic is changed in every
//! superblock copy (what `ufs2ea-flip` does); the checker is the judge, and
//! the images go back to the UFS2 magic for the FreeBSD fsck_ffs
//! (tools/judge_ufs.sh, UFS_JUDGE_DIR).

use std::path::Path;

use crate::ufs_roundtrip::content;
use crate::ufs_util::*;

const UFS2: u32 = 0x1954_0119;
const UFS2EA: u32 = 0x1901_2038;

/// Changes the magic of every superblock copy of the image, whatever its
/// byte order, from `from` to `to`; returns how many were changed.
fn flip(path: &Path, from: u32, to: u32) -> usize {
    let mut d = std::fs::read(path).unwrap();
    let mut n = 0;
    let mut p = 1372;
    while p + 4 <= d.len() {
        for big in [false, true] {
            let (a, b) = if big {
                (from.to_be_bytes(), to.to_be_bytes())
            } else {
                (from.to_le_bytes(), to.to_le_bytes())
            };
            if d[p..p + 4] == a {
                // a superblock: its block size is a power of two
                let o = p - 1372 + 48;
                let bs = if big {
                    u32::from_be_bytes(d[o..o + 4].try_into().unwrap())
                } else {
                    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
                };
                if (4096..=65536).contains(&bs) && bs.is_power_of_two() {
                    d[p..p + 4].copy_from_slice(&b);
                    n += 1;
                }
            }
        }
        p += 512;
    }
    std::fs::write(path, d).unwrap();
    n
}

fn run(name: &str) {
    let Some(img) = fixture(name) else { return };
    if name == "mk2be" {
        fix_makefs_be_cluster_sums(img.path());
    }
    assert_clean(img.path(), "makefs image");
    let copies = flip(img.path(), UFS2, UFS2EA);
    assert!(copies >= 2, "{copies} superblock copies");
    {
        let fs = open_ro(&img);
        assert!(fs.info().warnings.iter().any(|w| w.contains("ufs2ea")) || fs.kind_name().contains("ufs"));
    }
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
    fs.make_dir("/ea").unwrap();
    let a = content(70_000, 1);
    fs.write_from("/ea/a", a.len() as u64, &mut &a[..]).unwrap();
    for i in 0..40 {
        let d = content(100 + i * 31, i as u32);
        fs.write_from(&format!("/ea/f{i}"), d.len() as u64, &mut &d[..]).unwrap();
    }
    fs.set_attribute("/ea/a", "user.one", Some(b"1")).unwrap();
    fs.set_attribute("/ea/a", "user.big", Some(&vec![7u8; 5000])).unwrap();
    fs.set_attribute("/ea/a", "system.s", Some(b"sys")).unwrap();
    fs.set_attribute("/ea/f3", "user.x", Some(b"xx")).unwrap();
    fs.set_attribute("/ea/a", "user.one", None).unwrap();
    let mut at = fs.attributes("/ea/a").unwrap();
    at.sort();
    assert_eq!(
        at,
        vec![
            ("system.s".to_string(), b"sys".to_vec()),
            ("user.big".to_string(), vec![7u8; 5000]),
        ]
    );
    // replacing the file keeps the attributes; deleting frees the area
    let b = content(90_000, 2);
    fs.write_from("/ea/a", b.len() as u64, &mut &b[..]).unwrap();
    assert_eq!(fs.attributes("/ea/a").unwrap().len(), 2);
    fs.delete("/ea/f3", false).unwrap();
    drop(fs);
    assert_clean(img.path(), "after writing on UFS2ea");
    let fs = open_ro(&img);
    assert!(fs.read_file_all("/ea/a", 1 << 32).unwrap() == b);
    drop(fs);
    // back to the UFS2 magic: same volume for the FreeBSD fsck_ffs
    assert_eq!(flip(img.path(), UFS2EA, UFS2), copies);
    assert_clean(img.path(), "as UFS2 again");
    export(img.path(), &format!("ufs2ea-{name}"));
}

#[test]
fn ufs2ea_is_written_little_endian() {
    run("mk2le");
}

#[test]
fn ufs2ea_is_written_big_endian() {
    run("mk2be");
}
