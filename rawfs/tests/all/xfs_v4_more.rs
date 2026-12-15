//! V4 volumes (no CRCs): what the writer adds on its own as the kernel
//! does (the attribute and attr2 bits with the first attribute, the
//! lazy-count and non-lazy counters, version 2 inodes) and the features it
//! refuses. Judge: `xfs_repair -n`.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;

fn put(fs: &mut dyn Engine, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

fn churn(args: &[&str], name: &str) {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new(name, 300, args) else {
        return;
    };
    repair_ok(img.path(), "fresh");
    {
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{:?}", fs.write_refusal());
        fs.make_dir("/d").unwrap();
        put(&mut fs, "/d/a", &pattern(70_000, 1));
        put(&mut fs, "/small", &pattern(40, 2));
        fs.symlink("/ln", "d/a").unwrap();
        fs.hard_link("/small", "/d/small2").unwrap();
    }
    repair_ok(img.path(), "plain writes");
    {
        let mut fs = img.open_rw();
        // The first attribute of the volume sets the attribute bits.
        fs.set_attribute("/small", "user.k", Some(b"v")).unwrap();
        fs.set_attribute("/d/a", "user.big", Some(&vec![3u8; 5000])).unwrap();
    }
    repair_ok(img.path(), "attributes");
    {
        let mut fs = img.open_rw();
        fs.rename("/d/a", "/a2").unwrap();
        fs.delete("/small", false).unwrap();
        fs.delete("/d", true).unwrap();
    }
    repair_ok(img.path(), "renames and deletes");
    let fs = img.open_ro();
    assert_eq!(fs.read_file_all("/a2", 1 << 20).unwrap(), pattern(70_000, 1));
}

#[test]
fn xfs_v4_default_features() {
    churn(&["-m", "crc=0"], "v4m1");
}

#[test]
fn xfs_v4_without_lazy_count() {
    churn(&["-m", "crc=0", "-l", "lazy-count=0"], "v4m2");
}

#[test]
fn xfs_v4_with_the_attribute_bit_but_not_attr2() {
    churn(&["-m", "crc=0", "-i", "attr=1"], "v4m3");
}

#[test]
fn xfs_v4_with_the_old_inode_size() {
    churn(&["-m", "crc=0", "-i", "size=256"], "v4m4");
}
