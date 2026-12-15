//! Reflink copies made by the engine (`Engine::reflink`): the copy shares
//! the data blocks of the source, and the refcount btree, the reverse map
//! (when the volume has one) and the free-space counters must stay exact.
//! Judge: `xfs_repair -n` after every step.

use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;

fn put(fs: &mut dyn Engine, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

fn same(fs: &dyn Engine, p: &str, want: &[u8]) {
    assert_eq!(fs.read_file_all(p, 1 << 30).unwrap(), want, "{p}");
}

fn churn(args: &[&str], name: &str) {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new(name, 300, args) else {
        return;
    };
    repair_ok(img.path(), "fresh");
    let a = pattern(1_500_000, 11);
    {
        let mut fs = img.open_rw();
        assert!(fs.writable(), "{:?}", fs.write_refusal());
        assert!(fs.supports_reflink());
        put(&mut fs, "/a", &a);
        put(&mut fs, "/small", &pattern(100, 5));
        fs.make_dir("/d").unwrap();
        fs.set_attribute("/a", "user.tag", Some(b"x")).unwrap();
        fs.reflink("/a", "/b").unwrap();
        fs.reflink("/b", "/d/c").unwrap();
        fs.reflink("/small", "/small2").unwrap();
        assert!(fs.reflink("/a", "/b").is_err(), "the name is taken");
        assert!(fs.reflink("/d", "/dd").is_err(), "folders are refused");
    }
    repair_ok(img.path(), "after three reflinks");
    {
        let fs = img.open_ro();
        for p in ["/a", "/b", "/d/c"] {
            same(&fs, p, &a);
        }
        same(&fs, "/small2", &pattern(100, 5));
        let attrs = fs.attributes("/b").unwrap();
        assert!(attrs.iter().any(|(n, v)| n == "user.tag" && v == b"x"), "{attrs:?}");
    }
    {
        let mut fs = img.open_rw();
        put(&mut fs, "/a", &pattern(900_000, 12));
    }
    repair_ok(img.path(), "source overwritten");
    {
        let mut fs = img.open_rw();
        same(&fs, "/b", &a);
        same(&fs, "/d/c", &a);
        fs.delete("/b", false).unwrap();
    }
    repair_ok(img.path(), "one copy deleted");
    {
        let mut fs = img.open_rw();
        same(&fs, "/d/c", &a);
        fs.reflink("/d/c", "/e").unwrap();
        fs.delete("/d/c", false).unwrap();
    }
    repair_ok(img.path(), "reflink of the last copy");
    {
        let mut fs = img.open_rw();
        same(&fs, "/e", &a);
        for p in ["/e", "/a", "/small", "/small2"] {
            fs.delete(p, false).unwrap();
        }
    }
    repair_ok(img.path(), "everything deleted");
}

#[test]
fn xfs_reflink_create_with_rmapbt() {
    churn(&["-m", "reflink=1,rmapbt=1"], "rlc1");
}

#[test]
fn xfs_reflink_create_without_rmapbt() {
    churn(&["-m", "reflink=1,rmapbt=0"], "rlc2");
}

/// Many copies of one file, so the counts grow past two and the records
/// split and merge again as copies go away one by one.
#[test]
fn xfs_reflink_create_many_copies() {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new("rlc3", 300, &["-m", "reflink=1,rmapbt=1"]) else {
        return;
    };
    let a = pattern(600_000, 21);
    {
        let mut fs = img.open_rw();
        put(&mut fs, "/a", &a);
        for k in 0..12 {
            fs.reflink("/a", &format!("/c{k}")).unwrap();
        }
    }
    repair_ok(img.path(), "twelve copies");
    for k in [3, 0, 11, 5, 7, 1, 2, 4, 6, 8, 9, 10] {
        let mut fs = img.open_rw();
        same(&fs, &format!("/c{k}"), &a);
        fs.delete(&format!("/c{k}"), false).unwrap();
        drop(fs);
        repair_ok(img.path(), &format!("copy {k} deleted"));
    }
    let fs = img.open_ro();
    same(&fs, "/a", &a);
}

/// A volume made without reflink cannot take one (turning the feature on
/// needs a refcount btree in every AG): refused, nothing changes.
#[test]
fn xfs_reflink_create_refused_without_the_feature() {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new("rlc4", 300, &["-m", "reflink=0"]) else {
        return;
    };
    let mut fs = img.open_rw();
    assert!(!fs.supports_reflink());
    put(&mut fs, "/a", &pattern(5000, 1));
    assert!(fs.reflink("/a", "/b").is_err());
    drop(fs);
    repair_ok(img.path(), "after the refusal");
}
