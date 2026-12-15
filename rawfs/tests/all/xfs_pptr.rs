//! Volumes with parent pointers (`mkfs.xfs -n parent=1`): every name of
//! every inode has a (parent, generation, name) attribute, kept in step by
//! create, link, unlink, rename and delete. Judge: `xfs_repair -n`, which
//! checks each directory entry against the pointer of the child (and the
//! reverse).

use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;

fn put(fs: &mut dyn Engine, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

#[test]
fn xfs_parent_pointers_stay_exact() {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new("pptr", 300, &["-n", "parent=1"]) else {
        return;
    };
    repair_ok(img.path(), "fresh");
    {
        let fs = img.open_rw();
        assert!(fs.writable(), "{:?}", fs.write_refusal());
    }
    let steps: Vec<(&str, Box<dyn Fn(&mut dyn Engine)>)> = vec![
        (
            "create",
            Box::new(|fs| {
                fs.make_dir("/d").unwrap();
                fs.make_dir("/d/e").unwrap();
                put(fs, "/a", &pattern(3000, 1));
                put(fs, "/d/b", &pattern(300_000, 2));
                fs.symlink("/ln", "d/b").unwrap();
                fs.symlink("/ln-long", &"x".repeat(300)).unwrap();
            }),
        ),
        (
            "hard links",
            Box::new(|fs| {
                fs.hard_link("/a", "/d/a2").unwrap();
                fs.hard_link("/a", "/d/e/a3").unwrap();
            }),
        ),
        ("unlink one name", Box::new(|fs| fs.delete("/a", false).unwrap())),
        (
            "rename a file",
            Box::new(|fs| fs.rename("/d/a2", "/d/e/moved").unwrap()),
        ),
        (
            "rename a folder",
            Box::new(|fs| fs.rename("/d/e", "/e2").unwrap()),
        ),
        (
            "rename over",
            Box::new(|fs| {
                put(fs, "/over", &pattern(10, 3));
                fs.rename_over("/over", "/d/b").unwrap();
            }),
        ),
        (
            "attributes",
            Box::new(|fs| {
                fs.set_attribute("/d/b", "user.k", Some(b"value")).unwrap();
                fs.set_attribute("/d/b", "user.k", None).unwrap();
                fs.set_attribute("/e2/moved", "user.big", Some(&vec![7u8; 3000])).unwrap();
            }),
        ),
        (
            "long names",
            Box::new(|fs| {
                for k in 0..20 {
                    put(fs, &format!("/d/{}{k}", "n".repeat(200)), &pattern(50, k));
                }
            }),
        ),
        (
            "delete all",
            Box::new(|fs| {
                fs.delete("/d", true).unwrap();
                fs.delete("/e2", true).unwrap();
                fs.delete("/ln", false).unwrap();
                fs.delete("/ln-long", false).unwrap();
            }),
        ),
    ];
    for (what, step) in &steps {
        let mut fs = img.open_rw();
        step(&mut fs);
        drop(fs);
        repair_ok(img.path(), what);
    }
}

/// Reading hides the pointers: they are not user attributes.
#[test]
fn xfs_parent_pointers_are_not_listed_as_attributes() {
    if !have_repair() {
        return;
    }
    let Some(img) = Img::new("pptr2", 300, &["-n", "parent=1"]) else {
        return;
    };
    let mut fs = img.open_rw();
    put(&mut fs, "/f", &pattern(100, 1));
    fs.set_attribute("/f", "user.one", Some(b"1")).unwrap();
    let attrs = fs.attributes("/f").unwrap();
    assert_eq!(attrs.len(), 1, "{attrs:?}");
    drop(fs);
    repair_ok(img.path(), "pointer plus one attribute");
}
