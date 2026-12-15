//! Attribute values kept in inodes of their own (the `ea_inode` feature):
//! read when the kernel made them, written here, counted and freed, with
//! `e2fsck -fn` and the kernel as the judges.

use rawfscore::fs_core::FileSystem;

use crate::ext4_meta::kernel;
use crate::ext4_safety::{Image, have_tools, pattern};

fn run(name: &str, mkfs: &[&str]) {
    let img = Image::new(name, 64, mkfs);
    // The kernel makes a file with a large value, a middle one and a small.
    let made = kernel(
        img.path(),
        r#"
import os, sys
f = sys.argv[1] + "/k"
open(f, "wb").write(b"content")
os.setxattr(f, "user.big", bytes(range(256)) * 80)
os.setxattr(f, "user.mid", b"M" * 3000)
os.setxattr(f, "user.small", b"hi")
"#,
    );
    if made.is_none() {
        eprintln!("skipping {name}: cannot mount here");
        return;
    }
    let mut fs = img.open();
    let big: Vec<u8> = (0..20480).map(|i| i as u8).collect();
    let got = fs.attributes("/k").expect("read attributes");
    let value = |n: &str| got.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    assert_eq!(
        value("user.big"),
        Some(big.clone()),
        "{name}: kernel's large value"
    );
    assert_eq!(value("user.mid"), Some(vec![b'M'; 3000]));
    assert_eq!(value("user.small"), Some(b"hi".to_vec()));
    let free_before = fs.info().free_blocks;
    let inodes_before = fs.info().free_inodes;

    // A new file with large values written here.
    fs.write_file("/w", b"data").expect("write");
    let v1 = pattern(60_000, 5);
    let v2 = pattern(9_000, 6);
    fs.set_attribute("/w", "user.one", Some(&v1))
        .expect("set one");
    fs.set_attribute("/w", "user.two", Some(&v2))
        .expect("set two");
    fs.set_attribute("/w", "user.tiny", Some(b"x"))
        .expect("set tiny");
    drop(fs);
    img.assert_clean(&format!("{name}: large values written"));

    let mut fs = img.open();
    let got = fs.attributes("/w").expect("read back");
    let value = |n: &str| got.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    assert_eq!(value("user.one"), Some(v1.clone()), "{name}");
    assert_eq!(value("user.two"), Some(v2.clone()), "{name}");
    assert_eq!(value("user.tiny"), Some(b"x".to_vec()), "{name}");

    // Replace a large value by another, by a small one, remove one.
    let v3 = pattern(33_333, 9);
    fs.set_attribute("/w", "user.one", Some(&v3))
        .expect("replace");
    fs.set_attribute("/w", "user.two", Some(b"small now"))
        .expect("shrink");
    drop(fs);
    img.assert_clean(&format!("{name}: replaced"));
    let mut fs = img.open();
    let got = fs.attributes("/w").expect("read back");
    let value = |n: &str| got.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    assert_eq!(value("user.one"), Some(v3.clone()));
    assert_eq!(value("user.two"), Some(b"small now".to_vec()));

    // Removing the file gives everything back.
    fs.delete("/w", false).expect("delete");
    drop(fs);
    img.assert_clean(&format!("{name}: deleted"));
    let fs = img.open();
    assert_eq!(
        fs.info().free_blocks,
        free_before,
        "{name}: blocks given back"
    );
    assert_eq!(
        fs.info().free_inodes,
        inodes_before,
        "{name}: inodes given back"
    );
    drop(fs);

    // A value written here is read by the kernel.
    let mut fs = img.open();
    fs.write_file("/z", b"zed").expect("write");
    fs.set_attribute("/z", "user.huge", Some(&v1)).expect("set");
    drop(fs);
    let checked = kernel(
        img.path(),
        r#"
import os, sys, hashlib
v = os.getxattr(sys.argv[1] + "/z", "user.huge")
print(len(v), hashlib.sha256(v).hexdigest())
"#,
    );
    if let Some(out) = checked {
        use sha2::{Digest, Sha256};
        let want = format!("60000 {}", hex(&Sha256::digest(&v1)));
        assert_eq!(out.trim(), want, "{name}: the kernel reads the large value");
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn large_attribute_values_in_inodes_of_their_own() {
    if !have_tools() {
        return;
    }
    run("ea-csum", &["-O", "ea_inode", "-I", "256"]);
    run("ea-nocsum", &["-O", "ea_inode,^metadata_csum", "-I", "256"]);
    run("ea-1k", &["-O", "ea_inode", "-I", "256", "-b", "1024"]);
}

/// Values in inodes of their own on a volume with quotas: the owner of the
/// inode that holds them pays one inode for each and their blocks; the
/// inode of the value is not counted. `e2fsck` recomputes every quota.
#[test]
fn large_attribute_values_with_quotas() {
    if !have_tools() {
        return;
    }
    for (name, mkfs) in [
        (
            "eaq-csum",
            &[
                "-O",
                "ea_inode,quota,project",
                "-I",
                "256",
                "-E",
                "quotatype=usrquota:grpquota:prjquota",
            ][..],
        ),
        (
            "eaq-1k",
            &["-O", "ea_inode,quota", "-I", "256", "-b", "1024"][..],
        ),
    ] {
        let img = Image::new(name, 64, mkfs);
        let mut fs = img.open();
        fs.write_file("/a", b"data").expect("write");
        fs.set_owner("/a", 1234, 5678).expect("owner");
        let v1 = pattern(60_000, 5);
        let v2 = pattern(9_000, 6);
        fs.set_attribute("/a", "user.one", Some(&v1)).expect("one");
        fs.set_attribute("/a", "user.two", Some(&v2)).expect("two");
        drop(fs);
        img.assert_clean(&format!("{name}: values written"));

        let mut fs = img.open();
        // owner moves with the values
        fs.set_owner("/a", 4321, 8765).expect("chown");
        // replace, shrink, remove
        fs.set_attribute("/a", "user.one", Some(&pattern(33_333, 9)))
            .expect("replace");
        fs.set_attribute("/a", "user.two", Some(b"small"))
            .expect("shrink");
        drop(fs);
        img.assert_clean(&format!("{name}: changed"));

        let mut fs = img.open();
        fs.write_file("/b", b"more").expect("write");
        fs.set_owner("/b", 99, 99).expect("owner");
        fs.set_attribute("/b", "user.big", Some(&v1)).expect("big");
        fs.delete("/a", false).expect("delete");
        drop(fs);
        img.assert_clean(&format!("{name}: one file deleted"));
        let mut fs = img.open();
        fs.delete("/b", false).expect("delete");
        drop(fs);
        img.assert_clean(&format!("{name}: all deleted"));
    }
}
