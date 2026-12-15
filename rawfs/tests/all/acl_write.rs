//! POSIX ACLs set through `system.posix_acl_access` / `_default` on ext4 and
//! F2FS: Linux xattr format in, the filesystem's own format on disk, the
//! same value back out, the userspace checker clean.

use rawfscore::fs_core::FileSystem;

fn acl() -> Vec<u8> {
    // user::rw-, user:1000:r--, group::r--, group:50:r-x, mask::r-x, other::---
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1u16, 6u16, u32::MAX),
        (2, 4, 1000),
        (4, 4, u32::MAX),
        (8, 5, 50),
        (0x10, 5, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(&perm.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
    }
    v
}

macro_rules! exercise {
    ($fs:expr) => {{
        let fs = $fs;
    let a = acl();
    fs.write_from("/f", 1, &mut &b"x"[..]).unwrap();
    fs.make_dir("/d").unwrap();
    fs.set_attribute("/f", "system.posix_acl_access", Some(&a)).unwrap();
    fs.set_attribute("/d", "system.posix_acl_default", Some(&a)).unwrap();
    fs.set_attribute("/d", "system.posix_acl_access", Some(&a)).unwrap();
    // replace one, add a user attribute next to it
    let mut b = a.clone();
    b[14] = 6;
    fs.set_attribute("/f", "system.posix_acl_access", Some(&b)).unwrap();
    fs.set_attribute("/f", "user.k", Some(b"v")).unwrap();
    assert!(
        fs.set_attribute("/f", "system.posix_acl_access", Some(b"junk"))
            .is_err()
        );
    // an ACL that only repeats the mode is not kept; the mode takes it
    fs.write_from("/g", 1, &mut &b"x"[..]).unwrap();
    let mut t = 2u32.to_le_bytes().to_vec();
    for (tag, perm) in [(1u16, 7u16), (4, 5), (0x20, 5)] {
        t.extend_from_slice(&tag.to_le_bytes());
        t.extend_from_slice(&perm.to_le_bytes());
        t.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    fs.set_attribute("/g", "system.posix_acl_access", Some(&t)).unwrap();
    assert!(
        !fs.attributes("/g").unwrap().iter().any(|a| a.0.starts_with("system.posix_acl")),
        "a trivial ACL was stored"
    );
    }};
}

macro_rules! check {
    ($fs:expr) => {{
        let fs = $fs;
    let a = acl();
    let mut b = a.clone();
    b[14] = 6;
    let f = fs.attributes("/f").unwrap();
    assert!(f.contains(&("system.posix_acl_access".to_string(), b)), "{f:?}");
    // the permission bits follow the ACL (owner rw-, mask r-x, other ---)
    assert_eq!(fs.lookup("/f").unwrap().mode & 0o777, 0o650);
    assert!(f.contains(&("user.k".to_string(), b"v".to_vec())));
    let d = fs.attributes("/d").unwrap();
    assert!(d.contains(&("system.posix_acl_default".to_string(), a.clone())));
    assert!(d.contains(&("system.posix_acl_access".to_string(), a)));
    }};
}

#[test]
fn acl_ext4() {
    if !crate::ext4_safety::have_tools() {
        return;
    }
    let img = crate::ext4_safety::Image::new("acl", 64, &[]);
    {
        let mut fs = img.open();
        exercise!(&mut fs);
    }
    img.assert_clean("ext4 ACLs");
    check!(&img.open());
    {
        let mut fs = img.open();
        fs.set_attribute("/f", "system.posix_acl_access", None).unwrap();
        assert!(
            !fs.attributes("/f")
                .unwrap()
                .iter()
                .any(|a| a.0.starts_with("system.posix_acl"))
        );
    }
    img.assert_clean("ext4 ACL removed");
}

#[test]
fn acl_f2fs() {
    let Some(img) = crate::f2fs_util::Image::new("acl", 128, &[]) else {
        return;
    };
    {
        let mut fs = img.open_rw();
        exercise!(&mut *fs);
    }
    img.assert_clean("f2fs ACLs");
    check!(&*img.open_ro());
}

#[test]
fn acl_btrfs() {
    let Some(img) = crate::btrfs_safety::Image::new("acl", 256, &[]) else {
        return;
    };
    {
        let mut fs = img.open_rw().expect("open");
        exercise!(&mut fs);
    }
    img.assert_clean("btrfs ACLs");
    check!(&img.open_ro());
}
