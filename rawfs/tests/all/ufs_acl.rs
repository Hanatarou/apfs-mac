//! POSIX.1e ACLs on UFS2: FreeBSD keeps them in the system attributes
//! `posix1e.acl_access` / `posix1e.acl_default` as a fixed `struct oldacl`.
//! The reference volume was made by the FreeBSD kernel (setfacl;
//! tools/make_ufs_acl_freebsd.sh), whose attribute bytes the engine must
//! read as Linux ACLs and write back byte for byte.

use crate::ufs_roundtrip::content;
use crate::ufs_util::*;

/// `getextattr -x system posix1e.acl_access f` of the reference volume
/// (the rest of the 388 bytes is zero): user::rw- user:1001:rw- group::r--
/// group:2002:r-- mask::rwx other::---.
const KERNEL_F: [u8; 76] = [
    6, 0, 0, 0, //
    1, 0, 0, 0, 255, 255, 255, 255, 6, 0, 0, 0, //
    2, 0, 0, 0, 0xe9, 3, 0, 0, 6, 0, 0, 0, //
    4, 0, 0, 0, 255, 255, 255, 255, 4, 0, 0, 0, //
    8, 0, 0, 0, 0xd2, 7, 0, 0, 4, 0, 0, 0, //
    0x10, 0, 0, 0, 255, 255, 255, 255, 7, 0, 0, 0, //
    0x20, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 0, //
];

fn kernel_blob() -> Vec<u8> {
    let mut v = KERNEL_F.to_vec();
    v.resize(388, 0);
    v
}

fn count(img: &Img, pat: &[u8]) -> usize {
    let d = img.bytes();
    d.windows(pat.len()).filter(|w| *w == pat).count()
}

fn linux(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    for (t, p, i) in entries {
        v.extend_from_slice(&t.to_le_bytes());
        v.extend_from_slice(&p.to_le_bytes());
        v.extend_from_slice(&i.to_le_bytes());
    }
    v
}

const M: u32 = u32::MAX;

#[test]
fn ufs_acl_kernel_volume_is_read_as_linux_acls() {
    let Some(img) = fixture("acl-ref") else { return };
    // the bytes of the kernel volume are what the test says they are
    assert_eq!(count(&img, &kernel_blob()), 1);
    let fs = open_ro(&img);
    let get = |p: &str, n: &str| {
        fs.attributes(p)
            .unwrap()
            .into_iter()
            .find(|(k, _)| k == n)
            .map(|x| x.1)
    };
    assert_eq!(
        get("/f", "system.posix_acl_access").unwrap(),
        linux(&[(1, 6, M), (2, 6, 1001), (4, 4, M), (8, 4, 2002), (0x10, 7, M), (0x20, 0, M)])
    );
    assert_eq!(
        get("/g", "system.posix_acl_access").unwrap(),
        linux(&[
            (1, 6, M),
            (2, 5, 1001),
            (2, 7, 1002),
            (4, 0, M),
            (8, 5, 2002),
            (8, 1, 2003),
            (0x10, 5, M),
            (0x20, 0, M)
        ])
    );
    assert_eq!(
        get("/d", "system.posix_acl_default").unwrap(),
        linux(&[(1, 7, M), (2, 7, 1005), (4, 5, M), (0x10, 7, M), (0x20, 0, M)])
    );
    assert!(get("/f", "system.posix_acl_default").is_none());
    assert!(get("/f", "system.posix1e.acl_access").is_none());
}

fn writes(name: &str) {
    let Some(img) = fixture(name) else { return };
    if name == "mk2be" {
        fix_makefs_be_cluster_sums(img.path());
    }
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
    let d = content(5000, 3);
    fs.make_dir("/dir").unwrap();
    fs.write_from("/dir/n", d.len() as u64, &mut &d[..]).unwrap();
    fs.set_permissions("/dir/n", 0o640).unwrap();
    let acl = linux(&[(1, 6, M), (2, 6, 1001), (4, 4, M), (8, 4, 2002), (0x10, 7, M), (0x20, 0, M)]);
    fs.set_attribute("/dir/n", "system.posix_acl_access", Some(&acl)).unwrap();
    // read back, and the mode follows the mask (group bits = mask)
    let got = fs.attributes("/dir/n").unwrap();
    assert_eq!(
        got.iter().find(|(k, _)| k == "system.posix_acl_access").unwrap().1,
        acl
    );
    assert_eq!(fs.ownership("/dir/n").unwrap().0, 0o670);
    // an unsorted ACL is stored sorted
    let mixed = linux(&[(0x20, 4, M), (8, 5, 2002), (1, 7, M), (0x10, 5, M), (4, 5, M), (2, 7, 5)]);
    fs.set_attribute("/dir", "system.posix_acl_default", Some(&mixed)).unwrap();
    let got = fs.attributes("/dir").unwrap();
    assert_eq!(
        got.iter().find(|(k, _)| k == "system.posix_acl_default").unwrap().1,
        linux(&[(1, 7, M), (2, 7, 5), (4, 5, M), (8, 5, 2002), (0x10, 5, M), (0x20, 4, M)])
    );
    // an ACL that only repeats the mode is not kept; the mode follows it
    let trivial = linux(&[(1, 6, M), (4, 4, M), (0x20, 0, M)]);
    fs.set_attribute("/dir/n", "system.posix_acl_access", Some(&trivial)).unwrap();
    assert!(
        !fs.attributes("/dir/n").unwrap().iter().any(|(k, _)| k.contains("acl")),
        "kept a trivial ACL"
    );
    assert_eq!(fs.ownership("/dir/n").unwrap().0, 0o640);
    // removing, and removing what is not there
    fs.set_attribute("/dir/n", "system.posix_acl_access", Some(&acl)).unwrap();
    fs.set_attribute("/dir/n", "system.posix_acl_access", None).unwrap();
    assert!(fs.set_attribute("/dir/n", "system.posix_acl_access", Some(b"junk")).is_err());
    // other attributes next to the ACL stay
    fs.set_attribute("/dir/n", "user.k", Some(b"v")).unwrap();
    fs.set_attribute("/dir/n", "system.posix_acl_access", Some(&acl)).unwrap();
    let names: Vec<String> = fs.attributes("/dir/n").unwrap().into_iter().map(|x| x.0).collect();
    assert!(names.contains(&"user.k".to_string()) && names.contains(&"system.posix_acl_access".to_string()));
    drop(fs);
    assert_clean(img.path(), &format!("{name}: ACLs"));
    export(img.path(), &format!("acl-{name}"));
}

#[test]
fn ufs_acl_write_is_byte_identical_to_the_kernels() {
    let Some(img) = fixture("acl-ref") else { return };
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    let d = content(100, 1);
    fs.write_from("/n", d.len() as u64, &mut &d[..]).unwrap();
    let acl = linux(&[(1, 6, M), (2, 6, 1001), (4, 4, M), (8, 4, 2002), (0x10, 7, M), (0x20, 0, M)]);
    fs.set_attribute("/n", "system.posix_acl_access", Some(&acl)).unwrap();
    drop(fs);
    // the kernel's bytes and the engine's: two copies in the volume
    assert_eq!(count(&img, &kernel_blob()), 2);
    assert_clean(img.path(), "kernel volume plus an engine ACL");
    export(img.path(), "acl-ref-written");
}

#[test]
fn ufs_acl_writes_little_endian() {
    writes("mk2le");
}

#[test]
fn ufs_acl_writes_big_endian() {
    writes("mk2be");
}
