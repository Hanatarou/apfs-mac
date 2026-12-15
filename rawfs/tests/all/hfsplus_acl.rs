//! HFS+ ACLs: the attribute `com.apple.system.Security` holds a
//! `kauth_filesec` (xnu `bsd/sys/kauth.h`: magic 0x012cc16d, owner and group
//! GUIDs, entry count, flags, then 24-byte entries, all big-endian on disk) and
//! the catalog record carries `kHFSHasSecurityMask` (0x0008). Apple's
//! `fsck_hfs` counts the records with the flag and the security attributes and
//! says "Incorrect number of security attributes" when they differ.

use crate::hfsplus_util::{Image, fsck, run, scratch};
use rawfscore::fs_engine::Engine;

const NAME: &str = "com.apple.system.Security";

/// A filesec with one ACE: `uid` 20 may write data.
fn filesec() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(0x012c_c16du32.to_be_bytes());
    v.extend([0u8; 32]); // owner and group GUIDs: none
    v.extend(1u32.to_be_bytes()); // entries
    v.extend(0u32.to_be_bytes()); // ACL flags
    v.extend([0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0, 0, 0, 0x14]);
    v.extend(1u32.to_be_bytes()); // KAUTH_ACE_PERMIT
    v.extend(4u32.to_be_bytes()); // KAUTH_VNODE_WRITE_DATA
    v
}

fn utf16be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_be_bytes()).collect()
}

#[test]
fn an_acl_keeps_the_catalog_flag_that_fsck_hfs_counts() {
    let Some(img) = Image::new("hfsplus-acl", 16, &["-J", "-v", "acl"]) else { return };
    let acl = filesec();
    {
        let mut fs = img.open(true);
        let data = b"hello".to_vec();
        fs.write_from("/aclfile", data.len() as u64, &mut &data[..]).unwrap();
        fs.make_dir("/acldir").unwrap();
        fs.write_from("/plain", data.len() as u64, &mut &data[..]).unwrap();
        fs.set_attribute("/aclfile", NAME, Some(&acl)).unwrap();
        fs.set_attribute("/acldir", NAME, Some(&acl)).unwrap();
        fs.set_attribute("/plain", "user.x", Some(b"1")).unwrap();
    }
    if !fsck(img.path(), "after setting ACLs") {
        return;
    }
    {
        let fs = img.open(false);
        for p in ["/aclfile", "/acldir"] {
            let got = fs.attributes(p).unwrap().into_iter().find(|(n, _)| n == NAME);
            assert_eq!(got.map(|(_, v)| v), Some(acl.clone()), "{p}");
        }
    }
    // Removing one ACL takes the flag with it.
    {
        let mut fs = img.open(true);
        fs.set_attribute("/acldir", NAME, None).unwrap();
    }
    fsck(img.path(), "after removing one ACL");

    // Negative control: clear the flag of /aclfile by hand; fsck_hfs must
    // notice the difference between the flags and the attributes.
    let mut bytes = img.bytes();
    let key = utf16be("aclfile");
    let mut cleared = 0;
    for at in 8..bytes.len().saturating_sub(key.len() + 8) {
        // key: length(2) parent(4) nameLen(2) name; then the file record
        // (type 2, flags). Copies in the journal have the old flags.
        let rec = at + key.len();
        if bytes[at..rec] == key[..]
            && bytes[at - 2..at] == (7u16).to_be_bytes()
            && bytes[rec..rec + 2] == [0, 2]
            && bytes[rec + 3] & 8 != 0
        {
            bytes[rec + 3] &= !8;
            cleared += 1;
        }
    }
    assert!(cleared >= 1, "catalog record of /aclfile with the flag");
    let broken = scratch("hfsplus-acl-broken");
    std::fs::write(&broken, &bytes).unwrap();
    if let Some((ok, text)) = run("fsck.hfsplus", &["-f", "-n", broken.to_str().unwrap()]) {
        assert!(
            !ok || !text.contains("appears to be OK"),
            "fsck_hfs must reject a missing security flag:\n{text}"
        );
        eprintln!("negative control: {}", text.lines().filter(|l| l.contains("ncorrect")).collect::<Vec<_>>().join(" | "));
    }
    let _ = std::fs::remove_file(&broken);
}

/// POSIX ACLs set through `system.posix_acl_*` become macOS entries in the
/// same record (and the catalog flag follows), and the POSIX view of what is
/// stored reads back; `fsck.hfsplus` checks the flag count.
#[test]
fn posix_acls_become_macos_entries() {
    use rawfscore::fs_kauth::{decode, group_guid, user_guid, Ace, FILE_INHERIT, DIR_INHERIT, PERMIT};
    let Some(img) = Image::new("hfsplus-posix-acl", 16, &["-J", "-v", "pacl"]) else { return };
    let n = u32::MAX;
    let acl = |e: &[(u16, u16, u32)]| {
        let mut o = 2u32.to_le_bytes().to_vec();
        for (t, p, id) in e {
            o.extend_from_slice(&t.to_le_bytes());
            o.extend_from_slice(&p.to_le_bytes());
            o.extend_from_slice(&id.to_le_bytes());
        }
        o
    };
    {
        let mut fs = img.open(true);
        let d = b"hello".to_vec();
        fs.write_from("/f", 5, &mut &d[..]).unwrap();
        fs.make_dir("/d").unwrap();
        fs.write_from("/g", 5, &mut &d[..]).unwrap();
        fs.set_attribute("/f", "system.posix_acl_access", Some(&acl(&[(1, 6, n), (2, 7, 1), (4, 4, n), (8, 6, 70), (0x10, 7, n), (0x20, 0, n)]))).unwrap();
        fs.set_attribute("/d", "system.posix_acl_default", Some(&acl(&[(1, 7, n), (2, 7, 1), (4, 5, n), (0x10, 7, n), (0x20, 5, n)]))).unwrap();
        fs.set_attribute("/g", "system.posix_acl_access", Some(&acl(&[(1, 6, n), (2, 6, 5), (4, 4, n), (0x10, 6, n), (0x20, 0, n)]))).unwrap();
        fs.set_attribute("/g", "system.posix_acl_access", None).unwrap();
    }
    if !fsck(img.path(), "after POSIX ACLs") {
        return;
    }
    let fs = img.open(false);
    let get = |p: &str, name: &str| fs.attributes(p).unwrap().into_iter().find(|(k, _)| k == name).map(|x| x.1);
    let a = decode(&get("/f", NAME).unwrap()).unwrap();
    assert_eq!(a.aces, vec![
        Ace { guid: user_guid(1), flags: PERMIT, rights: 0x2e },
        Ace { guid: group_guid(70), flags: PERMIT, rights: 0x26 },
    ]);
    let d = decode(&get("/d", NAME).unwrap()).unwrap();
    assert_eq!(d.aces[0].flags, PERMIT | FILE_INHERIT | DIR_INHERIT);
    assert!(get("/f", "system.posix_acl_access").is_some());
    assert!(get("/d", "system.posix_acl_default").is_some());
    assert!(get("/g", NAME).is_none(), "removing the ACL leaves no record");
    assert_eq!(fs.ownership("/f").unwrap().0 & 0o777, 0o640);
}
