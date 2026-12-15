//! APFS ACLs: `com.apple.system.Security` holds a `kauth_filesec` (xnu
//! `kauth.h`) and the inode carries `INODE_HAS_SECURITY_EA`. `apfsck` compares
//! the flag with the attribute in both directions (`inode.c`: "xattr bmap
//! differs from the flag").

use rawfscore::fs_engine::Engine;

use crate::apfs_common::{Scratch, fsck, open_ro, open_rw};

const NAME: &str = "com.apple.system.Security";

fn filesec(uid_low: u8) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(0x012c_c16du32.to_be_bytes());
    v.extend([0u8; 32]);
    v.extend(1u32.to_be_bytes());
    v.extend(0u32.to_be_bytes());
    v.extend([0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0, 0, 0, uid_low]);
    v.extend(1u32.to_be_bytes());
    v.extend(4u32.to_be_bytes());
    v
}

fn attr(fs: &dyn Engine, path: &str) -> Option<Vec<u8>> {
    fs.attributes(path).unwrap().into_iter().find(|(n, _)| n == NAME).map(|(_, v)| v)
}

#[test]
fn an_acl_and_the_inode_flag_stay_together() {
    let Some(img) = Scratch::new("apfs-acl", 64, &[]) else { return };
    let data = b"acl".to_vec();
    {
        let mut fs = open_rw(img.path());
        fs.write_from("/f", data.len() as u64, &mut &data[..]).unwrap();
        fs.make_dir("/d").unwrap();
        fs.write_from("/d/g", data.len() as u64, &mut &data[..]).unwrap();
        fs.set_attribute("/f", NAME, Some(&filesec(20))).unwrap();
        fs.set_attribute("/d", NAME, Some(&filesec(21))).unwrap();
        fs.set_attribute("/d/g", "user.other", Some(b"x")).unwrap();
    }
    fsck(img.path(), "after setting ACLs");
    {
        let fs = open_ro(img.path());
        assert_eq!(attr(&fs, "/f"), Some(filesec(20)));
        assert_eq!(attr(&fs, "/d"), Some(filesec(21)));
        assert_eq!(attr(&fs, "/d/g"), None);
    }
    {
        let mut fs = open_rw(img.path());
        // Replace one ACL, remove the other: the flag follows each.
        fs.set_attribute("/f", NAME, Some(&filesec(22))).unwrap();
        fs.set_attribute("/d", NAME, None).unwrap();
    }
    fsck(img.path(), "after replacing and removing ACLs");
    let fs = open_ro(img.path());
    assert_eq!(attr(&fs, "/f"), Some(filesec(22)));
    assert_eq!(attr(&fs, "/d"), None);
}

fn ace(guid_tail: [u8; 4], group: bool, kind: u32, rights: u32) -> Vec<u8> {
    let mut v = Vec::new();
    if group {
        v.extend([0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF]);
    } else {
        v.extend([0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB, 0xAA, 0xAA]);
    }
    v.extend(guid_tail);
    v.extend(kind.to_be_bytes());
    v.extend(rights.to_be_bytes());
    v
}

fn posix(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut o = 2u32.to_le_bytes().to_vec();
    for (t, p, id) in entries {
        o.extend(t.to_le_bytes());
        o.extend(p.to_le_bytes());
        o.extend(id.to_le_bytes());
    }
    o
}

/// The raw attribute keeps the deny entries of groups, the audit entries,
/// the entries of GUIDs that are neither user nor group numbers and the
/// flags word of the record, whatever happens to the POSIX view.
#[test]
fn deny_and_audit_entries_stay_in_the_raw_acl() {
    let Some(img) = Scratch::new("apfs-acl-raw", 64, &[]) else { return };
    let kept = [
        ace([0, 0, 0, 20], true, 2, 0x2),          // deny read data, a group
        ace([0, 0, 1, 0xf5], false, 3, 0x2),       // audit, a user
        ace([0, 0, 0, 7], true, 0x1_0000 | 1, 0x80), // allow of a group, rights beyond rwx, odd flag
    ];
    let mut raw = Vec::new();
    raw.extend(0x012c_c16du32.to_be_bytes());
    raw.extend([0u8; 32]);
    raw.extend(3u32.to_be_bytes());
    raw.extend(0x0000_0005u32.to_be_bytes());
    for e in &kept {
        raw.extend(e);
    }
    let data = b"x".to_vec();
    {
        let mut fs = open_rw(img.path());
        fs.write_from("/f", data.len() as u64, &mut &data[..]).unwrap();
        fs.set_attribute("/f", NAME, Some(&raw)).unwrap();
    }
    fsck(img.path(), "raw ACL with deny and audit entries");
    {
        let fs = open_ro(img.path());
        assert_eq!(attr(&fs, "/f"), Some(raw.clone()), "exposed byte for byte");
    }
    {
        let mut fs = open_rw(img.path());
        let a = posix(&[(1, 7, u32::MAX), (2, 5, 1000), (4, 5, u32::MAX), (0x10, 5, u32::MAX), (0x20, 4, u32::MAX)]);
        fs.set_attribute("/f", "system.posix_acl_access", Some(&a)).unwrap();
    }
    fsck(img.path(), "POSIX ACL set next to deny and audit entries");
    let with_posix = {
        let fs = open_ro(img.path());
        let got = attr(&fs, "/f").unwrap();
        assert_eq!(&got[40..44], &raw[40..44], "the flags word of the record");
        let n = u32::from_be_bytes(got[36..40].try_into().unwrap()) as usize;
        assert!(n > kept.len(), "entries for the named user were added");
        let body = &got[44..];
        for e in &kept {
            assert!(body.chunks(24).any(|c| c == &e[..]), "an entry was lost");
        }
        got
    };
    {
        let mut fs = open_rw(img.path());
        fs.set_attribute("/f", "system.posix_acl_access", None).unwrap();
    }
    fsck(img.path(), "POSIX ACL removed again");
    let fs = open_ro(img.path());
    let got = attr(&fs, "/f").unwrap();
    assert_eq!(got, raw, "only the entries of the POSIX class went");
    assert!(with_posix.len() > got.len());
}
