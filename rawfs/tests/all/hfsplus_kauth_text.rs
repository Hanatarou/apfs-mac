//! Deny and audit entries of a macOS ACL on HFS+: they are shown as text
//! (`group:20 deny read`, the same function the permissions window uses for
//! APFS and HFS+) and a POSIX ACL set on the file leaves them where they
//! are. `fsck.hfsplus` judges the volume when it is installed.

use rawfscore::fs_engine::Engine;
use rawfscore::fs_kauth::{self, Ace, Acl, Who};

use crate::hfsplus_util::{Image, fsck};

const SECURITY: &str = "com.apple.system.Security";
const POSIX: &str = "system.posix_acl_access";

fn posix(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

#[test]
fn hfsplus_deny_and_audit_entries_are_shown_and_kept() {
    let Some(img) = Image::new("hfsplus-kauth-text", 16, &["-J", "-v", "kt"]) else { return };
    let deny_group = Ace { guid: fs_kauth::group_guid(20), flags: fs_kauth::DENY, rights: fs_kauth::READ_DATA };
    let audit = Ace {
        guid: fs_kauth::user_guid(501),
        flags: fs_kauth::AUDIT | fs_kauth::AUDIT_SUCCESS | fs_kauth::AUDIT_FAILURE,
        rights: fs_kauth::WRITE_DATA,
    };
    let allow = Ace { guid: fs_kauth::user_guid(7), flags: fs_kauth::PERMIT, rights: fs_kauth::READ_DATA };
    let acl = Acl { aces: vec![deny_group.clone(), audit.clone(), allow], ..Acl::default() };
    {
        let mut fs = img.open(true);
        fs.write_from("/f", 1, &mut &b"x"[..]).unwrap();
        fs.set_attribute("/f", SECURITY, Some(&fs_kauth::encode(&acl))).unwrap();
    }
    // What the window prints for it, in order, deny and audit included.
    let shown = {
        let fs = img.open(false);
        let raw = fs.attributes("/f").unwrap().into_iter().find(|(n, _)| n == SECURITY).expect("the ACL").1;
        let none = |_: Who| None;
        fs_kauth::describe(&fs_kauth::decode(&raw).unwrap(), false, &none)
    };
    assert_eq!(
        shown,
        ["group:20 deny read", "user:501 audit write,success,failure", "user:7 allow read"]
    );
    // Editing the POSIX view replaces the allow entry only.
    {
        let mut fs = img.open(true);
        let v = posix(&[(1, 6, u32::MAX), (2, 4, 9), (4, 4, u32::MAX), (0x10, 4, u32::MAX), (0x20, 4, u32::MAX)]);
        fs.set_attribute("/f", POSIX, Some(&v)).unwrap();
    }
    {
        let fs = img.open(false);
        let raw = fs.attributes("/f").unwrap().into_iter().find(|(n, _)| n == SECURITY).expect("the ACL").1;
        let got = fs_kauth::decode(&raw).unwrap();
        assert!(got.aces.contains(&deny_group) && got.aces.contains(&audit), "{:?}", got.aces);
        assert!(got.aces.iter().any(|e| e.who() == Some(Who::User(9)) && e.kind() == fs_kauth::PERMIT));
        assert!(!got.aces.iter().any(|e| e.who() == Some(Who::User(7))), "the old allow entry stayed");
    }
    fsck(img.path(), "after editing the POSIX view of an ACL with deny and audit entries");
}
