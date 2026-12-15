//! UFS2 with NFSv4 ACLs (`tunefs -N`), made by FreeBSD 15.1. Objects whose
//! ACL is just the mode carry no extended attribute and are written as
//! usual. An object that has an ACL (`system:nfs4.acl`) keeps it: its mode is
//! not changed (the kernel would rewrite the ACL), nothing is created below
//! a folder whose ACL has inheritable entries (the kernel computes the
//! children's ACLs), and the ACL itself is not edited.

use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::Engine;

use crate::ufs_util::*;

fn acl_of(fs: &dyn Engine, p: &str) -> Option<Vec<u8>> {
    fs.attributes(p)
        .unwrap()
        .into_iter()
        .find(|(n, _)| n == "system.nfs4.acl")
        .map(|(_, v)| v)
}

#[test]
fn nfs4_volumes_are_written_where_no_acl_is_involved() {
    let Some(img) = fixture("nfs4") else { return };
    let (acl_f, acl_inh);
    {
        let mut fs = open_rw(&img);
        assert!(fs.writable());
        assert!(acl_of(fs.as_ref(), "/plain/a").is_none());
        acl_f = acl_of(fs.as_ref(), "/acl/f").expect("ACL of acl/f");
        acl_inh = acl_of(fs.as_ref(), "/inh").expect("ACL of inh");
        // No ACL anywhere near: ordinary writes.
        fs.write_from("/plain/new", 5, &mut &b"12345"[..]).unwrap();
        fs.make_dir("/plain/dir").unwrap();
        fs.symlink("/plain/ln", "a").unwrap();
        fs.write_from("/top", 3, &mut &b"abc"[..]).unwrap();
        fs.set_permissions("/plain/a", 0o600).unwrap();
        fs.set_owner("/plain/b", 7, 8).unwrap();
        fs.delete("/plain/b", false).unwrap();
        fs.rename("/plain/new", "/plain/dir/moved").unwrap();
        // The ACL's own object: contents change, the ACL stays.
        fs.write_from("/acl/f", 6, &mut &b"rewrit"[..]).unwrap();
        fs.rename("/acl/f", "/acl/g").unwrap();
        fs.rename("/acl/g", "/acl/f").unwrap();
        fs.hard_link("/acl/f", "/plain/hl").unwrap();
        // Refusals.
        for e in [
            fs.set_permissions("/acl/f", 0o600).unwrap_err(),
            fs.make_dir("/inh/x").unwrap_err(),
            fs.write_from("/inh/y", 1, &mut &b"y"[..]).unwrap_err(),
            fs.symlink("/inh/z", "a").unwrap_err(),
            fs.set_attribute("/acl/f", "system.nfs4.acl", None).unwrap_err(),
        ] {
            assert!(matches!(e, FsError::WriteRefused(_)), "{e}");
        }
    }
    assert_clean(img.path(), "after writing an NFSv4 ACL volume");
    export(img.path(), "nfs4-written");
    let fs = open_ro(&img);
    assert_eq!(acl_of(fs.as_ref(), "/acl/f").unwrap(), acl_f);
    assert_eq!(acl_of(fs.as_ref(), "/inh").unwrap(), acl_inh);
    assert_eq!(fs.read_file_all("/acl/f", 100).unwrap(), b"rewrit");
    assert_eq!(fs.read_file_all("/plain/dir/moved", 100).unwrap(), b"12345");
    assert!(fs.read_file_all("/inh/x", 1).is_err());
}
