//! The same operations on btrfs, judged by `btrfs check` and by the kernel.

use rawfscore::fs_core::FileSystem;

use crate::btrfs_safety::{Image, pattern};
use crate::ext4_meta::kernel;

fn run(name: &str, mkfs: &[&str]) {
    let Some(img) = Image::new(name, 300, mkfs) else {
        return;
    };
    let data = pattern(100_000, 3);
    let long = "x/".repeat(60);
    {
        let mut fs = img.open_rw().expect("open rw");
        fs.make_dir("/a").expect("mkdir");
        fs.make_dir("/b").expect("mkdir");
        fs.make_dir("/a/sub").expect("mkdir");
        fs.write_file("/a/f", &data).expect("write");
        fs.write_file("/a/sub/g", b"g").expect("write");
        fs.rename("/a/f", "/a/f2").expect("rename in place");
        fs.rename("/a/f2", "/b/f3").expect("move a file");
        fs.rename("/a/sub", "/b/moved").expect("move a folder");
        assert!(fs.rename("/b", "/b/moved/b").is_err(), "into itself");
        assert!(fs.rename("/b/f3", "/b/moved").is_err(), "onto a name");
        fs.hard_link("/b/f3", "/a/hard").expect("hard link");
        fs.hard_link("/b/f3", "/b/also")
            .expect("second link in a folder");
        fs.symlink("/a/short", "../b/f3").expect("symlink");
        fs.symlink("/a/long", &long).expect("long symlink");
        fs.set_permissions("/b/f3", 0o4750).expect("chmod");
        fs.set_owner("/b/f3", 70_000, 1234).expect("chown");
        assert_eq!(fs.ownership("/b/f3").expect("stat"), (0o4750, 70_000, 1234));
        fs.set_attribute("/b/f3", "user.small", Some(b"v1"))
            .expect("xattr");
        fs.set_attribute("/b/f3", "user.big", Some(&[7u8; 600]))
            .expect("big xattr");
        fs.set_attribute("/b/f3", "trusted.t", Some(b""))
            .expect("empty xattr");
        fs.set_attribute("/b/f3", "user.gone", Some(b"x"))
            .expect("xattr");
        fs.set_attribute("/b/f3", "user.gone", None)
            .expect("remove");
        assert_eq!(fs.attributes("/b/f3").expect("list").len(), 3);
        assert!(fs.set_attribute("/b/f3", "bogus", Some(b"x")).is_err());
        fs.set_protection("/b/moved/g", true, false)
            .expect("chattr");
        assert_eq!(fs.protection("/b/moved/g").expect("flags"), (true, false));
        assert!(fs.delete("/b/moved/g", false).is_err());
        fs.set_protection("/b/moved/g", false, false)
            .expect("clear");
    }
    img.assert_clean(&format!("{name}: rename, links, owner, xattr"));
    let script = r#"
import os, sys
r = sys.argv[1]
s = os.lstat(r + "/b/f3")
print(oct(s.st_mode & 0o7777), s.st_uid, s.st_gid, s.st_nlink)
print(os.readlink(r + "/a/short"), len(os.readlink(r + "/a/long")))
print(sorted(os.listxattr(r + "/b/f3")))
print(os.getxattr(r + "/b/f3", "user.small"), len(os.getxattr(r + "/b/f3", "user.big")))
print(open(r + "/b/moved/g").read(), len(open(r + "/a/hard", "rb").read()), len(open(r + "/b/also", "rb").read()))
os.setxattr(r + "/b/f3", "user.fromkernel", b"k" * 50)
"#;
    if let Some(out) = kernel(img.path(), script) {
        assert_eq!(
            out,
            "0o4750 70000 1234 3\n../b/f3 120\n['trusted.t', 'user.big', 'user.small']\n\
             b'v1' 600\ng 100000 100000\n"
        );
        img.assert_clean(&format!("{name}: after the kernel"));
        assert!(
            img.open_ro()
                .attributes("/b/f3")
                .expect("list")
                .iter()
                .any(|(n, v)| n == "user.fromkernel" && v.len() == 50)
        );
    }
    {
        let mut fs = img.open_rw().expect("reopen");
        fs.delete("/a", true).expect("delete");
        fs.delete("/b/also", false).expect("delete one name");
        assert_eq!(fs.read_file_all("/b/f3", 1 << 20).expect("read"), data);
        fs.delete("/b", true).expect("delete");
    }
    img.assert_clean(&format!("{name}: deleting what has attributes"));
}

#[test]
fn btrfs_metadata_operations() {
    run("meta", &[]);
}

#[test]
fn btrfs_metadata_operations_other_layout() {
    run(
        "meta2",
        &["-O", "block-group-tree", "--csum", "xxhash", "-n", "4096"],
    );
}
