//! Renaming, links, ownership and extended attributes, judged by e2fsck and
//! by the Linux kernel.

use std::process::Command;

use rawfscore::fs_core::FileSystem;

use crate::ext4_safety::{Image, have_tools, pattern};

/// Runs a script inside the mounted image; `None` where mounting is not
/// allowed.
pub fn kernel(image: &std::path::Path, script: &str) -> Option<String> {
    let dir = image.with_extension("mnt");
    std::fs::create_dir_all(&dir).ok()?;
    let mounted = Command::new("mount")
        .args(["-o", "loop"])
        .arg(image)
        .arg(&dir)
        .status()
        .is_ok_and(|s| s.success());
    if !mounted {
        let _ = std::fs::remove_dir(&dir);
        return None;
    }
    let out = Command::new("python3")
        .args(["-I", "-c", script])
        .arg(&dir)
        .output();
    let _ = Command::new("umount").arg(&dir).status();
    let _ = std::fs::remove_dir(&dir);
    let out = out.ok()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run(name: &str, mkfs: &[&str]) {
    if !have_tools() {
        return;
    }
    let img = Image::new(name, 64, mkfs);
    let data = pattern(100_000, 3);
    let long = "x/".repeat(60);
    {
        let mut fs = img.open();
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
        fs.symlink("/a/short", "../b/f3").expect("symlink");
        fs.symlink("/a/long", &long).expect("long symlink");
        fs.set_permissions("/b/f3", 0o4750).expect("chmod");
        fs.set_owner("/b/f3", 70_000, 1234).expect("chown");
        assert_eq!(fs.ownership("/b/f3").expect("stat"), (0o4750, 70_000, 1234));
        fs.set_attribute("/b/f3", "user.small", Some(b"v1"))
            .expect("xattr");
        fs.set_attribute("/b/f3", "user.big", Some(&[7u8; 600]))
            .expect("xattr block");
        fs.set_attribute("/b/f3", "trusted.t", Some(b""))
            .expect("xattr empty");
        fs.set_attribute("/b/f3", "user.second", Some(&[9u8; 90]))
            .expect("xattr");
        fs.set_attribute("/b/f3", "user.gone", Some(b"x"))
            .expect("xattr");
        fs.set_attribute("/b/f3", "user.gone", None)
            .expect("remove");
        fs.set_attribute("/a", "user.dir", Some(&[1u8; 300]))
            .expect("dir xattr");
        assert_eq!(fs.attributes("/b/f3").expect("list").len(), 4);
        assert!(fs.set_attribute("/b/f3", "bogus", Some(b"x")).is_err());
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
print(len(os.getxattr(r + "/a", "user.dir")), os.stat(r + "/b").st_nlink, os.stat(r + "/a").st_nlink)
print(open(r + "/b/moved/g").read(), len(open(r + "/a/hard", "rb").read()))
os.setxattr(r + "/b/f3", "user.fromkernel", b"k" * 50)
"#;
    if let Some(out) = kernel(img.path(), script) {
        assert_eq!(
            out,
            "0o4750 70000 1234 2\n../b/f3 120\n['trusted.t', 'user.big', 'user.second', 'user.small']\n\
             b'v1' 600\n300 3 2\ng 100000\n"
        );
        img.assert_clean(&format!("{name}: after the kernel"));
        let fs = img.open();
        assert!(
            fs.attributes("/b/f3")
                .expect("list")
                .iter()
                .any(|(n, v)| n == "user.fromkernel" && v.len() == 50)
        );
    }
    {
        let mut fs = img.open();
        fs.delete("/a", true).expect("delete");
        assert_eq!(fs.read_file_all("/b/f3", 1 << 20).expect("read"), data);
        fs.delete("/b", true).expect("delete");
    }
    img.assert_clean(&format!("{name}: deleting what has attributes"));
}

#[test]
fn ext4_metadata_operations() {
    run("meta", &[]);
}

#[test]
fn ext4_metadata_operations_plain() {
    run("metap", &["-b", "1024", "-O", "^metadata_csum,^64bit"]);
}

#[test]
fn ext4_metadata_operations_small_inodes() {
    run("metas", &["-I", "128"]);
}
