//! Writing on volumes with `bigalloc` (clusters of several blocks): what is
//! written is read back by this program and by the Linux kernel, the books
//! balance after everything is removed, and `e2fsck -fn` agrees at each step.

use rawfscore::fs_core::FileSystem;

use crate::ext4_meta::kernel;
use crate::ext4_safety::{Image, have_tools, pattern};

fn run(name: &str, mib: u64, mkfs: &[&str]) {
    let img = Image::new(name, mib, mkfs);
    img.assert_clean(&format!("{name}: mkfs"));
    let (free_blocks, free_inodes) = {
        let fs = img.open();
        (fs.info().free_blocks, fs.info().free_inodes)
    };

    // Small files take a cluster each; folders grow past a cluster.
    {
        let mut fs = img.open();
        fs.make_dir("/many").expect("mkdir");
        for i in 0..400 {
            fs.write_file(
                &format!("/many/a-rather-long-file-name-{i:05}"),
                &pattern(i % 9000 + 1, i as u8),
            )
            .expect("write");
        }
        fs.write_file("/exact", &pattern(16384, 1))
            .expect("one cluster");
        fs.write_file("/odd", &pattern(16385, 2))
            .expect("a block more");
        fs.write_file("/huge", &pattern(40 << 20, 3)).expect("huge");
        fs.write_file("/empty", b"").expect("empty");
        fs.symlink("/short", "/exact").expect("short link");
        fs.symlink("/long", &"q".repeat(300)).expect("long link");
        fs.set_attribute("/exact", "user.a", Some(&pattern(300, 4)))
            .expect("attribute");
        fs.set_attribute("/odd", "user.b", Some(&pattern(400, 5)))
            .expect("attribute");
    }
    img.assert_clean(&format!("{name}: written"));

    {
        let fs = img.open();
        for i in [0usize, 7, 399] {
            let got = fs
                .read_file_all(&format!("/many/a-rather-long-file-name-{i:05}"), 1 << 20)
                .expect("read");
            assert_eq!(got, pattern(i % 9000 + 1, i as u8), "{name}: file {i}");
        }
        assert_eq!(
            fs.read_file_all("/huge", 64 << 20).expect("huge"),
            pattern(40 << 20, 3)
        );
        assert_eq!(fs.list("/many").expect("list").len(), 400);
    }

    // Overwrite, shrink, grow; delete half; fill the holes with a big file.
    {
        let mut fs = img.open();
        fs.write_file("/exact", &pattern(100_000, 8)).expect("grow");
        fs.write_file("/huge", &pattern(5 << 20, 9))
            .expect("shrink");
        for i in (0..400).step_by(2) {
            fs.delete(&format!("/many/a-rather-long-file-name-{i:05}"), false)
                .expect("delete");
        }
        fs.write_file("/filler", &pattern(30 << 20, 6))
            .expect("filler");
    }
    img.assert_clean(&format!("{name}: rewritten"));

    // The kernel reads what was written here.
    if let Some(out) = kernel(
        img.path(),
        r#"
import os, sys, hashlib
r = sys.argv[1]
for n in ("exact", "odd", "huge", "filler"):
    print(n, hashlib.sha256(open(r + "/" + n, "rb").read()).hexdigest())
print(len(os.listdir(r + "/many")))
print(os.readlink(r + "/long") == "q" * 300)
"#,
    ) {
        use sha2::{Digest, Sha256};
        let want = |data: Vec<u8>| {
            Sha256::digest(&data)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
        };
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[0],
            format!("exact {}", want(pattern(100_000, 8))),
            "{name}"
        );
        assert_eq!(
            lines[1],
            format!("odd {}", want(pattern(16385, 2))),
            "{name}"
        );
        assert_eq!(
            lines[2],
            format!("huge {}", want(pattern(5 << 20, 9))),
            "{name}"
        );
        assert_eq!(
            lines[3],
            format!("filler {}", want(pattern(30 << 20, 6))),
            "{name}"
        );
        assert_eq!(lines[4], "200", "{name}");
        assert_eq!(lines[5], "True", "{name}");
    }

    // Everything removed: the free counts are as they were.
    {
        let mut fs = img.open();
        for p in [
            "/many", "/exact", "/odd", "/huge", "/empty", "/short", "/long", "/filler",
        ] {
            fs.delete(p, true).expect("delete all");
        }
    }
    img.assert_clean(&format!("{name}: all removed"));
    let fs = img.open();
    assert_eq!(
        fs.info().free_blocks,
        free_blocks,
        "{name}: blocks given back"
    );
    assert_eq!(
        fs.info().free_inodes,
        free_inodes,
        "{name}: inodes given back"
    );
}

#[test]
fn bigalloc_volumes_are_written_like_the_kernel_does() {
    if !have_tools() {
        return;
    }
    run("ba-16k", 300, &["-O", "bigalloc", "-C", "16384"]);
    run(
        "ba-64k",
        300,
        &["-O", "bigalloc,^metadata_csum", "-C", "65536"],
    );
    run(
        "ba-1k",
        200,
        &["-b", "1024", "-O", "bigalloc", "-C", "8192"],
    );
}

#[test]
fn bigalloc_with_large_attribute_values() {
    if !have_tools() {
        return;
    }
    let img = Image::new(
        "ba-ea",
        200,
        &["-O", "bigalloc,ea_inode", "-C", "16384", "-I", "256"],
    );
    let mut fs = img.open();
    fs.write_file("/f", b"data").expect("write");
    let value = pattern(65_536, 7); // XATTR_SIZE_MAX: the VFS refuses (E2BIG) anything larger
    fs.set_attribute("/f", "user.big", Some(&value))
        .expect("set");
    drop(fs);
    img.assert_clean("bigalloc with a value inode");
    let mut fs = img.open();
    let got = fs.attributes("/f").expect("read");
    assert_eq!(
        got.iter()
            .find(|(k, _)| k == "user.big")
            .map(|(_, v)| v.clone()),
        Some(value)
    );
    fs.write_file("/f", &pattern(50_000, 1))
        .expect("overwrite keeps the count");
    drop(fs);
    img.assert_clean("bigalloc: overwrite");
    let mut fs = img.open();
    fs.delete("/f", false).expect("delete");
    drop(fs);
    img.assert_clean("bigalloc: delete");
}
