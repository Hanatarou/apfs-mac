//! Reading volumes with features this program does not write: filled by the
//! Linux kernel, read back here.

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

use crate::ext4_meta::kernel;
use crate::ext4_safety::{Image, have_tools, pattern};

const FILL: &str = r#"
import os, sys
r = sys.argv[1]
os.mkdir(r + "/d")
for i in range(12):
    open(r + "/d/n%02d" % i, "wb").write(bytes([i]) * (i * 17))
os.mkdir(r + "/many")
for i in range(150):
    open(r + "/many/" + "m" * 60 + str(i), "wb").write(b"z")
open(r + "/big", "wb").write(bytes(range(256)) * 4000)
os.symlink("d/n03", r + "/short")
os.symlink("q" * 90, r + "/long")
"#;

#[test]
fn reads_volumes_with_other_features() {
    if !have_tools() {
        return;
    }
    let cases: [(&str, u64, &[&str]); 6] = [
        ("bigalloc", 256, &["-O", "bigalloc", "-C", "16384"]),
        ("inline", 64, &["-O", "inline_data", "-I", "256"]),
        (
            "metabg",
            512,
            &["-O", "meta_bg,^resize_inode", "-b", "1024"],
        ),
        ("eainode", 64, &["-O", "ea_inode"]),
        ("mmp", 64, &["-O", "mmp"]),
        ("encrypt", 64, &["-O", "encrypt"]),
    ];
    for (name, mib, mkfs) in cases {
        let img = Image::new(name, mib, mkfs);
        if kernel(img.path(), FILL).is_none() {
            eprintln!("skipping {name}: cannot mount here");
            continue;
        }
        let source = FileSource::open(img.path().to_str().unwrap()).expect("open");
        let fs = Ext4Fs::open(Box::new(source), 0, &OpenOptions::default()).expect(name);
        assert_eq!(fs.list("/d").expect(name).len(), 12, "{name}");
        for i in 0..12u8 {
            let found = fs.read_file_all(&format!("/d/n{i:02}"), 4096).expect(name);
            assert_eq!(found, vec![i; usize::from(i) * 17], "{name}: n{i:02}");
        }
        assert_eq!(fs.list("/many").expect(name).len(), 150, "{name}");
        let big = fs.read_file_all("/big", 1 << 24).expect(name);
        assert_eq!(big.len(), 1_024_000, "{name}");
        assert!(big.iter().enumerate().all(|(i, &b)| b == i as u8), "{name}");
        assert_eq!(fs.read_symlink("/short").expect(name), "d/n03", "{name}");
        assert_eq!(
            fs.read_symlink("/long").expect(name),
            "q".repeat(90),
            "{name}"
        );
        // Writing is refused for what the writer does not keep.
        rawfscore::fs_ext4::mmp::set_wait(Some(std::time::Duration::from_millis(60)));
        let source = FileSource::open_rw(img.path().to_str().unwrap()).expect("open");
        let rw = OpenOptions {
            allow_dirty: false,
            writable: true,
        };
        let writable = matches!(name, "inline" | "metabg" | "eainode" | "mmp" | "bigalloc" | "encrypt");
        assert_eq!(
            Ext4Fs::open(Box::new(source), 0, &rw).is_ok(),
            writable,
            "{name}"
        );
    }
}

#[test]
fn ext2_ext3_writing() {
    if !have_tools() {
        return;
    }
    let cases: [(&str, &[&str]); 4] = [
        ("ext2", &["-t", "ext2"]),
        ("ext2small", &["-t", "ext2", "-b", "1024", "-I", "128"]),
        ("ext3", &["-t", "ext3", "-b", "1024"]),
        ("nofiletype", &["-t", "ext2", "-O", "^filetype"]),
    ];
    for (name, mkfs) in cases {
        let img = Image::new(name, 200, mkfs);
        // Past the double indirect range with 1 KiB blocks.
        let huge = pattern(70 << 20, 3);
        let mid = pattern(500_000, 5);
        {
            let mut fs = img.open();
            fs.make_dir("/d").expect("mkdir");
            fs.write_file("/d/huge", &huge).expect("huge");
            fs.write_file("/d/mid", &mid).expect("mid");
            fs.write_file("/d/small", b"abc").expect("small");
            for i in 0..900 {
                fs.write_file(&format!("/d/a-rather-long-file-name-number-{i:05}"), b"x")
                    .expect("many");
            }
            fs.symlink("/d/long", &"t".repeat(100)).expect("symlink");
            fs.rename("/d/mid", "/mid").expect("rename");
            fs.set_attribute("/mid", "user.a", Some(b"b"))
                .expect("xattr");
            assert!(fs.read_file_all("/d/huge", 1 << 28).expect("read") == huge);
        }
        img.assert_clean(&format!("{name}: create"));
        let script = r#"
import sys, hashlib
r = sys.argv[1]
print(len(open(r + "/d/huge", "rb").read()), len(open(r + "/mid", "rb").read()))
"#;
        if let Some(out) = kernel(img.path(), script) {
            assert_eq!(out, format!("{} {}\n", huge.len(), mid.len()), "{name}");
        }
        {
            let mut fs = img.open();
            assert!(fs.read_file_all("/mid", 1 << 24).expect("read") == mid);
            fs.write_file("/d/huge", &mid).expect("shrink");
            fs.write_file("/d/small", &huge).expect("grow");
            fs.delete("/d", true).expect("delete");
        }
        img.assert_clean(&format!("{name}: overwrite and delete"));
    }
}

/// The checker verifies order and hashes of the index, and the kernel finds
/// every name through it.
#[test]
fn indexed_folders_stay_indexed() {
    if !have_tools() {
        return;
    }
    let cases: [(&str, &str, &[&str]); 5] = [
        ("halfmd4", "half_md4", &[]),
        ("tea", "tea", &["-b", "1024"]),
        ("legacy", "legacy", &["-b", "1024"]),
        ("deep", "half_md4", &["-b", "1024", "-O", "^metadata_csum"]),
        ("mapped", "half_md4", &["-t", "ext3", "-b", "1024"]),
    ];
    for (name, alg, mkfs) in cases {
        let img = Image::new(name, 128, mkfs);
        img.debugfs(&format!("set_super_value def_hash_version {alg}"));
        let first = r#"
import os, sys
d = sys.argv[1] + "/big"
os.mkdir(d)
for i in range(300):
    open(d + "/kernel-%04d-ção" % i, "wb").close()
"#;
        if kernel(img.path(), first).is_none() {
            eprintln!("skipping {name}: cannot mount here");
            continue;
        }
        let long = "n".repeat(150);
        // Enough long names to split leaves and then index blocks.
        let count: usize = if name == "halfmd4" { 1500 } else { 2500 };
        {
            let mut fs = img.open();
            for i in 0..count {
                fs.write_file(&format!("/big/ours-{i:05}-é{long}"), b"x")
                    .expect("add");
            }
            for i in (0..count).step_by(7) {
                fs.delete(&format!("/big/ours-{i:05}-é{long}"), false)
                    .expect("delete");
            }
            assert_eq!(
                fs.list("/big").expect("list").len(),
                300 + count - count.div_ceil(7),
                "{name}"
            );
        }
        img.assert_clean(&format!("{name}: indexed folder"));
        assert!(
            img.debugfs("stat /big").contains("0x81000")
                || img.debugfs("stat /big").contains("Flags: 0x1000"),
            "{name}: still indexed: {}",
            img.debugfs("stat /big")
        );
        let look = format!(
            r#"
import os, sys
d = sys.argv[1] + "/big"
long = "n" * 150
for i in range({count}):
    assert os.path.exists(d + "/ours-%05d-é" % i + long) == (i % 7 != 0), i
for i in range(300):
    os.stat(d + "/kernel-%04d-ção" % i)
open(d + "/after", "wb").close()
"#
        );
        kernel(img.path(), &look).expect("mount");
        img.assert_clean(&format!("{name}: after the kernel"));
    }
}
