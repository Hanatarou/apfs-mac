//! A container with two volumes (`tools/make_test_images_apfs_multi.sh`):
//! writing one volume must leave the other one alone.

use std::collections::BTreeMap;

use rawfscore::fs_apfs::ApfsFs;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{fixture, fsck, open_ro, open_rw};
use crate::apfs_judge::{Item, engine_manifest_at};
use crate::apfs_roundtrip::pattern;

struct Copy(std::path::PathBuf);
impl Copy {
    fn new(tag: &str) -> Option<Copy> {
        let img = fixture("apfs-multi.img")?;
        let dir = std::env::temp_dir().join("rawfs-apfs-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("multi-{tag}-{}.img", std::process::id()));
        // A sparse copy: only the used parts are copied.
        let st = std::process::Command::new("cp")
            .args(["--sparse=always"])
            .arg(img)
            .arg(&p)
            .status()
            .unwrap();
        assert!(st.success());
        Some(Copy(p))
    }
}
impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn put(fs: &mut ApfsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
        .unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn manifest(fs: &ApfsFs, vol: &str) -> BTreeMap<String, Item> {
    engine_manifest_at(fs, &format!("/{vol}"))
}

#[test]
fn apfs_lists_both_volumes() {
    let Some(c) = Copy::new("list") else { return };
    let fs = open_ro(&c.0);
    let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, ["VolOne", "Second"]);
    assert!(fs.list("/VolOne").unwrap().is_empty());
    assert!(fs.list("/Second").unwrap().is_empty());
    fsck(&c.0, "two-volume fixture");
}

#[test]
fn apfs_writes_one_volume_without_touching_the_other() {
    let Some(c) = Copy::new("ops") else { return };
    let img = c.0.as_path();
    {
        let mut fs = open_rw(img);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
        // Both volumes get content, a step at a time, judged each time.
        fs.make_dir("/VolOne/docs").unwrap();
        put(&mut fs, "/VolOne/docs/a", &pattern(300_000, 1));
        fsck(img, "volume one gets a file");
    }
    {
        let mut fs = open_rw(img);
        fs.make_dir("/Second/other").unwrap();
        put(&mut fs, "/Second/other/b", &pattern(120_000, 2));
        put(&mut fs, "/Second/c", b"second volume\n");
        fsck(img, "volume two gets files");
    }
    let before_one = manifest(&open_ro(img), "VolOne");
    let before_two = manifest(&open_ro(img), "Second");
    assert_eq!(before_one.len(), 2);
    assert_eq!(before_two.len(), 3);
    type Step = Box<dyn Fn(&mut ApfsFs)>;
    let steps: Vec<(&str, &str, Step)> = vec![
        (
            "VolOne",
            "overwrite",
            Box::new(|f| put(f, "/VolOne/docs/a", &pattern(10_000, 9))),
        ),
        (
            "Second",
            "overwrite",
            Box::new(|f| put(f, "/Second/other/b", &pattern(900_000, 8))),
        ),
        (
            "VolOne",
            "delete",
            Box::new(|f| f.delete("/VolOne/docs", true).unwrap()),
        ),
        (
            "Second",
            "rename",
            Box::new(|f| f.rename("/Second/c", "/Second/other/c2").unwrap()),
        ),
        (
            "VolOne",
            "link",
            Box::new(|f| {
                put(f, "/VolOne/x", b"x");
                f.hard_link("/VolOne/x", "/VolOne/y").unwrap();
                f.symlink("/VolOne/s", "x").unwrap();
            }),
        ),
        (
            "Second",
            "xattr",
            Box::new(|f| f.set_attribute("/Second/other/b", "k", Some(b"v")).unwrap()),
        ),
    ];
    let mut one = before_one;
    let mut two = before_two;
    for (vol, name, step) in steps {
        let mut fs = open_rw(img);
        step(&mut fs);
        drop(fs);
        fsck(img, &format!("{vol}: {name}"));
        let fs = open_ro(img);
        let (now_one, now_two) = (manifest(&fs, "VolOne"), manifest(&fs, "Second"));
        // The volume that was not the target is byte for byte what it was.
        if vol == "VolOne" {
            assert_eq!(now_two, two, "{name}: Second changed");
            one = now_one;
        } else {
            assert_eq!(now_one, one, "{name}: VolOne changed");
            two = now_two;
        }
    }
    // Files cannot cross volumes.
    let mut fs = open_rw(img);
    assert!(fs.rename("/VolOne/x", "/Second/x").is_err());
    assert!(fs.hard_link("/VolOne/x", "/Second/x").is_err());
    assert!(fs.make_dir("/NoSuchVolume").is_err());
    drop(fs);
    fsck(img, "refusals");
}

#[test]
fn apfs_fills_one_volume_while_the_other_keeps_its_data() {
    let Some(c) = Copy::new("fill") else { return };
    let img = c.0.as_path();
    let mut fs = open_rw(img);
    put(&mut fs, "/Second/keep", &pattern(2 << 20, 77));
    let mut n = 0;
    loop {
        let data = pattern(8 << 20, 200 + n);
        let mut r: &[u8] = &data;
        if fs
            .write_from(&format!("/VolOne/f{n}"), data.len() as u64, &mut r)
            .is_err()
        {
            break;
        }
        n += 1;
        assert!(n < 100);
    }
    assert!(n > 10);
    drop(fs);
    fsck(img, "volume one filled the container");
    let fs = open_ro(img);
    assert!(fs.read_file_all("/Second/keep", 1 << 30).unwrap() == pattern(2 << 20, 77));
    for i in 0..n {
        assert!(
            fs.read_file_all(&format!("/VolOne/f{i}"), 1 << 30).unwrap()
                == pattern(8 << 20, 200 + i)
        );
    }
}
