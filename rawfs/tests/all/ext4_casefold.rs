//! Casefolded folders (ext4 `casefold`): writing names that differ only by
//! case or composition is refused as a collision, lookups ignore case, and
//! an indexed folder keeps the order e2fsck expects (it hashes the folded
//! name). Judged by e2fsck from e2fsprogs.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("-V").output().is_ok()
}

fn sh(prog: &str, args: &[&str]) -> bool {
    let o = Command::new(prog).args(args).output().expect(prog);
    if !o.status.success() {
        eprintln!("{prog} {args:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    }
    o.status.success()
}

fn open(img: &Path, writable: bool) -> Ext4Fs {
    let s = if writable {
        FileSource::open_rw(img.to_str().unwrap())
    } else {
        FileSource::open(img.to_str().unwrap())
    }
    .expect("open image");
    Ext4Fs::open(Box::new(s), 0, &OpenOptions { allow_dirty: false, writable }).expect("open ext4")
}

fn image(name: &str) -> Option<PathBuf> {
    if !have("mkfs.ext4") || !have("e2fsck") || !have("debugfs") {
        eprintln!("skipping: e2fsprogs missing");
        crate::strict::missing("e2fsprogs");
        return None;
    }
    let img = std::env::temp_dir().join(format!("rawfs-cf-{name}-{}.img", std::process::id()));
    let _ = std::fs::remove_file(&img);
    let p = img.to_str().unwrap();
    assert!(sh("mkfs.ext4", &["-q", "-b", "1024", "-O", "casefold", "-E", "encoding=utf8", p, "16M"]));
    assert!(sh("debugfs", &["-w", "-R", "mkdir /ci", p]));
    assert!(sh("debugfs", &["-w", "-R", "set_inode_field /ci flags 0x40080000", p]));
    Some(img)
}

fn fsck(img: &Path, when: &str) {
    crate::verdict::assert_clean("ext4", img, when);
}

#[test]
fn casefolded_names_collide_and_lookups_ignore_case() {
    let Some(img) = image("names") else { return };
    {
        let mut fs = open(&img, true);
        fs.write_file("/ci/README", b"a").unwrap();
        fs.write_file("/ci/Ünï.txt", b"b").unwrap();
        for dup in ["/ci/readme", "/ci/ReadMe", "/ci/ünï.txt", "/ci/U\u{308}nï.txt", "/ci/ÜNÏ.TXT"] {
            let e = fs.make_dir(dup).unwrap_err();
            assert!(e.to_string().contains("already exists"), "{dup}: {e}");
        }
        fs.write_file("/ci/Straße", b"c").unwrap();
        assert!(fs.make_dir("/ci/STRASSE").is_err());
        // Writing under another spelling replaces the file that is there.
        fs.write_file("/ci/STRASSE", b"c2").unwrap();
        assert_eq!(fs.read_file_all("/ci/Straße", 16).unwrap(), b"c2");
        assert_eq!(fs.read_file_all("/ci/readme", 16).unwrap(), b"a");
        assert_eq!(fs.read_file_all("/ci/ÜNÏ.txt", 16).unwrap(), b"b");
        fs.rename("/ci/README", "/ci/readme").unwrap();
        assert!(fs.rename("/ci/readme", "/ci/ÜNÏ.TXT").is_err(), "rename onto a folded twin");
    }
    fsck(&img, "casefold names");
    let fs = open(&img, false);
    let names: Vec<String> = fs.list("/ci").unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"readme".to_string()) && !names.contains(&"README".to_string()));
    let _ = std::fs::remove_file(&img);
}

#[test]
fn an_indexed_casefolded_folder_keeps_the_hash_order() {
    let Some(img) = image("index") else { return };
    let name = |i: u32| format!("Ärvore-{i:04}-É");
    {
        let mut fs = open(&img, true);
        for i in 0..250 {
            fs.write_file(&format!("/ci/{}", name(i)), b"x").unwrap();
        }
    }
    // e2fsck builds the index with the folded hash...
    assert!(sh("e2fsck", &["-fyD", img.to_str().unwrap()]) || true);
    fsck(&img, "indexed by e2fsck");
    // ...and the engine adds to it, splitting leaves.
    {
        let mut fs = open(&img, true);
        for i in 250..700 {
            fs.write_file(&format!("/ci/{}", name(i)), b"y").unwrap();
        }
        assert!(fs.make_dir(&format!("/ci/{}", name(5).to_lowercase())).is_err());
        assert_eq!(fs.read_file_all(&format!("/ci/{}", name(300).to_uppercase()), 4).unwrap(), b"y");
    }
    fsck(&img, "indexed folder after engine writes");
    let _ = std::fs::remove_file(&img);
}
