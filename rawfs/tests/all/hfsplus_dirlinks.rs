//! Directory hard links (Time Machine layout): created with
//! `HfsPlus::link_directory`, judged by `fsck.hfsplus` (which checks the
//! private folder, the chains, the first-link attribute, link counts and the
//! has-child-link flags), then read, renamed and deleted through the engine.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::hfsplus_util::{Image, fsck, pattern};

fn put(fs: &mut dyn Engine, path: &str, data: &[u8]) {
    fs.write_from(path, data.len() as u64, &mut &data[..])
        .unwrap_or_else(|e| panic!("write {path}: {e}"));
}

fn volume(name: &str) -> Option<Image> {
    let img = Image::new(name, 32, &["-J", "-v", "Links"])?;
    let mut fs = img.open(true);
    fs.make_dir("/a").unwrap();
    fs.make_dir("/a/sub").unwrap();
    put(&mut fs, "/a/sub/f", &pattern(50_000, 1));
    put(&mut fs, "/a/top", b"top");
    fs.make_dir("/b").unwrap();
    fs.make_dir("/b/deep").unwrap();
    fs.make_dir("/c").unwrap();
    Some(img)
}

#[test]
fn hfsplus_dir_links_make_read_delete() {
    let Some(img) = volume("dl1") else { return };
    let f = pattern(50_000, 1);
    {
        let mut fs = img.open(true);
        fs.link_directory("/a", "/b/deep/alink").unwrap();
        fs.link_directory("/b/deep/alink", "/c/second").unwrap();
        fs.link_directory("/a", "/c/third").unwrap();
    }
    fsck(img.path(), "after three directory links");
    {
        let fs = img.open(false);
        for p in ["/a", "/b/deep/alink", "/c/second", "/c/third"] {
            let names: Vec<_> = fs.list(p).unwrap().into_iter().map(|e| e.name).collect();
            assert!(names.contains(&"sub".to_string()), "{p}: {names:?}");
            assert_eq!(
                fs.read_file_all(&format!("{p}/sub/f"), 1 << 20).unwrap(),
                f,
                "{p}"
            );
            assert!(fs.lookup(p).unwrap().is_dir, "{p}");
        }
        assert!(
            fs.attributes("/a")
                .unwrap()
                .iter()
                .all(|x| !x.0.contains("firstlink"))
        );
    }
    // Writing through one name shows through the others.
    {
        let mut fs = img.open(true);
        put(&mut fs, "/c/second/new", b"through a link");
        fs.make_dir("/c/third/newdir").unwrap();
        assert_eq!(fs.read_file_all("/a/new", 99).unwrap(), b"through a link");
        assert!(fs.lookup("/b/deep/alink/newdir").unwrap().is_dir);
    }
    fsck(img.path(), "after writing through links");
    // Deleting one name keeps the folder and its content.
    {
        let mut fs = img.open(true);
        fs.delete("/c/third", true).unwrap();
        assert!(fs.lookup("/c/third").is_err());
        assert_eq!(fs.read_file_all("/a/sub/f", 1 << 20).unwrap(), f);
        fs.delete("/b/deep/alink", false).unwrap();
        assert_eq!(fs.read_file_all("/c/second/sub/f", 1 << 20).unwrap(), f);
    }
    fsck(img.path(), "after deleting two of four names");
    // Renaming a name moves only that name; a name cannot move into its own folder.
    {
        let mut fs = img.open(true);
        fs.rename("/c/second", "/b/moved").unwrap();
        assert_eq!(fs.read_file_all("/b/moved/sub/f", 1 << 20).unwrap(), f);
        assert!(fs.lookup("/c/second").is_err());
        assert!(fs.rename("/b/moved", "/a/sub/inside").is_err());
        fs.rename("/b/moved", "/b/renamed").unwrap();
        fs.rename("/b/renamed", "/c/renamed").unwrap();
    }
    fsck(img.path(), "after renaming links");
    // The last names: /a and /c/renamed. Removing one leaves the folder,
    // removing the last takes the content with it.
    {
        let mut fs = img.open(true);
        fs.delete("/c/renamed", true).unwrap();
        assert_eq!(fs.read_file_all("/a/sub/f", 1 << 20).unwrap(), f);
        // The remaining name is an ordinary folder again in effect.
        fs.delete("/a", true).unwrap();
        assert!(fs.lookup("/a").is_err());
    }
    fsck(img.path(), "after deleting the last name");
    let fs = img.open(false);
    assert!(fs.lookup("/a").is_err() && fs.lookup("/c/renamed").is_err());
}

#[test]
fn hfsplus_dir_link_refusals() {
    let Some(img) = volume("dl2") else { return };
    let mut fs = img.open(true);
    fs.link_directory("/a", "/b/l").unwrap();
    // No loops, no clobbering, no links of files.
    assert!(fs.link_directory("/a", "/a/sub/loop").is_err());
    assert!(fs.link_directory("/b/l", "/a/sub/loop2").is_err());
    assert!(fs.link_directory("/a", "/b/l").is_err());
    assert!(fs.link_directory("/a/top", "/c/x").is_err());
    assert!(fs.link_directory("/", "/c/root").is_err());
    // The bookkeeping attribute is not editable.
    assert!(
        fs.set_attribute("/a", "com.apple.system.hfs.firstlink", Some(b"1\0"))
            .is_err()
    );
    // A name of a folder with content is deletable only recursively (the
    // plain delete of the last name of a non-empty folder is refused).
    fs.delete("/b/l", false).unwrap();
    assert!(fs.delete("/a", false).is_err());
    drop(fs);
    fsck(img.path(), "after refusals");
}
