//! Every write on a decmpfs-compressed file is well defined: the content
//! is replaced by plain data (compression dropped), or the operation keeps
//! the compression intact, or it is refused. `fsck.hfsplus` judges.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::hfsplus_util::{Image, fsck, pattern};

fn text() -> Vec<u8> {
    (0..6000)
        .flat_map(|i| format!("line {i:06} of a compressible file\n").into_bytes())
        .collect()
}

fn refused(r: rawfscore::fs_core::Result<()>, what: &str) {
    match r {
        Err(rawfscore::fs_core::FsError::WriteRefused(_)) => {}
        other => panic!("{what}: expected a refusal, got {other:?}"),
    }
}

#[test]
fn hfsplus_compressed_writes() {
    let Some(img) = Image::fixture("hfsplus-decmpfs.img", "dec-write") else {
        return;
    };
    let t = text();
    let small = t[..3000].to_vec();
    let mut fs = img.open(true);
    assert!(fs.writable(), "{:?}", fs.info().warnings);

    // Rewriting content: plain data afterwards, resource fork and decmpfs
    // attribute gone, space of the old content freed (fsck checks).
    let new = pattern(100_000, 5);
    for name in ["t4", "t8", "t10", "t12", "t3", "t7raw"] {
        let p = format!("/{name}");
        fs.write_from(&p, new.len() as u64, &mut &new[..]).unwrap();
        assert_eq!(fs.read_file_all(&p, 1 << 24).unwrap(), new, "{name}");
        assert_eq!(fs.lookup(&p).unwrap().size, new.len() as u64);
        let a = fs.attributes(&p).unwrap();
        assert!(
            a.iter().all(|x| x.0 == "com.apple.FinderInfo"),
            "{name}: {:?}",
            a.iter().map(|x| &x.0).collect::<Vec<_>>()
        );
    }
    // Empty replacement.
    fs.write_from("/t11", 0, &mut &b""[..]).unwrap();
    assert!(fs.read_file_all("/t11", 99).unwrap().is_empty());
    drop(fs);
    fsck(img.path(), "after rewriting compressed files");
    if let Some(dir) = std::env::var_os("HFSPLUS_KEEP") {
        std::fs::copy(
            img.path(),
            std::path::Path::new(&dir).join("dec-rewritten.img"),
        )
        .unwrap();
    }

    // Operations that leave the content alone keep the compression.
    let img = Image::fixture("hfsplus-decmpfs.img", "dec-write2").unwrap();
    let mut fs = img.open(true);
    fs.set_permissions("/t4", 0o600).unwrap();
    fs.set_owner("/t4", 501, 20).unwrap();
    fs.set_attribute("/t4", "user.note", Some(b"hello"))
        .unwrap();
    fs.set_attribute("/t8", "user.big", Some(&pattern(20_000, 1)))
        .unwrap();
    fs.set_attribute("/t8", "user.big", None).unwrap();
    fs.rename("/t10", "/t10-renamed").unwrap();
    fs.hard_link("/t12", "/t12-link").unwrap();
    fs.set_protection("/t7", true, false).unwrap();
    fs.set_protection("/t7", false, false).unwrap();
    assert_eq!(fs.read_file_all("/t4", 1 << 24).unwrap(), t);
    assert_eq!(
        fs.read_file_all("/t8", 1 << 24).unwrap().len(),
        65536 + 3000
    );
    assert_eq!(fs.read_file_all("/t10-renamed", 1 << 24).unwrap(), t);
    assert_eq!(fs.read_file_all("/t12-link", 1 << 24).unwrap(), t);
    assert_eq!(fs.read_file_all("/t12", 1 << 24).unwrap(), t);
    assert_eq!(
        fs.attributes("/t4")
            .unwrap()
            .into_iter()
            .filter(|x| x.0 == "user.note")
            .count(),
        1
    );
    // The compression bookkeeping is not editable from outside.
    refused(
        fs.set_attribute("/t4", "com.apple.decmpfs", None),
        "decmpfs removal",
    );
    refused(
        fs.set_attribute("/t4", "com.apple.decmpfs", Some(b"xxxxxxxxxxxxxxxxxxxx")),
        "decmpfs write",
    );
    refused(
        fs.set_attribute("/t4", "com.apple.ResourceFork", Some(b"rsrc")),
        "resource fork write on a compressed file",
    );
    refused(
        fs.set_attribute("/t4", "com.apple.ResourceFork", None),
        "resource fork removal on a compressed file",
    );
    assert_eq!(fs.read_file_all("/t4", 1 << 24).unwrap(), t);
    drop(fs);
    fsck(img.path(), "after metadata changes on compressed files");

    // Replacing and deleting compressed files frees their forks.
    let mut fs = img.open(true);
    fs.rename_over("/t3", "/t9").unwrap();
    assert_eq!(fs.read_file_all("/t9", 1 << 24).unwrap(), small);
    fs.write_from("/plain", 5, &mut &b"plain"[..]).unwrap();
    fs.rename_over("/plain", "/t11").unwrap();
    assert_eq!(fs.read_file_all("/t11", 99).unwrap(), b"plain");
    fs.rename_over("/t4", "/t10-renamed").unwrap();
    fs.delete("/t7", false).unwrap();
    fs.delete("/t12", false).unwrap();
    assert_eq!(fs.read_file_all("/t12-link", 1 << 24).unwrap(), t);
    fs.delete("/t12-link", false).unwrap();
    fs.delete("/t8", false).unwrap();
    drop(fs);
    fsck(img.path(), "after replacing and deleting compressed files");
    let fs = img.open(false);
    assert_eq!(fs.read_file_all("/t10-renamed", 1 << 24).unwrap(), t);
    assert!(fs.lookup("/t7").is_err() && fs.lookup("/t8").is_err());
}
