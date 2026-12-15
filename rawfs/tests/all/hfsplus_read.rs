//! Reading volumes made by real drivers: the Linux kernel (fixtures from
//! tools/make_test_images_hfsplus.sh) and macOS.

use std::collections::BTreeMap;
use std::path::Path;

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfsplus::HfsPlus;

use crate::hfsplus_util::{Image, fsck};

fn tree_dir() -> Option<std::path::PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/hfsplus-tree");
    if p.is_dir() {
        Some(p)
    } else {
        eprintln!("skipping: fixtures/hfsplus-tree missing (tools/make_test_images_hfsplus.sh)");
        None
    }
}

/// The host inode of a file with several links (hard links of the tree).
#[cfg(unix)]
fn link_id(m: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    (m.nlink() > 1).then(|| m.ino())
}

#[cfg(not(unix))]
fn link_id(_: &std::fs::Metadata) -> Option<u64> {
    None
}

/// Every file, folder and link of the source tree, byte for byte.
fn same_as_tree(
    fs: &HfsPlus,
    src: &Path,
    at: &str,
    inodes: &mut BTreeMap<u64, u32>,
    what: &str,
) -> usize {
    let mut n = 0;
    let mut want = 0;
    for e in std::fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        want += 1;
        // The Linux driver stores a name outside the BMP as "????".
        if name.chars().any(|c| c as u32 > 0xFFFF) {
            continue;
        }
        let p = format!("{}/{}", at.trim_end_matches('/'), name);
        let meta = std::fs::symlink_metadata(e.path()).unwrap();
        let entry = fs
            .lookup(&p)
            .unwrap_or_else(|err| panic!("{what}: {p}: {err}"));
        if meta.file_type().is_symlink() {
            assert!(entry.is_symlink, "{what}: {p}");
            let target = std::fs::read_link(e.path()).unwrap();
            assert_eq!(
                fs.read_file_all(&p, 4096).unwrap(),
                target.to_str().unwrap().as_bytes(),
                "{what}: {p}"
            );
        } else if meta.is_dir() {
            assert!(entry.is_dir, "{what}: {p}");
            n += same_as_tree(fs, &e.path(), &p, inodes, what);
        } else {
            let data = std::fs::read(e.path()).unwrap();
            assert_eq!(entry.size, data.len() as u64, "{what}: {p}");
            assert!(
                fs.read_file_all(&p, 1 << 26).unwrap() == data,
                "{what}: {p}: content differs"
            );
            if let Some(id) = link_id(&meta) {
                let seen = inodes.entry(id).or_insert(entry.inode);
                assert_eq!(*seen, entry.inode, "{what}: {p}: hard links differ");
            }
        }
        n += 1;
    }
    let listed = fs.list(at).unwrap().len();
    let extra = if at == "/" { 1 } else { 0 }; // frag/
    assert_eq!(listed, want + extra, "{what}: entries in {at}");
    n
}

fn linux_fixture(file: &str) {
    let Some(tree) = tree_dir() else { return };
    let Some(img) = Image::fixture(file, file) else {
        return;
    };
    fsck(img.path(), file);
    let fs = img.open(false);
    let n = same_as_tree(&fs, &tree, "/", &mut BTreeMap::new(), file);
    assert!(n > 3000, "{file}: {n}");
    // A file in overflow extents (fragmented free space).
    assert!(
        fs.read_file_all("/frag/big", 1 << 26).unwrap()
            == std::fs::read(tree.join("frag-big.bin")).unwrap()
    );
    assert_eq!(fs.list("/frag").unwrap().len(), 201);
    // Owners, modes, flags.
    assert_eq!(fs.ownership("/text.txt").unwrap(), (0o600, 501, 20));
    assert_eq!(fs.ownership("/sizes").unwrap().0, 0o750);
    assert_eq!(fs.ownership("/links/rel-link").unwrap().1, 502);
    assert_eq!(fs.protection("/sizes/s1").unwrap(), (true, false));
    assert_eq!(fs.protection("/sizes/s511").unwrap(), (false, true));
    // Attributes, the resource fork among them.
    let attrs: BTreeMap<String, Vec<u8>> =
        fs.attributes("/text.txt").unwrap().into_iter().collect();
    assert_eq!(attrs["user.small"], b"small value");
    assert_eq!(
        attrs["user.big"],
        std::fs::read(tree.join("sizes/s4095")).unwrap()[..3000]
    );
    assert_eq!(attrs["com.example.mac"], b"mac name space");
    // Resource forks were added by this engine, on the journaled images.
    if fs.info().features.iter().any(|f| f == "journaled") {
        assert_eq!(attrs["com.apple.ResourceFork"], b"the resource fork");
        let attrs: BTreeMap<String, Vec<u8>> =
            fs.attributes("/sizes/s4096").unwrap().into_iter().collect();
        assert!(
            attrs["com.apple.ResourceFork"] == std::fs::read(tree.join("sizes/s65536")).unwrap()
        );
    }
    let attrs = fs.attributes("/names").unwrap();
    assert!(
        attrs
            .iter()
            .any(|a| a.0 == "user.dir" && a.1 == b"on a folder"),
        "{attrs:?}"
    );
    // Names: any normalization finds the stored (decomposed) one.
    assert_eq!(
        fs.read_file_all("/names/cafe\u{301}", 99).unwrap(),
        b"composed e-acute"
    );
    let info = fs.info();
    assert!(info.warnings.is_empty(), "{file}: {:?}", info.warnings);
}

#[test]
fn hfsplus_read_linux_plain() {
    linux_fixture("hfsplus-linux.img");
}

#[test]
fn hfsplus_read_linux_hfsx() {
    linux_fixture("hfsplus-linux-x.img");
}

#[test]
fn hfsplus_read_linux_journaled() {
    linux_fixture("hfsplus-linux-j.img");
}

#[test]
fn hfsplus_read_linux_wrapped() {
    linux_fixture("hfsplus-linux-w.img");
}

#[test]
fn hfsplus_read_linux_512_byte_blocks() {
    linux_fixture("hfsplus-linux-512.img");
}

#[test]
fn hfsplus_read_linux_16k_blocks() {
    linux_fixture("hfsplus-linux-16k.img");
}

#[test]
fn hfsplus_read_mac() {
    let Some(img) = Image::fixture("hfsplus-mac.img", "mac") else {
        return;
    };
    let fs = img.open(false);
    let info = fs.info();
    assert_eq!(info.label, "hfsplus_test");
    let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    eprintln!("mac root: {names:?}");
    let attrs = fs.attributes("/a_directory/a_file").unwrap();
    eprintln!(
        "mac attrs: {:?}",
        attrs.iter().map(|a| (&a.0, a.1.len())).collect::<Vec<_>>()
    );
    assert!(
        attrs
            .iter()
            .any(|a| a.0 == "myxattr" && a.1 == b"My extended attribute"),
        "{attrs:?}"
    );
    // Only private Finder fields are set there: macOS shows no FinderInfo.
    assert!(
        !attrs.iter().any(|a| a.0 == "com.apple.FinderInfo"),
        "{attrs:?}"
    );
    let rsrc = fs.attributes("/a_directory/a_resourcefork").unwrap();
    assert!(
        rsrc.iter()
            .any(|a| a.0 == "com.apple.ResourceFork" && a.1 == b"My resource fork\n"),
        "{rsrc:?}"
    );
    assert_eq!(
        fs.read_file_all("/a_directory/a_file", 999).unwrap(),
        b"This is a text file.\n\nWe should be able to parse it.\n"
    );
    assert!(fs.lookup("/a_link").unwrap().is_symlink);
    assert_eq!(
        fs.read_file_all("/a_link", 999).unwrap(),
        b"a_directory/another_file"
    );
    assert!(
        fs.read_file_all("/passwords.txt", 999)
            .unwrap()
            .starts_with(b"place,user,password")
    );
    // Written by macOS without a journal: read only.
    let w = img.open(true);
    assert!(!w.writable());
}

/// The decmpfs test files (types 3, 4, 7, 8, 9, 10, 11, 12 and the stored
/// variants), made from the same text as the generator.
#[test]
fn hfsplus_read_decmpfs() {
    let Some(img) = Image::fixture("hfsplus-decmpfs.img", "decmpfs") else {
        return;
    };
    let text: Vec<u8> = (0..6000)
        .flat_map(|i| format!("line {i:06} of a compressible file\n").into_bytes())
        .collect();
    let small = &text[..3000];
    let fs = img.open(false);
    let mut mixed = text[..65536].to_vec();
    mixed.extend_from_slice(small);
    let want: Vec<(&str, Vec<u8>)> = vec![
        ("t3", small.to_vec()),
        ("t3raw", b"hello world".to_vec()),
        ("t4", text.clone()),
        ("t7", small.to_vec()),
        ("t7raw", b"hello".to_vec()),
        ("t8", mixed),
        ("t9", b"hello".to_vec()),
        ("t10", text.clone()),
        ("t11", small.to_vec()),
        ("t12", text.clone()),
    ];
    for (name, data) in want {
        let p = format!("/{name}");
        let e = fs.lookup(&p).unwrap();
        assert_eq!(e.size, data.len() as u64, "{name}");
        assert!(
            fs.read_file_all(&p, 1 << 24)
                .unwrap_or_else(|e| panic!("{name}: {e}"))
                == data,
            "{name}: content"
        );
        // Reads at odd offsets cross chunk borders.
        let mut buf = vec![0u8; 70_000];
        let at = (data.len() as u64 / 3).max(1) - 1;
        let n = fs.read_file(&p, at, &mut buf).unwrap();
        assert_eq!(
            &buf[..n],
            &data[at as usize..(at as usize + n)],
            "{name}: partial read"
        );
        // The compression stays hidden from attributes.
        let a: Vec<_> = fs
            .attributes(&p)
            .unwrap()
            .into_iter()
            .filter(|x| x.0 != "com.apple.FinderInfo")
            .collect();
        assert!(
            a.is_empty(),
            "{name}: {:?}",
            a.iter().map(|x| (&x.0, x.1.len())).collect::<Vec<_>>()
        );
    }
}
