//! Reading containers made by macOS and by the Linux kernel module.

use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{fixture, open_ro, sha256};

const ZIPPED: &str = "5f46d97f947137dcf974fc19914c547acd18fcdb25124c846c1100f8b3fbca5f";
const INLINE: &[u8] = b"Compressed data in xattr aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";

/// The tree every macOS fixture holds (see the dissect.apfs tests).
fn check_mac(name: &str, beta: bool) {
    let Some(p) = fixture(&format!("apfs-mac/{name}.bin")) else {
        return;
    };
    let fs = open_ro(&p);
    let root: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    for n in ["dir", "empty", "hardlink", "symlink-dir", "symlink-file"] {
        assert!(root.contains(&n.to_string()), "{name}: {n} in {root:?}");
    }
    assert_eq!(fs.read_file_all("/empty", 100).unwrap(), b"");
    let fold = fs.lookup("/EMPTY").is_ok();
    assert_eq!(
        fold,
        name.contains("insensitive") || name.contains("jhfs"),
        "{name}"
    );
    assert_eq!(
        fs.read_file_all("/dir/file", 100).unwrap(),
        "\u{f8ff} File System\n".as_bytes()
    );
    assert_eq!(
        fs.read_file_all("/hardlink", 100).unwrap(),
        "\u{f8ff} File System\n".as_bytes()
    );
    assert_eq!(
        fs.lookup("/hardlink").unwrap().inode,
        fs.lookup("/dir/file").unwrap().inode
    );
    let l = fs.lookup("/symlink-file").unwrap();
    assert!(l.is_symlink);
    assert_eq!(fs.read_file_all("/symlink-file", 100).unwrap(), b"dir/file");
    assert_eq!(fs.read_file_all("/symlink-dir", 100).unwrap(), b"dir");
    // NFD name, found by its NFC spelling too on normalization-insensitive volumes.
    assert!(fs.lookup("/nfd_te\u{301}stfile\u{300}").is_ok(), "{name}");
    if !beta {
        assert!(fs.lookup("/nfd_téstfilè").is_ok(), "{name}: NFC spelling");
    }
    let attrs = fs.attributes("/dir/resourcefork").unwrap();
    let rf = attrs
        .iter()
        .find(|a| a.0 == "com.apple.ResourceFork")
        .unwrap();
    assert_eq!(rf.1, b"Resource fork data\n");
    let attrs = fs.attributes("/dir/xattr-small").unwrap();
    assert!(
        attrs
            .iter()
            .any(|a| a.0 == "xattr-small" && a.1 == b"Small xattr data")
    );
    let attrs = fs.attributes("/dir/xattr-dir").unwrap();
    assert!(
        attrs
            .iter()
            .any(|a| a.0 == "xattr-dir" && a.1 == b"xattr data on directory")
    );
    let attrs = fs.attributes("/dir/xattr-large").unwrap();
    let large = &attrs.iter().find(|a| a.0 == "xattr-large").unwrap().1;
    assert_eq!(
        sha256(large),
        if beta {
            "dd4e6730520932767ec0a9e33fe19c4ce24399d6eba4ff62f13013c9ed30ef87"
        } else {
            "a11c957142c3fd8ebf2bee1ed0cf184a246033a3874d060acd28c319b323466e"
        }
    );
    let algos: &[&str] = if beta {
        &["zlib"]
    } else {
        &["zlib", "lzvn", "lzfse"]
    };
    for a in algos {
        let x = fs
            .read_file_all(&format!("/dir/compressed-{a}-xattr"), 1 << 20)
            .unwrap();
        assert_eq!(x, INLINE, "{name} {a} xattr");
        let f = fs
            .read_file_all(&format!("/dir/compressed-{a}-fork"), 1 << 24)
            .unwrap();
        assert_eq!(sha256(&f), ZIPPED, "{name} {a} fork");
        // Reading in odd pieces gives the same bytes.
        let path = format!("/dir/compressed-{a}-fork");
        let mut got = Vec::new();
        let mut buf = vec![0u8; 7777];
        loop {
            let n = fs.read_file(&path, got.len() as u64, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, f);
    }
    let fifo = fs.lookup("/dir/fifo").unwrap();
    assert_eq!(fifo.mode & 0o170000, 0o010000);
    assert!(!fs.writable());
}

#[test]
fn apfs_reads_macos_case_insensitive() {
    check_mac("case_insensitive", false);
}

#[test]
fn apfs_reads_macos_case_sensitive() {
    check_mac("case_sensitive", false);
}

#[test]
fn apfs_reads_macos_beta_volumes() {
    check_mac("case_insensitive_beta", true);
    check_mac("case_sensitive_beta", true);
}

#[test]
fn apfs_reads_hfs_converted_volume() {
    check_mac("jhfs_converted", false);
}

#[test]
fn apfs_reports_encryption_as_unsupported() {
    let Some(p) = fixture("apfs-mac/encrypted.bin") else {
        return;
    };
    let fs = open_ro(&p);
    match fs.list("/") {
        Err(FsError::Unsupported(m)) => assert!(m.contains("encrypted"), "{m}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
    assert!(fs.info().features.iter().any(|f| f.contains("encrypted")));
}

#[test]
fn apfs_lists_snapshots() {
    let Some(p) = fixture("apfs-mac/snapshot.bin") else {
        return;
    };
    let fs = open_ro(&p);
    let root: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    assert!(!root.contains(&"file".to_string()));
    let snaps = fs.list("/.snapshots").unwrap();
    assert!(!snaps.is_empty());
    for s in &snaps {
        let i: usize = s.name.trim_start_matches("Snapshot ").parse().unwrap();
        let data = fs
            .read_file_all(&format!("/.snapshots/{}/file", s.name), 100)
            .unwrap();
        assert_eq!(data, format!("Snapshot {i}\n").into_bytes());
    }
}

#[test]
fn apfs_skips_corrupt_checkpoints() {
    let Some(p) = fixture("apfs-mac/corrupt.bin") else {
        return;
    };
    let fs = open_ro(&p);
    assert!(fs.list("/").is_ok());
    let w = fs.info().warnings.join("\n");
    assert!(w.contains("checkpoint 304"), "{w}");
}

#[test]
fn apfs_reads_a_large_extent_lazily() {
    let Some(p) = fixture("apfs-mac/large.bin") else {
        return;
    };
    let fs = open_ro(&p);
    let e = fs.lookup("/yomomma.bin").unwrap();
    assert_eq!(e.size, 512 << 20);
    let mut buf = vec![0u8; 512];
    assert_eq!(fs.read_file("/yomomma.bin", 0, &mut buf).unwrap(), 512);
    assert!(buf.iter().all(|&b| b == 0x67));
    assert_eq!(
        fs.read_file("/yomomma.bin", (512 << 20) - 100, &mut buf)
            .unwrap(),
        100
    );
}
