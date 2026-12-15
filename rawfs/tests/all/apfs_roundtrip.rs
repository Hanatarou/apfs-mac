//! APFS writes on fresh mkapfs containers: every operation, read back
//! through a fresh open and judged by apfsck after each step.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{Scratch, fsck, open_ro, open_rw};

/// Deterministic test data with runs of zeros (holes) in it.
pub fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let mut v = Vec::with_capacity(len);
    for i in 0..len {
        if (i / 4096) % 5 == 3 {
            v.push(0);
            continue;
        }
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        v.push((x >> 33) as u8);
    }
    v
}

fn write(fs: &mut dyn Engine, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
        .unwrap_or_else(|e| panic!("write {path}: {e}"));
}

fn check_file(fs: &dyn Engine, path: &str, data: &[u8]) {
    let got = fs
        .read_file_all(path, 1 << 30)
        .unwrap_or_else(|e| panic!("read {path}: {e}"));
    assert!(
        got == data,
        "{path}: content differs ({} vs {} bytes)",
        got.len(),
        data.len()
    );
}

fn roundtrip(variant: &str, opts: &[&str]) {
    let Some(img) = Scratch::new(&format!("rt-{variant}"), 64, opts) else {
        return;
    };
    let p = img.path();
    fsck(p, "fresh");
    let small = b"hello apfs\n".to_vec();
    let big = pattern(3 << 20, 7);
    let mid = pattern(70_000, 3);
    #[allow(clippy::type_complexity)]
    let steps: Vec<(&str, Box<dyn Fn(&mut dyn Engine)>)> = vec![
        ("mkdir", Box::new(|fs| fs.make_dir("/docs").unwrap())),
        (
            "small file",
            Box::new(move |fs| write(fs, "/docs/a.txt", b"hello apfs\n")),
        ),
        ("empty file", Box::new(|fs| write(fs, "/empty", b""))),
        ("big file", {
            let big = big.clone();
            Box::new(move |fs| write(fs, "/big.bin", &big))
        }),
        ("replace", {
            let mid = mid.clone();
            Box::new(move |fs| write(fs, "/big.bin", &mid))
        }),
        ("nested", Box::new(|fs| fs.make_dir("/docs/sub").unwrap())),
        (
            "unicode",
            Box::new(|fs| write(fs, "/docs/Ação ünïcödé.txt", b"x")),
        ),
        (
            "symlink",
            Box::new(|fs| fs.symlink("/docs/link", "a.txt").unwrap()),
        ),
        (
            "hard link",
            Box::new(|fs| fs.hard_link("/docs/a.txt", "/docs/sub/a2").unwrap()),
        ),
        (
            "third link",
            Box::new(|fs| fs.hard_link("/docs/sub/a2", "/a3").unwrap()),
        ),
        (
            "chmod",
            Box::new(|fs| fs.set_permissions("/docs/a.txt", 0o600).unwrap()),
        ),
        (
            "chown",
            Box::new(|fs| fs.set_owner("/big.bin", 501, 20).unwrap()),
        ),
        (
            "xattr",
            Box::new(|fs| {
                fs.set_attribute("/docs/a.txt", "user.test", Some(b"value"))
                    .unwrap()
            }),
        ),
        ("big xattr", {
            let v = pattern(20_000, 9);
            Box::new(move |fs| {
                fs.set_attribute("/big.bin", "com.example.big", Some(&v))
                    .unwrap()
            })
        }),
        (
            "rename",
            Box::new(|fs| fs.rename("/docs/sub", "/moved").unwrap()),
        ),
        (
            "rename link",
            Box::new(|fs| fs.rename("/docs/a.txt", "/a1").unwrap()),
        ),
        (
            "replace by rename",
            Box::new(|fs| fs.rename_over("/docs/Ação ünïcödé.txt", "/empty").unwrap()),
        ),
        (
            "protect",
            Box::new(|fs| fs.set_protection("/a1", true, false).unwrap()),
        ),
        (
            "unprotect",
            Box::new(|fs| fs.set_protection("/a1", false, false).unwrap()),
        ),
        (
            "drop xattr",
            Box::new(|fs| {
                fs.set_attribute("/big.bin", "com.example.big", None)
                    .unwrap()
            }),
        ),
        ("unlink", Box::new(|fs| fs.delete("/a3", false).unwrap())),
        (
            "delete tree",
            Box::new(|fs| fs.delete("/docs", true).unwrap()),
        ),
    ];
    for (what, step) in &steps {
        {
            let mut fs = open_rw(p);
            assert!(
                fs.writable(),
                "{variant}: not writable: {:?}",
                fs.info().warnings
            );
            step(&mut fs);
        }
        fsck(p, &format!("{variant}: after {what}"));
    }
    let fs = open_ro(p);
    check_file(&fs, "/big.bin", &mid);
    check_file(&fs, "/a1", &small);
    check_file(&fs, "/moved/a2", &small);
    check_file(&fs, "/empty", b"x");
    assert!(fs.lookup("/docs").is_err());
    assert!(fs.lookup("/a3").is_err());
    assert_eq!(fs.ownership("/a1").unwrap().0 & 0o7777, 0o600);
    assert_eq!(fs.ownership("/big.bin").unwrap().1, 501);
    assert_eq!(fs.attributes("/big.bin").unwrap().len(), 0);
    crate::apfs_macos_misc::keep_for_macos_judge(p, &format!("mkapfs-{variant}-written"));
}

#[test]
fn apfs_roundtrip_case_insensitive() {
    roundtrip("ci", &[]);
}

#[test]
fn apfs_roundtrip_case_sensitive() {
    roundtrip("cs", &["-s"]);
}

#[test]
fn apfs_roundtrip_unhashed() {
    roundtrip("csz", &["-s", "-z"]);
}

/// Writes on containers made by macOS: what apfsck cannot judge (resource
/// compressed files, and on the beta images a resource fork flag it
/// disagrees with) is deleted first by the engine, then every change must
/// leave a container apfsck accepts.
fn macos(name: &str) {
    let Some(src) = crate::apfs_common::fixture(&format!("apfs-mac/{name}.bin")) else {
        return;
    };
    if crate::apfs_common::checkers().is_empty() {
        return;
    }
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("mac-{name}-{}.img", std::process::id()));
    std::fs::copy(&src, &p).unwrap();
    let beta = name.contains("beta");
    if beta {
        // The pre-release format (no sibling maps) is never written.
        let before = crate::apfs_common::sha256(&std::fs::read(&p).unwrap());
        {
            let mut fs = open_rw(&p);
            assert!(!fs.writable(), "{name}");
            let warn = fs.info().warnings.join(" ");
            assert!(warn.contains("pre-release"), "{name}: {warn}");
            assert!(matches!(
                fs.make_dir("/x"),
                Err(rawfscore::fs_core::FsError::WriteRefused(_))
            ));
        }
        assert_eq!(
            crate::apfs_common::sha256(&std::fs::read(&p).unwrap()),
            before
        );
        let _ = std::fs::remove_file(&p);
        return;
    }
    let text = "\u{f8ff} File System\n".as_bytes();
    {
        let mut fs = open_rw(&p);
        assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
        let algos: &[&str] = if beta {
            &["zlib"]
        } else {
            &["zlib", "lzvn", "lzfse"]
        };
        for a in algos {
            fs.delete(&format!("/dir/compressed-{a}-fork"), false)
                .unwrap();
        }
        if beta {
            fs.delete("/dir/resourcefork", false).unwrap();
        }
    }
    fsck(
        &p,
        &format!("{name}: after deleting what apfsck cannot judge"),
    );
    let data = pattern(200_000, 11);
    {
        let mut fs = open_rw(&p);
        write(&mut fs, "/dir/compressed-zlib-xattr", &data);
        write(&mut fs, "/new file", b"new");
        fs.hard_link("/hardlink", "/third link").unwrap();
        fs.delete("/dir/file", false).unwrap();
        fs.rename("/nfd_te\u{301}stfile\u{300}", "/dir/renamed")
            .unwrap();
        fs.set_attribute("/dir/xattr-large", "xattr-large", None)
            .unwrap();
        fs.set_attribute("/empty", "com.example", Some(b"v"))
            .unwrap();
        fs.make_dir("/dir/new").unwrap();
        fs.rename("/dir/xattr-dir", "/dir/new/moved").unwrap();
    }
    fsck(&p, &format!("{name}: after changes"));
    {
        let fs = open_ro(&p);
        check_file(&fs, "/dir/compressed-zlib-xattr", &data);
        check_file(&fs, "/third link", text);
        check_file(&fs, "/hardlink", text);
        assert!(fs.lookup("/dir/file").is_err());
        assert!(fs.lookup("/dir/renamed").is_ok());
        assert!(fs.lookup("/dir/new/moved").is_ok());
        assert_eq!(
            fs.attributes("/empty").unwrap(),
            vec![("com.example".to_string(), b"v".to_vec())]
        );
    }
    {
        let mut fs = open_rw(&p);
        fs.delete("/dir", true).unwrap();
        fs.delete("/third link", false).unwrap();
        fs.delete("/hardlink", false).unwrap();
    }
    fsck(&p, &format!("{name}: after deleting everything"));
    let _ = std::fs::remove_file(&p);
}

#[test]
fn apfs_writes_on_macos_containers() {
    for name in [
        "case_insensitive",
        "case_sensitive",
        "case_insensitive_beta",
        "case_sensitive_beta",
    ] {
        macos(name);
    }
}
