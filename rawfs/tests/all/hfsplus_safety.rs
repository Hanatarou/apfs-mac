//! Refusals: each one leaves the image byte for byte as it was.

use rawfscore::disk::FileSource;
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfsplus::HfsPlus;

use crate::hfsplus_util::{Image, fsck, open_cut, pattern};

/// Every kind of write, each expected to fail the way `ok` says.
fn all_writes_fail(fs: &mut dyn Engine, ok: &dyn Fn(&FsError) -> bool, what: &str) {
    let tries: Vec<(&str, rawfscore::fs_core::Result<()>)> = vec![
        ("write", fs.write_from("/new", 3, &mut &b"abc"[..])),
        ("overwrite", fs.write_from("/f", 3, &mut &b"abc"[..])),
        ("mkdir", fs.make_dir("/nd")),
        ("delete", fs.delete("/f", false)),
        ("delete dir", fs.delete("/d", true)),
        ("rename", fs.rename("/f", "/g")),
        ("hard link", fs.hard_link("/f", "/h")),
        ("symlink", fs.symlink("/s", "f")),
        ("chmod", fs.set_permissions("/f", 0o600)),
        ("chown", fs.set_owner("/f", 1, 1)),
        ("chattr", fs.set_protection("/f", true, false)),
        ("xattr", fs.set_attribute("/f", "user.x", Some(b"1"))),
    ];
    for (op, r) in tries {
        match r {
            Err(e) => assert!(ok(&e), "{what}: {op}: unexpected error {e:?}"),
            Ok(()) => panic!("{what}: {op} was not refused"),
        }
    }
}

fn refused(e: &FsError) -> bool {
    matches!(e, FsError::WriteRefused(_))
}

fn dirty(e: &FsError) -> bool {
    matches!(e, FsError::Dirty(_))
}

/// A journaled volume with /f and /d/x, through this engine.
fn sample(name: &str, args: &[&str]) -> Option<Image> {
    let img = Image::new(name, 16, args)?;
    let mut fs = img.open(true);
    fs.write_from("/f", 5, &mut &b"hello"[..]).unwrap();
    fs.make_dir("/d").unwrap();
    fs.write_from("/d/x", 1, &mut &b"x"[..]).unwrap();
    drop(fs);
    Some(img)
}

fn patch_attributes(img: &Image, set: u32, clear: u32) {
    let mut d = img.bytes();
    let at = 1024 + 4;
    let a = u32::from_be_bytes(d[at..at + 4].try_into().unwrap());
    d[at..at + 4].copy_from_slice(&((a | set) & !clear).to_be_bytes());
    std::fs::write(img.path(), d).unwrap();
}

fn check_refusal(img: &Image, what: &str, ok: &dyn Fn(&FsError) -> bool) {
    let before = img.bytes();
    {
        let mut fs = img.open(true);
        assert!(
            !fs.writable() || ok(&FsError::Dirty(String::new())),
            "{what}: writable"
        );
        assert_eq!(fs.read_file_all("/f", 99).unwrap(), b"hello", "{what}");
        all_writes_fail(&mut fs, ok, what);
    }
    assert!(img.bytes() == before, "{what}: the image changed");
}

#[test]
fn hfsplus_refuses_volume_without_journal() {
    let Some(img) = Image::new("nojournal", 16, &["-v", "NoJ"]) else {
        return;
    };
    let before = img.bytes();
    let mut fs = img.open(true);
    assert!(!fs.writable());
    let e = fs.write_from("/x", 1, &mut &b"x"[..]).unwrap_err();
    assert!(
        matches!(&e, FsError::WriteRefused(m) if m.contains("journal")),
        "{e:?}"
    );
    all_writes_fail(&mut fs, &refused, "no journal");
    drop(fs);
    assert!(img.bytes() == before, "the image changed");
}

#[test]
fn hfsplus_open_alone_changes_nothing() {
    let Some(img) = Image::new("openonly", 16, &["-J", "-v", "Open"]) else {
        return;
    };
    let before = img.bytes();
    {
        let fs = img.open(true);
        assert!(fs.writable());
        fs.list("/").unwrap();
    }
    assert!(
        img.bytes() == before,
        "opening for writing changed the image"
    );
}

#[test]
fn hfsplus_refuses_dirty_volumes() {
    // Not cleanly unmounted (bit 8 clear).
    if let Some(img) = sample("dirty1", &["-J", "-v", "D"]) {
        patch_attributes(&img, 0, 1 << 8);
        check_refusal(&img, "unmounted bit clear", &dirty);
    }
    // Marked inconsistent (bit 14).
    if let Some(img) = sample("dirty2", &["-J", "-v", "D"]) {
        patch_attributes(&img, 1 << 14, 0);
        check_refusal(&img, "inconsistent", &dirty);
    }
    // A failed journal replay: last mounted version "FSK!".
    if let Some(img) = sample("dirty3", &["-J", "-v", "D"]) {
        let mut d = img.bytes();
        d[1024 + 8..1024 + 12].copy_from_slice(b"FSK!");
        std::fs::write(img.path(), d).unwrap();
        check_refusal(&img, "FSK!", &dirty);
    }
}

#[test]
fn hfsplus_refuses_unknown_and_unsupported_features() {
    for (bit, what) in [
        (1u32 << 15, "software lock"),
        (1 << 7, "hardware lock"),
        (1 << 3, "an unknown bit"),
        (1 << 20, "an unknown high bit"),
    ] {
        if let Some(img) = sample("feat", &["-J", "-v", "F"]) {
            patch_attributes(&img, bit, 0);
            check_refusal(&img, what, &refused);
        }
    }
}

#[test]
fn hfsplus_refuses_read_only_source() {
    let Some(img) = sample("rosrc", &["-J", "-v", "R"]) else {
        return;
    };
    let before = img.bytes();
    {
        let src = FileSource::open(img.path().to_str().unwrap()).unwrap();
        let mut fs = HfsPlus::open(Box::new(src), 0, true).unwrap();
        assert!(!fs.writable());
        all_writes_fail(&mut fs, &refused, "read-only source");
    }
    assert!(img.bytes() == before);
}

#[test]
fn hfsplus_refuses_when_full() {
    let Some(img) = sample("full", &["-J", "-v", "Full"]) else {
        return;
    };
    let mut fs = img.open(true);
    let mut i = 0;
    loop {
        let data = pattern(1 << 20, i);
        match fs.write_from(&format!("/fill{i}"), data.len() as u64, &mut &data[..]) {
            Ok(()) => i += 1,
            Err(FsError::WriteRefused(m)) => {
                assert!(m.contains("full"), "{m}");
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
        assert!(i < 100, "never full");
    }
    drop(fs);
    fsck(img.path(), "full volume");
    // A refused write on a full volume changes nothing.
    let before = img.bytes();
    {
        let mut fs = img.open(true);
        let big = pattern(4 << 20, 99);
        assert!(
            fs.write_from("/more", big.len() as u64, &mut &big[..])
                .is_err()
        );
        assert!(
            fs.write_from("/f", big.len() as u64, &mut &big[..])
                .is_err()
        );
        assert_eq!(fs.read_file_all("/f", 99).unwrap(), b"hello");
    }
    assert!(img.bytes() == before, "a refused write changed the image");
    // Space comes back after a delete.
    {
        let mut fs = img.open(true);
        fs.delete("/fill0", false).unwrap();
        fs.write_from("/after", 1000, &mut &pattern(1000, 5)[..])
            .unwrap();
    }
    fsck(img.path(), "after freeing space");
}

#[test]
fn hfsplus_pending_journal_read_only_changes_nothing() {
    let Some(img) = sample("pending", &["-J", "-v", "P"]) else {
        return;
    };
    // Cut a write right after its commit point: the journal holds it.
    let new = pattern(50_000, 3);
    let mut found = false;
    for cut in 0..200 {
        let copy = Image(img.path().with_extension(format!("p{cut}")));
        std::fs::copy(img.path(), copy.path()).unwrap();
        let done = {
            let mut fs = open_cut(copy.path(), cut);
            fs.write_from("/f", new.len() as u64, &mut &new[..]).is_ok()
        };
        if done {
            break;
        }
        if !crate::hfsplus_util::journal_pending(copy.path()) {
            continue;
        }
        found = true;
        let before = copy.bytes();
        let fs = copy.open(false);
        assert_eq!(fs.read_file_all("/f", 1 << 20).unwrap(), new, "cut {cut}");
        assert!(fs.info().needs_journal_recovery, "cut {cut}");
        drop(fs);
        // Writable on a read-only source: still nothing written.
        let src = FileSource::open(copy.path().to_str().unwrap()).unwrap();
        let fs = HfsPlus::open(Box::new(src), 0, true).unwrap();
        assert_eq!(fs.read_file_all("/f", 1 << 20).unwrap(), new);
        drop(fs);
        assert!(copy.bytes() == before, "cut {cut}: a read-only open wrote");
    }
    assert!(found, "no cut left a journal to replay");
}

/// A volume whose journal lives on another device: opens read-only, every
/// write is refused with the reason, and the image stays as it was.
#[test]
fn hfsplus_refuses_external_journal() {
    let Some(img) = sample("extjournal", &["-J", "-v", "Ext"]) else {
        return;
    };
    // Journal info block: flags (big-endian) = on another device.
    let mut d = img.bytes();
    let bs = u32::from_be_bytes(d[1024 + 40..1024 + 44].try_into().unwrap()) as usize;
    let jib = u32::from_be_bytes(d[1024 + 12..1024 + 16].try_into().unwrap()) as usize * bs;
    d[jib..jib + 4].copy_from_slice(&2u32.to_be_bytes());
    std::fs::write(img.path(), d).unwrap();
    let before = img.bytes();
    let mut fs = img.open(true);
    assert!(!fs.writable());
    let e = fs.write_from("/x", 1, &mut &b"x"[..]).unwrap_err();
    assert!(
        matches!(&e, FsError::WriteRefused(m) if m.contains("external journal")),
        "{e:?}"
    );
    assert_eq!(fs.read_file_all("/f", 99).unwrap(), b"hello");
    all_writes_fail(&mut fs, &refused, "external journal");
    drop(fs);
    assert!(img.bytes() == before, "the image changed");
}
