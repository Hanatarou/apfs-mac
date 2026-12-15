//! Refusals: every write refused on a volume the writer must not touch, and
//! the image stays byte for byte as it was.

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FsError;
use rawfscore::fs_engine::Engine;

use crate::ufs_util::*;

/// Every kind of write, each expected to fail.
fn try_all(fs: &mut dyn Engine) -> Vec<FsError> {
    let mut errs = Vec::new();
    let mut push = |r: rawfscore::fs_core::Result<()>| {
        if let Err(e) = r {
            errs.push(e)
        } else {
            panic!("a write was accepted")
        }
    };
    push(fs.write_from("/zz", 3, &mut &b"abc"[..]));
    push(fs.make_dir("/zd"));
    push(fs.symlink("/zl", "t"));
    push(fs.delete("/files", true));
    push(fs.rename("/files", "/x"));
    push(fs.set_permissions("/files", 0o700));
    push(fs.set_owner("/files", 1, 1));
    push(fs.set_protection("/files", true, true));
    push(fs.set_attribute("/files", "user.x", Some(b"1")));
    errs
}

fn refused_untouched(name: &str, writable_open: bool, dirty: bool) {
    let Some(img) = fixture(name) else { return };
    let before = img.bytes();
    {
        let src = FileSource::open_rw(img.s()).unwrap();
        let mut fs = rawfscore::fs_ufs::open(Box::new(src), 0, writable_open).unwrap();
        assert!(!fs.writable(), "{name}");
        // reading still works
        assert!(!fs.list("/").unwrap().is_empty());
        for e in try_all(fs.as_mut()) {
            match e {
                FsError::Dirty(_) => assert!(dirty, "{name}: {e}"),
                FsError::WriteRefused(_) => assert!(!dirty, "{name}: {e}"),
                e => panic!("{name}: unexpected {e}"),
            }
        }
    }
    assert!(img.bytes() == before, "{name}: the image changed");
}

/// SU+J volumes are written like plain soft-updates ones (the engine does
/// not write journal records; fsck_ffs sees the journal as stale and does
/// the full check), but the journal file itself is never touched, and a
/// volume that is not clean is refused whatever its journal holds.
#[test]
fn ufs_su_journal_rules() {
    let Some(img) = fixture("e2j") else { return };
    {
        let mut fs = open_rw(&img);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
        assert!(fs.info().features.iter().any(|f| f == "su-journal"));
        for r in [
            fs.delete("/.sujournal", false),
            fs.rename("/.sujournal", "/x"),
            fs.write_from("/.sujournal", 1, &mut &b"x"[..]),
            fs.set_permissions("/.sujournal", 0o644),
        ] {
            assert!(matches!(r, Err(FsError::WriteRefused(_))), "{r:?}");
        }
        fs.write_from("/a", 3, &mut &b"abc"[..]).unwrap();
    }
    assert_clean(img.path(), "e2j after a write");
    // A cut leaves fs_clean = 0: the next writable open says Dirty.
    let img = fixture("e2j").unwrap();
    {
        let mut fs = open_cut(img.path(), 8);
        let _ = fs.write_from("/a", 100_000, &mut &vec![7u8; 100_000][..]);
    }
    let src = FileSource::open_rw(img.s()).unwrap();
    let mut fs = rawfscore::fs_ufs::open(Box::new(src), 0, true).unwrap();
    assert!(!fs.writable());
    assert!(matches!(
        fs.write_from("/b", 1, &mut &b"x"[..]),
        Err(FsError::Dirty(_))
    ));
}

#[test]
fn ufs_refuses_gjournal() {
    refused_untouched("u2gj", true, false);
}

#[test]
fn ufs_refuses_unclean() {
    refused_untouched("dirty", true, true);
}

#[test]
fn ufs_refuses_read_only_open() {
    refused_untouched("u2su", false, false);
}

#[test]
fn ufs_refuses_read_only_source() {
    let Some(img) = fixture("u2su") else { return };
    let before = img.bytes();
    {
        let src = FileSource::open(img.s()).unwrap();
        let mut fs = rawfscore::fs_ufs::open(Box::new(src), 0, true).unwrap();
        assert!(!fs.writable());
        try_all(fs.as_mut());
    }
    assert!(img.bytes() == before);
}

/// Changes a superblock field (fixing its check-hash) in an image.
fn patch_sb(img: &Img, f: impl FnOnce(&mut [u8])) {
    let mut b = img.bytes();
    let sb = &mut b[65536..65536 + 8192];
    f(sb);
    let sbsize = u32::from_le_bytes(sb[104..108].try_into().unwrap()) as usize;
    let flags = u32::from_le_bytes(sb[1312..1316].try_into().unwrap());
    let ck = u32::from_le_bytes(sb[1308..1312].try_into().unwrap());
    if flags & 0x200 != 0 && ck & 1 != 0 {
        sb[1304..1308].fill(0);
        let mut c = !0u32;
        for &x in &sb[..sbsize] {
            c ^= u32::from(x);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
            }
        }
        sb[1304..1308].copy_from_slice(&c.to_le_bytes());
    }
    std::fs::write(img.path(), b).unwrap();
}

#[test]
fn ufs_refuses_unknown_flags_and_needsfsck() {
    for (bit, dirty) in [(0x0100_0000u32, false), (0x04, true), (0x800, false)] {
        let Some(img) = fixture("u2su") else { return };
        patch_sb(&img, |sb| {
            let f = u32::from_le_bytes(sb[1312..1316].try_into().unwrap()) | bit;
            sb[1312..1316].copy_from_slice(&f.to_le_bytes());
        });
        let before = img.bytes();
        {
            let mut fs = open_rw(&img);
            assert!(!fs.writable(), "flag {bit:#x}");
            for e in try_all(fs.as_mut()) {
                assert_eq!(matches!(e, FsError::Dirty(_)), dirty, "{bit:#x}: {e}");
            }
        }
        assert!(img.bytes() == before);
    }
}

/// A summary that disagrees with the bitmaps is found before anything is
/// written.
#[test]
fn ufs_refuses_wrong_counts() {
    let Some(img) = fixture("e2su") else { return };
    let mut b = img.bytes();
    let sb = &b[65536..];
    let csaddr = u64::from_le_bytes(sb[1096..1104].try_into().unwrap());
    let fsize = u32::from_le_bytes(sb[52..56].try_into().unwrap()) as u64;
    let at = (csaddr * fsize) as usize + 4; // cg 0 nbfree
    b[at] ^= 1;
    std::fs::write(img.path(), &b).unwrap();
    let before = img.bytes();
    let mut fs = open_rw(&img);
    let e = fs.write_from("/x", 5, &mut &b"12345"[..]).unwrap_err();
    assert!(matches!(e, FsError::Dirty(_)), "{e}");
    drop(fs);
    assert!(img.bytes() == before);
}

/// Filling the volume: the write that does not fit is refused up front and
/// changes nothing; the volume stays consistent.
#[test]
fn ufs_full_volume() {
    for name in ["e2tiny", "e1tiny"] {
        let Some(img) = fixture(name) else { continue };
        let piece = vec![0x5Au8; 300_000];
        let mut n = 0;
        {
            let mut fs = open_rw(&img);
            while fs
                .write_from(&format!("/p{n}"), piece.len() as u64, &mut &piece[..])
                .is_ok()
            {
                n += 1;
                assert!(n < 100);
            }
        }
        assert!(n >= 5, "{name}: only {n}");
        assert_clean(img.path(), name);
        let before = img.bytes();
        {
            let mut fs = open_rw(&img);
            let e = fs
                .write_from(
                    "/big",
                    3 << 20,
                    &mut std::io::Read::take(std::io::repeat(1), 3 << 20),
                )
                .unwrap_err();
            assert!(matches!(e, FsError::WriteRefused(_)), "{e}");
        }
        assert!(img.bytes() == before, "{name}");
        // room comes back after a delete
        let mut fs = open_rw(&img);
        fs.delete("/p0", false).unwrap();
        fs.write_from("/again", 100_000, &mut &piece[..100_000])
            .unwrap();
        drop(fs);
        assert_clean(img.path(), name);
        export(img.path(), &format!("full-{name}"));
    }
}

/// Names and places that are not allowed.
#[test]
fn ufs_refuses_bad_requests() {
    let Some(img) = fixture("e2su") else { return };
    let mut fs = open_rw(&img);
    fs.make_dir("/a").unwrap();
    fs.write_from("/a/f", 1, &mut &b"1"[..]).unwrap();
    let long = "n".repeat(256);
    assert!(
        fs.write_from(&format!("/{long}"), 1, &mut &b"1"[..])
            .is_err()
    );
    assert!(fs.make_dir("/a").is_err());
    assert!(fs.rename("/a", "/a/b").is_err());
    assert!(fs.delete("/a", false).is_err());
    assert!(fs.hard_link("/a", "/b").is_err());
    assert!(matches!(
        fs.delete("/nothing", false),
        Err(FsError::NotFound(_))
    ));
    assert!(fs.write_from("/a/f/x", 1, &mut &b"1"[..]).is_err());
    assert!(fs.set_attribute("/a/f", "trusted.x", Some(b"1")).is_err());
    assert!(matches!(
        fs.set_attribute("/a/f", "user.none", None),
        Err(FsError::NotFound(_))
    ));
    drop(fs);
    assert_clean(img.path(), "bad requests");
}
