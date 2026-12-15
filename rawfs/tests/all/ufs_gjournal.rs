//! UFS on a gjournal provider (data and a 128 MiB journal in one provider,
//! made by FreeBSD 15.1: `gjournal label`, `newfs -J`). With the journal
//! empty (the metadata sector at the end of the provider carries CLEAN) the
//! volume is written like a plain UFS2 one: the journal area is never
//! touched and the metadata sector stays as it is. A journal that holds
//! records (`gjl`, copied while mounted) is refused.

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FsError;

use crate::ufs_util::*;

fn tail(img: &Img) -> Vec<u8> {
    let b = img.bytes();
    b[b.len() - 512..].to_vec()
}

#[test]
fn a_gjournal_volume_with_an_empty_journal_is_read_and_written() {
    let Some(img) = fixture("gjc") else { return };
    let meta = tail(&img);
    {
        let mut fs = open_rw(&img);
        assert!(fs.writable());
        for i in 0..12u64 {
            let d = fs.read_file_all(&format!("/d1/f{i}"), 1 << 24).unwrap();
            assert_eq!(d.len() as u64, (i * 37 + 3) * 1024, "size of f{i}");
        }
        assert_eq!(fs.read_file_all("/d2/hello.txt", 100).unwrap(), b"hello\n");
        let data: Vec<u8> = (0..300_000u32).map(|x| (x * 7 + 1) as u8).collect();
        fs.write_from("/d1/new.bin", data.len() as u64, &mut &data[..]).unwrap();
        fs.make_dir("/d3").unwrap();
        fs.delete("/d1/f5", false).unwrap();
        fs.rename("/d2/hello.txt", "/d3/moved.txt").unwrap();
    }
    assert_eq!(tail(&img), meta, "the gjournal metadata sector changed");
    assert_clean(img.path(), "after writing a gjournal volume");
    export(img.path(), "gjc-written");
    let fs = open_ro(&img);
    assert_eq!(fs.read_file_all("/d1/new.bin", 1 << 24).unwrap().len(), 300_000);
    assert!(fs.read_file_all("/d1/f5", 10).is_err());
    assert_eq!(fs.read_file_all("/d3/moved.txt", 100).unwrap(), b"hello\n");
}

#[test]
fn a_gjournal_volume_whose_journal_has_records_is_refused_untouched() {
    let Some(img) = fixture("gjl") else { return };
    let before = img.bytes();
    {
        let src = FileSource::open_rw(img.s()).unwrap();
        let mut fs = rawfscore::fs_ufs::open(Box::new(src), 0, true).unwrap();
        assert!(!fs.writable());
        assert!(!fs.list("/").unwrap().is_empty());
        let e = fs.make_dir("/nope").unwrap_err();
        assert!(matches!(e, FsError::Dirty(_)), "{e}");
    }
    assert!(img.bytes() == before, "the image changed");
}

/// The metadata sector is what lets the writer in: without the CLEAN flag,
/// or with the metadata gone or describing another provider, nothing is
/// written (negative controls for `gjournal_clean`).
#[test]
fn the_gjournal_metadata_decides() {
    for (what, patch) in [
        ("not clean", (53usize, 0u8)),
        ("bad magic", (3, b'X')),
        ("provider size", (77 + 3, 0x77)),
        ("type", (24, 1)),
    ] {
        let Some(img) = fixture("gjc") else { return };
        {
            use std::io::{Seek, SeekFrom, Write};
            let len = std::fs::metadata(img.path()).unwrap().len();
            let mut f = std::fs::OpenOptions::new().write(true).open(img.path()).unwrap();
            f.seek(SeekFrom::Start(len - 512 + patch.0 as u64)).unwrap();
            f.write_all(&[patch.1]).unwrap();
        }
        let before = img.bytes();
        let src = FileSource::open_rw(img.s()).unwrap();
        let mut fs = rawfscore::fs_ufs::open(Box::new(src), 0, true).unwrap();
        assert!(!fs.writable(), "{what}: written");
        assert!(fs.make_dir("/nope").is_err(), "{what}");
        drop(fs);
        assert!(img.bytes() == before, "{what}: the image changed");
    }
}
