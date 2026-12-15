//! HFS+ with the journal on another device (journal info block flags =
//! `kJIJournalOnOtherDeviceMask`, `offset` and `size` inside the journal
//! device). The volume is made by `mkfs.hfsplus -J` and then split: the
//! journal moves to a file of its own and the info block points to it, as
//! xnu's `journal_open` on an external vnode sees it. Linux `fsck.hfsplus`
//! cannot follow an external journal, so the judge is the engine itself
//! reading back after every cut of the power and a refusal without the
//! journal device.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;
use rawfscore::fs_hfsplus::{external_journal, is_journal_device, open_with_journal};

use crate::hfsplus_util::{Image, pattern};

/// Where the journal starts on the journal device.
const JOURNAL_AT: u64 = 4096;

struct Split {
    vol: Image,
    dev: Image,
}

/// A journaled volume with /f, its journal moved to a device of its own.
fn split(name: &str) -> Option<Split> {
    let vol = Image::new(name, 16, &["-J", "-v", "Ext"])?;
    {
        let mut fs = vol.open(true);
        fs.write_from("/f", 5, &mut &b"hello"[..]).unwrap();
    }
    let mut d = vol.bytes();
    let be32 = |d: &[u8], o: usize| u32::from_be_bytes(d[o..o + 4].try_into().unwrap());
    let be64 = |d: &[u8], o: usize| u64::from_be_bytes(d[o..o + 8].try_into().unwrap());
    let bs = be32(&d, 1024 + 40) as usize;
    let jib = be32(&d, 1024 + 12) as usize * bs;
    let at = be64(&d, jib + 36) as usize;
    let size = be64(&d, jib + 44) as usize;
    let mut dev = vec![0u8; JOURNAL_AT as usize];
    dev.extend_from_slice(&d[at..at + size]);
    // Nothing of the journal may stay on the volume.
    d[at..at + size].fill(0);
    d[jib..jib + 4].copy_from_slice(&2u32.to_be_bytes()); // on another device
    d[jib + 36..jib + 44].copy_from_slice(&JOURNAL_AT.to_be_bytes());
    std::fs::write(vol.path(), d).unwrap();
    let dev_path = vol.path().with_extension("jdev");
    std::fs::write(&dev_path, dev).unwrap();
    Some(Split { vol, dev: Image(dev_path) })
}

fn src(p: &Path, rw: bool) -> Box<dyn DiskSource> {
    let p = p.to_str().unwrap();
    Box::new(if rw { FileSource::open_rw(p) } else { FileSource::open(p) }.expect("open source"))
}

fn open(s: &Split, rw: bool) -> Box<dyn Engine> {
    open_with_journal(src(s.vol.path(), rw), 0, Some((src(s.dev.path(), rw), 0)), rw).expect("open with journal device")
}

#[test]
fn hfsplus_external_journal_is_located_and_used() {
    let Some(s) = split("extj-use") else { return };
    // The volume names the journal; only the journal device matches.
    let v = src(s.vol.path(), false);
    let d = src(s.dev.path(), false);
    let ext = external_journal(&*v, 0).expect("the volume has an external journal");
    assert_eq!((ext.offset, ext.need_init), (JOURNAL_AT, false));
    assert!(is_journal_device(&*d, 0, &ext));
    assert!(!is_journal_device(&*v, 0, &ext), "the volume is not its own journal device");
    drop((v, d));
    let vol_zero_before = s.vol.bytes();
    {
        let mut fs = open(&s, true);
        assert!(fs.writable(), "not writable with its journal device");
        fs.make_dir("/d").unwrap();
        let big = pattern(300_000, 3);
        fs.write_from("/d/big", big.len() as u64, &mut &big[..]).unwrap();
        fs.write_from("/small", 3, &mut &b"abc"[..]).unwrap();
        fs.rename("/small", "/d/small").unwrap();
        fs.delete("/f", false).unwrap();
    }
    assert!(s.vol.bytes() != vol_zero_before);
    {
        let fs = open(&s, false);
        assert_eq!(fs.read_file_all("/d/big", 1 << 20).unwrap(), pattern(300_000, 3));
        assert_eq!(fs.read_file_all("/d/small", 9).unwrap(), b"abc");
        assert!(fs.read_file_all("/f", 9).is_err());
    }
    // The journal went to the journal device, not to the volume.
    let img = s.vol.bytes();
    let be64 = |d: &[u8], o: usize| u64::from_be_bytes(d[o..o + 8].try_into().unwrap());
    let bs = u32::from_be_bytes(img[1024 + 40..1024 + 44].try_into().unwrap()) as usize;
    let jib = u32::from_be_bytes(img[1024 + 12..1024 + 16].try_into().unwrap()) as usize * bs;
    assert_eq!(u32::from_be_bytes(img[jib..jib + 4].try_into().unwrap()) & 3, 2, "the info block still says external");
    assert_eq!(be64(&img, jib + 36), JOURNAL_AT);
    let dev = s.dev.bytes();
    let seq = u32::from_le_bytes(dev[JOURNAL_AT as usize + 44..JOURNAL_AT as usize + 48].try_into().unwrap());
    assert!(seq > 1, "the journal device header was not advanced");
}

#[test]
fn hfsplus_external_journal_without_its_device_stays_read_only() {
    let Some(s) = split("extj-nodev") else { return };
    let before = (s.vol.bytes(), s.dev.bytes());
    {
        let mut fs = s.vol.open(true);
        assert!(!fs.writable());
        assert_eq!(fs.read_file_all("/f", 99).unwrap(), b"hello");
        let e = fs.write_from("/x", 1, &mut &b"x"[..]).unwrap_err();
        assert!(matches!(&e, FsError::WriteRefused(m) if m.contains("external journal")), "{e:?}");
    }
    assert!(s.vol.bytes() == before.0 && s.dev.bytes() == before.1, "something changed");
}

/// Power cut after every write, on the volume and its journal device
/// together: the volume must read as the old or the new state, with the
/// device (journal replayed in memory, then on disk) and without it.
#[test]
fn hfsplus_external_journal_survives_cuts_everywhere() {
    let Some(s) = split("extj-cut") else { return };
    let data = pattern(150_000, 5);
    let copy_v: PathBuf = s.vol.path().with_extension("cutv");
    let copy_j: PathBuf = s.vol.path().with_extension("cutj");
    let (vol_copy, dev_copy) = (Image(copy_v.clone()), Image(copy_j.clone()));
    let mut replayed = 0;
    let check = |fs: &dyn Engine, when: &str| {
        // /f always there; /a absent or complete; /d/b likewise.
        assert_eq!(fs.read_file_all("/f", 9).unwrap(), b"hello", "{when}");
        for (p, want) in [("/a", &data[..]), ("/d/b", &b"bbb"[..])] {
            if let Ok(got) = fs.read_file_all(p, 1 << 20) {
                assert!(got == want, "{when}: {p} is torn");
            }
        }
    };
    crate::cut::until_done("hfs+ external journal", 100_000, |cut, when| {
        std::fs::copy(s.vol.path(), &copy_v).unwrap();
        std::fs::copy(s.dev.path(), &copy_j).unwrap();
        let left = Arc::new(AtomicUsize::new(cut));
        let done = {
            let v = crate::cut::shared_cut_source(&copy_v, &left);
            let j = crate::cut::shared_cut_source(&copy_j, &left);
            let mut fs = open_with_journal(Box::new(v), 0, Some((Box::new(j), 0)), true).expect("open");
            let mut ok = fs.write_from("/a", data.len() as u64, &mut &data[..]).is_ok();
            ok = ok && fs.make_dir("/d").is_ok();
            ok && fs.write_from("/d/b", 3, &mut &b"bbb"[..]).is_ok()
        };
        // Read-only with the journal device: the pending transaction shows.
        {
            let fs = open_with_journal(src(&copy_v, false), 0, Some((src(&copy_j, false), 0)), false).expect("reopen");
            if fs.info().needs_journal_recovery {
                replayed += 1;
            }
            check(&*fs, &format!("{when} (read-only)"));
        }
        // Writable: the journal is replayed on the volume.
        {
            let fs = open_with_journal(src(&copy_v, true), 0, Some((src(&copy_j, true), 0)), true).expect("replay");
            check(&*fs, &format!("{when} (replayed)"));
        }
        {
            let fs = open_with_journal(src(&copy_v, false), 0, Some((src(&copy_j, false), 0)), false).expect("after");
            assert!(!fs.info().needs_journal_recovery, "{when}: still something to replay");
            check(&*fs, &format!("{when} (after replay)"));
        }
        done
    });
    assert!(replayed > 0, "no cut left a transaction to replay on the journal device");
    drop((vol_copy, dev_copy));
}
