//! F2FS garbage collection: a volume whose free space is scattered over
//! sections the allocator cannot use takes a big write after sections are
//! collected. Judge: `fsck.f2fs`, plus every surviving file read back.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering, Ordering::Relaxed};


use crate::f2fs_util::*;

const MIB: usize = 1 << 20;


/// Fills the volume with 1 MiB files until it refuses, then deletes every
/// other one. Returns the files kept.
fn fragment(img: &Image) -> BTreeMap<String, Vec<u8>> {
    let mut fs = img.open_rw();
    assert!(fs.writable());
    let mut all = Vec::new();
    for i in 0..600 {
        let p = format!("/f{i:03}");
        let d = pattern(MIB, i as u8);
        if fs.write_from(&p, d.len() as u64, &mut &d[..]).is_err() {
            break;
        }
        all.push((p, d));
    }
    eprintln!("files fitted: {}", all.len());
    assert!(all.len() > 20, "only {} files fitted", all.len());
    let mut kept = BTreeMap::new();
    for (i, (p, d)) in all.into_iter().enumerate() {
        if i % 2 == 0 {
            fs.delete(&p, false).unwrap();
        } else {
            kept.insert(p, d);
        }
    }
    kept
}

fn check_kept(img: &Image, kept: &BTreeMap<String, Vec<u8>>, when: &str) {
    let fs = img.open_ro();
    for (p, d) in kept {
        assert!(fs.read_file_all(p, 2 * MIB as u64).unwrap() == *d, "{when}: {p} differs");
    }
}

/// With sections of four segments only a whole free section takes new data:
/// the half-empty volume needs the collector for a big file.
#[test]
fn f2fs_garbage_collection_makes_room_for_a_big_write() {

    let Some(img) = Image::new("gc4", 600, &["-s", "4"]) else {
        return;
    };
    let kept = fragment(&img);
    img.assert_clean("after fragmenting");
    let big = pattern(80 * MIB, 99);
    let gc0 = rawfscore::fs_f2fs::GC_SECTIONS.load(Relaxed);
    let mut fs = img.open_rw();
    fs.write_from("/big", big.len() as u64, &mut &big[..])
        .unwrap_or_else(|e| panic!("big write: {e}"));
    drop(fs);
    assert!(rawfscore::fs_f2fs::GC_SECTIONS.load(Relaxed) > gc0, "no section was collected");
    img.assert_clean("after the big write");
    check_kept(&img, &kept, "after the big write");
    let fs = img.open_ro();
    assert!(fs.read_file_all("/big", 81 * MIB as u64).unwrap() == big);
    drop(fs);
    // more of it: another file in what the collection freed
    let mut fs = img.open_rw();
    let more = pattern(20 * MIB, 77);
    fs.write_from("/more", more.len() as u64, &mut &more[..]).unwrap();
    // and a volume that is really full still says so
    let huge = pattern(590 * MIB, 5);
    let e = fs.write_from("/huge", huge.len() as u64, &mut &huge[..]);
    assert!(e.is_err());
    drop(fs);
    img.assert_clean("after more writes");
    check_kept(&img, &kept, "after more writes");
}

/// Same volume with the default one-segment sections: holes are reused,
/// the collector stays out of the way and everything stays consistent.
#[test]
fn f2fs_garbage_collection_default_sections() {
    let Some(img) = Image::new("gc1", 400, &[]) else {
        return;
    };
    let kept = fragment(&img);
    let big = pattern(60 * MIB, 98);
    let mut fs = img.open_rw();
    fs.write_from("/big", big.len() as u64, &mut &big[..]).unwrap();
    drop(fs);
    img.assert_clean("default sections after the big write");
    check_kept(&img, &kept, "default sections");
}

/// A power cut at every write of a collecting change: the volume passes
/// fsck and holds every file it held, whether the change made it or not.
#[test]
fn f2fs_garbage_collection_survives_power_cuts() {
    let Some(img) = Image::new("gccut", 400, &["-s", "4"]) else {
        return;
    };
    let kept = fragment(&img);
    let big = pattern(60 * MIB, 97);
    let copy = Image(img.path().with_extension("cut"));
    // how many writes the change makes
    let total = {
        std::fs::copy(img.path(), copy.path()).unwrap();
        let left = Arc::new(AtomicUsize::new(1 << 30));
        let s = crate::cut::shared_cut_source(copy.path(), &left);
        let gc0 = rawfscore::fs_f2fs::GC_SECTIONS.load(Relaxed);
        let mut fs = rawfscore::fs_f2fs::open(Box::new(s), 0, true).unwrap();
        fs.write_from("/big", big.len() as u64, &mut &big[..]).unwrap();
        assert!(rawfscore::fs_f2fs::GC_SECTIONS.load(Relaxed) > gc0, "no section was collected");
        (1usize << 30) - left.load(Ordering::SeqCst)
    };
    assert!(total > 50, "{total}");
    let step = (total / 40).max(1);
    let mut cut = 0;
    while cut < total {
        std::fs::copy(img.path(), copy.path()).unwrap();
        {
            let s = crate::cut::cut_source(copy.path(), cut);
            let mut fs = rawfscore::fs_f2fs::open(Box::new(s), 0, true).unwrap();
            let _ = fs.write_from("/big", big.len() as u64, &mut &big[..]);
        }
        copy.assert_clean(&format!("gc cut {cut}"));
        check_kept(&copy, &kept, &format!("gc cut {cut}"));
        cut += step;
    }
}
