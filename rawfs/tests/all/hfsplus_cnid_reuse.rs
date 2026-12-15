//! HFS+ volumes whose catalog node ids have wrapped (flag "ids reused"):
//! new ids must skip every id that still has a thread record.

use crate::hfsplus_util::{Image, fsck, pattern};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

fn set_header(img: &Image, flag: bool, next: u32) {
    let mut d = img.bytes();
    let a = u32::from_be_bytes(d[1028..1032].try_into().unwrap());
    let a = if flag { a | 1 << 12 } else { a };
    d[1028..1032].copy_from_slice(&a.to_be_bytes());
    d[1024 + 64..1024 + 68].copy_from_slice(&next.to_be_bytes());
    std::fs::write(img.path(), d).unwrap();
}

fn work(name: &str, flag: bool, next: u32) {
    let Some(img) = Image::new(name, 16, &["-J", "-v", "C"]) else { return };
    {
        let mut fs = img.open(true);
        for i in 0..30 {
            let d = pattern(100 + i, i as u32);
            fs.write_from(&format!("/old{i}"), d.len() as u64, &mut &d[..]).unwrap();
        }
        fs.make_dir("/dir").unwrap();
    }
    set_header(&img, flag, next);
    {
        let mut fs = img.open(true);
        assert!(fs.writable(), "{name}: {:?}", fs.info().warnings);
        for i in 0..40 {
            let d = pattern(300 + i, 77 + i as u32);
            fs.write_from(&format!("/dir/new{i}"), d.len() as u64, &mut &d[..]).unwrap();
        }
        fs.make_dir("/dir/sub").unwrap();
        fs.delete("/old3", false).unwrap();
        fs.delete("/old4", false).unwrap();
        let d = pattern(50, 5);
        fs.write_from("/again", 50, &mut &d[..]).unwrap();
        fs.rename("/old5", "/dir/moved").unwrap();
    }
    assert!(fsck(img.path(), name), "{name}: fsck");
    let fs = img.open(false);
    for i in 0..40 {
        assert_eq!(fs.read_file_all(&format!("/dir/new{i}"), 999).unwrap(), pattern(300 + i, 77 + i as u32));
    }
    assert_eq!(fs.read_file_all("/old7", 999).unwrap(), pattern(107, 7));
}

#[test]
fn hfsplus_ids_wrap_and_are_reused() {
    work("cnid_wrap", false, 0xffff_fffe);
}

#[test]
fn hfsplus_ids_skip_used_ones() {
    work("cnid_flag", true, 16);
}

/// Takes the attributes file out of a volume (as old Mac OS X volumes have
/// none): fork zeroed in both headers, its blocks freed in the bitmap.
fn strip_attributes(img: &Image) {
    let mut d = img.bytes();
    let be = |d: &[u8], o: usize| u32::from_be_bytes(d[o..o + 4].try_into().unwrap());
    let h = 1024;
    let bs = be(&d, h + 40) as usize;
    let alloc_start = be(&d, h + 112 + 16) as usize;
    let mut freed = 0u32;
    for k in 0..8 {
        let (s, c) = (be(&d, h + 352 + 16 + k * 8) as usize, be(&d, h + 352 + 20 + k * 8) as usize);
        for b in s..s + c {
            d[alloc_start * bs + b / 8] &= !(0x80u8 >> (b % 8));
            freed += 1;
        }
    }
    let free = be(&d, h + 48) + freed;
    let alt = d.len() - 1024;
    for base in [h, alt] {
        d[base + 48..base + 52].copy_from_slice(&free.to_be_bytes());
        d[base + 352..base + 432].fill(0);
    }
    std::fs::write(img.path(), d).unwrap();
}

#[test]
fn hfsplus_volume_without_attributes_file_is_written() {
    let Some(img) = Image::new("noattr", 16, &["-J", "-v", "N"]) else { return };
    {
        let mut fs = img.open(true);
        let d = pattern(500, 1);
        fs.write_from("/keep", d.len() as u64, &mut &d[..]).unwrap();
    }
    strip_attributes(&img);
    assert!(fsck(img.path(), "no attributes file, before"), "stripped image is not clean");
    {
        let mut fs = img.open(true);
        assert!(fs.writable(), "{:?}", fs.info().warnings);
        let d = pattern(900, 2);
        fs.write_from("/f", d.len() as u64, &mut &d[..]).unwrap();
        fs.set_attribute("/f", "user.k", Some(b"value")).unwrap();
        for i in 0..60 {
            fs.set_attribute("/keep", &format!("user.a{i}"), Some(&pattern(300, i))).unwrap();
        }
        fs.set_attribute("/f", "user.big", Some(&pattern(20000, 9))).unwrap();
    }
    assert!(fsck(img.path(), "no attributes file, after"), "fsck");
    let fs = img.open(false);
    let at = fs.attributes("/f").unwrap();
    assert_eq!(at.iter().find(|x| x.0 == "user.k").unwrap().1, b"value");
    assert_eq!(at.iter().find(|x| x.0 == "user.big").unwrap().1, pattern(20000, 9));
    assert_eq!(fs.read_file_all("/keep", 999).unwrap(), pattern(500, 1));
}
