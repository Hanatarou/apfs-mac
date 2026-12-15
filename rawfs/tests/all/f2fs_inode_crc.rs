//! F2FS with inode checksums: an inode whose checksum does not match is
//! refused when read (as the kernel does), instead of being shown as data.

use rawfscore::fs_core::FsError;

use crate::f2fs_util::{Image, have_tools};

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[test]
fn f2fs_inode_checksum_mismatch_is_corruption() {
    if !have_tools() {
        eprintln!("skipping: f2fs-tools missing");
        return;
    }
    let Some(img) = Image::new(
        "icrc",
        64,
        &[
            "-O",
            "extra_attr,inode_checksum,flexible_inline_xattr,sb_checksum",
        ],
    ) else {
        return;
    };
    {
        let mut fs = img.open_rw();
        fs.write_from("/f", 5, &mut &b"hello"[..]).unwrap();
        fs.write_from("/g", 5, &mut &b"world"[..]).unwrap();
    }
    img.assert_clean("setup");
    let (ino_f, ino_g) = {
        let fs = img.open_ro();
        (
            fs.lookup("/f").unwrap().inode,
            fs.lookup("/g").unwrap().inode,
        )
    };
    assert_ne!(ino_f, ino_g);
    // The newest block of inode /f: footer nid == ino, highest cp_ver.
    let mut data = std::fs::read(img.path()).unwrap();
    let bs = 4096;
    let footer = bs - 24;
    let mut best: Option<(u64, usize)> = None;
    for blk in 0..data.len() / bs {
        let b = &data[blk * bs..(blk + 1) * bs];
        if le32(b, footer) == ino_f && le32(b, footer + 4) == ino_f && b[3] & 0x20 != 0 {
            let ver = le64(b, footer + 12);
            if best.is_none_or(|(v, _)| ver >= v) {
                best = Some((ver, blk));
            }
        }
    }
    let (_, blk) = best.expect("the inode block of /f");
    data[blk * bs + 5] ^= 0x40; // a byte of i_uid
    std::fs::write(img.path(), &data).unwrap();
    let fs = img.open_ro();
    match fs.read_file_all("/f", 100) {
        Err(FsError::Corrupt(m)) => assert!(m.contains("checksum"), "{m}"),
        other => panic!("a bad inode checksum must be refused, got {other:?}"),
    }
    assert_eq!(fs.read_file_all("/g", 100).unwrap(), b"world");
}
