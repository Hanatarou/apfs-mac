//! Filesystem detection by signature — positional reads only.

use super::{DiskSource, le16, le32};

fn read_all(src: &dyn DiskSource, offset: u64, buf: &mut [u8]) -> Option<()> {
    match src.read_at(offset, buf) {
        Ok(n) if n == buf.len() => Some(()),
        _ => None,
    }
}

/// Probes the main filesystems at the absolute `offset`.
/// Returns "ext4"/"ext3"/"ext2", "btrfs", "xfs", "apfs", "f2fs", "hfsplus", "hfs",
/// "ufs", "zfs", "romfs", "reiserfs", "reiser4", "ntfs", "swap", "mdraid" or "lvm2" — or None.
pub fn probe_fs_at(src: &dyn DiskSource, offset: u64) -> Option<String> {
    probe_fs_in(src, offset, None)
}

/// Like `probe_fs_at` for a volume of `size` bytes (`None`: the rest of the
/// source). The size places the md superblocks that sit at the end of a
/// device ("mdraid": a member of a Linux software RAID array).
pub fn probe_fs_in(src: &dyn DiskSource, offset: u64, size: Option<u64>) -> Option<String> {
    // A member of an md array (0.90 and 1.0 members start with the array's
    // own data, so this comes first).
    if crate::vdev_md::is_member(src, offset, size) {
        return Some("mdraid".to_string());
    }
    // LUKS: "LUKS\xba\xbe" at the start of the container.
    let mut lm = [0u8; 6];
    if read_all(src, offset, &mut lm).is_some() && &lm == b"LUKS\xba\xbe" {
        return Some("luks".to_string());
    }
    // LVM2 physical volume: "LABELONE" with a valid CRC in the first 4 sectors.
    if crate::vdev_lvm::is_pv(src, offset) {
        return Some("lvm2".to_string());
    }
    // ext2/3/4: superblock at offset+1024; magic 0xEF53 at byte 56 of the superblock.
    let mut sb = [0u8; 128];
    if read_all(src, offset + 1024, &mut sb).is_some() && le16(&sb, 56) == 0xEF53 {
        let incompat = le32(&sb, 96);
        let compat = le32(&sb, 92);
        let rev = le32(&sb, 76);
        let kind = if incompat & 0x40 != 0 {
            "ext4"
        } else if rev >= 1 && compat & 0x4 != 0 {
            "ext3"
        } else {
            "ext2"
        };
        return Some(kind.to_string());
    }
    // btrfs: magic "_BHRfS_M" at absolute offset 0x10040 (superblock starts
    // at 0x10000 and the magic is at byte 64 of the superblock).
    let mut magic = [0u8; 8];
    if read_all(src, offset + 0x10040, &mut magic).is_some() && &magic == b"_BHRfS_M" {
        return Some("btrfs".to_string());
    }
    // XFS: "XFSB" at the start of the superblock (sector 0 of the volume).
    let mut head = [0u8; 64];
    if read_all(src, offset, &mut head).is_some() && &head[0..4] == b"XFSB" {
        return Some("xfs".to_string());
    }
    // APFS: container superblock "NXSB" at byte 32 of block 0.
    if &head[32..36] == b"NXSB" {
        return Some("apfs".to_string());
    }
    // F2FS: magic 0xF2F52010 at the start of the superblock (offset 1024).
    // HFS+/HFSX: "H+" or "HX" (big endian) at the start of the volume header
    // (offset 1024).
    if read_all(src, offset + 1024, &mut sb).is_some() {
        if le32(&sb, 0) == 0xF2F5_2010 {
            return Some("f2fs".to_string());
        }
        if &sb[0..2] == b"H+" || &sb[0..2] == b"HX" {
            return Some("hfsplus".to_string());
        }
        // HFS wrapper: an HFS master directory block ("BD") that embeds an
        // HFS+ volume (signature "H+" at byte 0x7C).
        if &sb[0..2] == b"BD" && &sb[0x7C..0x7E] == b"H+" {
            return Some("hfsplus".to_string());
        }
        // Classic HFS: the same block without an embedded HFS+ volume.
        if &sb[0..2] == b"BD" {
            let alsiz = u32::from_be_bytes([sb[20], sb[21], sb[22], sb[23]]);
            let blocks = u16::from_be_bytes([sb[18], sb[19]]);
            if alsiz != 0 && alsiz % 512 == 0 && blocks != 0 {
                return Some("hfs".to_string());
            }
        }
    }
    // UFS: fs_magic at byte 1372 of the superblock, at 64 KiB (UFS2), 8 KiB (UFS1),
    // 0 (old layouts) or 256 KiB (large UFS2 variants), in either byte order.
    for at in [65536u64, 8192, 0, 262144] {
        let mut m = [0u8; 4];
        if read_all(src, offset + at + 1372, &mut m).is_some() {
            let (l, b) = (u32::from_le_bytes(m), u32::from_be_bytes(m));
            if [l, b]
                .iter()
                .any(|v| *v == 0x0001_1954 || *v == 0x1954_0119)
            {
                return Some("ufs".to_string());
            }
        }
    }
    // ZFS: an uberblock (magic 0x00bab10c, either byte order) in the
    // uberblock ring of vdev label 0, which starts 128 KiB into the label.
    let mut ub = [0u8; 8];
    for slot in 0..32u64 {
        if read_all(src, offset + 128 * 1024 + slot * 1024, &mut ub).is_some() {
            let v = u64::from_le_bytes(ub);
            if v == 0x00ba_b10c || v.swap_bytes() == 0x00ba_b10c {
                return Some("zfs".to_string());
            }
        }
    }
    // RomFS, ReiserFS 3 and Reiser4 (each engine knows its own signature).
    if crate::fs_romfs::is_romfs(src, offset) {
        return Some("romfs".to_string());
    }
    if crate::fs_reiserfs::is_reiserfs(src, offset) {
        return Some("reiserfs".to_string());
    }
    if crate::fs_reiser4::is_reiser4(src, offset) {
        return Some("reiser4".to_string());
    }
    // NTFS: "NTFS    " at offset+3 of the boot sector.
    let mut boot = [0u8; 512];
    if read_all(src, offset, &mut boot).is_some() && &boot[3..11] == b"NTFS    " {
        return Some("ntfs".to_string());
    }
    // swap: "SWAPSPACE2" at the end of the 4096-byte page.
    let mut pg = [0u8; 4096];
    if read_all(src, offset, &mut pg).is_some() && &pg[4086..4096] == b"SWAPSPACE2" {
        return Some("swap".to_string());
    }
    None
}
