//! Block group descriptors (GDT) and their associated checksums.

use crate::fs_ext4::super_::SuperBlock;
use crate::fs_ext4::util::{crc16, le16, le32, put16};

#[derive(Debug, Clone)]
pub struct GroupDesc {
    /// Complete raw descriptor bytes (32 or 64) — the base for patches.
    pub raw: Vec<u8>,
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub used_dirs: u32,
    pub itable_unused: u32,
}

impl GroupDesc {
    pub fn parse(raw: Vec<u8>, has64: bool) -> GroupDesc {
        let hi = |lo: u32, hi_off: usize| -> u64 {
            if has64 {
                lo as u64 | ((le32(&raw, hi_off) as u64) << 32)
            } else {
                lo as u64
            }
        };
        let hi16 = |lo: u32, hi_off: usize| -> u32 {
            if has64 {
                lo | ((le16(&raw, hi_off) as u32) << 16)
            } else {
                lo
            }
        };
        let block_bitmap = hi(le32(&raw, 0x00), 0x20);
        let inode_bitmap = hi(le32(&raw, 0x04), 0x24);
        let inode_table = hi(le32(&raw, 0x08), 0x28);
        GroupDesc {
            free_blocks: hi16(le16(&raw, 0x0C) as u32, 0x2C),
            free_inodes: hi16(le16(&raw, 0x0E) as u32, 0x2E),
            used_dirs: hi16(le16(&raw, 0x10) as u32, 0x30),
            itable_unused: hi16(le16(&raw, 0x1C) as u32, 0x32),
            raw,
            block_bitmap,
            inode_bitmap,
            inode_table,
        }
    }

    pub fn is64(&self) -> bool {
        self.raw.len() >= 64
    }

    pub fn set_free_blocks(&mut self, v: u32) {
        put16(&mut self.raw, 0x0C, v as u16);
        if self.is64() {
            put16(&mut self.raw, 0x2C, (v >> 16) as u16);
        }
        self.free_blocks = v;
    }

    pub fn set_free_inodes(&mut self, v: u32) {
        put16(&mut self.raw, 0x0E, v as u16);
        if self.is64() {
            put16(&mut self.raw, 0x2E, (v >> 16) as u16);
        }
        self.free_inodes = v;
    }

    pub fn set_used_dirs(&mut self, v: u32) {
        put16(&mut self.raw, 0x10, v as u16);
        if self.is64() {
            put16(&mut self.raw, 0x30, (v >> 16) as u16);
        }
        self.used_dirs = v;
    }

    pub fn set_block_bitmap_csum(&mut self, v: u32) {
        put16(&mut self.raw, 0x18, v as u16);
        if self.is64() {
            put16(&mut self.raw, 0x38, (v >> 16) as u16);
        }
    }

    pub fn set_inode_bitmap_csum(&mut self, v: u32) {
        put16(&mut self.raw, 0x1A, v as u16);
        if self.is64() {
            put16(&mut self.raw, 0x3A, (v >> 16) as u16);
        }
    }

    pub fn set_itable_unused(&mut self, v: u32) {
        put16(&mut self.raw, 0x1C, v as u16);
        if self.is64() {
            put16(&mut self.raw, 0x32, (v >> 16) as u16);
        }
        self.itable_unused = v;
    }

    /// bg_flags (INODE_UNINIT = 0x1, BLOCK_UNINIT = 0x2, INODE_ZEROED = 0x4).
    pub fn flags(&self) -> u16 {
        le16(&self.raw, 0x12)
    }

    pub fn set_flags(&mut self, v: u16) {
        put16(&mut self.raw, 0x12, v);
    }
}

/// CRC-16 of the descriptor (gdt_csum feature; used when metadata_csum is absent).
pub fn gdt_crc16(uuid: &[u8], group: u32, raw: &[u8]) -> u16 {
    let mut c = crc16(0xFFFF, uuid);
    c = crc16(c, &group.to_le_bytes());
    c = crc16(c, &raw[..0x1E]);
    crc16(c, &raw[0x20..])
}

/// Descriptor checksum with metadata_csum (formula from e2fsprogs csum.c):
/// crc32c_le(seed, group_le32) → crc32c_le(.., whole descriptor with the
/// field zeroed), truncated to 16 bits.
pub fn gdt_csum_metadata(seed: u32, group: u32, gd_with_zeroed_csum: &[u8]) -> u32 {
    let c = crate::fs_ext4::util::crc32c_raw(seed, &group.to_le_bytes());
    crate::fs_ext4::util::crc32c_raw(c, gd_with_zeroed_csum)
}

/// Recomputes and writes the checksum of descriptor `g` according to the fs features.
pub fn apply_gd_checksum(sb: &SuperBlock, group: u32, gd: &mut GroupDesc) {
    if sb.features.ro_compat & crate::fs_ext4::super_::RO_METADATA_CSUM != 0 {
        let seed = checksum_seed(sb);
        let mut tmp = gd.raw.clone();
        tmp[0x1E] = 0;
        tmp[0x1F] = 0;
        let c = gdt_csum_metadata(seed, group, &tmp);
        put16(&mut gd.raw, 0x1E, (c & 0xFFFF) as u16);
    } else if sb.features.ro_compat & crate::fs_ext4::super_::RO_GDT_CSUM != 0 {
        let c = gdt_crc16(&sb.uuid, group, &gd.raw);
        put16(&mut gd.raw, 0x1E, c);
    }
}

use crate::fs_ext4::super_::checksum_seed;
