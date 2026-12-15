//! CRC-32C (Castagnoli) — the checksum used by btrfs for data, tree nodes
//! and the superblock, and for directory name hashes.
//!
//! Two conventions are needed:
//! - standard CRC-32C: initial state `0xFFFFFFFF`, final XOR — used for tree
//!   node headers (bytes 32..nodesize), superblock (bytes 32..4096) and data
//!   sector checksums;
//! - raw state without final XOR, seeded with `0xFFFFFFFE` — used for
//!   `DIR_ITEM`/`DIR_INDEX` name hashes (`btrfs_name_hash`).

/// CRC-32C table (reflected polynomial 0x82F63B78).
fn table() -> &'static [u32; 256] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let poly: u32 = 0x82F63B78;
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            }
            *e = c;
        }
        t
    })
}

/// Standard CRC-32C (init 0xFFFFFFFF, final XOR) over `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_seed(data, 0xFFFF_FFFF)
}

/// Standard CRC-32C starting from a raw internal state (no final XOR yet).
pub fn crc32c_seed(data: &[u8], state: u32) -> u32 {
    let t = table();
    let mut c = state;
    for &b in data {
        c = (c >> 8) ^ t[((c ^ b as u32) & 0xFF) as usize];
    }
    !c
}

/// Raw CRC-32C state without the final XOR (used to chain or to build
/// btrfs name hashes, which are stored un-complemented).
pub fn crc32c_raw(state: u32, data: &[u8]) -> u32 {
    let t = table();
    let mut c = state;
    for &b in data {
        c = (c >> 8) ^ t[((c ^ b as u32) & 0xFF) as usize];
    }
    c
}

/// btrfs directory name hash (`crc32c(~1u32, name)` without final XOR).
pub fn name_hash(name: &[u8]) -> u32 {
    crc32c_raw(0xFFFF_FFFE, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn name_hash_matches_real_image() {
        // Values dumped from a real mkfs/btrfs-convert image.
        assert_eq!(name_hash(b"docs"), 3_511_643_928);
        assert_eq!(name_hash(b"lost+found"), 2_734_183_504);
        assert_eq!(name_hash(b"f1.txt"), 2_965_478_137);
    }
}
