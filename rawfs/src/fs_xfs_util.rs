//! Byte helpers and CRC-32C for the XFS engine.
//!
//! XFS metadata is big-endian. The log item format structures are in the
//! byte order of the machine that wrote the log (little-endian here, as the
//! record header's `h_fmt` says), so both orders are needed.

/// Big-endian u16 at `at`.
pub fn be16(d: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([d[at], d[at + 1]])
}

/// Big-endian u32 at `at`.
pub fn be32(d: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(d[at..at + 4].try_into().expect("4 bytes"))
}

/// Big-endian u64 at `at`.
pub fn be64(d: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

/// Little-endian u16 at `at`.
pub fn le16(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}

/// Little-endian u32 at `at`.
pub fn le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().expect("4 bytes"))
}

/// Little-endian u64 at `at`.
pub fn le64(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

pub fn put16(d: &mut [u8], at: usize, v: u16) {
    d[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

pub fn put32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

pub fn put64(d: &mut [u8], at: usize, v: u64) {
    d[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

/// Bounds-checked big-endian reads for parsing untrusted structures.
pub fn get16(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

pub fn get32(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4)
        .map(|b| u32::from_be_bytes(b.try_into().expect("4 bytes")))
}

pub fn get64(d: &[u8], at: usize) -> Option<u64> {
    d.get(at..at + 8)
        .map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")))
}

/// CRC-32C tables (reflected polynomial 0x82F63B78), slice-by-8.
fn tables() -> &'static [[u32; 256]; 8] {
    use std::sync::OnceLock;
    static T: OnceLock<[[u32; 256]; 8]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [[0u32; 256]; 8];
        #[allow(clippy::needless_range_loop)]
        for i in 0..256 {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
            }
            t[0][i] = c;
        }
        for i in 0..256 {
            for k in 1..8 {
                let prev = t[k - 1][i];
                t[k][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            }
        }
        t
    })
}

/// Raw CRC-32C state update (no inversion at either end).
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    let t = tables();
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let lo = crc ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        crc = t[7][(lo & 0xFF) as usize]
            ^ t[6][((lo >> 8) & 0xFF) as usize]
            ^ t[5][((lo >> 16) & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][c[4] as usize]
            ^ t[2][c[5] as usize]
            ^ t[1][c[6] as usize]
            ^ t[0][c[7] as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ t[0][((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    crc
}

/// The XFS metadata checksum of `d` with the 4-byte field at `crc_at`
/// counted as zero: CRC-32C seeded with all ones, inverted at the end.
pub fn xfs_crc(d: &[u8], crc_at: usize) -> u32 {
    let mut crc = crc32c_update(0xFFFF_FFFF, &d[..crc_at]);
    crc = crc32c_update(crc, &[0u8; 4]);
    crc = crc32c_update(crc, &d[crc_at + 4..]);
    !crc
}

/// Whether the little-endian CRC stored at `crc_at` matches the content.
pub fn crc_ok(d: &[u8], crc_at: usize) -> bool {
    d.len() >= crc_at + 4 && le32(d, crc_at) == xfs_crc(d, crc_at)
}

/// Stores the checksum of `d` (stored little-endian, as XFS does).
pub fn set_crc(d: &mut [u8], crc_at: usize) {
    let c = xfs_crc(d, crc_at);
    d[crc_at..crc_at + 4].copy_from_slice(&c.to_le_bytes());
}

/// The directory and attribute name hash (`xfs_da_hashname`).
pub fn da_hash(name: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    let mut n = name;
    while n.len() >= 4 {
        hash = (u32::from(n[0]) << 21)
            ^ (u32::from(n[1]) << 14)
            ^ (u32::from(n[2]) << 7)
            ^ u32::from(n[3])
            ^ hash.rotate_left(28);
        n = &n[4..];
    }
    match n.len() {
        3 => {
            (u32::from(n[0]) << 14)
                ^ (u32::from(n[1]) << 7)
                ^ u32::from(n[2])
                ^ hash.rotate_left(21)
        }
        2 => (u32::from(n[0]) << 7) ^ u32::from(n[1]) ^ hash.rotate_left(14),
        1 => u32::from(n[0]) ^ hash.rotate_left(7),
        _ => hash,
    }
}

/// Whether two directory names are the same name (ASCII-CI volumes ignore
/// the case of ASCII letters, as `xfs_ascii_ci_compname` does).
pub fn names_eq(ci: bool, a: &[u8], b: &[u8]) -> bool {
    if ci {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// The case-folded variant used by ASCII-CI volumes.
pub fn da_hash_ci(name: &[u8]) -> u32 {
    let low: Vec<u8> = name.iter().map(|c| c.to_ascii_lowercase()).collect();
    da_hash(&low)
}

/// Seconds and nanoseconds since 1970 (the clock of new timestamps).
pub fn now() -> (i64, u32) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

/// UUID bytes in the usual text form.
pub fn uuid_text(u: &[u8]) -> String {
    let h: Vec<String> = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].concat(),
        h[4..6].concat(),
        h[6..8].concat(),
        h[8..10].concat(),
        h[10..16].concat()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_value() {
        assert_eq!(!crc32c_update(!0, b"123456789"), 0xE306_9283);
    }

    #[test]
    fn hash_matches_reference_values() {
        // Computed by hand from the reference definition.
        assert_eq!(da_hash(b""), 0);
        assert_eq!(da_hash(b"a"), 0x61);
        assert_eq!(da_hash(b"ab"), (0x61 << 7) ^ 0x62);
    }
}
