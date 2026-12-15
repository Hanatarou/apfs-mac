//! APFS file name normalization: canonical decomposition (NFD, Unicode 9.0),
//! optional case folding, canonical ordering, and the directory record hash
//! (CRC-32C of the normalized UTF-32 code points).

use super::unidata::{CCC, FOLD, FOLD_DATA, NFD, NFD_DATA};

fn lookup(table: &[(u32, u16, u8)], data: &'static [u32], c: u32) -> Option<&'static [u32]> {
    let i = table.binary_search_by(|e| e.0.cmp(&c)).ok()?;
    let (_, start, len) = table[i];
    data.get(usize::from(start)..usize::from(start) + usize::from(len))
}

fn ccc(c: u32) -> u8 {
    if c < 0x300 {
        return 0;
    }
    match CCC.binary_search_by(|e| {
        if e.1 < c {
            std::cmp::Ordering::Less
        } else if e.0 > c {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(i) => CCC[i].2,
        Err(_) => 0,
    }
}

fn push_char(c: u32, fold: bool, out: &mut Vec<u32>) {
    if c < 0x80 {
        let c = if fold && (0x41..=0x5a).contains(&c) {
            c + 0x20
        } else {
            c
        };
        out.push(c);
        return;
    }
    // Hangul syllables decompose algorithmically and have no case.
    if (0xac00..0xac00 + 11172).contains(&c) {
        let s = c - 0xac00;
        out.push(0x1100 + s / 588);
        out.push(0x1161 + (s % 588) / 28);
        if !s.is_multiple_of(28) {
            out.push(0x11a7 + s % 28);
        }
        return;
    }
    let one = [c];
    let decomposed: &[u32] = lookup(&NFD, &NFD_DATA, c).unwrap_or(&one);
    for &d in decomposed {
        if fold {
            match lookup(&FOLD, &FOLD_DATA, d) {
                Some(f) => out.extend_from_slice(f),
                None => out.push(d),
            }
        } else {
            out.push(d);
        }
    }
}

/// The normalized code points of a name, or None when it is not valid
/// UTF-8 (such names are compared and hashed as raw bytes by nobody: APFS
/// requires UTF-8).
pub(crate) fn normalize(name: &[u8], fold: bool) -> Option<Vec<u32>> {
    let s = std::str::from_utf8(name).ok()?;
    let mut out = Vec::with_capacity(name.len());
    for ch in s.chars() {
        push_char(ch as u32, fold, &mut out);
    }
    // Canonical ordering: a stable sort of every run of combining marks.
    let mut i = 0;
    while i < out.len() {
        if ccc(out[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < out.len() && ccc(out[i]) != 0 {
            i += 1;
        }
        out[start..i].sort_by_key(|&c| ccc(c));
    }
    Some(out)
}

/// CRC-32C (Castagnoli), reflected, without the final inversion.
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0x82f6_3b78
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    for &b in data {
        crc = t[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// The 22-bit hash a hashed directory record stores (bits 10..32 of its
/// name_len_and_hash field), computed from the normalized name.
pub(crate) fn name_hash(name: &[u8], fold: bool) -> Option<u32> {
    let cps = normalize(name, fold)?;
    let mut crc = 0xffff_ffffu32;
    for c in cps {
        crc = crc32c(crc, &c.to_le_bytes());
    }
    Some(crc & 0x3f_ffff)
}

/// Whether two names are the same file name on a volume with these
/// sensitivities.
pub(crate) fn same_name(a: &[u8], b: &[u8], insensitive: bool, fold: bool) -> bool {
    if !insensitive {
        return a == b;
    }
    match (normalize(a, fold), normalize(b, fold)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decomposes_and_folds() {
        let n = normalize("Té".as_bytes(), true).unwrap();
        assert_eq!(n, vec![0x74, 0x65, 0x301]);
        let n = normalize("\u{1f80}".as_bytes(), true).unwrap();
        assert_eq!(n, vec![0x3b1, 0x313, 0x3b9]);
        // Hangul
        let n = normalize("\u{ac01}".as_bytes(), false).unwrap();
        assert_eq!(n, vec![0x1100, 0x1161, 0x11a8]);
        // Canonical ordering of marks given out of order.
        let n = normalize("a\u{301}\u{316}".as_bytes(), false).unwrap();
        assert_eq!(n, vec![0x61, 0x316, 0x301]);
        assert!(same_name(
            "ÉTÉ".as_bytes(),
            "e\u{301}te\u{301}".as_bytes(),
            true,
            true
        ));
        assert!(!same_name("ÉTÉ".as_bytes(), "été".as_bytes(), true, false));
    }
}
