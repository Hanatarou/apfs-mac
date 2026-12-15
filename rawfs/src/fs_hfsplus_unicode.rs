//! HFS+ names: UTF-16 in Apple's canonical decomposition, compared with
//! FastUnicodeCompare (case folding, ignorable characters skipped) on HFS+
//! and case-insensitive HFSX, and unit by unit on case-sensitive HFSX.
//!
//! The POSIX layer of macOS (and Linux) swaps `:` and `/`: a `:` in a name
//! given to the program is stored as `/`, and the other way round.

use std::cmp::Ordering;

#[path = "fs_hfsplus_unicode_tables.rs"]
mod tables;

/// Folds one UTF-16 unit as FastUnicodeCompare does (0 = ignorable).
pub fn fold(c: u16) -> u16 {
    match tables::FOLD.binary_search_by_key(&c, |&(k, _)| k) {
        Ok(i) => tables::FOLD[i].1,
        Err(_) => c,
    }
}

/// TN1150's FastUnicodeCompare.
pub fn fast_compare(a: &[u16], b: &[u16]) -> Ordering {
    let (mut i, mut j) = (0, 0);
    loop {
        let mut c1 = 0;
        while c1 == 0 && i < a.len() {
            c1 = fold(a[i]);
            i += 1;
        }
        let mut c2 = 0;
        while c2 == 0 && j < b.len() {
            c2 = fold(b[j]);
            j += 1;
        }
        if c1 != c2 {
            return c1.cmp(&c2);
        }
        if c1 == 0 {
            return Ordering::Equal;
        }
    }
}

/// Unit by unit, then by length (HFSX binary compare, attribute names).
pub fn binary_compare(a: &[u16], b: &[u16]) -> Ordering {
    a.cmp(b)
}

fn class(c: u16) -> u8 {
    match tables::CLASS.binary_search_by_key(&c, |&(k, _)| k) {
        Ok(i) => tables::CLASS[i].1,
        Err(_) => 0,
    }
}

const HANGUL_BASE: u32 = 0xAC00;
const HANGUL_COUNT: u32 = 11172;

fn decompose_unit(c: u16, out: &mut Vec<u16>) {
    let cu = c as u32;
    if (HANGUL_BASE..HANGUL_BASE + HANGUL_COUNT).contains(&cu) {
        let s = cu - HANGUL_BASE;
        out.push((0x1100 + s / 588) as u16);
        out.push((0x1161 + (s % 588) / 28) as u16);
        if !s.is_multiple_of(28) {
            out.push((0x11A7 + s % 28) as u16);
        }
        return;
    }
    match tables::DECOMP.binary_search_by_key(&c, |&(k, _, _)| k) {
        Ok(i) => {
            let (_, start, len) = tables::DECOMP[i];
            out.extend_from_slice(
                &tables::DECOMP_DATA[start as usize..start as usize + len as usize],
            );
        }
        Err(_) => out.push(c),
    }
}

/// Canonical decomposition with the marks in canonical order.
pub fn decompose(units: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len() + 4);
    for &c in units {
        decompose_unit(c, &mut out);
    }
    // Canonical ordering: a stable sort of each run of marks by class.
    let mut i = 0;
    while i < out.len() {
        if class(out[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < out.len() && class(out[i]) != 0 {
            i += 1;
        }
        out[start..i].sort_by_key(|&c| class(c));
    }
    out
}

/// A name given by the user (UTF-8, POSIX) as it is stored: UTF-16,
/// decomposed, with `:` turned into `/`.
pub fn to_hfs(name: &str) -> Vec<u16> {
    let units: Vec<u16> = name
        .encode_utf16()
        .map(|c| if c == b':' as u16 { b'/' as u16 } else { c })
        .collect();
    decompose(&units)
}

/// A stored name as the POSIX layer shows it (`/` turned into `:`).
pub fn from_hfs(units: &[u16]) -> String {
    let swapped: Vec<u16> = units
        .iter()
        .map(|&c| if c == b'/' as u16 { b':' as u16 } else { c })
        .collect();
    String::from_utf16_lossy(&swapped)
}

/// A stored name as it is, without the swap (attribute names).
pub fn plain(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_and_decomposes() {
        assert_eq!(fold(b'A' as u16), b'a' as u16);
        assert_eq!(fold(0), 0xFFFF);
        assert_eq!(fold(0x200C), 0);
        let e = to_hfs("é");
        assert_eq!(e, vec![0x65, 0x301]);
        assert_eq!(to_hfs("가"), vec![0x1100, 0x1161]);
        assert_eq!(
            fast_compare(&to_hfs("ABC"), &to_hfs("abc")),
            Ordering::Equal
        );
        assert_eq!(to_hfs("a:b"), to_hfs("a/b").to_vec());
        // q + dot below + dot above, in canonical order
        assert_eq!(decompose(&[0x71, 0x307, 0x323]), vec![0x71, 0x323, 0x307]);
    }
}
