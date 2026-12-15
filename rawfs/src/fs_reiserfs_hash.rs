//! The three directory name hashes of ReiserFS 3 (`fs/reiserfs/hashes.c`):
//! Rupasov ("yura"), TEA ("keyed") and r5. They give the third component of
//! the key of a directory entry, which lets a lookup go straight to the
//! entry instead of reading the whole directory.
//!
//! All three treat the name as `signed char`s, as the kernel does, so a
//! byte with the high bit set is sign-extended.

/// `s_hash_function_code`: not set (the kernel detects it).
pub const UNSET_HASH: u32 = 0;
/// `s_hash_function_code`: TEA.
pub const TEA_HASH: u32 = 1;
/// `s_hash_function_code`: Rupasov.
pub const YURA_HASH: u32 = 2;
/// `s_hash_function_code`: r5.
pub const R5_HASH: u32 = 3;

/// The bits of a directory entry offset that hold the hash; the low seven
/// bits are the generation number that tells apart names with equal hashes.
pub const HASH_MASK: u32 = 0x7fff_ff80;
/// The highest generation number.
pub const MAX_GENERATION: u32 = 127;

/// The name of a hash function code, as the volume information shows it.
pub fn name(code: u32) -> &'static str {
    match code {
        TEA_HASH => "tea",
        YURA_HASH => "rupasov",
        R5_HASH => "r5",
        UNSET_HASH => "not set",
        _ => "unknown",
    }
}

fn sc(b: u8) -> u32 {
    b as i8 as i32 as u32
}

/// One TEA mixing: `rounds` rounds over the key words a, b, c, d.
fn teacore(h: &mut (u32, u32), k: [u32; 4], rounds: u32) {
    const DELTA: u32 = 0x9E37_79B9;
    let (mut sum, mut b0, mut b1) = (0u32, h.0, h.1);
    for _ in 0..rounds {
        sum = sum.wrapping_add(DELTA);
        b0 = b0.wrapping_add((b1 << 4).wrapping_add(k[0]) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(k[1]));
        b1 = b1.wrapping_add((b0 << 4).wrapping_add(k[2]) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(k[3]));
    }
    h.0 = h.0.wrapping_add(b0);
    h.1 = h.1.wrapping_add(b1);
}

fn word(m: &[u8], at: usize) -> u32 {
    sc(m[at]) | (sc(m[at + 1]) << 8) | (sc(m[at + 2]) << 16) | (sc(m[at + 3]) << 24)
}

/// `keyed_hash`: the TEA hash.
pub fn tea(name: &[u8]) -> u32 {
    let mut h = (0x9464_a485u32, 0x542e_1a94u32);
    let mut len = name.len();
    let mut m = name;
    let mut pad = (len as u32) | ((len as u32) << 8);
    pad |= pad << 16;
    while len >= 16 {
        teacore(&mut h, [word(m, 0), word(m, 4), word(m, 8), word(m, 12)], 6);
        len -= 16;
        m = &m[16..];
    }
    let fold = |start: usize, mut v: u32| {
        for &c in &m[start..len] {
            v = (v << 8) | sc(c);
        }
        v
    };
    let k = if len >= 12 {
        [word(m, 0), word(m, 4), word(m, 8), fold(12, pad)]
    } else if len >= 8 {
        [word(m, 0), word(m, 4), fold(8, pad), pad]
    } else if len >= 4 {
        [word(m, 0), fold(4, pad), pad, pad]
    } else {
        [fold(0, pad), pad, pad, pad]
    };
    teacore(&mut h, k, 10);
    h.0 ^ h.1
}

/// `yura_hash`: the Rupasov hash (a decimal-flavoured polynomial of the
/// name, padded out to 256 positions).
pub fn yura(name: &[u8]) -> u32 {
    let len = name.len() as i32;
    if len == 0 {
        return 0;
    }
    let ten_pow = |n: i32| (0..n.max(0)).fold(1i32, |p, _| p.wrapping_mul(10));
    let at = |i: usize| (name[i] as i8 as i32).wrapping_sub(48);
    let mut a: u32 = if len == 1 { at(0) as u32 } else { at(0).wrapping_mul(ten_pow(len - 1)) as u32 };
    let mut i = 1i32;
    while i < len {
        let c = at(i as usize) as u32;
        a = a.wrapping_add(c.wrapping_mul(ten_pow(len - 1 - i) as u32));
        i += 1;
    }
    // Positions len..40 add '0' - 48 = 0 times a power of ten: nothing.
    i = i.max(40);
    while i < 256 {
        a = a.wrapping_add((i as u32).wrapping_mul(ten_pow(len - 1 - i) as u32));
        i += 1;
    }
    a << 7
}

/// `r5_hash`: the default hash.
pub fn r5(name: &[u8]) -> u32 {
    let mut a = 0u32;
    for &b in name {
        if b == 0 {
            break;
        }
        let c = b as i8 as i32;
        a = a.wrapping_add((c << 4) as u32);
        a = a.wrapping_add((c >> 4) as u32);
        a = a.wrapping_mul(11);
    }
    a
}

/// The hash of `name` for the code `code`; `None` when the code is not one
/// of the three.
pub fn hash(code: u32, name: &[u8]) -> Option<u32> {
    match code {
        TEA_HASH => Some(tea(name)),
        YURA_HASH => Some(yura(name)),
        R5_HASH => Some(r5(name)),
        _ => None,
    }
}

/// The hash part of the offset of the directory entry for `name` (without the
/// generation number), as `get_third_component` computes it: the hash bits
/// 7 to 30, and 128 when they are all zero (offsets 1 and 2 are "." and "..").
pub fn entry_offset(code: u32, name: &[u8]) -> Option<u32> {
    let h = hash(code, name)? & HASH_MASK;
    Some(if h == 0 { 128 } else { h })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r5_known_values() {
        // r5 of one character: a = ((c << 4) + (c >> 4)) * 11
        assert_eq!(r5(b"a"), (((97 << 4) + (97 >> 4)) * 11) as u32);
        assert_eq!(r5(b""), 0);
        // two characters, by hand
        let a1 = (((b'a' as u32) << 4) + (b'a' as u32 >> 4)).wrapping_mul(11);
        let a2 = a1.wrapping_add((b'b' as u32) << 4).wrapping_add(b'b' as u32 >> 4).wrapping_mul(11);
        assert_eq!(r5(b"ab"), a2);
    }

    #[test]
    fn a_high_bit_byte_is_sign_extended() {
        let c = 0xe9u8 as i8 as i32;
        let want = (((c << 4) as u32).wrapping_add((c >> 4) as u32)).wrapping_mul(11);
        assert_eq!(r5(&[0xe9]), want);
    }

    #[test]
    fn the_offset_has_no_generation_bits() {
        for code in [TEA_HASH, YURA_HASH, R5_HASH] {
            for n in [&b"a"[..], b"hello.txt", b"a-rather-long-file-name-over-sixteen.bin"] {
                let o = entry_offset(code, n).unwrap();
                assert_eq!(o & 0x7f, 0);
                assert_eq!(o & !HASH_MASK, 0);
                assert!(o >= 128);
            }
        }
        assert_eq!(entry_offset(UNSET_HASH, b"a"), None);
    }

    #[test]
    fn tea_depends_on_every_length_class() {
        let names: [&[u8]; 5] = [b"a", b"abcd", b"abcdefgh", b"abcdefghijkl", b"abcdefghijklmnopq"];
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                assert_ne!(tea(a), tea(b));
            }
        }
    }
}
