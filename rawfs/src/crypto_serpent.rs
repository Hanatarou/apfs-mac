//! Serpent (Anderson, Biham, Knudsen), 128-bit block, 128/192/256-bit keys,
//! in the byte layout Linux uses (`crypto/serpent_generic.c`, which dm-crypt
//! and therefore LUKS use for `serpent-*`): the key and the block are read as
//! little-endian 32-bit words, the S-boxes work in bitslice form, and a key
//! shorter than 256 bits is padded with a single 1 bit and zeros. That is the
//! final Serpent as in NESSIE and Crypto++; the "tnepres" variant of the
//! original AES submission is the same cipher with every byte string
//! reversed (the tests check both).
//!
//! The S-box functions below were generated mechanically from the boolean
//! formulas of the kernel source (Osvik's bitslice implementation); the
//! register order of each output is the one the kernel's round macros use.

use super::{CryptoError, wipe_words};

const PHI: u32 = 0x9e37_79b9;

#[inline(always)]
fn s0(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x3;
    x3 |= x0;
    x0 ^= x4;
    x4 ^= x2;
    x4 = !x4;
    x3 ^= x1;
    x1 &= x0;
    x1 ^= x4;
    x2 ^= x0;
    x0 ^= x3;
    x4 |= x0;
    x0 ^= x2;
    x2 &= x1;
    x3 ^= x2;
    x1 = !x1;
    x2 ^= x4;
    x1 ^= x2;
    [x2, x1, x3, x0]
}

#[inline(always)]
fn s1(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x1;
    x1 ^= x0;
    x0 ^= x3;
    x3 = !x3;
    x4 &= x1;
    x0 |= x1;
    x3 ^= x2;
    x0 ^= x3;
    x1 ^= x3;
    x3 ^= x4;
    x1 |= x4;
    x4 ^= x2;
    x2 &= x0;
    x2 ^= x1;
    x1 |= x0;
    x0 = !x0;
    x0 ^= x2;
    x4 ^= x1;
    [x4, x2, x3, x0]
}

#[inline(always)]
fn s2(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x3 = !x3;
    x1 ^= x0;
    x4 = x0;
    x0 &= x2;
    x0 ^= x3;
    x3 |= x4;
    x2 ^= x1;
    x3 ^= x1;
    x1 &= x0;
    x0 ^= x2;
    x2 &= x3;
    x3 |= x1;
    x0 = !x0;
    x3 ^= x0;
    x4 ^= x0;
    x0 ^= x2;
    x1 |= x2;
    [x4, x1, x0, x3]
}

#[inline(always)]
fn s3(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x1;
    x1 ^= x3;
    x3 |= x0;
    x4 &= x0;
    x0 ^= x2;
    x2 ^= x1;
    x1 &= x3;
    x2 ^= x3;
    x0 |= x4;
    x4 ^= x3;
    x1 ^= x0;
    x0 &= x3;
    x3 &= x4;
    x3 ^= x2;
    x4 |= x1;
    x2 &= x1;
    x4 ^= x3;
    x0 ^= x3;
    x3 ^= x2;
    [x3, x4, x1, x0]
}

#[inline(always)]
fn s4(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x3;
    x3 &= x0;
    x0 ^= x4;
    x3 ^= x2;
    x2 |= x4;
    x0 ^= x1;
    x4 ^= x3;
    x2 |= x0;
    x2 ^= x1;
    x1 &= x0;
    x1 ^= x4;
    x4 &= x2;
    x2 ^= x3;
    x4 ^= x0;
    x3 |= x1;
    x1 = !x1;
    x3 ^= x0;
    [x1, x2, x3, x4]
}

#[inline(always)]
fn s5(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x1;
    x1 |= x0;
    x2 ^= x1;
    x3 = !x3;
    x4 ^= x0;
    x0 ^= x2;
    x1 &= x4;
    x4 |= x3;
    x4 ^= x0;
    x0 &= x3;
    x1 ^= x3;
    x3 ^= x2;
    x0 ^= x1;
    x2 &= x4;
    x1 ^= x2;
    x2 &= x0;
    x3 ^= x2;
    [x4, x0, x1, x3]
}

#[inline(always)]
fn s6(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x1;
    x3 ^= x0;
    x1 ^= x2;
    x2 ^= x0;
    x0 &= x3;
    x1 |= x3;
    x4 = !x4;
    x0 ^= x1;
    x1 ^= x2;
    x3 ^= x4;
    x4 ^= x0;
    x2 &= x0;
    x4 ^= x1;
    x2 ^= x3;
    x3 &= x1;
    x3 ^= x0;
    x1 ^= x2;
    [x2, x4, x1, x3]
}

#[inline(always)]
fn s7(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x1 = !x1;
    x4 = x1;
    x0 = !x0;
    x1 &= x2;
    x1 ^= x3;
    x3 |= x4;
    x4 ^= x2;
    x2 ^= x3;
    x3 ^= x0;
    x0 |= x1;
    x2 &= x0;
    x0 ^= x4;
    x4 ^= x3;
    x3 &= x0;
    x4 ^= x1;
    x2 ^= x4;
    x3 ^= x1;
    x4 |= x0;
    x4 ^= x1;
    [x4, x2, x3, x0]
}

#[inline(always)]
fn si7(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x3;
    x3 &= x0;
    x0 ^= x2;
    x2 |= x4;
    x4 ^= x1;
    x0 = !x0;
    x1 |= x3;
    x4 ^= x0;
    x0 &= x2;
    x0 ^= x1;
    x1 &= x2;
    x3 ^= x2;
    x4 ^= x3;
    x2 &= x3;
    x3 |= x0;
    x1 ^= x4;
    x3 ^= x4;
    x4 &= x0;
    x4 ^= x2;
    [x1, x3, x0, x4]
}

#[inline(always)]
fn si6(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x0 ^= x2;
    x4 = x0;
    x0 &= x3;
    x2 ^= x3;
    x0 ^= x2;
    x3 ^= x1;
    x2 |= x4;
    x2 ^= x3;
    x3 &= x0;
    x0 = !x0;
    x3 ^= x1;
    x1 &= x2;
    x4 ^= x0;
    x3 ^= x4;
    x4 ^= x2;
    x0 ^= x1;
    x2 ^= x0;
    [x2, x4, x3, x0]
}

#[inline(always)]
fn si5(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x1;
    x1 |= x2;
    x2 ^= x4;
    x1 ^= x3;
    x3 &= x4;
    x2 ^= x3;
    x3 |= x0;
    x0 = !x0;
    x3 ^= x2;
    x2 |= x0;
    x4 ^= x1;
    x2 ^= x4;
    x4 &= x0;
    x0 ^= x1;
    x1 ^= x3;
    x0 &= x2;
    x2 ^= x3;
    x0 ^= x2;
    x2 ^= x4;
    x4 ^= x3;
    [x1, x4, x0, x2]
}

#[inline(always)]
fn si4(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x2 ^= x3;
    x4 = x0;
    x0 &= x1;
    x0 ^= x2;
    x2 |= x3;
    x4 = !x4;
    x1 ^= x0;
    x0 ^= x2;
    x2 &= x4;
    x2 ^= x0;
    x0 |= x4;
    x0 ^= x3;
    x3 &= x2;
    x4 ^= x3;
    x3 ^= x1;
    x1 &= x0;
    x4 ^= x1;
    x0 ^= x3;
    [x0, x2, x4, x3]
}

#[inline(always)]
fn si3(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x2 ^= x1;
    x4 = x1;
    x1 &= x2;
    x1 ^= x0;
    x0 |= x4;
    x4 ^= x3;
    x0 ^= x3;
    x3 |= x1;
    x1 ^= x2;
    x1 ^= x3;
    x0 ^= x2;
    x2 ^= x3;
    x3 &= x1;
    x1 ^= x0;
    x0 &= x2;
    x4 ^= x3;
    x3 ^= x0;
    x0 ^= x1;
    [x2, x0, x4, x3]
}

#[inline(always)]
fn si2(x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x2 ^= x1;
    x4 = x3;
    x3 = !x3;
    x3 |= x2;
    x2 ^= x4;
    x4 ^= x0;
    x3 ^= x1;
    x1 |= x2;
    x2 ^= x0;
    x1 ^= x4;
    x4 |= x3;
    x2 ^= x3;
    x4 ^= x2;
    x2 &= x1;
    x2 ^= x3;
    x3 ^= x4;
    x4 ^= x0;
    [x1, x4, x3, x2]
}

#[inline(always)]
fn si1(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x1 ^= x3;
    x4 = x0;
    x0 ^= x2;
    x2 = !x2;
    x4 |= x1;
    x4 ^= x3;
    x3 &= x1;
    x1 ^= x2;
    x2 &= x4;
    x4 ^= x1;
    x1 |= x3;
    x3 ^= x0;
    x2 ^= x0;
    x0 |= x4;
    x2 ^= x4;
    x1 ^= x0;
    x4 ^= x1;
    [x4, x1, x2, x3]
}

#[inline(always)]
fn si0(mut x0: u32, mut x1: u32, mut x2: u32, mut x3: u32) -> [u32; 4] {
    let mut x4: u32;
    x4 = x3;
    x1 ^= x0;
    x3 |= x1;
    x4 ^= x1;
    x0 = !x0;
    x2 ^= x3;
    x3 ^= x0;
    x0 &= x1;
    x0 ^= x2;
    x2 &= x3;
    x3 ^= x4;
    x2 ^= x3;
    x1 ^= x3;
    x3 &= x0;
    x1 ^= x0;
    x0 ^= x2;
    x4 ^= x3;
    [x2, x4, x1, x0]
}

/// Applies S-box number `n % 8` (bitslice, forward).
#[inline(always)]
fn sbox(n: usize, x: [u32; 4]) -> [u32; 4] {
    match n % 8 {
        0 => s0(x[0], x[1], x[2], x[3]),
        1 => s1(x[0], x[1], x[2], x[3]),
        2 => s2(x[0], x[1], x[2], x[3]),
        3 => s3(x[0], x[1], x[2], x[3]),
        4 => s4(x[0], x[1], x[2], x[3]),
        5 => s5(x[0], x[1], x[2], x[3]),
        6 => s6(x[0], x[1], x[2], x[3]),
        _ => s7(x[0], x[1], x[2], x[3]),
    }
}

/// Applies the inverse of S-box number `n % 8`.
#[inline(always)]
fn sbox_inv(n: usize, x: [u32; 4]) -> [u32; 4] {
    match n % 8 {
        0 => si0(x[0], x[1], x[2], x[3]),
        1 => si1(x[0], x[1], x[2], x[3]),
        2 => si2(x[0], x[1], x[2], x[3]),
        3 => si3(x[0], x[1], x[2], x[3]),
        4 => si4(x[0], x[1], x[2], x[3]),
        5 => si5(x[0], x[1], x[2], x[3]),
        6 => si6(x[0], x[1], x[2], x[3]),
        _ => si7(x[0], x[1], x[2], x[3]),
    }
}

/// The linear transformation of a round.
#[inline(always)]
fn lt(x: [u32; 4]) -> [u32; 4] {
    let [mut x0, mut x1, mut x2, mut x3] = x;
    x0 = x0.rotate_left(13);
    x2 = x2.rotate_left(3);
    x1 ^= x0 ^ x2;
    x3 ^= x2 ^ (x0 << 3);
    x1 = x1.rotate_left(1);
    x3 = x3.rotate_left(7);
    x0 ^= x1 ^ x3;
    x2 ^= x3 ^ (x1 << 7);
    x0 = x0.rotate_left(5);
    x2 = x2.rotate_left(22);
    [x0, x1, x2, x3]
}

/// The inverse of [`lt`].
#[inline(always)]
fn lt_inv(x: [u32; 4]) -> [u32; 4] {
    let [mut x0, mut x1, mut x2, mut x3] = x;
    x2 = x2.rotate_right(22);
    x0 = x0.rotate_right(5);
    x2 ^= x3 ^ (x1 << 7);
    x0 ^= x1 ^ x3;
    x3 = x3.rotate_right(7);
    x1 = x1.rotate_right(1);
    x3 ^= x2 ^ (x0 << 3);
    x1 ^= x0 ^ x2;
    x2 = x2.rotate_right(3);
    x0 = x0.rotate_right(13);
    [x0, x1, x2, x3]
}

#[inline(always)]
fn xor4(a: [u32; 4], k: &[u32; 4]) -> [u32; 4] {
    [a[0] ^ k[0], a[1] ^ k[1], a[2] ^ k[2], a[3] ^ k[3]]
}

/// A keyed Serpent.
pub struct Serpent {
    k: [[u32; 4]; 33],
}

impl Drop for Serpent {
    fn drop(&mut self) {
        for r in self.k.iter_mut() {
            wipe_words(r);
        }
    }
}

impl Serpent {
    /// Keys the cipher: 0 to 32 bytes (LUKS uses 16, 24 and 32).
    pub fn new(key: &[u8]) -> Result<Serpent, CryptoError> {
        if key.len() > 32 {
            return Err(CryptoError::KeyLength);
        }
        let mut padded = [0u8; 32];
        padded[..key.len()].copy_from_slice(key);
        if key.len() < 32 {
            padded[key.len()] = 1;
        }
        // w[0..8] are the padded key words, then the prekeys w[8..140]
        // (w_i of the specification is w[i + 8]).
        let mut w = [0u32; 140];
        for (i, c) in padded.chunks_exact(4).enumerate() {
            w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 0..132 {
            w[i + 8] = (w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ PHI ^ (i as u32)).rotate_left(11);
        }
        let mut k = [[0u32; 4]; 33];
        for (i, rk) in k.iter_mut().enumerate() {
            let p = 8 + 4 * i;
            // Round key i goes through S-box (3 - i) mod 8.
            *rk = sbox((11 - i % 8) % 8, [w[p], w[p + 1], w[p + 2], w[p + 3]]);
        }
        wipe_words(&mut w);
        crate::crypto::wipe(&mut padded);
        Ok(Serpent { k })
    }

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, b: &mut [u8; 16]) {
        let mut x = [0u32; 4];
        for (i, w) in x.iter_mut().enumerate() {
            *w = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 0..31 {
            x = lt(sbox(i, xor4(x, &self.k[i])));
        }
        x = xor4(sbox(7, xor4(x, &self.k[31])), &self.k[32]);
        for (i, w) in x.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, b: &mut [u8; 16]) {
        let mut x = [0u32; 4];
        for (i, w) in x.iter_mut().enumerate() {
            *w = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        x = xor4(sbox_inv(7, xor4(x, &self.k[32])), &self.k[31]);
        for i in (0..31).rev() {
            x = xor4(sbox_inv(i, lt_inv(x)), &self.k[i]);
        }
        for (i, w) in x.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    fn enc(key: &[u8], pt: &[u8]) -> Vec<u8> {
        let mut b = [0u8; 16];
        b.copy_from_slice(pt);
        Serpent::new(key).unwrap().encrypt_block(&mut b);
        b.to_vec()
    }

    /// The vectors of the kernel's `serpent_tv_template` (crypto/testmgr.h).
    #[test]
    fn kernel_vectors() {
        let pt: Vec<u8> = (0u8..16).collect();
        assert_eq!(enc(&[], &pt), h("1207fcce9bd0d6476ae98fbed143a0e2"));
        assert_eq!(enc(&pt, &pt), h("4c7d8a328072a22c823e4a1f3acda16d"));
        let k32: Vec<u8> = (0u8..32).collect();
        assert_eq!(enc(&k32, &pt), h("de269ff833e432b85b2e88d2701ce75c"));
        let mut k = [0u8; 16];
        k[15] = 0x80;
        assert_eq!(enc(&k, &[0u8; 16]), h("ddd26b98a5ffd82c05345a9dadbfaf49"));
    }

    /// The first NESSIE / AES-submission vector is the byte-reversed one
    /// ("tnepres"): key 80 00 .. 00, zero plaintext.
    #[test]
    fn tnepres_vector_by_reversal() {
        let mut k = [0u8; 16];
        k[0] = 0x80;
        let kr: Vec<u8> = k.iter().rev().copied().collect();
        let ct: Vec<u8> = enc(&kr, &[0u8; 16]).into_iter().rev().collect();
        assert_eq!(ct, h("49afbfad9d5a34052cd8ffa5986bd2dd"));
    }

    #[test]
    fn round_trip_all_key_sizes() {
        for klen in [0usize, 8, 16, 24, 32] {
            let key: Vec<u8> = (0..klen).map(|i| (i * 7 + 3) as u8).collect();
            let s = Serpent::new(&key).unwrap();
            for seed in 0u8..8 {
                let mut b = [0u8; 16];
                for (i, v) in b.iter_mut().enumerate() {
                    *v = seed.wrapping_mul(31).wrapping_add(i as u8 * 13);
                }
                let orig = b;
                s.encrypt_block(&mut b);
                assert_ne!(b, orig);
                s.decrypt_block(&mut b);
                assert_eq!(b, orig);
            }
        }
        assert!(Serpent::new(&[0u8; 33]).is_err());
    }
}
