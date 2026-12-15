//! Twofish (Schneier, Kelsey, Whiting, Wagner, Hall, Ferguson), 128-bit
//! block, 128/192/256-bit keys, in the byte layout Linux uses
//! (`crypto/twofish_generic.c`): key and block are little-endian 32-bit
//! words, as in the specification. The permutations q0 and q1 are built from
//! the four 4-bit tables of the specification, the S-boxes keyed by the
//! Reed-Solomon vector are expanded to four 256-entry tables (the same
//! shape as the kernel's `ctx->s`).

use super::{CryptoError, wipe_words};

const Q_T: [[[u8; 16]; 4]; 2] = [
    [
        [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA],
    ],
    [
        [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA],
    ],
];

const fn ror4(b: u8) -> u8 {
    ((b >> 1) | (b << 3)) & 15
}

const fn q_build(n: usize) -> [u8; 256] {
    let t = &Q_T[n];
    let mut out = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        let a0 = (x >> 4) as u8;
        let b0 = (x & 15) as u8;
        let a1 = a0 ^ b0;
        let b1 = (a0 ^ ror4(b0) ^ ((8 * a0) & 15)) & 15;
        let a2 = t[0][a1 as usize];
        let b2 = t[1][b1 as usize];
        let a3 = a2 ^ b2;
        let b3 = (a2 ^ ror4(b2) ^ ((8 * a2) & 15)) & 15;
        let a4 = t[2][a3 as usize];
        let b4 = t[3][b3 as usize];
        out[x] = 16 * b4 + a4;
        x += 1;
    }
    out
}

static Q: [[u8; 256]; 2] = [q_build(0), q_build(1)];

/// Multiplication in GF(2^8) modulo the polynomial `poly` (low 8 bits of the
/// full polynomial, bit 8 implied).
const fn gmul(mut a: u8, mut b: u8, poly: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= poly;
        }
        b >>= 1;
    }
    r
}

/// x^8 + x^6 + x^5 + x^3 + 1
const MDS_POLY: u8 = 0x69;
/// x^8 + x^6 + x^3 + x^2 + 1
const RS_POLY: u8 = 0x4D;

const MDS: [[u8; 4]; 4] = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
];

const RS: [[u8; 8]; 4] = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
];

/// The MDS matrix applied to a byte `y` standing at position `col`.
fn mds_col(col: usize, y: u8) -> u32 {
    let mut w = 0u32;
    for (row, m) in MDS.iter().enumerate() {
        w |= u32::from(gmul(m[col], y, MDS_POLY)) << (8 * row);
    }
    w
}

/// The q permutations in the order each byte position meets them in the h
/// function: pre-layers for 256 and 192-bit keys, then the three layers
/// every key size has.
const PRE4: [usize; 4] = [1, 0, 0, 1];
const PRE3: [usize; 4] = [1, 1, 0, 0];
const IN: [usize; 4] = [0, 1, 0, 1];
const MID: [usize; 4] = [0, 0, 1, 1];
const OUT: [usize; 4] = [1, 0, 1, 0];

#[inline]
fn byte(w: u32, i: usize) -> u8 {
    (w >> (8 * i)) as u8
}

/// The substitution of byte position `i` of the h function for the key
/// words `l` (`l.len()` = 2, 3 or 4, in the order of the specification).
fn h_byte(i: usize, x: u8, l: &[u32]) -> u8 {
    let k = l.len();
    let mut y = x;
    if k == 4 {
        y = Q[PRE4[i]][y as usize] ^ byte(l[3], i);
    }
    if k >= 3 {
        y = Q[PRE3[i]][y as usize] ^ byte(l[2], i);
    }
    y = Q[IN[i]][y as usize] ^ byte(l[1], i);
    y = Q[MID[i]][y as usize] ^ byte(l[0], i);
    Q[OUT[i]][y as usize]
}

/// h(X, L) of the specification.
fn h(x: u32, l: &[u32]) -> u32 {
    let mut z = 0u32;
    for i in 0..4 {
        z ^= mds_col(i, h_byte(i, byte(x, i), l));
    }
    z
}

/// A keyed Twofish.
pub struct Twofish {
    k: [u32; 40],
    s: [[u32; 256]; 4],
}

impl Drop for Twofish {
    fn drop(&mut self) {
        wipe_words(&mut self.k);
        for t in self.s.iter_mut() {
            wipe_words(t);
        }
    }
}

impl Twofish {
    /// Keys the cipher: 16, 24 or 32 bytes.
    pub fn new(key: &[u8]) -> Result<Twofish, CryptoError> {
        let n = key.len();
        if n != 16 && n != 24 && n != 32 {
            return Err(CryptoError::KeyLength);
        }
        let kw = n / 8;
        let mut m = [0u32; 8];
        for (i, c) in key.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut me = [0u32; 4];
        let mut mo = [0u32; 4];
        for i in 0..kw {
            me[i] = m[2 * i];
            mo[i] = m[2 * i + 1];
        }
        // S vector: S_i = RS * key[8i .. 8i+8]; the h function takes it as
        // (S_{k-1}, ..., S_0).
        let mut sv = [0u32; 4];
        for i in 0..kw {
            let mut w = 0u32;
            for (j, row) in RS.iter().enumerate() {
                let mut b = 0u8;
                for (c, r) in row.iter().enumerate() {
                    b ^= gmul(*r, key[8 * i + c], RS_POLY);
                }
                w |= u32::from(b) << (8 * j);
            }
            sv[kw - 1 - i] = w;
        }
        let mut t = Twofish { k: [0; 40], s: [[0; 256]; 4] };
        for p in 0..20u32 {
            let rho = 0x0101_0101u32;
            let a = h(rho.wrapping_mul(2 * p), &me[..kw]);
            let b = h(rho.wrapping_mul(2 * p + 1), &mo[..kw]).rotate_left(8);
            let x = a.wrapping_add(b);
            t.k[2 * p as usize] = x;
            t.k[2 * p as usize + 1] = a.wrapping_add(b.wrapping_mul(2)).rotate_left(9);
        }
        for i in 0..4 {
            for x in 0..256usize {
                t.s[i][x] = mds_col(i, h_byte(i, x as u8, &sv[..kw]));
            }
        }
        wipe_words(&mut m);
        wipe_words(&mut me);
        wipe_words(&mut mo);
        wipe_words(&mut sv);
        Ok(t)
    }

    #[inline(always)]
    fn g(&self, x: u32) -> u32 {
        self.s[0][(x & 0xff) as usize]
            ^ self.s[1][((x >> 8) & 0xff) as usize]
            ^ self.s[2][((x >> 16) & 0xff) as usize]
            ^ self.s[3][(x >> 24) as usize]
    }

    /// The function F of round `r`: (F0, F1).
    #[inline(always)]
    fn f(&self, r: usize, r0: u32, r1: u32) -> (u32, u32) {
        let t0 = self.g(r0);
        let t1 = self.g(r1.rotate_left(8));
        let f0 = t0.wrapping_add(t1).wrapping_add(self.k[2 * r + 8]);
        let f1 = t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.k[2 * r + 9]);
        (f0, f1)
    }

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, b: &mut [u8; 16]) {
        let mut r = [0u32; 4];
        for (i, w) in r.iter_mut().enumerate() {
            *w = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]) ^ self.k[i];
        }
        for round in 0..16 {
            let (f0, f1) = self.f(round, r[0], r[1]);
            let n2 = (r[2] ^ f0).rotate_right(1);
            let n3 = r[3].rotate_left(1) ^ f1;
            r = [n2, n3, r[0], r[1]];
        }
        let out = [r[2] ^ self.k[4], r[3] ^ self.k[5], r[0] ^ self.k[6], r[1] ^ self.k[7]];
        for (i, w) in out.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, b: &mut [u8; 16]) {
        let mut w = [0u32; 4];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]) ^ self.k[4 + i];
        }
        // State after 16 rounds, as the encryption left it.
        let mut r = [w[2], w[3], w[0], w[1]];
        for round in (0..16).rev() {
            let (r0, r1) = (r[2], r[3]);
            let (f0, f1) = self.f(round, r0, r1);
            let o2 = r[0].rotate_left(1) ^ f0;
            let o3 = (r[1] ^ f1).rotate_right(1);
            r = [r0, r1, o2, o3];
        }
        for (i, v) in r.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&(v ^ self.k[i]).to_le_bytes());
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
        Twofish::new(key).unwrap().encrypt_block(&mut b);
        b.to_vec()
    }

    /// The known answers of the Twofish paper (ecb_ival: zero plaintext
    /// with the zero key and the two ascending keys), as in the kernel's
    /// `tf_tv_template`.
    #[test]
    fn paper_vectors() {
        let z = [0u8; 16];
        assert_eq!(enc(&[0u8; 16], &z), h("9f589f5cf6122c32b6bfec2f2ae8c35a"));
        let k192 = h("0123456789abcdeffedcba98765432100011223344556677");
        assert_eq!(enc(&k192, &z), h("cfd1d2e5a9be9cdf501f13b892bd2248"));
        let k256 = h("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff");
        assert_eq!(enc(&k256, &z), h("37527be0052334b89f0cfccae87cfa20"));
    }

    #[test]
    fn round_trip_all_key_sizes() {
        for klen in [16usize, 24, 32] {
            let key: Vec<u8> = (0..klen).map(|i| (i * 11 + 5) as u8).collect();
            let t = Twofish::new(&key).unwrap();
            for seed in 0u8..8 {
                let mut b = [0u8; 16];
                for (i, v) in b.iter_mut().enumerate() {
                    *v = seed.wrapping_mul(29).wrapping_add(i as u8 * 17);
                }
                let orig = b;
                t.encrypt_block(&mut b);
                assert_ne!(b, orig);
                t.decrypt_block(&mut b);
                assert_eq!(b, orig);
            }
        }
        assert!(Twofish::new(&[0u8; 20]).is_err());
    }

    /// q0 and q1 start as in the paper's tables (kernel `q0`, `q1`).
    #[test]
    fn q_tables_start_like_the_kernel() {
        assert_eq!(&Q[0][..4], &[0xA9, 0x67, 0xB3, 0xE8]);
        assert_eq!(&Q[1][..4], &[0x75, 0xF3, 0xC6, 0xF4]);
    }
}
