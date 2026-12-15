//! SHA-1 (local; the `sha2` crate has no SHA-1), HMAC, HKDF and PBKDF2.

use sha2::Digest;

/// The hashes the supported formats need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    /// SHA-1 (ZFS passphrase derivation).
    Sha1,
    /// SHA-256 (APFS key derivation, fscrypt tool).
    Sha256,
    /// SHA-512 (fscrypt HKDF, ZFS keys, APFS).
    Sha512,
    /// RIPEMD-160 (LUKS1 hash specification `ripemd160`).
    Ripemd160,
}

impl HashAlg {
    /// Digest length in bytes.
    pub fn len(self) -> usize {
        match self {
            HashAlg::Sha1 | HashAlg::Ripemd160 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha512 => 64,
        }
    }
    /// Never empty; present for clippy symmetry with `len`.
    pub fn is_empty(self) -> bool {
        false
    }
    /// Internal block size in bytes.
    pub fn block_len(self) -> usize {
        match self {
            HashAlg::Sha1 | HashAlg::Sha256 | HashAlg::Ripemd160 => 64,
            HashAlg::Sha512 => 128,
        }
    }
}

/// Incremental SHA-1.
#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    fill: usize,
    total: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    /// New state.
    pub fn new() -> Sha1 {
        Sha1 {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0; 64],
            fill: 0,
            total: 0,
        }
    }

    fn compress(h: &mut [u32; 5], blk: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[4 * i], blk[4 * i + 1], blk[4 * i + 2], blk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A827999u32),
                1 => (b ^ c ^ d, 0x6ED9EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    /// Feeds data.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.fill > 0 {
            let n = (64 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
            if self.fill == 64 {
                let b = self.buf;
                Self::compress(&mut self.h, &b);
                self.fill = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.h, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.fill = data.len();
        }
    }

    /// Finishes and returns the digest.
    pub fn finalize(mut self) -> [u8; 20] {
        let bits = self.total.wrapping_mul(8);
        let mut pad = vec![0x80u8];
        while (self.fill + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        pad.extend_from_slice(&bits.to_be_bytes());
        let t = self.total;
        self.update(&pad);
        self.total = t;
        let mut out = [0u8; 20];
        for i in 0..5 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

#[derive(Clone)]
enum State {
    S1(Sha1),
    S256(sha2::Sha256),
    S512(sha2::Sha512),
    R160(super::ripemd::Ripemd160),
}

/// An incremental hash of any of the three algorithms.
#[derive(Clone)]
pub struct Hasher(State);

impl Hasher {
    /// New hash of `alg`.
    pub fn new(alg: HashAlg) -> Hasher {
        Hasher(match alg {
            HashAlg::Sha1 => State::S1(Sha1::new()),
            HashAlg::Sha256 => State::S256(sha2::Sha256::new()),
            HashAlg::Sha512 => State::S512(sha2::Sha512::new()),
            HashAlg::Ripemd160 => State::R160(super::ripemd::Ripemd160::new()),
        })
    }
    /// Feeds data.
    pub fn update(&mut self, d: &[u8]) {
        match &mut self.0 {
            State::S1(s) => s.update(d),
            State::S256(s) => Digest::update(s, d),
            State::S512(s) => Digest::update(s, d),
            State::R160(s) => s.update(d),
        }
    }
    /// Digest.
    pub fn finalize(self) -> Vec<u8> {
        match self.0 {
            State::S1(s) => s.finalize().to_vec(),
            State::S256(s) => s.finalize().to_vec(),
            State::S512(s) => s.finalize().to_vec(),
            State::R160(s) => s.finalize().to_vec(),
        }
    }
}

/// One-shot digest.
pub fn digest(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    let mut h = Hasher::new(alg);
    h.update(data);
    h.finalize()
}

/// HMAC with precomputed pad states, reusable for many messages (PBKDF2).
#[derive(Clone)]
pub struct Hmac {
    alg: HashAlg,
    inner: Hasher,
    outer: Hasher,
}

impl Hmac {
    /// Keys the HMAC.
    pub fn new(alg: HashAlg, key: &[u8]) -> Hmac {
        let bl = alg.block_len();
        let mut k = if key.len() > bl {
            digest(alg, key)
        } else {
            key.to_vec()
        };
        k.resize(bl, 0);
        let mut inner = Hasher::new(alg);
        let mut outer = Hasher::new(alg);
        let ip: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let op: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        inner.update(&ip);
        outer.update(&op);
        super::wipe(&mut k);
        Hmac { alg, inner, outer }
    }
    /// MAC of the concatenation of `parts`.
    pub fn mac(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut i = self.inner.clone();
        for p in parts {
            i.update(p);
        }
        let mut o = self.outer.clone();
        o.update(&i.finalize());
        o.finalize()
    }
    /// Digest length.
    pub fn len(&self) -> usize {
        self.alg.len()
    }
    /// Never empty.
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// One-shot HMAC.
pub fn hmac(alg: HashAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    Hmac::new(alg, key).mac(&[data])
}

/// HKDF-Extract + Expand (RFC 5869). `out_len` at most 255 digests.
pub fn hkdf(alg: HashAlg, salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let salt = if salt.is_empty() {
        vec![0u8; alg.len()]
    } else {
        salt.to_vec()
    };
    let prk = hmac(alg, &salt, ikm);
    hkdf_expand(alg, &prk, info, out_len)
}

/// HKDF-Expand only (fscrypt derives its keys from the master key with an
/// empty-salt extract plus a prefixed info; see `fs_crypt`).
pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let m = Hmac::new(alg, prk);
    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < out_len {
        t = m.mac(&[&t, info, &[i]]);
        out.extend_from_slice(&t);
        i = i.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

/// PBKDF2 (RFC 8018) with HMAC-`alg`.
pub fn pbkdf2(alg: HashAlg, password: &[u8], salt: &[u8], iters: u32, out_len: usize) -> Vec<u8> {
    let m = Hmac::new(alg, password);
    let mut out = Vec::with_capacity(out_len);
    let mut block = 1u32;
    while out.len() < out_len {
        let mut u = m.mac(&[salt, &block.to_be_bytes()]);
        let mut t = u.clone();
        for _ in 1..iters.max(1) {
            u = m.mac(&[&u]);
            for (a, b) in t.iter_mut().zip(&u) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(out_len);
    out
}
