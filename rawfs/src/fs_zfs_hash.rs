//! fs_zfs_hash — the block checksums of ZFS: fletcher2, fletcher4,
//! SHA-256, SHA-512/256, and the salted Skein-512/256, Edon-R 512 and
//! BLAKE3 (keyed) used by the `skein`, `edonr` and `blake3` properties.
//!
//! Every function returns the four 64-bit checksum words as ZFS stores them
//! in a block pointer. `swapped` means the block was written on a host of
//! the other byte order: fletcher then sums byte-swapped words, and the
//! digest-based checksums are compared word-swapped, which is what the
//! ZFS `byteswap` variants do.

use sha2::Digest;

/// Checksum algorithm numbers (`enum zio_checksum`).
pub const CK_INHERIT: u8 = 0;
pub const CK_ON: u8 = 1;
pub const CK_OFF: u8 = 2;
pub const CK_LABEL: u8 = 3;
pub const CK_GANG_HEADER: u8 = 4;
pub const CK_ZILOG: u8 = 5;
pub const CK_FLETCHER_2: u8 = 6;
pub const CK_FLETCHER_4: u8 = 7;
pub const CK_SHA256: u8 = 8;
pub const CK_ZILOG2: u8 = 9;
pub const CK_NOPARITY: u8 = 10;
pub const CK_SHA512: u8 = 11;
pub const CK_SKEIN: u8 = 12;
pub const CK_EDONR: u8 = 13;
pub const CK_BLAKE3: u8 = 14;

/// Name of a checksum algorithm, for messages.
pub fn name(ck: u8) -> &'static str {
    match ck {
        CK_INHERIT => "inherit",
        CK_ON => "on",
        CK_OFF => "off",
        CK_LABEL => "label",
        CK_GANG_HEADER => "gang_header",
        CK_ZILOG => "zilog",
        CK_FLETCHER_2 => "fletcher2",
        CK_FLETCHER_4 => "fletcher4",
        CK_SHA256 => "sha256",
        CK_ZILOG2 => "zilog2",
        CK_NOPARITY => "noparity",
        CK_SHA512 => "sha512",
        CK_SKEIN => "skein",
        CK_EDONR => "edonr",
        CK_BLAKE3 => "blake3",
        _ => "unknown",
    }
}

pub fn fletcher2(data: &[u8], swapped: bool) -> [u64; 4] {
    let (mut a0, mut a1, mut b0, mut b1) = (0u64, 0u64, 0u64, 0u64);
    let rd = |c: &[u8]| {
        let v = u64::from_le_bytes(c.try_into().unwrap());
        if swapped { v.swap_bytes() } else { v }
    };
    for c in data.chunks_exact(16) {
        a0 = a0.wrapping_add(rd(&c[..8]));
        a1 = a1.wrapping_add(rd(&c[8..]));
        b0 = b0.wrapping_add(a0);
        b1 = b1.wrapping_add(a1);
    }
    [a0, a1, b0, b1]
}

pub fn fletcher4(data: &[u8], swapped: bool) -> [u64; 4] {
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    for w in data.chunks_exact(4) {
        let v = u32::from_le_bytes(w.try_into().unwrap());
        let v = if swapped { v.swap_bytes() } else { v } as u64;
        a = a.wrapping_add(v);
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

/// Words of a digest that ZFS stores big-endian (SHA-2 family).
fn be_words(d: &[u8]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, x) in w.iter_mut().enumerate() {
        *x = u64::from_be_bytes(d[i * 8..i * 8 + 8].try_into().unwrap());
    }
    w
}

/// Words of a digest that ZFS copies raw into the checksum (Skein, Edon-R,
/// BLAKE3): in the byte order of the host that wrote the block.
fn raw_words(d: &[u8], swapped: bool) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, x) in w.iter_mut().enumerate() {
        let v = u64::from_le_bytes(d[i * 8..i * 8 + 8].try_into().unwrap());
        *x = if swapped { v.swap_bytes() } else { v };
    }
    w
}

pub fn sha256(data: &[u8]) -> [u64; 4] {
    be_words(&sha2::Sha256::digest(data))
}

pub fn sha512_256(data: &[u8]) -> [u64; 4] {
    be_words(&sha2::Sha512_256::digest(data))
}

/// Computes checksum `ck` of `data`. `salt` is the pool's checksum salt
/// (needed by Skein, Edon-R and BLAKE3). None for an unknown algorithm or
/// one that is not computed over the data alone.
pub fn compute(ck: u8, data: &[u8], swapped: bool, salt: &[u8; 32]) -> Option<[u64; 4]> {
    Some(match ck {
        CK_FLETCHER_2 | CK_ZILOG => fletcher2(data, swapped),
        CK_FLETCHER_4 | CK_ZILOG2 => fletcher4(data, swapped),
        CK_SHA256 | CK_LABEL | CK_GANG_HEADER => sha256(data),
        // SHA-512/256 is stored like Skein and BLAKE3: the digest bytes copied
        // raw into the four words (host order of the writer), not big-endian
        // as SHA-256 is.
        CK_SHA512 => raw_words(&sha2::Sha512_256::digest(data), swapped),
        CK_SKEIN => raw_words(&skein512_256(salt, data), swapped),
        CK_EDONR => raw_words(&edonr512_salted(salt, data)[..32], swapped),
        CK_BLAKE3 => raw_words(&blake3_keyed(salt, data), swapped),
        _ => return None,
    })
}

// ---- Skein-512 (Threefish-512 in UBI mode), keyed ---------------------------

const SKEIN_R: [[u32; 4]; 8] = [
    [46, 36, 19, 37],
    [33, 27, 14, 42],
    [17, 49, 36, 39],
    [44, 9, 54, 56],
    [39, 30, 34, 24],
    [13, 50, 10, 17],
    [25, 29, 39, 43],
    [8, 35, 56, 22],
];
const SKEIN_PERM: [usize; 8] = [2, 1, 4, 7, 6, 5, 0, 3];
const T_KEY: u64 = 0;
const T_CFG: u64 = 4;
const T_MSG: u64 = 48;
const T_OUT: u64 = 63;
const FIRST: u64 = 1 << 62;
const FINAL: u64 = 1 << 63;

fn threefish512(key: &[u64; 8], tweak: [u64; 2], block: &[u64; 8]) -> [u64; 8] {
    let mut k = [0u64; 9];
    k[..8].copy_from_slice(key);
    k[8] = key.iter().fold(0x1BD1_1BDA_A9FC_1A22, |a, &x| a ^ x);
    let t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]];
    let subkey = |s: usize| {
        let mut sk = [0u64; 8];
        for (i, x) in sk.iter_mut().enumerate() {
            *x = k[(s + i) % 9];
        }
        sk[5] = sk[5].wrapping_add(t[s % 3]);
        sk[6] = sk[6].wrapping_add(t[(s + 1) % 3]);
        sk[7] = sk[7].wrapping_add(s as u64);
        sk
    };
    let mut x = *block;
    for d in 0..72 {
        if d % 4 == 0 {
            let sk = subkey(d / 4);
            for i in 0..8 {
                x[i] = x[i].wrapping_add(sk[i]);
            }
        }
        let r = &SKEIN_R[d % 8];
        for j in 0..4 {
            let (a, b) = (2 * j, 2 * j + 1);
            x[a] = x[a].wrapping_add(x[b]);
            x[b] = x[b].rotate_left(r[j]) ^ x[a];
        }
        let old = x;
        for i in 0..8 {
            x[i] = old[SKEIN_PERM[i]];
        }
    }
    let sk = subkey(18);
    for i in 0..8 {
        x[i] = x[i].wrapping_add(sk[i]);
    }
    x
}

/// UBI chaining of `msg` (of `ty`) into the chain value `g`.
fn ubi(g: &mut [u64; 8], msg: &[u8], ty: u64) {
    let blocks = msg.len().div_ceil(64).max(1);
    for i in 0..blocks {
        let start = i * 64;
        let end = (start + 64).min(msg.len());
        let mut buf = [0u8; 64];
        buf[..end - start].copy_from_slice(&msg[start..end]);
        let mut m = [0u64; 8];
        for (j, w) in m.iter_mut().enumerate() {
            *w = u64::from_le_bytes(buf[j * 8..j * 8 + 8].try_into().unwrap());
        }
        let mut t1 = ty << 56;
        if i == 0 {
            t1 |= FIRST;
        }
        if i == blocks - 1 {
            t1 |= FINAL;
        }
        let out = threefish512(g, [end as u64, t1], &m);
        for j in 0..8 {
            g[j] = out[j] ^ m[j];
        }
    }
}

/// Skein-512 with a 256-bit output keyed by `key` (Skein-MAC).
pub fn skein512_256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut g = [0u64; 8];
    if !key.is_empty() {
        ubi(&mut g, key, T_KEY);
    }
    let mut cfg = [0u8; 32];
    cfg[..4].copy_from_slice(b"SHA3");
    cfg[4..6].copy_from_slice(&1u16.to_le_bytes());
    cfg[8..16].copy_from_slice(&256u64.to_le_bytes());
    ubi(&mut g, &cfg, T_CFG);
    ubi(&mut g, msg, T_MSG);
    ubi(&mut g, &[0u8; 8], T_OUT);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&g[i].to_le_bytes());
    }
    out
}

// ---- Edon-R 512 ---------------------------------------------------------------

/// Edon-R 512 state: the double chaining pipe and the bits hashed so far.
struct EdonR {
    p: [u64; 16],
    bits: u64,
}

fn edonr_ls1(x: [u64; 8]) -> [u64; 8] {
    let z1 = x[0].wrapping_add(x[4]);
    let z2 = x[1].wrapping_add(x[7]);
    let z5 = z1.wrapping_add(z2);
    let z3 = x[2].wrapping_add(x[3]);
    let z4 = x[5].wrapping_add(x[6]);
    let z6 = z3.wrapping_add(z4);
    [
        0xaaaa_aaaa_aaaa_aaaau64.wrapping_add(z5).wrapping_add(x[2]),
        z5.wrapping_add(x[3]).rotate_left(5),
        z5.wrapping_add(x[6]).rotate_left(15),
        z6.wrapping_add(x[7]).rotate_left(22),
        z6.wrapping_add(x[1]).rotate_left(31),
        z1.wrapping_add(z3).wrapping_add(x[5]).rotate_left(40),
        z2.wrapping_add(z4).wrapping_add(x[0]).rotate_left(50),
        z6.wrapping_add(x[4]).rotate_left(59),
    ]
}

fn edonr_ls2(y: [u64; 8]) -> [u64; 8] {
    let z1 = y[0].wrapping_add(y[1]);
    let z2 = y[2].wrapping_add(y[5]);
    let z6 = z1.wrapping_add(z2);
    let z3 = y[3].wrapping_add(y[4]);
    let z5 = z1.wrapping_add(z3);
    let z4 = y[6].wrapping_add(y[7]);
    let z8 = z3.wrapping_add(z4);
    let z7 = z2.wrapping_add(z4);
    [
        (!0xaaaa_aaaa_aaaa_aaaau64)
            .wrapping_add(z6)
            .wrapping_add(y[7]),
        z5.wrapping_add(y[6]).rotate_left(10),
        z6.wrapping_add(y[3]).rotate_left(19),
        z8.wrapping_add(y[2]).rotate_left(29),
        z5.wrapping_add(y[5]).rotate_left(36),
        z7.wrapping_add(y[4]).rotate_left(44),
        z7.wrapping_add(y[1]).rotate_left(48),
        z8.wrapping_add(y[0]).rotate_left(55),
    ]
}

/// One quasigroup e-transformation: Q(x, y) of two 8-word halves.
fn edonr_q(x: [u64; 8], y: [u64; 8]) -> [u64; 8] {
    let s = edonr_ls1(x);
    let t = edonr_ls2(y);
    let z1 = s[0] ^ s[4];
    let z5 = t[0] ^ t[1];
    let z8 = t[6] ^ t[7];
    let z3 = s[2] ^ s[3];
    let z7 = t[3] ^ t[4];
    let z4 = s[5] ^ s[6];
    let z6 = t[2] ^ t[5];
    let z2 = s[1] ^ s[7];
    [
        (z1 ^ s[1]).wrapping_add(z5 ^ t[5]),
        (z1 ^ s[7]).wrapping_add(t[2] ^ z8),
        (z2 ^ s[6]).wrapping_add(z5 ^ t[3]),
        (z3 ^ s[4]).wrapping_add(t[0] ^ z7),
        (s[0] ^ z2).wrapping_add(t[1] ^ z6),
        (s[3] ^ z4).wrapping_add(z7 ^ t[6]),
        (s[2] ^ z4).wrapping_add(z6 ^ t[7]),
        (z3 ^ s[5]).wrapping_add(t[4] ^ z8),
    ]
}

fn rev8(a: &[u64]) -> [u64; 8] {
    let mut r = [0u64; 8];
    for i in 0..8 {
        r[i] = a[7 - i];
    }
    r
}

impl EdonR {
    fn new() -> EdonR {
        let mut p = [0u64; 16];
        for (i, x) in p.iter_mut().enumerate() {
            let b = 0x80 + 8 * i as u64;
            *x = (0..8).fold(0u64, |a, j| (a << 8) | (b + j));
        }
        EdonR { p, bits: 0 }
    }

    fn block(&mut self, blk: &[u8]) {
        let mut d = [0u64; 16];
        for (i, w) in d.iter_mut().enumerate() {
            *w = u64::from_le_bytes(blk[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let p = &self.p;
        let a = edonr_q(rev8(&d[8..16]), d[0..8].try_into().unwrap());
        let b = edonr_q(a, d[8..16].try_into().unwrap());
        let a = edonr_q(p[8..16].try_into().unwrap(), a);
        let b = edonr_q(a, b);
        let a = edonr_q(a, p[0..8].try_into().unwrap());
        let b = edonr_q(b, a);
        let a = edonr_q(rev8(&d[0..8]), a);
        let b = edonr_q(a, b);
        let mut np = self.p;
        for i in 0..8 {
            np[i] ^= d[8 + i] ^ a[i];
            np[8 + i] ^= d[i] ^ b[i];
        }
        self.p = np;
        self.bits += 1024;
    }

    /// Hashes `data` (whole bytes) and returns the 64-byte digest.
    fn finish(mut self, data: &[u8]) -> [u8; 64] {
        let mut chunks = data.chunks_exact(128);
        for c in &mut chunks {
            self.block(c);
        }
        let rest = chunks.remainder();
        let total = self.bits + rest.len() as u64 * 8;
        let mut last = [0u8; 256];
        last[..rest.len()].copy_from_slice(rest);
        last[rest.len()] = 0x80;
        let n = if rest.len() * 8 < 960 { 128 } else { 256 };
        last[n - 8..n].copy_from_slice(&total.to_le_bytes());
        self.block(&last[..128]);
        if n == 256 {
            self.block(&last[128..256]);
        }
        let mut out = [0u8; 64];
        for i in 0..8 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.p[8 + i].to_le_bytes());
        }
        out
    }
}

pub fn edonr512(data: &[u8]) -> [u8; 64] {
    EdonR::new().finish(data)
}

/// ZFS's salted Edon-R: the 32-byte salt grows into a 128-byte block
/// H(salt) || H(H(salt))[..64] fed first, then the data.
pub fn edonr512_salted(salt: &[u8; 32], data: &[u8]) -> [u8; 64] {
    let h1 = edonr512(salt);
    let h2 = edonr512(&h1);
    let mut st = EdonR::new();
    let mut first = [0u8; 128];
    first[..64].copy_from_slice(&h1);
    first[64..].copy_from_slice(&h2);
    st.block(&first);
    st.finish(data)
}

// ---- BLAKE3 (keyed hash) --------------------------------------------------------

const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const B3_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const KEYED_HASH: u32 = 16;

fn b3_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn b3_compress(cv: &[u32; 8], block: &[u8; 64], len: u32, counter: u64, flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        len,
        flags,
    ];
    for r in 0..7 {
        b3_g(&mut v, 0, 4, 8, 12, m[0], m[1]);
        b3_g(&mut v, 1, 5, 9, 13, m[2], m[3]);
        b3_g(&mut v, 2, 6, 10, 14, m[4], m[5]);
        b3_g(&mut v, 3, 7, 11, 15, m[6], m[7]);
        b3_g(&mut v, 0, 5, 10, 15, m[8], m[9]);
        b3_g(&mut v, 1, 6, 11, 12, m[10], m[11]);
        b3_g(&mut v, 2, 7, 8, 13, m[12], m[13]);
        b3_g(&mut v, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let old = m;
            for i in 0..16 {
                m[i] = old[B3_PERM[i]];
            }
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = v[i] ^ v[i + 8];
    }
    out
}

/// The last block of a chunk or parent, before its ROOT/non-root use.
struct B3Node {
    cv: [u32; 8],
    block: [u8; 64],
    len: u32,
    counter: u64,
    flags: u32,
}

impl B3Node {
    fn cv(&self) -> [u32; 8] {
        b3_compress(&self.cv, &self.block, self.len, self.counter, self.flags)
    }
    fn root(&self) -> [u8; 32] {
        let w = b3_compress(&self.cv, &self.block, self.len, 0, self.flags | ROOT);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&w[i].to_le_bytes());
        }
        out
    }
}

fn b3_chunk(key: &[u32; 8], chunk: &[u8], counter: u64, flags: u32) -> B3Node {
    let mut cv = *key;
    let nblocks = chunk.len().div_ceil(64).max(1);
    for i in 0..nblocks {
        let start = i * 64;
        let end = (start + 64).min(chunk.len());
        let mut block = [0u8; 64];
        block[..end - start].copy_from_slice(&chunk[start..end]);
        let mut f = flags;
        if i == 0 {
            f |= CHUNK_START;
        }
        let len = (end - start) as u32;
        if i == nblocks - 1 {
            return B3Node {
                cv,
                block,
                len,
                counter,
                flags: f | CHUNK_END,
            };
        }
        cv = b3_compress(&cv, &block, len, counter, f);
    }
    unreachable!()
}

fn b3_parent(key: &[u32; 8], l: &[u32; 8], r: &[u32; 8], flags: u32) -> B3Node {
    let mut block = [0u8; 64];
    for i in 0..8 {
        block[i * 4..i * 4 + 4].copy_from_slice(&l[i].to_le_bytes());
        block[32 + i * 4..32 + i * 4 + 4].copy_from_slice(&r[i].to_le_bytes());
    }
    B3Node {
        cv: *key,
        block,
        len: 64,
        counter: 0,
        flags: flags | PARENT,
    }
}

/// BLAKE3 keyed hash with a 32-byte output.
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut k = [0u32; 8];
    for (i, w) in k.iter_mut().enumerate() {
        *w = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let flags = KEYED_HASH;
    let nchunks = data.len().div_ceil(1024).max(1);
    if nchunks == 1 {
        return b3_chunk(&k, data, 0, flags).root();
    }
    // The chaining-value stack of the reference incremental hasher: after
    // chunk n (counting from 1), merge as many times as n has trailing zeros.
    let mut stack: Vec<[u32; 8]> = Vec::new();
    for c in 0..nchunks - 1 {
        let cv = b3_chunk(&k, &data[c * 1024..(c + 1) * 1024], c as u64, flags).cv();
        let mut cv = cv;
        let mut total = c as u64 + 1;
        while total & 1 == 0 {
            let left = stack.pop().unwrap();
            cv = b3_parent(&k, &left, &cv, flags).cv();
            total >>= 1;
        }
        stack.push(cv);
    }
    let last = nchunks - 1;
    let mut node = b3_chunk(&k, &data[last * 1024..], last as u64, flags);
    while let Some(left) = stack.pop() {
        node = b3_parent(&k, &left, &node.cv(), flags);
    }
    node.root()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn skein_known_answer() {
        // Skein-512-256 of the empty message (Skein 1.3 test vectors).
        assert_eq!(
            hex(&skein512_256(&[], b"")),
            "39ccc4554a8b31853b9de7a1fe638a24cce6b35a55f2431009e18780335d2621"
        );
    }
}
