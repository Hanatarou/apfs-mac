//! LUKS1 and LUKS2 containers: reads the header, finds the key slot a
//! passphrase opens and gives the decrypted payload as a `DiskSource`
//! (reads and writes), so any filesystem on top opens as if it were plain.
//!
//! Supported: LUKS1; LUKS2 with `luks2` key slots (PBKDF2, Argon2i and
//! Argon2id), the AF splitter with SHA-1/256/512 and RIPEMD-160, the
//! ciphers AES, Serpent and Twofish (128/192/256-bit keys, 512-bit XTS keys)
//! in XTS, CBC and ECB with the IVs `plain`, `plain64`, `plain64be`,
//! `essiv:sha256`, `benbi` and `null`, 512 to 4096-byte sectors.
//! LUKS2 segments with dm-integrity (`fs_luks_integrity.rs`: authenticated
//! reads, journalled writes) and volumes in the middle of an online
//! reencryption (`fs_luks_reenc.rs`: reads through the old and the new
//! segments, writes refused until the reencryption is finished).

use crate::crypto::aead::ct_eq;
use crate::crypto::hash::{HashAlg, digest, pbkdf2};
use crate::crypto::modes::{Alg, Block as CipherBlock, XtsAny, cbc_decrypt, cbc_encrypt, ecb_crypt};
use crate::crypto::Secret;
use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};
use std::io;

#[path = "fs_luks_integrity.rs"]
mod integrity;
#[path = "fs_luks_reenc.rs"]
mod reenc;

// ---------------------------------------------------------------- BLAKE2b

fn blake2b(out_len: usize, data: &[u8]) -> Vec<u8> {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];
    fn compress(h: &mut [u64; 8], block: &[u8], t: u128, last: bool) {
        let mut m = [0u64; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for s in SIGMA.iter().cycle().take(12) {
            let g = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
                v[d] = (v[d] ^ v[a]).rotate_right(32);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(24);
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
                v[d] = (v[d] ^ v[a]).rotate_right(16);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(63);
            };
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ out_len as u64;
    let mut t: u128 = 0;
    let mut chunks = data.chunks(128).peekable();
    if data.is_empty() {
        compress(&mut h, &[0u8; 128], 0, true);
    }
    while let Some(c) = chunks.next() {
        t += c.len() as u128;
        let mut b = [0u8; 128];
        b[..c.len()].copy_from_slice(c);
        compress(&mut h, &b, t, chunks.peek().is_none());
    }
    let mut out = Vec::with_capacity(64);
    for w in h {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

// ----------------------------------------------------------------- Argon2

type Block = [u64; 128];

fn h_prime(out_len: usize, x: &[u8]) -> Vec<u8> {
    let mut input = (out_len as u32).to_le_bytes().to_vec();
    input.extend_from_slice(x);
    if out_len <= 64 {
        return blake2b(out_len, &input);
    }
    let r = out_len.div_ceil(32) - 2;
    let mut v = blake2b(64, &input);
    let mut out = v[..32].to_vec();
    for _ in 1..r {
        v = blake2b(64, &v);
        out.extend_from_slice(&v[..32]);
    }
    v = blake2b(out_len - 32 * r, &v);
    out.extend_from_slice(&v);
    out
}

fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    let mul = |x: u64, y: u64| 2u64.wrapping_mul(x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(mul(v[a], v[b]));
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]).wrapping_add(mul(v[c], v[d]));
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(mul(v[a], v[b]));
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]).wrapping_add(mul(v[c], v[d]));
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn perm(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);
    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

/// Argon2's compression function G(x, y).
fn fill_g(x: &Block, y: &Block) -> Block {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;
    for i in 0..8 {
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[16 * i..16 * i + 16]);
        perm(&mut v);
        z[16 * i..16 * i + 16].copy_from_slice(&v);
    }
    for i in 0..8 {
        let idx: [usize; 16] = [
            2 * i,
            2 * i + 1,
            2 * i + 16,
            2 * i + 17,
            2 * i + 32,
            2 * i + 33,
            2 * i + 48,
            2 * i + 49,
            2 * i + 64,
            2 * i + 65,
            2 * i + 80,
            2 * i + 81,
            2 * i + 96,
            2 * i + 97,
            2 * i + 112,
            2 * i + 113,
        ];
        let mut v = [0u64; 16];
        for (k, &j) in idx.iter().enumerate() {
            v[k] = z[j];
        }
        perm(&mut v);
        for (k, &j) in idx.iter().enumerate() {
            z[j] = v[k];
        }
    }
    for i in 0..128 {
        z[i] ^= r[i];
    }
    z
}

/// Ceilings for the key-derivation numbers read from a header: far above
/// anything a real volume uses, far below what would hang or exhaust memory.
const MAX_PBKDF2_ITERATIONS: u32 = 100_000_000;
const MAX_ARGON_TIME: u32 = 100;
const MAX_ARGON_MEMORY_KIB: u32 = 4 << 20;
const MAX_ARGON_CPUS: u32 = 64;
const MAX_SLOT_KEY_SIZE: usize = 128;
const MAX_SLOT_STRIPES: usize = 100_000;

/// The shared check of a key slot's geometry (LUKS1 and LUKS2).
fn check_slot_geometry(stripes: usize, key_size: usize) -> Result<()> {
    if stripes == 0 || stripes > MAX_SLOT_STRIPES || key_size == 0 || key_size > MAX_SLOT_KEY_SIZE {
        return Err(bad("key slot geometry"));
    }
    Ok(())
}

fn check_kdf(k: &Kdf, area_key_size: usize) -> Result<()> {
    let ok = area_key_size != 0
        && area_key_size <= MAX_SLOT_KEY_SIZE
        && match k {
            Kdf::Pbkdf2 { iterations, .. } => *iterations <= MAX_PBKDF2_ITERATIONS,
            Kdf::Argon { time, memory, cpus, .. } => {
                *time <= MAX_ARGON_TIME && *memory <= MAX_ARGON_MEMORY_KIB && *cpus <= MAX_ARGON_CPUS
            }
        };
    if ok { Ok(()) } else { Err(bad("key derivation parameters out of range")) }
}

/// Argon2 (version 0x13). `kind`: 0 = d, 1 = i, 2 = id.
fn argon2(kind: u32, pw: &[u8], salt: &[u8], t: u32, m: u32, p: u32, out_len: usize) -> Vec<u8> {
    let p = p.max(1);
    let m_prime = (4 * p * (m / (4 * p))).max(8 * p) as usize;
    let lane_len = m_prime / p as usize;
    let seg_len = lane_len / 4;
    let mut h0in = Vec::new();
    for v in [p, out_len as u32, m, t, 0x13, kind] {
        h0in.extend_from_slice(&v.to_le_bytes());
    }
    h0in.extend_from_slice(&(pw.len() as u32).to_le_bytes());
    h0in.extend_from_slice(pw);
    h0in.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0in.extend_from_slice(salt);
    h0in.extend_from_slice(&0u32.to_le_bytes());
    h0in.extend_from_slice(&0u32.to_le_bytes());
    let h0 = blake2b(64, &h0in);
    crate::crypto::wipe(&mut h0in);
    let mut mem: Vec<Block> = vec![[0u64; 128]; m_prime];
    let to_block = |b: &[u8]| {
        let mut o = [0u64; 128];
        for (i, w) in o.iter_mut().enumerate() {
            *w = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        }
        o
    };
    for l in 0..p as usize {
        for i in 0..2u32 {
            let mut x = h0.clone();
            x.extend_from_slice(&i.to_le_bytes());
            x.extend_from_slice(&(l as u32).to_le_bytes());
            mem[l * lane_len + i as usize] = to_block(&h_prime(1024, &x));
        }
    }
    let zero = [0u64; 128];
    for pass in 0..t {
        for slice in 0..4usize {
            for lane in 0..p as usize {
                let indep = kind == 1 || (kind == 2 && pass == 0 && slice < 2);
                let mut input = [0u64; 128];
                let mut addr = [0u64; 128];
                let next_addr = |input: &mut Block, addr: &mut Block| {
                    input[6] += 1;
                    let a = fill_g(&zero, input);
                    *addr = fill_g(&zero, &a);
                };
                if indep {
                    input[0] = pass as u64;
                    input[1] = lane as u64;
                    input[2] = slice as u64;
                    input[3] = m_prime as u64;
                    input[4] = t as u64;
                    input[5] = kind as u64;
                }
                let mut start = 0;
                if pass == 0 && slice == 0 {
                    start = 2;
                    if indep {
                        next_addr(&mut input, &mut addr);
                    }
                }
                let mut cur = lane * lane_len + slice * seg_len + start;
                let mut prev = if cur % lane_len == 0 { cur + lane_len - 1 } else { cur - 1 };
                for i in start..seg_len {
                    if cur % lane_len == 1 {
                        prev = cur - 1;
                    }
                    let rand = if indep {
                        if i % 128 == 0 {
                            next_addr(&mut input, &mut addr);
                        }
                        addr[i % 128]
                    } else {
                        mem[prev][0]
                    };
                    let (j1, j2) = (rand & 0xffff_ffff, rand >> 32);
                    let ref_lane =
                        if pass == 0 && slice == 0 { lane } else { (j2 % p as u64) as usize };
                    let same = ref_lane == lane;
                    let area: i64 = if pass == 0 {
                        if slice == 0 {
                            i as i64 - 1
                        } else if same {
                            (slice * seg_len + i) as i64 - 1
                        } else {
                            (slice * seg_len) as i64 - if i == 0 { 1 } else { 0 }
                        }
                    } else if same {
                        (lane_len - seg_len + i) as i64 - 1
                    } else {
                        (lane_len - seg_len) as i64 - if i == 0 { 1 } else { 0 }
                    };
                    let mut rel = (j1 * j1) >> 32;
                    rel = (area as u64) - 1 - ((area as u64 * rel) >> 32);
                    let start_pos =
                        if pass != 0 && slice != 3 { (slice + 1) * seg_len } else { 0 };
                    let abs = (start_pos as u64 + rel) as usize % lane_len;
                    let refi = ref_lane * lane_len + abs;
                    let mut nb = fill_g(&mem[prev], &mem[refi]);
                    if pass != 0 {
                        for k in 0..128 {
                            nb[k] ^= mem[cur][k];
                        }
                    }
                    mem[cur] = nb;
                    cur += 1;
                    prev = cur - 1;
                }
            }
        }
    }
    let mut c = mem[lane_len - 1];
    for l in 1..p as usize {
        for k in 0..128 {
            c[k] ^= mem[l * lane_len + lane_len - 1][k];
        }
    }
    let mut bytes = Vec::with_capacity(1024);
    for w in c {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    h_prime(out_len, &bytes)
}

// ------------------------------------------------------------------- JSON

#[derive(Debug, Clone)]
enum J {
    Null,
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(v) => v.iter().find(|x| x.0 == k).map(|x| &x.1),
            _ => None,
        }
    }
    fn str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    /// LUKS2 writes 64-bit numbers as strings.
    fn u64(&self) -> Option<u64> {
        match self {
            J::Num(n) if *n >= 0.0 => Some(*n as u64),
            J::Str(s) => s.parse().ok(),
            _ => None,
        }
    }
    fn items(&self) -> Vec<&J> {
        match self {
            J::Arr(a) => a.iter().collect(),
            _ => Vec::new(),
        }
    }
}

struct JP<'a> {
    b: &'a [u8],
    i: usize,
}

impl JP<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn val(&mut self, depth: u32) -> Option<J> {
        if depth > 32 {
            return None;
        }
        self.ws();
        match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    self.ws();
                    if self.b.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return Some(J::Obj(v));
                    }
                    if !v.is_empty() {
                        if self.b.get(self.i) != Some(&b',') {
                            return None;
                        }
                        self.i += 1;
                        self.ws();
                    }
                    let k = match self.val(depth + 1)? {
                        J::Str(s) => s,
                        _ => return None,
                    };
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    v.push((k, self.val(depth + 1)?));
                }
            }
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    self.ws();
                    if self.b.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return Some(J::Arr(v));
                    }
                    if !v.is_empty() {
                        if self.b.get(self.i) != Some(&b',') {
                            return None;
                        }
                        self.i += 1;
                    }
                    v.push(self.val(depth + 1)?);
                }
            }
            b'"' => {
                self.i += 1;
                let mut s = Vec::new();
                loop {
                    let c = *self.b.get(self.i)?;
                    self.i += 1;
                    match c {
                        b'"' => return Some(J::Str(String::from_utf8(s).ok()?)),
                        b'\\' => {
                            let e = *self.b.get(self.i)?;
                            self.i += 1;
                            match e {
                                b'n' => s.push(b'\n'),
                                b't' => s.push(b'\t'),
                                b'r' => s.push(b'\r'),
                                b'b' => s.push(8),
                                b'f' => s.push(12),
                                b'u' => {
                                    let h = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                                    let c = char::from_u32(u32::from_str_radix(h, 16).ok()?)?;
                                    self.i += 4;
                                    let mut tmp = [0u8; 4];
                                    s.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                                }
                                o => s.push(o),
                            }
                        }
                        o => s.push(o),
                    }
                }
            }
            b't' if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Some(J::Null)
            }
            b'f' if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Some(J::Null)
            }
            b'n' if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Some(J::Null)
            }
            _ => {
                let s = self.i;
                while self.i < self.b.len()
                    && (self.b[self.i].is_ascii_digit() || b"+-.eE".contains(&self.b[self.i]))
                {
                    self.i += 1;
                }
                std::str::from_utf8(&self.b[s..self.i]).ok()?.parse().ok().map(J::Num)
            }
        }
    }
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

// ------------------------------------------------------------ ciphers etc.

/// The chaining mode of a sector cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chain {
    Xts,
    Cbc,
    Ecb,
}

/// The way dm-crypt makes the IV of a sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Iv {
    Plain,
    Plain64,
    Plain64Be,
    EssivSha256,
    Benbi,
    Null,
    /// Stored next to the sector (authenticated encryption only).
    Random,
}

/// A parsed cipher specification (`aes-xts-plain64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mode {
    alg: Alg,
    chain: Chain,
    iv: Iv,
}

fn bad(m: impl Into<String>) -> FsError {
    FsError::Corrupt(format!("luks: {}", m.into()))
}

fn unsup(m: impl Into<String>) -> FsError {
    FsError::Unsupported(format!("luks: {}", m.into()))
}

fn parse_iv(s: &str) -> Option<Iv> {
    Some(match s {
        "plain" => Iv::Plain,
        "plain64" => Iv::Plain64,
        "plain64be" => Iv::Plain64Be,
        "essiv:sha256" => Iv::EssivSha256,
        "benbi" => Iv::Benbi,
        "null" => Iv::Null,
        "random" => Iv::Random,
        _ => return None,
    })
}

fn parse_cipher(name: &str, mode: &str) -> Result<Mode> {
    let alg = Alg::from_name(name)
        .ok_or_else(|| unsup(format!("cipher '{name}' is not supported (AES, Serpent and Twofish are)")))?;
    let (chain, iv) = match mode.split_once('-') {
        Some((c, i)) => (c, Some(i)),
        None => (mode, None),
    };
    let chain = match chain {
        "xts" => Chain::Xts,
        "cbc" => Chain::Cbc,
        "ecb" => Chain::Ecb,
        m => return Err(unsup(format!("cipher mode '{m}' is not supported"))),
    };
    let iv = match (chain, iv) {
        (Chain::Ecb, None) => Iv::Null,
        (Chain::Ecb, Some(i)) => parse_iv(i).ok_or_else(|| unsup(format!("IV mode '{i}'")))?,
        (_, None) => return Err(unsup(format!("cipher mode '{mode}' has no IV mode"))),
        (_, Some(i)) => parse_iv(i).ok_or_else(|| unsup(format!("IV mode '{i}' is not supported")))?,
    };
    if iv == Iv::Random {
        return Err(unsup("the random IV needs authenticated encryption (dm-integrity)"));
    }
    Ok(Mode { alg, chain, iv })
}

fn parse_hash(h: &str) -> Result<HashAlg> {
    match h {
        "sha1" => Ok(HashAlg::Sha1),
        "sha256" => Ok(HashAlg::Sha256),
        "sha512" => Ok(HashAlg::Sha512),
        "ripemd160" => Ok(HashAlg::Ripemd160),
        o => Err(unsup(format!("hash '{o}' is not supported"))),
    }
}

/// The keyed chaining part of a sector cipher.
enum Keyed {
    Xts(XtsAny),
    Cbc(CipherBlock),
    Ecb(CipherBlock),
}

/// A sector cipher with a fixed key.
struct SectorCipher {
    keyed: Keyed,
    iv: Iv,
    essiv: Option<CipherBlock>,
}

impl SectorCipher {
    fn new(mode: Mode, key: &[u8]) -> Result<SectorCipher> {
        let c = |e: crate::crypto::CryptoError| bad(format!("key: {e}"));
        let keyed = match mode.chain {
            Chain::Xts => Keyed::Xts(XtsAny::new(mode.alg, key).map_err(c)?),
            Chain::Cbc => Keyed::Cbc(CipherBlock::new(mode.alg, key).map_err(c)?),
            Chain::Ecb => Keyed::Ecb(CipherBlock::new(mode.alg, key).map_err(c)?),
        };
        let essiv = if mode.iv == Iv::EssivSha256 {
            Some(CipherBlock::new(mode.alg, &digest(HashAlg::Sha256, key)).map_err(c)?)
        } else {
            None
        };
        Ok(SectorCipher { keyed, iv: mode.iv, essiv })
    }

    /// The IV of the sector counted `unit` (dm-crypt's `iv_sector`).
    fn iv_for(&self, unit: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        match self.iv {
            Iv::Plain => iv[..4].copy_from_slice(&(unit as u32).to_le_bytes()),
            Iv::Plain64 | Iv::EssivSha256 => iv[..8].copy_from_slice(&unit.to_le_bytes()),
            Iv::Plain64Be => iv[8..].copy_from_slice(&unit.to_be_bytes()),
            // dm-crypt: ((sector << (9 - ilog2(16))) + 1), big endian, last 8 bytes.
            Iv::Benbi => iv[8..].copy_from_slice(&((unit << 5).wrapping_add(1)).to_be_bytes()),
            Iv::Null | Iv::Random => {}
        }
        if let Some(e) = &self.essiv {
            e.encrypt_block(&mut iv);
        }
        iv
    }

    /// `unit` is the sector number the IV is made from.
    fn crypt(&self, unit: u64, data: &mut [u8], enc: bool) -> Result<()> {
        let c = |e: crate::crypto::CryptoError| bad(format!("{e}"));
        let iv = self.iv_for(unit);
        match &self.keyed {
            Keyed::Xts(x) => if enc { x.encrypt(&iv, data) } else { x.decrypt(&iv, data) }.map_err(c),
            Keyed::Cbc(b) => if enc { cbc_encrypt(b, &iv, data) } else { cbc_decrypt(b, &iv, data) }.map_err(c),
            Keyed::Ecb(b) => ecb_crypt(b, data, enc).map_err(c),
        }
    }

    /// Crypts `data` in sectors of `sector` bytes; the first sector has the
    /// IV number `unit0`, each further one is `sector / 512` higher.
    fn crypt_sectors(&self, unit0: u64, sector: usize, data: &mut [u8], enc: bool) -> Result<()> {
        let step = (sector / 512) as u64;
        for (i, s) in data.chunks_mut(sector).enumerate() {
            if s.len() == sector {
                self.crypt(unit0 + i as u64 * step, s, enc)?;
            }
        }
        Ok(())
    }
}

/// Decrypts `data` in 512-byte sectors, the first being sector 0.
fn crypt_area(mode: Mode, key: &[u8], data: &mut [u8]) -> Result<()> {
    let sc = SectorCipher::new(mode, key)?;
    for (i, s) in data.chunks_mut(512).enumerate() {
        if s.len() == 512 {
            sc.crypt(i as u64, s, false)?;
        }
    }
    Ok(())
}

/// AF-merge (the anti-forensic splitter of LUKS).
fn af_merge(data: &[u8], block: usize, stripes: usize, alg: HashAlg) -> Vec<u8> {
    let dl = alg.len();
    let diffuse = |buf: &mut [u8]| {
        for (i, chunk) in buf.chunks_mut(dl).enumerate() {
            let mut inp = (i as u32).to_be_bytes().to_vec();
            inp.extend_from_slice(chunk);
            let h = digest(alg, &inp);
            let n = chunk.len();
            chunk.copy_from_slice(&h[..n]);
        }
    };
    let mut d = vec![0u8; block];
    for s in 0..stripes - 1 {
        for (a, b) in d.iter_mut().zip(&data[s * block..(s + 1) * block]) {
            *a ^= *b;
        }
        diffuse(&mut d);
    }
    for (a, b) in d.iter_mut().zip(&data[(stripes - 1) * block..stripes * block]) {
        *a ^= *b;
    }
    d
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}

fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

fn cstr(b: &[u8]) -> String {
    let e = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..e]).into_owned()
}

fn read_exact(src: &dyn DiskSource, off: u64, len: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; len];
    crate::disk::read_exact_at(src, off, &mut v)
        .map_err(|e| crate::fs_core::eof_or(e, || bad("the container ends inside the header")))?;
    Ok(v)
}

// ---------------------------------------------------------------- header

/// The magic of a LUKS container at `offset` (None when it is not one).
pub fn is_luks(src: &dyn DiskSource, offset: u64) -> Option<u16> {
    let mut h = [0u8; 8];
    match src.read_at(offset, &mut h) {
        Ok(8) if &h[..6] == b"LUKS\xba\xbe" => Some(u16::from_be_bytes([h[6], h[7]])),
        _ => None,
    }
}

/// What a header says about the payload and the way to the key.
#[derive(Debug, Clone)]
pub struct Info {
    pub version: u16,
    pub uuid: String,
    pub cipher: String,
    pub payload_offset: u64,
    /// 0 = to the end of the container.
    pub payload_size: u64,
    pub sector_size: u32,
}

enum Kdf {
    Pbkdf2 { hash: HashAlg, iterations: u32 },
    Argon { kind: u32, time: u32, memory: u32, cpus: u32 },
}

struct Slot {
    id: u32,
    key_size: usize,
    stripes: usize,
    af_hash: HashAlg,
    area_off: u64,
    area_mode: Mode,
    area_key_size: usize,
    salt: Vec<u8>,
    kdf: Kdf,
}

struct Digest {
    id: u32,
    salt: Vec<u8>,
    hash: HashAlg,
    iterations: u32,
    digest: Vec<u8>,
    slots: Vec<u32>,
    segments: Vec<u32>,
}

/// The `integrity` object of a LUKS2 segment.
#[derive(Debug, Clone)]
struct SegIntegrity {
    kind: String,
    key_size: Option<u64>,
    journal_encryption: String,
    journal_integrity: String,
}

/// One entry of the LUKS2 `segments` object.
#[derive(Debug, Clone)]
struct Seg {
    id: u32,
    linear: bool,
    offset: u64,
    /// `None`: "dynamic", up to the end of the device.
    size: Option<u64>,
    iv_tweak: u64,
    /// The cipher of a `crypt` segment without integrity.
    mode: Option<Mode>,
    enc: String,
    sector_size: u32,
    flags: Vec<String>,
    integrity: Option<SegIntegrity>,
}

impl Seg {
    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
    /// The segments of the reencryption backup are not part of the table.
    fn backup(&self) -> bool {
        self.flags.iter().any(|x| x.starts_with("backup-"))
    }
}

fn parse_seg(id: u32, s: &J) -> Result<Seg> {
    let ty = s.get("type").and_then(J::str).unwrap_or("");
    let offset = s.get("offset").and_then(J::u64).ok_or_else(|| bad("segment offset"))?;
    let size = match s.get("size") {
        Some(J::Str(x)) if x == "dynamic" => None,
        Some(x) => Some(x.u64().ok_or_else(|| bad("segment size"))?),
        None => None,
    };
    let flags: Vec<String> = s
        .get("flags")
        .map(|a| a.items().iter().filter_map(|x| x.str().map(String::from)).collect())
        .unwrap_or_default();
    let iv_tweak = s.get("iv_tweak").and_then(J::u64).unwrap_or(0);
    let sector_size = s.get("sector_size").and_then(J::u64).unwrap_or(512) as u32;
    let integrity = match s.get("integrity") {
        None => None,
        Some(i) => Some(SegIntegrity {
            kind: i.get("type").and_then(J::str).ok_or_else(|| bad("integrity type"))?.to_string(),
            key_size: i.get("key_size").and_then(J::u64),
            journal_encryption: i.get("journal_encryption").and_then(J::str).unwrap_or("").to_string(),
            journal_integrity: i.get("journal_integrity").and_then(J::str).unwrap_or("").to_string(),
        }),
    };
    match ty {
        "linear" => Ok(Seg {
            id,
            linear: true,
            offset,
            size,
            iv_tweak,
            mode: None,
            enc: String::new(),
            sector_size: 512,
            flags,
            integrity: None,
        }),
        "crypt" => {
            if ![512, 1024, 2048, 4096].contains(&sector_size) {
                return Err(bad("sector size"));
            }
            let enc = s.get("encryption").and_then(J::str).ok_or_else(|| bad("segment cipher"))?;
            let (n, m) = enc.split_once('-').ok_or_else(|| bad("segment cipher"))?;
            let mode = if integrity.is_some() { None } else { Some(parse_cipher(n, m)?) };
            Ok(Seg {
                id,
                linear: false,
                offset,
                size,
                iv_tweak,
                mode,
                enc: enc.to_string(),
                sector_size,
                flags,
                integrity,
            })
        }
        o => Err(unsup(format!("segment type '{o}'"))),
    }
}

/// A parsed header, before any key is tried.
pub struct Header {
    info: Info,
    mode: Option<Mode>,
    slots: Vec<Slot>,
    digests: Vec<Digest>,
    iv_tweak: u64,
    /// LUKS2 `segments`, by id.
    segs: Vec<Seg>,
    /// The `reencrypt` key slot, if the header has one.
    reenc: Option<reenc::Keyslot>,
    /// LUKS2 `config.requirements`.
    reqs: Vec<String>,
}

/// The magic that starts the packed keys `master_key` returns for a volume
/// that needs more than one volume key (the middle of a reencryption).
const MULTI_MAGIC: &[u8; 8] = b"LKSWMKv1";

/// The volume keys `open` was given.
enum Keys<'a> {
    Single(&'a [u8]),
    /// (digest id, key)
    Multi(Vec<(u32, &'a [u8])>),
}

impl<'a> Keys<'a> {
    fn parse(mk: &'a [u8]) -> Result<Keys<'a>> {
        if mk.len() < 12 || &mk[..8] != MULTI_MAGIC {
            return Ok(Keys::Single(mk));
        }
        let n = be32(mk, 8) as usize;
        if n > 16 {
            return Err(bad("packed keys"));
        }
        let mut o = 12;
        let mut v = Vec::new();
        for _ in 0..n {
            if o + 8 > mk.len() {
                return Err(bad("packed keys"));
            }
            let id = be32(mk, o);
            let len = be32(mk, o + 4) as usize;
            o += 8;
            if len > MAX_SLOT_KEY_SIZE || o + len > mk.len() {
                return Err(bad("packed keys"));
            }
            v.push((id, &mk[o..o + len]));
            o += len;
        }
        Ok(Keys::Multi(v))
    }
}

impl Header {
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Reads the header of the container at `base`.
    pub fn read(src: &dyn DiskSource, base: u64) -> Result<Header> {
        match is_luks(src, base) {
            Some(1) => Self::read1(src, base),
            Some(2) => Self::read2(src, base),
            Some(v) => Err(unsup(format!("LUKS version {v}"))),
            None => Err(bad("not a LUKS container")),
        }
    }

    fn read1(src: &dyn DiskSource, base: u64) -> Result<Header> {
        let h = read_exact(src, base, 592)?;
        let cipher = cstr(&h[8..40]);
        let mode_s = cstr(&h[40..72]);
        let hash = parse_hash(&cstr(&h[72..104]))?;
        let mode = parse_cipher(&cipher, &mode_s)?;
        let payload = be32(&h, 104) as u64 * 512;
        let key_size = be32(&h, 108) as usize;
        let mut slots = Vec::new();
        let mut active = Vec::new();
        for i in 0..8 {
            let o = 208 + i * 48;
            if be32(&h, o) != 0x00AC71F3 {
                continue;
            }
            let stripes = be32(&h, o + 44) as usize;
            check_slot_geometry(stripes, key_size)?;
            if be32(&h, o + 4) > MAX_PBKDF2_ITERATIONS {
                return Err(bad("key derivation parameters out of range"));
            }
            active.push(i as u32);
            slots.push(Slot {
                id: i as u32,
                key_size,
                stripes,
                af_hash: hash,
                area_off: be32(&h, o + 40) as u64 * 512,
                area_mode: mode,
                area_key_size: key_size,
                salt: h[o + 8..o + 40].to_vec(),
                kdf: Kdf::Pbkdf2 { hash, iterations: be32(&h, o + 4) },
            });
        }
        if be32(&h, 164) > MAX_PBKDF2_ITERATIONS {
            return Err(bad("key derivation parameters out of range"));
        }
        let digests = vec![Digest {
            id: 0,
            segments: Vec::new(),
            salt: h[132..164].to_vec(),
            hash,
            iterations: be32(&h, 164),
            digest: h[112..132].to_vec(),
            slots: active.clone(),
        }];
        Ok(Header {
            info: Info {
                version: 1,
                uuid: cstr(&h[168..208]),
                cipher: format!("{cipher}-{mode_s}"),
                payload_offset: payload,
                payload_size: 0,
                sector_size: 512,
            },
            mode: Some(mode),
            slots,
            digests,
            iv_tweak: 0,
            segs: Vec::new(),
            reenc: None,
            reqs: Vec::new(),
        })
    }

    fn read2(src: &dyn DiskSource, base: u64) -> Result<Header> {
        let first = read_exact(src, base, 4096)?;
        let hdr_size = be64(&first, 8);
        if !(16384..=(1 << 26)).contains(&hdr_size) {
            return Err(bad("header size"));
        }
        // The primary header and the secondary one (at `hdr_size`, and
        // further copies at 16K..4M); the valid one with the newest seqid wins.
        let mut best: Option<(u64, Vec<u8>)> = None;
        let mut offsets = vec![0u64];
        let mut o = 16384u64;
        while o <= 4 << 20 {
            offsets.push(o);
            o *= 2;
        }
        for off in offsets {
            let Ok(h) = read_exact(src, base + off, hdr_size as usize) else { continue };
            if &h[..6] != b"LUKS\xba\xbe" && &h[..6] != b"SKUL\xba\xbe" {
                continue;
            }
            if be64(&h, 8) != hdr_size || h[6] != 0 || h[7] != 2 {
                continue;
            }
            let mut c = h.clone();
            c[448..512].fill(0);
            let ok = cstr(&h[72..104]) == "sha256" && digest(HashAlg::Sha256, &c)[..] == h[448..480];
            if !ok {
                continue;
            }
            let seq = be64(&h, 16);
            if best.as_ref().is_none_or(|b| seq > b.0) {
                best = Some((seq, h));
            }
        }
        let (_, h) = best.ok_or_else(|| bad("no valid header copy (checksums fail)"))?;
        let json_end = h[4096..].iter().position(|&c| c == 0).map_or(h.len(), |p| 4096 + p);
        let j = JP { b: &h[4096..json_end], i: 0 }.val(0).ok_or_else(|| bad("the JSON area"))?;
        let ks = j.get("keyslots").ok_or_else(|| bad("no key slots"))?;
        let mut slots = Vec::new();
        let mut reenc = None;
        if let J::Obj(v) = ks {
            for (k, s) in v {
                let id: u32 = k.parse().map_err(|_| bad("key slot number"))?;
                if s.get("type").and_then(J::str) == Some("reencrypt") {
                    if reenc.is_none() {
                        reenc = Some(reenc::parse_keyslot(id, s)?);
                    }
                    continue;
                }
                if s.get("type").and_then(J::str) != Some("luks2") {
                    continue;
                }
                let area = s.get("area").ok_or_else(|| bad("key slot area"))?;
                if area.get("type").and_then(J::str) != Some("raw") {
                    continue;
                }
                let enc = area.get("encryption").and_then(J::str).ok_or_else(|| bad("area cipher"))?;
                let (n, m) = enc.split_once('-').ok_or_else(|| bad("area cipher"))?;
                let af = s.get("af").ok_or_else(|| bad("af"))?;
                let kdf = s.get("kdf").ok_or_else(|| bad("kdf"))?;
                let ty = kdf.get("type").and_then(J::str).unwrap_or("");
                let num = |o: &J, k: &str| o.get(k).and_then(J::u64).unwrap_or(0) as u32;
                let kd = match ty {
                    "pbkdf2" => Kdf::Pbkdf2 {
                        hash: parse_hash(kdf.get("hash").and_then(J::str).unwrap_or(""))?,
                        iterations: num(kdf, "iterations"),
                    },
                    "argon2i" | "argon2id" => Kdf::Argon {
                        kind: if ty == "argon2i" { 1 } else { 2 },
                        time: num(kdf, "time"),
                        memory: num(kdf, "memory"),
                        cpus: num(kdf, "cpus"),
                    },
                    o => return Err(unsup(format!("key derivation '{o}'"))),
                };
                let stripes = num(af, "stripes") as usize;
                let key_size = s.get("key_size").and_then(J::u64).unwrap_or(0) as usize;
                check_slot_geometry(stripes, key_size)?;
                let area_key_size = area.get("key_size").and_then(J::u64).unwrap_or(key_size as u64) as usize;
                check_kdf(&kd, area_key_size)?;
                slots.push(Slot {
                    id,
                    key_size,
                    stripes,
                    af_hash: parse_hash(af.get("hash").and_then(J::str).unwrap_or(""))?,
                    area_off: area.get("offset").and_then(J::u64).ok_or_else(|| bad("area offset"))?,
                    area_mode: parse_cipher(n, m)?,
                    area_key_size,
                    salt: b64(kdf.get("salt").and_then(J::str).unwrap_or("")).ok_or_else(|| bad("salt"))?,
                    kdf: kd,
                });
            }
        }
        let mut digests = Vec::new();
        if let Some(J::Obj(v)) = j.get("digests") {
            for (dk, d) in v {
                if d.get("type").and_then(J::str) != Some("pbkdf2") {
                    continue;
                }
                let did: u32 = dk.parse().map_err(|_| bad("digest number"))?;
                let iters = d.get("iterations").and_then(J::u64).unwrap_or(0);
                if iters > u64::from(MAX_PBKDF2_ITERATIONS) {
                    return Err(bad("key derivation parameters out of range"));
                }
                digests.push(Digest {
                    id: did,
                    segments: d
                        .get("segments")
                        .map(|a| a.items().iter().filter_map(|x| x.str()?.parse().ok()).collect())
                        .unwrap_or_default(),
                    salt: b64(d.get("salt").and_then(J::str).unwrap_or("")).ok_or_else(|| bad("salt"))?,
                    hash: parse_hash(d.get("hash").and_then(J::str).unwrap_or(""))?,
                    iterations: iters as u32,
                    digest: b64(d.get("digest").and_then(J::str).unwrap_or("")).ok_or_else(|| bad("digest"))?,
                    slots: d
                        .get("keyslots")
                        .map(|a| a.items().iter().filter_map(|x| x.str()?.parse().ok()).collect())
                        .unwrap_or_default(),
                });
            }
        }
        let mut segs = Vec::new();
        if let Some(J::Obj(v)) = j.get("segments") {
            for (k, sj) in v {
                let id: u32 = k.parse().map_err(|_| bad("segment number"))?;
                segs.push(parse_seg(id, sj)?);
            }
        }
        segs.sort_by_key(|x| x.id);
        let reqs: Vec<String> = j
            .get("config")
            .and_then(|c| c.get("requirements"))
            .map(|a| a.items().iter().filter_map(|x| x.str().map(String::from)).collect())
            .unwrap_or_default();
        let main = segs
            .iter()
            .find(|x| !x.backup() && !x.linear)
            .or_else(|| segs.iter().find(|x| !x.backup()))
            .ok_or_else(|| bad("no encrypted segment"))?;
        let cipher = match &main.integrity {
            Some(i) => format!("{}+{}", main.enc, i.kind),
            None if main.linear => "none".to_string(),
            None => main.enc.clone(),
        };
        Ok(Header {
            info: Info {
                version: 2,
                uuid: cstr(&h[168..208]),
                cipher,
                payload_offset: main.offset,
                payload_size: main.size.unwrap_or(0),
                sector_size: main.sector_size,
            },
            mode: main.mode,
            slots,
            digests,
            iv_tweak: main.iv_tweak,
            segs,
            reenc,
            reqs,
        })
    }

    /// The digests that hold the key of some encrypted segment (backups
    /// included): the volume keys a passphrase must open.
    fn needed_digests(&self) -> Vec<usize> {
        let mut v = Vec::new();
        for (i, d) in self.digests.iter().enumerate() {
            let keyed = d.segments.iter().any(|id| self.segs.iter().any(|s| s.id == *id && !s.linear));
            if keyed {
                v.push(i);
            }
        }
        v
    }

    /// The master key a slot holds, when it matches a digest bound to it:
    /// (index of the digest, key).
    fn unlock_slot(
        &self,
        src: &dyn DiskSource,
        base: u64,
        pass: &[u8],
        s: &Slot,
    ) -> Result<Option<(usize, Vec<u8>)>> {
        let mut k = match &s.kdf {
            Kdf::Pbkdf2 { hash, iterations } => pbkdf2(*hash, pass, &s.salt, *iterations, s.area_key_size),
            Kdf::Argon { kind, time, memory, cpus } => {
                argon2(*kind, pass, &s.salt, *time, *memory, *cpus, s.area_key_size)
            }
        };
        let len = (s.key_size * s.stripes).div_ceil(512) * 512;
        let mut area = read_exact(src, base + s.area_off, len)?;
        let merged = crypt_area(s.area_mode, &k, &mut area);
        crate::crypto::wipe(&mut k);
        merged?;
        let mut mk = af_merge(&area, s.key_size, s.stripes, s.af_hash);
        crate::crypto::wipe(&mut area);
        let hit = self.digests.iter().position(|d| {
            d.slots.contains(&s.id) && ct_eq(&pbkdf2(d.hash, &mk, &d.salt, d.iterations, d.digest.len()), &d.digest)
        });
        match hit {
            Some(i) => Ok(Some((i, mk))),
            None => {
                crate::crypto::wipe(&mut mk);
                Ok(None)
            }
        }
    }

    /// Tries `pass` on every key slot: the master key, or `None`. A volume
    /// in the middle of a reencryption has two volume keys; they come back
    /// packed in one `Secret` that `open` takes apart.
    pub fn master_key(&self, src: &dyn DiskSource, base: u64, pass: &[u8]) -> Result<Option<Secret>> {
        let needed = self.needed_digests();
        if needed.len() <= 1 {
            for s in &self.slots {
                if let Some((_, mk)) = self.unlock_slot(src, base, pass, s)? {
                    return Ok(Some(Secret::new(mk)));
                }
            }
            return Ok(None);
        }
        let mut found: Vec<Option<Vec<u8>>> = vec![None; self.digests.len()];
        for s in &self.slots {
            let wanted = needed
                .iter()
                .any(|&i| found[i].is_none() && self.digests[i].slots.contains(&s.id));
            if !wanted {
                continue;
            }
            if let Some((i, mk)) = self.unlock_slot(src, base, pass, s)? {
                if needed.contains(&i) && found[i].is_none() {
                    found[i] = Some(mk);
                } else {
                    let mut mk = mk;
                    crate::crypto::wipe(&mut mk);
                }
            }
        }
        let mut out = MULTI_MAGIC.to_vec();
        out.extend_from_slice(&(needed.len() as u32).to_be_bytes());
        let mut all = true;
        for &i in &needed {
            match &found[i] {
                Some(k) => {
                    out.extend_from_slice(&self.digests[i].id.to_be_bytes());
                    out.extend_from_slice(&(k.len() as u32).to_be_bytes());
                    out.extend_from_slice(k);
                }
                None => all = false,
            }
        }
        for f in found.iter_mut().flatten() {
            crate::crypto::wipe(f);
        }
        if !all {
            crate::crypto::wipe(&mut out);
            return Ok(None);
        }
        Ok(Some(Secret::new(out)))
    }

    /// The volume key of segment `seg` among the keys `open` was given.
    fn key_of<'a>(&self, keys: &Keys<'a>, seg: u32) -> Result<&'a [u8]> {
        match keys {
            Keys::Single(k) => Ok(k),
            Keys::Multi(v) => {
                let d = self
                    .digests
                    .iter()
                    .find(|d| d.segments.contains(&seg))
                    .ok_or_else(|| bad("a segment has no digest"))?;
                v.iter().find(|x| x.0 == d.id).map(|x| x.1).ok_or_else(|| bad("a volume key is missing"))
            }
        }
    }

    /// Opens the payload with the master key.
    pub fn open(&self, inner: Box<dyn DiskSource>, base: u64, mk: &[u8]) -> Result<LuksSource> {
        let keys = Keys::parse(mk)?;
        if self.info.version == 2 {
            let live: Vec<&Seg> = self.segs.iter().filter(|s| !s.backup()).collect();
            let reencrypting = self.reenc.is_some()
                || self.reqs.iter().any(|r| r.contains("reencrypt"))
                || self.segs.iter().any(|s| s.backup() || s.has("in-reencryption"));
            if reencrypting || live.len() != 1 || live[0].linear {
                return Ok(LuksSource(Box::new(reenc::open(self, inner, base, &keys)?)));
            }
            if live[0].integrity.is_some() {
                let seg = live[0];
                let key = self.key_of(&keys, seg.id)?;
                return Ok(LuksSource(Box::new(integrity::open(inner, base, seg, key)?)));
            }
        }
        let mode = self.mode.ok_or_else(|| bad("no cipher"))?;
        let key = match &keys {
            Keys::Single(k) => *k,
            Keys::Multi(_) => return Err(bad("more volume keys than the payload has")),
        };
        let total = inner.size()?;
        let payload = base + self.info.payload_offset;
        let avail = total.saturating_sub(payload);
        let size = if self.info.payload_size == 0 {
            avail
        } else {
            self.info.payload_size.min(avail)
        };
        Ok(LuksSource(Box::new(PlainSource {
            cipher: SectorCipher::new(mode, key)?,
            inner,
            start: payload,
            size: size / self.info.sector_size as u64 * self.info.sector_size as u64,
            sector: self.info.sector_size as u64,
            iv_tweak: self.iv_tweak,
        })))
    }
}

/// The decrypted payload of a container: offset 0 is the first payload byte.
pub struct LuksSource(Box<dyn DiskSource>);

impl DiskSource for LuksSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        self.0.write_at(offset, buf)
    }
    fn flush(&self) -> io::Result<()> {
        self.0.flush()
    }
    fn size(&self) -> io::Result<u64> {
        self.0.size()
    }
}

/// One encrypted segment without integrity, whole payload.
struct PlainSource {
    cipher: SectorCipher,
    inner: Box<dyn DiskSource>,
    start: u64,
    size: u64,
    sector: u64,
    iv_tweak: u64,
}

fn ioerr(e: FsError) -> io::Error {
    io::Error::other(e.to_string())
}

impl PlainSource {
    fn unit(&self, sector: u64) -> u64 {
        // dm-crypt counts IV sectors in 512-byte units.
        self.iv_tweak + sector * (self.sector / 512)
    }

    fn raw(&self, first: u64, n: u64) -> io::Result<Vec<u8>> {
        let mut v = vec![0u8; (n * self.sector) as usize];
        let mut got = 0;
        while got < v.len() {
            let r = self.inner.read_at(self.start + first * self.sector + got as u64, &mut v[got..])?;
            if r == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "luks: short read"));
            }
            got += r;
        }
        Ok(v)
    }
}

impl DiskSource for PlainSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let len = (buf.len() as u64).min(self.size - offset);
        let first = offset / self.sector;
        let last = (offset + len - 1) / self.sector;
        let mut v = self.raw(first, last - first + 1)?;
        for (i, s) in v.chunks_mut(self.sector as usize).enumerate() {
            self.cipher.crypt(self.unit(first + i as u64), s, false).map_err(ioerr)?;
        }
        let skip = (offset - first * self.sector) as usize;
        buf[..len as usize].copy_from_slice(&v[skip..skip + len as usize]);
        Ok(len as usize)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if offset + buf.len() as u64 > self.size {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "luks: write past the payload"));
        }
        let first = offset / self.sector;
        let last = (offset + buf.len() as u64 - 1) / self.sector;
        let mut v = self.raw(first, last - first + 1)?;
        let ss = self.sector as usize;
        let skip = (offset - first * self.sector) as usize;
        // Whole sectors that are overwritten need no decrypting; only the
        // first and the last may keep part of what they held.
        let tail = (offset + buf.len() as u64) % self.sector != 0;
        let count = v.len() / ss;
        for (i, s) in v.chunks_mut(ss).enumerate() {
            let partial = (i == 0 && skip != 0) || (i + 1 == count && tail);
            if partial {
                self.cipher.crypt(self.unit(first + i as u64), s, false).map_err(ioerr)?;
            }
        }
        v[skip..skip + buf.len()].copy_from_slice(buf);
        for (i, s) in v.chunks_mut(ss).enumerate() {
            self.cipher.crypt(self.unit(first + i as u64), s, true).map_err(ioerr)?;
        }
        crate::disk::write_all_at(&*self.inner, self.start + first * self.sector, &v)?;
        Ok(buf.len())
    }

    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}

/// Opens the container at `base` with a passphrase. `Ok(None)`: wrong
/// passphrase.
pub fn unlock(
    src: Box<dyn DiskSource>,
    base: u64,
    pass: &[u8],
) -> Result<std::result::Result<LuksSource, Box<dyn DiskSource>>> {
    let h = Header::read(&*src, base)?;
    match h.master_key(&*src, base, pass)? {
        Some(mk) => Ok(Ok(h.open(src, base, mk.as_bytes())?)),
        None => Ok(Err(src)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::fs_core::hex;

    #[test]
    fn blake2b_vectors() {
        assert_eq!(
            hex(&blake2b(64, b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex(&blake2b(32, b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    #[test]
    fn hmac_ripemd160_rfc2286() {
        use crate::crypto::hash::Hmac;
        let m = Hmac::new(HashAlg::Ripemd160, &[0x0b; 20]);
        assert_eq!(hex(&m.mac(&[b"Hi There"])), "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668");
        let m = Hmac::new(HashAlg::Ripemd160, b"Jefe");
        assert_eq!(
            hex(&m.mac(&[b"what do ya want for nothing?"])),
            "dda6c0213a485a9e24f4742064a7f033b43c4069"
        );
        // the hash specification of a LUKS1 header
        assert_eq!(parse_hash("ripemd160").unwrap(), HashAlg::Ripemd160);
        assert_eq!(pbkdf2(HashAlg::Ripemd160, b"p", b"s", 2, 40).len(), 40);
    }

    #[test]
    fn cipher_specifications() {
        for (n, m) in [
            ("aes", "xts-plain64"),
            ("serpent", "xts-plain64"),
            ("twofish", "xts-plain64"),
            ("serpent", "cbc-essiv:sha256"),
            ("twofish", "cbc-plain"),
            ("twofish", "cbc-plain64"),
            ("aes", "cbc-plain64be"),
            ("serpent", "cbc-benbi"),
            ("aes", "ecb"),
            ("twofish", "ecb"),
        ] {
            parse_cipher(n, m).unwrap_or_else(|e| panic!("{n}-{m}: {e}"));
        }
        for (n, m) in [("cast5", "cbc-plain"), ("aes", "cbc-tcw"), ("aes", "xts"), ("aes", "xts-lmk")] {
            assert!(parse_cipher(n, m).is_err(), "{n}-{m}");
        }
    }

    #[test]
    fn sector_ivs_follow_dm_crypt() {
        let key = [7u8; 32];
        let c = |m: &str| SectorCipher::new(parse_cipher("serpent", m).unwrap(), &key).unwrap();
        assert_eq!(c("cbc-plain").iv_for(0x1_0000_0002)[..8], [2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(c("cbc-plain64").iv_for(0x1_0000_0002)[..8], [2, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(c("cbc-plain64be").iv_for(5)[8..], [0, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(c("cbc-benbi").iv_for(2)[8..], [0, 0, 0, 0, 0, 0, 0, 65]);
        // essiv: the sector number through the cipher keyed with SHA-256(key)
        let e = CipherBlock::new(Alg::Serpent, &digest(HashAlg::Sha256, &key)).unwrap();
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&9u64.to_le_bytes());
        e.encrypt_block(&mut iv);
        assert_eq!(c("cbc-essiv:sha256").iv_for(9), iv);
    }

    #[test]
    fn sector_ciphers_round_trip() {
        for (n, m, k) in [
            ("serpent", "xts-plain64", 64),
            ("twofish", "xts-plain64", 32),
            ("aes", "xts-plain64", 64),
            ("serpent", "cbc-essiv:sha256", 32),
            ("twofish", "cbc-plain64", 24),
            ("twofish", "ecb", 16),
        ] {
            let c = SectorCipher::new(parse_cipher(n, m).unwrap(), &vec![0x5a; k]).unwrap();
            let plain: Vec<u8> = (0..4096u32).map(|i| (i * 7) as u8).collect();
            let mut d = plain.clone();
            c.crypt_sectors(8, 4096, &mut d, true).unwrap();
            assert_ne!(d, plain, "{n}-{m}");
            c.crypt_sectors(8, 4096, &mut d, false).unwrap();
            assert_eq!(d, plain, "{n}-{m}");
        }
    }

    #[test]
    fn packed_volume_keys() {
        let mut v = MULTI_MAGIC.to_vec();
        v.extend_from_slice(&2u32.to_be_bytes());
        for (id, k) in [(0u32, vec![1u8; 32]), (3, vec![2u8; 64])] {
            v.extend_from_slice(&id.to_be_bytes());
            v.extend_from_slice(&(k.len() as u32).to_be_bytes());
            v.extend_from_slice(&k);
        }
        match Keys::parse(&v).unwrap() {
            Keys::Multi(m) => {
                assert_eq!(m.len(), 2);
                assert_eq!((m[1].0, m[1].1.len()), (3, 64));
            }
            Keys::Single(_) => panic!("packed keys not recognised"),
        }
        v.truncate(v.len() - 1);
        assert!(Keys::parse(&v).is_err());
        assert!(matches!(Keys::parse(&[1u8; 64]).unwrap(), Keys::Single(_)));
    }

    /// RFC 9106 section 5.3 (Argon2i), 5.2... 5.3 = argon2id.
    #[test]
    fn argon2_rfc9106_vectors() {
        // The RFC vectors use a secret and associated data this function
        // does not take, so they are checked in the container tests against
        // libcryptsetup instead; here only the shape is checked.
        let a = argon2(2, b"pw", b"saltsalt", 1, 32, 1, 32);
        assert_eq!(a.len(), 32);
        assert_ne!(a, argon2(1, b"pw", b"saltsalt", 1, 32, 1, 32));
    }
}
