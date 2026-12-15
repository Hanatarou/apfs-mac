//! crypto — the pure-Rust primitives shared by the encrypted-volume support
//! (fscrypt on ext4/F2FS, ZFS native encryption, APFS): AES-128/192/256,
//! XTS, CBC with ciphertext stealing (fscrypt names), GCM, CCM, HMAC, HKDF,
//! PBKDF2, the RFC 3394 key wrap, and for LUKS also Serpent, Twofish and
//! RIPEMD-160. SHA-2 comes from the `sha2` crate, SHA-1
//! is local. Everything is checked against the RFC/NIST known answers in
//! `tests/all/crypto_kat.rs`.
//!
//! This is a decryption/encryption tool for the user's OWN volumes, not a
//! general-purpose library: it is table-driven (not constant time) on purpose.
//! Secrets live in [`Secret`], which overwrites its bytes when dropped.

#[path = "crypto_aead.rs"]
pub mod aead;
#[path = "crypto_hash.rs"]
pub mod hash;
#[path = "crypto_wrap.rs"]
pub mod wrap;
#[path = "crypto_chacha.rs"]
pub mod chacha;
#[path = "crypto_modes.rs"]
pub mod modes;
#[path = "crypto_ripemd.rs"]
pub mod ripemd;
#[path = "crypto_serpent.rs"]
pub mod serpent;
#[path = "crypto_twofish.rs"]
pub mod twofish;

pub use serpent::Serpent;
pub use twofish::Twofish;

/// Errors of the primitives (bad key length, bad tag, bad size).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The key has a length the algorithm does not accept.
    KeyLength,
    /// The data length is not valid for the mode.
    DataLength,
    /// An authentication tag did not match (wrong key or damaged data).
    BadTag,
    /// The cipher mode is not the kind this place needs (a name cipher used
    /// for file contents, say).
    WrongMode,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CryptoError::KeyLength => "invalid key length",
            CryptoError::DataLength => "invalid data length",
            CryptoError::BadTag => "authentication failed",
            CryptoError::WrongMode => "cipher mode does not fit this use",
        })
    }
}

impl std::error::Error for CryptoError {}

/// Secret bytes (a passphrase, a key): overwritten with zeros when dropped.
/// `Debug` never prints the content.
#[derive(Clone, Default)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes the bytes.
    pub fn new(bytes: Vec<u8>) -> Secret {
        Secret(bytes)
    }
    /// Copies the bytes.
    pub fn from_slice(b: &[u8]) -> Secret {
        Secret(b.to_vec())
    }
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Number of bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// Overwrites `b` with zeros in a way the optimizer may not drop.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // A volatile-like barrier without `unsafe`: black_box keeps the store.
        *x = std::hint::black_box(0);
    }
    std::hint::black_box(&*b);
}

/// Overwrites 32-bit words with zeros (key schedules).
pub fn wipe_words(w: &mut [u32]) {
    for x in w.iter_mut() {
        *x = std::hint::black_box(0);
    }
    std::hint::black_box(&*w);
}

/// Parses a hexadecimal key ("0a1b..", spaces, colons and dashes ignored).
pub fn parse_hex(s: &str) -> Option<Secret> {
    let mut out = Vec::new();
    let mut hi: Option<u8> = None;
    for c in s.chars() {
        if c.is_whitespace() || c == ':' || c == '-' {
            continue;
        }
        let v = c.to_digit(16)? as u8;
        match hi.take() {
            None => hi = Some(v),
            Some(h) => out.push((h << 4) | v),
        }
    }
    if hi.is_some() || out.is_empty() {
        wipe(&mut out);
        return None;
    }
    Some(Secret(out))
}

// ---------------------------------------------------------------- AES ----

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    p
}

const fn make_sbox() -> ([u8; 256], [u8; 256]) {
    let mut s = [0u8; 256];
    let mut inv = [0u8; 256];
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        p = p ^ (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        s[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    let mut i = 0;
    while i < 256 {
        inv[s[i] as usize] = i as u8;
        i += 1;
    }
    (s, inv)
}

const SBOXES: ([u8; 256], [u8; 256]) = make_sbox();
const SBOX: [u8; 256] = SBOXES.0;
const INV_SBOX: [u8; 256] = SBOXES.1;

const fn make_te() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        t[i] = u32::from_be_bytes([gmul(s, 2), s, s, gmul(s, 3)]);
        i += 1;
    }
    t
}

const fn make_td() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = INV_SBOX[i];
        t[i] = u32::from_be_bytes([gmul(s, 14), gmul(s, 9), gmul(s, 13), gmul(s, 11)]);
        i += 1;
    }
    t
}

static TE: [u32; 256] = make_te();
static TD: [u32; 256] = make_td();

/// An expanded AES key (128, 192 or 256 bits).
#[derive(Clone)]
pub struct Aes {
    enc: [u32; 60],
    dec: [u32; 60],
    rounds: usize,
}

impl Drop for Aes {
    fn drop(&mut self) {
        self.enc = [0; 60];
        self.dec = [0; 60];
        std::hint::black_box(&self.enc);
        std::hint::black_box(&self.dec);
    }
}

impl Aes {
    /// Expands `key` (16, 24 or 32 bytes).
    pub fn new(key: &[u8]) -> Result<Aes, CryptoError> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err(CryptoError::KeyLength),
        };
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        let mut w = [0u32; 60];
        for i in 0..nk {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon = 1u8;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = sub_word(t.rotate_left(8)) ^ ((rcon as u32) << 24);
                rcon = gmul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                t = sub_word(t);
            }
            w[i] = w[i - nk] ^ t;
        }
        // Equivalent inverse cipher: round keys reversed, InvMixColumns on
        // the middle ones.
        let mut d = [0u32; 60];
        for r in 0..=rounds {
            for c in 0..4 {
                let mut v = w[4 * (rounds - r) + c];
                if r != 0 && r != rounds {
                    let b = v.to_be_bytes();
                    v = TD[SBOX[b[0] as usize] as usize]
                        ^ TD[SBOX[b[1] as usize] as usize].rotate_right(8)
                        ^ TD[SBOX[b[2] as usize] as usize].rotate_right(16)
                        ^ TD[SBOX[b[3] as usize] as usize].rotate_right(24);
                }
                d[4 * r + c] = v;
            }
        }
        Ok(Aes {
            enc: w,
            dec: d,
            rounds,
        })
    }

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, b: &mut [u8; 16]) {
        let k = &self.enc;
        let mut s = [0u32; 4];
        for c in 0..4 {
            s[c] = u32::from_be_bytes([b[4 * c], b[4 * c + 1], b[4 * c + 2], b[4 * c + 3]]) ^ k[c];
        }
        for r in 1..self.rounds {
            let mut t = [0u32; 4];
            for c in 0..4 {
                t[c] = TE[(s[c] >> 24) as usize]
                    ^ TE[((s[(c + 1) & 3] >> 16) & 255) as usize].rotate_right(8)
                    ^ TE[((s[(c + 2) & 3] >> 8) & 255) as usize].rotate_right(16)
                    ^ TE[(s[(c + 3) & 3] & 255) as usize].rotate_right(24)
                    ^ k[4 * r + c];
            }
            s = t;
        }
        let r = self.rounds;
        for c in 0..4 {
            let v = u32::from_be_bytes([
                SBOX[(s[c] >> 24) as usize],
                SBOX[((s[(c + 1) & 3] >> 16) & 255) as usize],
                SBOX[((s[(c + 2) & 3] >> 8) & 255) as usize],
                SBOX[(s[(c + 3) & 3] & 255) as usize],
            ]) ^ k[4 * r + c];
            b[4 * c..4 * c + 4].copy_from_slice(&v.to_be_bytes());
        }
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, b: &mut [u8; 16]) {
        let k = &self.dec;
        let mut s = [0u32; 4];
        for c in 0..4 {
            s[c] = u32::from_be_bytes([b[4 * c], b[4 * c + 1], b[4 * c + 2], b[4 * c + 3]]) ^ k[c];
        }
        for r in 1..self.rounds {
            let mut t = [0u32; 4];
            for c in 0..4 {
                t[c] = TD[(s[c] >> 24) as usize]
                    ^ TD[((s[(c + 3) & 3] >> 16) & 255) as usize].rotate_right(8)
                    ^ TD[((s[(c + 2) & 3] >> 8) & 255) as usize].rotate_right(16)
                    ^ TD[(s[(c + 1) & 3] & 255) as usize].rotate_right(24)
                    ^ k[4 * r + c];
            }
            s = t;
        }
        let r = self.rounds;
        for c in 0..4 {
            let v = u32::from_be_bytes([
                INV_SBOX[(s[c] >> 24) as usize],
                INV_SBOX[((s[(c + 3) & 3] >> 16) & 255) as usize],
                INV_SBOX[((s[(c + 2) & 3] >> 8) & 255) as usize],
                INV_SBOX[(s[(c + 1) & 3] & 255) as usize],
            ]) ^ k[4 * r + c];
            b[4 * c..4 * c + 4].copy_from_slice(&v.to_be_bytes());
        }
    }
}

fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

fn xor16(a: &mut [u8], b: &[u8]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

fn block(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&b[..16]);
    o
}

// ---------------------------------------------------------- ECB / CBC ----

/// AES-ECB decryption of whole blocks, in place.
pub fn ecb_decrypt(aes: &Aes, data: &mut [u8]) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    for c in data.chunks_exact_mut(16) {
        let mut b = block(c);
        aes.decrypt_block(&mut b);
        c.copy_from_slice(&b);
    }
    Ok(())
}

/// AES-ECB encryption of whole blocks, in place.
pub fn ecb_encrypt(aes: &Aes, data: &mut [u8]) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    for c in data.chunks_exact_mut(16) {
        let mut b = block(c);
        aes.encrypt_block(&mut b);
        c.copy_from_slice(&b);
    }
    Ok(())
}

/// AES-CBC encryption of whole blocks, in place.
pub fn cbc_encrypt(aes: &Aes, iv: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    let mut prev = *iv;
    for c in data.chunks_exact_mut(16) {
        let mut b = block(c);
        xor16(&mut b, &prev);
        aes.encrypt_block(&mut b);
        c.copy_from_slice(&b);
        prev = b;
    }
    Ok(())
}

/// AES-CBC decryption of whole blocks, in place.
pub fn cbc_decrypt(aes: &Aes, iv: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    let mut prev = *iv;
    for c in data.chunks_exact_mut(16) {
        let cur = block(c);
        let mut b = cur;
        aes.decrypt_block(&mut b);
        xor16(&mut b, &prev);
        c.copy_from_slice(&b);
        prev = cur;
    }
    Ok(())
}

/// CBC with ciphertext stealing, the CS3 variant of Linux `cts(cbc(aes))`
/// that fscrypt uses for file names: the last two blocks are always swapped,
/// the data may be any length from 16 bytes up. Encrypts in place.
pub fn cts_encrypt(aes: &Aes, iv: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
    let n = data.len();
    if n < 16 {
        return Err(CryptoError::DataLength);
    }
    if n == 16 {
        return cbc_encrypt(aes, iv, data);
    }
    let d = if n.is_multiple_of(16) { 16 } else { n % 16 };
    let full = n - d; // bytes before the last (possibly partial) block
    let mut padded = data[full..].to_vec();
    padded.resize(16, 0);
    // CBC over everything but the last block.
    cbc_encrypt(aes, iv, &mut data[..full])?;
    let prev = block(&data[full - 16..full]);
    let mut b = block(&padded);
    xor16(&mut b, &prev);
    aes.encrypt_block(&mut b); // C_m
    // Output: ... C_m (full) then C_{m-1} cut to d bytes.
    let cm1 = prev;
    data[full - 16..full].copy_from_slice(&b);
    data[full..].copy_from_slice(&cm1[..d]);
    Ok(())
}

/// Inverse of [`cts_encrypt`], in place.
pub fn cts_decrypt(aes: &Aes, iv: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
    let n = data.len();
    if n < 16 {
        return Err(CryptoError::DataLength);
    }
    if n == 16 {
        return cbc_decrypt(aes, iv, data);
    }
    let d = if n.is_multiple_of(16) { 16 } else { n % 16 };
    let full = n - d;
    // data[full-16..full] = C_m (full block), data[full..] = head of C_{m-1}.
    let mut dm = block(&data[full - 16..full]);
    aes.decrypt_block(&mut dm); // (P_m || 0) ^ C_{m-1}
    let mut cm1 = [0u8; 16];
    cm1[..d].copy_from_slice(&data[full..]);
    cm1[d..].copy_from_slice(&dm[d..]);
    let mut pm = dm;
    xor16(&mut pm, &cm1);
    // Rebuild: C_1..C_{m-2}, C_{m-1}, then CBC-decrypt the first m-1 blocks.
    data[full - 16..full].copy_from_slice(&cm1);
    cbc_decrypt(aes, iv, &mut data[..full])?;
    data[full..].copy_from_slice(&pm[..d]);
    Ok(())
}

// ---------------------------------------------------------------- XTS ----

/// AES-XTS (IEEE 1619) with the two keys of the usual combined key.
pub struct Xts {
    data: Aes,
    tweak: Aes,
}

impl Xts {
    /// `key` is the data key followed by the tweak key (32 bytes for
    /// AES-128-XTS, 64 for AES-256-XTS).
    pub fn new(key: &[u8]) -> Result<Xts, CryptoError> {
        if key.len() != 32 && key.len() != 64 {
            return Err(CryptoError::KeyLength);
        }
        let h = key.len() / 2;
        Ok(Xts {
            data: Aes::new(&key[..h])?,
            tweak: Aes::new(&key[h..])?,
        })
    }

    fn run(&self, tweak: &[u8; 16], data: &mut [u8], enc: bool) -> Result<(), CryptoError> {
        if !data.len().is_multiple_of(16) {
            // No ciphertext stealing: every user (fscrypt blocks, APFS
            // 512-byte units) works on whole 16-byte blocks.
            return Err(CryptoError::DataLength);
        }
        let mut t = *tweak;
        self.tweak.encrypt_block(&mut t);
        for c in data.chunks_exact_mut(16) {
            let mut b = block(c);
            xor16(&mut b, &t);
            if enc {
                self.data.encrypt_block(&mut b);
            } else {
                self.data.decrypt_block(&mut b);
            }
            xor16(&mut b, &t);
            c.copy_from_slice(&b);
            // t *= x in GF(2^128), little-endian.
            let carry = t[15] >> 7;
            for i in (1..16).rev() {
                t[i] = (t[i] << 1) | (t[i - 1] >> 7);
            }
            t[0] = (t[0] << 1) ^ if carry != 0 { 0x87 } else { 0 };
        }
        Ok(())
    }

    /// Encrypts one data unit; `tweak` is the 16-byte sector number
    /// (little-endian, as the callers build it).
    pub fn encrypt(&self, tweak: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
        self.run(tweak, data, true)
    }

    /// Decrypts one data unit.
    pub fn decrypt(&self, tweak: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
        self.run(tweak, data, false)
    }
}

/// A tweak made from a 64-bit unit number (little-endian, upper bytes zero).
pub fn tweak_from_u64(n: u64) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&n.to_le_bytes());
    t
}
