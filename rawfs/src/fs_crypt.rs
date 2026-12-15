//! fs_crypt — fscrypt (encryption policy v1 and v2) shared by the ext4 and
//! F2FS engines: the on-disk context, the key derivation of the kernel
//! (`fs/crypto/keysetup*.c`), the content and file name ciphers and the key
//! ring the user fills by unlocking.
//!
//! Supported: contents AES-256-XTS and AES-128-CBC-ESSIV, names
//! AES-256-CBC-CTS and AES-128-CBC-CTS, v1 policies (per-file AES-ECB key
//! derivation) and v2 policies (HKDF-SHA512, with the IV_INO_LBLK_64/32
//! flags). Not supported, and refused with a message: Adiantum, HCTR2, SM4
//! and the DIRECT_KEY flag (they all need Adiantum). Writing: with the key
//! supplied, an engine can make new entries inside an encrypted folder (new
//! nonce, same policy), encrypt their names and contents and re-encrypt a
//! name that moves between folders.

use crate::fs_core::hex;
use crate::crypto::hash::{HashAlg, digest, hkdf_expand, hmac};
use crate::crypto::{
    Aes, CryptoError, Secret, Xts, cbc_decrypt, cbc_encrypt, cts_decrypt, cts_encrypt,
    ecb_encrypt, parse_hex,
};
use crate::fs_core::{FsError, Result};
use crate::fs_core::{LockedPart, SecretKind};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Extended attribute index and name that hold the context (both engines).
pub const XATTR_INDEX: u8 = 9;
/// Name of the context attribute.
pub const XATTR_NAME: &[u8] = b"c";

const MODE_XTS: u8 = 1;
const MODE_CTS256: u8 = 4;
const MODE_CBC128: u8 = 5;
const MODE_CTS128: u8 = 6;
const F_DIRECT: u8 = 0x04;
const F_INO64: u8 = 0x08;
const F_INO32: u8 = 0x10;

/// The encryption context stored in the extended attribute of an inode.
#[derive(Debug, Clone)]
pub struct Context {
    /// Policy version: 1 or 2.
    pub version: u8,
    /// Mode of the file contents.
    pub contents: u8,
    /// Mode of the file names (and symlink targets).
    pub names: u8,
    /// Policy flags.
    pub flags: u8,
    /// log2 of the data unit size (v2, 0 = the filesystem block).
    pub log2_dun: u8,
    /// Key descriptor (v1, 8 bytes) or identifier (v2, 16 bytes).
    pub key_id: Vec<u8>,
    /// The nonce of this inode.
    pub nonce: [u8; 16],
}

impl Context {
    /// Parses the value of the context attribute.
    pub fn parse(b: &[u8]) -> Result<Context> {
        let bad = || FsError::Corrupt("the fscrypt context is damaged".into());
        match (b.first(), b.len()) {
            (Some(1), 28) => Ok(Context {
                version: 1,
                contents: b[1],
                names: b[2],
                flags: b[3],
                log2_dun: 0,
                key_id: b[4..12].to_vec(),
                nonce: b[12..28].try_into().map_err(|_| bad())?,
            }),
            (Some(2), 40) => Ok(Context {
                version: 2,
                contents: b[1],
                names: b[2],
                flags: b[3],
                log2_dun: b[4],
                key_id: b[8..24].to_vec(),
                nonce: b[24..40].try_into().map_err(|_| bad())?,
            }),
            (Some(v), _) if *v != 1 && *v != 2 => Err(FsError::Unsupported(format!(
                "fscrypt context version {v} is not known"
            ))),
            _ => Err(bad()),
        }
    }

    /// The context bytes as stored in the extended attribute.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![self.version, self.contents, self.names, self.flags];
        if self.version == 1 {
            v.extend_from_slice(&self.key_id);
        } else {
            v.push(self.log2_dun);
            v.extend_from_slice(&[0, 0, 0]);
            v.extend_from_slice(&self.key_id);
        }
        v.extend_from_slice(&self.nonce);
        v
    }

    /// The context of a new inode in a folder with this one: same policy,
    /// a nonce of its own.
    pub fn for_child(&self) -> Context {
        Context {
            nonce: fresh_nonce(),
            ..self.clone()
        }
    }

    /// Whether two contexts are the same policy (what the kernel compares
    /// before it lets a name move or link between folders).
    pub fn same_policy(&self, o: &Context) -> bool {
        self.version == o.version
            && self.contents == o.contents
            && self.names == o.names
            && self.flags == o.flags
            && self.log2_dun == o.log2_dun
            && self.key_id == o.key_id
    }

    /// The key identifier as the part identifier of `locked`/`unlock`.
    pub fn part_id(&self) -> String {
        format!("fscrypt:v{}:{}", self.version, hex(&self.key_id))
    }

    /// Whether this inode kind is encrypted with the contents cipher.
    fn mode_for(&self, kind: Kind) -> u8 {
        match kind {
            Kind::Contents => self.contents,
            Kind::Names => self.names,
        }
    }

    /// Short text of the ciphers, for the key window.
    pub fn describe(&self) -> String {
        format!(
            "fscrypt v{}, {} / {}",
            self.version,
            mode_name(self.contents),
            mode_name(self.names)
        )
    }
}

fn mode_name(m: u8) -> &'static str {
    match m {
        1 => "AES-256-XTS",
        4 => "AES-256-CBC-CTS",
        5 => "AES-128-CBC-ESSIV",
        6 => "AES-128-CBC-CTS",
        7 => "SM4-XTS",
        8 => "SM4-CBC-CTS",
        9 => "Adiantum",
        10 => "AES-256-HCTR2",
        _ => "unknown mode",
    }
}

/// What a cipher is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// File contents.
    Contents,
    /// File names and symlink targets.
    Names,
}

/// A master key the user supplied.
pub struct MasterKey {
    raw: Secret,
    /// HKDF pseudo-random key (v2 only).
    prk: Secret,
}

impl MasterKey {
    fn new(raw: Secret) -> MasterKey {
        let prk = Secret::new(hmac(HashAlg::Sha512, &[0u8; 64], raw.as_bytes()));
        MasterKey { raw, prk }
    }

    fn expand(&self, context: u8, info: &[u8], len: usize) -> Vec<u8> {
        let mut full = Vec::with_capacity(9 + info.len());
        full.extend_from_slice(b"fscrypt\0");
        full.push(context);
        full.extend_from_slice(info);
        hkdf_expand(HashAlg::Sha512, self.prk.as_bytes(), &full, len)
    }

    /// The key identifier of a v2 policy for this key.
    pub fn identifier(&self) -> Vec<u8> {
        self.expand(1, &[], 16)
    }

    /// The key descriptor tools like `fscryptctl` and `e4crypt` give a key
    /// (first 8 bytes of SHA-512(SHA-512(key))); v1 policies carry it.
    pub fn descriptor(&self) -> Vec<u8> {
        digest(
            HashAlg::Sha512,
            &digest(HashAlg::Sha512, self.raw.as_bytes()),
        )[..8]
            .to_vec()
    }
}

// SipHash-2-4 of one 64-bit word (the IV_INO_LBLK_32 inode number hash).
fn siphash_u64(k0: u64, k1: u64, m: u64) -> u64 {
    siphash24([k0, k1], &m.to_le_bytes())
}

/// What a check of the keyed hashes kept with the entries of a folder that is
/// both encrypted and casefolded found (`Ext4Fs::verify_dirent_hashes`,
/// `F2fsFs::verify_dentry_hashes`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DirentHashReport {
    /// Entries whose hash was compared.
    pub checked: usize,
    /// The names (placeholders when they do not decrypt) whose stored hash differs.
    pub bad: Vec<String>,
}

/// SipHash-2-4 of `data` under the 128-bit key `k` (as the kernel's
/// `siphash()`): the keyed hash fscrypt uses for the directory index of a
/// folder that is both encrypted and casefolded.
pub fn siphash24(k: [u64; 2], data: &[u8]) -> u64 {
    let mut v = [
        k[0] ^ 0x736f6d6570736575,
        k[1] ^ 0x646f72616e646f6d,
        k[0] ^ 0x6c7967656e657261,
        k[1] ^ 0x7465646279746573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut words = data.chunks_exact(8);
    for w in &mut words {
        let m = u64::from_le_bytes(w.try_into().unwrap());
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = (data.len() as u64 & 0xff) << 56;
    for (i, b) in words.remainder().iter().enumerate() {
        last |= u64::from(*b) << (8 * i);
    }
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}


enum Cipher {
    Xts(Xts),
    CbcEssiv { aes: Aes, essiv: Aes },
    Cts(Aes),
}

/// The cipher of one inode: derives IVs and decrypts data units or names.
pub struct FileCipher {
    cipher: Cipher,
    ino: u64,
    flags: u8,
    hashed_ino: u32,
    dun: usize,
    dirhash: Option<[u64; 2]>,
}

impl FileCipher {
    /// The key of the folder's keyed directory hash (v2 policies only).
    pub fn dirhash_key(&self) -> Option<[u64; 2]> {
        self.dirhash
    }

    fn iv(&self, index: u64) -> [u8; 16] {
        let mut idx = index;
        if self.flags & F_INO64 != 0 {
            idx |= self.ino << 32;
        } else if self.flags & F_INO32 != 0 {
            idx = u64::from(self.hashed_ino.wrapping_add(index as u32));
        }
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&idx.to_le_bytes());
        iv
    }

    /// Decrypts one block of file contents in place; `block` is the logical
    /// block number and `buf` one filesystem block.
    pub fn decrypt_block(
        &self,
        block: u64,
        buf: &mut [u8],
    ) -> std::result::Result<(), CryptoError> {
        self.crypt_block(block, buf, false)
    }

    /// Encrypts one block of file contents in place (the inverse of
    /// [`decrypt_block`](Self::decrypt_block)).
    pub fn encrypt_block(
        &self,
        block: u64,
        buf: &mut [u8],
    ) -> std::result::Result<(), CryptoError> {
        self.crypt_block(block, buf, true)
    }

    fn crypt_block(
        &self,
        block: u64,
        buf: &mut [u8],
        encrypt: bool,
    ) -> std::result::Result<(), CryptoError> {
        let per = (buf.len() / self.dun).max(1) as u64;
        for (i, unit) in buf.chunks_mut(self.dun).enumerate() {
            let iv = self.iv(block * per + i as u64);
            match &self.cipher {
                Cipher::Xts(x) if encrypt => x.encrypt(&iv, unit)?,
                Cipher::Xts(x) => x.decrypt(&iv, unit)?,
                Cipher::CbcEssiv { aes, essiv } => {
                    let mut e = iv;
                    essiv.encrypt_block(&mut e);
                    if encrypt {
                        cbc_encrypt(aes, &e, unit)?;
                    } else {
                        cbc_decrypt(aes, &e, unit)?;
                    }
                }
                Cipher::Cts(_) => return Err(CryptoError::WrongMode),
            }
        }
        Ok(())
    }

    /// Encrypts a file name (or symlink target): zero padding to the
    /// policy's multiple (4, 8, 16 or 32; at least 16 bytes), then CTS.
    /// `max` is the longest ciphertext the place allows.
    pub fn encrypt_name(&self, plain: &[u8], max: usize) -> Option<Vec<u8>> {
        let Cipher::Cts(aes) = &self.cipher else {
            return None;
        };
        let pad = 4usize << (self.flags & 3);
        let len = plain.len().max(16).next_multiple_of(pad).min(max);
        if plain.len() > len || len < 16 {
            return None;
        }
        let mut v = plain.to_vec();
        v.resize(len, 0);
        cts_encrypt(aes, &self.iv(0), &mut v).ok()?;
        Some(v)
    }

    /// Decrypts a file name (or symlink target) and removes the padding.
    /// `None` when the length is wrong.
    pub fn decrypt_name(&self, ct: &[u8]) -> Option<Vec<u8>> {
        let Cipher::Cts(aes) = &self.cipher else {
            return None;
        };
        if ct.len() < 16 || ct.len() > 1024 {
            return None;
        }
        let mut v = ct.to_vec();
        cts_decrypt(aes, &self.iv(0), &mut v).ok()?;
        let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
        v.truncate(end);
        Some(v)
    }
}

/// Whether decrypted bytes look like a real file name: not empty, no `/`,
/// valid UTF-8 (a wrong key gives random bytes).
pub fn plausible_name(n: &[u8]) -> bool {
    !n.is_empty()
        && !n.contains(&b'/')
        && !n.iter().any(|&b| b < 0x20 || b == 0x7f)
        && std::str::from_utf8(n).is_ok()
}

/// A nonce no other inode of this volume shares (it need not be secret, only
/// unique): clock, process, a counter and the address of a local, hashed.
pub fn fresh_nonce() -> [u8; 16] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let here = 0u8;
    let mut m = Vec::new();
    m.extend_from_slice(&t.to_le_bytes());
    m.extend_from_slice(&n.to_le_bytes());
    m.extend_from_slice(&std::process::id().to_le_bytes());
    m.extend_from_slice(&(std::ptr::addr_of!(here) as usize).to_le_bytes());
    let d = digest(HashAlg::Sha256, &m);
    d[..16].try_into().unwrap_or([0; 16])
}

/// The placeholder shown for a name whose key is missing. It is unique per
/// ciphertext (12 hex digits of its SHA-256), so a path through it can be
/// resolved again.
pub fn nokey_name(ct: &[u8]) -> String {
    format!(
        "<encrypted name {}>",
        hex(&digest(HashAlg::Sha256, ct)[..6])
    )
}

/// Whether `name` is a placeholder made by [`nokey_name`].
pub fn is_nokey_name(name: &str) -> bool {
    name.starts_with("<encrypted name ") && name.ends_with('>')
}

/// An encrypted folder found by the scan: where the encryption starts.
#[derive(Debug, Clone)]
pub struct Root {
    /// Part identifier (see [`Context::part_id`]).
    pub part: String,
    /// Path of the first folder with this key.
    pub path: String,
    /// How many top folders share the key.
    pub count: u32,
    /// Context of that folder.
    pub ctx: Context,
    /// Its inode number.
    pub ino: u64,
    /// A few encrypted names of it, to test a key.
    pub samples: Vec<Vec<u8>>,
}

#[derive(Default)]
struct Inner {
    keys: BTreeMap<String, Arc<MasterKey>>,
    roots: Option<Vec<Root>>,
}

/// Keys and discovered encrypted folders of one open volume. Secrets are
/// wiped when the volume closes.
#[derive(Default)]
pub struct State {
    inner: Mutex<Inner>,
}

impl State {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether any key was supplied.
    pub fn has_keys(&self) -> bool {
        !self.lock().keys.is_empty()
    }

    /// Stores the folders a scan found (called once).
    pub fn set_roots(&self, roots: Vec<Root>) {
        self.lock().roots = Some(roots);
    }

    /// The scan result, `None` before the first scan.
    pub fn roots(&self) -> Option<Vec<Root>> {
        self.lock().roots.clone()
    }

    /// The parts still locked.
    pub fn locked(&self) -> Vec<LockedPart> {
        let g = self.lock();
        g.roots
            .iter()
            .flatten()
            .filter(|r| !g.keys.contains_key(&r.part))
            .map(|r| LockedPart {
                id: r.part.clone(),
                label: if r.count > 1 {
                    format!("{} (+{}) - {}", r.path, r.count - 1, r.ctx.describe())
                } else {
                    format!("{} - {}", r.path, r.ctx.describe())
                },
                accepts: if r.ctx.version == 1 {
                    SecretKind::Either
                } else {
                    SecretKind::RawKey
                },
            })
            .collect()
    }

    /// Unlocks `part` with `secret`: a raw key in hex, or (v1 policies made
    /// by `e4crypt`) a passphrase, given `pw_salt`. Wrong secret: `WriteRefused`
    /// and nothing changes.
    pub fn unlock(&self, part: &str, secret: &str, pw_salt: Option<&[u8]>) -> Result<()> {
        let root = self
            .lock()
            .roots
            .iter()
            .flatten()
            .find(|r| r.part == part)
            .cloned()
            .ok_or_else(|| FsError::NotFound(format!("no locked part '{part}'")))?;
        let wrong = || FsError::WriteRefused("the key does not match this encrypted folder".into());
        let mut cands: Vec<Secret> = Vec::new();
        let text = secret.trim();
        if let Some(k) = parse_hex(text)
            && (16..=64).contains(&k.len())
        {
            cands.push(k);
        }
        if root.ctx.version == 1
            && let Some(salt) = pw_salt
            && !secret.is_empty()
        {
            cands.push(Secret::new(e4crypt_key(secret.as_bytes(), salt)));
        }
        if cands.is_empty() {
            return Err(FsError::WriteRefused(
                "the key must be written in hexadecimal (32 to 128 digits)".into(),
            ));
        }
        for raw in cands {
            let mk = MasterKey::new(raw);
            let ok = if root.ctx.version == 2 {
                mk.identifier() == root.ctx.key_id
            } else {
                mk.descriptor() == root.ctx.key_id || self.sample_ok(&root, &mk)
            };
            // The key must be long enough for the policy's ciphers.
            let need = key_need(&root.ctx);
            if ok && mk.raw.len() >= need {
                self.lock().keys.insert(part.to_string(), Arc::new(mk));
                return Ok(());
            }
        }
        Err(wrong())
    }

    /// v1 keys have no check value: decrypt some names of the folder.
    fn sample_ok(&self, root: &Root, mk: &MasterKey) -> bool {
        let Ok(fc) = derive(&root.ctx, mk, root.ino, &[0; 16], Kind::Names, 4096) else {
            return false;
        };
        let names: Vec<Option<Vec<u8>>> = root.samples.iter().map(|s| fc.decrypt_name(s)).collect();
        !names.is_empty()
            && names
                .iter()
                .all(|n| n.as_deref().is_some_and(plausible_name))
    }

    /// The cipher of an inode with this `ctx`, or `Unsupported` when its key
    /// was not supplied.
    pub fn cipher(
        &self,
        ctx: &Context,
        ino: u64,
        uuid: &[u8; 16],
        kind: Kind,
        block_size: usize,
    ) -> Result<FileCipher> {
        let mk = self.lock().keys.get(&ctx.part_id()).cloned();
        match mk {
            None => Err(FsError::Unsupported(
                "the folder is encrypted and locked: unlock it with its key first".into(),
            )),
            Some(mk) => derive(ctx, &mk, ino, uuid, kind, block_size),
        }
    }

    /// Whether the key of `ctx` was supplied.
    pub fn unlocked(&self, ctx: &Context) -> bool {
        self.lock().keys.contains_key(&ctx.part_id())
    }
}

/// The key `e4crypt add_key` makes from a passphrase: its own (not PBKDF2)
/// iterated SHA-512, `e2fsprogs/misc/e4crypt.c`. The first hash covers the
/// volume's 16-byte salt padded with zeros to 256 bytes and the passphrase;
/// each of the 0xFFFF rounds hashes the previous hash and the passphrase;
/// the key is the XOR of all the hashes.
pub fn e4crypt_key(passphrase: &[u8], salt: &[u8]) -> Vec<u8> {
    if passphrase.len() > 1024 || salt.len() > 256 {
        return Vec::new();
    }
    let mut first = vec![0u8; 256];
    first[..salt.len()].copy_from_slice(salt);
    first.extend_from_slice(passphrase);
    let mut t = digest(HashAlg::Sha512, &first);
    let mut acc = t.clone();
    let mut buf = vec![0u8; 64];
    buf.extend_from_slice(passphrase);
    for _ in 1..0xFFFFu32 {
        buf[..64].copy_from_slice(&t);
        t = digest(HashAlg::Sha512, &buf);
        for (a, b) in acc.iter_mut().zip(&t) {
            *a ^= *b;
        }
    }
    crate::crypto::wipe(&mut buf);
    crate::crypto::wipe(&mut first);
    acc
}

fn key_need(ctx: &Context) -> usize {
    let m = |m: u8| match m {
        MODE_XTS => 32,
        MODE_CTS256 => 32,
        _ => 16,
    };
    if ctx.version == 1 {
        let k = |m: u8| match m {
            MODE_XTS => 64,
            MODE_CTS256 => 32,
            _ => 16,
        };
        k(ctx.contents).max(k(ctx.names))
    } else {
        m(ctx.contents).max(m(ctx.names))
    }
}

fn unsupported_mode(m: u8) -> FsError {
    FsError::Unsupported(format!(
        "fscrypt mode {} is not supported (only AES-256-XTS, AES-128-CBC-ESSIV, AES-256-CBC-CTS and AES-128-CBC-CTS)",
        mode_name(m)
    ))
}

/// Derives the cipher of an inode from the master key.
fn derive(
    ctx: &Context,
    mk: &MasterKey,
    ino: u64,
    uuid: &[u8; 16],
    kind: Kind,
    block: usize,
) -> Result<FileCipher> {
    let mode = ctx.mode_for(kind);
    let (keysize, ok) = match (kind, mode) {
        (Kind::Contents, MODE_XTS) => (64, true),
        (Kind::Contents, MODE_CBC128) => (16, true),
        (Kind::Names, MODE_CTS256) => (32, true),
        (Kind::Names, MODE_CTS128) => (16, true),
        _ => (0, false),
    };
    if !ok {
        return Err(unsupported_mode(mode));
    }
    if ctx.flags & F_DIRECT != 0 {
        return Err(FsError::Unsupported(
            "fscrypt DIRECT_KEY policies (Adiantum) are not supported".into(),
        ));
    }
    let weird = |_| FsError::Corrupt("the fscrypt key does not fit the cipher".into());
    let mut key: Vec<u8>;
    let mut hashed = 0u32;
    if ctx.version == 1 {
        if mk.raw.len() < keysize {
            return Err(FsError::WriteRefused(
                "the key is too short for this policy".into(),
            ));
        }
        let aes = Aes::new(&ctx.nonce).map_err(weird)?;
        key = mk.raw.as_bytes()[..keysize].to_vec();
        ecb_encrypt(&aes, &mut key).map_err(weird)?;
    } else if ctx.flags & F_INO64 != 0 || ctx.flags & F_INO32 != 0 {
        let c = if ctx.flags & F_INO64 != 0 { 4 } else { 6 };
        let mut info = vec![mode];
        info.extend_from_slice(uuid);
        key = mk.expand(c, &info, keysize);
        if ctx.flags & F_INO32 != 0 {
            let k = mk.expand(7, &[], 16);
            let k0 = u64::from_le_bytes(k[..8].try_into().unwrap());
            let k1 = u64::from_le_bytes(k[8..].try_into().unwrap());
            hashed = siphash_u64(k0, k1, ino) as u32;
        }
    } else {
        key = mk.expand(2, &ctx.nonce, keysize);
    }
    let cipher = match (kind, mode) {
        (Kind::Contents, MODE_XTS) => Cipher::Xts(Xts::new(&key).map_err(weird)?),
        (Kind::Contents, _) => {
            let salt = digest(HashAlg::Sha256, &key);
            Cipher::CbcEssiv {
                aes: Aes::new(&key).map_err(weird)?,
                essiv: Aes::new(&salt).map_err(weird)?,
            }
        }
        (Kind::Names, _) => Cipher::Cts(Aes::new(&key).map_err(weird)?),
    };
    crate::crypto::wipe(&mut key);
    let dirhash = (ctx.version == 2 && kind == Kind::Names).then(|| {
        let k = mk.expand(5, &ctx.nonce, 16);
        [
            u64::from_le_bytes(k[..8].try_into().unwrap()),
            u64::from_le_bytes(k[8..].try_into().unwrap()),
        ]
    });
    let dun = if (9..=16).contains(&ctx.log2_dun) {
        1usize << ctx.log2_dun
    } else {
        block
    };
    Ok(FileCipher {
        cipher,
        ino,
        flags: ctx.flags,
        hashed_ino: hashed,
        dun: dun.min(block).max(16),
        dirhash,
    })
}

/// Reads names raw from one directory block of the ext2/ext4 layout. Used by
/// the ext4 engine, which keeps its own lossy parser for plain names.
pub fn parse_ext4_block_raw(b: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 8 <= b.len() {
        let ino = u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]]);
        let rec = u16::from_le_bytes([b[p + 4], b[p + 5]]) as usize;
        if rec < 8 || p + rec > b.len() {
            break;
        }
        let nl = b[p + 6] as usize;
        if ino != 0 && nl > 0 && 8 + nl <= rec {
            out.push((ino, b[p + 8..p + 8 + nl].to_vec()));
        }
        p += rec;
    }
    out
}

/// A shown name for the raw name `raw` of an entry of the encrypted folder
/// whose cipher is `fc` (`None` while locked). Unreadable names fall back to
/// the placeholder, so the entry stays reachable.
pub fn shown_name(fc: Option<&FileCipher>, raw: &[u8]) -> String {
    if raw == b"." || raw == b".." {
        return String::from_utf8_lossy(raw).into_owned();
    }
    match fc.and_then(|c| c.decrypt_name(raw)) {
        Some(n) if !n.is_empty() && !n.contains(&b'/') => String::from_utf8_lossy(&n).into_owned(),
        _ => nokey_name(raw),
    }
}
