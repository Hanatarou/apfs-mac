//! ZFS native encryption: the DSL crypto key object, the wrapping key
//! (passphrase through PBKDF2-HMAC-SHA1, or a raw/hex key), the unwrap of the
//! dataset keys, and the encryption, decryption and authentication of blocks
//! (reading and writing).
//!
//! Layout (`module/zfs/zio_crypt.c`, `dsl_crypt.c` of OpenZFS): every
//! encrypted dataset has a crypto key object in the MOS holding the master
//! key and an HMAC key, AES-GCM/CCM wrapped with the 32-byte wrapping key of
//! its encryption root. A level-0 block of an encrypted object type is
//! encrypted with a key derived from the master key by HKDF-SHA512 with the
//! block's 8-byte salt as info; its IV (12 bytes) and salt are kept in the
//! third DVA slot and the high half of the fill count of its block pointer,
//! and its 16-byte MAC in the last two checksum words. Dnode blocks encrypt
//! only the bonus buffers of their dnodes (the rest is authenticated), as
//! one message in slot order; the rest of the block is the AAD. Objset
//! blocks (two HMACs inside) and indirect blocks (SHA-512 of their children's
//! MACs) are authenticated only: they read as they are. Every MAC is checked
//! on reading and made on writing.

use std::sync::Arc;

use crate::crypto::aead::{ccm_decrypt, ccm_encrypt, gcm_decrypt, gcm_encrypt};
use crate::crypto::hash::{HashAlg, digest, hkdf, hmac, pbkdf2};
use crate::crypto::{CryptoError, Secret, parse_hex};
use crate::fs_core::{FsError, Result};
use crate::fs_zfs::dmu::Objset;
use crate::fs_zfs::dmu::Zap;
use crate::fs_zfs::pool::{Bp, Pool, corrupt, unsupported};

/// Encryption suites (`ZIO_CRYPT_*`): 3..=5 CCM, 6..=8 GCM, 128/192/256 bits.
pub fn suite_info(crypt: u64) -> Option<(bool, usize, &'static str)> {
    Some(match crypt {
        3 => (true, 16, "aes-128-ccm"),
        4 => (true, 24, "aes-192-ccm"),
        5 => (true, 32, "aes-256-ccm"),
        6 => (false, 16, "aes-128-gcm"),
        7 => (false, 24, "aes-192-gcm"),
        8 => (false, 32, "aes-256-gcm"),
        _ => return None,
    })
}

/// Legacy object types whose blocks are encrypted (`dmu_ot[].ot_encrypt`).
fn legacy_encrypted(t: u8) -> bool {
    matches!(
        t,
        9 | 10 | 18 | 19 | 20 | 22 | 23 | 25 | 26 | 33 | 34 | 35 | 39 | 40 | 44 | 45 | 46 | 47 | 49
    )
}

/// `DMU_OT_IS_ENCRYPTED`.
pub fn type_encrypted(ty: u8) -> bool {
    if ty & 0x80 != 0 {
        ty & 0x20 != 0
    } else {
        legacy_encrypted(ty)
    }
}

/// Whether reading this block pointer needs the dataset key.
pub fn needs_key(bp: &Bp) -> bool {
    bp.crypt && !bp.embedded && bp.level == 0 && type_encrypted(bp.ty) && !bp.is_hole()
}

/// The unwrapped keys of one dataset.
pub struct ZioKey {
    crypt: u64,
    keylen: usize,
    master: Secret,
    /// The 64-byte HMAC key (authenticates what is not encrypted).
    hmac: Secret,
    /// Key format version of the key object (0 = older).
    version: u64,
}

impl std::fmt::Debug for ZioKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ZioKey(suite {})", self.crypt)
    }
}

/// What the crypto key object of a dataset holds.
#[derive(Clone, Debug, Default)]
pub struct KeyObj {
    /// Object number of the crypto key object.
    pub obj: u64,
    /// Suite number.
    pub crypt: u64,
    /// Key GUID.
    pub guid: u64,
    /// Key version (0 = older, without crypt and version in the AAD).
    pub version: u64,
    /// Wrapping IV and MAC.
    pub iv: Vec<u8>,
    /// Wrapping MAC.
    pub mac: Vec<u8>,
    /// Wrapped master key (32 bytes).
    pub master: Vec<u8>,
    /// Wrapped HMAC key (64 bytes).
    pub hmac: Vec<u8>,
    /// The dir object of the encryption root.
    pub root_ddobj: u64,
    /// Key format (1 raw, 2 hex, 3 passphrase) and its parameters.
    pub keyformat: u64,
    /// PBKDF2 salt.
    pub salt: u64,
    /// PBKDF2 iterations.
    pub iters: u64,
}

/// Reads the crypto key object of a DSL directory, `None` when the dataset is
/// not encrypted.
pub fn read_key_obj(pool: &Pool, mos: &Objset, dir_obj: u64) -> Result<Option<KeyObj>> {
    let Ok(dz) = Zap::open_obj(pool, mos, dir_obj) else {
        return Ok(None);
    };
    let Some(e) = dz.lookup(b"com.datto:crypto_key_obj")? else {
        return Ok(None);
    };
    let obj = e.first();
    if obj == 0 {
        return Ok(None);
    }
    let z = Zap::open_obj(pool, mos, obj)?;
    let num = |k: &str| -> Result<u64> { Ok(z.lookup_u64(k)?.unwrap_or(0)) };
    let bytes = |k: &str| -> Result<Vec<u8>> {
        Ok(z.lookup(k.as_bytes())?.map(|e| e.bytes).unwrap_or_default())
    };
    let ko = KeyObj {
        obj,
        crypt: num("DSL_CRYPTO_SUITE")?,
        guid: num("DSL_CRYPTO_GUID")?,
        version: num("DSL_CRYPTO_VERSION")?,
        iv: bytes("DSL_CRYPTO_IV")?,
        mac: bytes("DSL_CRYPTO_MAC")?,
        master: bytes("DSL_CRYPTO_MASTER_KEY_1")?,
        hmac: bytes("DSL_CRYPTO_HMAC_KEY_1")?,
        root_ddobj: num("DSL_CRYPTO_ROOT_DDOBJ")?,
        keyformat: num("keyformat")?,
        salt: num("pbkdf2salt")?,
        iters: num("pbkdf2iters")?,
    };
    if suite_info(ko.crypt).is_none()
        || ko.iv.len() != 12
        || ko.mac.len() != 16
        || suite_info(ko.crypt).is_some_and(|s| ko.master.len() < s.1)
        || ko.hmac.len() != 64
    {
        return Err(corrupt("the dataset's crypto key object is damaged"));
    }
    Ok(Some(ko))
}

/// The 32-byte wrapping key the secret stands for. Wrong form of secret:
/// `WriteRefused`.
pub fn wrapping_key(ko: &KeyObj, secret: &str) -> Result<Secret> {
    let bad = |m: &str| FsError::WriteRefused(m.into());
    match ko.keyformat {
        3 => {
            if secret.len() < 8 || secret.len() > 512 {
                return Err(bad("a ZFS passphrase has 8 to 512 characters"));
            }
            Ok(Secret::new(pbkdf2(
                HashAlg::Sha1,
                secret.as_bytes(),
                &ko.salt.to_le_bytes(),
                u32::try_from(ko.iters).map_err(|_| corrupt("absurd pbkdf2 iteration count"))?,
                32,
            )))
        }
        1 | 2 => {
            let k = parse_hex(secret.trim())
                .ok_or_else(|| bad("the key must be 64 hexadecimal digits"))?;
            if k.len() != 32 {
                return Err(bad("the key must be 64 hexadecimal digits (32 bytes)"));
            }
            Ok(k)
        }
        _ => Err(unsupported("the key format of this dataset is not known")),
    }
}

/// Unwraps the master key with the wrapping key. A wrong key is `BadTag`.
pub fn unwrap_key(wkey: &Secret, ko: &KeyObj) -> std::result::Result<ZioKey, CryptoError> {
    let (ccm, keylen, _) = suite_info(ko.crypt).ok_or(CryptoError::KeyLength)?;
    let mut aad = Vec::new();
    aad.extend_from_slice(&ko.guid.to_le_bytes());
    if ko.version != 0 {
        aad.extend_from_slice(&ko.crypt.to_le_bytes());
        aad.extend_from_slice(&ko.version.to_le_bytes());
    }
    let mut msg = Vec::new();
    msg.extend_from_slice(&ko.master[..keylen]);
    msg.extend_from_slice(&ko.hmac);
    if ccm {
        ccm_decrypt(wkey.as_bytes(), &ko.iv, &aad, &mut msg, &ko.mac)?;
    } else {
        gcm_decrypt(wkey.as_bytes(), &ko.iv, &aad, &mut msg, &ko.mac)?;
    }
    let master = Secret::from_slice(&msg[..keylen]);
    let hmac = Secret::from_slice(&msg[keylen..]);
    crate::crypto::wipe(&mut msg);
    Ok(ZioKey {
        crypt: ko.crypt,
        keylen,
        master,
        hmac,
        version: ko.version,
    })
}

fn rd64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The authenticated image of one block pointer (`blkptr_auth_buf_t`): the
/// portable bits of `blk_prop`, then the MAC kept in the checksum words.
/// `bp` is the 128 bytes as stored (little-endian).
fn bp_auth(version: u64, bp: &[u8], out: &mut Vec<u8>) {
    let mut prop = rd64(bp, 48);
    let ty = (prop >> 48) as u8;
    let level = (prop >> 56) & 0x1f;
    let crypt = (prop >> 61) & 1 != 0;
    let asize = |i: usize| rd64(bp, i * 16) & 0xff_ffff;
    let enc = crypt && level == 0 && type_encrypted(ty);
    let hole = asize(0) == 0 && asize(1) == 0 && (enc || asize(2) == 0);
    if version == 0 {
        prop &= !(1 << 62);
        prop &= !(0xff << 40);
        prop &= !(0xffff << 16);
    } else if hole {
        prop = 0;
    } else {
        if level != 0 {
            prop &= !(1 << 63);
            prop &= !(0x7f << 32);
            prop &= !(0xffff << 16);
        }
        prop &= !(1 << 62);
        prop &= !(0xff << 40);
    }
    out.extend_from_slice(&prop.to_le_bytes());
    if ty == crate::fs_zfs::dmu::ot::OBJSET {
        out.extend_from_slice(&[0u8; 16]);
    } else {
        out.extend_from_slice(&bp[96 + 16..96 + 32]);
    }
    if version != 0 {
        out.extend_from_slice(&[0u8; 8]);
    }
}

/// What a dnode contributes to the objset HMACs and to the AAD of dnode
/// blocks: the masked 64-byte core and the images of its block pointers.
fn dnode_auth(version: u64, slot: &[u8], out: &mut Vec<u8>) {
    let mut core = [0u8; 64];
    core.copy_from_slice(&slot[..64]);
    core[7] &= 4;
    core[24..32].fill(0);
    out.extend_from_slice(&core);
    let nblk = slot[3] as usize;
    for j in 0..nblk {
        bp_auth(version, &slot[64 + j * 128..64 + (j + 1) * 128], out);
    }
    if slot[7] & 4 != 0 {
        bp_auth(version, &slot[slot.len() - 128..], out);
    }
}

/// The 16-byte MAC of an indirect block: SHA-512 over the images of every
/// block pointer in it (holes included).
pub fn indirect_mac(version: u64, block: &[u8]) -> [u8; 16] {
    let mut img = Vec::with_capacity(block.len() / 128 * 32);
    for bp in block.chunks_exact(128) {
        bp_auth(version, bp, &mut img);
    }
    let d = digest(HashAlg::Sha512, &img);
    d[..16].try_into().unwrap()
}

/// The bonus areas to encrypt and the data to authenticate of a dnode block.
struct DnodeLayout {
    regions: Vec<(usize, usize)>,
    aad: Vec<u8>,
}

fn dnode_layout(version: u64, data: &[u8]) -> Result<DnodeLayout> {
    let slots = data.len() / 512;
    let mut regions = Vec::new();
    let mut aad = Vec::new();
    let mut i = 0usize;
    while i < slots {
        let d = &data[i * 512..];
        let n = d[12] as usize + 1;
        if i + n > slots {
            return Err(corrupt("a dnode runs past its block"));
        }
        let slot = &data[i * 512..(i + n) * 512];
        let (ty, nblk, bonustype, flags) = (slot[0], slot[3] as usize, slot[4], slot[7]);
        // Raw bytes, not yet authenticated: every offset used below must fit.
        let spill = if flags & 4 != 0 { 128 } else { 0 };
        if 64 + nblk * 128 + spill > slot.len() {
            return Err(corrupt("a dnode has more block pointers than it can hold"));
        }
        let bonuslen = u16::from_le_bytes([slot[10], slot[11]]);
        dnode_auth(version, slot, &mut aad);
        let start = i * 512 + 64 + nblk * 128;
        let end = if flags & 4 != 0 {
            (i + n) * 512 - 128
        } else {
            (i + n) * 512
        };
        if end < start {
            return Err(corrupt("a dnode has an impossible bonus area"));
        }
        if ty != 0 && type_encrypted(bonustype) && bonuslen != 0 {
            regions.push((start, end));
        } else {
            aad.extend_from_slice(&data[start..end]);
        }
        i += n;
    }
    Ok(DnodeLayout { regions, aad })
}

fn gather(data: &[u8], regions: &[(usize, usize)]) -> Vec<u8> {
    regions
        .iter()
        .flat_map(|&(a, b)| data[a..b].iter().copied())
        .collect()
}

fn scatter(data: &mut [u8], regions: &[(usize, usize)], msg: &[u8]) {
    let mut at = 0;
    for &(a, b) in regions {
        data[a..b].copy_from_slice(&msg[at..at + (b - a)]);
        at += b - a;
    }
}

impl ZioKey {
    /// Key format version (1 is what this writer produces).
    pub fn version(&self) -> u64 {
        self.version
    }

    fn block_key(&self, salt: &[u8]) -> Vec<u8> {
        hkdf(
            HashAlg::Sha512,
            &[],
            self.master.as_bytes(),
            salt,
            self.keylen,
        )
    }

    /// The HMAC-SHA512 of `data` with the dataset's HMAC key.
    pub fn hmac(&self, parts: &[&[u8]]) -> Vec<u8> {
        let all: Vec<u8> = parts.concat();
        hmac(HashAlg::Sha512, self.hmac.as_bytes(), &all)
    }

    /// The MAC of a block of an object type that is not encrypted.
    pub fn plain_mac(&self, data: &[u8]) -> [u8; 16] {
        self.hmac(&[data])[..16].try_into().unwrap()
    }

    /// Decrypts the physical bytes of a block (before decompression) and
    /// checks the MAC.
    pub fn decrypt(&self, bp: &Bp, mut data: Vec<u8>) -> Result<Vec<u8>> {
        if !bp.little {
            return Err(unsupported("encrypted block of a big-endian pool"));
        }
        let (ccm, _, _) =
            suite_info(self.crypt).ok_or_else(|| corrupt("unknown encryption suite"))?;
        // The salt and IV live in the third DVA slot and the fill count.
        let salt = bp.words[4].to_le_bytes();
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&bp.words[5].to_le_bytes());
        iv[8..].copy_from_slice(&((bp.words[11] >> 32) as u32).to_le_bytes());
        let mut mac = [0u8; 16];
        mac[..8].copy_from_slice(&bp.sum[2].to_le_bytes());
        mac[8..].copy_from_slice(&bp.sum[3].to_le_bytes());
        let mut key = self.block_key(&salt);
        let bad = |e: CryptoError| match e {
            CryptoError::BadTag => corrupt("an encrypted block fails its MAC"),
            other => corrupt(format!("decryption failed: {other}")),
        };
        let r = if bp.ty == 10 {
            self.open_dnode_block(ccm, &key, &iv, &mac, &mut data)
        } else if ccm {
            ccm_decrypt(&key, &iv, &[], &mut data, &mac).map_err(bad)
        } else {
            gcm_decrypt(&key, &iv, &[], &mut data, &mac).map_err(bad)
        };
        crate::crypto::wipe(&mut key);
        r?;
        Ok(data)
    }

    /// Decrypts a log block in place and checks its MAC
    /// (`zio_crypt_init_uios_zil`): the chain header and the common header of
    /// every record stay in the clear and are authenticated, the block
    /// pointer of a write record too; the rest of the records is enciphered
    /// as one message in order. The MAC lies in the block, in words 2 and 3
    /// of its embedded checksum.
    pub fn decrypt_zil(&self, bp: &Bp, data: &mut [u8]) -> Result<()> {
        if !bp.little {
            return Err(unsupported("encrypted block of a big-endian pool"));
        }
        let (ccm, _, _) =
            suite_info(self.crypt).ok_or_else(|| corrupt("unknown encryption suite"))?;
        if data.len() < 184 {
            return Err(corrupt("a log block is too short"));
        }
        let nused = rd64(data, 136) as usize;
        if !(184..=data.len()).contains(&nused) {
            return Err(corrupt("a log block uses more than it has"));
        }
        let mut aad = data[..144].to_vec();
        let mut regions: Vec<(usize, usize)> = Vec::new();
        let mut at = 184usize;
        while at < nused {
            let ty = rd64(data, at);
            let len = rd64(data, at + 8) as usize;
            if len < 32 || len % 8 != 0 || at + len > nused {
                return Err(corrupt("a log record does not fit its block"));
            }
            aad.extend_from_slice(&data[at..at + 32]);
            if ty == 9 {
                // TX_WRITE: the block pointer at 64 is not enciphered.
                if len < 192 {
                    return Err(corrupt("a write record is too short"));
                }
                regions.push((at + 32, at + 64));
                aad.extend_from_slice(&data[at + 64..at + 192]);
                if len != 192 {
                    regions.push((at + 192, at + len));
                }
            } else if ty == 24 {
                // TX_CLONE_RANGE: the block pointers are not enciphered.
                if len < 64 {
                    return Err(corrupt("a clone record is too short"));
                }
                regions.push((at + 32, at + 64));
                aad.extend_from_slice(&data[at + 64..at + len]);
            } else {
                regions.push((at + 32, at + len));
            }
            at += len;
        }
        let salt = bp.words[4].to_le_bytes();
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&bp.words[5].to_le_bytes());
        iv[8..].copy_from_slice(&((bp.words[11] >> 32) as u32).to_le_bytes());
        let mac: [u8; 16] = data[168..184].try_into().map_err(|_| corrupt("log MAC"))?;
        let mut key = self.block_key(&salt);
        let mut msg = gather(data, &regions);
        let r = if ccm {
            ccm_decrypt(&key, &iv, &aad, &mut msg, &mac)
        } else {
            gcm_decrypt(&key, &iv, &aad, &mut msg, &mac)
        };
        crate::crypto::wipe(&mut key);
        r.map_err(|e| match e {
            CryptoError::BadTag => corrupt("an encrypted log block fails its MAC"),
            other => corrupt(format!("decryption failed: {other}")),
        })?;
        scatter(data, &regions, &msg);
        Ok(())
    }

    /// Dnode blocks: only the bonus buffers of live dnodes with an encrypted
    /// bonus type are enciphered, as one message in slot order; the rest of
    /// the block is the AAD.
    fn open_dnode_block(
        &self,
        ccm: bool,
        key: &[u8],
        iv: &[u8],
        mac: &[u8],
        data: &mut [u8],
    ) -> Result<()> {
        let lay = dnode_layout(self.version, data)?;
        let mut msg = gather(data, &lay.regions);
        let r = if ccm {
            ccm_decrypt(key, iv, &lay.aad, &mut msg, mac)
        } else {
            gcm_decrypt(key, iv, &lay.aad, &mut msg, mac)
        };
        r.map_err(|e| match e {
            CryptoError::BadTag => corrupt("a dnode block fails its MAC"),
            other => corrupt(format!("decryption failed: {other}")),
        })?;
        scatter(data, &lay.regions, &msg);
        Ok(())
    }

    /// Encrypts a level-0 block of an encrypted object type with the given
    /// salt and IV: returns the physical bytes and the 16-byte MAC.
    pub fn encrypt(
        &self,
        ty: u8,
        salt: &[u8; 8],
        iv: &[u8; 12],
        plain: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16])> {
        let (ccm, _, _) =
            suite_info(self.crypt).ok_or_else(|| corrupt("unknown encryption suite"))?;
        let mut key = self.block_key(salt);
        let mut data = plain.to_vec();
        let mac: Vec<u8> = if ty == 10 {
            let lay = dnode_layout(self.version, &data)?;
            let mut msg = gather(&data, &lay.regions);
            let m = if ccm {
                ccm_encrypt(&key, iv, &lay.aad, &mut msg, 16)
            } else {
                gcm_encrypt(&key, iv, &lay.aad, &mut msg).map(|t| t.to_vec())
            }
            .map_err(|e| corrupt(format!("encryption failed: {e}")))?;
            scatter(&mut data, &lay.regions, &msg);
            m
        } else if ccm {
            ccm_encrypt(&key, iv, &[], &mut data, 16)
                .map_err(|e| corrupt(format!("encryption failed: {e}")))?
        } else {
            gcm_encrypt(&key, iv, &[], &mut data)
                .map(|t| t.to_vec())
                .map_err(|e| corrupt(format!("encryption failed: {e}")))?
        };
        crate::crypto::wipe(&mut key);
        Ok((data, mac.try_into().map_err(|_| corrupt("MAC length"))?))
    }

    /// The two MACs of an object set block (`os_portable_mac`,
    /// `os_local_mac`).
    pub fn objset_macs(&self, os: &[u8]) -> ([u8; 32], [u8; 32]) {
        let mut upd = Vec::new();
        // The type goes in byte-swapped (a quirk of the on-disk format).
        upd.extend_from_slice(&rd64(os, 704).swap_bytes().to_le_bytes());
        // OBJSET_CRYPT_PORTABLE_FLAGS_MASK is empty.
        upd.extend_from_slice(&[0u8; 8]);
        dnode_auth(self.version, &os[..512], &mut upd);
        let portable: [u8; 32] = self.hmac(&[&upd])[..32].try_into().unwrap();
        let flags = rd64(os, 712);
        let ty = |at: usize| os.len() >= at + 512 && os[at] != 0;
        let (u, g, p) = (ty(1024), ty(1536), ty(2048));
        let none = flags & 1 == 0
            || (os.len() >= 4096 && !u && !g && !p)
            || (os.len() >= 2048 && !u && !g)
            || os.len() <= 1024;
        if none {
            return (portable, [0u8; 32]);
        }
        let mut upd = Vec::new();
        upd.extend_from_slice(&flags.to_le_bytes());
        for (at, on) in [(1024usize, u), (1536, g)] {
            if on {
                dnode_auth(self.version, &os[at..at + 512], &mut upd);
            }
        }
        if p && os.len() >= 4096 {
            dnode_auth(self.version, &os[2048..2560], &mut upd);
        }
        (portable, self.hmac(&[&upd])[..32].try_into().unwrap())
    }

    /// Checks the MACs of an object set block.
    pub fn check_objset(&self, os: &[u8]) -> Result<()> {
        if os.len() < 1024 {
            return Err(corrupt("object set block too small"));
        }
        let (p, l) = self.objset_macs(os);
        if p[..] != os[720..752] {
            return Err(corrupt("an object set fails its portable MAC"));
        }
        if l[..] != os[752..784] && l != [0u8; 32] {
            return Err(corrupt("an object set fails its local MAC"));
        }
        Ok(())
    }

    /// Checks the MAC of an indirect block or of an unencrypted-type block
    /// of an encrypted dataset (kept in the pointer's checksum words).
    pub fn check_authenticated(&self, bp: &Bp, data: &[u8]) -> Result<()> {
        let mut want = [0u8; 16];
        want[..8].copy_from_slice(&bp.sum[2].to_le_bytes());
        want[8..].copy_from_slice(&bp.sum[3].to_le_bytes());
        let got = if bp.level > 0 {
            indirect_mac(self.version, data)
        } else {
            self.plain_mac(data)
        };
        if got != want {
            return Err(corrupt("a block fails its MAC"));
        }
        Ok(())
    }
}


// ---- keys of a new dataset --------------------------------------------------

/// Fresh bytes that no one can know beforehand: the operating system's
/// random keys of the standard library's hasher state, mixed with the clock.
fn fresh_bytes() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut out = [0u8; 32];
    for (i, c) in out.chunks_mut(8).enumerate() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(i as u64);
        h.write_u128(now);
        c.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// Random bytes for keys: the system source where there is one, else the
/// operating system's random keys of the standard library's hasher state,
/// mixed with the clock and a counter through SHA-512.
fn random_fill(buf: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    for chunk in buf.chunks_mut(64) {
        let mut seed = fresh_bytes().to_vec();
        seed.extend_from_slice(&CTR.fetch_add(1, Ordering::SeqCst).to_le_bytes());
        seed.extend_from_slice(&(chunk.as_ptr() as usize).to_le_bytes());
        let d = digest(HashAlg::Sha512, &seed);
        chunk.copy_from_slice(&d[..chunk.len()]);
    }
}

/// The keys of a new dataset: in the clear (for writing its blocks) and
/// wrapped (what its crypto key object holds).
pub struct NewKey {
    pub key: ZioKey,
    pub wrapped: KeyObj,
}

impl ZioKey {
    /// `zio_crypt_key_init` + `zio_crypt_key_wrap` for a dataset that
    /// inherits its encryption root: new master and HMAC keys, made from
    /// this dataset's HMAC key (a secret of the pool), fresh operating
    /// system randomness and `ctx`, and wrapped with the wrapping key of
    /// the root (`wkey`, described by `ko`). The result is unwrapped again
    /// as a check.
    pub fn new_child(&self, ko: &KeyObj, wkey: &Secret, ctx: &[u8]) -> Result<NewKey> {
        let (_, keylen, _) =
            suite_info(ko.crypt).ok_or_else(|| corrupt("unknown encryption suite"))?;
        if self.version != 1 || ko.version != 1 {
            return Err(FsError::WriteRefused(
                "zfs: the key of this dataset is of an old format (version 0)".into(),
            ));
        }
        let rnd = fresh_bytes();
        let crypt = ko.crypt.to_le_bytes();
        let part = |label: &[u8]| self.hmac(&[label, &rnd, ctx, &crypt]);
        let master = part(b"rawfs-master-key")[..keylen].to_vec();
        let hm = part(b"rawfs-hmac-key");
        let guid = u64::from_le_bytes(part(b"rawfs-key-guid")[..8].try_into().unwrap_or([1; 8])) | 1;
        let iv: [u8; 12] = part(b"rawfs-wrap-iv")[..12].try_into().unwrap_or([0; 12]);
        seal_new_key(ko, wkey, master, hm, guid, iv)
    }

    /// The keys of a new encryption root (`zio_crypt_key_init` +
    /// `dsl_crypto_key_create_sync`): new master and HMAC keys from the
    /// random source, wrapped with the wrapping key that `secret` makes in
    /// the given key format (1 raw and 2 hex take 64 hexadecimal digits, 3 is
    /// a passphrase of 8 to 512 characters through PBKDF2-HMAC-SHA1 with a
    /// new salt and `iters` rounds). The key object's root is set by the
    /// caller. Also returns the wrapping key (to keep it loaded).
    pub fn new_root(crypt: u64, keyformat: u64, secret: &str, iters: u64) -> Result<(NewKey, Secret)> {
        let (_, keylen, _) =
            suite_info(crypt).ok_or_else(|| corrupt("unknown encryption suite"))?;
        let mut r = [0u8; 8 + 32 + 64 + 8 + 12];
        random_fill(&mut r);
        let word = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap_or([1; 8]));
        let (salt, iters) = if keyformat == 3 {
            (word(0).max(1), iters)
        } else {
            (0, 0)
        };
        let guid = word(104).max(1);
        let template = KeyObj {
            crypt,
            version: 1,
            keyformat,
            salt,
            iters,
            ..KeyObj::default()
        };
        let wkey = wrapping_key(&template, secret)?;
        let master = r[8..8 + keylen].to_vec();
        let hm = r[40..104].to_vec();
        let iv: [u8; 12] = r[112..124].try_into().unwrap_or([0; 12]);
        crate::crypto::wipe(&mut r);
        let nk = seal_new_key(&template, &wkey, master, hm, guid, iv)?;
        Ok((nk, wkey))
    }
}

/// Wraps the keys of a new dataset with `wkey` and checks that they open
/// again; `ko` carries the suite, the key format and the root.
fn seal_new_key(
    ko: &KeyObj,
    wkey: &Secret,
    master: Vec<u8>,
    hm: Vec<u8>,
    guid: u64,
    iv: [u8; 12],
) -> Result<NewKey> {
    let (ccm, keylen, _) =
        suite_info(ko.crypt).ok_or_else(|| corrupt("unknown encryption suite"))?;
    let key = ZioKey {
        crypt: ko.crypt,
        keylen,
        master: Secret::from_slice(&master),
        hmac: Secret::from_slice(&hm),
        version: 1,
    };
    let mut aad = Vec::new();
    aad.extend_from_slice(&guid.to_le_bytes());
    aad.extend_from_slice(&ko.crypt.to_le_bytes());
    aad.extend_from_slice(&1u64.to_le_bytes());
    let mut msg = master;
    msg.extend_from_slice(&hm);
    let mac: Vec<u8> = if ccm {
        ccm_encrypt(wkey.as_bytes(), &iv, &aad, &mut msg, 16)
    } else {
        gcm_encrypt(wkey.as_bytes(), &iv, &aad, &mut msg).map(|t| t.to_vec())
    }
    .map_err(|e| corrupt(format!("wrapping the key failed: {e}")))?;
    let mut master_ct = msg[..keylen].to_vec();
    // The key object keeps MASTER_KEY_MAX_LEN bytes whatever the suite.
    master_ct.resize(32, 0);
    let wrapped = KeyObj {
        obj: 0,
        crypt: ko.crypt,
        guid,
        version: 1,
        iv: iv.to_vec(),
        mac,
        master: master_ct,
        hmac: msg[keylen..].to_vec(),
        root_ddobj: ko.root_ddobj,
        keyformat: ko.keyformat,
        salt: ko.salt,
        iters: ko.iters,
    };
    let back = unwrap_key(wkey, &wrapped)
        .map_err(|_| corrupt("the wrapped key of the new dataset does not open"))?;
    if back.master.as_bytes() != key.master.as_bytes() || back.hmac.as_bytes() != key.hmac.as_bytes() {
        return Err(corrupt("the wrapped key of the new dataset does not match"));
    }
    Ok(NewKey { key, wrapped })
}

/// A key shared by the dnodes of one object set.
pub type SharedKey = Arc<ZioKey>;

#[cfg(test)]
mod tests {
    use super::*;

    fn parent() -> (ZioKey, KeyObj) {
        let key = ZioKey {
            crypt: 8,
            keylen: 32,
            master: Secret::from_slice(&[7u8; 32]),
            hmac: Secret::from_slice(&[9u8; 64]),
            version: 1,
        };
        let ko = KeyObj {
            crypt: 8,
            version: 1,
            root_ddobj: 54,
            keyformat: 3,
            salt: 5,
            iters: 1000,
            ..KeyObj::default()
        };
        (key, ko)
    }

    /// The keys of a new dataset open with the wrapping key of its root and
    /// with no other, and two datasets never get the same keys.
    #[test]
    fn zfs_new_dataset_key_wraps_and_unwraps() {
        let (key, ko) = parent();
        for crypt in [3u64, 5, 6, 8] {
            let ko = KeyObj { crypt, ..ko.clone() };
            let wkey = Secret::from_slice(&[0x42u8; 32]);
            let a = key.new_child(&ko, &wkey, b"a").unwrap();
            let b = key.new_child(&ko, &wkey, b"a").unwrap();
            assert_ne!(a.wrapped.guid, b.wrapped.guid);
            assert_ne!(a.wrapped.master, b.wrapped.master);
            assert_eq!(a.wrapped.iv.len(), 12);
            assert_eq!(a.wrapped.mac.len(), 16);
            assert_eq!(a.wrapped.master.len(), 32);
            assert_eq!(a.wrapped.hmac.len(), 64);
            assert_eq!(a.wrapped.root_ddobj, 54);
            let back = unwrap_key(&wkey, &a.wrapped).unwrap();
            assert_eq!(back.master.as_bytes(), a.key.master.as_bytes());
            assert_eq!(back.hmac.as_bytes(), a.key.hmac.as_bytes());
            let wrong = Secret::from_slice(&[0x43u8; 32]);
            assert!(unwrap_key(&wrong, &a.wrapped).is_err());
        }
    }

    /// A new encryption root: the key object opens with the wrapping key the
    /// secret gives (a passphrase through PBKDF2 or 64 hexadecimal digits)
    /// and with no other secret.
    #[test]
    fn zfs_new_root_key_opens_with_its_secret() {
        for crypt in [3u64, 4, 5, 6, 7, 8] {
            let (a, wk) = ZioKey::new_root(crypt, 3, "correct horse battery", 16).unwrap();
            assert_ne!(a.wrapped.salt, 0);
            assert_eq!(a.wrapped.iters, 16);
            assert_eq!(a.wrapped.keyformat, 3);
            let again = wrapping_key(&a.wrapped, "correct horse battery").unwrap();
            assert_eq!(again.as_bytes(), wk.as_bytes());
            let back = unwrap_key(&again, &a.wrapped).unwrap();
            assert_eq!(back.master.as_bytes(), a.key.master.as_bytes());
            let other = wrapping_key(&a.wrapped, "another passphrase").unwrap();
            assert!(unwrap_key(&other, &a.wrapped).is_err());
            let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
            let (b, wk2) = ZioKey::new_root(crypt, 2, hex, 0).unwrap();
            assert_eq!((b.wrapped.salt, b.wrapped.iters), (0, 0));
            assert!(unwrap_key(&wk2, &b.wrapped).is_ok());
            assert_ne!(a.wrapped.guid, b.wrapped.guid);
        }
        assert!(ZioKey::new_root(8, 3, "short", 16).is_err());
        assert!(ZioKey::new_root(8, 2, "zz", 0).is_err());
        assert!(ZioKey::new_root(1, 2, "00", 0).is_err());
    }

    #[test]
    fn zfs_new_dataset_key_needs_current_format() {
        let (mut key, ko) = parent();
        key.version = 0;
        assert!(key.new_child(&ko, &Secret::from_slice(&[1u8; 32]), b"x").is_err());
    }
}
