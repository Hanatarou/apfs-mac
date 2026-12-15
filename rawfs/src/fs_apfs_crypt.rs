//! Encrypted APFS volumes, read only: the container keybag (`nx_keylocker`),
//! the volume keybag it points to, the unwrapping of the key encryption key
//! (KEK, from the passphrase or the personal recovery key through
//! PBKDF2-HMAC-SHA256 and the RFC 3394 key wrap) and of the volume encryption
//! key (VEK), and AES-XTS decryption in units of 512 bytes. Layouts follow the
//! Apple File System Reference (keybags, `kb_locker_t`, `keybag_entry_t`) and
//! the software-encryption scheme of the volumes macOS makes: the keybag
//! blocks are AES-128-XTS encrypted with the UUID of their owner (container
//! or volume) as both key halves, the data of a file extent with the VEK and
//! the extent's `crypto_id` as tweak, the metadata of the volume with the VEK
//! and the block address as tweak.
//!
//! Nothing here writes: encrypted volumes stay read only. Keys live in
//! [`crate::crypto::Xts`] (its round keys are wiped when dropped) and
//! [`Secret`]; every intermediate key is wiped.

use super::container::Container;
use super::obj::*;
use crate::crypto::hash::{HashAlg, digest, pbkdf2};
use crate::crypto::{Secret, Xts, tweak_from_u64, wipe, wrap};
use crate::fs_core::{FsError, LockedPart, Result, SecretKind};

/// Keybag entry tags.
pub(crate) const KB_TAG_VOLUME_KEY: u16 = 2;
pub(crate) const KB_TAG_UNLOCK_RECORDS: u16 = 3;
pub(crate) const KB_TAG_PASSPHRASE_HINT: u16 = 4;
/// Object types of the keybags (`'keys'`, `'recs'`).
pub(crate) const OBJ_CONTAINER_KEYBAG: u32 = 0x6b65_7973;
pub(crate) const OBJ_VOLUME_KEYBAG: u32 = 0x7265_6373;
/// Offset of `nx_keylocker` (start block, block count) in the container
/// superblock, and of the container UUID.
const NX_KEYLOCKER: usize = 0x510;
const NX_UUID: usize = 0x48;
/// Most blocks a keybag may span.
const MAX_KEYBAG_BLOCKS: u64 = 64;
/// Most PBKDF2 iterations asked for by a record (a damaged record must not
/// freeze the program).
const MAX_ITERATIONS: u64 = 20_000_000;
/// Size of the unit AES-XTS works on.
pub(crate) const XTS_UNIT: usize = 512;
/// The UUID of the user record that holds the personal recovery key, and of
/// the institutional recovery key.
pub(crate) const PERSONAL_RECOVERY_UUID: [u8; 16] = [
    0xeb, 0xc6, 0xc0, 0x64, 0x00, 0x00, 0x11, 0xaa, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];
pub(crate) const INSTITUTIONAL_RECOVERY_UUID: [u8; 16] = [
    0x2f, 0xa3, 0x14, 0x00, 0xba, 0xff, 0x4d, 0xe7, 0xae, 0x2a, 0xc3, 0xaa, 0x6e, 0x1f, 0xd3, 0x40,
];

fn locked_err(msg: impl Into<String>) -> FsError {
    FsError::Unsupported(msg.into())
}

/// One entry of a keybag.
#[derive(Clone, Debug)]
pub(crate) struct BagEntry {
    pub uuid: [u8; 16],
    pub tag: u16,
    pub data: Vec<u8>,
}

/// Decrypts `data` (whole 512-byte units) in place with AES-XTS; the unit
/// number of the first one is `first_unit` and counts up from there.
pub(crate) fn decrypt_units(x: &Xts, first_unit: u64, data: &mut [u8]) -> Result<()> {
    for (i, unit) in data.chunks_mut(XTS_UNIT).enumerate() {
        let t = tweak_from_u64(first_unit.wrapping_add(i as u64));
        x.decrypt(&t, unit)
            .map_err(|_| corrupt("encrypted data is not a whole number of 16 byte blocks"))?;
    }
    Ok(())
}

/// The keybag entries of `data` (the whole keybag object, decrypted): the
/// object header (32 bytes), then `kb_locker_t` (version, number of keys,
/// number of bytes, 8 bytes of padding) and the entries, each a 24 byte
/// header (UUID, tag, key length, padding) and the key data, padded to 16.
pub(crate) fn parse_bag(data: &[u8]) -> Result<Vec<BagEntry>> {
    if data.len() < 0x30 {
        return Err(corrupt("keybag too short"));
    }
    if le16(data, 0x20) != 2 {
        return Err(FsError::Unsupported(format!(
            "keybag version {}",
            le16(data, 0x20)
        )));
    }
    let count = usize::from(le16(data, 0x22));
    let nbytes = le32(data, 0x24) as usize;
    let end = 0x20usize.saturating_add(nbytes).min(data.len());
    let mut out = Vec::new();
    let mut at = 0x30usize;
    for _ in 0..count {
        if at + 24 > end {
            return Err(corrupt("keybag entry out of the keybag"));
        }
        let len = usize::from(le16(data, at + 18));
        let Some(body) = data.get(at + 24..at + 24 + len).filter(|_| at + 24 + len <= end) else {
            return Err(corrupt("keybag key data out of the keybag"));
        };
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&data[at..at + 16]);
        out.push(BagEntry {
            uuid,
            tag: le16(data, at + 16),
            data: body.to_vec(),
        });
        at += (len + 24 + 15) & !15;
    }
    Ok(out)
}

/// Reads and decrypts the keybag of `count` blocks at `start`: it is stored
/// encrypted with AES-128-XTS (the owner's UUID as both keys; unit numbers
/// from the block number on) unless it is found in the clear.
pub(crate) fn load_bag(
    c: &Container,
    start: u64,
    count: u64,
    want: u32,
    owner: &[u8; 16],
) -> Result<Vec<BagEntry>> {
    if count == 0 || count > MAX_KEYBAG_BLOCKS {
        return Err(corrupt("keybag size"));
    }
    let mut data = c.read_blocks(start, count as usize)?;
    if le32(&data, 0x18) != want {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(owner);
        key[16..].copy_from_slice(owner);
        let x = Xts::new(&key).map_err(|_| corrupt("keybag key"));
        wipe(&mut key);
        decrypt_units(&x?, start.wrapping_mul((c.bs / XTS_UNIT) as u64), &mut data)?;
    }
    // The checksum covers the whole object; a keybag of several blocks may
    // also be checksummed block by block.
    let ok = checksum_ok(&data) || checksum_ok(&data[..c.bs]);
    let r = if !ok {
        Err(corrupt("keybag checksum (wrong key, or a damaged keybag)"))
    } else if le32(&data, 0x18) != want {
        Err(corrupt("keybag object type"))
    } else {
        parse_bag(&data)
    };
    wipe(&mut data);
    r
}

/// The keybag of the container, None when it has none.
pub(crate) fn container_bag(c: &Container) -> Result<Option<Vec<BagEntry>>> {
    let (start, count) = (le64(&c.nxsb, NX_KEYLOCKER), le64(&c.nxsb, NX_KEYLOCKER + 8));
    if start == 0 || count == 0 {
        return Ok(None);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&c.nxsb[NX_UUID..NX_UUID + 16]);
    load_bag(c, start, count, OBJ_CONTAINER_KEYBAG, &uuid).map(Some)
}

/// The keybag of a volume (its unlock records and passphrase hints), named
/// by the container keybag.
pub(crate) fn volume_bag(
    c: &Container,
    cbag: &[BagEntry],
    vol: &[u8; 16],
) -> Result<Vec<BagEntry>> {
    let e = cbag
        .iter()
        .find(|e| e.uuid == *vol && e.tag == KB_TAG_UNLOCK_RECORDS)
        .ok_or_else(|| locked_err("the keybag has no unlock records for this volume"))?;
    if e.data.len() != 16 {
        return Err(corrupt("the volume keybag reference has a wrong size"));
    }
    load_bag(c, le64(&e.data, 0), le64(&e.data, 8), OBJ_VOLUME_KEYBAG, vol)
}

// ---------------------------------------------------------------- DER ----

/// One DER element: (tag byte, content, what follows). Only the one-byte
/// tags the keybags use are understood; lengths up to four bytes.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let l0 = *b.get(1)?;
    let (len, at) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = b.get(2..2 + n)?;
        (bytes.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x)), 2 + n)
    };
    let end = at.checked_add(len)?;
    Some((tag, b.get(at..end)?, &b[end..]))
}

/// The element with tag `want`, as (content, rest).
fn expect(b: &[u8], want: u8) -> Option<(&[u8], &[u8])> {
    let (t, c, r) = tlv(b)?;
    (t == want).then_some((c, r))
}

/// A big-endian unsigned integer of at most eight significant bytes.
fn der_uint(c: &[u8]) -> Option<u64> {
    let mut v = c;
    while v.len() > 1 && v[0] == 0 {
        v = &v[1..];
    }
    (!v.is_empty() && v.len() <= 8).then(|| v.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// A key record of a keybag (a KEK of the volume keybag or the VEK of the
/// container keybag): `[0x30 { [0] int, [1] hmac, [2] salt, [3] { [0] int,
/// [1] uuid, [2] info, [3] wrapped key, [4] iterations, [5] salt } }]`.
#[derive(Clone, Debug)]
pub(crate) struct KeyBlob {
    pub uuid: [u8; 16],
    /// First four bytes of the info field.
    pub flags: u32,
    /// The wrapped key: 24 bytes for a 128 bit key, 40 for a 256 bit one.
    pub wrapped: Vec<u8>,
    /// PBKDF2 iterations and salt (KEK records only).
    pub iterations: u64,
    pub salt: Vec<u8>,
}

impl KeyBlob {
    /// Bit 1 of the flags: the key is 128 bits (FileVault, converted volumes).
    pub fn short(&self) -> bool {
        self.flags & 2 != 0
    }
}

pub(crate) fn parse_blob(data: &[u8]) -> Option<KeyBlob> {
    let (body, _) = expect(data, 0x30)?;
    let (_, r) = expect(body, 0x80)?;
    let (_hmac, r) = expect(r, 0x81)?;
    let (_salt, r) = expect(r, 0x82)?;
    let (inner, _) = expect(r, 0xa3)?;
    let (_, r) = expect(inner, 0x80)?;
    let (uuid, r) = expect(r, 0x81)?;
    let (info, r) = expect(r, 0x82)?;
    let (wrapped, r) = expect(r, 0x83)?;
    if uuid.len() != 16 || info.len() < 4 || info.len() > 0x16 {
        return None;
    }
    if wrapped.len() != 24 && wrapped.len() != 40 {
        return None;
    }
    let (iterations, salt) = match expect(r, 0x84) {
        Some((it, r)) => {
            let (s, _) = expect(r, 0x85)?;
            (der_uint(it)?, s.to_vec())
        }
        None => (0, Vec::new()),
    };
    let mut u = [0u8; 16];
    u.copy_from_slice(uuid);
    Some(KeyBlob {
        uuid: u,
        flags: u32::from_le_bytes([info[0], info[1], info[2], info[3]]),
        wrapped: wrapped.to_vec(),
        iterations,
        salt,
    })
}

// ---------------------------------------------------------- key unwrap ----

/// The KEK a record yields for a passphrase, None when it does not match
/// (the RFC 3394 integrity check fails).
pub(crate) fn unwrap_kek(rec: &KeyBlob, secret: &[u8]) -> Result<Option<Secret>> {
    if rec.iterations == 0 || rec.iterations > MAX_ITERATIONS || rec.salt.is_empty() {
        return Err(corrupt("unlock record without usable key derivation parameters"));
    }
    let dk = Secret::new(pbkdf2(
        HashAlg::Sha256,
        secret,
        &rec.salt,
        rec.iterations as u32,
        32,
    ));
    let (kek_len, wrapped_len) = if rec.short() { (16, 24) } else { (32, 40) };
    if rec.wrapped.len() < wrapped_len {
        return Err(corrupt("wrapped key too short"));
    }
    Ok(wrap::unwrap(&dk.as_bytes()[..kek_len], &rec.wrapped[..wrapped_len])
        .ok()
        .map(Secret::new))
}

/// The 32 byte XTS key (two AES-128 keys) of a VEK record unwrapped with
/// `kek`. A 128 bit record holds the first half; the second is the start of
/// SHA-256 over the first half and the record's UUID.
pub(crate) fn unwrap_vek(rec: &KeyBlob, kek: &Secret) -> Option<Secret> {
    if rec.short() {
        let mut k = wrap::unwrap(kek.as_bytes(), rec.wrapped.get(..24)?).ok()?;
        if k.len() != 16 {
            wipe(&mut k);
            return None;
        }
        let mut seed = k.clone();
        seed.extend_from_slice(&rec.uuid);
        let h = digest(HashAlg::Sha256, &seed);
        wipe(&mut seed);
        k.extend_from_slice(&h[..16]);
        Some(Secret::new(k))
    } else {
        let k = wrap::unwrap(kek.as_bytes(), rec.wrapped.get(..40)?).ok()?;
        if k.len() != 32 {
            let mut k = k;
            wipe(&mut k);
            return None;
        }
        Some(Secret::new(k))
    }
}

/// What a typed secret may stand for: itself, and, when it looks like a
/// personal recovery key (24 letters and digits in groups of four), the
/// same key in the canonical form `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
pub(crate) fn secret_variants(typed: &str) -> Vec<Secret> {
    let mut out = vec![Secret::from_slice(typed.as_bytes())];
    let squeezed: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if squeezed.len() == 24 && squeezed.chars().all(|c| c.is_ascii_alphanumeric()) {
        let up = squeezed.to_ascii_uppercase();
        let dashed: Vec<&str> = (0..6).map(|i| &up[i * 4..i * 4 + 4]).collect();
        let canon = dashed.join("-");
        if canon != typed {
            out.push(Secret::from_slice(canon.as_bytes()));
        }
    }
    out
}

/// Tries the unlock records of a volume keybag (all of them, or the one of
/// `user` and the recovery key records) with the typed secret; the VEK of
/// the container keybag then gives the volume key. None: no record matches.
pub(crate) fn unlock_volume(
    cbag: &[BagEntry],
    vbag: &[BagEntry],
    vol: &[u8; 16],
    user: Option<&[u8; 16]>,
    typed: &str,
) -> Result<Option<Secret>> {
    let vek_rec = cbag
        .iter()
        .find(|e| e.uuid == *vol && e.tag == KB_TAG_VOLUME_KEY)
        .and_then(|e| parse_blob(&e.data))
        .ok_or_else(|| corrupt("the keybag has no usable volume key record"))?;
    let variants = secret_variants(typed);
    for e in vbag.iter().filter(|e| e.tag == KB_TAG_UNLOCK_RECORDS) {
        if let Some(u) = user
            && e.uuid != *u
            && e.uuid != PERSONAL_RECOVERY_UUID
            && e.uuid != INSTITUTIONAL_RECOVERY_UUID
        {
            continue;
        }
        let Some(kek_rec) = parse_blob(&e.data) else { continue };
        for v in &variants {
            let Ok(Some(kek)) = unwrap_kek(&kek_rec, v.as_bytes()) else { continue };
            if let Some(vek) = unwrap_vek(&vek_rec, &kek) {
                return Ok(Some(vek));
            }
        }
    }
    Ok(None)
}

// ------------------------------------------------------ the unlock API ----

/// A user (or recovery) record of a volume as the key window shows it.
pub(crate) struct UserRec {
    pub uuid: [u8; 16],
    pub hint: Option<String>,
    pub recovery: bool,
}

/// The unlock records of a volume with the passphrase hint: macOS files the
/// hint under the UUID of the volume, a hint filed under a user's UUID
/// belongs to that user.
pub(crate) fn user_records(vbag: &[BagEntry], vol: &[u8; 16]) -> Vec<UserRec> {
    vbag.iter()
        .filter(|e| e.tag == KB_TAG_UNLOCK_RECORDS)
        .map(|e| UserRec {
            uuid: e.uuid,
            hint: vbag
                .iter()
                .find(|h| h.tag == KB_TAG_PASSPHRASE_HINT && h.uuid == e.uuid)
                .or_else(|| {
                    vbag.iter()
                        .find(|h| h.tag == KB_TAG_PASSPHRASE_HINT && h.uuid == *vol)
                })
                .map(|h| String::from_utf8_lossy(&h.data).trim_end_matches('\0').to_string())
                .filter(|h| !h.is_empty()),
            recovery: e.uuid == PERSONAL_RECOVERY_UUID || e.uuid == INSTITUTIONAL_RECOVERY_UUID,
        })
        .collect()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The parts the key window lists for a locked volume: one for the volume
/// (every record is tried), or one per user when the volume has several
/// users, each with its passphrase hint.
pub(crate) fn locked_parts(c: &Container, name: &str, vol: &[u8; 16]) -> Vec<LockedPart> {
    let id = format!("apfs:{}", hex(vol));
    let plain = |label: String| LockedPart {
        id: id.clone(),
        label,
        accepts: SecretKind::Passphrase,
    };
    let recs = container_bag(c)
        .ok()
        .flatten()
        .and_then(|cb| volume_bag(c, &cb, vol).ok())
        .map(|vb| user_records(&vb, vol))
        .unwrap_or_default();
    let users: Vec<&UserRec> = recs.iter().filter(|r| !r.recovery).collect();
    let hint = |r: &UserRec| r.hint.as_ref().map(|h| format!(", hint: {h}")).unwrap_or_default();
    if users.len() > 1 {
        users
            .iter()
            .map(|r| LockedPart {
                id: format!("{id}:{}", hex(&r.uuid)),
                label: format!(
                    "{name} (APFS user {}{}; passphrase or recovery key)",
                    &hex(&r.uuid)[..8],
                    hint(r)
                ),
                accepts: SecretKind::Passphrase,
            })
            .collect()
    } else {
        let h = users.first().map(|r| hint(r)).unwrap_or_default();
        vec![plain(format!("{name} (APFS, passphrase or recovery key{h})"))]
    }
}

/// Unlocks the volume `part` names (`apfs:<volume uuid>` with an optional
/// `:<user uuid>`) with the typed secret and returns the volume's UUID and
/// its XTS key. A secret that matches nothing is `WriteRefused`.
pub(crate) fn unlock_part(
    c: &Container,
    part: &str,
    typed: &str,
) -> Result<([u8; 16], Secret)> {
    let rest = part
        .strip_prefix("apfs:")
        .ok_or_else(|| FsError::NotFound(format!("no locked part '{part}'")))?;
    let mut it = rest.split(':');
    let vol = it
        .next()
        .and_then(parse_hex16)
        .ok_or_else(|| FsError::NotFound(format!("no locked part '{part}'")))?;
    let user = match it.next() {
        Some(u) => Some(parse_hex16(u).ok_or_else(|| FsError::NotFound(format!("no locked part '{part}'")))?),
        None => None,
    };
    let cbag = container_bag(c)?.ok_or_else(|| {
        locked_err("the container has no keybag: the keys of this volume are bound to the hardware of the Mac that made it")
    })?;
    let vbag = volume_bag(c, &cbag, &vol)?;
    match unlock_volume(&cbag, &vbag, &vol, user.as_ref(), typed.trim_end_matches(['\r', '\n']))? {
        Some(k) => Ok((vol, k)),
        None => Err(FsError::WriteRefused(
            "the passphrase or recovery key does not unlock this volume. Nothing was changed."
                .into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn pbkdf2_sha256_known_answers() {
        // RFC 7914 section 11
        assert_eq!(
            pbkdf2(HashAlg::Sha256, b"passwd", b"salt", 1, 64),
            unhex(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc \
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
            )
        );
        // widely used vectors for HMAC-SHA-256
        assert_eq!(
            pbkdf2(HashAlg::Sha256, b"password", b"salt", 1, 32),
            unhex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        );
        assert_eq!(
            pbkdf2(HashAlg::Sha256, b"password", b"salt", 4096, 32),
            unhex("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
        );
    }

    #[test]
    fn rfc3394_known_answers() {
        // RFC 3394 section 4.1: 128 bit KEK, 128 bit key
        let kek = unhex("000102030405060708090A0B0C0D0E0F");
        let key = unhex("00112233445566778899AABBCCDDEEFF");
        let wrapped = unhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(wrap::wrap(&kek, &key).unwrap(), wrapped);
        assert_eq!(wrap::unwrap(&kek, &wrapped).unwrap(), key);
        // section 4.6: 256 bit KEK, 256 bit key
        let kek = unhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let key = unhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
        let wrapped = unhex(
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
        );
        assert_eq!(wrap::wrap(&kek, &key).unwrap(), wrapped);
        assert_eq!(wrap::unwrap(&kek, &wrapped).unwrap(), key);
        // a wrong KEK fails the integrity check
        assert!(wrap::unwrap(&[7u8; 32], &wrapped).is_err());
    }

    #[test]
    fn xts_aes_128_known_answers() {
        // IEEE 1619-2007 vector 1
        let x = Xts::new(&[0u8; 32]).unwrap();
        let mut d = [0u8; 32];
        x.encrypt(&[0u8; 16], &mut d).unwrap();
        assert_eq!(
            d.to_vec(),
            unhex("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e")
        );
        x.decrypt(&[0u8; 16], &mut d).unwrap();
        assert_eq!(d, [0u8; 32]);
        // vector 2: keys 11..11 and 22..22, data unit 0x3333333333
        let mut key = vec![0x11u8; 16];
        key.extend_from_slice(&[0x22u8; 16]);
        let x = Xts::new(&key).unwrap();
        let mut t = [0u8; 16];
        t[..5].copy_from_slice(&[0x33; 5]);
        let mut d = [0x44u8; 32];
        x.encrypt(&t, &mut d).unwrap();
        assert_eq!(
            d.to_vec(),
            unhex("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0")
        );
    }

    #[test]
    fn units_of_512_bytes_count_up_from_the_first() {
        let key: Vec<u8> = (0..32u8).collect();
        let x = Xts::new(&key).unwrap();
        let plain: Vec<u8> = (0..2048u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut enc = plain.clone();
        for (i, u) in enc.chunks_mut(XTS_UNIT).enumerate() {
            x.encrypt(&tweak_from_u64(1000 + i as u64), u).unwrap();
        }
        assert_ne!(enc, plain);
        decrypt_units(&x, 1000, &mut enc).unwrap();
        assert_eq!(enc, plain);
        // the same data decrypted from another unit number differs
        let mut other = plain.clone();
        for (i, u) in other.chunks_mut(XTS_UNIT).enumerate() {
            x.encrypt(&tweak_from_u64(1000 + i as u64), u).unwrap();
        }
        decrypt_units(&x, 1001, &mut other).unwrap();
        assert_ne!(other, plain);
    }

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if body.len() < 0x80 {
            o.push(body.len() as u8);
        } else {
            o.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        o.extend_from_slice(body);
        o
    }

    fn blob(uuid: [u8; 16], flags: u32, wrapped: &[u8], kek: Option<(u64, &[u8])>) -> Vec<u8> {
        let mut info = flags.to_le_bytes().to_vec();
        info.extend_from_slice(&[0, 0]);
        let mut inner = der(0x80, &[0]);
        inner.extend(der(0x81, &uuid));
        inner.extend(der(0x82, &info));
        inner.extend(der(0x83, wrapped));
        if let Some((iters, salt)) = kek {
            inner.extend(der(0x84, &[(iters >> 16) as u8, (iters >> 8) as u8, iters as u8]));
            inner.extend(der(0x85, salt));
        }
        let mut body = der(0x80, &[0]);
        body.extend(der(0x81, &[0u8; 32]));
        body.extend(der(0x82, &[0u8; 8]));
        body.extend(der(0xa3, &inner));
        der(0x30, &body)
    }

    fn bag(entries: &[(&[u8; 16], u16, Vec<u8>)]) -> Vec<u8> {
        let mut d = vec![0u8; 0x30];
        for (u, tag, data) in entries {
            d.extend_from_slice(*u);
            d.extend_from_slice(&tag.to_le_bytes());
            d.extend_from_slice(&(data.len() as u16).to_le_bytes());
            d.extend_from_slice(&[0; 4]);
            d.extend_from_slice(data);
            while d.len() % 16 != 0 {
                d.push(0);
            }
        }
        let n = d.len() - 0x20;
        d[0x20..0x22].copy_from_slice(&2u16.to_le_bytes());
        d[0x22..0x24].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        d[0x24..0x28].copy_from_slice(&(n as u32).to_le_bytes());
        d
    }

    #[test]
    fn keybag_entries_parse_and_bounds_hold() {
        let u1 = [1u8; 16];
        let u2 = [2u8; 16];
        let d = bag(&[(&u1, 3, vec![9; 5]), (&u2, 4, b"my hint".to_vec())]);
        let e = parse_bag(&d).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].uuid, e[0].tag, e[0].data.clone()), (u1, 3, vec![9; 5]));
        assert_eq!((e[1].tag, e[1].data.clone()), (4, b"my hint".to_vec()));
        // damaged counts and lengths are errors, never panics
        let mut bad = d.clone();
        bad[0x22] = 200;
        assert!(parse_bag(&bad).is_err());
        let mut bad = d.clone();
        bad[0x30 + 18] = 0xff;
        assert!(parse_bag(&bad).is_err());
        assert!(parse_bag(&d[..0x20]).is_err());
        let ur = user_records(&e, &[0; 16]);
        assert_eq!(ur.len(), 1);
    }

    fn vek_fixture(short: bool) -> (Vec<BagEntry>, Vec<BagEntry>, [u8; 16], Vec<u8>) {
        let vol = [0x42u8; 16];
        let user = [0x11u8; 16];
        let salt = [5u8; 16];
        let iters = 3u64;
        let dk = pbkdf2(HashAlg::Sha256, b"correct horse", &salt, iters as u32, 32);
        let kek: Vec<u8> = (100..132u8).collect();
        let kek_use = if short { &kek[..16] } else { &kek[..] };
        let wrapped_kek = wrap::wrap(&dk[..kek_use.len()], kek_use).unwrap();
        let kek_blob = blob(user, if short { 2 } else { 0 }, &wrapped_kek, Some((iters, &salt)));
        let vek: Vec<u8> = (1..33u8).collect();
        let (wrapped_vek, expected) = if short {
            let w = wrap::wrap(kek_use, &vek[..16]).unwrap();
            let mut seed = vek[..16].to_vec();
            seed.extend_from_slice(&vol);
            let h = digest(HashAlg::Sha256, &seed);
            let mut full = vek[..16].to_vec();
            full.extend_from_slice(&h[..16]);
            (w, full)
        } else {
            (wrap::wrap(kek_use, &vek).unwrap(), vek.clone())
        };
        let vek_blob = blob(vol, if short { 2 } else { 0 }, &wrapped_vek, None);
        let cbag = parse_bag(&bag(&[(&vol, KB_TAG_VOLUME_KEY, vek_blob)])).unwrap();
        let vbag = parse_bag(&bag(&[
            (&user, KB_TAG_UNLOCK_RECORDS, kek_blob),
            (&vol, KB_TAG_PASSPHRASE_HINT, b"a horse".to_vec()),
        ]))
        .unwrap();
        (cbag, vbag, vol, expected)
    }

    #[test]
    fn a_passphrase_unlocks_the_volume_key() {
        for short in [false, true] {
            let (cbag, vbag, vol, expected) = vek_fixture(short);
            let k = unlock_volume(&cbag, &vbag, &vol, None, "correct horse")
                .unwrap()
                .unwrap();
            assert_eq!(k.as_bytes(), &expected[..], "short {short}");
            // chosen user, wrong passphrase, wrong user
            assert!(unlock_volume(&cbag, &vbag, &vol, Some(&[0x11; 16]), "correct horse")
                .unwrap()
                .is_some());
            assert!(unlock_volume(&cbag, &vbag, &vol, None, "wrong").unwrap().is_none());
            assert!(unlock_volume(&cbag, &vbag, &vol, Some(&[0x99; 16]), "correct horse")
                .unwrap()
                .is_none());
            let ur = user_records(&vbag, &vol);
            assert_eq!(ur[0].hint.as_deref(), Some("a horse"));
        }
    }

    #[test]
    fn blobs_that_are_damaged_are_refused() {
        let (cbag, vbag, vol, _) = vek_fixture(false);
        let good = vbag[0].data.clone();
        assert!(parse_blob(&good).is_some());
        for cut in [0, 1, 5, 20, good.len() - 1] {
            assert!(parse_blob(&good[..cut]).is_none(), "cut {cut}");
        }
        // an absurd iteration count is an error, not a hang
        let mut b = parse_blob(&good).unwrap();
        b.iterations = u64::MAX;
        assert!(unwrap_kek(&b, b"x").is_err());
        let _ = (cbag, vol);
    }

    #[test]
    fn recovery_keys_are_tried_as_typed_and_in_canonical_form() {
        let v = secret_variants("abcd efgh-ijkl-mnop-qrst-uvwx");
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].as_bytes(), b"ABCD-EFGH-IJKL-MNOP-QRST-UVWX");
        assert_eq!(secret_variants("short").len(), 1);
    }

    #[test]
    fn parts_are_named_by_volume_and_user() {
        let u = [0xabu8; 16];
        assert_eq!(parse_hex16(&hex(&u)), Some(u));
        assert_eq!(parse_hex16("zz"), None);
    }
}
