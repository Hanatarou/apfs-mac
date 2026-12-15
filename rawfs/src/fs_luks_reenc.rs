//! LUKS2 volumes in the middle of an online (or offline) reencryption.
//!
//! The header keeps the reencryption state in three places: the `segments`
//! (the table that is live: the part already done, the hotzone with the
//! flag `in-reencryption`, the part still to do; plus the `backup-previous`,
//! `backup-final` and `backup-moved-segment` copies that are not part of the
//! table), the `reencrypt` key slot (direction, mode and the resilience area)
//! and the digests (which volume key belongs to which segment).
//!
//! Reading follows `libcryptsetup` (`reencrypt_recover_segment`): the live
//! segments are read one after the other, each with its own cipher and key,
//! and the hotzone, whose disk content may be half old and half new after a
//! crash, is read the way the recovery would have rewritten it:
//!
//! - `checksum`: the area holds the hash of every block of the hotzone as it
//!   was before the zone was overwritten; a block that still hashes to it is
//!   old data (decrypted with the old cipher), any other is already new;
//! - `journal`: the area holds the old ciphertext of the whole hotzone;
//! - `datashift`: the old ciphertext is still where the shift left it (in the
//!   moved segment when the hotzone is the first segment, else at the hotzone
//!   address plus or minus the shift size);
//! - `datashift-checksum` / `datashift-journal` use the second protection for
//!   a hotzone at offset 0;
//! - `none`: nothing can be recovered; the hotzone reads as an error.
//!
//! Writing is refused for as long as the header says the volume is being
//! reencrypted (that state must first be finished or reverted).

use super::{Header, J, Keys, SectorCipher, Seg, bad, ioerr, parse_hash, unsup};
use crate::crypto::aead::ct_eq;
use crate::crypto::hash::{HashAlg, digest};
use crate::disk::{DiskSource, read_exact_at};
use crate::fs_core::Result;
use std::io;

/// Largest block read and decrypted in one step.
const CHUNK: u64 = 1 << 20;

/// How the hotzone is protected against a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prot {
    Checksum { hash: HashAlg, block: usize },
    Journal,
    Unprotected,
    Datashift(u64),
}

/// The `reencrypt` key slot.
pub(super) struct Keyslot {
    decrypt: bool,
    forward: bool,
    primary: Prot,
    secondary: Option<Prot>,
    area_off: u64,
    area_size: u64,
}

/// Reads the `reencrypt` key slot object.
pub(super) fn parse_keyslot(_id: u32, s: &J) -> Result<Keyslot> {
    let mode = s.get("mode").and_then(J::str).unwrap_or("reencrypt");
    let decrypt = match mode {
        "reencrypt" | "encrypt" => false,
        "decrypt" => true,
        o => return Err(bad(format!("reencryption mode '{o}'"))),
    };
    let forward = match s.get("direction").and_then(J::str).unwrap_or("forward") {
        "forward" => true,
        "backward" => false,
        o => return Err(bad(format!("reencryption direction '{o}'"))),
    };
    let area = s.get("area").ok_or_else(|| bad("reencrypt area"))?;
    let ty = area.get("type").and_then(J::str).ok_or_else(|| bad("reencrypt area type"))?;
    let area_off = area.get("offset").and_then(J::u64).ok_or_else(|| bad("reencrypt area offset"))?;
    let area_size = area.get("size").and_then(J::u64).ok_or_else(|| bad("reencrypt area size"))?;
    let csum = || -> Result<Prot> {
        let hash = parse_hash(area.get("hash").and_then(J::str).unwrap_or(""))?;
        let block = area.get("sector_size").and_then(J::u64).unwrap_or(0);
        if !(512..=1 << 16).contains(&block) || block % 512 != 0 {
            return Err(bad("checksum block size"));
        }
        Ok(Prot::Checksum { hash, block: block as usize })
    };
    let shift = || area.get("shift_size").and_then(J::u64).ok_or_else(|| bad("shift_size"));
    let (primary, secondary) = match ty {
        "checksum" => (csum()?, None),
        "journal" => (Prot::Journal, None),
        "none" => (Prot::Unprotected, None),
        "datashift" => (Prot::Datashift(shift()?), None),
        "datashift-checksum" => (Prot::Datashift(shift()?), Some(csum()?)),
        "datashift-journal" => (Prot::Datashift(shift()?), Some(Prot::Journal)),
        o => return Err(unsup(format!("reencryption resilience '{o}'"))),
    };
    Ok(Keyslot { decrypt, forward, primary, secondary, area_off, area_size })
}

/// A cipher and its sector size; `None` is a linear (unencrypted) side.
type Side = Option<(SectorCipher, usize)>;

/// The hotzone.
struct Hot {
    new: Side,
    old: Side,
    /// IV number of the start of the hotzone.
    crash_iv: u64,
    prot: Prot,
    /// The resilience area (absolute).
    area_abs: u64,
    area_size: u64,
    /// Datashift: where the old ciphertext is, and the IV number there.
    src_abs: u64,
    src_iv: u64,
}

enum Kind {
    Linear,
    Crypt { c: SectorCipher, sector: usize, iv: u64 },
    Hot(Box<Hot>),
}

struct Part {
    start: u64,
    len: u64,
    /// Absolute offset of the segment on the device.
    dev: u64,
    kind: Kind,
}

/// The volume as the header says it is mid-reencryption, read only.
pub(super) struct SegSource {
    inner: Box<dyn DiskSource>,
    total: u64,
    parts: Vec<Part>,
}

fn seg_key<'a>(h: &Header, keys: &Keys<'a>, s: &Seg) -> Result<&'a [u8]> {
    if let Keys::Single(k) = keys {
        return Ok(k);
    }
    if h.digests.iter().any(|d| d.segments.contains(&s.id)) {
        return h.key_of(keys, s.id);
    }
    // a segment the digests do not list gets the key of the backup segment
    // that has its cipher
    for flag in ["backup-final", "backup-previous"] {
        if let Some(b) = h.segs.iter().find(|x| x.has(flag)) {
            if !b.linear && b.enc == s.enc && h.digests.iter().any(|d| d.segments.contains(&b.id)) {
                return h.key_of(keys, b.id);
            }
        }
    }
    Err(bad("a segment has no volume key"))
}

fn seg_cipher(h: &Header, keys: &Keys, s: &Seg) -> Result<Side> {
    if s.linear {
        return Ok(None);
    }
    let mode = s.mode.ok_or_else(|| bad("segment without a cipher"))?;
    let key = seg_key(h, keys, s)?;
    Ok(Some((SectorCipher::new(mode, key)?, s.sector_size as usize)))
}

fn make_hot(h: &Header, keys: &Keys, hot: &Seg, base: u64) -> Result<Hot> {
    let ks = h
        .reenc
        .as_ref()
        .ok_or_else(|| unsup("a segment in reencryption without a reencrypt key slot"))?;
    let find = |flag: &str| h.segs.iter().find(|s| s.has(flag));
    let fin = find("backup-final").ok_or_else(|| bad("no backup-final segment"))?;
    let prev = find("backup-previous").ok_or_else(|| bad("no backup-previous segment"))?;
    let rh_off = hot.offset.checked_sub(fin.offset).ok_or_else(|| bad("the hotzone lies before the data"))?;
    let len = hot.size.ok_or_else(|| bad("the hotzone has no size"))?;
    if len < 512 {
        return Err(bad("the hotzone is too small"));
    }
    let new = seg_cipher(h, keys, hot)?;
    let old = seg_cipher(h, keys, prev)?;
    let crash_iv = if ks.decrypt { rh_off >> 9 } else { hot.iv_tweak };
    let prot = match (rh_off, ks.secondary) {
        (0, Some(p)) => p,
        _ => ks.primary,
    };
    let hot_abs = base.checked_add(hot.offset).ok_or_else(|| bad("segment offset"))?;
    let area_abs = base.checked_add(ks.area_off).ok_or_else(|| bad("reencrypt area offset"))?;
    let (mut src_abs, mut src_iv) = (0, 0);
    match prot {
        Prot::Checksum { hash, block } => {
            let ok = |s: &Side| s.as_ref().is_none_or(|x| block % x.1 == 0);
            if !ok(&old) || !ok(&new) {
                return Err(unsup("a checksum block that is not a multiple of the sector size"));
            }
            let count = len / block as u64;
            if count * hash.len() as u64 > ks.area_size {
                return Err(bad("the checksum area is too small for the hotzone"));
            }
        }
        Prot::Journal => {
            if len > ks.area_size {
                return Err(bad("the journal area is too small for the hotzone"));
            }
        }
        Prot::Datashift(shift) => {
            if hot.id == 0 {
                let m = find("backup-moved-segment").ok_or_else(|| unsup("no moved segment for a datashift hotzone"))?;
                src_abs = base.checked_add(m.offset).ok_or_else(|| bad("segment offset"))?;
                src_iv = 0;
            } else {
                src_abs = if ks.forward { hot_abs.checked_add(shift) } else { hot_abs.checked_sub(shift) }
                    .ok_or_else(|| bad("data shift"))?;
                src_iv = crash_iv;
            }
        }
        Prot::Unprotected => {}
    }
    Ok(Hot { new, old, crash_iv, prot, area_abs, area_size: ks.area_size, src_abs, src_iv })
}

/// Opens the volume mid-reencryption (or with several segments).
pub(super) fn open(h: &Header, inner: Box<dyn DiskSource>, base: u64, keys: &Keys) -> Result<SegSource> {
    if h.segs.iter().any(|s| s.integrity.is_some()) {
        return Err(unsup("reencryption of a volume with integrity (dm-integrity)"));
    }
    let dev = inner.size()?;
    let live: Vec<&Seg> = h.segs.iter().filter(|s| !s.backup()).collect();
    if live.is_empty() {
        return Err(bad("no segment"));
    }
    let mut parts = Vec::new();
    let mut logical = 0u64;
    for (n, s) in live.iter().enumerate() {
        let abs = base.checked_add(s.offset).ok_or_else(|| bad("segment offset"))?;
        let avail = dev.saturating_sub(abs);
        let len = match s.size {
            Some(x) => x.min(avail),
            None if n + 1 == live.len() => avail,
            None => return Err(bad("a dynamic segment that is not the last")),
        };
        let (kind, len) = if s.has("in-reencryption") {
            (Kind::Hot(Box::new(make_hot(h, keys, s, base)?)), len)
        } else if s.linear {
            (Kind::Linear, len)
        } else {
            let mode = s.mode.ok_or_else(|| bad("segment without a cipher"))?;
            let key = seg_key(h, keys, s)?;
            let sector = s.sector_size as usize;
            (
                Kind::Crypt { c: SectorCipher::new(mode, key)?, sector, iv: s.iv_tweak },
                len / sector as u64 * sector as u64,
            )
        };
        parts.push(Part { start: logical, len, dev: abs, kind });
        logical = logical.checked_add(len).ok_or_else(|| bad("volume size"))?;
    }
    Ok(SegSource { inner, total: logical, parts })
}

impl Hot {
    /// Reads `buf.len()` plaintext bytes of the hotzone from `off`; the zone
    /// is `len` bytes at the absolute offset `dev`.
    fn read(&self, inner: &dyn DiskSource, dev: u64, len: u64, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let unit = match self.prot {
            Prot::Checksum { block, .. } => block as u64,
            _ => self.old.as_ref().map_or(512, |o| o.1 as u64),
        };
        let step = (CHUNK / unit).max(1) * unit;
        let end = off + buf.len() as u64;
        let mut pos = off;
        while pos < end {
            let c0 = pos / unit * unit;
            let c1 = (c0 + step).min(len);
            let mut data = vec![0u8; (c1 - c0) as usize];
            self.chunk(inner, dev, c0, &mut data)?;
            let take = (c1.min(end) - pos) as usize;
            let from = (pos - c0) as usize;
            let at = (pos - off) as usize;
            buf[at..at + take].copy_from_slice(&data[from..from + take]);
            crate::crypto::wipe(&mut data);
            pos = c1;
        }
        Ok(())
    }

    /// The plaintext of the zone bytes `[c0, c0 + data.len())`.
    fn chunk(&self, inner: &dyn DiskSource, dev: u64, c0: u64, data: &mut [u8]) -> io::Result<()> {
        let unit_iv = |iv: u64, at: u64| iv + at / 512;
        match self.prot {
            Prot::Unprotected => Err(io::Error::other(
                "luks: the hotzone of this reencryption has no resilience data (mode none); it cannot be read",
            )),
            Prot::Journal | Prot::Datashift(_) => {
                let (src, iv) = if self.prot == Prot::Journal {
                    (self.area_abs, self.crash_iv)
                } else {
                    (self.src_abs, self.src_iv)
                };
                if self.prot == Prot::Journal && c0 + data.len() as u64 > self.area_size {
                    return Err(io::Error::other("luks: the journal area is too small"));
                }
                read_exact_at(inner, src + c0, data)?;
                if let Some((c, sector)) = &self.old {
                    c.crypt_sectors(unit_iv(iv, c0), *sector, data, false).map_err(ioerr)?;
                }
                Ok(())
            }
            Prot::Checksum { hash, block } => {
                read_exact_at(inner, dev + c0, data)?;
                let hs = hash.len();
                let total_blocks = self.area_size / hs as u64;
                let first = c0 / block as u64;
                let full = data.len() / block;
                let mut stored = vec![0u8; full.min(total_blocks.saturating_sub(first) as usize) * hs];
                if !stored.is_empty() {
                    read_exact_at(inner, self.area_abs + first * hs as u64, &mut stored)?;
                }
                for (k, blk) in data.chunks_mut(block).enumerate() {
                    let at = c0 + (k * block) as u64;
                    let old_data = blk.len() == block
                        && (k + 1) * hs <= stored.len()
                        && ct_eq(&digest(hash, blk), &stored[k * hs..(k + 1) * hs]);
                    let side = if old_data { &self.old } else { &self.new };
                    if let Some((c, sector)) = side {
                        c.crypt_sectors(unit_iv(self.crash_iv, at), *sector, blk, false).map_err(ioerr)?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl Part {
    fn read(&self, inner: &dyn DiskSource, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.kind {
            Kind::Linear => read_exact_at(inner, self.dev + rel, buf),
            Kind::Crypt { c, sector, iv } => {
                let ss = *sector as u64;
                let first = rel / ss;
                let last = (rel + buf.len() as u64 - 1) / ss;
                let mut raw = vec![0u8; ((last - first + 1) * ss) as usize];
                read_exact_at(inner, self.dev + first * ss, &mut raw)?;
                c.crypt_sectors(iv + first * (ss / 512), *sector, &mut raw, false).map_err(ioerr)?;
                let skip = (rel - first * ss) as usize;
                buf.copy_from_slice(&raw[skip..skip + buf.len()]);
                crate::crypto::wipe(&mut raw);
                Ok(())
            }
            Kind::Hot(h) => h.read(inner, self.dev, self.len, rel, buf),
        }
    }
}

impl DiskSource for SegSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.total || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.total - offset) as usize;
        let mut done = 0;
        while done < n {
            let pos = offset + done as u64;
            let Some(p) = self.parts.iter().find(|p| pos >= p.start && pos < p.start + p.len) else {
                break;
            };
            let rel = pos - p.start;
            let take = ((p.len - rel) as usize).min(n - done);
            p.read(&*self.inner, rel, &mut buf[done..done + take])?;
            done += take;
        }
        Ok(done)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "luks: the volume is in the middle of a reencryption; writing is refused until it is finished",
        ))
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Chain, Iv, JP, Mode};
    use super::*;
    use crate::crypto::modes::Alg;
    use std::sync::Mutex;

    struct Mem(Mutex<Vec<u8>>);

    impl DiskSource for Mem {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let o = offset as usize;
            if o >= g.len() {
                return Ok(0);
            }
            let n = buf.len().min(g.len() - o);
            buf[..n].copy_from_slice(&g[o..o + n]);
            Ok(n)
        }
        fn size(&self) -> io::Result<u64> {
            Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).len() as u64)
        }
    }

    fn json(s: &str) -> J {
        JP { b: s.as_bytes(), i: 0 }.val(0).unwrap()
    }

    #[test]
    fn keyslot_areas_parse() {
        let k = parse_keyslot(
            3,
            &json(r#"{"type":"reencrypt","mode":"reencrypt","direction":"backward","key_size":1,
              "area":{"type":"datashift-checksum","offset":"32768","size":"262144","hash":"sha256","sector_size":4096,"shift_size":"1048576"}}"#),
        )
        .unwrap();
        assert!(!k.forward && !k.decrypt);
        assert_eq!(k.primary, Prot::Datashift(1 << 20));
        assert_eq!(k.secondary, Some(Prot::Checksum { hash: HashAlg::Sha256, block: 4096 }));
        assert_eq!((k.area_off, k.area_size), (32768, 262144));
        let k = parse_keyslot(
            3,
            &json(r#"{"type":"reencrypt","mode":"decrypt","direction":"forward","key_size":1,
              "area":{"type":"journal","offset":"0","size":"4096"}}"#),
        )
        .unwrap();
        assert!(k.forward && k.decrypt && k.primary == Prot::Journal && k.secondary.is_none());
        assert!(parse_keyslot(3, &json(r#"{"direction":"sideways","area":{"type":"none","offset":"0","size":"0"}}"#)).is_err());
        assert!(parse_keyslot(3, &json(r#"{"area":{"type":"checksum","offset":"0","size":"0","hash":"sha256","sector_size":100}}"#)).is_err());
    }

    fn cipher(key_byte: u8) -> SectorCipher {
        let key: Vec<u8> = (0..64u8).map(|i| i ^ key_byte).collect();
        SectorCipher::new(Mode { alg: Alg::Aes, chain: Chain::Xts, iv: Iv::Plain64 }, &key).unwrap()
    }

    fn enc(c: &SectorCipher, iv: u64, p: &[u8]) -> Vec<u8> {
        let mut d = p.to_vec();
        c.crypt_sectors(iv, 512, &mut d, true).unwrap();
        d
    }

    fn plain(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + i / 512) as u8).collect()
    }

    fn hot(prot: Prot, area_abs: u64, area_size: u64, src_abs: u64, src_iv: u64) -> Hot {
        Hot {
            new: Some((cipher(0x55), 512)),
            old: Some((cipher(0x11), 512)),
            crash_iv: 24,
            prot,
            area_abs,
            area_size,
            src_abs,
            src_iv,
        }
    }

    #[test]
    fn hotzone_journal_datashift_checksum_and_none() {
        let (o, n) = (cipher(0x11), cipher(0x55));
        let p = plain(4096);
        let old = enc(&o, 24, &p);
        let new = enc(&n, 24, &p);
        // journal: the area holds the old ciphertext, the zone itself is noise
        let mut img = vec![0xAAu8; 16384];
        img[8192..8192 + 4096].copy_from_slice(&old);
        let m = Mem(Mutex::new(img));
        let h = hot(Prot::Journal, 8192, 4096, 0, 0);
        let mut got = vec![0u8; 4096];
        h.read(&m, 0, 4096, 0, &mut got).unwrap();
        assert_eq!(got, p);
        let mut part = vec![0u8; 700];
        h.read(&m, 0, 4096, 1000, &mut part).unwrap();
        assert_eq!(part[..], p[1000..1700]);

        // datashift: the old ciphertext is at the source
        let mut img = vec![0xAAu8; 16384];
        img[4096..8192].copy_from_slice(&old);
        let m = Mem(Mutex::new(img));
        let h = hot(Prot::Datashift(4096), 0, 0, 4096, 24);
        h.read(&m, 0, 4096, 0, &mut got).unwrap();
        assert_eq!(got, p);

        // checksum: blocks 0 and 2 are still old, 1 and 3 are already new
        let mut img = vec![0u8; 16384];
        let mut zone = old.clone();
        zone[1024..2048].copy_from_slice(&new[1024..2048]);
        zone[3072..4096].copy_from_slice(&new[3072..4096]);
        img[..4096].copy_from_slice(&zone);
        for b in 0..4 {
            let h32 = digest(HashAlg::Sha256, &old[b * 1024..(b + 1) * 1024]);
            img[8192 + b * 32..8192 + (b + 1) * 32].copy_from_slice(&h32);
        }
        let m = Mem(Mutex::new(img));
        let h = hot(Prot::Checksum { hash: HashAlg::Sha256, block: 1024 }, 8192, 4096, 0, 0);
        h.read(&m, 0, 4096, 0, &mut got).unwrap();
        assert_eq!(got, p);

        // none: an error, never garbage
        let h = hot(Prot::Unprotected, 0, 0, 0, 0);
        assert!(h.read(&m, 0, 4096, 0, &mut got).is_err());
    }

    #[test]
    fn segments_are_read_in_order_and_writes_are_refused() {
        let c = cipher(0x22);
        let p = plain(2048);
        let raw = enc(&c, 8, &p);
        let mut img = vec![0u8; 8192];
        img[512..512 + 2048].copy_from_slice(&raw);
        let src = SegSource {
            inner: Box::new(Mem(Mutex::new(img))),
            total: 1024 + 2048,
            parts: vec![
                Part { start: 0, len: 1024, dev: 4096, kind: Kind::Linear },
                Part { start: 1024, len: 2048, dev: 512, kind: Kind::Crypt { c, sector: 512, iv: 8 } },
            ],
        };
        let mut got = vec![0u8; 3072];
        assert_eq!(src.read_at(0, &mut got).unwrap(), 3072);
        assert!(got[..1024].iter().all(|&b| b == 0));
        // the IV of a segment counts from the segment start
        let mut part = vec![0u8; 2048];
        assert_eq!(src.read_at(1024, &mut part).unwrap(), 2048);
        assert_eq!(part, p);
        assert!(src.write_at(0, b"x").is_err());
    }
}
