//! `cache` segments of LVM2 (dm-cache, `drivers/md/dm-cache-*.c`): an origin
//! volume with a fast volume holding copies of some of its blocks.
//!
//! What is read from the metadata volume (`cmeta`, or the first part of a
//! cachevol), as `dm-cache-metadata.c` writes it:
//!
//! - the superblock in block 0 (4096 bytes, crc32c xor 9031977, magic
//!   `06142003`, version 1 or 2, flags `CLEAN_SHUTDOWN` = 1 and
//!   `NEEDS_CHECK` = 2, the data block size in sectors, the number of cache
//!   blocks, the roots of the mapping array and, in version 2, of the dirty
//!   bitset);
//! - the mapping array: a dm-array (a btree of array blocks, crc32c xor
//!   595846735, 509 entries of 8 bytes each) with one entry per cache block,
//!   `(origin block << 16) | flags` with `VALID` = 1 and `DIRTY` = 2;
//! - the dirty state: when the cache was not shut down cleanly every valid
//!   block counts as dirty; otherwise the `DIRTY` flag (version 1) or the
//!   dirty bitset (version 2, a dm-bitset: 64 bits per array entry).
//!
//! Reads: a block with a valid mapping reads from the cache volume (a clean
//! one falls back to the origin if the cache cannot be read: it holds the
//! same bytes), any other block from the origin. Writes never change the
//! metadata, so the mapping stays exactly as the kernel left it, and each
//! block is written where it stays consistent with it:
//!
//! - a dirty block (the cache holds the only up to date copy): the cache;
//! - a clean block: the origin first, flushed, then the cache (the order of
//!   the kernel's writethrough), so that whichever one a crash leaves, a
//!   read gives the old or the new bytes and never a mix;
//! - a block without a mapping: the origin (a new mapping would change the
//!   metadata).

use super::snap::{Layer, Slice, corrupt_cache, corrupt_lv, lock, unsupported_version};
use super::text::{SegKind, Section};
use super::thin::block_csum;
use super::Vg;
use crate::disk::{le32, le64};
use crate::fs_core::{FsError, Result, eof_or};
use std::collections::HashSet;
use std::io;
use std::sync::{Arc, Mutex};

const BLOCK: usize = 4096;
const SUPER_XOR: u32 = 9_031_977;
const BTREE_XOR: u32 = 121_107;
const ARRAY_XOR: u32 = 595_846_735;
const MAGIC: u64 = 0o6142003;
const ARRAY_HEADER: usize = 24;
/// Entries of 8 bytes in one array block.
const PER_ABLOCK: u64 = ((BLOCK - ARRAY_HEADER) / 8) as u64;
const MAX_DEPTH: usize = 16;
/// Most cache blocks accepted.
const MAX_CACHE_BLOCKS: u64 = 1 << 28;
const M_VALID: u64 = 1;
const M_DIRTY: u64 = 2;
const FLAG_CLEAN: u32 = 1;
const FLAG_NEEDS_CHECK: u32 = 2;

/// A metadata block with the checksum constant of its kind (the checksum
/// and the block number are those of the btree and superblock headers).
fn block(meta: &Slice, b: u64, xor: u32) -> Result<Vec<u8>> {
    let v = raw(meta, b)?;
    if le32(&v, 0) != block_csum(&v[4..], xor) {
        return Err(corrupt_cache(format!("checksum of cache metadata block {b}")));
    }
    if le64(&v, 8) != b {
        return Err(corrupt_cache(format!("cache metadata block {b} says it is block {}", le64(&v, 8))));
    }
    Ok(v)
}

fn raw(meta: &Slice, b: u64) -> Result<Vec<u8>> {
    let at = b
        .checked_mul(BLOCK as u64)
        .filter(|a| a.saturating_add(BLOCK as u64) <= meta.len)
        .ok_or_else(|| corrupt_cache(format!("cache metadata block {b} is outside the metadata volume")))?;
    let mut v = vec![0u8; BLOCK];
    meta.read(at, &mut v)
        .map_err(|e| eof_or(e, || corrupt_cache("the cache metadata volume ends inside a block")))?;
    Ok(v)
}

/// The block numbers of the array blocks of the dm-array at `root`, in
/// order, from its btree (keys 0, 1, 2, ...); at least `need` of them.
fn array_blocks(meta: &Slice, root: u64, need: u64) -> Result<Vec<u64>> {
    let mut out: Vec<u64> = Vec::new();
    if need == 0 {
        return Ok(out);
    }
    let cap = need.saturating_mul(2).saturating_add(64);
    let mut seen: HashSet<u64> = HashSet::new();
    let mut stack = vec![(root, 0usize)];
    while let Some((b, depth)) = stack.pop() {
        if depth > MAX_DEPTH || seen.len() as u64 > cap || !seen.insert(b) {
            return Err(corrupt_cache("the cache mapping btree is damaged"));
        }
        let n = block(meta, b, BTREE_XOR)?;
        let (flags, nr, max, vs) = (le32(&n, 4), le32(&n, 16) as usize, le32(&n, 20) as usize, le32(&n, 24) as usize);
        let internal = flags == 1;
        if !(flags == 1 || flags == 2) || vs != 8 || max > BLOCK || nr > max || 32 + max * 16 > BLOCK {
            return Err(corrupt_cache(format!("cache mapping btree node {b}")));
        }
        let values = 32 + max * 8;
        if internal {
            for i in (0..nr).rev() {
                stack.push((le64(&n, values + i * 8), depth + 1));
            }
        } else {
            for i in 0..nr {
                if le64(&n, 32 + i * 8) != out.len() as u64 {
                    return Err(corrupt_cache("the cache mapping array has a gap"));
                }
                out.push(le64(&n, values + i * 8));
                if out.len() as u64 > cap {
                    return Err(corrupt_cache("the cache mapping array is too long"));
                }
            }
        }
    }
    if (out.len() as u64) < need {
        return Err(corrupt_cache("the cache mapping array is shorter than the cache"));
    }
    Ok(out)
}

/// One array block holding at least `expect` entries.
fn ablock(meta: &Slice, b: u64, expect: u64) -> Result<Vec<u8>> {
    let v = raw(meta, b)?;
    if le32(&v, 0) != block_csum(&v[4..], ARRAY_XOR)
        || le64(&v, 16) != b
        || u64::from(le32(&v, 4)) != PER_ABLOCK
        || le32(&v, 12) != 8
        || u64::from(le32(&v, 8)) < expect
    {
        return Err(corrupt_cache(format!("cache mapping array block {b}")));
    }
    Ok(v)
}

/// The mappings of a cache.
struct Map {
    /// Cache block size in bytes.
    bs: u64,
    /// Origin blocks that are cached, sorted.
    obl: Vec<u64>,
    /// Same order: `cache block << 1 | dirty`.
    cb: Vec<u32>,
    /// Why the cache must not be written, if it must not.
    no_write: Option<String>,
}

impl Map {
    fn empty(bs: u64) -> Map {
        Map { bs, obl: Vec::new(), cb: Vec::new(), no_write: None }
    }

    /// (cache block, dirty) of origin block `o`.
    fn find(&self, o: u64) -> Option<(u64, bool)> {
        let i = self.obl.binary_search(&o).ok()?;
        let v = self.cb[i];
        Some((u64::from(v >> 1), v & 1 == 1))
    }

    fn load(meta: &Slice, data_len: u64, default_bs: u64) -> Result<Map> {
        let sb = raw(meta, 0)?;
        if sb.iter().all(|b| *b == 0) {
            // Never activated: the kernel makes the metadata at the first
            // activation, with nothing cached.
            return Ok(Map::empty(default_bs));
        }
        if le64(&sb, 32) != MAGIC {
            return Err(corrupt_cache("the cache metadata has no dm-cache superblock"));
        }
        if le32(&sb, 0) != block_csum(&sb[4..], SUPER_XOR) || le64(&sb, 8) != 0 {
            return Err(corrupt_cache("checksum of the dm-cache superblock"));
        }
        let version = le32(&sb, 40);
        if !(1..=2).contains(&version) {
            return Err(unsupported_version("dm-cache metadata", version));
        }
        if le32(&sb, 252) != 0 {
            return Err(FsError::Unsupported("LVM2: the dm-cache metadata uses features this version does not know".into()));
        }
        let flags = le32(&sb, 4);
        let sectors = u64::from(le32(&sb, 232));
        if !(64..=1 << 21).contains(&sectors) || sectors % 64 != 0 || le32(&sb, 236) != 8 {
            return Err(corrupt_cache("the dm-cache superblock has an impossible block size"));
        }
        let bs = sectors * 512;
        let n = u64::from(le32(&sb, 240));
        if n > MAX_CACHE_BLOCKS {
            return Err(corrupt_cache("the dm-cache superblock has too many cache blocks"));
        }
        if n.saturating_mul(bs) > data_len {
            return Err(corrupt_cache("the cache data volume is smaller than the cache blocks of the metadata"));
        }
        let mut no_write = None;
        if le32(&sb, 248) != 0 {
            no_write = Some("it uses read-only compatible features this version does not know".to_string());
        } else if flags & FLAG_NEEDS_CHECK != 0 {
            no_write = Some("it is marked as needing cache_check".to_string());
        }
        let clean = flags & FLAG_CLEAN != 0;
        let mut m = Map { bs, obl: Vec::new(), cb: Vec::new(), no_write };
        if n == 0 {
            return Ok(m);
        }
        let blocks = array_blocks(meta, le64(&sb, 192), n.div_ceil(PER_ABLOCK))?;
        // The dirty bitset of version 2, read whole (one bit per cache block).
        let bits: Option<Vec<u64>> = if clean && version == 2 {
            let words = n.div_ceil(64);
            let db = array_blocks(meta, le64(&sb, 284), words.div_ceil(PER_ABLOCK))?;
            let mut w = Vec::new();
            for (i, b) in db.iter().take(words.div_ceil(PER_ABLOCK) as usize).enumerate() {
                let expect = (words - i as u64 * PER_ABLOCK).min(PER_ABLOCK);
                let v = ablock(meta, *b, expect)?;
                for j in 0..expect as usize {
                    w.push(le64(&v, ARRAY_HEADER + j * 8));
                }
            }
            Some(w)
        } else {
            None
        };
        let mut found: Vec<(u64, u32)> = Vec::new();
        for (i, b) in blocks.iter().take(n.div_ceil(PER_ABLOCK) as usize).enumerate() {
            let expect = (n - i as u64 * PER_ABLOCK).min(PER_ABLOCK);
            let v = ablock(meta, *b, expect)?;
            for j in 0..expect {
                let val = le64(&v, ARRAY_HEADER + j as usize * 8);
                if val & M_VALID == 0 {
                    continue;
                }
                let idx = i as u64 * PER_ABLOCK + j;
                let dirty = if !clean {
                    true
                } else if let Some(w) = &bits {
                    (w[(idx / 64) as usize] >> (idx % 64)) & 1 == 1
                } else {
                    val & M_DIRTY != 0
                };
                found.push((val >> 16, ((idx as u32) << 1) | u32::from(dirty)));
            }
        }
        found.sort_unstable_by_key(|f| f.0);
        if found.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(corrupt_cache("two cache blocks hold the same origin block"));
        }
        m.obl = found.iter().map(|f| f.0).collect();
        m.cb = found.iter().map(|f| f.1).collect();
        Ok(m)
    }
}

struct CacheLayer {
    origin: Slice,
    data: Slice,
    meta: Slice,
    /// Block size to take when the metadata was never written.
    default_bs: u64,
    map: Mutex<Option<Arc<Map>>>,
}

/// A run of the volume and where it lives: `None` is the origin, else the
/// cache block and whether it is dirty.
type Piece = (u64, u64, Option<(u64, bool)>);

impl CacheLayer {
    fn map(&self) -> Result<Arc<Map>> {
        let mut g = lock(&self.map);
        if let Some(m) = &*g {
            return Ok(m.clone());
        }
        let m = Arc::new(Map::load(&self.meta, self.data.len, self.default_bs)?);
        *g = Some(m.clone());
        Ok(m)
    }

    /// `[from, to)` cut at the cache blocks, neighbours without a mapping joined.
    fn pieces(m: &Map, from: u64, to: u64) -> Vec<Piece> {
        let mut out: Vec<Piece> = Vec::new();
        let mut at = from;
        while at < to {
            let o = at / m.bs;
            let end = ((o + 1).saturating_mul(m.bs)).min(to);
            let hit = m.find(o);
            match out.last_mut() {
                Some(last) if hit.is_none() && last.2.is_none() => last.1 = end,
                _ => out.push((at, end, hit)),
            }
            at = end;
        }
        out
    }
}

impl Layer for CacheLayer {
    fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        let m = self.map().map_err(super::snap::to_io)?;
        for (a, b, hit) in Self::pieces(&m, rel, rel + buf.len() as u64) {
            let out = &mut buf[(a - rel) as usize..(b - rel) as usize];
            match hit {
                None => self.origin.read(a, out)?,
                Some((cb, dirty)) => {
                    let at = cb * m.bs + a % m.bs;
                    if let Err(e) = self.data.read(at, out) {
                        if dirty {
                            return Err(e);
                        }
                        self.origin.read(a, out)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn check_write(&self, rel: u64, len: usize) -> Result<()> {
        let m = self.map()?;
        if let Some(why) = &m.no_write {
            let touches = Self::pieces(&m, rel, rel + len as u64).iter().any(|p| p.2.is_some());
            if touches {
                return Err(FsError::WriteRefused(format!("LVM2: the cache metadata is not trusted ({why}), so it is not written")));
            }
        }
        Ok(())
    }

    fn write(&self, rel: u64, buf: &[u8]) -> Result<()> {
        let m = self.map()?;
        let pieces = Self::pieces(&m, rel, rel + buf.len() as u64);
        let part = |a: u64, b: u64| &buf[(a - rel) as usize..(b - rel) as usize];
        // Origin first (what a block without dirty data keeps), flushed
        // before the copies in the cache change.
        let mut origin_written = false;
        for &(a, b, hit) in &pieces {
            if !matches!(hit, Some((_, true))) {
                self.origin.write(a, part(a, b))?;
                origin_written = true;
            }
        }
        if origin_written {
            self.origin.flush()?;
        }
        for &(a, b, hit) in &pieces {
            if let Some((cb, _)) = hit {
                self.data.write(cb * m.bs + a % m.bs, part(a, b))?;
            }
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.origin.flush()?;
        self.data.flush()
    }
}

/// The layer of a `cache` segment of `name`.
pub(super) fn build(
    vg: &Vg,
    name: &str,
    sec: &Section,
    seg_len: u64,
    writable: bool,
    depth: usize,
) -> Result<Box<dyn Layer>> {
    let missing = |what: &str| corrupt_lv(name, format!("it has no {what}"));
    let origin_name = sec.str("origin").ok_or_else(|| missing("origin"))?;
    let pool_name = sec.str("cache_pool").ok_or_else(|| missing("cache pool"))?;
    let pool = vg.meta.lv(pool_name).ok_or_else(|| missing("cache pool volume"))?;
    let origin = Slice::of(vg.build(origin_name, writable, depth + 1)?)?;
    if origin.len < seg_len {
        return Err(corrupt_lv(name, "its origin is smaller than the volume"));
    }
    let (meta, data) = match pool.segments.first().map(|s| &s.kind) {
        Some(SegKind::Ext { ty, sec: ps }) if ty == "cache-pool" => {
            let m = ps.str("metadata").ok_or_else(|| missing("metadata volume"))?;
            let d = ps.str("data").ok_or_else(|| missing("data volume"))?;
            (
                Slice::of(vg.build(m, false, depth + 1)?)?,
                Slice::of(vg.build(d, writable, depth + 1)?)?,
            )
        }
        // A cachevol: one volume holding the metadata, then the data.
        _ => {
            let cvol = Slice::of(vg.build(pool_name, writable, depth + 1)?)?;
            let sectors = |k: &str| {
                sec.int(k)
                    .and_then(|v| v.checked_mul(512))
                    .ok_or_else(|| missing("cachevol layout"))
            };
            let (ms, ml, ds, dl) = (sectors("metadata_start")?, sectors("metadata_len")?, sectors("data_start")?, sectors("data_len")?);
            let ds = if ds == 0 && ms == 0 { ml } else { ds };
            if ms.saturating_add(ml) > cvol.len || ds.saturating_add(dl) > cvol.len {
                return Err(corrupt_lv(name, "the cachevol is smaller than its layout"));
            }
            (cvol.sub(ms, ml), cvol.sub(ds, dl))
        }
    };
    let chunk = sec.int("chunk_size").or_else(|| match pool.segments.first().map(|s| &s.kind) {
        Some(SegKind::Ext { sec: ps, .. }) => ps.int("chunk_size"),
        _ => None,
    });
    let default_bs = chunk.unwrap_or(128).saturating_mul(512);
    Ok(Box::new(CacheLayer { origin, data, meta, default_bs, map: Mutex::new(None) }))
}
