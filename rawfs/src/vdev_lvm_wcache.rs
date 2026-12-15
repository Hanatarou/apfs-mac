//! `writecache` segments of LVM2 (dm-writecache, `drivers/md/dm-writecache.c`):
//! an origin volume with a fast volume that holds the blocks written and not
//! yet written back.
//!
//! The fast volume (SSD mode, which is what LVM sets up; the pmem layout is
//! the same bytes) is:
//!
//! - a 64-byte superblock: magic `0x23489321`, version 1, block size in
//!   bytes, `n_blocks` and `seq_count` (le32, le32, le32, le32, le64, le64);
//!   a superblock of zeros is a cache never activated (nothing cached);
//! - `n_blocks` entries of 16 bytes from byte 64: the original sector (le64)
//!   and the sequence count (le64, all ones when the entry is free);
//! - the data blocks from the next multiple of the block size after the
//!   entries, in the order of the entries.
//!
//! An entry holds data that is newer than the origin when it is committed,
//! that is when its sequence count is below the superblock's; the kernel
//! erases the others when it resumes, and when two committed entries have the
//! same sector the higher count wins and the other one is erased.
//!
//! Reads take a block from its entry when it has one and from the origin
//! otherwise. A write to a block without an entry goes to the origin. A write
//! to a block with an entry is the kernel's writeback followed by a write
//! miss: the block as the cache holds it, with the new bytes in it, goes to
//! the origin, the origin is flushed, and then the entry is freed (its
//! sequence count set to all ones, one 8-byte field), the older duplicates of
//! the same sector first and the winner last. A crash before the last step
//! leaves the entry, which still wins, so the block reads as it was; after
//! it, as it became. The superblock and the other entries are never touched,
//! so there is nothing that could be half applied.

use super::snap::{Layer, Lazy, Slice, corrupt_lv, corrupt_wcache, lock, unsupported_version};
use super::text::Section;
use super::Vg;
use crate::disk::{le32, le64};
use crate::fs_core::{Result, eof_or};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

const MAGIC: u32 = 0x2348_9321;
const SB_BYTES: u64 = 64;
const ENTRY_BYTES: u64 = 16;
/// Most entries accepted.
const MAX_BLOCKS: u64 = 1 << 28;
/// Entries read at a time.
const SCAN: u64 = 1 << 16;

/// The committed entries of a cache.
struct Index {
    /// Block size in bytes.
    bs: u64,
    /// Where the data blocks start in the fast volume.
    data_off: u64,
    /// Original sector (of a block) -> (entry, sequence count) of the winner.
    map: HashMap<u64, (u64, u64)>,
    /// Original sector -> the other committed entries of it, older.
    older: HashMap<u64, Vec<u64>>,
}

impl Index {
    fn load(cache: &Slice, text_bs: Option<u64>) -> Result<Index> {
        let mut sb = [0u8; SB_BYTES as usize];
        cache
            .read(0, &mut sb)
            .map_err(|e| eof_or(e, || corrupt_wcache("the writecache volume is smaller than its superblock")))?;
        if le32(&sb, 0) == 0 && le32(&sb, 4) == 0 {
            // Never activated: the kernel makes the metadata at the first
            // activation, with nothing cached.
            return Ok(Index { bs: text_bs.unwrap_or(4096), data_off: 0, map: HashMap::new(), older: HashMap::new() });
        }
        if le32(&sb, 0) != MAGIC {
            return Err(corrupt_wcache("the writecache volume has no dm-writecache superblock"));
        }
        if le32(&sb, 4) != 1 {
            return Err(unsupported_version("dm-writecache superblock", le32(&sb, 4)));
        }
        let bs = u64::from(le32(&sb, 8));
        if !(512..=4096).contains(&bs) || !bs.is_power_of_two() {
            return Err(corrupt_wcache("the dm-writecache superblock has an impossible block size"));
        }
        if text_bs.is_some_and(|t| t != bs) {
            return Err(corrupt_wcache("the dm-writecache block size is not the one of the volume group metadata"));
        }
        let (n, seq) = (le64(&sb, 16), le64(&sb, 24));
        if n > MAX_BLOCKS {
            return Err(corrupt_wcache("the dm-writecache superblock has too many blocks"));
        }
        let data_off = (SB_BYTES + n * ENTRY_BYTES).div_ceil(bs) * bs;
        if data_off.saturating_add(n * bs) > cache.len {
            return Err(corrupt_wcache("the writecache volume is smaller than the cache the superblock describes"));
        }
        let spb = bs / 512;
        let mut ix = Index { bs, data_off, map: HashMap::new(), older: HashMap::new() };
        let mut buf = vec![0u8; (SCAN * ENTRY_BYTES) as usize];
        let mut first = 0u64;
        while first < n {
            let k = (n - first).min(SCAN);
            let chunk = &mut buf[..(k * ENTRY_BYTES) as usize];
            cache
                .read(SB_BYTES + first * ENTRY_BYTES, chunk)
                .map_err(|e| eof_or(e, || corrupt_wcache("the writecache volume ends inside its entries")))?;
            for i in 0..k {
                let (sector, s) = (le64(chunk, (i * 16) as usize), le64(chunk, (i * 16 + 8) as usize));
                if s >= seq || sector % spb != 0 {
                    // Free, not committed (the kernel erases it) or at a
                    // sector no block of the volume starts at.
                    continue;
                }
                let e = first + i;
                match ix.map.get(&sector).copied() {
                    None => {
                        ix.map.insert(sector, (e, s));
                    }
                    Some((_, os)) if os == s => {
                        return Err(corrupt_wcache(format!(
                            "the dm-writecache has two identical entries for sector {sector} (sequence {s})"
                        )));
                    }
                    Some((_, os)) if os > s => {
                        ix.older.entry(sector).or_default().push(e);
                    }
                    Some((oe, _)) => {
                        ix.map.insert(sector, (e, s));
                        ix.older.entry(sector).or_default().push(oe);
                    }
                }
            }
            first += k;
        }
        Ok(ix)
    }

    /// The entry of the block at byte `at` (a multiple of the block size).
    fn find(&self, at: u64) -> Option<u64> {
        self.map.get(&(at / 512)).map(|e| e.0)
    }
}

struct WCache {
    origin: Slice,
    cache: Slice,
    text_bs: Option<u64>,
    state: Lazy<Index>,
}

impl WCache {
    fn index(&self) -> Result<Arc<Mutex<Index>>> {
        self.state.get(|| Index::load(&self.cache, self.text_bs))
    }

    /// `[from, to)` cut at the blocks: (from, to, entry), neighbours without
    /// an entry joined.
    fn pieces(ix: &Index, from: u64, to: u64) -> Vec<(u64, u64, Option<u64>)> {
        let mut out: Vec<(u64, u64, Option<u64>)> = Vec::new();
        let mut at = from;
        while at < to {
            let blk = at / ix.bs;
            let end = ((blk + 1) * ix.bs).min(to);
            let hit = ix.find(blk * ix.bs);
            match out.last_mut() {
                Some(last) if hit.is_none() && last.2.is_none() => last.1 = end,
                _ => out.push((at, end, hit)),
            }
            at = end;
        }
        out
    }
}

impl Layer for WCache {
    fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        let st = self.index().map_err(super::snap::to_io)?;
        let ix = lock(&st);
        for (a, b, hit) in Self::pieces(&ix, rel, rel + buf.len() as u64) {
            let out = &mut buf[(a - rel) as usize..(b - rel) as usize];
            match hit {
                None => self.origin.read(a, out)?,
                Some(e) => self.cache.read(ix.data_off + e * ix.bs + a % ix.bs, out)?,
            }
        }
        Ok(())
    }

    fn check_write(&self, _rel: u64, _len: usize) -> Result<()> {
        // Nothing can be refused once the entries are readable: every case
        // has a way that is crash safe.
        self.index().map(|_| ())
    }

    fn write(&self, rel: u64, buf: &[u8]) -> Result<()> {
        let st = self.index()?;
        let mut ix = lock(&st);
        let part = |a: u64, b: u64| &buf[(a - rel) as usize..(b - rel) as usize];
        let mut freed: Vec<u64> = Vec::new();
        for (a, b, hit) in Self::pieces(&ix, rel, rel + buf.len() as u64) {
            let Some(e) = hit else {
                self.origin.write(a, part(a, b))?;
                continue;
            };
            // One block with an entry (the pieces of entries are one block).
            let blk = a / ix.bs * ix.bs;
            let mut merged = vec![0u8; ix.bs as usize];
            self.cache.read(ix.data_off + e * ix.bs, &mut merged)?;
            merged[(a - blk) as usize..(b - blk) as usize].copy_from_slice(part(a, b));
            let n = self.origin.len.saturating_sub(blk).min(ix.bs) as usize;
            self.origin.write(blk, &merged[..n])?;
            freed.push(blk / 512);
        }
        self.origin.flush()?;
        for sector in freed {
            let mut entries: Vec<u64> = ix.older.get(&sector).cloned().unwrap_or_default();
            if let Some((w, _)) = ix.map.get(&sector) {
                entries.push(*w);
            }
            for e in entries {
                self.cache.put(SB_BYTES + e * ENTRY_BYTES + 8, &[0xff; 8])?;
                self.cache.flush()?;
            }
            ix.older.remove(&sector);
            ix.map.remove(&sector);
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.origin.flush()?;
        self.cache.flush()
    }
}

/// The layer of a `writecache` segment of `name`.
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
    let fast_name = sec.str("writecache").ok_or_else(|| missing("cache volume"))?;
    let origin = Slice::of(vg.build(origin_name, writable, depth + 1)?)?;
    if origin.len < seg_len {
        return Err(corrupt_lv(name, "its origin is smaller than the volume"));
    }
    let cache = Slice::of(vg.build(fast_name, writable, depth + 1)?)?;
    let text_bs = sec.int("writecache_block_size").filter(|b| *b != 0);
    Ok(Box::new(WCache { origin, cache, text_bs, state: Lazy::new(vg.state_key("wcache", name)) }))
}
