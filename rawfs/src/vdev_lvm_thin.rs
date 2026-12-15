//! The dm-thin metadata of an LVM thin pool, read-only: the superblock, the
//! device details tree, the two level mapping tree and the data space map
//! (reference counts of the data blocks).
//!
//! The metadata is the kernel's transactional btree (copy on write, shared
//! subtrees between a volume and its snapshots, reference counts adjusted
//! lazily). This code never writes to it: it only answers "which data block
//! holds virtual block N of device D" and "is that block used by D alone".
//! `thin_check` does not exist here to judge a modified tree, which is why a
//! write that would need a new mapping, or that touches a shared block, is
//! refused by the callers.
//!
//! Layout (drivers/md/dm-thin-metadata.c, persistent-data/):
//! - metadata blocks are 4096 bytes; block 0 is the superblock;
//! - checksum of a block = CRC-32C (seed ~0, no final inversion) of the
//!   bytes after the first four, XOR a per-kind constant (superblock 160774,
//!   btree node 121107, space map bitmap 240779).

use super::{Dev, dev_read, dev_write};
use crate::disk::{le32, le64};
use crate::fs_core::{FsError, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const BLOCK: usize = 4096;
const SUPER_XOR: u32 = 160_774;
const BTREE_XOR: u32 = 121_107;
const BITMAP_XOR: u32 = 240_779;
const THIN_MAGIC: u64 = 27_022_010;
/// Bytes of the header of a space map bitmap block.
const BITMAP_HEADER: usize = 16;
/// Entries (2 bits each) a bitmap block holds.
const ENTRIES_PER_BITMAP: u64 = ((BLOCK - BITMAP_HEADER) * 4) as u64;
/// Deepest btree followed (the kernel's trees are a handful of levels).
const MAX_DEPTH: usize = 16;
/// Cached metadata blocks at most.
const CACHE_BLOCKS: usize = 1024;
/// Most data block size accepted, in sectors (2 GiB would be absurd).
const MAX_BLOCK_SECTORS: u64 = 1 << 22;

fn corrupt(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: thin pool metadata is damaged ({detail})"))
}

fn crc32c_table() -> &'static [u32; 256] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
            }
            *e = c;
        }
        t
    })
}

/// The kernel's `crc32c(seed, data)`: no final inversion.
fn crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    let t = crc32c_table();
    data.iter().fold(seed, |c, &b| (c >> 8) ^ t[((c ^ b as u32) & 0xFF) as usize])
}

/// `dm_bm_checksum`.
pub(crate) fn block_csum(data: &[u8], xor: u32) -> u32 {
    crc32c_raw(0xFFFF_FFFF, data) ^ xor
}

/// A virtual block of a thin device that has data: where, and when it was
/// mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// Block of the data device.
    pub data_block: u64,
    /// The pool time (24 bits) at which it was mapped.
    pub time: u32,
}

/// What the pool metadata keeps for one thin device.
#[derive(Debug, Clone, Copy)]
pub struct ThinDev {
    /// Root of its mapping tree (none: nothing mapped).
    pub root: Option<u64>,
    /// Blocks mapped, as recorded.
    pub mapped: u64,
    /// Pool time of the last snapshot taken of this device or from it:
    /// blocks mapped before it are shared.
    pub snapshotted_time: u32,
}

/// A thin pool: metadata device (read only here) and data device.
pub struct ThinPool {
    meta: Dev,
    data: Dev,
    block_bytes: u64,
    data_blocks: u64,
    meta_blocks: u64,
    mapping_root: u64,
    details_root: u64,
    bitmap_root: u64,
    refcount_root: u64,
    /// The transaction id the pool metadata is at.
    pub trans_id: u64,
    /// The pool asked for a `thin_check` (or its features are ones this code
    /// does not know): nothing is written to it.
    pub unfit_for_writing: Option<String>,
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
}

impl ThinPool {
    /// Opens the pool whose metadata is `meta` and data `data`.
    pub fn open(meta: Dev, data: Dev) -> Result<ThinPool> {
        let mut sb = vec![0u8; BLOCK];
        dev_read(&meta, 0, &mut sb).map_err(FsError::Io)?;
        if le64(&sb, 32) != THIN_MAGIC {
            return Err(FsError::BadImage(
                "LVM2: the thin pool has no metadata superblock (it was never activated)".into(),
            ));
        }
        if le32(&sb, 0) != block_csum(&sb[4..], SUPER_XOR) {
            return Err(corrupt("superblock checksum"));
        }
        if le64(&sb, 8) != 0 {
            return Err(corrupt("superblock is not block 0"));
        }
        let version = le32(&sb, 40);
        if !(1..=2).contains(&version) {
            return Err(FsError::Unsupported(format!("LVM2: thin pool metadata version {version}")));
        }
        if le32(&sb, 340) != (BLOCK / 512) as u32 {
            return Err(FsError::Unsupported("LVM2: thin pool metadata block size other than 4096".into()));
        }
        let incompat = le32(&sb, 360);
        if incompat != 0 {
            return Err(FsError::Unsupported(format!("LVM2: thin pool incompatible features {incompat:#x}")));
        }
        let sectors = u64::from(le32(&sb, 336));
        if sectors == 0 || sectors > MAX_BLOCK_SECTORS {
            return Err(corrupt("data block size"));
        }
        let mut unfit = None;
        if le32(&sb, 4) & 1 != 0 {
            unfit = Some("LVM2: the thin pool asks for a thin_check (needs_check is set), so nothing is written".to_string());
        } else if le32(&sb, 356) != 0 {
            unfit = Some("LVM2: the thin pool uses features this version only reads, so nothing is written".to_string());
        }
        Ok(ThinPool {
            meta,
            data,
            block_bytes: sectors * 512,
            data_blocks: le64(&sb, 64),
            meta_blocks: le64(&sb, 344),
            mapping_root: le64(&sb, 320),
            details_root: le64(&sb, 328),
            bitmap_root: le64(&sb, 64 + 16),
            refcount_root: le64(&sb, 64 + 24),
            trans_id: le64(&sb, 48),
            unfit_for_writing: unfit,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Size of a data block in bytes (the unit of mapping).
    pub fn block_bytes(&self) -> u64 {
        self.block_bytes
    }

    /// A metadata block, checked with the checksum constant of its kind.
    fn node(&self, b: u64, xor: u32) -> Result<Arc<Vec<u8>>> {
        if b == 0 || b >= self.meta_blocks {
            return Err(corrupt(format!("block {b} is outside the metadata device")));
        }
        {
            let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = c.get(&b) {
                return Ok(n.clone());
            }
        }
        let mut buf = vec![0u8; BLOCK];
        let at = b.checked_mul(BLOCK as u64).ok_or_else(|| corrupt("block number"))?;
        dev_read(&self.meta, at, &mut buf).map_err(FsError::Io)?;
        if le32(&buf, 0) != block_csum(&buf[4..], xor) {
            return Err(corrupt(format!("checksum of block {b}")));
        }
        if le64(&buf, 8) != b {
            return Err(corrupt(format!("block {b} says it is block {}", le64(&buf, 8))));
        }
        let n = Arc::new(buf);
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= CACHE_BLOCKS {
            c.clear();
        }
        c.insert(b, n.clone());
        Ok(n)
    }

    /// Looks `key` up in the btree rooted at `root` whose leaves hold values
    /// of `vsize` bytes.
    fn lookup(&self, mut root: u64, key: u64, vsize: usize) -> Result<Option<Vec<u8>>> {
        for _ in 0..MAX_DEPTH {
            let n = self.node(root, BTREE_XOR)?;
            let flags = le32(&n, 4);
            let nr = le32(&n, 16) as usize;
            let max = le32(&n, 20) as usize;
            let vs = le32(&n, 24) as usize;
            let internal = flags == 1;
            if !(flags == 1 || flags == 2)
                || max > BLOCK
                || nr > max
                || vs > BLOCK
                || 32 + max * (8 + vs) > BLOCK
                || vs != if internal { 8 } else { vsize }
            {
                return Err(corrupt(format!("btree node {root}")));
            }
            let values = 32 + max * 8;
            // The last key not above the one asked for.
            let (mut lo, mut hi) = (0usize, nr);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if le64(&n, 32 + mid * 8) <= key {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo == 0 {
                return Ok(None);
            }
            let i = lo - 1;
            if internal {
                root = le64(&n, values + i * 8);
                continue;
            }
            if le64(&n, 32 + i * 8) != key {
                return Ok(None);
            }
            return Ok(Some(n[values + i * vs..values + (i + 1) * vs].to_vec()));
        }
        Err(corrupt("btree too deep"))
    }

    /// The thin device `id`.
    pub fn device(&self, id: u64) -> Result<ThinDev> {
        let d = self
            .lookup(self.details_root, id, 24)?
            .ok_or_else(|| FsError::NotFound(format!("LVM2: thin device {id} is not in the pool metadata")))?;
        let root = self.lookup(self.mapping_root, id, 8)?.map(|v| le64(&v, 0));
        Ok(ThinDev { root, mapped: le64(&d, 0), snapshotted_time: le32(&d, 20) })
    }

    /// Where virtual block `vblock` of `dev` is, if it has data.
    pub fn map(&self, dev: &ThinDev, vblock: u64) -> Result<Option<Mapping>> {
        let Some(root) = dev.root else { return Ok(None) };
        let Some(v) = self.lookup(root, vblock, 8)? else { return Ok(None) };
        let v = le64(&v, 0);
        let m = Mapping { data_block: v >> 24, time: (v & 0xFF_FFFF) as u32 };
        if m.data_block >= self.data_blocks {
            return Err(corrupt(format!("virtual block {vblock} maps outside the data device")));
        }
        Ok(Some(m))
    }

    /// How many mappings (of any device) use data block `b`, from the data
    /// space map.
    pub fn refcount(&self, b: u64) -> Result<u32> {
        let idx = b / ENTRIES_PER_BITMAP;
        let ie = self
            .lookup(self.bitmap_root, idx, 16)?
            .ok_or_else(|| corrupt(format!("no bitmap for data block {b}")))?;
        let bm = self.node(le64(&ie, 0), BITMAP_XOR)?;
        let off = b % ENTRIES_PER_BITMAP;
        let word = le64(&bm, BITMAP_HEADER + (off / 32) as usize * 8);
        let shift = (off % 32) * 2;
        // The first bit of the pair is the high one.
        let v = ((((word >> shift) & 1) << 1) | ((word >> (shift + 1)) & 1)) as u32;
        if v < 3 {
            return Ok(v);
        }
        let r = self
            .lookup(self.refcount_root, b, 4)?
            .ok_or_else(|| corrupt(format!("no reference count for data block {b}")))?;
        Ok(le32(&r, 0))
    }

    /// Whether data block `m` belongs to `dev` alone: `None` when it does,
    /// else why not. A block is shared when it was mapped before the last
    /// snapshot of the device (the kernel's rule; sharing is only counted
    /// lazily in the space map) or when the space map counts more than one
    /// user.
    pub fn exclusive(&self, dev: &ThinDev, m: &Mapping) -> Result<Option<String>> {
        if m.time < dev.snapshotted_time {
            return Ok(Some(format!(
                "it was mapped at time {} before the snapshot at time {}",
                m.time, dev.snapshotted_time
            )));
        }
        match self.refcount(m.data_block)? {
            1 => Ok(None),
            n => Ok(Some(format!("its data block {} has {n} users", m.data_block))),
        }
    }

    /// Reads inside data block `b`.
    pub fn read_data(&self, b: u64, within: u64, buf: &mut [u8]) -> std::io::Result<()> {
        dev_read(&self.data, self.data_offset(b, within)?, buf)
    }

    fn data_offset(&self, b: u64, within: u64) -> std::io::Result<u64> {
        b.checked_mul(self.block_bytes)
            .and_then(|o| o.checked_add(within))
            .ok_or_else(|| std::io::Error::other("LVM2: thin data block outside the data device"))
    }

    /// Writes inside data block `b`.
    pub fn write_data(&self, b: u64, within: u64, buf: &[u8]) -> std::io::Result<()> {
        dev_write(&self.data, self.data_offset(b, within)?, buf)
    }

    /// Flushes the data device.
    pub fn flush(&self) -> std::io::Result<()> {
        super::dev_flush(&self.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vector() {
        // CRC-32C("123456789") = 0xE3069283; the kernel's value has no final inversion.
        assert_eq!(crc32c_raw(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF, 0xE306_9283);
    }
}
