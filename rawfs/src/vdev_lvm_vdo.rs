//! dm-vdo volumes inside LVM2 (`vdo` and `vdo-pool` segments): a VDO volume
//! is the `_vdata` logical volume of a VDO pool, and the visible `vdo`
//! logical volume is a linear window of the pool's logical address space
//! (after `header_size` sectors that LVM keeps for blkid's sake).
//!
//! - [`fmt`]: the encodings (geometry, super block, block map pages,
//!   recovery journal, slab journal, reference blocks, slab summary,
//!   compressed blocks);
//! - [`lz4`]: the LZ4 block format of compressed fragments;
//! - this file: opening a volume, the block map walk (radix tree of 812
//!   entry pages over `root_count` roots), reads (zero, uncompressed, a
//!   fragment of a packed compressed block), the replay of an unclean
//!   recovery journal over the block map, and the `DiskSource` that LVM maps;
//! - [`write`]: the write path.
//!
//! # Writes
//!
//! A write follows the protocol dm-vdo itself follows, so that a power cut
//! at any point leaves a volume the kernel recovers to the old state or to
//! the new one, never to a mixture (details in `vdev_lvm_vdo_write.rs`):
//! new data goes to free blocks first; then the super block says "dirty",
//! the recovery journal gets the entries (one per changed logical block,
//! plus one per block map page allocated), the slab journals get their
//! increments and decrements, the reference counts and the block map pages
//! are written, the slab summary says "clean" again and the super block
//! says "clean" with the new journal tail. Only a volume that was shut down
//! cleanly is written; one that needs recovery or a rebuild is read (the
//! recovery journal is replayed over the block map in memory) but its
//! writes are refused.
//!
//! The deduplication index (UDS) is advisory: every piece of advice it
//! gives is verified by reading the block it names (and refused when that
//! block is free or at its reference limit), so a write that adds nothing
//! to the index only misses a chance to share a block. Compression is
//! likewise optional: an uncompressed block is always a valid mapping.

use super::{Dev, dev_flush, dev_read};
use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

#[path = "vdev_lvm_vdo_fmt.rs"]
pub mod fmt;
#[path = "vdev_lvm_vdo_lz4.rs"]
pub mod lz4;
#[path = "vdev_lvm_vdo_write.rs"]
mod write;
#[path = "vdev_lvm_vdo_glue.rs"]
mod glue;
#[path = "vdev_lvm_vdo_recover.rs"]
mod recover;

use fmt::*;

/// Block map pages kept in memory at most.
const MAX_CACHE_PAGES: usize = 512;
/// Logical blocks written but not committed that make a commit.
const MAX_PENDING: usize = 192;
/// Most blocks of recovery journal read to replay it (256 MiB).
const MAX_JOURNAL_READ: u64 = 1 << 16;

pub(crate) fn corrupt(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: VDO volume is damaged ({detail})"))
}

pub(crate) fn refused(detail: impl std::fmt::Display) -> FsError {
    FsError::WriteRefused(format!("LVM2: {detail}"))
}

/// Where the data of a logical block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// Never written (reads as zeros).
    Unmapped,
    /// Mapped to the zero block (reads as zeros).
    Zero,
    /// An uncompressed block.
    Block(u64),
    /// A fragment (slot 0..14) of the compressed block `pbn`.
    Fragment { pbn: u64, slot: u8 },
}

impl From<Mapping> for Location {
    fn from(m: Mapping) -> Location {
        match (m.state, m.pbn) {
            (MAP_UNMAPPED, _) => Location::Unmapped,
            (MAP_UNCOMPRESSED, 0) => Location::Zero,
            (MAP_UNCOMPRESSED, p) => Location::Block(p),
            (s, p) => Location::Fragment { pbn: p, slot: s - MAP_COMPRESSED_BASE },
        }
    }
}

/// What the super block and the geometry say about a volume.
#[derive(Debug, Clone)]
pub struct VdoInfo {
    pub geometry_version: u32,
    pub state: u32,
    pub nonce: u64,
    pub uuid: [u8; 16],
    pub bio_offset: u64,
    pub index_start: u64,
    pub data_start: u64,
    pub logical_blocks: u64,
    pub physical_blocks: u64,
    pub slab_blocks: u64,
    pub slab_data_blocks: u64,
    pub slab_count: u64,
    pub slab_journal_blocks: u64,
    pub recovery_journal_blocks: u64,
    pub root_count: u64,
    pub logical_blocks_used: u64,
    pub block_map_data_blocks: u64,
    pub journal_start: u64,
    pub complete_recoveries: u64,
    pub read_only_recoveries: u64,
    pub zone_count: u8,
}

/// The recovery journal as a recovery would read it.
#[derive(Debug, Clone, Default)]
pub struct JournalScan {
    /// Oldest block that may hold entries still to apply.
    pub head: u64,
    /// Newest block with usable entries.
    pub tail: u64,
    /// The usable entries in order.
    pub entries: Vec<JournalEntry>,
}

/// A slab journal tail block.
#[derive(Debug, Clone)]
pub struct SlabJournalView {
    pub header: SlabJournalHeader,
    pub entries: Vec<SlabEntry>,
}

/// Everything about one volume, behind one lock.
pub(crate) struct Inner {
    pub(crate) dev: Dev,
    pub(crate) geo: Geometry,
    pub(crate) sb: SuperBlock,
    pub(crate) sb_raw: Vec<u8>,
    pub(crate) writable: bool,
    pub(crate) slab_shift: u32,
    pub(crate) slab_count: u64,
    pub(crate) hint_shift: u32,
    /// Mappings replayed from the recovery journal of an unclean volume,
    /// by (page, slot).
    overlay: HashMap<(u64, u16), Mapping>,
    pages: HashMap<u64, Arc<Vec<u8>>>,
    /// Logical blocks written and not yet committed.
    pending: BTreeMap<u64, Option<Vec<u8>>>,
    pub(crate) writer: write::Writer,
}

/// A VDO volume.
pub struct VdoVolume {
    inner: Mutex<Inner>,
    /// Bytes of logical space.
    logical_bytes: u64,
}

fn to_io(e: FsError) -> io::Error {
    match e {
        FsError::Io(e) => e,
        FsError::WriteRefused(m) => io::Error::new(io::ErrorKind::Unsupported, m),
        other => io::Error::other(other.to_string()),
    }
}

impl Inner {
    /// Byte position of block `pbn` on the device.
    pub(crate) fn byte_of(&self, pbn: u64) -> Result<u64> {
        if pbn >= self.sb.config.physical_blocks {
            return Err(corrupt(format!("block {pbn} is past the end of the volume")));
        }
        self.geo.byte_of(pbn).ok_or_else(|| corrupt(format!("block {pbn} is before the volume")))
    }

    pub(crate) fn read_block(&self, pbn: u64) -> Result<Vec<u8>> {
        let mut b = vec![0u8; BLOCK];
        dev_read(&self.dev, self.byte_of(pbn)?, &mut b).map_err(FsError::Io)?;
        Ok(b)
    }

    pub(crate) fn write_block(&self, pbn: u64, data: &[u8]) -> Result<()> {
        super::dev_write(&self.dev, self.byte_of(pbn)?, data).map_err(FsError::Io)
    }

    /// Slab number and block offset of `pbn` when it is a data block of a
    /// slab.
    pub(crate) fn slab_of(&self, pbn: u64) -> Option<(u64, u32)> {
        let first = self.sb.depot.first_block;
        let rel = pbn.checked_sub(first)?;
        let slab = rel >> self.slab_shift;
        let sbn = rel - (slab << self.slab_shift);
        (slab < self.slab_count && sbn < self.sb.depot.slab_config.data_blocks).then_some((slab, sbn as u32))
    }

    /// `vdo_is_physical_data_block`.
    pub(crate) fn is_data_block(&self, pbn: u64) -> bool {
        pbn == 0 || self.slab_of(pbn).is_some()
    }

    pub(crate) fn slab_origin(&self, slab: u64) -> u64 {
        self.sb.depot.first_block + (slab << self.slab_shift)
    }

    /// The block map page at `pbn`: as it is on disk, or an empty page when
    /// it was never (completely) written.
    pub(crate) fn page(&mut self, pbn: u64) -> Result<Arc<Vec<u8>>> {
        if let Some(p) = self.pages.get(&pbn) {
            return Ok(p.clone());
        }
        let raw = self.read_block(pbn)?;
        let nonce = self.sb.nonce;
        let page = match validate_page(&raw, nonce, pbn) {
            PageValidity::Valid => raw,
            PageValidity::Invalid => format_page(nonce, pbn, false),
            PageValidity::Bad => {
                return Err(corrupt(format!("block map page {pbn} holds the page {}", rd64(&raw, 16))));
            }
        };
        if self.pages.len() >= MAX_CACHE_PAGES {
            self.pages.clear();
        }
        let p = Arc::new(page);
        self.pages.insert(pbn, p.clone());
        Ok(p)
    }

    /// The entry of a page, with what the recovery journal says over it.
    pub(crate) fn entry_of(&self, page: &[u8], page_pbn: u64, slot: usize) -> Mapping {
        self.overlay.get(&(page_pbn, slot as u16)).copied().unwrap_or_else(|| page_entry(page, slot))
    }

    /// Slots of a logical block in the tree: `[leaf, h1, h2, h3, h4]` and
    /// the root it lives under.
    pub(crate) fn tree_slots(&self, lbn: u64) -> Result<(u64, [usize; 5])> {
        if lbn >= self.sb.config.logical_blocks {
            return Err(FsError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "logical block past the end of the VDO volume")));
        }
        let rc = self.sb.block_map.root_count;
        let page = lbn / ENTRIES_PER_PAGE;
        let mut slots = [(lbn % ENTRIES_PER_PAGE) as usize, 0, 0, 0, 0];
        let root = page % rc;
        let mut idx = page / rc;
        for s in slots.iter_mut().skip(1) {
            *s = (idx % ENTRIES_PER_PAGE) as usize;
            idx /= ENTRIES_PER_PAGE;
        }
        if idx != 0 {
            return Err(corrupt("logical block beyond what the block map tree can address"));
        }
        Ok((root, slots))
    }

    pub(crate) fn check_tree_entry(&self, m: Mapping) -> Result<()> {
        if !m.is_valid() || m.is_compressed() || (m.is_mapped() && m.pbn == 0) || (m.is_mapped() && !self.is_data_block(m.pbn)) {
            return Err(corrupt(format!("invalid block map tree entry (block {}, state {})", m.pbn, m.state)));
        }
        Ok(())
    }

    /// The mapping of logical block `lbn`, and the leaf page and slot that
    /// hold it (none when a tree page on the way does not exist).
    pub(crate) fn lookup(&mut self, lbn: u64) -> Result<(Mapping, Option<(u64, usize)>)> {
        let (root, slots) = self.tree_slots(lbn)?;
        let mut page_pbn = self.sb.block_map.root_origin + root;
        for level in (1..=4).rev() {
            let page = self.page(page_pbn)?;
            let e = self.entry_of(&page, page_pbn, slots[level]);
            self.check_tree_entry(e)?;
            if !e.is_mapped() {
                return Ok((Mapping::UNMAPPED, None));
            }
            page_pbn = e.pbn;
        }
        let page = self.page(page_pbn)?;
        let m = self.entry_of(&page, page_pbn, slots[0]);
        if !m.is_valid() || (m.pbn != 0 && !self.is_data_block(m.pbn)) {
            return Err(corrupt(format!("invalid block map entry for logical block {lbn} (block {}, state {})", m.pbn, m.state)));
        }
        Ok((m, Some((page_pbn, slots[0]))))
    }

    /// The 4096 bytes of logical block `lbn` as the volume holds them.
    fn read_stored(&mut self, lbn: u64, out: &mut [u8]) -> Result<()> {
        let (m, _) = self.lookup(lbn)?;
        match Location::from(m) {
            Location::Unmapped | Location::Zero => out.fill(0),
            Location::Block(p) => {
                dev_read(&self.dev, self.byte_of(p)?, out).map_err(FsError::Io)?;
            }
            Location::Fragment { pbn, slot } => {
                let blk = self.read_block(pbn)?;
                let (off, size) = compressed_fragment(&blk, slot as usize)
                    .ok_or_else(|| corrupt(format!("logical block {lbn} names an invalid fragment of block {pbn}")))?;
                let start = COMPRESSED_HEADER + off;
                let raw = lz4::decompress(&blk[start..start + size], BLOCK)
                    .ok_or_else(|| corrupt(format!("logical block {lbn}: the compressed fragment does not decompress to 4096 bytes")))?;
                out.copy_from_slice(&raw);
            }
        }
        Ok(())
    }

    /// Logical block `lbn` as a reader sees it: pending writes included.
    fn read_logical(&mut self, lbn: u64, out: &mut [u8]) -> Result<()> {
        if let Some(p) = self.pending.get(&lbn) {
            match p {
                Some(d) => out.copy_from_slice(d),
                None => out.fill(0),
            }
            return Ok(());
        }
        self.read_stored(lbn, out)
    }

    /// Replays the unclean recovery journal over the block map (in memory):
    /// what the kernel's recovery would write to the pages.
    fn load_overlay(&mut self) -> Result<()> {
        let rebuild = matches!(self.sb.state, STATE_FORCE_REBUILD | STATE_REBUILD_FOR_UPGRADE);
        let scan = self.scan_for_repair(rebuild)?;
        for e in &scan.entries {
            self.overlay.insert((e.slot_pbn, e.slot), e.mapping);
        }
        Ok(())
    }

    /// `parse_journal_for_recovery` / `parse_journal_for_rebuild`.
    pub(crate) fn scan_journal(&self, rebuild: bool) -> Result<JournalScan> {
        let size = self.sb.config.recovery_journal_size;
        if size > MAX_JOURNAL_READ {
            return Err(FsError::Unsupported("LVM2: the VDO recovery journal is too large to replay".into()));
        }
        let part = self.sb.partition(PART_RECOVERY_JOURNAL).ok_or_else(|| corrupt("no recovery journal partition"))?;
        let mut data = vec![0u8; size as usize * BLOCK];
        dev_read(&self.dev, self.byte_of(part.offset)?, &mut data).map_err(FsError::Io)?;
        let (nonce, rc) = (self.sb.nonce, (self.sb.complete_recoveries & 0xFF) as u8);
        let mask = size - 1;
        let block = |seq: u64| &data[((seq & mask) as usize) * BLOCK..((seq & mask) as usize + 1) * BLOCK];
        let header = |seq: u64| parse_journal_header(block(seq));
        let valid = |h: &JournalHeader| {
            h.nonce == nonce
                && h.recovery_count == rc
                && match h.metadata_type {
                    META_RECOVERY_JOURNAL_2 => h.entry_count as usize <= JOURNAL_ENTRIES_PER_BLOCK,
                    META_RECOVERY_JOURNAL => h.entry_count as usize <= JOURNAL1_ENTRIES_PER_BLOCK,
                    _ => false,
                }
        };
        let exact = |seq: u64| {
            let h = header(seq);
            h.sequence == seq && valid(&h)
        };
        // The tail recorded in the super block is a lower bound.
        let (mut highest, mut bm_head, mut sj_head) = (self.sb.journal.journal_start, 0u64, 0u64);
        let mut found = false;
        for i in 0..size {
            let h = parse_journal_header(&data[i as usize * BLOCK..(i as usize + 1) * BLOCK]);
            if !valid(&h) || (h.sequence & mask) != i {
                continue;
            }
            if h.sequence >= highest {
                found = true;
                highest = h.sequence;
            }
            if !found {
                continue;
            }
            bm_head = bm_head.max(h.block_map_head);
            sj_head = sj_head.max(h.slab_journal_head);
        }
        if !found {
            return Ok(JournalScan { head: self.sb.journal.journal_start, tail: self.sb.journal.journal_start, entries: Vec::new() });
        }
        let validate = |e: &JournalEntry| {
            e.slot_pbn < self.sb.config.physical_blocks
                && (e.slot as u64) < ENTRIES_PER_PAGE
                && e.mapping.is_valid()
                && e.unmapping.is_valid()
                && self.is_data_block(e.mapping.pbn)
                && self.is_data_block(e.unmapping.pbn)
        };
        let mut entries = Vec::new();
        if rebuild {
            let format = header(highest).metadata_type;
            for seq in bm_head.max(highest.saturating_sub(size))..=highest {
                let h = header(seq);
                if !(h.sequence == seq && valid(&h) && h.metadata_type == format) {
                    continue;
                }
                for (_, e) in journal_block_entries(block(seq), &h) {
                    if validate(&e) {
                        entries.push(e);
                    }
                }
            }
            return Ok(JournalScan { head: bm_head, tail: highest, entries });
        }
        let head = bm_head.min(sj_head);
        let expected = header(head).metadata_type;
        let mut tail = head;
        let mut tail_blocks: Vec<(u64, JournalHeader, usize)> = Vec::new();
        let mut any = false;
        for seq in head..=highest {
            tail = seq;
            let h = header(seq);
            if !exact(seq) {
                tail_blocks.push((seq, h, 0));
                break;
            }
            if h.metadata_type != expected {
                return Err(FsError::Unsupported("LVM2: the VDO recovery journal mixes old and new blocks (a rebuild is required)".into()));
            }
            let mut left = h.entry_count as usize;
            let mut usable = 0usize;
            for s in 1..8 {
                let cnt = (block(seq)[s * SECTOR + 2] as usize).min(left);
                if !journal_sector_valid(&h, block(seq), s) {
                    break;
                }
                if cnt > 0 {
                    any = true;
                    usable += cnt;
                    left -= cnt;
                }
                if cnt < JOURNAL_ENTRIES_PER_SECTOR || left == 0 {
                    break;
                }
            }
            tail_blocks.push((seq, h, usable));
            if h.entry_count as usize != JOURNAL_ENTRIES_PER_BLOCK || left > 0 {
                break;
            }
        }
        if !any {
            return Ok(JournalScan { head, tail: head, entries });
        }
        if expected == META_RECOVERY_JOURNAL {
            return Err(FsError::Unsupported("LVM2: the VDO recovery journal is in the old format (a rebuild is required)".into()));
        }
        // The last block with no usable sector does not count.
        if tail_blocks.last().is_some_and(|b| b.2 == 0) {
            tail = tail.saturating_sub(1);
        }
        for (seq, h, _) in &tail_blocks {
            if *seq < bm_head || *seq > tail {
                continue;
            }
            for (_, e) in journal_block_entries(block(*seq), h) {
                if !validate(&e) {
                    return Err(corrupt("an entry of the recovery journal is out of bounds"));
                }
                entries.push(e);
            }
        }
        Ok(JournalScan { head, tail, entries })
    }

    pub(crate) fn info(&self) -> VdoInfo {
        VdoInfo {
            geometry_version: self.geo.version,
            state: self.sb.state,
            nonce: self.sb.nonce,
            uuid: self.geo.uuid,
            bio_offset: self.geo.bio_offset,
            index_start: self.geo.regions[0].1,
            data_start: self.geo.data_start(),
            logical_blocks: self.sb.config.logical_blocks,
            physical_blocks: self.sb.config.physical_blocks,
            slab_blocks: self.sb.depot.slab_config.slab_blocks,
            slab_data_blocks: self.sb.depot.slab_config.data_blocks,
            slab_count: self.slab_count,
            slab_journal_blocks: self.sb.config.slab_journal_blocks,
            recovery_journal_blocks: self.sb.config.recovery_journal_size,
            root_count: self.sb.block_map.root_count,
            logical_blocks_used: self.sb.journal.logical_blocks_used,
            block_map_data_blocks: self.sb.journal.block_map_data_blocks,
            journal_start: self.sb.journal.journal_start,
            complete_recoveries: self.sb.complete_recoveries,
            read_only_recoveries: self.sb.read_only_recoveries,
            zone_count: self.sb.depot.zone_count,
        }
    }

    /// Commits the pending logical blocks (in chunks).
    pub(crate) fn commit_pending(&mut self) -> Result<()> {
        while !self.pending.is_empty() {
            let keys: Vec<u64> = self.pending.keys().take(self.chunk_size()).copied().collect();
            let changes: Vec<(u64, Option<Vec<u8>>)> = keys.iter().filter_map(|k| self.pending.get(k).map(|v| (*k, v.clone()))).collect();
            self.commit(changes)?;
            for k in keys {
                self.pending.remove(&k);
            }
        }
        Ok(())
    }
}

impl VdoVolume {
    /// Opens the VDO volume that starts at the beginning of `dev`. With
    /// `writable` the volume must be one that is written safely (shut down
    /// cleanly, with a layout this code can keep consistent); otherwise
    /// `FsError::WriteRefused` says why.
    pub fn open(dev: Dev, writable: bool) -> Result<VdoVolume> {
        let mut g = vec![0u8; BLOCK];
        dev_read(&dev, 0, &mut g).map_err(FsError::Io)?;
        let geo = parse_geometry(&g)?;
        let sb_pbn = geo.data_start();
        let at = geo.byte_of(sb_pbn).ok_or_else(|| corrupt("the data region starts before the volume"))?;
        let mut raw = vec![0u8; BLOCK];
        dev_read(&dev, at, &mut raw).map_err(FsError::Io)?;
        let sb = parse_super_block(&raw, &geo)?;
        let shift = sb.depot.slab_config.slab_blocks.ilog2();
        let slab_count = (sb.depot.last_block - sb.depot.first_block) >> shift;
        let mut inner = Inner {
            dev,
            sb_raw: raw,
            slab_shift: shift,
            slab_count,
            hint_shift: hint_shift(sb.depot.slab_config.slab_blocks),
            geo,
            sb,
            writable,
            overlay: HashMap::new(),
            pages: HashMap::new(),
            pending: BTreeMap::new(),
            writer: write::Writer::default(),
        };
        // The last block of the volume must exist.
        let mut probe = vec![0u8; BLOCK];
        let last = inner.sb.config.physical_blocks - 1;
        dev_read(&inner.dev, inner.byte_of(last)?, &mut probe)
            .map_err(|_| FsError::BadImage("VDO: the device is smaller than the volume it holds".into()))?;
        match inner.sb.state {
            STATE_CLEAN | STATE_NEW => {}
            STATE_DIRTY | STATE_RECOVERING | STATE_REPLAYING | STATE_READ_ONLY | STATE_FORCE_REBUILD | STATE_REBUILD_FOR_UPGRADE => {
                inner.load_overlay()?;
            }
            s => return Err(corrupt(format!("unknown volume state {s}"))),
        }
        if writable {
            // What the kernel does when it loads such a volume: recover or
            // rebuild it first (see `recover`), then it is a clean volume.
            if inner.needs_recovery()? {
                inner.recover()?;
            }
            inner.check_writable()?;
        }
        let logical_bytes = inner.sb.config.logical_blocks.checked_mul(BLOCK as u64).ok_or_else(|| corrupt("logical size"))?;
        Ok(VdoVolume { inner: Mutex::new(inner), logical_bytes })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Size of the logical space in bytes.
    pub fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    pub fn info(&self) -> VdoInfo {
        self.lock().info()
    }

    /// The recovery journal as the kernel would replay it.
    pub fn journal(&self) -> Result<JournalScan> {
        self.lock().scan_journal(false)
    }

    /// Where logical block `lbn` is on the device (what has been written
    /// and not yet flushed is not there yet).
    pub fn locate(&self, lbn: u64) -> Result<Location> {
        let mut g = self.lock();
        Ok(Location::from(g.lookup(lbn)?.0))
    }

    /// The slab summary entry of `slab` as it is on disk.
    pub fn slab_summary(&self, slab: u64) -> Result<SummaryEntry> {
        self.lock().summary_entry(slab)
    }

    /// The tail block of the journal of `slab` (when it has one).
    pub fn slab_journal(&self, slab: u64) -> Result<Option<SlabJournalView>> {
        self.lock().slab_journal_tail(slab)
    }

    /// The reference count of data block `pbn` as saved on disk.
    pub fn reference_count(&self, pbn: u64) -> Result<u8> {
        self.lock().saved_reference_count(pbn)
    }

    /// Reads `buf.len()` bytes of the logical space at `offset`.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.logical_bytes {
            return Ok(0);
        }
        let n = buf.len().min((self.logical_bytes - offset) as usize);
        let mut g = self.lock();
        let (mut done, mut blk) = (0usize, vec![0u8; BLOCK]);
        while done < n {
            let pos = offset + done as u64;
            let (lbn, within) = (pos / BLOCK as u64, (pos % BLOCK as u64) as usize);
            let take = (BLOCK - within).min(n - done);
            g.read_logical(lbn, &mut blk)?;
            buf[done..done + take].copy_from_slice(&blk[within..within + take]);
            done += take;
        }
        Ok(n)
    }

    /// Writes into the logical space; the blocks are committed by `flush`
    /// (or when enough of them have piled up).
    pub fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        let mut g = self.lock();
        if !g.writable {
            return Err(refused("the VDO volume is open read-only"));
        }
        if offset.checked_add(data.len() as u64).is_none_or(|e| e > self.logical_bytes) {
            return Err(FsError::Io(io::Error::new(io::ErrorKind::WriteZero, "write past the end of the VDO volume")));
        }
        let (mut done, mut blk) = (0usize, vec![0u8; BLOCK]);
        while done < data.len() {
            let pos = offset + done as u64;
            let (lbn, within) = (pos / BLOCK as u64, (pos % BLOCK as u64) as usize);
            let take = (BLOCK - within).min(data.len() - done);
            if take < BLOCK {
                g.read_logical(lbn, &mut blk)?;
            }
            blk[within..within + take].copy_from_slice(&data[done..done + take]);
            g.pending.insert(lbn, Some(blk.clone()));
            if g.pending.len() >= MAX_PENDING {
                g.commit_pending()?;
            }
            done += take;
        }
        Ok(())
    }

    /// Discards `len` bytes at `offset`: whole blocks become unmapped (they
    /// read as zeros and free their physical blocks), the partial blocks at
    /// the ends are zeroed.
    pub fn discard(&self, offset: u64, len: u64) -> Result<()> {
        let end = offset.checked_add(len).filter(|e| *e <= self.logical_bytes).ok_or_else(|| FsError::Io(io::Error::new(io::ErrorKind::WriteZero, "discard past the end of the VDO volume")))?;
        if !self.lock().writable {
            return Err(refused("the VDO volume is open read-only"));
        }
        let b = BLOCK as u64;
        let first_whole = offset.div_ceil(b);
        let last_whole = end / b;
        if first_whole >= last_whole {
            return self.write(offset, &vec![0u8; len as usize]);
        }
        if offset < first_whole * b {
            self.write(offset, &vec![0u8; (first_whole * b - offset) as usize])?;
        }
        if end > last_whole * b {
            self.write(last_whole * b, &vec![0u8; (end - last_whole * b) as usize])?;
        }
        let mut g = self.lock();
        for lbn in first_whole..last_whole {
            g.pending.insert(lbn, None);
            if g.pending.len() >= MAX_PENDING {
                g.commit_pending()?;
            }
        }
        Ok(())
    }

    /// Commits what was written and flushes the device.
    pub fn flush(&self) -> Result<()> {
        let mut g = self.lock();
        g.commit_pending()?;
        dev_flush(&g.dev).map_err(FsError::Io)
    }
}

impl Drop for VdoVolume {
    fn drop(&mut self) {
        let g = self.inner.get_mut().unwrap_or_else(|e| e.into_inner());
        if g.writable && !g.pending.is_empty() {
            // Best effort: nothing can be reported from here.
            let _ = g.commit_pending();
        }
    }
}

/// The logical space of a VDO volume as a block device.
pub struct VdoSource {
    vol: Arc<VdoVolume>,
}

impl VdoSource {
    pub fn new(vol: Arc<VdoVolume>) -> VdoSource {
        VdoSource { vol }
    }
}

impl DiskSource for VdoSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.vol.read(offset, buf).map_err(to_io)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        self.vol.write(offset, buf).map_err(to_io)?;
        Ok(buf.len())
    }

    fn flush(&self) -> io::Result<()> {
        self.vol.flush().map_err(to_io)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.vol.logical_bytes())
    }
}
