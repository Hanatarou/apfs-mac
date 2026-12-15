//! The write path of a VDO volume.
//!
//! A batch of logical block writes (a transaction) follows the order in
//! which dm-vdo makes its own changes durable, with a flush between the
//! steps whose order matters, so that at every instant the device holds a
//! volume the kernel can recover to the old state or the new one:
//!
//! 1. new data goes to free blocks (their reference counts are zero, so
//!    nothing refers to them yet);
//! 2. the super block says the volume is dirty (it is the only state a
//!    recovery looks at before the journals);
//! 3. the recovery journal gets one entry per changed logical block and one
//!    per block map page that had to be allocated (new format, all blocks
//!    full but the last, heads at the first block of the transaction);
//! 4. each slab touched gets its slab journal blocks (an increment for the
//!    new block, a decrement for the one it replaces, in recovery journal
//!    order) and then its slab summary entry says "dirty, journal tail
//!    here";
//! 5. the reference blocks of those slabs are rewritten (a block of a slab
//!    that was never saved is rewritten whole), stamped with the last slab
//!    journal point they include;
//! 6. the block map pages are rewritten (a page never written before is
//!    written twice, the first time marked uninitialized, as the kernel
//!    does);
//! 7. the slab summary says "clean"; 8. the super block says "clean" with
//!    the recovery journal tail after the transaction.
//!
//! A cut anywhere in 3-8 leaves the volume dirty, and recovery then replays
//! the journals, which are complete from step 4 on and idempotent.

use super::*;
use std::collections::{BTreeMap, HashSet};

/// Most logical blocks of one transaction.
const MAX_CHUNK: usize = 256;
/// Most entries of the recovery journal one logical block makes (itself and
/// the four tree pages it may need).
const ENTRIES_PER_CHANGE: usize = 5;
/// Slab operations one logical block makes in one slab: a reference and a
/// dereference, and four tree pages.
const OPS_PER_CHANGE: usize = 6;

/// A change of one logical block: new contents, or unmapped (discard).
pub(crate) type Change = Option<Vec<u8>>;

struct SlabCounts {
    counts: Vec<u8>,
    cursor: usize,
    /// Sequence number of the next slab journal block.
    tail: u64,
}

#[derive(Default)]
pub(crate) struct Writer {
    summary: Option<Vec<SummaryEntry>>,
    slabs: HashMap<u64, SlabCounts>,
    last_slab: u64,
}

#[derive(Default)]
struct Tx {
    exhausted: HashSet<u64>,
    pages: BTreeMap<u64, Vec<u8>>,
    /// Pages that were not initialized on disk before the transaction.
    fresh: HashSet<u64>,
    entries: Vec<JournalEntry>,
    data: Vec<(u64, Vec<u8>)>,
}

/// An operation on a slab, in recovery journal order.
struct SlabOp {
    sbn: u32,
    operation: u8,
    increment: bool,
    point: (u64, u16),
}

fn io_err(detail: &str) -> FsError {
    FsError::Io(io::Error::other(format!("VDO: {detail}")))
}

fn check_error(r: io::Result<()>) -> Result<()> {
    r.map_err(FsError::Io)
}

impl Inner {
    /// Refuses what the kernel itself refuses (or cannot journal): the
    /// configuration checks of `vdo_validate_config` (power of two journal,
    /// slab journal smaller than the slab) are made when the super block is
    /// read; here the slab journal must have room for a transaction (two
    /// blocks, or the ring would overwrite its own head: `vdo_attempt_replay_into_slab`
    /// drops the head when `journal_length >= size`) and its tail must fit
    /// the summary's `tail_block_offset_t`, which is a `u8` (`encodings.h`).
    pub(crate) fn check_writable(&mut self) -> Result<()> {
        match self.sb.state {
            STATE_CLEAN | STATE_NEW => {}
            s => return Err(refused(format!("the VDO volume is in state {s}, which only a recovery leaves"))),
        }
        let sj = self.sb.config.slab_journal_blocks;
        if !(2..=256).contains(&sj) {
            return Err(refused(format!(
                "the VDO slab journal has {sj} blocks; the slab summary keeps its tail in one byte, and a ring of one block cannot hold a head and a tail"
            )));
        }
        if self.sb.depot.zone_count > 16 {
            return Err(refused("the VDO slab depot zone count is invalid"));
        }
        if self.sb.journal.journal_start > (1u64 << 62) {
            return Err(refused("the VDO recovery journal sequence is out of range"));
        }
        self.load_summary()
    }

    /// Logical blocks per transaction: as many as the journals can take.
    pub(crate) fn chunk_size(&self) -> usize {
        let rj = (self.sb.config.recovery_journal_size as usize).saturating_mul(JOURNAL_ENTRIES_PER_BLOCK) / ENTRIES_PER_CHANGE;
        let sj = (self.sb.config.slab_journal_blocks.saturating_sub(1).max(1) as usize).saturating_mul(SLAB_JOURNAL_FULL_ENTRIES) / OPS_PER_CHANGE;
        MAX_CHUNK.min(rj).min(sj).max(1)
    }

    fn zone_of(&self, slab: u64) -> u64 {
        let z = self.sb.depot.zone_count as u64;
        if z > 1 { slab % z } else { 0 }
    }

    /// Block of the slab summary partition and byte offset of a slab entry.
    fn summary_spot(&self, slab: u64) -> Result<(u64, usize)> {
        let part = self.sb.partition(PART_SLAB_SUMMARY).ok_or_else(|| corrupt("no slab summary partition"))?;
        let zone = self.zone_of(slab);
        let pbn = part.offset + zone * SUMMARY_BLOCKS_PER_ZONE + slab / SUMMARY_ENTRIES_PER_BLOCK;
        Ok((pbn, (slab % SUMMARY_ENTRIES_PER_BLOCK) as usize * 2))
    }

    pub(crate) fn summary_entry(&self, slab: u64) -> Result<SummaryEntry> {
        if slab >= self.slab_count {
            return Err(FsError::NotFound(format!("slab {slab}")));
        }
        let (pbn, at) = self.summary_spot(slab)?;
        let b = self.read_block(pbn)?;
        Ok(unpack_summary(&b[at..at + 2]))
    }

    /// Every slab's summary entry as the disk has it.
    pub(crate) fn read_summary(&self) -> Result<Vec<SummaryEntry>> {
        let mut all = Vec::with_capacity(self.slab_count as usize);
        let mut cache: HashMap<u64, Vec<u8>> = HashMap::new();
        for slab in 0..self.slab_count {
            let (pbn, at) = self.summary_spot(slab)?;
            if !cache.contains_key(&pbn) {
                let b = self.read_block(pbn)?;
                cache.insert(pbn, b);
            }
            let b = cache.get(&pbn).ok_or_else(|| io_err("summary cache"))?;
            all.push(unpack_summary(&b[at..at + 2]));
        }
        Ok(all)
    }

    fn load_summary(&mut self) -> Result<()> {
        if self.writer.summary.is_some() {
            return Ok(());
        }
        let all = self.read_summary()?;
        if let Some(slab) = all.iter().position(|e| e.is_dirty) {
            return Err(refused(format!("slab {slab} of the VDO volume is marked dirty; it is recovered when the volume is opened")));
        }
        self.writer.summary = Some(all);
        Ok(())
    }

    /// Writes the slab summary entries (no flush).
    pub(crate) fn store_summary(&mut self, updates: &[(u64, SummaryEntry)]) -> Result<()> {
        let mut blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        for (slab, e) in updates {
            let (pbn, at) = self.summary_spot(*slab)?;
            if !blocks.contains_key(&pbn) {
                blocks.insert(pbn, self.read_block(pbn)?);
            }
            if let Some(b) = blocks.get_mut(&pbn) {
                pack_summary(e, &mut b[at..at + 2]);
            }
        }
        for (pbn, b) in &blocks {
            self.write_block(*pbn, b)?;
        }
        Ok(())
    }

    fn journal_block_pbn(&self, slab: u64, seq: u64) -> u64 {
        let c = &self.sb.depot.slab_config;
        self.slab_origin(slab) + c.data_blocks + c.reference_count_blocks + seq % c.slab_journal_blocks
    }

    /// The slab journal block the summary points at, when it is one.
    fn tail_block(&self, slab: u64, e: &SummaryEntry) -> Result<Option<(SlabJournalHeader, Vec<u8>)>> {
        if !e.load_ref_counts && e.tail_block_offset == 0 {
            return Ok(None);
        }
        let size = self.sb.depot.slab_config.slab_journal_blocks;
        let idx = if e.tail_block_offset == 0 { size - 1 } else { e.tail_block_offset as u64 - 1 };
        let blk = self.read_block(self.slab_origin(slab) + self.sb.depot.slab_config.data_blocks + self.sb.depot.slab_config.reference_count_blocks + idx)?;
        let h = parse_slab_journal_header(&blk);
        if h.metadata_type == META_SLAB_JOURNAL && h.nonce == self.sb.nonce { Ok(Some((h, blk))) } else { Ok(None) }
    }

    pub(crate) fn slab_journal_tail(&self, slab: u64) -> Result<Option<SlabJournalView>> {
        let e = self.summary_entry(slab)?;
        let Some((header, blk)) = self.tail_block(slab, &e)? else { return Ok(None) };
        let max = if header.has_block_map_increments { SLAB_JOURNAL_FULL_ENTRIES } else { SLAB_JOURNAL_ENTRIES };
        let entries = (0..(header.entry_count as usize).min(max)).filter_map(|n| slab_journal_entry(&blk, &header, n)).collect();
        Ok(Some(SlabJournalView { header, entries }))
    }

    /// The count of data block `pbn` as the reference blocks on disk have it.
    pub(crate) fn saved_reference_count(&self, pbn: u64) -> Result<u8> {
        let (slab, sbn) = self.slab_of(pbn).ok_or_else(|| FsError::NotFound(format!("block {pbn} is not a slab data block")))?;
        let c = &self.sb.depot.slab_config;
        let (rb, i) = (sbn as usize / COUNTS_PER_BLOCK, sbn as usize % COUNTS_PER_BLOCK);
        let blk = self.read_block(self.slab_origin(slab) + c.data_blocks + rb as u64)?;
        let v = blk[(i / COUNTS_PER_SECTOR) * SECTOR + 8 + i % COUNTS_PER_SECTOR];
        Ok(if v == PROVISIONAL_REF { 0 } else { v })
    }

    /// Loads the reference counts of a slab into the writer.
    fn load_slab(&mut self, slab: u64) -> Result<()> {
        if self.writer.slabs.contains_key(&slab) {
            return Ok(());
        }
        let e = self.writer.summary.as_ref().and_then(|s| s.get(slab as usize)).copied().ok_or_else(|| io_err("summary not loaded"))?;
        let c = self.sb.depot.slab_config;
        let n = c.data_blocks as usize;
        let mut counts = vec![0u8; n];
        if e.load_ref_counts {
            for rb in 0..n.div_ceil(COUNTS_PER_BLOCK) {
                let blk = self.read_block(self.slab_origin(slab) + c.data_blocks + rb as u64)?;
                let from = rb * COUNTS_PER_BLOCK;
                let to = (from + COUNTS_PER_BLOCK).min(n);
                unpack_ref_block(&blk, &mut counts[from..to]);
            }
            for x in counts.iter_mut() {
                if *x == PROVISIONAL_REF {
                    *x = 0;
                }
            }
        }
        let tail = match self.tail_block(slab, &e)? {
            Some((h, _)) => h.sequence + 1,
            None => 1,
        };
        self.writer.slabs.insert(slab, SlabCounts { counts, cursor: 0, tail });
        Ok(())
    }

    /// Picks a slab with room: partly used ones first, blank ones after.
    fn pick_slab(&self, tx: &Tx) -> Option<u64> {
        let summary = self.writer.summary.as_ref()?;
        let n = self.slab_count;
        for blank_pass in [false, true] {
            for k in 0..n {
                let s = (self.writer.last_slab + k) % n;
                let e = summary.get(s as usize)?;
                let blank = !e.load_ref_counts;
                if blank == blank_pass && !tx.exhausted.contains(&s) && (blank || e.fullness_hint != 0) {
                    return Some(s);
                }
            }
        }
        None
    }

    /// Reserves a free data block (provisional until the journals have it).
    fn alloc_block(&mut self, tx: &mut Tx) -> Result<u64> {
        loop {
            let slab = match self.pick_slab(tx) {
                Some(s) => s,
                None => return Err(FsError::Io(io::Error::other("VDO: no space left on the volume"))),
            };
            self.load_slab(slab)?;
            let origin = self.slab_origin(slab);
            if let Some(sc) = self.writer.slabs.get_mut(&slab) {
                let from = sc.cursor.min(sc.counts.len());
                let found = sc.counts[from..].iter().position(|&c| c == 0).map(|i| i + from);
                if let Some(i) = found {
                    sc.counts[i] = PROVISIONAL_REF;
                    sc.cursor = i + 1;
                    self.writer.last_slab = slab;
                    return Ok(origin + i as u64);
                }
            }
            tx.exhausted.insert(slab);
        }
    }

    /// The entry of a page as the transaction sees it.
    fn tx_entry(&mut self, tx: &Tx, pbn: u64, slot: usize) -> Result<Mapping> {
        if let Some(p) = tx.pages.get(&pbn) {
            return Ok(page_entry(p, slot));
        }
        let p = self.page(pbn)?;
        Ok(page_entry(&p, slot))
    }

    fn tx_set(&mut self, tx: &mut Tx, pbn: u64, slot: usize, m: Mapping) -> Result<()> {
        if !tx.pages.contains_key(&pbn) {
            let p = self.page(pbn)?;
            if p[32] == 0 {
                tx.fresh.insert(pbn);
            }
            tx.pages.insert(pbn, (*p).clone());
        }
        if let Some(p) = tx.pages.get_mut(&pbn) {
            set_page_entry(p, slot, m);
        }
        Ok(())
    }

    /// Finds (allocating missing tree pages) the leaf page and slot of an
    /// lbn, and what is mapped there.
    fn plan_slot(&mut self, tx: &mut Tx, lbn: u64) -> Result<(u64, usize, Mapping)> {
        let (root, slots) = self.tree_slots(lbn)?;
        let mut parent = self.sb.block_map.root_origin + root;
        for level in (1..=4).rev() {
            let e = self.tx_entry(tx, parent, slots[level])?;
            self.check_tree_entry(e)?;
            let child = if e.is_mapped() {
                e.pbn
            } else {
                let child = self.alloc_block(tx)?;
                let m = Mapping { pbn: child, state: MAP_UNCOMPRESSED };
                tx.pages.insert(child, format_page(self.sb.nonce, child, false));
                tx.fresh.insert(child);
                self.tx_set(tx, parent, slots[level], m)?;
                tx.entries.push(JournalEntry {
                    operation: OP_BLOCK_MAP,
                    slot_pbn: parent,
                    slot: slots[level] as u16,
                    mapping: m,
                    unmapping: Mapping::UNMAPPED,
                });
                child
            };
            parent = child;
        }
        let old = self.tx_entry(tx, parent, slots[0])?;
        if !old.is_valid() || (old.pbn != 0 && !self.is_data_block(old.pbn)) {
            return Err(corrupt(format!("invalid block map entry for logical block {lbn}")));
        }
        Ok((parent, slots[0], old))
    }

    /// Decides where the new contents of the changed blocks go: zeros map
    /// to the zero block, blocks that compress go side by side into shared
    /// compressed blocks (at least two to a block, at most 14, first fit
    /// decreasing: what the kernel's packer does with a bin), the others
    /// into a block of their own.
    fn plan(&mut self, tx: &mut Tx, changes: &[(u64, Change)]) -> Result<()> {
        let mut stored = vec![0u8; BLOCK];
        let mut news: BTreeMap<u64, Mapping> = BTreeMap::new();
        let mut cands: Vec<(u64, &Vec<u8>, Vec<u8>)> = Vec::new();
        for (lbn, ch) in changes {
            match ch {
                None => {
                    let (m, _) = self.lookup(*lbn)?;
                    if m.is_mapped() {
                        news.insert(*lbn, Mapping::UNMAPPED);
                    }
                }
                Some(data) => {
                    self.read_stored(*lbn, &mut stored)?;
                    if stored == *data {
                        continue;
                    }
                    if data.iter().all(|&b| b == 0) {
                        news.insert(*lbn, Mapping::ZERO);
                    } else {
                        let c = lz4::compress(data);
                        cands.push((*lbn, data, c));
                    }
                }
            }
        }
        // Bins of fragments.
        let mut order: Vec<usize> = (0..cands.len()).filter(|&i| cands[i].2.len() <= COMPRESSED_DATA).collect();
        order.sort_by(|&a, &b| cands[b].2.len().cmp(&cands[a].2.len()).then(a.cmp(&b)));
        let mut bins: Vec<(usize, Vec<usize>)> = Vec::new();
        for i in order {
            let len = cands[i].2.len();
            match bins.iter_mut().find(|(used, v)| v.len() < 14 && used + len <= COMPRESSED_DATA) {
                Some((used, v)) => {
                    *used += len;
                    v.push(i);
                }
                None => bins.push((len, vec![i])),
            }
        }
        let mut packed: HashSet<usize> = HashSet::new();
        for (_, members) in bins.iter().filter(|(_, v)| v.len() >= 2) {
            let frags: Vec<&[u8]> = members.iter().map(|&i| &cands[i].2[..]).collect();
            let blk = pack_compressed_block(&frags).ok_or_else(|| io_err("compressed block does not pack"))?;
            let pbn = self.alloc_block(tx)?;
            tx.data.push((pbn, blk));
            for (slot, &i) in members.iter().enumerate() {
                news.insert(cands[i].0, Mapping { pbn, state: MAP_COMPRESSED_BASE + slot as u8 });
                packed.insert(i);
            }
        }
        for (i, (lbn, data, _)) in cands.iter().enumerate() {
            if packed.contains(&i) {
                continue;
            }
            let pbn = self.alloc_block(tx)?;
            tx.data.push((pbn, (*data).clone()));
            news.insert(*lbn, Mapping { pbn, state: MAP_UNCOMPRESSED });
        }
        for (lbn, new) in news {
            let (leaf, slot, old) = self.plan_slot(tx, lbn)?;
            self.tx_set(tx, leaf, slot, new)?;
            tx.entries.push(JournalEntry { operation: OP_DATA, slot_pbn: leaf, slot: slot as u16, mapping: new, unmapping: old });
        }
        Ok(())
    }

    /// Applies one reference count change in memory.
    fn count_change(&mut self, slab: u64, op: &SlabOp) -> Result<()> {
        let sc = self.writer.slabs.get_mut(&slab).ok_or_else(|| io_err("slab not loaded"))?;
        let c = sc.counts.get_mut(op.sbn as usize).ok_or_else(|| corrupt("slab block out of range"))?;
        if op.increment {
            *c = match (op.operation, *c) {
                (OP_BLOCK_MAP, 0 | PROVISIONAL_REF) => MAX_REF,
                (OP_DATA, 0 | PROVISIONAL_REF) => 1,
                (OP_DATA, n) if n < MAX_REF - 1 => n + 1,
                _ => return Err(corrupt(format!("slab {slab}: reference count of block {} cannot be incremented", op.sbn))),
            };
        } else {
            *c = match *c {
                0 | PROVISIONAL_REF => return Err(corrupt(format!("slab {slab}: block {} is freed twice", op.sbn))),
                n => n - 1,
            };
        }
        Ok(())
    }

    /// Plans and writes one transaction (`changes`: logical block number
    /// and its new 4096 bytes).
    pub(crate) fn commit(&mut self, changes: Vec<(u64, Change)>) -> Result<()> {
        self.check_writable()?;
        if self.writer.slabs.len() >= 64 {
            self.writer.slabs.clear();
        }
        let mut tx = Tx::default();
        if let Err(e) = self.plan(&mut tx, &changes) {
            self.writer.slabs.clear();
            return Err(e);
        }
        if tx.entries.is_empty() {
            self.writer.slabs.clear();
            return Ok(());
        }
        let mut started = false;
        let r = self.apply(&mut tx, &mut started);
        if r.is_err() {
            self.writer.slabs.clear();
            self.writer.summary = None;
            self.pages.clear();
            if started {
                // The disk may hold a half done transaction: only recovery
                // makes it consistent, so this volume is read from now on
                // as recovery would have it.
                self.writable = false;
                self.sb.state = STATE_DIRTY;
                let _ = self.load_overlay();
            }
        }
        r
    }

    fn apply(&mut self, tx: &mut Tx, started: &mut bool) -> Result<()> {
        let rj_size = self.sb.config.recovery_journal_size;
        let start = self.sb.journal.journal_start;
        let nonce = self.sb.nonce;
        let rc = (self.sb.complete_recoveries & 0xFF) as u8;
        let jpart = self.sb.partition(PART_RECOVERY_JOURNAL).ok_or_else(|| corrupt("no recovery journal"))?.offset;

        // The recovery journal must fit in its ring.
        let blocks = tx.entries.len().div_ceil(JOURNAL_ENTRIES_PER_BLOCK) as u64;
        if blocks > rj_size {
            return Err(io_err("the transaction does not fit in the recovery journal"));
        }

        // Step 1: the data.
        for (pbn, d) in &tx.data {
            self.write_block(*pbn, d)?;
        }
        check_error(dev_flush(&self.dev))?;

        // Slab operations, in recovery journal order.
        let mut ops: BTreeMap<u64, Vec<SlabOp>> = BTreeMap::new();
        for (k, e) in tx.entries.iter().enumerate() {
            let seq = start + (k / JOURNAL_ENTRIES_PER_BLOCK) as u64;
            let idx = ((k % JOURNAL_ENTRIES_PER_BLOCK) * 2) as u16;
            let mut push = |pbn: u64, increment: bool, point: (u64, u16)| -> Result<()> {
                if pbn == 0 {
                    return Ok(());
                }
                let (slab, sbn) = self.slab_of(pbn).ok_or_else(|| corrupt("a block outside the slabs is referenced"))?;
                ops.entry(slab).or_default().push(SlabOp { sbn, operation: e.operation, increment, point });
                Ok(())
            };
            push(e.mapping.pbn, true, (seq, idx))?;
            if e.operation == OP_DATA && e.unmapping.is_mapped() {
                push(e.unmapping.pbn, false, (seq, idx + 1))?;
            }
        }
        // Counts: validated and applied before anything is made durable.
        let slab_ids: Vec<u64> = ops.keys().copied().collect();
        for slab in &slab_ids {
            self.load_slab(*slab)?;
        }
        for (slab, list) in &ops {
            for op in list {
                self.count_change(*slab, op)?;
            }
        }
        // Slab journal blocks.
        let sj_size = self.sb.depot.slab_config.slab_journal_blocks;
        struct Built {
            blocks: Vec<(u64, Vec<u8>)>,
            last_seq: u64,
            last_point: (u64, u16),
        }
        let mut built: BTreeMap<u64, Built> = BTreeMap::new();
        for (slab, list) in &ops {
            let head = self.writer.slabs.get(slab).map_or(1, |s| s.tail);
            let mut blocks: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut seq = head;
            let mut buf = vec![0u8; BLOCK];
            let mut header = SlabJournalHeader { head, sequence: seq, nonce, metadata_type: META_SLAB_JOURNAL, ..Default::default() };
            let mut last_point = (0u64, 0u16);
            for op in list {
                let cap = if header.has_block_map_increments { SLAB_JOURNAL_FULL_ENTRIES } else { SLAB_JOURNAL_ENTRIES };
                let n = header.entry_count as usize;
                if n >= cap || (op.operation == OP_BLOCK_MAP && n >= SLAB_JOURNAL_FULL_ENTRIES) {
                    put_slab_journal_header(&mut buf, &header);
                    blocks.push((self.journal_block_pbn(*slab, seq), std::mem::replace(&mut buf, vec![0u8; BLOCK])));
                    seq += 1;
                    header = SlabJournalHeader { head, sequence: seq, nonce, metadata_type: META_SLAB_JOURNAL, ..Default::default() };
                }
                if op.operation == OP_BLOCK_MAP {
                    header.has_block_map_increments = true;
                }
                put_slab_journal_entry(&mut buf, header.entry_count as usize, &SlabEntry { sbn: op.sbn, operation: op.operation, increment: op.increment });
                header.entry_count += 1;
                header.recovery_point = op.point;
                last_point = (seq, header.entry_count - 1);
            }
            put_slab_journal_header(&mut buf, &header);
            blocks.push((self.journal_block_pbn(*slab, seq), buf));
            if blocks.len() as u64 >= sj_size {
                return Err(io_err("the transaction does not fit in a slab journal"));
            }
            built.insert(*slab, Built { blocks, last_seq: seq, last_point });
        }

        // Step 2: dirty.
        let mut dirty = self.sb.clone();
        dirty.state = STATE_DIRTY;
        *started = true;
        self.write_block(self.geo.data_start(), &dirty.encode())?;
        check_error(dev_flush(&self.dev))?;

        // Step 3: recovery journal.
        let mut lbu = self.sb.journal.logical_blocks_used;
        let mut bmdb = self.sb.journal.block_map_data_blocks;
        let mut next = 0usize;
        for b in 0..blocks {
            let seq = start + b;
            let count = (tx.entries.len() - next).min(JOURNAL_ENTRIES_PER_BLOCK);
            let mut blk = vec![0u8; BLOCK];
            let header = JournalHeader {
                block_map_head: start,
                slab_journal_head: start,
                sequence: seq,
                nonce,
                metadata_type: META_RECOVERY_JOURNAL_2,
                entry_count: count as u16,
                logical_blocks_used: lbu,
                block_map_data_blocks: bmdb,
                check_byte: journal_check_byte(rj_size, seq),
                recovery_count: rc,
            };
            put_journal_header(&mut blk, &header);
            let mut left = count;
            for s in 1..8 {
                let n = left.min(JOURNAL_ENTRIES_PER_SECTOR);
                let base = s * SECTOR;
                blk[base] = header.check_byte;
                blk[base + 1] = rc;
                blk[base + 2] = n as u8;
                for i in 0..n {
                    let e = &tx.entries[next + i];
                    pack_journal_entry(e, &mut blk[base + 3 + i * 16..base + 3 + (i + 1) * 16]);
                    if e.operation == OP_BLOCK_MAP {
                        bmdb += 1;
                    } else {
                        if e.mapping.is_mapped() {
                            lbu += 1;
                        }
                        if e.unmapping.is_mapped() {
                            lbu = lbu.checked_sub(1).ok_or_else(|| corrupt("logical block count underflow"))?;
                        }
                    }
                }
                next += n;
                left -= n;
            }
            self.write_block(jpart + (seq & (rj_size - 1)), &blk)?;
        }
        check_error(dev_flush(&self.dev))?;

        // Step 4: slab journals, then the summary says dirty.
        for bl in built.values() {
            for (pbn, blk) in &bl.blocks {
                self.write_block(*pbn, blk)?;
            }
        }
        check_error(dev_flush(&self.dev))?;
        let mut dirty_entries = Vec::new();
        let mut clean_entries = Vec::new();
        let mut old_entries = Vec::new();
        for (slab, bl) in &built {
            let old = self.writer.summary.as_ref().and_then(|s| s.get(*slab as usize)).copied().ok_or_else(|| io_err("summary"))?;
            let free = self.writer.slabs.get(slab).map_or(0, |s| s.counts.iter().filter(|&&c| c == 0).count()) as u64;
            let e = SummaryEntry {
                tail_block_offset: ((bl.last_seq + 1) % sj_size) as u8,
                fullness_hint: fullness_hint(free, self.hint_shift),
                load_ref_counts: old.load_ref_counts,
                is_dirty: true,
            };
            dirty_entries.push((*slab, e));
            clean_entries.push((*slab, SummaryEntry { load_ref_counts: true, is_dirty: false, ..e }));
            old_entries.push((*slab, old));
        }
        self.store_summary(&dirty_entries)?;
        check_error(dev_flush(&self.dev))?;

        // Step 5: reference blocks.
        let c = self.sb.depot.slab_config;
        let n_data = c.data_blocks as usize;
        let ref_blocks = n_data.div_ceil(COUNTS_PER_BLOCK);
        for (slab, bl) in &built {
            let old_loaded = old_entries.iter().any(|(s, o)| s == slab && o.load_ref_counts);
            let mut which: HashSet<usize> = HashSet::new();
            if old_loaded {
                for op in ops.get(slab).map_or(&[][..], |v| &v[..]) {
                    which.insert(op.sbn as usize / COUNTS_PER_BLOCK);
                }
            } else {
                which.extend(0..ref_blocks);
            }
            let sc = self.writer.slabs.get(slab).ok_or_else(|| io_err("slab not loaded"))?;
            let mut writes = Vec::new();
            for rb in which {
                let from = rb * COUNTS_PER_BLOCK;
                let to = (from + COUNTS_PER_BLOCK).min(n_data);
                let counts: Vec<u8> = sc.counts[from..to].iter().map(|&x| if x == PROVISIONAL_REF { 0 } else { x }).collect();
                writes.push((self.slab_origin(*slab) + c.data_blocks + rb as u64, pack_ref_block(&counts, bl.last_point)));
            }
            for (pbn, blk) in writes {
                self.write_block(pbn, &blk)?;
            }
        }
        check_error(dev_flush(&self.dev))?;

        // Step 6: block map pages (pages new to the disk are written twice).
        let mut finals: Vec<(u64, Vec<u8>)> = Vec::new();
        for (pbn, page) in tx.pages.iter() {
            let mut p = page.clone();
            if tx.fresh.contains(pbn) {
                p[32] = 0;
                self.write_block(*pbn, &p)?;
            }
            p[32] = 1;
            self.write_block(*pbn, &p)?;
            finals.push((*pbn, p));
        }
        check_error(dev_flush(&self.dev))?;

        // Step 7: the summary says clean.
        self.store_summary(&clean_entries)?;
        check_error(dev_flush(&self.dev))?;

        // Step 8: the super block says clean.
        let mut clean = self.sb.clone();
        clean.state = STATE_CLEAN;
        clean.journal.journal_start = start + blocks;
        clean.journal.logical_blocks_used = lbu;
        clean.journal.block_map_data_blocks = bmdb;
        let raw = clean.encode();
        self.write_block(self.geo.data_start(), &raw)?;
        check_error(dev_flush(&self.dev))?;

        // Memory follows the disk.
        self.sb = clean;
        self.sb_raw = raw;
        for (pbn, p) in finals {
            self.pages.insert(pbn, Arc::new(p));
        }
        if let Some(sum) = self.writer.summary.as_mut() {
            for (slab, e) in &clean_entries {
                if let Some(x) = sum.get_mut(*slab as usize) {
                    *x = *e;
                }
            }
        }
        for (slab, bl) in &built {
            if let Some(sc) = self.writer.slabs.get_mut(slab) {
                sc.tail = bl.last_seq + 1;
            }
        }
        Ok(())
    }
}
