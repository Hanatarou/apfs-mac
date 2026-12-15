//! Recovery of a VDO volume that was not shut down cleanly.
//!
//! The kernel recovers a dirty volume by replaying the recovery journal into
//! the block map and the slab journals and then scrubbing the slabs, and it
//! rebuilds a volume in the states `FORCE_REBUILD`, `REBUILD_FOR_UPGRADE`
//! and `READ_ONLY` (and one whose journal is in an old or mixed format) from
//! the block map alone: the reference counts, the usage counters and the
//! slab summary are computed again from the tree (`repair.c`:
//! `vdo_repair`, `rebuild_reference_counts`, `process_slot`,
//! `process_entry`). The block map is the one truth of a VDO volume (the
//! counts and the slab journals only describe what it maps), so this code
//! always does the rebuild: it gives the same volume as the replay, and a
//! volume the kernel itself rebuilds when it is cut half way.
//!
//! Order, every step idempotent and the state `FORCE_REBUILD` on disk from
//! the first step to the last (a cut leaves a volume the kernel rebuilds):
//! the super block says rebuild; the journal entries that belong to pages of
//! the tree are written into the block map pages (entries that are not valid
//! locations, point outside the slabs or lie beyond the logical space are
//! removed, as `process_slot` does); every slab gets its reference counts
//! (block map pages 254, data blocks one per mapping, fragments of a packed
//! block one each), and a slab that holds nothing becomes blank; the slab
//! summary says every slab is clean; the super block says clean with the
//! usage counters computed, one more recovery counted (which also makes the
//! old recovery journal blocks stale) and the journal tail after the old one.

use super::*;
use std::collections::HashSet;

#[derive(Default)]
struct Rebuild {
    /// Pages to write: image and whether the page is new to the disk.
    pages: BTreeMap<u64, (Vec<u8>, bool)>,
    counts: HashMap<u64, Vec<u8>>,
    tree: HashSet<u64>,
    lbu: u64,
    bmdb: u64,
}

impl Inner {
    /// The journal as a repair reads it: a journal in the old format or a
    /// mixture is read the way a rebuild reads it.
    pub(crate) fn scan_for_repair(&self, rebuild: bool) -> Result<JournalScan> {
        match self.scan_journal(rebuild) {
            Err(FsError::Unsupported(_)) if !rebuild => self.scan_journal(true),
            r => r,
        }
    }

    /// Whether the kernel would recover or rebuild this volume on load.
    pub(crate) fn needs_recovery(&mut self) -> Result<bool> {
        if !matches!(self.sb.state, STATE_CLEAN | STATE_NEW) {
            return Ok(true);
        }
        Ok(self.read_summary()?.iter().any(|e| e.is_dirty))
    }

    fn count_slot(&self, rb: &mut Rebuild, pbn: u64) -> Option<(u64, usize)> {
        let (slab, sbn) = self.slab_of(pbn)?;
        let n = self.sb.depot.slab_config.data_blocks as usize;
        rb.counts.entry(slab).or_insert_with(|| vec![0u8; n]);
        Some((slab, sbn as usize))
    }

    /// An internal page: the journal entries of the page applied, then its
    /// children visited. Leaves go to `leaves` as (page, root, index).
    fn rebuild_internal(
        &mut self,
        rb: &mut Rebuild,
        by_page: &HashMap<u64, Vec<(u16, Mapping)>>,
        pbn: u64,
        level: u32,
        prefix: u64,
        root: u64,
        leaves: &mut Vec<(u64, u64, u64)>,
    ) -> Result<()> {
        let mut page = (*self.page(pbn)?).clone();
        let fresh = page[32] == 0;
        let mut dirty = false;
        if let Some(v) = by_page.get(&pbn) {
            for (slot, m) in v {
                if (*slot as u64) < ENTRIES_PER_PAGE {
                    set_page_entry(&mut page, *slot as usize, *m);
                    dirty = true;
                }
            }
        }
        for slot in 0..ENTRIES_PER_PAGE as usize {
            let e = page_entry(&page, slot);
            if !e.is_mapped() {
                continue;
            }
            if !e.is_valid() || e.is_compressed() || e.pbn == 0 {
                return Err(corrupt(format!("block map tree page {pbn} has an invalid entry")));
            }
            let Some((slab, sbn)) = self.count_slot(rb, e.pbn) else {
                return Err(corrupt(format!("block map tree page {pbn} points outside the slabs")));
            };
            if !rb.tree.insert(e.pbn) {
                return Err(corrupt(format!("block map page {} is in the tree twice", e.pbn)));
            }
            if let Some(c) = rb.counts.get_mut(&slab).and_then(|v| v.get_mut(sbn)) {
                if *c != 0 {
                    return Err(corrupt(format!("block {} is both a block map page and in use", e.pbn)));
                }
                *c = MAX_REF;
            }
            rb.bmdb += 1;
            let next = if level == 4 { slot as u64 } else { prefix * ENTRIES_PER_PAGE + slot as u64 };
            if level > 1 {
                self.rebuild_internal(rb, by_page, e.pbn, level - 1, next, root, leaves)?;
            } else {
                leaves.push((e.pbn, root, next));
            }
        }
        if dirty {
            rb.pages.insert(pbn, (page, fresh));
        }
        Ok(())
    }

    /// A leaf page: entries applied, bad ones removed, references counted.
    fn rebuild_leaf(&mut self, rb: &mut Rebuild, by_page: &HashMap<u64, Vec<(u16, Mapping)>>, pbn: u64, root: u64, idx: u64) -> Result<()> {
        let mut page = (*self.page(pbn)?).clone();
        let fresh = page[32] == 0;
        let mut dirty = false;
        if let Some(v) = by_page.get(&pbn) {
            for (slot, m) in v {
                if (*slot as u64) < ENTRIES_PER_PAGE {
                    set_page_entry(&mut page, *slot as usize, *m);
                    dirty = true;
                }
            }
        }
        let base = root.saturating_add(self.sb.block_map.root_count.saturating_mul(idx)).saturating_mul(ENTRIES_PER_PAGE);
        let logical = self.sb.config.logical_blocks;
        for slot in 0..ENTRIES_PER_PAGE as usize {
            let m = page_entry(&page, slot);
            let raw_unmapped_zero = !m.is_mapped() && m.pbn == 0;
            if raw_unmapped_zero {
                continue;
            }
            let mut keep = m.is_valid() && m.is_mapped() && base.saturating_add(slot as u64) < logical;
            if keep && m.pbn != 0 {
                keep = match self.count_slot(rb, m.pbn) {
                    Some((slab, sbn)) => match rb.counts.get_mut(&slab).and_then(|v| v.get_mut(sbn)) {
                        Some(c) if *c < MAX_REF => {
                            *c += 1;
                            true
                        }
                        _ => false,
                    },
                    None => false,
                };
            }
            if keep {
                rb.lbu += 1;
            } else {
                set_page_entry(&mut page, slot, Mapping::UNMAPPED);
                dirty = true;
            }
        }
        if dirty {
            rb.pages.insert(pbn, (page, fresh));
        }
        Ok(())
    }

    /// Recovers or rebuilds the volume (see the module documentation); it
    /// is clean afterwards.
    pub(crate) fn recover(&mut self) -> Result<()> {
        let state = self.sb.state;
        let scan = self.scan_for_repair(matches!(state, STATE_FORCE_REBUILD | STATE_REBUILD_FOR_UPGRADE | STATE_READ_ONLY))?;
        let mut by_page: HashMap<u64, Vec<(u16, Mapping)>> = HashMap::new();
        for e in &scan.entries {
            by_page.entry(e.slot_pbn).or_default().push((e.slot, e.mapping));
        }
        self.overlay.clear();
        self.pages.clear();
        let mut rb = Rebuild::default();
        let mut leaves = Vec::new();
        for r in 0..self.sb.block_map.root_count {
            let root = self.sb.block_map.root_origin + r;
            self.rebuild_internal(&mut rb, &by_page, root, 4, 0, r, &mut leaves)?;
        }
        for (pbn, root, idx) in leaves {
            self.rebuild_leaf(&mut rb, &by_page, pbn, root, idx)?;
        }
        let cfg = self.sb.depot.slab_config;
        let n_data = cfg.data_blocks as usize;

        // Step 1: the super block says rebuild.
        let mut rebuild_sb = self.sb.clone();
        rebuild_sb.state = STATE_FORCE_REBUILD;
        self.write_block(self.geo.data_start(), &rebuild_sb.encode())?;
        dev_flush(&self.dev).map_err(FsError::Io)?;

        // Step 2: the block map pages.
        for (pbn, (page, fresh)) in &rb.pages {
            let mut p = page.clone();
            if *fresh {
                p[32] = 0;
                self.write_block(*pbn, &p)?;
            }
            p[32] = 1;
            self.write_block(*pbn, &p)?;
        }
        dev_flush(&self.dev).map_err(FsError::Io)?;

        // Step 3: the reference counts.
        let mut summary = Vec::with_capacity(self.slab_count as usize);
        for slab in 0..self.slab_count {
            let counts = rb.counts.get(&slab);
            let used = counts.is_some_and(|c| c.iter().any(|&x| x != 0));
            let free = counts.map_or(n_data, |c| c.iter().filter(|&&x| x == 0).count()) as u64;
            if let (true, Some(c)) = (used, counts) {
                for rbk in 0..n_data.div_ceil(COUNTS_PER_BLOCK) {
                    let from = rbk * COUNTS_PER_BLOCK;
                    let to = (from + COUNTS_PER_BLOCK).min(n_data);
                    let blk = pack_ref_block(&c[from..to], (0, 0));
                    self.write_block(self.slab_origin(slab) + cfg.data_blocks + rbk as u64, &blk)?;
                }
            }
            summary.push((
                slab,
                SummaryEntry { tail_block_offset: 0, fullness_hint: fullness_hint(free, self.hint_shift), load_ref_counts: used, is_dirty: false },
            ));
        }
        dev_flush(&self.dev).map_err(FsError::Io)?;

        // Step 4: the slab summary.
        self.store_summary(&summary)?;
        dev_flush(&self.dev).map_err(FsError::Io)?;

        // Step 5: the super block says clean.
        let mut clean = self.sb.clone();
        clean.state = STATE_CLEAN;
        if matches!(state, STATE_FORCE_REBUILD | STATE_REBUILD_FOR_UPGRADE | STATE_READ_ONLY) {
            clean.read_only_recoveries += 1;
        } else {
            clean.complete_recoveries += 1;
        }
        if !scan.entries.is_empty() {
            clean.journal.journal_start = clean.journal.journal_start.max(scan.tail + 1);
        }
        clean.journal.logical_blocks_used = rb.lbu;
        clean.journal.block_map_data_blocks = rb.bmdb;
        let raw = clean.encode();
        self.write_block(self.geo.data_start(), &raw)?;
        dev_flush(&self.dev).map_err(FsError::Io)?;
        self.sb = clean;
        self.sb_raw = raw;
        self.pages.clear();
        self.overlay.clear();
        self.writer = write::Writer::default();
        Ok(())
    }
}
