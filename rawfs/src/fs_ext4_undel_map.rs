//! Where the content of an inode was: its extent tree or its block map, read
//! from what is left. A live inode is read as it stands. A deleted one may
//! have its extent header emptied (`eh_entries` 0) with the entries still in
//! `i_block`, or its block pointers intact (ext2, e2fsprogs `rm`); the nodes
//! below the root (indirect blocks, extent leaves) are taken from the disk
//! or, when the disk copy is zeroed or reused, from an older copy of the
//! block in the journal. Every pointer is validated against the volume.

use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::inode::{FLAG_EXTENTS, FLAG_INLINE, Inode};
use crate::fs_ext4::util::{le16, le32};

use super::jrnl::{FcRange, JIndex, seq_cmp};

pub(super) const EH_MAGIC: u16 = 0xF30A;
/// Most data runs one inode may produce.
const MAX_RUNS: usize = 1 << 22;
/// Most pointers followed for one inode.
const MAX_VISIT: u64 = 1 << 26;
/// Deepest extent tree (the format allows 5 levels).
const MAX_DEPTH: u16 = 5;

/// A run of data blocks of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// First logical block.
    pub lblk: u64,
    /// First physical block.
    pub phys: u64,
    /// Blocks.
    pub len: u64,
    /// Preallocated, reads as zeros.
    pub uninit: bool,
    /// The blocks are taken by something else now: not read.
    pub lost: bool,
}

/// What was found of the block layout of an inode.
#[derive(Default, Debug)]
pub(super) struct Layout {
    /// Data runs by logical block.
    pub runs: Vec<Run>,
    /// Blocks of the tree itself (indirect blocks, extent nodes).
    pub tree: Vec<u64>,
    /// A pointer or a node could not be followed.
    pub incomplete: bool,
    /// The extents were read although the header said there were none.
    pub remnants: bool,
}

/// Reads the nodes below an inode: the disk and the journal's older copies.
pub(super) struct Reader<'a> {
    pub fs: &'a Ext4Fs,
    pub jr: Option<&'a JIndex>,
    /// The inode itself is a journal copy of this transaction: the copies of
    /// its nodes written after it are not part of it.
    pub cutoff: Option<u32>,
}

impl Reader<'_> {
    /// A node that passes `ok`: from the journal first when the inode was
    /// taken from it, from the disk first otherwise; the other as a second try.
    pub fn node(&self, phys: u64, ok: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        if phys == 0 || phys >= self.fs.sb.blocks_count {
            return None;
        }
        let bs = self.fs.block_size as usize;
        let disk = || {
            let mut b = vec![0u8; bs];
            self.fs.read_phys_block(phys, &mut b).ok()?;
            ok(&b).then_some(b)
        };
        let journal = || {
            let jr = self.jr?;
            let list = jr.snaps(phys);
            for s in list.iter().rev().take(16) {
                if let Some(c) = self.cutoff {
                    if seq_cmp(s.seq, c) == std::cmp::Ordering::Greater {
                        continue;
                    }
                }
                if let Some(b) = jr.read(self.fs, s) {
                    if ok(&b) {
                        return Some(b);
                    }
                }
            }
            None
        };
        if self.cutoff.is_some() {
            journal().or_else(disk)
        } else {
            disk().or_else(journal)
        }
    }
}

struct Walk<'a> {
    rd: &'a Reader<'a>,
    out: Layout,
    visits: u64,
}

impl Walk<'_> {
    fn blocks(&self) -> u64 {
        self.rd.fs.sb.blocks_count
    }

    fn first_block(&self) -> u64 {
        u64::from(self.rd.fs.sb.first_data_block).max(1)
    }

    fn push(&mut self, lblk: u64, phys: u64, len: u64, uninit: bool) {
        if self.out.runs.len() >= MAX_RUNS {
            self.out.incomplete = true;
            return;
        }
        if !uninit {
            if let Some(last) = self.out.runs.last_mut() {
                if !last.uninit && last.lblk + last.len == lblk && last.phys + last.len == phys {
                    last.len += len;
                    return;
                }
            }
        }
        self.out.runs.push(Run {
            lblk,
            phys,
            len,
            uninit,
            lost: false,
        });
    }

    /// The extent at slot `i` of a leaf, when it is plausible.
    fn leaf_slot(&self, b: &[u8], i: usize) -> Option<(u64, u64, u64, bool)> {
        let o = 12 + i * 12;
        if o + 12 > b.len() {
            return None;
        }
        let eb = u64::from(le32(b, o));
        let el = u64::from(le16(b, o + 4));
        let (len, uninit) = if el > 32768 { (el - 32768, true) } else { (el, false) };
        let start = (u64::from(le16(b, o + 6)) << 32) | u64::from(le32(b, o + 8));
        if len == 0 || start < self.first_block() || start + len > self.blocks() {
            return None;
        }
        Some((eb, start, len, uninit))
    }

    /// The child an index entry points to.
    fn index_slot(&self, b: &[u8], i: usize) -> Option<(u64, u64)> {
        let o = 12 + i * 12;
        if o + 12 > b.len() {
            return None;
        }
        let eb = u64::from(le32(b, o));
        let leaf = (u64::from(le16(b, o + 8)) << 32) | u64::from(le32(b, o + 4));
        (leaf >= self.first_block() && leaf < self.blocks()).then_some((eb, leaf))
    }

    /// Follows `entries` entries of a node of `depth`.
    fn node(&mut self, b: &[u8], entries: usize, depth: u16) {
        let fit = (b.len().saturating_sub(12)) / 12;
        let entries = entries.min(fit);
        if depth == 0 {
            let mut prev_end = 0u64;
            for i in 0..entries {
                match self.leaf_slot(b, i) {
                    Some((eb, start, len, uninit)) if eb >= prev_end || i == 0 => {
                        prev_end = eb + len;
                        self.push(eb, start, len, uninit);
                    }
                    _ => self.out.incomplete = true,
                }
            }
            return;
        }
        for i in 0..entries {
            self.visits += 1;
            if self.visits > MAX_VISIT {
                self.out.incomplete = true;
                return;
            }
            let Some((_, leaf)) = self.index_slot(b, i) else {
                self.out.incomplete = true;
                continue;
            };
            let want = depth - 1;
            let bs = self.rd.fs.block_size as usize;
            let ok = move |n: &[u8]| node_ok(n, bs, Some(want));
            match self.rd.node(leaf, &ok) {
                Some(n) => {
                    self.out.tree.push(leaf);
                    let e = usize::from(le16(&n, 2));
                    self.node(&n, e, want);
                }
                None => self.out.incomplete = true,
            }
        }
    }

    /// The i_block of an inode with extents.
    fn extent_root(&mut self, ib: &[u8; 60]) {
        if le16(ib, 0) != EH_MAGIC {
            return;
        }
        let entries = usize::from(le16(ib, 2));
        let depth = le16(ib, 6);
        if entries > 0 && entries <= 4 && depth <= MAX_DEPTH {
            self.node(ib, entries, depth);
            return;
        }
        if entries == 0 {
            self.remnants(ib, depth);
        }
    }

    /// `eh_entries` is 0: look at the slots behind the header anyway. A tree
    /// that had index nodes shows index entries (and `eh_depth` is zeroed
    /// with them); one that did not shows extents. The index reading is
    /// tried first because it is checked against the nodes it names.
    fn remnants(&mut self, ib: &[u8; 60], depth: u16) {
        // As index entries.
        let mut idx: Vec<(u64, u64)> = Vec::new();
        let mut last_eb = 0u64;
        for i in 0..4 {
            match self.index_slot(ib, i) {
                Some((eb, leaf)) if idx.is_empty() || eb > last_eb => {
                    last_eb = eb;
                    idx.push((eb, leaf));
                }
                _ => break,
            }
        }
        if !idx.is_empty() {
            let bs = self.rd.fs.block_size as usize;
            let any = move |n: &[u8]| node_ok(n, bs, None);
            if let Some(n0) = self.rd.node(idx[0].1, &any) {
                let child_depth = le16(&n0, 6);
                if child_depth < MAX_DEPTH {
                    let mut sub = Walk {
                        rd: self.rd,
                        out: Layout::default(),
                        visits: 0,
                    };
                    for &(_, leaf) in &idx {
                        let ok = move |n: &[u8]| node_ok(n, bs, Some(child_depth));
                        match self.rd.node(leaf, &ok) {
                            Some(n) => {
                                sub.out.tree.push(leaf);
                                let e = usize::from(le16(&n, 2));
                                sub.node(&n, e, child_depth);
                            }
                            None => sub.out.incomplete = true,
                        }
                    }
                    if !sub.out.runs.is_empty() {
                        sub.out.remnants = true;
                        self.out = sub.out;
                        return;
                    }
                }
            }
        }
        if depth > 0 {
            return;
        }
        // As extents.
        let mut prev_end = 0u64;
        let mut found: Vec<(u64, u64, u64, bool)> = Vec::new();
        for i in 0..4 {
            match self.leaf_slot(ib, i) {
                Some((eb, start, len, uninit)) if found.is_empty() || eb >= prev_end => {
                    prev_end = eb + len;
                    found.push((eb, start, len, uninit));
                }
                _ => break,
            }
        }
        if !found.is_empty() {
            for (eb, start, len, uninit) in found {
                self.push(eb, start, len, uninit);
            }
            self.out.remnants = true;
        }
    }

    /// The block map of ext2 and ext3 (and of ext4 files without extents).
    fn block_map(&mut self, ib: &[u8; 60]) {
        let ptr = |i: usize| u64::from(le32(ib, i * 4));
        let (lo, hi) = (self.first_block(), self.blocks());
        let valid = |p: u64| p >= lo && p < hi;
        for i in 0..12 {
            let p = ptr(i);
            if p == 0 {
                continue;
            }
            if valid(p) {
                self.push(i as u64, p, 1, false);
            } else {
                self.out.incomplete = true;
            }
        }
        let bps = self.rd.fs.block_size / 4;
        let mut base = 12u64;
        for (slot, level) in [(12usize, 1u32), (13, 2), (14, 3)] {
            let p = ptr(slot);
            let span = bps.pow(level);
            if p != 0 {
                if valid(p) {
                    self.indirect(p, level, base);
                } else {
                    self.out.incomplete = true;
                }
            }
            base += span;
        }
    }

    /// An indirect block of `level` (1 = its entries are data blocks) whose
    /// first entry is logical block `base`.
    fn indirect(&mut self, phys: u64, level: u32, base: u64) {
        self.visits += 1;
        if self.visits > MAX_VISIT {
            self.out.incomplete = true;
            return;
        }
        let (lo, hi) = (self.first_block(), self.blocks());
        let ok = move |b: &[u8]| {
            let mut any = false;
            for c in b.chunks_exact(4) {
                let v = u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                if v == 0 {
                    continue;
                }
                if v < lo || v >= hi {
                    return false;
                }
                any = true;
            }
            any
        };
        let Some(b) = self.rd.node(phys, &ok) else {
            self.out.incomplete = true;
            return;
        };
        self.out.tree.push(phys);
        let bps = self.rd.fs.block_size / 4;
        let span = bps.pow(level - 1);
        for (i, c) in b.chunks_exact(4).enumerate() {
            let v = u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            if v == 0 {
                continue;
            }
            let at = base + i as u64 * span;
            if level == 1 {
                self.push(at, v, 1, false);
            } else {
                self.indirect(v, level - 1, at);
            }
            if self.out.runs.len() >= MAX_RUNS || self.visits > MAX_VISIT {
                self.out.incomplete = true;
                return;
            }
        }
    }
}

/// Whether `b` is an extent node: the magic, the depth that is expected (any
/// when `None`), entries that fit.
fn node_ok(b: &[u8], bs: usize, depth: Option<u16>) -> bool {
    if b.len() < 12 || le16(b, 0) != EH_MAGIC {
        return false;
    }
    let (entries, max, d) = (usize::from(le16(b, 2)), usize::from(le16(b, 4)), le16(b, 6));
    let fit = bs.saturating_sub(12) / 12;
    entries > 0 && entries <= max && max <= fit && d <= MAX_DEPTH && depth.is_none_or(|w| w == d)
}

/// The layout of `inode`. `extra` are ranges known from elsewhere (fast
/// commit records) that complete a tree whose nodes cannot be read.
pub(super) fn resolve(rd: &Reader<'_>, inode: &Inode, extra: &[FcRange]) -> Layout {
    let mut w = Walk {
        rd,
        out: Layout::default(),
        visits: 0,
    };
    if inode.flags & FLAG_INLINE != 0 {
        return w.out;
    }
    if rd.fs.has_extents && inode.flags & FLAG_EXTENTS != 0 {
        w.extent_root(&inode.iblock);
        if w.out.runs.is_empty() || w.out.incomplete {
            let mut known: Vec<u64> = w.out.runs.iter().map(|r| r.lblk).collect();
            for &(eb, start, len, uninit) in extra {
                if start >= w.first_block() && start + len <= w.blocks() && !known.contains(&eb) {
                    known.push(eb);
                    w.push(eb, start, len, uninit);
                }
            }
        }
    } else if inode.flags & FLAG_EXTENTS == 0 {
        w.block_map(&inode.iblock);
    }
    normalize(&mut w.out);
    w.out
}

/// Orders the runs by logical block and drops what overlaps an earlier run
/// (marking the layout incomplete): a block cannot be in a file twice.
fn normalize(l: &mut Layout) {
    l.runs.sort_by_key(|r| (r.lblk, r.phys));
    let mut out: Vec<Run> = Vec::with_capacity(l.runs.len());
    for r in l.runs.drain(..) {
        if let Some(last) = out.last() {
            if r.lblk < last.lblk + last.len {
                l.incomplete = true;
                continue;
            }
        }
        out.push(r);
    }
    l.runs = out;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extent_node_check() {
        let mut b = vec![0u8; 1024];
        b[0..2].copy_from_slice(&EH_MAGIC.to_le_bytes());
        b[2..4].copy_from_slice(&1u16.to_le_bytes());
        b[4..6].copy_from_slice(&84u16.to_le_bytes());
        assert!(node_ok(&b, 1024, Some(0)));
        assert!(node_ok(&b, 1024, None));
        assert!(!node_ok(&b, 1024, Some(1)));
        b[2..4].copy_from_slice(&0u16.to_le_bytes());
        assert!(!node_ok(&b, 1024, None));
    }
}
