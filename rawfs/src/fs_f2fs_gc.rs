//! Garbage collection: frees a whole section by moving its valid blocks
//! elsewhere, for volumes whose free space is scattered in holes the
//! allocator cannot use (sections of several segments, holes of the wrong
//! kind). As in the kernel's foreground GC the victim is the section with
//! the fewest valid blocks, and each block's owner is found through the
//! summary (SSA) of its segment.
//!
//! One pass is one change: the blocks are copied, the nodes that point to
//! them are rewritten (the commit gives them new places and updates the
//! NAT), the old blocks are invalid, and one checkpoint makes it all
//! current. A cut before the checkpoint leaves the old state intact.

use std::collections::BTreeSet;

use super::*;

/// A section fuller than 7/8 gains nothing from being moved, so it is not a
/// victim.
const GC_FULL_NUM: u64 = 7;
const GC_FULL_DEN: u64 = 8;

/// What a victim section holds.
struct Plan {
    first: u32,
    count: u32,
    /// (block, owner node, version, slot in the owner).
    data: Vec<(u32, u32, u8, u16)>,
    /// Node blocks (their ids).
    nodes: BTreeSet<u32>,
}

impl<'a> Op<'a> {
    /// The section with the fewest valid blocks that no log uses and that
    /// is not full: (first segment, segment count).
    pub fn gc_victim(&self) -> Option<(u32, u32)> {
        let g = self.g();
        let sps = g.segs_per_sec;
        let mut best: Option<(u32, u32)> = None;
        for sec in 0..g.main_segs / sps {
            let segs = sec * sps..(sec + 1) * sps;
            if segs.clone().any(|s| self.t.is_log_seg_pub(self.w, s)) {
                continue;
            }
            let valid: u32 = segs.clone().map(|s| u32::from(self.w.sit[s as usize].vblocks)).sum();
            // A section that is nearly full gains nothing from the move.
            if valid == 0 || u64::from(valid) * GC_FULL_DEN > u64::from(sps * g.bps) * GC_FULL_NUM {
                continue;
            }
            if best.is_none_or(|(_, v)| valid < v) {
                best = Some((sec * sps, valid));
            }
        }
        best.map(|(first, _)| (first, sps))
    }

    fn gc_plan(&self, first: u32, count: u32) -> Result<Plan> {
        let g = self.g().clone();
        let mut plan = Plan {
            first,
            count,
            data: Vec::new(),
            nodes: BTreeSet::new(),
        };
        for segno in first..first + count {
            let s = self.w.sit[segno as usize];
            if s.vblocks == 0 {
                continue;
            }
            let sum = self.v.read_summary(segno)?;
            for off in 0..g.bps as usize {
                if !s.valid(off) {
                    continue;
                }
                let blk = g.seg_start(segno) + off as u32;
                let e = &sum[off * SUMMARY_SIZE..(off + 1) * SUMMARY_SIZE];
                let nid = le32(e, 0);
                if s.typ >= 3 {
                    if self.v.nat(nid)?.blk != blk {
                        return Err(FsError::Corrupt(format!(
                            "garbage collection: node block 0x{blk:x} is not where node {nid} is"
                        )));
                    }
                    plan.nodes.insert(nid);
                } else {
                    plan.data.push((blk, nid, e[4], le16(e, 5)));
                }
            }
        }
        Ok(plan)
    }

    /// Moves every valid block of the section out of it. Returns the
    /// (data, node) blocks that were needed, or `None` when the volume has
    /// no room for them (nothing is changed then).
    pub fn gc_section(&mut self, first: u32, count: u32) -> Result<bool> {
        let g = self.g().clone();
        let plan = self.gc_plan(first, count)?;
        let mut owners: BTreeSet<u32> = plan.nodes.clone();
        owners.extend(plan.data.iter().map(|d| d.1));
        self.t.avoid = Some((plan.first, plan.first + plan.count));
        self.t.use_reserve = true;
        if !self.t.has_room(
            self.v,
            self.w,
            DATA_LOG,
            NODE_LOG,
            plan.data.len() as u64 + 1,
            owners.len() as u64 + 1,
        ) {
            return Ok(false);
        }
        let f = g.footer();
        for &(blk, nid, ver, slot) in &plan.data {
            let raw = self.v.read_node(nid)?;
            let at = if le32(&raw, f + 4) == nid {
                let ino = self.inode(nid)?;
                ino.addr_at() + 4 * usize::from(slot)
            } else {
                4 * usize::from(slot)
            };
            if at + 4 > g.bs || le32(&raw, at) != blk {
                return Err(FsError::Corrupt(format!(
                    "garbage collection: block 0x{blk:x} is not where node {nid} says (slot {slot})"
                )));
            }
            let content = self.v.read_block(blk)?;
            let new = self.t.alloc(self.v, self.w, DATA_LOG, (nid, ver, slot))?;
            self.v.write_block(new, &content)?;
            put32(self.node_mut(nid)?, at, new);
            self.t.invalidate(&g, self.w, blk)?;
        }
        // The node blocks of the section move when they are rewritten.
        for &nid in &plan.nodes {
            self.node_mut(nid)?;
        }
        Ok(true)
    }
}

/// Collects garbage, one section per checkpoint, until `data` data blocks
/// and `nodes` node blocks surely fit (or nothing more can be collected).
/// Returns without an error when the volume is really full: the change
/// then refuses by itself.
pub fn collect(
    v: &mut Vol,
    w: &mut Writer,
    crypt: &crate::fs_crypt::State,
    data: u64,
    nodes: u64,
) -> Result<()> {
    let sections = (v.g.main_segs / v.g.segs_per_sec) as usize;
    for _ in 0..=sections {
        v.clear_caches();
        let fits = Txn::new(v, w).has_room(v, w, DATA_LOG, NODE_LOG, data, nodes);
        if fits {
            return Ok(());
        }
        let done = {
            let mut op = Op::new(v, w, crypt);
            match op.gc_victim() {
                None => Ok(false),
                Some((first, count)) => match op.gc_section(first, count) {
                    Ok(true) => op.commit().map(|_| true),
                    other => other,
                },
            }
        };
        match done {
            Ok(true) => {
                super::super::GC_SECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(false) => {
                w.rollback(v);
                return Ok(());
            }
            Err(e) => {
                w.rollback(v);
                return Err(e);
            }
        }
    }
    Ok(())
}
