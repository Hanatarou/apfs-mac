//! Free space of the allocation groups: AGF and AGFL headers, the
//! free-space B-trees (by block and by size), the reverse-mapping and
//! reference-count B-trees, and the free/used counters of the AGF and the
//! superblock.

use std::cmp::Ordering;

use super::Vol;
use super::btree::{NULLAGBLOCK, Tree};
use super::log::Blft;
use super::util::*;
use crate::fs_core::{FsError, Result};

/// Magic numbers of metadata blocks.
pub mod magic {
    pub const ABTB: u32 = 0x4142_5442;
    pub const ABTB3: u32 = 0x4142_3342;
    pub const ABTC: u32 = 0x4142_5443;
    pub const ABTC3: u32 = 0x4142_3343;
    pub const IBT: u32 = 0x4941_4254;
    pub const IBT3: u32 = 0x4941_4233;
    pub const FIBT: u32 = 0x4649_4254;
    pub const FIBT3: u32 = 0x4649_4233;
    pub const RMAP3: u32 = 0x524D_4233;
    pub const REFC3: u32 = 0x5233_4643;
    pub const BMAP3: u32 = 0x424D_4133;
    /// Realtime reverse-mapping and reference-count tree blocks.
    pub const RTRMAP3: u32 = 0x4D41_5052;
    pub const RTREFC3: u32 = 0x5243_4E54;
    pub const AGF: u32 = 0x5841_4746;
    pub const AGI: u32 = 0x5841_4749;
    pub const AGFL: u32 = 0x5841_464C;
    pub const SYMLINK: u32 = 0x5853_4C4D;
    pub const ATTR_RMT: u32 = crate::fs_xfs::attr::ATTR3_RMT_MAGIC;
    pub const DIR3_BLOCK: u32 = crate::fs_xfs::dir::DIR3_BLOCK_MAGIC;
    pub const DIR3_DATA: u32 = crate::fs_xfs::dir::DIR3_DATA_MAGIC;
    pub const DIR3_FREE: u32 = crate::fs_xfs::dir::DIR3_FREE_MAGIC;
}

// Reverse-mapping owners and offset flags.
pub const OWN_AG: u64 = (-5i64) as u64;
pub const OWN_INOBT: u64 = (-6i64) as u64;
pub const OWN_INODES: u64 = (-7i64) as u64;
pub const OWN_REFC: u64 = (-8i64) as u64;
pub const OWN_MIN: u64 = (-10i64) as u64;
pub const RMAP_OFF_ATTR: u64 = 1 << 63;
pub const RMAP_OFF_BMBT: u64 = 1 << 62;
pub const RMAP_OFF_UNWRITTEN: u64 = 1 << 61;
pub const RMAP_OFF_MASK: u64 = (1 << 54) - 1;

// AGF fields.
const AGF_BNO_ROOT: usize = 16;
const AGF_CNT_ROOT: usize = 20;
const AGF_RMAP_ROOT: usize = 24;
const AGF_BNO_LEVEL: usize = 28;
const AGF_CNT_LEVEL: usize = 32;
const AGF_RMAP_LEVEL: usize = 36;
const AGF_FLFIRST: usize = 40;
const AGF_FLLAST: usize = 44;
const AGF_FLCOUNT: usize = 48;
const AGF_FREEBLKS: usize = 52;
const AGF_LONGEST: usize = 56;
const AGF_BTREEBLKS: usize = 60;
const AGF_RMAP_BLOCKS: usize = 80;
const AGF_REFC_BLOCKS: usize = 84;
const AGF_REFC_ROOT: usize = 88;
const AGF_REFC_LEVEL: usize = 92;
// AGI fields.
pub const AGI_COUNT: usize = 16;
const AGI_ROOT: usize = 20;
const AGI_LEVEL: usize = 24;
pub const AGI_FREECOUNT: usize = 28;
pub const AGI_NEWINO: usize = 32;
const AGI_FREE_ROOT: usize = 328;
const AGI_FREE_LEVEL: usize = 332;
const AGI_IBLOCKS: usize = 336;
const AGI_FBLOCKS: usize = 340;

/// Who owns an extent, for the reverse mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub owner: u64,
    /// File offset with the attribute-fork / BMBT-block flags.
    pub offset: u64,
}

/// The end of the run [bno, bno+len); a run that does not fit in 32 bits is a
/// damaged record.
fn add_blocks(bno: u32, len: u32) -> Result<u32> {
    bno.checked_add(len)
        .ok_or_else(|| FsError::Corrupt(format!("block run {bno}+{len} is out of range")))
}

impl Owner {
    pub fn special(owner: u64) -> Owner {
        Owner { owner, offset: 0 }
    }
    pub fn data(ino: u64, off: u64) -> Owner {
        Owner {
            owner: ino,
            offset: off,
        }
    }
    pub fn attr(ino: u64, off: u64) -> Owner {
        Owner {
            owner: ino,
            offset: off | RMAP_OFF_ATTR,
        }
    }
    pub fn bmbt(ino: u64, attr: bool) -> Owner {
        Owner {
            owner: ino,
            offset: RMAP_OFF_BMBT | if attr { RMAP_OFF_ATTR } else { 0 },
        }
    }
    fn is_inode(&self) -> bool {
        self.owner < OWN_MIN && self.offset & RMAP_OFF_BMBT == 0
    }
}

/// A free waiting for the end of the operation.
#[derive(Debug, Clone)]
pub struct PendingFree {
    pub fsb: u64,
    pub len: u64,
    pub owner: Owner,
    /// The blocks may be shared (reflinked file): drop one reference.
    pub shared: bool,
}

fn rec2(a: u32, b: u32) -> Vec<u8> {
    let mut r = vec![0u8; 8];
    put32(&mut r, 0, a);
    put32(&mut r, 4, b);
    r
}

impl Vol {
    // ---- headers ---------------------------------------------------------------

    pub fn agf_off(&self, agno: u32) -> u64 {
        self.sb.ag_sector_byte(agno, 1)
    }
    pub fn agi_off(&self, agno: u32) -> u64 {
        self.sb.ag_sector_byte(agno, 2)
    }
    pub fn agfl_off(&self, agno: u32) -> u64 {
        self.sb.ag_sector_byte(agno, 3)
    }

    pub fn agf(&mut self, agno: u32) -> Result<&mut Vec<u8>> {
        let (off, len) = (self.agf_off(agno), usize::from(self.sb.sectsize));
        let b = self.tget(off, len, Blft::Agf)?;
        if be32(b, 0) != magic::AGF || be32(b, 8) != agno {
            return Err(FsError::Corrupt(format!("AGF {agno}: bad header")));
        }
        Ok(b)
    }

    pub fn agi(&mut self, agno: u32) -> Result<&mut Vec<u8>> {
        let (off, len) = (self.agi_off(agno), usize::from(self.sb.sectsize));
        let b = self.tget(off, len, Blft::Agi)?;
        if be32(b, 0) != magic::AGI || be32(b, 8) != agno {
            return Err(FsError::Corrupt(format!("AGI {agno}: bad header")));
        }
        Ok(b)
    }

    fn agf_get(&mut self, agno: u32, at: usize) -> Result<u32> {
        Ok(be32(self.agf(agno)?, at))
    }
    fn agf_set(&mut self, agno: u32, at: usize, v: u32) -> Result<()> {
        put32(self.agf(agno)?, at, v);
        Ok(())
    }
    fn agf_add(&mut self, agno: u32, at: usize, d: i64) -> Result<()> {
        let v = i64::from(self.agf_get(agno, at)?) + d;
        if v < 0 {
            return Err(FsError::Corrupt(format!(
                "AGF {agno}: counter at {at} below zero"
            )));
        }
        self.agf_set(agno, at, v as u32)
    }
    pub fn agi_add(&mut self, agno: u32, at: usize, d: i64) -> Result<()> {
        let b = self.agi(agno)?;
        let v = i64::from(be32(b, at)) + d;
        if v < 0 {
            return Err(FsError::Corrupt(format!(
                "AGI {agno}: counter at {at} below zero"
            )));
        }
        put32(b, at, v as u32);
        Ok(())
    }

    /// Adds `d` to a 64-bit superblock counter.
    pub fn sb_add(&mut self, at: usize, d: i64) -> Result<()> {
        let len = usize::from(self.sb.sectsize);
        let b = self.tget(0, len, Blft::Sb)?;
        let v = be64(b, at) as i64 + d;
        put64(b, at, v.max(0) as u64);
        Ok(())
    }

    /// Root block and height of an AG btree.
    pub fn bt_root(&mut self, agno: u32, tree: Tree) -> Result<(u32, u32)> {
        let (r, l) = match tree {
            Tree::Bno => (AGF_BNO_ROOT, AGF_BNO_LEVEL),
            Tree::Cnt => (AGF_CNT_ROOT, AGF_CNT_LEVEL),
            Tree::Rmap => (AGF_RMAP_ROOT, AGF_RMAP_LEVEL),
            Tree::Refc => (AGF_REFC_ROOT, AGF_REFC_LEVEL),
            Tree::Ino => {
                let b = self.agi(agno)?;
                return Ok((be32(b, AGI_ROOT), be32(b, AGI_LEVEL)));
            }
            Tree::Fino => {
                let b = self.agi(agno)?;
                return Ok((be32(b, AGI_FREE_ROOT), be32(b, AGI_FREE_LEVEL)));
            }
        };
        let b = self.agf(agno)?;
        Ok((be32(b, r), be32(b, l)))
    }

    pub fn bt_set_root(&mut self, agno: u32, tree: Tree, root: u32, levels: u32) -> Result<()> {
        let (r, l) = match tree {
            Tree::Bno => (AGF_BNO_ROOT, AGF_BNO_LEVEL),
            Tree::Cnt => (AGF_CNT_ROOT, AGF_CNT_LEVEL),
            Tree::Rmap => (AGF_RMAP_ROOT, AGF_RMAP_LEVEL),
            Tree::Refc => (AGF_REFC_ROOT, AGF_REFC_LEVEL),
            Tree::Ino | Tree::Fino => {
                let (r, l) = if tree == Tree::Ino {
                    (AGI_ROOT, AGI_LEVEL)
                } else {
                    (AGI_FREE_ROOT, AGI_FREE_LEVEL)
                };
                let b = self.agi(agno)?;
                put32(b, r, root);
                put32(b, l, levels);
                return Ok(());
            }
        };
        let b = self.agf(agno)?;
        put32(b, r, root);
        put32(b, l, levels);
        Ok(())
    }

    /// A block for a node of `tree`.
    pub fn bt_alloc_block(&mut self, agno: u32, tree: Tree) -> Result<u32> {
        match tree {
            Tree::Bno | Tree::Cnt | Tree::Rmap => {
                let b = self.agfl_pop(agno)?;
                self.agf_add(agno, AGF_BTREEBLKS, 1)?;
                if tree == Tree::Rmap {
                    self.agf_add(agno, AGF_RMAP_BLOCKS, 1)?;
                }
                Ok(b)
            }
            Tree::Ino | Tree::Fino | Tree::Refc => {
                let owner = if tree == Tree::Refc {
                    OWN_REFC
                } else {
                    OWN_INOBT
                };
                let (_, b) = self.alloc_meta_in(agno, 1, Owner::special(owner))?;
                match tree {
                    Tree::Refc => self.agf_add(agno, AGF_REFC_BLOCKS, 1)?,
                    Tree::Ino if self.sb.has_inobtcnt() => self.agi_add(agno, AGI_IBLOCKS, 1)?,
                    Tree::Fino if self.sb.has_inobtcnt() => self.agi_add(agno, AGI_FBLOCKS, 1)?,
                    _ => {}
                }
                Ok(b)
            }
        }
    }

    pub fn bt_free_block(&mut self, agno: u32, tree: Tree, blk: u32) -> Result<()> {
        match tree {
            Tree::Bno | Tree::Cnt | Tree::Rmap => {
                self.agf_add(agno, AGF_BTREEBLKS, -1)?;
                if tree == Tree::Rmap {
                    self.agf_add(agno, AGF_RMAP_BLOCKS, -1)?;
                }
                self.agfl_push(agno, blk)
            }
            Tree::Ino | Tree::Fino | Tree::Refc => {
                let owner = if tree == Tree::Refc {
                    OWN_REFC
                } else {
                    OWN_INOBT
                };
                match tree {
                    Tree::Refc => self.agf_add(agno, AGF_REFC_BLOCKS, -1)?,
                    Tree::Ino if self.sb.has_inobtcnt() => self.agi_add(agno, AGI_IBLOCKS, -1)?,
                    Tree::Fino if self.sb.has_inobtcnt() => self.agi_add(agno, AGI_FBLOCKS, -1)?,
                    _ => {}
                }
                self.defer_free(
                    self.sb.agb_to_fsb(agno, blk),
                    1,
                    Owner::special(owner),
                    false,
                );
                Ok(())
            }
        }
    }

    // ---- AGFL -------------------------------------------------------------------

    fn agfl_size(&self) -> u32 {
        let s = u32::from(self.sb.sectsize);
        if self.sb.crc() { (s - 36) / 4 } else { s / 4 }
    }

    fn agfl_hdr(&self) -> usize {
        if self.sb.crc() { 36 } else { 0 }
    }

    fn agfl_pop(&mut self, agno: u32) -> Result<u32> {
        let count = self.agf_get(agno, AGF_FLCOUNT)?;
        if count == 0 {
            return Err(FsError::WriteRefused(format!(
                "AG {agno}: the free list is empty"
            )));
        }
        let first = self.agf_get(agno, AGF_FLFIRST)?;
        let size = self.agfl_size();
        if first >= size {
            return Err(FsError::Corrupt("AGFL index out of range".into()));
        }
        let (off, len, h) = (
            self.agfl_off(agno),
            usize::from(self.sb.sectsize),
            self.agfl_hdr(),
        );
        let fl = self.tget(off, len, Blft::Agfl)?;
        let blk = be32(fl, h + first as usize * 4);
        put32(fl, h + first as usize * 4, NULLAGBLOCK);
        if blk == NULLAGBLOCK || blk >= self.sb.ag_len(agno) {
            return Err(FsError::Corrupt(format!("AG {agno}: bad free list entry")));
        }
        let nf = if first + 1 == size { 0 } else { first + 1 };
        // Even when the list becomes empty the kernel leaves first one past
        // last, which is what `nf` is.
        self.agf_set(agno, AGF_FLFIRST, nf)?;
        self.agf_set(agno, AGF_FLCOUNT, count - 1)?;
        Ok(blk)
    }

    fn agfl_push(&mut self, agno: u32, blk: u32) -> Result<()> {
        let count = self.agf_get(agno, AGF_FLCOUNT)?;
        let size = self.agfl_size();
        if count + 1 >= size {
            return Err(FsError::WriteRefused(format!(
                "AG {agno}: the free list is full"
            )));
        }
        let last = self.agf_get(agno, AGF_FLLAST)?;
        let nl = if last + 1 >= size { 0 } else { last + 1 };
        let (off, len, h) = (
            self.agfl_off(agno),
            usize::from(self.sb.sectsize),
            self.agfl_hdr(),
        );
        let fl = self.tget(off, len, Blft::Agfl)?;
        put32(fl, h + nl as usize * 4, blk);
        self.agf_set(agno, AGF_FLLAST, nl)?;
        self.agf_set(agno, AGF_FLCOUNT, count + 1)?;
        // The block's old content must not be logged as metadata any more.
        let bo = self.sb.agb_byte(agno, blk);
        self.tdrop(bo);
        Ok(())
    }

    /// Blocks the free list should hold before a change of the AG trees.
    fn agfl_need(&mut self, agno: u32) -> Result<u32> {
        let (_, b) = self.bt_root(agno, Tree::Bno)?;
        let (_, c) = self.bt_root(agno, Tree::Cnt)?;
        let r = if self.sb.has_rmapbt() {
            u64::from(self.bt_root(agno, Tree::Rmap)?.1) + 1
        } else {
            0
        };
        // The levels come from the disk: the sum is made wide, then cut.
        let need = 2 * (u64::from(b) + 1) + 2 * (u64::from(c) + 1) + 2 * r + 2;
        Ok(need.min(u64::from(self.agfl_size() / 2)) as u32)
    }

    /// Brings the free list of an AG to a safe length.
    pub fn fix_agfl(&mut self, agno: u32) -> Result<()> {
        let need = self.agfl_need(agno)?;
        for _ in 0..8 {
            let count = self.agf_get(agno, AGF_FLCOUNT)?;
            if count >= need {
                break;
            }
            let want = need + 4 - count;
            // The largest free extent gives up blocks from its end, so the
            // by-block record keeps its key.
            let Some(last) = self.bt_le(agno, Tree::Cnt, &rec2(u32::MAX, u32::MAX))? else {
                return Err(FsError::WriteRefused(format!(
                    "AG {agno} has no free space"
                )));
            };
            let (start, len) = (be32(&last, 0), be32(&last, 4));
            let take = want.min(len);
            let end = add_blocks(start, len)?;
            let from = end - take;
            if take == len {
                self.bt_delete(agno, Tree::Bno, &rec2(start, len))?;
            } else {
                self.bt_update(agno, Tree::Bno, &rec2(start, len - take))?;
            }
            self.bt_delete(agno, Tree::Cnt, &rec2(start, len))?;
            self.agf_add(agno, AGF_FREEBLKS, -i64::from(take))?;
            for b in from..end {
                self.agfl_push(agno, b)?;
            }
            if take < len {
                self.bt_insert(agno, Tree::Cnt, &rec2(start, len - take))?;
            }
            self.rmap_add(agno, from, take, Owner::special(OWN_AG))?;
            self.update_longest(agno)?;
        }
        Ok(())
    }

    fn update_longest(&mut self, agno: u32) -> Result<()> {
        let l = self
            .bt_le(agno, Tree::Cnt, &rec2(u32::MAX, u32::MAX))?
            .map_or(0, |r| be32(&r, 4));
        self.agf_set(agno, AGF_LONGEST, l)
    }

    // ---- free space ---------------------------------------------------------------

    /// Takes [bno, bno+len) out of the free space (it must be one free run).
    fn space_take(&mut self, agno: u32, bno: u32, len: u32) -> Result<()> {
        let r = self
            .bt_le(agno, Tree::Bno, &rec2(bno, 0))?
            .ok_or_else(|| FsError::Corrupt("allocating space that is not free".into()))?;
        let (s, l) = (be32(&r, 0), be32(&r, 4));
        let (end, want_end) = (add_blocks(s, l)?, add_blocks(bno, len)?);
        if s > bno || end < want_end {
            return Err(FsError::Corrupt(format!(
                "AG {agno}: blocks {bno}+{len} are not free"
            )));
        }
        self.bt_delete(agno, Tree::Cnt, &rec2(s, l))?;
        if s == bno {
            self.bt_delete(agno, Tree::Bno, &rec2(s, l))?;
            if end > want_end {
                self.bt_insert(agno, Tree::Bno, &rec2(want_end, end - want_end))?;
                self.bt_insert(agno, Tree::Cnt, &rec2(want_end, end - want_end))?;
            }
        } else {
            self.bt_update(agno, Tree::Bno, &rec2(s, bno - s))?;
            self.bt_insert(agno, Tree::Cnt, &rec2(s, bno - s))?;
            if end > want_end {
                self.bt_insert(agno, Tree::Bno, &rec2(want_end, end - want_end))?;
                self.bt_insert(agno, Tree::Cnt, &rec2(want_end, end - want_end))?;
            }
        }
        self.agf_add(agno, AGF_FREEBLKS, -i64::from(len))?;
        self.update_longest(agno)
    }

    /// Gives [bno, bno+len) back to the free space, merging with neighbours.
    fn space_give(&mut self, agno: u32, bno: u32, len: u32) -> Result<()> {
        let mut start = bno;
        let mut end = add_blocks(bno, len)?;
        if let Some(l) = self.bt_le(agno, Tree::Bno, &rec2(bno, 0))? {
            let (s, n) = (be32(&l, 0), be32(&l, 4));
            let s_end = add_blocks(s, n)?;
            if s_end > bno {
                return Err(FsError::Corrupt(format!(
                    "AG {agno}: freeing free blocks at {bno}"
                )));
            }
            if s_end == bno {
                self.bt_delete(agno, Tree::Bno, &rec2(s, n))?;
                self.bt_delete(agno, Tree::Cnt, &rec2(s, n))?;
                start = s;
            }
        }
        if let Some(r) = self.bt_ge(agno, Tree::Bno, &rec2(bno, 0))? {
            let (s, n) = (be32(&r, 0), be32(&r, 4));
            if s < end {
                return Err(FsError::Corrupt(format!(
                    "AG {agno}: freeing free blocks at {bno}"
                )));
            }
            if s == end {
                self.bt_delete(agno, Tree::Bno, &rec2(s, n))?;
                self.bt_delete(agno, Tree::Cnt, &rec2(s, n))?;
                end = add_blocks(s, n)?;
            }
        }
        self.bt_insert(agno, Tree::Bno, &rec2(start, end - start))?;
        self.bt_insert(agno, Tree::Cnt, &rec2(start, end - start))?;
        self.agf_add(agno, AGF_FREEBLKS, i64::from(len))?;
        self.update_longest(agno)
    }

    /// Free blocks of an AG, as its AGF says.
    pub fn ag_free(&mut self, agno: u32) -> Result<u32> {
        self.agf_get(agno, AGF_FREEBLKS)
    }

    /// Blocks each AG keeps for the growth of its metadata trees (the
    /// kernel reserves room for them at mount).
    fn ag_reserve(&self, agno: u32) -> u32 {
        let n = self.sb.ag_len(agno);
        let mut r = 16 + n / 256;
        if self.sb.has_rmapbt() {
            r += n / 48;
        }
        if self.sb.has_reflink() {
            r += n / 160;
        }
        if self.sb.has_finobt() {
            r += n / 1024;
        }
        r
    }

    /// Finds a free run in `agno` of `min..=max` blocks whose start is a
    /// multiple of `align` (counted from the AG start). Prefers a single run
    /// of `max`; otherwise the largest. Returns (bno, len).
    fn find_space(
        &mut self,
        agno: u32,
        min: u32,
        max: u32,
        align: u32,
    ) -> Result<Option<(u32, u32)>> {
        let fits = |s: u32, l: u32| -> Option<(u32, u32)> {
            let a = s.checked_next_multiple_of(align.max(1))?;
            let room = s.checked_add(l)?.checked_sub(a)?;
            (room >= min).then(|| (a, room.min(max)))
        };
        // Smallest run that holds `max` (with the alignment slack).
        let mut cur = self.bt_ge(agno, Tree::Cnt, &rec2(0, max))?;
        let mut tries = 0;
        while let Some(r) = cur {
            if let Some(x) = fits(be32(&r, 0), be32(&r, 4))
                && x.1 == max
            {
                return Ok(Some(x));
            }
            tries += 1;
            if tries > 64 {
                break;
            }
            cur = self.bt_next(agno, Tree::Cnt, &r)?;
        }
        // The largest runs, from the top.
        let mut cur = self.bt_le(agno, Tree::Cnt, &rec2(u32::MAX, u32::MAX))?;
        let mut tries = 0;
        while let Some(r) = cur {
            if be32(&r, 4) < min {
                break;
            }
            if let Some(x) = fits(be32(&r, 0), be32(&r, 4)) {
                return Ok(Some(x));
            }
            tries += 1;
            if tries > 256 {
                break;
            }
            cur = self.bt_prev(agno, Tree::Cnt, &r)?;
        }
        Ok(None)
    }

    /// Allocates up to `max` (at least `min`) blocks in AG `agno` for `owner`.
    fn alloc_in(
        &mut self,
        agno: u32,
        min: u32,
        max: u32,
        align: u32,
        owner: Owner,
        data: bool,
    ) -> Result<Option<(u32, u32)>> {
        self.fix_agfl(agno)?;
        let free = self.ag_free(agno)?;
        let reserve = if data { self.ag_reserve(agno) } else { 4 };
        if free < reserve + min {
            return Ok(None);
        }
        let cap = max.min(free - reserve);
        let Some((bno, len)) = self.find_space(agno, min, cap, align)? else {
            return Ok(None);
        };
        self.space_take(agno, bno, len)?;
        self.rmap_add(agno, bno, len, owner)?;
        self.sb_add(super::sb::SB_FDBLOCKS, -i64::from(len))?;
        Ok(Some((bno, len)))
    }

    /// Allocates `len` blocks of metadata in one run, in AG `agno` or any
    /// other one. Returns (agno, agbno).
    pub fn alloc_meta_in(&mut self, agno: u32, len: u32, owner: Owner) -> Result<(u32, u32)> {
        if let Some((b, _)) = self.alloc_in(agno, len, len, 1, owner, false)? {
            return Ok((agno, b));
        }
        Err(FsError::WriteRefused(format!(
            "no space left in AG {agno} for metadata"
        )))
    }

    /// Allocates one run of `len` blocks in AG `agno` only.
    pub fn alloc_run_one(&mut self, agno: u32, len: u32, align: u32, owner: Owner) -> Result<u64> {
        match self.alloc_in(agno, len, len, align, owner, false)? {
            Some((b, _)) => Ok(self.sb.agb_to_fsb(agno, b)),
            None => Err(FsError::WriteRefused(format!(
                "no room for {len} blocks in AG {agno}"
            ))),
        }
    }

    /// Allocates one contiguous run of `len` blocks (aligned to `align`),
    /// preferring AG `near`. Returns the filesystem block.
    pub fn alloc_run(
        &mut self,
        near: u32,
        len: u32,
        align: u32,
        owner: Owner,
        data: bool,
    ) -> Result<u64> {
        let n = self.sb.agcount;
        for i in 0..n {
            let agno = (near + i) % n;
            if let Some((b, _)) = self.alloc_in(agno, len, len, align, owner, data)? {
                return Ok(self.sb.agb_to_fsb(agno, b));
            }
        }
        Err(FsError::WriteRefused("no space left on the volume".into()))
    }

    /// Allocates `total` blocks of file data as extents (fsb, len), from
    /// file block `first_off`, preferring AG `near`. The extents never
    /// exceed the longest length an extent record holds.
    pub fn alloc_data(
        &mut self,
        near: u32,
        total: u64,
        ino: u64,
        first_off: u64,
        attr: bool,
    ) -> Result<Vec<(u64, u64)>> {
        // Enough room at all? (counting what every AG keeps back)
        let mut avail = 0u64;
        for agno in 0..self.sb.agcount {
            let f = u64::from(self.ag_free(agno)?);
            avail += f.saturating_sub(u64::from(self.ag_reserve(agno)) + 16);
        }
        if avail < total {
            return Err(FsError::WriteRefused(format!(
                "no space left on the volume ({total} blocks needed, {avail} available)"
            )));
        }
        let mut out = Vec::new();
        let mut done = 0u64;
        let n = self.sb.agcount;
        let mut agi = 0u32;
        let mut misses = 0;
        while done < total {
            let agno = (near + agi) % n;
            let want = (total - done)
                .min(super::inode::MAX_EXTLEN)
                .min(u64::from(self.sb.agblocks)) as u32;
            let off = first_off + done;
            let owner = if attr {
                Owner::attr(ino, off)
            } else {
                Owner::data(ino, off)
            };
            match self.alloc_in(agno, 1, want, 1, owner, true)? {
                Some((b, l)) => {
                    let fsb = self.sb.agb_to_fsb(agno, b);
                    match out.last_mut() {
                        Some((pf, pl))
                            if *pf + *pl == fsb
                                && *pl + u64::from(l) <= super::inode::MAX_EXTLEN =>
                        {
                            *pl += u64::from(l)
                        }
                        _ => out.push((fsb, u64::from(l))),
                    }
                    done += u64::from(l);
                    misses = 0;
                }
                None => {
                    agi += 1;
                    misses += 1;
                    if misses > n {
                        return Err(FsError::WriteRefused("no space left on the volume".into()));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Queues the free of an extent until the end of the operation.
    pub fn defer_free(&mut self, fsb: u64, len: u64, owner: Owner, shared: bool) {
        if let Some(t) = self.tx.as_mut() {
            t.frees.push(PendingFree {
                fsb,
                len,
                owner,
                shared,
            });
        }
    }

    /// Applies the queued frees (called once the operation is done).
    pub fn finish_frees(&mut self) -> Result<()> {
        for _ in 0..64 {
            let list = match self.tx.as_mut() {
                Some(t) if !t.frees.is_empty() => std::mem::take(&mut t.frees),
                _ => return Ok(()),
            };
            for f in list {
                let agno = self.sb.fsb_agno(f.fsb);
                let bno = self.sb.fsb_agbno(f.fsb);
                let len = f.len as u32;
                self.fix_agfl(agno)?;
                self.rmap_remove(agno, bno, len, f.owner)?;
                let runs = if f.shared && self.sb.has_reflink() {
                    self.refcount_drop(agno, bno, len)?
                } else {
                    vec![(bno, len)]
                };
                for (b, l) in runs {
                    self.fix_agfl(agno)?;
                    self.space_give(agno, b, l)?;
                    self.sb_add(super::sb::SB_FDBLOCKS, i64::from(l))?;
                }
            }
        }
        Err(FsError::Corrupt("frees keep queueing more frees".into()))
    }

    // ---- reverse mapping -------------------------------------------------------------

    fn rmap_rec(bno: u32, len: u32, o: Owner) -> Vec<u8> {
        let mut r = vec![0u8; 24];
        put32(&mut r, 0, bno);
        put32(&mut r, 4, len);
        put64(&mut r, 8, o.owner);
        put64(&mut r, 16, o.offset);
        r
    }

    /// Records that `owner` uses [bno, bno+len), merging with the records
    /// of the same owner right before and after it.
    pub fn rmap_add(&mut self, agno: u32, bno: u32, len: u32, o: Owner) -> Result<()> {
        if !self.sb.has_rmapbt() || len == 0 {
            return Ok(());
        }
        let mut start = bno;
        let mut n = len;
        let mut off = o.offset;
        // Left neighbour: the last record of this owner ending at bno.
        if let Some(l) = self.rmap_find_ending(agno, bno, o)? {
            let (ls, ll) = (be32(&l, 0), be32(&l, 4));
            let lo = be64(&l, 16);
            let contiguous =
                !o.is_inode() || (lo & RMAP_OFF_MASK) + u64::from(ll) == (o.offset & RMAP_OFF_MASK);
            if contiguous
                && lo & !RMAP_OFF_MASK == o.offset & !RMAP_OFF_MASK
                && u64::from(ll) + u64::from(n) < 1 << 32
            {
                self.bt_delete(agno, Tree::Rmap, &Tree::Rmap.key_of(&l))?;
                start = ls;
                n += ll;
                off = lo;
            }
        }
        // Right neighbour: a record of this owner starting at bno+len.
        let next_off = if o.is_inode() {
            o.offset.wrapping_add(u64::from(len))
        } else {
            o.offset
        };
        let probe = Self::rmap_rec(
            add_blocks(bno, len)?,
            0,
            Owner {
                owner: o.owner,
                offset: next_off & !RMAP_OFF_UNWRITTEN,
            },
        );
        if let Some(r) = self.bt_ge(agno, Tree::Rmap, &Tree::Rmap.key_of(&probe))? {
            let (rs, rl) = (be32(&r, 0), be32(&r, 4));
            let ro = be64(&r, 16);
            let expect = if o.is_inode() {
                (o.offset & RMAP_OFF_MASK) + u64::from(len)
            } else {
                0
            };
            if rs == add_blocks(bno, len)?
                && be64(&r, 8) == o.owner
                && ro & !RMAP_OFF_MASK == o.offset & !RMAP_OFF_MASK
                && (!o.is_inode() || ro & RMAP_OFF_MASK == expect)
                && u64::from(rl) + u64::from(n) < 1 << 32
            {
                self.bt_delete(agno, Tree::Rmap, &Tree::Rmap.key_of(&r))?;
                n += rl;
            }
        }
        self.bt_insert(
            agno,
            Tree::Rmap,
            &Self::rmap_rec(
                start,
                n,
                Owner {
                    owner: o.owner,
                    offset: off,
                },
            ),
        )
    }

    /// The record of owner `o` that ends exactly at `bno` (if any).
    fn rmap_find_ending(&mut self, agno: u32, bno: u32, o: Owner) -> Result<Option<Vec<u8>>> {
        if bno == 0 {
            return Ok(None);
        }
        let probe = Self::rmap_rec(
            bno - 1,
            1,
            Owner {
                owner: o.owner,
                offset: !RMAP_OFF_UNWRITTEN,
            },
        );
        let mut cur = self.bt_le(agno, Tree::Rmap, &Tree::Rmap.key_of(&probe))?;
        for _ in 0..4096 {
            let Some(r) = cur else { return Ok(None) };
            let (s, l) = (be32(&r, 0), be32(&r, 4));
            let r_end = u64::from(s) + u64::from(l);
            if r_end == u64::from(bno) && be64(&r, 8) == o.owner {
                return Ok(Some(r));
            }
            if r_end < u64::from(bno) && !self.sb.has_reflink() {
                return Ok(None);
            }
            if bno - s > 1 << 22 {
                return Ok(None);
            }
            cur = self.bt_prev(agno, Tree::Rmap, &r)?;
        }
        Ok(None)
    }

    /// Removes the mapping of [bno, bno+len) by `owner`, splitting the
    /// record that holds it when needed.
    pub fn rmap_remove(&mut self, agno: u32, bno: u32, len: u32, o: Owner) -> Result<()> {
        if !self.sb.has_rmapbt() || len == 0 {
            return Ok(());
        }
        let probe = Self::rmap_rec(
            bno,
            1,
            Owner {
                owner: o.owner,
                offset: o.offset & !RMAP_OFF_UNWRITTEN,
            },
        );
        let mut cur = self.bt_le(agno, Tree::Rmap, &Tree::Rmap.key_of(&probe))?;
        let mut found = None;
        for _ in 0..65536 {
            let Some(r) = cur else { break };
            let (s, l) = (be32(&r, 0), be32(&r, 4));
            if be64(&r, 8) == o.owner && s <= bno && u64::from(s) + u64::from(l) >= u64::from(bno) + u64::from(len) {
                found = Some(r);
                break;
            }
            if bno - s > 1 << 22 {
                break;
            }
            cur = self.bt_prev(agno, Tree::Rmap, &r)?;
        }
        let r = found.ok_or_else(|| {
            FsError::Corrupt(format!(
                "AG {agno}: no reverse mapping for blocks {bno}+{len} of owner {:#x}",
                o.owner
            ))
        })?;
        let (s, l, ro) = (be32(&r, 0), be32(&r, 4), be64(&r, 16));
        let inode = o.is_inode();
        let base = ro & RMAP_OFF_MASK;
        let flags = ro & !RMAP_OFF_MASK;
        self.bt_delete(agno, Tree::Rmap, &Tree::Rmap.key_of(&r))?;
        if s < bno {
            self.bt_insert(
                agno,
                Tree::Rmap,
                &Self::rmap_rec(
                    s,
                    bno - s,
                    Owner {
                        owner: o.owner,
                        offset: ro,
                    },
                ),
            )?;
        }
        let rec_end = u64::from(s) + u64::from(l);
        if rec_end > u64::from(bno) + u64::from(len) {
            let tail = bno.saturating_add(len);
            let tail_len = u32::try_from(rec_end - u64::from(tail))
                .map_err(|_| FsError::Corrupt(format!("AG {agno}: reverse mapping too long")))?;
            let toff = if inode {
                (base + u64::from(tail - s)) | flags
            } else {
                ro
            };
            self.bt_insert(
                agno,
                Tree::Rmap,
                &Self::rmap_rec(
                    tail,
                    tail_len,
                    Owner {
                        owner: o.owner,
                        offset: toff,
                    },
                ),
            )?;
        }
        Ok(())
    }

    // ---- reference counts ------------------------------------------------------------

    /// Drops one reference of [bno, bno+len). Returns the runs whose last
    /// reference went away (to be freed).
    pub fn refcount_drop(&mut self, agno: u32, bno: u32, len: u32) -> Result<Vec<(u32, u32)>> {
        let mut free = Vec::new();
        let mut at = bno;
        let end = add_blocks(bno, len)?;
        let key = |b: u32| {
            let mut r = vec![0u8; 12];
            put32(&mut r, 0, b);
            r
        };
        let mk = |s: u32, l: u32, c: u32| {
            let mut r = vec![0u8; 12];
            put32(&mut r, 0, s);
            put32(&mut r, 4, l);
            put32(&mut r, 8, c);
            r
        };
        while at < end {
            // The shared record covering `at`, or the next one.
            let cover = self.bt_le(agno, Tree::Refc, &key(at))?.filter(|r| {
                let (s, l) = (be32(r, 0), be32(r, 4));
                s & 0x8000_0000 == 0 && s <= at && s.saturating_add(l) > at
            });
            let Some(r) = cover else {
                let next = self
                    .bt_ge(agno, Tree::Refc, &key(at))?
                    .map(|r| be32(&r, 0))
                    .filter(|&s| s & 0x8000_0000 == 0)
                    .unwrap_or(u32::MAX);
                let stop = next.min(end);
                if stop <= at {
                    // A record of length 0 right here would never move on.
                    return Err(FsError::Corrupt("refcount record of length 0".into()));
                }
                free.push((at, stop - at));
                at = stop;
                continue;
            };
            let (s, l, c) = (be32(&r, 0), be32(&r, 4), be32(&r, 8));
            let stop = s.saturating_add(l).min(end);
            self.bt_delete(agno, Tree::Refc, &key(s))?;
            if s < at {
                self.bt_insert(agno, Tree::Refc, &mk(s, at - s, c))?;
            }
            if c > 2 {
                self.bt_insert(agno, Tree::Refc, &mk(at, stop - at, c - 1))?;
            }
            let rec_end = u64::from(s) + u64::from(l);
            if rec_end > u64::from(stop) {
                let rest = u32::try_from(rec_end - u64::from(stop))
                    .map_err(|_| FsError::Corrupt("refcount record too long".into()))?;
                self.bt_insert(agno, Tree::Refc, &mk(stop, rest, c))?;
            }
            at = stop;
        }
        // Merge neighbours with equal counts left behind by the splits.
        self.refcount_merge_around(agno, bno)?;
        self.refcount_merge_around(agno, end)?;
        Ok(free)
    }

    fn refcount_merge_around(&mut self, agno: u32, at: u32) -> Result<()> {
        let key = |b: u32| {
            let mut r = vec![0u8; 12];
            put32(&mut r, 0, b);
            r
        };
        let Some(r) = self.bt_ge(agno, Tree::Refc, &key(at))? else {
            return Ok(());
        };
        if be32(&r, 0) != at {
            return Ok(());
        }
        let Some(l) = self.bt_prev(agno, Tree::Refc, &r)? else {
            return Ok(());
        };
        if be32(&l, 0) + be32(&l, 4) == at
            && be32(&l, 8) == be32(&r, 8)
            && be32(&l, 0) & 0x8000_0000 == 0
        {
            self.bt_delete(agno, Tree::Refc, &key(at))?;
            let mut m = l.clone();
            put32(&mut m, 4, be32(&l, 4) + be32(&r, 4));
            self.bt_update(agno, Tree::Refc, &m)?;
        }
        Ok(())
    }

    /// Totals of free blocks and free inodes over every AG.
    pub fn ag_totals(&self) -> Option<(u64, u64)> {
        let mut fb = 0u64;
        let mut fi = 0u64;
        for agno in 0..self.sb.agcount {
            let f = self.read_vec(self.agf_off(agno), 512).ok()?;
            let i = self.read_vec(self.agi_off(agno), 512).ok()?;
            if be32(&f, 0) != magic::AGF || be32(&i, 0) != magic::AGI {
                return None;
            }
            fb += u64::from(be32(&f, AGF_FREEBLKS))
                + u64::from(be32(&f, AGF_FLCOUNT))
                + u64::from(be32(&f, AGF_BTREEBLKS));
            fi += u64::from(be32(&i, AGI_FREECOUNT));
        }
        Some((fb, fi))
    }
}

/// Orders two rmap records by key.
pub fn rmap_cmp(a: &[u8], b: &[u8]) -> Ordering {
    Tree::Rmap.cmp(&Tree::Rmap.key_of(a), &Tree::Rmap.key_of(b))
}
