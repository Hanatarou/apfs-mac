//! The realtime device: its free-space bitmap and summary (two files of the
//! data device), and the allocation of file data on it.
//!
//! The bitmap holds one bit per realtime extent (1 = free), 32 bits to a
//! little-endian word. The summary counts the free runs by size: entry
//! `[log2(length)][bitmap block of the first extent]` (32 bits each). It is
//! rebuilt from the bitmap after every change, so the two cannot disagree.

use super::Vol;
use super::inode::{Extent, Inode};
use super::log::Blft;
use super::util::*;
use crate::fs_core::{FsError, Result};

/// Offsets in the superblock.
const SB_REXTENTS: usize = 24;
const SB_RBMINO: usize = 64;
const SB_RSUMINO: usize = 72;
const SB_REXTSIZE: usize = 80;
const SB_RBMBLOCKS: usize = 92;
pub const SB_FREXTENTS: usize = 152;
#[derive(Debug, Clone, Copy)]
pub struct RtGeo {
    /// Blocks per realtime extent.
    pub rextsize: u64,
    pub rextents: u64,
    pub bmino: u64,
    pub sumino: u64,
    pub bmblocks: u64,
    pub levels: u64,
    /// Realtime groups (metadir): the bitmap and summary of each group are
    /// files of /rtgroups, with a 48-byte block header and big-endian words.
    pub groups: bool,
}

/// One realtime group: where its bitmap and summary are and how big it is.
#[derive(Debug, Clone, Copy)]
struct Group {
    no: u64,
    /// Realtime extents in the group (the last one may be short).
    extents: u64,
    bmino: u64,
    sumino: u64,
    bmblocks: u64,
    levels: u64,
}

/// Header of a bitmap/summary block of a realtime group.
const HDR: usize = 48;

/// Swaps every 32-bit word (the groups' words are big-endian; in memory the
/// bitmap is kept as little-endian words, bit i = byte i/8, bit i%8).
fn swap_words(b: &mut [u8]) {
    for w in b.chunks_exact_mut(4) {
        w.reverse();
    }
}

fn blocks_of(map: &[Extent], off: u64, blocks: u64, bs: usize, vol: &Vol) -> Result<Vec<u8>> {
    let mut out = vec![0u8; blocks as usize * bs];
    vol.read_mapped(map, off * bs as u64, &mut out)?;
    Ok(out)
}

/// Offset of sb_rgblklog in the superblock.
const SB_RGBLKLOG: usize = 280;

impl Vol {
    /// Log2 of the blocks of a realtime group (sb_rgblklog).
    fn rgblklog(&self) -> u32 {
        u32::from(self.sb.raw[SB_RGBLKLOG])
    }

    pub fn rt_geo(&self) -> Option<RtGeo> {
        if self.sb.has_metadir() {
            return self.rtg_geo();
        }
        let raw = &self.sb.raw;
        let rextents = be64(raw, SB_REXTENTS);
        if rextents == 0 || self.sb.rblocks == 0 {
            return None;
        }
        let rextsize = u64::from(be32(raw, SB_REXTSIZE));
        if rextsize == 0 {
            return None;
        }
        Some(RtGeo {
            rextsize,
            rextents,
            bmino: be64(raw, SB_RBMINO),
            sumino: be64(raw, SB_RSUMINO),
            bmblocks: u64::from(be32(raw, SB_RBMBLOCKS)),
            levels: 64 - u64::from(rextents.leading_zeros()),
            groups: false,
        })
    }

    /// The realtime section of a volume with groups (`metadir`).
    fn rtg_geo(&self) -> Option<RtGeo> {
        if !self.sb.has_metadir() || self.sb.rblocks == 0 {
            return None;
        }
        let raw = &self.sb.raw;
        let rextsize = u64::from(be32(raw, SB_REXTSIZE));
        (rextsize != 0).then(|| RtGeo {
            rextsize,
            rextents: be64(raw, SB_REXTENTS),
            bmino: 0,
            sumino: 0,
            bmblocks: 0,
            levels: 0,
            groups: true,
        })
    }

    /// The groups of a volume with realtime groups, from /rtgroups of the
    /// metadata directory. `Err` when the directory is not as expected.
    fn rt_groups(&self) -> Result<Vec<Group>> {
        let raw = &self.sb.raw;
        let count = u64::from(be32(raw, 272));
        let per = u64::from(be32(raw, 276));
        let total = be64(raw, SB_REXTENTS);
        let bs = self.sb.bs() as u64;
        let root = self.read_inode(self.sb.metadirino)?;
        let dir = self
            .dir_lookup(&root, b"rtgroups")?
            .ok_or_else(|| FsError::Corrupt("the metadata directory has no rtgroups".into()))?;
        let dir = self.read_inode(dir.ino)?;
        let mut out = Vec::new();
        for no in 0..count {
            let bm = self
                .dir_lookup(&dir, format!("{no}.bitmap").as_bytes())?
                .ok_or_else(|| FsError::Corrupt(format!("realtime group {no} has no bitmap")))?;
            let sm = self
                .dir_lookup(&dir, format!("{no}.summary").as_bytes())?
                .ok_or_else(|| FsError::Corrupt(format!("realtime group {no} has no summary")))?;
            let extents = per.min(total.saturating_sub(no * per));
            let payload = bs * 8 - (HDR as u64) * 8;
            // The kernel sizes every group by the full group size
            // (sb_rgextents), also the last, shorter one: the bitmap blocks
            // are the stride of the summary (xfs_rtsumoffs uses sb_rbmblocks)
            // and the levels are those of a whole group.
            let bmblocks = per.div_ceil(payload).max(1);
            let levels = 64 - per.max(1).leading_zeros() as u64;
            out.push(Group { no, extents, bmino: bm.ino, sumino: sm.ino, bmblocks, levels });
        }
        Ok(out)
    }

    /// Why realtime groups with these metadata files are not written (the
    /// reverse-mapping and reference-count trees of the groups are not kept).
    pub fn rtg_blocker(&self) -> Option<String> {
        if !self.sb.has_metadir() {
            return None;
        }
        let r = (|| -> Result<Option<String>> {
            let root = self.read_inode(self.sb.metadirino)?;
            for e in self.dir_entries(&root)? {
                if e.name != b"rtgroups" {
                    return Ok(Some(format!(
                        "the metadata directory holds {} (only realtime groups are kept)",
                        String::from_utf8_lossy(&e.name)
                    )));
                }
            }
            if let Some(d) = self.dir_lookup(&root, b"rtgroups")? {
                let dir = self.read_inode(d.ino)?;
                for e in self.dir_entries(&dir)? {
                    let n = String::from_utf8_lossy(&e.name).into_owned();
                    if !(n.ends_with(".bitmap") || n.ends_with(".summary") || n.ends_with(".rmap") || n.ends_with(".refcount")) {
                        return Ok(Some(format!("realtime groups with {n} are only read")));
                    }
                    if n.ends_with(".rmap") || n.ends_with(".refcount") {
                        let t = self.read_inode(e.ino)?;
                        if t.format() != 5 || be16(t.dfork(), 0) > 8 {
                            return Ok(Some(format!("the tree {n} is not a metadata btree this version keeps")));
                        }
                    }
                }
            }
            Ok(None)
        })();
        r.unwrap_or_else(|e| Some(format!("the realtime groups cannot be read: {e}")))
    }

    /// The bitmap and the summary as the open transaction sees them, with
    /// the inode of each (for the block map).
    fn rt_read(&self, g: &RtGeo) -> Result<(Vec<u8>, Vec<u8>, Vec<Extent>, Vec<Extent>)> {
        let bs = self.sb.bs();
        let bi: Inode = self.read_inode(g.bmino)?;
        let si: Inode = self.read_inode(g.sumino)?;
        let bmap = self.fork_map(&bi, false)?;
        let smap = self.fork_map(&si, false)?;
        let bits = blocks_of(&bmap, 0, g.bmblocks, bs, self)?;
        let sum_bytes = g.levels * g.bmblocks * 4;
        let sblocks = sum_bytes.div_ceil(bs as u64);
        let sum = blocks_of(&smap, 0, sblocks, bs, self)?;
        Ok((bits, sum, bmap, smap))
    }

    /// The summary a bitmap implies.
    pub fn rt_summary_of(g: &RtGeo, bits: &[u8], bs: usize) -> Vec<u32> {
        let mut sum = vec![0u32; (g.levels * g.bmblocks) as usize];
        let per_block = (bs * 8) as u64;
        let bit = |i: u64| bits[(i / 8) as usize] >> (i % 8) & 1 == 1;
        let mut i = 0u64;
        while i < g.rextents {
            if !bit(i) {
                // skip used bytes quickly
                if i % 8 == 0 && i + 8 <= g.rextents && bits[(i / 8) as usize] == 0 {
                    i += 8;
                } else {
                    i += 1;
                }
                continue;
            }
            let start = i;
            while i < g.rextents {
                if i % 8 == 0 && i + 8 <= g.rextents && bits[(i / 8) as usize] == 0xFF {
                    i += 8;
                } else if bit(i) {
                    i += 1;
                } else {
                    break;
                }
            }
            let len = i - start;
            let log = 63 - len.leading_zeros() as u64;
            let at = (log * g.bmblocks + start / per_block) as usize;
            sum[at] += 1;
        }
        sum
    }

    /// Checks the bitmap against the summary and the superblock counter.
    pub fn rt_problems(&self) -> Result<Vec<String>> {
        let Some(g) = self.rt_geo() else {
            return Ok(Vec::new());
        };
        if g.groups {
            return self.rtg_problems(&g);
        }
        let bs = self.sb.bs();
        let (bits, sum, ..) = self.rt_read(&g)?;
        let mut out = Vec::new();
        let want = Self::rt_summary_of(&g, &bits, bs);
        for (k, w) in want.iter().enumerate() {
            if be_or_le32(&sum, k * 4) != *w {
                out.push(format!("summary entry {k}: {} != {w}", be_or_le32(&sum, k * 4)));
            }
        }
        let free: u64 = (0..g.rextents)
            .filter(|&i| bits[(i / 8) as usize] >> (i % 8) & 1 == 1)
            .count() as u64;
        let counter = be64(&self.read_vec(0, usize::from(self.sb.sectsize))?, SB_FREXTENTS);
        if counter != free {
            out.push(format!("frextents {counter} != free extents {free}"));
        }
        Ok(out)
    }

    /// Writes back the bitmap and the summary where they changed.
    fn rt_store(
        &mut self,
        g: &RtGeo,
        bits: &[u8],
        old_bits: &[u8],
        old_sum: &[u8],
        bmap: &[Extent],
        smap: &[Extent],
    ) -> Result<()> {
        let bs = self.sb.bs();
        let new_sum = Self::rt_summary_of(g, bits, bs);
        let mut sum = old_sum.to_vec();
        for (k, v) in new_sum.iter().enumerate() {
            sum[k * 4..k * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (data, old, map, kind) in [
            (bits, old_bits, bmap, Blft::RtBitmap),
            (&sum[..], old_sum, smap, Blft::RtSummary),
        ] {
            for blk in 0..(data.len() / bs) {
                let (a, b) = (blk * bs, blk * bs + bs);
                if data[a..b] == old[a..b] {
                    continue;
                }
                let e = map
                    .iter()
                    .find(|e| e.off <= blk as u64 && (blk as u64) < e.off + e.len)
                    .ok_or_else(|| FsError::Corrupt("realtime bitmap has a hole".into()))?;
                let off = self.sb.fsb_to_byte(e.block + (blk as u64 - e.off));
                let buf = self.tget(off, bs, kind)?;
                buf.copy_from_slice(&data[a..b]);
            }
        }
        Ok(())
    }

    /// Takes `blocks` blocks of realtime space (rounded up to whole
    /// extents): returns runs of (first block, blocks).
    pub fn rt_alloc(&mut self, blocks: u64) -> Result<Vec<(u64, u64)>> {
        let g = self
            .rt_geo()
            .ok_or_else(|| FsError::WriteRefused("the volume has no realtime space".into()))?;
        if g.groups {
            return self.rtg_alloc(&g, blocks);
        }
        let (mut bits, sum, bmap, smap) = self.rt_read(&g)?;
        let old_bits = bits.clone();
        let mut need = blocks.div_ceil(g.rextsize);
        let max_run = (super::inode::MAX_EXTLEN / g.rextsize).max(1);
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut i = 0u64;
        let bit = |b: &[u8], i: u64| b[(i / 8) as usize] >> (i % 8) & 1 == 1;
        while need > 0 && i < g.rextents {
            if !bit(&bits, i) {
                i += 1;
                continue;
            }
            let start = i;
            while i < g.rextents && bit(&bits, i) && (i - start) < need.min(max_run) {
                i += 1;
            }
            let n = i - start;
            runs.push((start * g.rextsize, n * g.rextsize));
            need -= n;
        }
        if need > 0 {
            return Err(FsError::WriteRefused("no space left on the realtime device".into()));
        }
        let mut total = 0;
        for &(b, n) in &runs {
            for e in b / g.rextsize..(b + n) / g.rextsize {
                bits[(e / 8) as usize] &= !(1 << (e % 8));
            }
            total += n / g.rextsize;
        }
        self.rt_store(&g, &bits, &old_bits, &sum, &bmap, &smap)?;
        self.sb_add(SB_FREXTENTS, -(total as i64))?;
        Ok(runs)
    }

    /// Gives back the realtime space of `extents`.
    pub fn rt_free(&mut self, extents: &[Extent]) -> Result<()> {
        let g = self
            .rt_geo()
            .ok_or_else(|| FsError::WriteRefused("the volume has no realtime space".into()))?;
        if g.groups {
            return self.rtg_free(&g, extents);
        }
        let (mut bits, sum, bmap, smap) = self.rt_read(&g)?;
        let old_bits = bits.clone();
        // Whole realtime extents; two mappings may share one (a written
        // part and the unwritten rest of it).
        let mut ranges: Vec<(u64, u64)> = extents
            .iter()
            .filter(|e| e.len > 0)
            .map(|e| (e.block / g.rextsize, (e.block + e.len).div_ceil(g.rextsize)))
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (a, b) in ranges {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        let mut total = 0u64;
        for (from, to) in merged {
            for x in from..to {
                if x >= g.rextents {
                    return Err(FsError::Corrupt("realtime extent out of range".into()));
                }
                let (byte, m) = ((x / 8) as usize, 1u8 << (x % 8));
                if bits[byte] & m != 0 {
                    return Err(FsError::Corrupt("realtime extent freed twice".into()));
                }
                bits[byte] |= m;
                total += 1;
            }
        }
        self.rt_store(&g, &bits, &old_bits, &sum, &bmap, &smap)?;
        self.sb_add(SB_FREXTENTS, total as i64)
    }

    /// Writes to the realtime device.
    pub fn write_rt(&self, off: u64, data: &[u8]) -> Result<()> {
        let Some((dev, at)) = &self.rtdev else {
            return Err(FsError::WriteRefused("no realtime device was given".into()));
        };
        let off = self.sb.rt_group_address(off);
        crate::disk::write_all_at(&**dev, at + off, data)?;
        Ok(())
    }
}


/// What the bitmap and the summary of one group hold, and where.
struct GroupData {
    bits: Vec<u8>,
    sum: Vec<u8>,
    bmap: Vec<Extent>,
    smap: Vec<Extent>,
}

impl Vol {
    /// Payloads of `blocks` blocks of a group file, headers dropped and the
    /// words made little-endian.
    fn rtg_payload(&self, map: &[Extent], blocks: u64) -> Result<Vec<u8>> {
        let bs = self.sb.bs();
        let raw = blocks_of(map, 0, blocks, bs, self)?;
        let mut out = Vec::with_capacity(blocks as usize * (bs - HDR));
        for b in raw.chunks(bs) {
            out.extend_from_slice(&b[HDR..]);
        }
        swap_words(&mut out);
        Ok(out)
    }

    fn rtg_read(&self, g: &Group) -> Result<GroupData> {
        let bi = self.read_inode(g.bmino)?;
        let si = self.read_inode(g.sumino)?;
        let bmap = self.fork_map(&bi, false)?;
        let smap = self.fork_map(&si, false)?;
        let stride = (self.sb.bs() - HDR) as u64;
        let bits = self.rtg_payload(&bmap, g.bmblocks)?;
        let sum_blocks = (g.levels * g.bmblocks * 4).div_ceil(stride);
        let sum = self.rtg_payload(&smap, sum_blocks)?;
        Ok(GroupData { bits, sum, bmap, smap })
    }

    fn rtg_geo_of(g: &Group) -> RtGeo {
        RtGeo {
            rextsize: 1,
            rextents: g.extents,
            bmino: g.bmino,
            sumino: g.sumino,
            bmblocks: g.bmblocks,
            levels: g.levels,
            groups: true,
        }
    }

    /// Writes back, block by block, what changed in a group's bitmap and
    /// summary (the summary is rebuilt from the bitmap).
    fn rtg_store(&mut self, g: &Group, old: &GroupData, bits: &[u8]) -> Result<()> {
        let bs = self.sb.bs();
        let stride = bs - HDR;
        let geo = Self::rtg_geo_of(g);
        let new_sum = Self::rt_summary_of(&geo, bits, stride);
        let mut sum = old.sum.clone();
        for (k, v) in new_sum.iter().enumerate() {
            sum[k * 4..k * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (data, olddata, map, kind) in [
            (bits, &old.bits[..], &old.bmap, Blft::RtBitmap),
            (&sum[..], &old.sum[..], &old.smap, Blft::RtSummary),
        ] {
            for blk in 0..(data.len() / stride) {
                let (a, b) = (blk * stride, blk * stride + stride);
                if data[a..b] == olddata[a..b] {
                    continue;
                }
                let e = map
                    .iter()
                    .find(|e| e.off <= blk as u64 && (blk as u64) < e.off + e.len)
                    .ok_or_else(|| FsError::Corrupt("realtime bitmap has a hole".into()))?;
                let off = self.sb.fsb_to_byte(e.block + (blk as u64 - e.off));
                let mut payload = data[a..b].to_vec();
                swap_words(&mut payload);
                let buf = self.tget(off, bs, kind)?;
                buf[HDR..].copy_from_slice(&payload);
            }
        }
        Ok(())
    }

    fn rtg_problems(&self, _g: &RtGeo) -> Result<Vec<String>> {
        let stride = self.sb.bs() - HDR;
        let mut out = Vec::new();
        let mut free_total = 0u64;
        for grp in self.rt_groups()? {
            let d = self.rtg_read(&grp)?;
            let want = Self::rt_summary_of(&Self::rtg_geo_of(&grp), &d.bits, stride);
            for (k, w) in want.iter().enumerate() {
                if be_or_le32(&d.sum, k * 4) != *w {
                    out.push(format!(
                        "group {} summary entry {k}: {} != {w}",
                        grp.no,
                        be_or_le32(&d.sum, k * 4)
                    ));
                }
            }
            free_total += (0..grp.extents)
                .filter(|&i| d.bits[(i / 8) as usize] >> (i % 8) & 1 == 1)
                .count() as u64;
        }
        let counter = be64(&self.read_vec(0, usize::from(self.sb.sectsize))?, SB_FREXTENTS);
        if counter != free_total {
            out.push(format!("frextents {counter} != free extents {free_total}"));
        }
        Ok(out)
    }

    fn rtg_alloc(&mut self, g: &RtGeo, blocks: u64) -> Result<Vec<(u64, u64)>> {
        let log = self.rgblklog();
        let mut need = blocks.div_ceil(g.rextsize);
        let max_run = (super::inode::MAX_EXTLEN / g.rextsize).max(1);
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut total = 0u64;
        for grp in self.rt_groups()? {
            if need == 0 {
                break;
            }
            let d = self.rtg_read(&grp)?;
            let mut bits = d.bits.clone();
            let bit = |b: &[u8], i: u64| b[(i / 8) as usize] >> (i % 8) & 1 == 1;
            let mut i = 0u64;
            let mut taken = false;
            while need > 0 && i < grp.extents {
                if !bit(&bits, i) {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < grp.extents && bit(&bits, i) && (i - start) < need.min(max_run) {
                    i += 1;
                }
                let n = i - start;
                for e in start..start + n {
                    bits[(e / 8) as usize] &= !(1 << (e % 8));
                }
                runs.push(((grp.no << log) + start * g.rextsize, n * g.rextsize));
                need -= n;
                total += n;
                taken = true;
            }
            if taken {
                self.rtg_store(&grp, &d, &bits)?;
            }
        }
        if need > 0 {
            return Err(FsError::WriteRefused("no space left on the realtime device".into()));
        }
        self.sb_add(SB_FREXTENTS, -(total as i64))?;
        Ok(runs)
    }

    fn rtg_free(&mut self, g: &RtGeo, extents: &[Extent]) -> Result<()> {
        let log = self.rgblklog();
        let mask = (1u64 << log) - 1;
        // (group, first extent, end extent), merged
        let mut ranges: Vec<(u64, u64, u64)> = extents
            .iter()
            .filter(|e| e.len > 0)
            .map(|e| {
                let (grp, at) = (e.block >> log, e.block & mask);
                (grp, at / g.rextsize, (at + e.len).div_ceil(g.rextsize))
            })
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64, u64)> = Vec::new();
        for (grp, a, b) in ranges {
            match merged.last_mut() {
                Some(last) if last.0 == grp && a <= last.2 => last.2 = last.2.max(b),
                _ => merged.push((grp, a, b)),
            }
        }
        let groups = self.rt_groups()?;
        let mut total = 0u64;
        let mut at = 0;
        while at < merged.len() {
            let no = merged[at].0;
            let grp = *groups
                .iter()
                .find(|x| x.no == no)
                .ok_or_else(|| FsError::Corrupt("realtime extent in a group that does not exist".into()))?;
            let d = self.rtg_read(&grp)?;
            let mut bits = d.bits.clone();
            while at < merged.len() && merged[at].0 == no {
                for x in merged[at].1..merged[at].2 {
                    if x >= grp.extents {
                        return Err(FsError::Corrupt("realtime extent out of range".into()));
                    }
                    let (byte, m) = ((x / 8) as usize, 1u8 << (x % 8));
                    if bits[byte] & m != 0 {
                        return Err(FsError::Corrupt("realtime extent freed twice".into()));
                    }
                    bits[byte] |= m;
                    total += 1;
                }
                at += 1;
            }
            self.rtg_store(&grp, &d, &bits)?;
        }
        self.sb_add(SB_FREXTENTS, total as i64)
    }
}

/// Realtime groups keep a reverse-mapping tree (`N.rmap`) and, with
/// reflink, a reference-count tree (`N.refcount`): inode-rooted trees whose
/// root is the data fork. A tree that outgrows the root gets levels of
/// blocks (rebuilt whole on each change).
#[derive(Clone, Copy)]
enum RtKind {
    Rmap,
    Refc,
}

impl RtKind {
    fn tree(self) -> super::btree::Tree {
        match self {
            RtKind::Rmap => super::btree::Tree::Rmap,
            RtKind::Refc => super::btree::Tree::Refc,
        }
    }
    fn rec(self) -> usize {
        self.tree().rec_len()
    }
    fn key(self) -> usize {
        self.tree().key_len()
    }
    /// Bytes of one key slot in a node (rmap: low and high key).
    fn slot(self) -> usize {
        if self.tree().overlapping() { self.key() * 2 } else { self.key() }
    }
    fn magic(self) -> u32 {
        match self {
            RtKind::Rmap => super::alloc::magic::RTRMAP3,
            RtKind::Refc => super::alloc::magic::RTREFC3,
        }
    }
}

impl Vol {
    fn rtg_tree(&self, grp: u64, what: &str) -> Result<Option<Inode>> {
        let root = self.read_inode(self.sb.metadirino)?;
        let Some(d) = self.dir_lookup(&root, b"rtgroups")? else {
            return Ok(None);
        };
        let dir = self.read_inode(d.ino)?;
        match self.dir_lookup(&dir, format!("{grp}.{what}").as_bytes())? {
            Some(e) => Ok(Some(self.read_inode(e.ino)?)),
            None => Ok(None),
        }
    }

    /// Every record of a group tree, in order, and the blocks that hold the
    /// levels below the root (to free them when the tree is rebuilt).
    fn tree_recs(&self, i: &Inode, kind: RtKind) -> Result<(Vec<Vec<u8>>, Vec<u64>)> {
        let f = i.dfork();
        if i.format() != 5 {
            return Err(FsError::Corrupt("a realtime group tree is not a metadata btree".into()));
        }
        let (level, n) = (be16(f, 0), be16(f, 2) as usize);
        let (rl, sl) = (kind.rec(), kind.slot());
        if level == 0 {
            if 4 + n * rl > f.len() {
                return Err(FsError::Corrupt("realtime group tree root too big".into()));
            }
            return Ok(((0..n).map(|k| f[4 + k * rl..4 + (k + 1) * rl].to_vec()).collect(), Vec::new()));
        }
        let root_max = (f.len() - 4) / (2 * kind.key() + 8);
        if n > root_max || level > 8 {
            return Err(FsError::Corrupt("realtime group tree root too big".into()));
        }
        let mut recs = Vec::new();
        let mut blocks = Vec::new();
        for k in 0..n {
            let p = be64(f, 4 + root_max * sl + k * 8);
            self.tree_walk(p, level - 1, i.ino, kind, &mut recs, &mut blocks)?;
        }
        Ok((recs, blocks))
    }

    fn tree_walk(
        &self,
        fsb: u64,
        level: u16,
        owner: u64,
        kind: RtKind,
        recs: &mut Vec<Vec<u8>>,
        blocks: &mut Vec<u64>,
    ) -> Result<()> {
        if !self.sb.fsb_valid(fsb) {
            return Err(FsError::Corrupt("realtime tree pointer outside the volume".into()));
        }
        let bs = self.sb.bs();
        let b = self.read_vec(self.sb.fsb_to_byte(fsb), bs)?;
        if be32(&b, 0) != kind.magic() || be16(&b, 4) != level || !crc_ok(&b, 64) || be64(&b, 56) != owner {
            return Err(FsError::Corrupt(format!("bad realtime tree block {fsb}")));
        }
        blocks.push(fsb);
        let n = be16(&b, 6) as usize;
        let (rl, sl) = (kind.rec(), kind.slot());
        if level == 0 {
            if n > (bs - 72) / rl {
                return Err(FsError::Corrupt("realtime tree block too full".into()));
            }
            for k in 0..n {
                recs.push(b[72 + k * rl..72 + (k + 1) * rl].to_vec());
            }
            return Ok(());
        }
        let maxn = (bs - 72) / (sl + 8);
        if n > maxn {
            return Err(FsError::Corrupt("realtime tree block too full".into()));
        }
        for k in 0..n {
            let p = be64(&b, 72 + maxn * sl + k * 8);
            self.tree_walk(p, level - 1, owner, kind, recs, blocks)?;
        }
        Ok(())
    }

    /// Stores `recs` as the whole tree of `i`: in the inode when they fit
    /// there, otherwise as levels of blocks (the old ones are freed).
    fn tree_put(&mut self, mut i: Inode, kind: RtKind, recs: &[Vec<u8>]) -> Result<()> {
        use super::alloc::Owner;
        let (_, old) = self.tree_recs(&i, kind)?;
        let owner = Owner::bmbt(i.ino, false);
        for &b in &old {
            self.defer_free(b, 1, owner, false);
        }
        let mut nblocks = i.nblocks().saturating_sub(old.len() as u64);
        let (rl, sl) = (kind.rec(), kind.slot());
        let tree = kind.tree();
        let bs = self.sb.bs();
        let fsize = i.dfork_size();
        let root_leaf = (fsize - 4) / rl;
        // The kernel sizes the inode root with two keys per slot (even for
        // the reference-count tree, whose keys are one).
        let root_node = (fsize - 4) / (2 * kind.key() + 8);
        // (low key, high key, fsb) per block of the level built last.
        let mut ups: Vec<(Vec<u8>, Vec<u8>, u64)> = Vec::new();
        let mut level = 0u16;
        if recs.len() > root_leaf {
            let agno = self.sb.ino_agno(i.ino);
            let hi_of = |r: &[u8]| if tree.overlapping() { tree.high_of(r) } else { tree.key_of(r) };
            let mut build = |this: &mut Self,
                             level: u16,
                             groups: Vec<Vec<(Vec<u8>, Vec<u8>, Vec<u8>, u64)>>|
             -> Result<Vec<(Vec<u8>, Vec<u8>, u64)>> {
                let k = groups.len();
                let mut fsbs = Vec::with_capacity(k);
                for _ in 0..k {
                    fsbs.push(this.alloc_run(agno, 1, 1, owner, false)?);
                }
                let maxn = (bs - 72) / (sl + 8);
                let mut out = Vec::with_capacity(k);
                for (n, g) in groups.iter().enumerate() {
                    let off = this.sb.fsb_to_byte(fsbs[n]);
                    let mut b = vec![0u8; bs];
                    put32(&mut b, 0, kind.magic());
                    put16(&mut b, 4, level);
                    put16(&mut b, 6, g.len() as u16);
                    put64(&mut b, 8, if n > 0 { fsbs[n - 1] } else { u64::MAX });
                    put64(&mut b, 16, if n + 1 < k { fsbs[n + 1] } else { u64::MAX });
                    put64(&mut b, 24, off >> 9);
                    b[40..56].copy_from_slice(&this.sb.meta_uuid);
                    put64(&mut b, 56, i.ino);
                    let mut hi = g[0].1.clone();
                    for (r, it) in g.iter().enumerate() {
                        if level == 0 {
                            b[72 + r * rl..72 + (r + 1) * rl].copy_from_slice(&it.2);
                        } else {
                            let at = 72 + r * sl;
                            b[at..at + kind.key()].copy_from_slice(&it.0);
                            if tree.overlapping() {
                                b[at + kind.key()..at + sl].copy_from_slice(&it.1);
                            }
                            put64(&mut b, 72 + maxn * sl + r * 8, it.3);
                        }
                        if tree.cmp(&it.1, &hi) == std::cmp::Ordering::Greater {
                            hi = it.1.clone();
                        }
                    }
                    *this.tnew(off, bs, Blft::Btree)? = b;
                    out.push((g[0].0.clone(), hi, fsbs[n]));
                }
                nblocks += k as u64;
                Ok(out)
            };
            let split = |n: usize, per: usize| {
                let k = n.div_ceil(per);
                let (base, extra) = (n / k, n % k);
                (0..k).map(|g| base + usize::from(g < extra)).collect::<Vec<_>>()
            };
            // Leaves: the records.
            let items: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, u64)> =
                recs.iter().map(|r| (tree.key_of(r), hi_of(r), r.clone(), 0)).collect();
            let mut groups = Vec::new();
            let mut at = 0;
            for c in split(items.len(), (bs - 72) / rl) {
                groups.push(items[at..at + c].to_vec());
                at += c;
            }
            ups = build(self, 0, groups)?;
            // Nodes until the root can hold the last level.
            while ups.len() > root_node {
                level += 1;
                if level > 8 {
                    return Err(FsError::WriteRefused("realtime tree too deep".into()));
                }
                let items: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, u64)> =
                    ups.iter().map(|u| (u.0.clone(), u.1.clone(), Vec::new(), u.2)).collect();
                let mut groups = Vec::new();
                let mut at = 0;
                for c in split(items.len(), (bs - 72) / (sl + 8)) {
                    groups.push(items[at..at + c].to_vec());
                    at += c;
                }
                ups = build(self, level, groups)?;
            }
            level += 1;
        }
        let f = i.dfork_mut();
        f.fill(0);
        put16(f, 0, level);
        if level == 0 {
            put16(f, 2, recs.len() as u16);
            for (k, r) in recs.iter().enumerate() {
                f[4 + k * rl..4 + (k + 1) * rl].copy_from_slice(r);
            }
        } else {
            put16(f, 2, ups.len() as u16);
            for (k, u) in ups.iter().enumerate() {
                let at = 4 + k * sl;
                f[at..at + kind.key()].copy_from_slice(&u.0);
                if tree.overlapping() {
                    f[at + kind.key()..at + sl].copy_from_slice(&u.1);
                }
                put64(f, 4 + root_node * sl + k * 8, u.2);
            }
        }
        i.set_nblocks(nblocks);
        i.touch_changed();
        self.iput(&i)
    }

    /// Records the realtime mappings of file `ino` (reverse mapping).
    pub fn rt_map_add(&mut self, ino: u64, map: &[Extent]) -> Result<()> {
        if !self.sb.has_metadir() {
            return Ok(());
        }
        let log = self.rgblklog();
        let mask = (1u64 << log) - 1;
        let mut groups: Vec<u64> = map.iter().map(|e| e.block >> log).collect();
        groups.sort_unstable();
        groups.dedup();
        for grp in groups {
            let Some(inode) = self.rtg_tree(grp, "rmap")? else {
                continue;
            };
            let mut recs = self.tree_recs(&inode, RtKind::Rmap)?.0;
            for e in map.iter().filter(|e| e.block >> log == grp && e.len > 0) {
                let mut r = vec![0u8; 24];
                put32(&mut r, 0, (e.block & mask) as u32);
                put32(&mut r, 4, e.len as u32);
                put64(&mut r, 8, ino);
                put64(&mut r, 16, e.off | if e.unwritten { 1 << 61 } else { 0 });
                recs.push(r);
            }
            recs.sort_by(|a, b| super::alloc::rmap_cmp(a, b));
            // Same owner, physically and logically adjacent: one record.
            let mut out: Vec<Vec<u8>> = Vec::new();
            for r in recs {
                if let Some(l) = out.last_mut() {
                    let (ls, ll, lo) = (be32(l, 0), be32(l, 4), be64(l, 16));
                    let flags = !((1u64 << 54) - 1);
                    if be64(l, 8) == be64(&r, 8)
                        && ls + ll == be32(&r, 0)
                        && lo & flags == be64(&r, 16) & flags
                        && (lo & !flags) + u64::from(ll) == be64(&r, 16) & !flags
                        && u64::from(ll) + u64::from(be32(&r, 4)) < 1 << 32
                    {
                        put32(l, 4, ll + be32(&r, 4));
                        continue;
                    }
                }
                out.push(r);
            }
            self.tree_put(inode, RtKind::Rmap, &out)?;
        }
        Ok(())
    }

    /// Gives back the realtime extents of file `ino`: the reverse-mapping
    /// records go, shared ranges lose one reference and stay allocated, the
    /// rest returns to the bitmap.
    pub fn rt_release(&mut self, ino: u64, extents: &[Extent]) -> Result<()> {
        if !self.sb.has_metadir() {
            return self.rt_free(extents);
        }
        let log = self.rgblklog();
        let mask = (1u64 << log) - 1;
        let mut groups: Vec<u64> = extents.iter().filter(|e| e.len > 0).map(|e| e.block >> log).collect();
        groups.sort_unstable();
        groups.dedup();
        let mut really: Vec<Extent> = Vec::new();
        for grp in groups {
            let mine: Vec<&Extent> = extents.iter().filter(|e| e.len > 0 && e.block >> log == grp).collect();
            if let Some(inode) = self.rtg_tree(grp, "rmap")? {
                let mut recs = self.tree_recs(&inode, RtKind::Rmap)?.0;
                for e in &mine {
                    let (start, len) = ((e.block & mask) as u32, e.len as u32);
                    let end = start + len;
                    let mut covered = 0u32;
                    let mut next: Vec<Vec<u8>> = Vec::new();
                    for r in recs.drain(..) {
                        let (rs, rl, ro) = (be32(&r, 0), be32(&r, 4), be64(&r, 16));
                        let (a, b) = (rs.max(start), (rs + rl).min(end));
                        if be64(&r, 8) != ino || a >= b {
                            next.push(r);
                            continue;
                        }
                        covered += b - a;
                        if a > rs {
                            let mut l = r.clone();
                            put32(&mut l, 4, a - rs);
                            next.push(l);
                        }
                        if b < rs + rl {
                            let mut h = r.clone();
                            put32(&mut h, 0, b);
                            put32(&mut h, 4, rs + rl - b);
                            put64(&mut h, 16, ro + u64::from(b - rs));
                            next.push(h);
                        }
                    }
                    if covered != len {
                        return Err(FsError::Corrupt(
                            "the reverse mapping of a realtime group does not know this extent".into(),
                        ));
                    }
                    recs = next;
                }
                recs.sort_by(|a, b| super::alloc::rmap_cmp(a, b));
                self.tree_put(inode, RtKind::Rmap, &recs)?;
            }
            let shared = self.rtg_tree(grp, "refcount")?;
            match shared {
                None => really.extend(mine.iter().map(|e| **e)),
                Some(inode) => {
                    let mut recs = self.tree_recs(&inode, RtKind::Refc)?.0;
                    for e in mine {
                        for (s, l) in Self::refc_drop(&mut recs, (e.block & mask) as u32, e.len as u32)? {
                            really.push(Extent {
                                off: 0,
                                block: (grp << log) + u64::from(s),
                                len: u64::from(l),
                                unwritten: false,
                            });
                        }
                    }
                    self.tree_put(inode, RtKind::Refc, &recs)?;
                }
            }
        }
        self.rt_free(&really)
    }

    /// Takes one reference off [start, start+len). Returns the sub-ranges
    /// nobody else shares (they are really freed).
    fn refc_drop(recs: &mut Vec<Vec<u8>>, start: u32, len: u32) -> Result<Vec<(u32, u32)>> {
        let end = start + len;
        let mut free = Vec::new();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut cur = start;
        let mk = |s: u32, l: u32, c: u32| {
            let mut r = vec![0u8; 12];
            put32(&mut r, 0, s);
            put32(&mut r, 4, l);
            put32(&mut r, 8, c);
            r
        };
        for r in recs.iter() {
            let (rs, rl, rc) = (be32(r, 0), be32(r, 4), be32(r, 8));
            if rs & 0x8000_0000 != 0 {
                return Err(FsError::WriteRefused("a realtime group has copy-on-write staging extents".into()));
            }
            let (a, b) = (rs.max(start), (rs + rl).min(end));
            if a >= b {
                out.push(r.clone());
                continue;
            }
            if a > cur {
                free.push((cur, a - cur));
            }
            if a > rs {
                out.push(mk(rs, a - rs, rc));
            }
            if rc > 2 {
                out.push(mk(a, b - a, rc - 1));
            }
            if b < rs + rl {
                out.push(mk(b, rs + rl - b, rc));
            }
            cur = b;
        }
        if cur < end {
            free.push((cur, end - cur));
        }
        out.sort_by_key(|r| be32(r, 0));
        let mut merged: Vec<Vec<u8>> = Vec::new();
        for r in out {
            if let Some(l) = merged.last_mut()
                && be32(l, 0) + be32(l, 4) == be32(&r, 0)
                && be32(l, 8) == be32(&r, 8)
            {
                let n = be32(l, 4) + be32(&r, 4);
                put32(l, 4, n);
                continue;
            }
            merged.push(r);
        }
        *recs = merged;
        Ok(free)
    }
}

fn be_or_le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

impl super::XfsFs {
    /// Levels below the inode root of the reverse-mapping (`"rmap"`) or
    /// reference-count (`"refcount"`) tree of realtime group `grp`.
    pub fn rt_tree_levels(&self, grp: u64, what: &str) -> Result<Option<u16>> {
        Ok(self.vol.rtg_tree(grp, what)?.map(|i| be16(i.dfork(), 0)))
    }

    /// Disagreements between the realtime bitmap, its summary and the
    /// superblock's free count (empty when all is well).
    pub fn rt_problems(&self) -> Result<Vec<String>> {
        self.vol.rt_problems()
    }
}
