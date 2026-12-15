//! Orphans: inodes that were deleted while something still had them open,
//! or that were being truncated, when the volume was last used. They sit on
//! the superblock's orphan list (chained through `i_dtime`) or, with the
//! `orphan_file` feature, in the orphan file. The kernel finishes the job at
//! the next mount; this writer does the same before it changes anything, so
//! the blocks of such files are not left allocated for good.

use std::collections::HashSet;

use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::write::single_blocks;
use crate::fs_ext4::extents::{self, ExtentRun, Hit};
use crate::fs_ext4::inode::{FLAG_ENCRYPT, FLAG_EXTENTS, FLAG_INLINE, Inode};
use crate::fs_ext4::super_::{COMPAT_ORPHAN_FILE, RO_ORPHAN_FILE};
use crate::fs_ext4::util::{crc32c_raw, le32, put32};

/// `s_last_orphan` and `s_orphan_file_inum` in the superblock.
const LAST_ORPHAN: usize = 0xE8;
const ORPHAN_FILE_INUM: usize = 0x280;
/// Tail of an orphan file block: magic, then the checksum.
const OB_MAGIC: u32 = 0x0b10_ca04;

impl Ext4Fs {
    /// Releases every orphan, then empties the list (or the file).
    pub(crate) fn clean_orphans(&mut self) -> Result<()> {
        let mut inodes = Vec::new();
        // the list: superblock -> inode -> inode ..., each next in i_dtime
        let mut ino = le32(&self.sb.raw, LAST_ORPHAN);
        let mut seen = HashSet::new();
        while ino != 0 {
            if !seen.insert(ino) || u64::from(ino) > self.sb.inodes_count {
                return Err(FsError::Corrupt(
                    "the orphan list is damaged; run e2fsck".into(),
                ));
            }
            inodes.push(ino);
            ino = self.read_inode(ino)?.dtime;
        }
        let file = (self.sb.features.compat & COMPAT_ORPHAN_FILE != 0)
            .then(|| self.orphan_file_blocks())
            .transpose()?
            .flatten();
        let mut slots = Vec::new();
        if let Some((blocks, _)) = &file {
            for (bi, (_, data)) in blocks.iter().enumerate() {
                let n = (data.len() - 8) / 4;
                for k in 0..n {
                    let v = le32(data, k * 4);
                    if v != 0 {
                        slots.push((bi, k));
                        inodes.push(v);
                    }
                }
            }
        }
        let present = self.sb.features.ro_compat & RO_ORPHAN_FILE != 0;
        if inodes.is_empty() && !present {
            return Ok(());
        }
        self.atomic(|fs| {
            for &n in &inodes {
                fs.release_orphan(n)?;
            }
            put32(&mut fs.sb.raw, LAST_ORPHAN, 0);
            if let Some((blocks, seed)) = &file {
                let mut blocks = blocks.clone();
                for &(bi, k) in &slots {
                    put32(&mut blocks[bi].1, k * 4, 0);
                }
                for (phys, data) in &mut blocks {
                    let n = data.len() - 8;
                    put32(data, n, OB_MAGIC);
                    if fs.meta_csum() {
                        // seed, the block's physical number (64 bits), the entries
                        let c = crc32c_raw(crc32c_raw(*seed, &phys.to_le_bytes()), &data[..n]);
                        put32(data, n + 4, c);
                    }
                    let (p, d) = (*phys, data.clone());
                    fs.write_phys(p, &d)?;
                }
            }
            if present {
                let ro = fs.sb.features.ro_compat & !RO_ORPHAN_FILE;
                put32(&mut fs.sb.raw, 0x64, ro);
                fs.sb.features.ro_compat = ro;
            }
            fs.write_super()
        })
    }

    /// One orphan: an unlinked inode is deleted (blocks, extended attribute
    /// block, the inode itself, its quota charge).
    fn release_orphan(&mut self, ino: u32) -> Result<()> {
        let mut t = self.read_inode(ino)?;
        if t.mode == 0 {
            return Ok(());
        }
        if t.links != 0 {
            return self.finish_truncate(t);
        }
        let runs = self.blocks_to_free(&t)?;
        if self.has_quota()
            && let Some((ids, bytes)) = self.charges_of(&t, true)
        {
            let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
            for (kind, id) in ids.iter().enumerate() {
                if let Some(id) = id {
                    let c = usage.entry((kind, *id)).or_default();
                    c.0 -= bytes;
                    c.1 -= 1;
                }
            }
        }
        if !runs.is_empty() {
            self.commit_free(&runs)?;
        }
        self.uncharge_value_refs(&t)?;
        self.release_body_refs(&t)?;
        self.release_attr_block(&t)?;
        self.blank_inode(&mut t)?;
        self.commit_inode_free(ino)
    }

    /// A linked inode on the orphan list is a truncate that was cut short:
    /// i_size already has the new value, the blocks past it may still be
    /// mapped. Finishes it as the kernel does at mount: frees every block
    /// from the first one wholly past i_size, zeroes the tail of the last
    /// partial block, and takes the inode off the list (i_dtime back to 0).
    fn finish_truncate(&mut self, mut t: Inode) -> Result<()> {
        let ino = t.number;
        let refuse = |why: &str| {
            FsError::WriteRefused(format!(
                "inode {ino} is on the orphan list while still linked (an interrupted truncate) \
                 and {why}; run e2fsck before writing"
            ))
        };
        if !t.is_reg() || t.flags & FLAG_INLINE != 0 {
            return Err(refuse("is not a plain file"));
        }
        let bs = self.block_size;
        if t.flags & FLAG_ENCRYPT != 0 && t.size % bs != 0 {
            return Err(refuse("is encrypted and ends inside a block"));
        }
        if t.flags & FLAG_EXTENTS == 0 {
            return self.finish_truncate_mapped(t);
        }
        let limit = t.size.div_ceil(bs);
        let runs = extents::collect(&t.iblock, bs, &mut |p, b| self.read_phys_block(p, b))?;
        let nodes = extents::index_blocks(&t.iblock, bs, &mut |p, b| self.read_phys_block(p, b))?;
        let (mut keep, mut freed): (Vec<ExtentRun>, Vec<ExtentRun>) = (Vec::new(), Vec::new());
        for r in runs {
            let end = r.eb + u64::from(r.len);
            if end <= limit {
                keep.push(r);
            } else if r.eb >= limit {
                freed.push(r);
            } else {
                let k = (limit - r.eb) as u32;
                keep.push(ExtentRun { len: k, ..r });
                freed.push(ExtentRun {
                    eb: limit,
                    phys: r.phys + u64::from(k),
                    len: r.len - k,
                    uninit: r.uninit,
                });
            }
        }
        let csum = self
            .meta_csum()
            .then(|| (self.checksum_seed(), ino, le32(&t.raw, 0x64)));
        let need = extents::nodes_needed(keep.len(), bs, csum.is_some());
        let spare = nodes.len().saturating_sub(need);
        if freed.is_empty() && spare == 0 && t.size % bs == 0 {
            t.patch_dtime(0);
            return self.write_inode_full(&mut t);
        }
        // the tail of the last kept block, past i_size, must read as zeros
        if t.size % bs != 0
            && let Some(r) = keep
                .iter()
                .find(|r| r.eb <= limit - 1 && limit - 1 < r.eb + u64::from(r.len))
            && !r.uninit
        {
            let phys = r.phys + (limit - 1 - r.eb);
            let mut b = vec![0u8; bs as usize];
            self.read_phys_block(phys, &mut b)?;
            b[(t.size % bs) as usize..].fill(0);
            self.write_phys(phys, &b)?;
        }
        let (iblock, built) = extents::build(&keep, &nodes[..nodes.len() - spare], bs, csum)?;
        for (at, content) in &built {
            self.write_phys(*at, content)?;
        }
        for &p in &nodes[nodes.len() - spare..] {
            freed.push(ExtentRun {
                eb: 0,
                phys: p,
                len: 1,
                uninit: false,
            });
        }
        // With bigalloc a cluster that still holds a kept block stays taken.
        let mut kept = keep.clone();
        kept.extend(single_blocks(&nodes[..nodes.len() - spare]));
        let (freed, clusters) = self.release_plan(&freed, &kept);
        t.patch_iblock(&iblock);
        let blocks = t.blocks_512.saturating_sub(clusters * self.unit_sectors());
        t.patch_blocks_512(blocks);
        t.patch_dtime(0);
        // the quota charge follows the change in i_blocks (write_inode_full)
        self.write_inode_full(&mut t)?;
        if !freed.is_empty() {
            self.commit_free(&freed)?;
        }
        Ok(())
    }

    /// The same for a file mapped by blocks (direct, indirect, double and
    /// triple indirect): data blocks from the first one past i_size go, and
    /// every pointer block that ends up empty goes with them.
    fn finish_truncate_mapped(&mut self, mut t: Inode) -> Result<()> {
        let bs = self.block_size;
        let limit = t.size.div_ceil(bs);
        let ppb = bs / 4;
        let mut freed: Vec<u64> = Vec::new();
        let mut iblock = t.iblock.clone();
        for i in 0..12usize {
            let p = u64::from(le32(&iblock, i * 4));
            if p != 0 && i as u64 >= limit {
                freed.push(p);
                iblock[i * 4..i * 4 + 4].fill(0);
            }
        }
        let mut base = 12u64;
        for level in 1..=3u32 {
            let slot = (11 + level as usize) * 4;
            let p = u64::from(le32(&iblock, slot));
            if p != 0 && self.prune_map(p, level, base, limit, ppb, &mut freed)? {
                freed.push(p);
                iblock[slot..slot + 4].fill(0);
            }
            base += ppb.pow(level);
        }
        if t.size % bs != 0 && limit > 0 {
            if let Hit::Data(phys) = self.resolve_logical(&t, limit - 1)? {
                let mut b = vec![0u8; bs as usize];
                self.read_phys_block(phys, &mut b)?;
                b[(t.size % bs) as usize..].fill(0);
                self.write_phys(phys, &b)?;
            }
        }
        t.patch_iblock(&iblock);
        // With bigalloc a cluster that still holds a kept block stays taken.
        let left = self.block_map_of(&t)?;
        let kept: Vec<u64> = left.data.iter().chain(&left.pointers).copied().collect();
        let (freed, clusters) = self.release_plan(&single_blocks(&freed), &single_blocks(&kept));
        let blocks = t.blocks_512.saturating_sub(clusters * self.unit_sectors());
        t.patch_blocks_512(blocks);
        t.patch_dtime(0);
        self.write_inode_full(&mut t)?;
        if !freed.is_empty() {
            self.commit_free(&freed)?;
        }
        Ok(())
    }

    /// Frees what lies at or past `limit` below the pointer block `blk`
    /// (which covers logical blocks from `base`); true when it is left empty.
    fn prune_map(
        &mut self,
        blk: u64,
        level: u32,
        base: u64,
        limit: u64,
        ppb: u64,
        freed: &mut Vec<u64>,
    ) -> Result<bool> {
        if freed.len() as u64 > self.sb.blocks_count {
            return Err(FsError::Corrupt("block map loops".into()));
        }
        let mut b = vec![0u8; self.block_size as usize];
        self.read_phys_block(blk, &mut b)?;
        let span = ppb.pow(level - 1);
        let mut changed = false;
        for i in 0..ppb as usize {
            let p = u64::from(le32(&b, i * 4));
            if p == 0 {
                continue;
            }
            let first = base + i as u64 * span;
            // A leaf-level pointer goes when its span is past the end; a
            // pointer block goes when everything below it did (the walk
            // below frees what is past the end, and keeps the rest).
            let gone = if level == 1 {
                first >= limit
            } else {
                self.prune_map(p, level - 1, first, limit, ppb, freed)?
            };
            if gone {
                freed.push(p);
                b[i * 4..i * 4 + 4].fill(0);
                changed = true;
            }
        }
        if changed {
            self.write_phys(blk, &b)?;
        }
        Ok(b.iter().all(|&x| x == 0))
    }

    /// The blocks of the orphan file (physical number, content) and the
    /// checksum seed of its inode.
    fn orphan_file_blocks(&self) -> Result<Option<(Vec<(u64, Vec<u8>)>, u32)>> {
        let inum = le32(&self.sb.raw, ORPHAN_FILE_INUM);
        if inum == 0 {
            return Ok(None);
        }
        let inode = self.read_inode(inum)?;
        let bs = self.block_size;
        let count = inode.size / bs;
        let mut blocks = Vec::new();
        for l in 0..count {
            match self.resolve_logical(&inode, l)? {
                Hit::Data(p) => {
                    let mut b = vec![0u8; bs as usize];
                    self.read_phys_block(p, &mut b)?;
                    blocks.push((p, b));
                }
                _ => {
                    return Err(FsError::Corrupt("the orphan file has a hole".into()));
                }
            }
        }
        let gen_n = le32(&inode.raw, 0x64);
        let seed = crc32c_raw(crc32c_raw(self.checksum_seed(), &inum.to_le_bytes()), &gen_n.to_le_bytes());
        Ok(Some((blocks, seed)))
    }
}
