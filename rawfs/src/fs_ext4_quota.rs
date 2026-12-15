//! The hidden quota files: the usage of each user, group and project follows
//! what an operation changes. Limits are not touched.

use std::collections::BTreeMap;

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::extents::Hit;
use crate::fs_ext4::inode::{Inode, ROOT_INO};
use crate::fs_ext4::super_::{RO_PROJECT, RO_QUOTA};
use crate::fs_ext4::util::{le16, le32, le64, put32};

/// Where the superblock names the user, group and project quota files.
const INODE_AT: [usize; 3] = [0x240, 0x244, 0x26C];
const BLOCK: u64 = 1024;
const ENTRY: usize = 72;
/// Fields of the file header: blocks in use, free blocks, blocks with room.
const QI_BLOCKS: usize = 20;
const QI_FREE_BLOCK: usize = 24;
const QI_FREE_ENTRY: usize = 28;

/// (kind, id) -> change in (bytes, inodes).
pub(crate) type Usage = BTreeMap<(usize, u32), (i64, i64)>;

impl Ext4Fs {
    pub(crate) fn has_quota(&self) -> bool {
        self.sb.features.ro_compat & RO_QUOTA != 0
    }

    /// What an inode counts for, per kind of quota.
    fn charges(&self, inode: &Inode) -> Option<([Option<u32>; 3], i64)> {
        self.charges_of(inode, false)
    }

    /// What an inode counts for; `orphan` lets an unlinked inode that is
    /// still on the orphan list count (it is released only when it is
    /// finally deleted).
    pub(crate) fn charges_of(
        &self,
        inode: &Inode,
        orphan: bool,
    ) -> Option<([Option<u32>; 3], i64)> {
        let counted = inode.number == ROOT_INO || inode.number >= self.sb.first_ino.max(11);
        // an inode that holds an attribute value is never counted itself: its
        // owner is charged through the inode that points at it
        if !counted || inode.flags & crate::fs_ext4::inode::FLAG_EA_INODE != 0 || inode.mode == 0 || (inode.links == 0 && !orphan) {
            return None;
        }
        let uid = u32::from(le16(&inode.raw, 0x02)) | u32::from(le16(&inode.raw, 0x78)) << 16;
        let gid = u32::from(le16(&inode.raw, 0x18)) | u32::from(le16(&inode.raw, 0x7A)) << 16;
        let project = (self.sb.features.ro_compat & RO_PROJECT != 0 && inode.raw.len() >= 0xA0)
            .then(|| le32(&inode.raw, 0x9C));
        Some((
            [Some(uid), Some(gid), project],
            inode.blocks_512 as i64 * 512,
        ))
    }

    /// How many attribute values of `inode` are kept in inodes of their own
    /// (in the inode itself and in its attribute block).
    pub(crate) fn value_ref_total(&self, inode: &Inode) -> Result<usize> {
        let mut n = self.body_refs(inode)?.len();
        if inode.file_acl != 0 {
            let mut data = vec![0u8; self.block_size as usize];
            self.read_phys_block(inode.file_acl, &mut data)?;
            if le32(&data, 0) == 0xEA02_0000 {
                n += crate::fs_ext4::meta::entry_refs(&data, 32, 0)?.len();
            }
        }
        Ok(n)
    }

    /// Each such value counts one inode for the owner of the inode that holds
    /// it (its blocks already count in that inode's block total).
    pub(crate) fn charge_value_refs(&self, inode: &Inode, delta: i64) {
        if delta == 0 || !self.has_quota() {
            return;
        }
        let Some((ids, _)) = self.charges_of(inode, true) else {
            return;
        };
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        for (kind, id) in ids.iter().enumerate() {
            if let Some(id) = id {
                usage.entry((kind, *id)).or_default().1 += delta;
            }
        }
    }

    /// The values of an inode that goes away stop counting.
    pub(crate) fn uncharge_value_refs(&self, inode: &Inode) -> Result<()> {
        if self.has_quota() {
            let n = self.value_ref_total(inode)?;
            self.charge_value_refs(inode, -(n as i64));
        }
        Ok(())
    }

    /// Adds to `usage` what writing `inode` over the stored one changes.
    pub(crate) fn account(&self, inode: &Inode, usage: &mut Usage) -> Result<()> {
        let before = self.read_inode(inode.number)?;
        for (side, sign) in [(&before, -1i64), (inode, 1)] {
            if let Some((ids, bytes)) = self.charges(side) {
                for (kind, id) in ids.iter().enumerate() {
                    if let Some(id) = id {
                        let change = usage.entry((kind, *id)).or_default();
                        change.0 += sign * bytes;
                        change.1 += sign;
                    }
                }
            }
        }
        Ok(())
    }

    /// Writes the accumulated changes into the quota files.
    pub(crate) fn apply_usage(&mut self, usage: &Usage) -> Result<()> {
        for (&(kind, id), &(bytes, inodes)) in usage {
            if bytes == 0 && inodes == 0 {
                continue;
            }
            let number = le32(&self.sb.raw, INODE_AT[kind]);
            if number == 0 {
                continue;
            }
            self.update_record(number, id, bytes, inodes)?;
        }
        Ok(())
    }

    fn quota_block(&self, file: &Inode, n: u64) -> Result<(u64, Vec<u8>)> {
        // Quota blocks are 1 KiB; a filesystem block holds one or more.
        let per = self.block_size / BLOCK;
        let Hit::Data(phys) = self.resolve_logical(file, n / per)? else {
            return Err(FsError::Corrupt("bad quota file".into()));
        };
        let mut whole = vec![0u8; self.block_size as usize];
        self.read_phys_block(phys, &mut whole)?;
        let at = phys * self.block_size + (n % per) * BLOCK;
        let from = ((n % per) * BLOCK) as usize;
        Ok((at, whole[from..from + BLOCK as usize].to_vec()))
    }

    /// Writes one 1 KiB block of a quota file.
    fn put_quota_block(&mut self, at: u64, block: &[u8]) -> Result<()> {
        self.src
            .write_at(self.base + at, block)
            .map(drop)
            .map_err(FsError::Io)
    }

    fn change_quota_block(
        &mut self,
        number: u32,
        n: u64,
        change: impl FnOnce(&mut [u8]),
    ) -> Result<()> {
        let file = self.read_inode(number)?;
        let (at, mut block) = self.quota_block(&file, n)?;
        change(&mut block);
        self.put_quota_block(at, &block)
    }

    /// Takes an empty block of the quota file: one from its free list, or one
    /// more at the end. The header keeps both counts.
    fn new_quota_block(&mut self, number: u32) -> Result<u64> {
        let mut file = self.read_inode(number)?;
        let (_, header) = self.quota_block(&file, 0)?;
        let total = u64::from(le32(&header, QI_BLOCKS));
        let free = u64::from(le32(&header, QI_FREE_BLOCK));
        let n = if free != 0 {
            let next = le32(&self.quota_block(&file, free)?.1, 0);
            self.change_quota_block(number, 0, |h| put32(h, QI_FREE_BLOCK, next))?;
            free
        } else {
            let per = self.block_size / BLOCK;
            // appending works on whole filesystem blocks
            let blocks = file.size.div_ceil(self.block_size);
            if total / per > blocks {
                return Err(FsError::Corrupt("bad quota file".into()));
            }
            if total / per == blocks {
                file.patch_size(blocks * self.block_size);
                let (_, phys) = self.append_dir_block(&mut file)?;
                let zeros = vec![0u8; self.block_size as usize];
                self.put_quota_block(phys * self.block_size, &zeros)?;
                file = self.read_inode(number)?;
            }
            // the size covers exactly the blocks in use
            file.patch_size((total + 1) * BLOCK);
            self.write_inode_full(&mut file)?;
            let count =
                u32::try_from(total + 1).map_err(|_| FsError::Corrupt("bad quota file".into()))?;
            self.change_quota_block(number, 0, |h| put32(h, QI_BLOCKS, count))?;
            total
        };
        self.change_quota_block(number, n, |b| b.fill(0))?;
        Ok(n)
    }

    /// The block holding the record of `id`, making an empty record when the
    /// owner has none yet.
    fn quota_leaf(&mut self, number: u32, id: u32) -> Result<u64> {
        let mut n = 1u64; // root of the tree
        for shift in [24, 16, 8, 0] {
            let slot = ((id >> shift) & 0xFF) as usize * 4;
            let file = self.read_inode(number)?;
            let mut next = u64::from(le32(&self.quota_block(&file, n)?.1, slot));
            if next == 0 {
                next = if shift == 0 {
                    self.new_quota_record(number, id)?
                } else {
                    self.new_quota_block(number)?
                };
                let at = next as u32;
                self.change_quota_block(number, n, |b| put32(b, slot, at))?;
            }
            n = next;
        }
        Ok(n)
    }

    /// Reserves a record for `id` in a block with room.
    fn new_quota_record(&mut self, number: u32, id: u32) -> Result<u64> {
        let file = self.read_inode(number)?;
        let mut n = u64::from(le32(&self.quota_block(&file, 0)?.1, QI_FREE_ENTRY));
        if n == 0 {
            n = self.new_quota_block(number)?;
            let at = n as u32;
            self.change_quota_block(number, 0, |h| put32(h, QI_FREE_ENTRY, at))?;
        }
        let file = self.read_inode(number)?;
        let (at, mut block) = self.quota_block(&file, n)?;
        let capacity = (block.len() - 16) / ENTRY;
        let slot = (0..capacity)
            .map(|i| 16 + i * ENTRY)
            .find(|&p| block[p..p + ENTRY].iter().all(|&b| b == 0))
            .ok_or_else(|| FsError::Corrupt("bad quota file".into()))?;
        put32(&mut block, slot, id);
        put32(&mut block, slot + 64, 1); // itime: the record is in use
        let used = le16(&block, 8) + 1;
        block[8..10].copy_from_slice(&used.to_le_bytes());
        let mut leaves_list = None;
        if usize::from(used) >= capacity {
            leaves_list = Some(le32(&block, 0));
            block[..8].fill(0);
        }
        self.put_quota_block(at, &block)?;
        if let Some(next) = leaves_list {
            self.change_quota_block(number, 0, |h| put32(h, QI_FREE_ENTRY, next))?;
            if next != 0 {
                self.change_quota_block(number, u64::from(next), |b| put32(b, 4, 0))?;
            }
        }
        Ok(n)
    }

    /// The grace timers follow the usage as the kernel does: crossing a soft
    /// limit starts the timer (now + the grace time of the file), being back
    /// at or under it clears the timer. Hard limits are not enforced here:
    /// the writer is the volume's owner (the kernel lets that user through).
    fn upkeep_timers(&self, number: u32, block: &mut [u8], at: usize) -> Result<()> {
        let file = self.read_inode(number)?;
        let (_, header) = self.quota_block(&file, 0)?;
        let (bgrace, igrace) = (le32(&header, 8), le32(&header, 12));
        let now = u64::from(crate::fs_ext4::write::now_secs());
        // (soft limit in bytes, usage, timer at, grace)
        let fields = [
            (le64(block, at + 40).saturating_mul(BLOCK), le64(block, at + 48), at + 56, bgrace),
            (le64(block, at + 16), le64(block, at + 24), at + 64, igrace),
        ];
        for (soft, used, timer, grace) in fields {
            let held = le64(block, timer);
            // 1 is the mark of a record in use, not a time
            let running = held > 1;
            let want = if soft != 0 && used > soft {
                if running { held } else { now + u64::from(grace) }
            } else {
                0
            };
            if want != held && !(want == 0 && held <= 1) {
                put32(block, timer, want as u32);
                put32(block, timer + 4, (want >> 32) as u32);
            }
        }
        Ok(())
    }

    fn update_record(&mut self, number: u32, id: u32, bytes: i64, inodes: i64) -> Result<()> {
        let n = self.quota_leaf(number, id)?;
        let file = self.read_inode(number)?;
        let (at, mut block) = self.quota_block(&file, n)?;
        let found = (0..(block.len() - 16) / ENTRY)
            .map(|i| 16 + i * ENTRY)
            .find(|&p| le32(&block, p) == id && block[p..p + ENTRY].iter().any(|&b| b != 0))
            .ok_or_else(|| FsError::Corrupt("bad quota file".into()))?;
        // curinodes at 24, curspace at 48
        for (field, change) in [(found + 24, inodes), (found + 48, bytes)] {
            let now = le64(&block, field).saturating_add_signed(change);
            put32(&mut block, field, now as u32);
            put32(&mut block, field + 4, (now >> 32) as u32);
        }
        self.upkeep_timers(number, &mut block, found)?;
        // An all-zero record would read as free.
        if block[found..found + ENTRY].iter().all(|&b| b == 0) {
            put32(&mut block, found + 64, 1); // itime
        }
        self.put_quota_block(at, &block)
    }
}
