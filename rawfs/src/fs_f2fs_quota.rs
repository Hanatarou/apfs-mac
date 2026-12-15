//! Quota files (`quota_ino`): the usage of each user, group and project
//! follows what an operation changes. The files are the same tree format
//! (`vfsv1`) as the ext4 ones; each change is folded into them when the
//! operation is committed, by comparing every inode with its committed
//! state. Limits are not touched and not enforced.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

const QBLK: usize = 1024;
const ENTRY: usize = 72;
const QI_BLOCKS: usize = 20;
const QI_FREE_BLOCK: usize = 24;
const QI_FREE_ENTRY: usize = 28;

/// (kind, id) -> change in (bytes, inodes).
type Usage = BTreeMap<(usize, u32), (i64, i64)>;

/// What an inode node counts for: its owner in each kind, and its bytes.
fn charge(g: &Geo, b: &[u8]) -> Option<([u32; 3], i64)> {
    let f = g.footer();
    let (nid, ino) = (le32(b, f), le32(b, f + 4));
    if nid != ino || le16(b, 0) == 0 || le32(b, 12) == 0 {
        return None;
    }
    let project = if b[3] & EXTRA_ATTR != 0 && usize::from(le16(b, I_EXTRA)) >= 8 {
        le32(b, I_EXTRA + 4)
    } else {
        0
    };
    // the block of the inode itself is not charged
    let bytes = (le64(b, 24).saturating_sub(1) * g.bs as u64) as i64;
    Some(([le32(b, 4), le32(b, 8), project], bytes))
}

impl Op<'_> {
    pub(super) fn has_quota_files(&self) -> bool {
        self.g().has(F_QUOTA_INO)
    }

    /// Folds what this operation changed into the quota files.
    pub(super) fn apply_quota(&mut self) -> Result<()> {
        if !self.has_quota_files() {
            return Ok(());
        }
        let g = self.g().clone();
        let f = g.footer();
        let mut cand: BTreeSet<u32> = self.dropped.iter().copied().collect();
        for (&nid, b) in &self.v.node_dirty {
            if le32(b, f + 4) == nid {
                cand.insert(nid);
            }
        }
        let mut usage = Usage::new();
        for nid in cand {
            if g.qf_ino.contains(&nid) || nid == g.node_ino || nid == g.meta_ino {
                continue;
            }
            let before = {
                let e = self.v.nat_committed(nid)?;
                if e.blk == NULL_ADDR || e.blk == NEW_ADDR || !g.in_main(e.blk) {
                    None
                } else {
                    charge(&g, &self.v.read_block(e.blk)?)
                }
            };
            let after = self
                .v
                .node_dirty
                .get(&nid)
                .and_then(|b| charge(&g, b));
            for (side, sign) in [(before, -1i64), (after, 1)] {
                if let Some((ids, bytes)) = side {
                    for (kind, id) in ids.iter().enumerate() {
                        let c = usage.entry((kind, *id)).or_default();
                        c.0 += sign * bytes;
                        c.1 += sign;
                    }
                }
            }
        }
        for kind in 0..3 {
            let ino = g.qf_ino[kind];
            if ino == 0 {
                continue;
            }
            let mine: Vec<(u32, (i64, i64))> = usage
                .iter()
                .filter(|((k, _), (b, n))| *k == kind && (*b != 0 || *n != 0))
                .map(|(&(_, id), &c)| (id, c))
                .collect();
            if mine.is_empty() {
                continue;
            }
            let mut file = QFile::load(self, ino)?;
            for (id, (bytes, inodes)) in mine {
                file.update(id, bytes, inodes, self.now.0)?;
            }
            file.store(self, ino)?;
        }
        Ok(())
    }
}

/// The content of one quota file, as 1 KiB blocks, plus what was loaded.
struct QFile {
    data: Vec<u8>,
    original: Vec<u8>,
}

impl QFile {
    fn load(op: &mut Op<'_>, ino: u32) -> Result<QFile> {
        let inode = op.inode(ino)?;
        if inode.inline & (INLINE_DATA | INLINE_DENTRY) != 0 || inode.encrypted() {
            return Err(FsError::Corrupt("bad quota file".into()));
        }
        let bs = op.g().bs;
        // A quota file is a few blocks; a size from a damaged inode must not
        // become an allocation of that size.
        if inode.size > 64 << 20 {
            return Err(FsError::Corrupt("bad quota file".into()));
        }
        let pages = inode.size.div_ceil(bs as u64);
        let mut data = vec![0u8; pages as usize * bs];
        for idx in 0..pages {
            let (start, run) = op.v.addrs_run(&inode, idx)?;
            let a = run[(idx - start) as usize];
            if a != NULL_ADDR && a != NEW_ADDR {
                let b = op.v.read_block(a)?;
                data[idx as usize * bs..(idx as usize + 1) * bs].copy_from_slice(&b);
            }
        }
        data.truncate(inode.size as usize);
        if data.len() < 3 * QBLK {
            return Err(FsError::Corrupt("bad quota file".into()));
        }
        Ok(QFile {
            original: data.clone(),
            data,
        })
    }

    fn block(&self, n: usize) -> Result<&[u8]> {
        self.data
            .get(n * QBLK..(n + 1) * QBLK)
            .ok_or_else(|| FsError::Corrupt("bad quota file".into()))
    }

    fn block_mut(&mut self, n: usize) -> Result<&mut [u8]> {
        self.data
            .get_mut(n * QBLK..(n + 1) * QBLK)
            .ok_or_else(|| FsError::Corrupt("bad quota file".into()))
    }

    /// Takes an empty block: one from the free list, or one more at the end.
    fn new_block(&mut self) -> Result<usize> {
        let total = le32(self.block(0)?, QI_BLOCKS) as usize;
        let free = le32(self.block(0)?, QI_FREE_BLOCK) as usize;
        let n = if free != 0 {
            let next = le32(self.block(free)?, 0);
            put32(self.block_mut(0)?, QI_FREE_BLOCK, next);
            free
        } else {
            if total * QBLK != self.data.len() {
                return Err(FsError::Corrupt("bad quota file".into()));
            }
            self.data.resize((total + 1) * QBLK, 0);
            put32(self.block_mut(0)?, QI_BLOCKS, total as u32 + 1);
            total
        };
        self.block_mut(n)?.fill(0);
        Ok(n)
    }

    fn leaf(&mut self, id: u32) -> Result<usize> {
        let mut n = 1usize;
        for shift in [24, 16, 8, 0] {
            let slot = ((id >> shift) & 0xFF) as usize * 4;
            let mut next = le32(self.block(n)?, slot) as usize;
            if next == 0 {
                next = if shift == 0 {
                    self.new_record(id)?
                } else {
                    self.new_block()?
                };
                put32(self.block_mut(n)?, slot, next as u32);
            }
            n = next;
        }
        Ok(n)
    }

    fn new_record(&mut self, id: u32) -> Result<usize> {
        let mut n = le32(self.block(0)?, QI_FREE_ENTRY) as usize;
        if n == 0 {
            n = self.new_block()?;
            put32(self.block_mut(0)?, QI_FREE_ENTRY, n as u32);
        }
        let mut block = self.block(n)?.to_vec();
        let capacity = (QBLK - 16) / ENTRY;
        let slot = (0..capacity)
            .map(|i| 16 + i * ENTRY)
            .find(|&p| block[p..p + ENTRY].iter().all(|&b| b == 0))
            .ok_or_else(|| FsError::Corrupt("bad quota file".into()))?;
        put32(&mut block, slot, id);
        put32(&mut block, slot + 64, 1); // itime: the record is in use
        let used = le16(&block, 8) + 1;
        block[8..10].copy_from_slice(&used.to_le_bytes());
        let mut next_free = None;
        if usize::from(used) >= capacity {
            next_free = Some(le32(&block, 0));
            block[..8].fill(0);
        }
        self.block_mut(n)?.copy_from_slice(&block);
        if let Some(next) = next_free {
            put32(self.block_mut(0)?, QI_FREE_ENTRY, next);
            if next != 0 {
                put32(self.block_mut(next as usize)?, 4, 0);
            }
        }
        Ok(n)
    }

    fn update(&mut self, id: u32, bytes: i64, inodes: i64, now: u64) -> Result<()> {
        let n = self.leaf(id)?;
        let (bgrace, igrace) = (le32(self.block(0)?, 8), le32(self.block(0)?, 12));
        let block = self.block_mut(n)?;
        let found = (0..(QBLK - 16) / ENTRY)
            .map(|i| 16 + i * ENTRY)
            .find(|&p| le32(block, p) == id && block[p..p + ENTRY].iter().any(|&b| b != 0))
            .ok_or_else(|| FsError::Corrupt("bad quota file".into()))?;
        for (field, change) in [(found + 24, inodes), (found + 48, bytes)] {
            let updated = le64(block, field).saturating_add_signed(change);
            put32(block, field, updated as u32);
            put32(block, field + 4, (updated >> 32) as u32);
        }
        // Grace timers as the kernel keeps them: crossing a soft limit starts
        // one, going back under it stops it.
        for (soft, used, timer, grace) in [
            (le64(block, found + 40).saturating_mul(QBLK as u64), le64(block, found + 48), found + 56, bgrace),
            (le64(block, found + 16), le64(block, found + 24), found + 64, igrace),
        ] {
            let held = le64(block, timer);
            let want = if soft != 0 && used > soft {
                if held > 1 { held } else { now + u64::from(grace) }
            } else {
                0
            };
            if want != held && !(want == 0 && held <= 1) {
                put32(block, timer, want as u32);
                put32(block, timer + 4, (want >> 32) as u32);
            }
        }
        if block[found..found + ENTRY].iter().all(|&b| b == 0) {
            put32(block, found + 64, 1);
        }
        Ok(())
    }

    /// Stages the pages that changed (and the new size) in the operation.
    fn store(self, op: &mut Op<'_>, ino: u32) -> Result<()> {
        let bs = op.g().bs;
        let pages = self.data.len().div_ceil(bs);
        for p in 0..pages {
            let lo = p * bs;
            let mut page = vec![0u8; bs];
            let hi = (lo + bs).min(self.data.len());
            page[..hi - lo].copy_from_slice(&self.data[lo..hi]);
            let mut old = vec![0u8; bs];
            let ohi = (lo + bs).min(self.original.len());
            if lo < ohi {
                old[..ohi - lo].copy_from_slice(&self.original[lo..ohi]);
            }
            if page != old || lo >= self.original.len() {
                op.v.data_dirty.insert((ino, p as u64), page);
            }
        }
        if self.data.len() != self.original.len() {
            let n = self.data.len() as u64;
            put64(op.node_mut(ino)?, 16, n);
        }
        Ok(())
    }
}
