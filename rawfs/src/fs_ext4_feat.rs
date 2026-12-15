//! Features the writer turns on when an operation needs them, the way
//! `tune2fs -O` does (a flag in the superblock, written inside the same
//! journal transaction as the operation, so a cut leaves the volume with the
//! feature and the data that needs it, or with neither), and the cluster
//! rules that go with `bigalloc`.
//!
//! - `extents` on a `bigalloc` volume that lacks it: the kernel refuses to
//!   mount such a volume read-write ("Can't support bigalloc feature
//!   without extents feature", fs/ext4/super.c), `mke2fs` will not make one,
//!   and `e2fsck` reports every block-mapped inode on it ("Inode N on
//!   bigalloc filesystem cannot be block mapped", PR_1_NO_BIGALLOC_BLOCKMAP_FILES).
//!   So there is no valid block-mapped layout to write there. What is new
//!   is written with extents, which is what makes the volume mountable;
//!   what is already block-mapped is still read, deleted and replaced.
//! - `ea_inode` when an attribute value needs an inode of its own.

use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::extents::{self, ExtentRun};
use crate::fs_ext4::inode::{FLAG_EXTENTS, Inode};
use crate::fs_ext4::super_::{INCOMPAT_EA_INODE, INCOMPAT_EXTENTS};
use crate::fs_ext4::util;
use crate::fs_ext4::write::single_blocks;

impl Ext4Fs {
    fn set_incompat(&mut self, bit: u32) -> Result<()> {
        self.sb.features.incompat |= bit;
        util::put32(&mut self.sb.raw, 0x60, self.sb.features.incompat);
        self.write_super()
    }

    /// Makes sure what is written next can be mapped by extents on a volume
    /// with `bigalloc` (a no-op everywhere else). Called at the start of
    /// every operation that makes a mapping.
    pub(crate) fn want_extents(&mut self) -> Result<()> {
        if self.has_extents || self.ratio == 1 {
            return Ok(());
        }
        self.set_incompat(INCOMPAT_EXTENTS)?;
        self.has_extents = true;
        Ok(())
    }

    /// Turns on `ea_inode` (values kept in inodes of their own) when the
    /// volume lacks it.
    pub(crate) fn want_ea_inode(&mut self) -> Result<()> {
        if self.sb.features.incompat & INCOMPAT_EA_INODE != 0 {
            return Ok(());
        }
        self.set_incompat(INCOMPAT_EA_INODE)
    }

    /// Gives a folder that is still block-mapped (on a `bigalloc` volume)
    /// an extent tree, keeping every block where it is. The folder must
    /// follow the cluster rules (a logical block sits at its own place in
    /// the cluster, and a logical cluster is one physical cluster).
    pub(crate) fn dir_to_extents(&mut self, dir: &mut Inode) -> Result<()> {
        if dir.flags & FLAG_EXTENTS != 0 {
            return Ok(());
        }
        self.want_extents()?;
        let bs = self.block_size;
        let ratio = self.ratio;
        let old = self.block_map_of(dir)?;
        if old.data.len() as u64 != dir.size.div_ceil(bs) {
            return Err(FsError::Corrupt("directory with holes".into()));
        }
        let mut runs = Vec::with_capacity(old.data.len());
        for (i, &p) in old.data.iter().enumerate() {
            let i = i as u64;
            if ratio > 1 && (p % ratio != i % ratio || (i % ratio != 0 && old.data[i as usize - 1] / ratio != p / ratio)) {
                return Err(FsError::WriteRefused(
                    "the blocks of the folder do not follow the cluster rules; run e2fsck".into(),
                ));
            }
            runs.push(ExtentRun {
                eb: i,
                phys: p,
                len: 1,
                uninit: false,
            });
        }
        let runs = extents::merge(&runs);
        let csum = self.meta_csum();
        let need = extents::nodes_needed(runs.len(), bs, csum);
        let mut free: Vec<u64> = Vec::new();
        if need > 0 {
            let plan = self.plan_alloc(need as u64, self.group_of_ino(dir.number)?)?;
            self.commit_alloc(&plan)?;
            free = plan
                .runs
                .iter()
                .flat_map(|r| (r.phys..r.phys + u64::from(r.len)).step_by(ratio as usize))
                .collect();
        }
        let ctx = csum.then(|| (self.checksum_seed(), dir.number, util::le32(&dir.raw, 0x64)));
        let (iblock, nodes) = extents::build(&runs, &free, bs, ctx)?;
        for (at, content) in &nodes {
            self.write_phys(*at, content)?;
        }
        let unit = self.unit_sectors();
        let blocks = (dir.blocks_512 + nodes.len() as u64 * unit)
            .saturating_sub(old.pointers.len() as u64 * unit);
        dir.patch_flags(dir.flags | FLAG_EXTENTS);
        dir.patch_iblock(&iblock);
        dir.patch_blocks_512(blocks);
        self.write_inode_full(dir)?;
        let spare = &free[nodes.len()..];
        if !spare.is_empty() {
            self.commit_free(&single_blocks(spare))?;
        }
        if !old.pointers.is_empty() {
            self.commit_free(&single_blocks(&old.pointers))?;
        }
        Ok(())
    }

    /// See [`release_plan`].
    pub(crate) fn release_plan(&self, freed: &[ExtentRun], kept: &[ExtentRun]) -> (Vec<ExtentRun>, u64) {
        release_plan(self.ratio, freed, kept)
    }
}

/// What of `freed` may go back to the bitmap when `kept` stays: on a volume
/// with `bigalloc` (`ratio` blocks to a cluster) a cluster that still holds a
/// kept block stays taken. Returns the runs to free and the clusters they
/// take (blocks, when the volume has no clusters).
pub(crate) fn release_plan(ratio: u64, freed: &[ExtentRun], kept: &[ExtentRun]) -> (Vec<ExtentRun>, u64) {
    if ratio == 1 {
        return (freed.to_vec(), freed.iter().map(|r| u64::from(r.len)).sum());
    }
    let mut kept: Vec<(u64, u64)> = kept
        .iter()
        .map(|r| (r.phys, r.phys + u64::from(r.len)))
        .collect();
    kept.sort_unstable();
    // Whether a kept block lies in the cluster `c` (the runs do not
    // overlap, so the last one that starts before it is the only one
    // that can reach into it).
    let shared = |c: u64| {
        let (from, to) = (c * ratio, c * ratio + ratio);
        let at = kept.partition_point(|k| k.0 < to);
        at > 0 && kept[at - 1].1 > from
    };
    let mut out: Vec<ExtentRun> = Vec::new();
    for r in freed {
        let (mut from, mut to) = (r.phys, r.phys + u64::from(r.len));
        // Only the first and the last cluster of a run can be shared.
        let c0 = from / ratio;
        if (from % ratio != 0 || to < (c0 + 1) * ratio) && shared(c0) {
            from = (c0 + 1) * ratio;
        }
        if to > from {
            let c1 = (to - 1) / ratio;
            if (to % ratio != 0 || from > c1 * ratio) && shared(c1) {
                to = c1 * ratio;
            }
        }
        if to > from {
            out.push(ExtentRun {
                eb: r.eb,
                phys: from,
                len: (to - from) as u32,
                uninit: r.uninit,
            });
        }
    }
    let mut order: Vec<(u64, u64)> = out
        .iter()
        .map(|r| (r.phys / ratio, (r.phys + u64::from(r.len) - 1) / ratio))
        .collect();
    order.sort_unstable();
    let (mut count, mut next) = (0u64, 0u64);
    for (a, b) in order {
        let first = a.max(next);
        if b >= first {
            count += b - first + 1;
            next = b + 1;
        }
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(phys: u64, len: u32) -> ExtentRun {
        ExtentRun {
            eb: 0,
            phys,
            len,
            uninit: false,
        }
    }

    #[test]
    fn without_clusters_everything_goes() {
        let (out, n) = release_plan(1, &[run(10, 5)], &[run(8, 2)]);
        assert_eq!((out.len(), n), (1, 5));
    }

    #[test]
    fn a_cluster_with_a_kept_block_stays_taken() {
        // clusters of 4 blocks: freed 10..20, kept 8..10 (cluster 2 is shared)
        let (out, n) = release_plan(4, &[run(10, 10)], &[run(8, 2)]);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].phys, out[0].len), (12, 8));
        assert_eq!(n, 2);
        // the end of the run shares a cluster with a kept block
        let (out, n) = release_plan(4, &[run(8, 6)], &[run(14, 1)]);
        assert_eq!((out[0].phys, out[0].len), (8, 4));
        assert_eq!(n, 1);
        // a run inside one shared cluster frees nothing
        let (out, n) = release_plan(4, &[run(9, 2)], &[run(8, 1)]);
        assert!(out.is_empty());
        assert_eq!(n, 0);
        // a block that fills a cluster alone counts one
        let (_, n) = release_plan(4, &[run(8, 1), run(9, 1)], &[]);
        assert_eq!(n, 1);
    }
}
