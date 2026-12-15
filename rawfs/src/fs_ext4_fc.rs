//! Fast commits: records that follow the log (`fast_commit` feature). Each
//! says what one operation did to an inode, a name or a range of a file's
//! blocks; the kernel and e2fsck apply them after the full transactions. This
//! does the same, record by record, then settles the bitmaps and counters
//! of the inodes the records touched.

use std::collections::{BTreeMap, BTreeSet};

use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::extents::{self, ExtentRun};
use crate::fs_ext4::inode::{FLAG_EXTENTS, FLAG_INLINE, Inode};
use crate::fs_ext4::super_::INCOMPAT_FILETYPE;
use crate::fs_ext4::util::{crc32c_raw, le16, le32, put16};

const ADD_RANGE: u16 = 1;
const DEL_RANGE: u16 = 2;
const CREAT: u16 = 3;
const LINK: u16 = 4;
const UNLINK: u16 = 5;
const INODE: u16 = 6;

const BG_BLOCK_UNINIT: u16 = 0x0002;

impl Ext4Fs {
    /// Applies the records of the fast commits that follow the log.
    pub(crate) fn replay_fast_commit(&mut self, recs: &[(u16, Vec<u8>)]) -> Result<()> {
        if self.ratio != 1 || self.has_quota() {
            return Err(FsError::WriteRefused(
                "fast commit records on a volume with bigalloc or quota are not replayed".into(),
            ));
        }
        let mut modified: BTreeSet<u32> = BTreeSet::new();
        let mut dirs: BTreeSet<u32> = BTreeSet::new();
        for (tag, val) in recs {
            match *tag {
                INODE => self.fc_inode(val, &mut modified)?,
                ADD_RANGE => {
                    let ino = le32(val, 0);
                    modified.insert(ino);
                    self.fc_add_range(ino, &val[4..16])?;
                }
                DEL_RANGE => {
                    let ino = le32(val, 0);
                    modified.insert(ino);
                    self.fc_del_range(ino, u64::from(le32(val, 4)), u64::from(le32(val, 8)))?;
                }
                CREAT | LINK => self.fc_link(*tag, val, &mut dirs)?,
                UNLINK => self.fc_unlink(val, &mut dirs)?,
                _ => {}
            }
        }
        self.fc_settle(&modified, &dirs)
    }

    // ---------------- bitmaps ----------------

    /// Takes (`used`) or frees blocks in the bitmaps, touching only bits that
    /// differ.
    fn fc_mark_blocks(&mut self, runs: &[(u64, u64)], used: bool) -> Result<()> {
        let fdb = u64::from(self.sb.first_data_block);
        let bpg = self.sb.blocks_per_group;
        let mut by: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        for &(p, l) in runs {
            for b in p..p + l {
                if b >= self.sb.blocks_count {
                    continue;
                }
                let g = self.group_of_block(b)?;
                by.entry(g).or_default().push(b - fdb - u64::from(g) * bpg);
            }
        }
        let meta = self.meta_csum();
        let seed = self.checksum_seed();
        let size = (bpg / 8) as usize;
        for (g, bits) in by {
            let mut bmp = self.block_bitmap_of(g)?;
            let mut changed = 0u32;
            for bit in bits {
                let (i, m) = ((bit / 8) as usize, 1u8 << (bit % 8));
                if (bmp[i] & m != 0) != used {
                    bmp[i] ^= m;
                    changed += 1;
                }
            }
            if changed == 0 {
                continue;
            }
            let gd = &mut self.groups[g as usize];
            gd.set_flags(gd.flags() & !BG_BLOCK_UNINIT);
            let free = if used {
                gd.free_blocks.saturating_sub(changed)
            } else {
                gd.free_blocks + changed
            };
            gd.set_free_blocks(free);
            if meta {
                gd.set_block_bitmap_csum(crc32c_raw(seed, &bmp[..size]));
            }
            let at = gd.block_bitmap;
            self.write_phys(at, &bmp)?;
            self.write_gd(g)?;
        }
        Ok(())
    }

    /// Marks an inode as in use (bitmap, counters).
    fn fc_inode_used(&mut self, ino: u32, dir: bool) -> Result<()> {
        let g = self.group_of_ino(ino)?;
        let bit = (u64::from(ino) - 1) % self.sb.inodes_per_group;
        let bmp = self.inode_bitmap_of(g)?;
        if bmp[(bit / 8) as usize] & (1 << (bit % 8)) != 0 {
            return Ok(());
        }
        if self.groups[g as usize].free_inodes == 0 {
            return Ok(());
        }
        self.commit_inode_alloc(g, bit)?;
        if dir {
            let ud = self.groups[g as usize].used_dirs;
            self.groups[g as usize].set_used_dirs(ud + 1);
            self.write_gd(g)?;
        }
        Ok(())
    }

    // ---------------- extents ----------------

    /// The runs and the tree nodes of an inode that maps by extents.
    fn fc_tree(&self, ino: &Inode) -> Result<(Vec<ExtentRun>, Vec<u64>)> {
        if ino.flags & FLAG_EXTENTS == 0 || ino.flags & FLAG_INLINE != 0 || ino.mode == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        let bs = self.block_size;
        let runs = extents::collect(&ino.iblock, bs, &mut |p, b| self.read_phys_block(p, b))?;
        let nodes = extents::index_blocks(&ino.iblock, bs, &mut |p, b| self.read_phys_block(p, b))?;
        Ok((runs, nodes))
    }

    /// Writes `runs` as the inode's tree, reusing its old nodes, then the
    /// inode itself with a fresh block count.
    fn fc_store(&mut self, ino: &mut Inode, runs: &[ExtentRun], old: &[u64]) -> Result<()> {
        let bs = self.block_size;
        let csum = self
            .meta_csum()
            .then(|| (self.checksum_seed(), ino.number, le32(&ino.raw, 0x64)));
        let merged = extents::merge(runs);
        let need = extents::nodes_needed(merged.len(), bs, csum.is_some());
        let mut nodes: Vec<u64> = old.iter().copied().take(need).collect();
        let spare: Vec<(u64, u64)> = old.iter().skip(need).map(|&p| (p, 1)).collect();
        if nodes.len() < need {
            let g = self.group_of_ino(ino.number)?;
            let plan = self.plan_alloc((need - nodes.len()) as u64, g)?;
            self.fc_mark_blocks(
                &plan.runs.iter().map(|r| (r.phys, u64::from(r.len))).collect::<Vec<_>>(),
                true,
            )?;
            for r in &plan.runs {
                nodes.extend(r.phys..r.phys + u64::from(r.len));
            }
        }
        if !spare.is_empty() {
            self.fc_mark_blocks(&spare, false)?;
        }
        let (iblock, built) = extents::build(&merged, &nodes, bs, csum)?;
        for (at, content) in &built {
            self.write_phys(*at, content)?;
        }
        ino.patch_iblock(&iblock);
        let total: u64 = merged.iter().map(|r| u64::from(r.len)).sum::<u64>() + built.len() as u64;
        ino.patch_blocks_512(total * bs / 512);
        self.write_inode_full(ino)
    }

    /// `runs` without the logical range [from, to); the blocks that left.
    fn fc_cut(runs: &[ExtentRun], from: u64, to: u64) -> (Vec<ExtentRun>, Vec<(u64, u64)>) {
        let (mut keep, mut gone) = (Vec::new(), Vec::new());
        for r in runs {
            let (a, b) = (r.eb, r.eb + u64::from(r.len));
            if b <= from || a >= to {
                keep.push(*r);
                continue;
            }
            if a < from {
                keep.push(ExtentRun { len: (from - a) as u32, ..*r });
            }
            if b > to {
                let skip = to - a;
                keep.push(ExtentRun {
                    eb: to,
                    phys: r.phys + skip,
                    len: (b - to) as u32,
                    uninit: r.uninit,
                });
            }
            let (lo, hi) = (a.max(from), b.min(to));
            gone.push((r.phys + (lo - a), hi - lo));
        }
        (keep, gone)
    }

    fn fc_add_range(&mut self, ino_n: u32, ex: &[u8]) -> Result<()> {
        let Ok(mut ino) = self.read_inode(ino_n) else {
            return Ok(());
        };
        if ino.mode == 0 || ino.flags & FLAG_EXTENTS == 0 {
            return Ok(());
        }
        let eb = u64::from(le32(ex, 0));
        let raw_len = u64::from(le16(ex, 4));
        let (len, uninit) = if raw_len > 32768 { (raw_len - 32768, true) } else { (raw_len, false) };
        let phys = (u64::from(le16(ex, 6)) << 32) | u64::from(le32(ex, 8));
        let (runs, nodes) = self.fc_tree(&ino)?;
        let (mut keep, gone) = Self::fc_cut(&runs, eb, eb + len);
        keep.push(ExtentRun { eb, phys, len: len as u32, uninit });
        keep.sort_by_key(|r| r.eb);
        // The blocks the cut released (what the new run keeps mapped was cut out).
        self.fc_mark_blocks(&gone, false)?;
        self.fc_mark_blocks(&[(phys, len)], true)?;
        self.fc_store(&mut ino, &keep, &nodes)
    }

    fn fc_del_range(&mut self, ino_n: u32, lblk: u64, len: u64) -> Result<()> {
        let Ok(mut ino) = self.read_inode(ino_n) else {
            return Ok(());
        };
        if ino.mode == 0 || ino.flags & FLAG_EXTENTS == 0 {
            return Ok(());
        }
        let (runs, nodes) = self.fc_tree(&ino)?;
        let (keep, gone) = Self::fc_cut(&runs, lblk, lblk.saturating_add(len));
        if gone.is_empty() {
            return Ok(());
        }
        self.fc_mark_blocks(&gone, false)?;
        self.fc_store(&mut ino, &keep, &nodes)
    }

    // ---------------- inodes and names ----------------

    fn fc_inode(&mut self, val: &[u8], modified: &mut BTreeSet<u32>) -> Result<()> {
        let n = le32(val, 0);
        let fc_raw = &val[4..];
        let size = self.sb.inode_size as usize;
        let mut cur = self
            .read_inode(n)
            .map_err(|_| FsError::Corrupt(format!("fast commit: inode {n} is outside the volume")))?;
        // what the old inode mapped is given back; what stays mapped is
        // taken again when the records are done
        let (runs, nodes) = self.fc_tree(&cur)?;
        let old: Vec<(u64, u64)> = runs
            .iter()
            .map(|r| (r.phys, u64::from(r.len)))
            .chain(nodes.iter().map(|&p| (p, 1)))
            .collect();
        self.fc_mark_blocks(&old, false)?;
        modified.insert(n);
        let take = fc_raw.len().min(size);
        let mut raw = cur.raw.clone();
        raw[..40].copy_from_slice(&fc_raw[..40]);
        if take > 0x64 {
            raw[0x64..take].copy_from_slice(&fc_raw[0x64..take]);
        }
        let flags = le32(&raw, 0x20);
        if flags & FLAG_EXTENTS != 0 {
            if le16(&raw, 40) != 0xF30A {
                raw[40..100].fill(0);
                put16(&mut raw, 40, 0xF30A);
                put16(&mut raw, 44, 4);
            }
        } else if flags & FLAG_INLINE != 0 {
            raw[40..100].copy_from_slice(&fc_raw[40..100]);
        }
        cur = Inode::parse(raw, n);
        let dir = cur.is_dir();
        self.write_inode_full(&mut cur)?;
        self.fc_inode_used(n, dir)
    }

    fn fc_name(val: &[u8]) -> Option<String> {
        String::from_utf8(val[8..].to_vec()).ok()
    }

    fn fc_filetype(&self, ino: &Inode) -> u8 {
        if self.sb.features.incompat & INCOMPAT_FILETYPE == 0 {
            return 0;
        }
        Self::file_type(ino.mode)
    }

    fn fc_link(&mut self, tag: u16, val: &[u8], dirs: &mut BTreeSet<u32>) -> Result<()> {
        let (parent, n) = (le32(val, 0), le32(val, 4));
        let Some(name) = Self::fc_name(val) else {
            return Ok(());
        };
        let (Ok(mut dir), Ok(mut target)) = (self.read_inode(parent), self.read_inode(n)) else {
            return Ok(());
        };
        if tag == CREAT {
            self.fc_inode_used(n, target.is_dir())?;
            if target.is_dir() {
                self.fc_init_dir(&mut target, parent)?;
                target = self.read_inode(n)?;
            }
        }
        if !dir.is_dir() || target.mode == 0 {
            return Ok(());
        }
        dirs.insert(parent);
        if self.find_in_dir(&dir, &name)?.is_some() {
            return Ok(());
        }
        let ft = self.fc_filetype(&target);
        self.insert_entry(&mut dir, &name, n, ft)?;
        // a new name is one more link; a created inode starts at one
        let links = if tag == CREAT { 1 } else { target.links.saturating_add(1) };
        target.patch_links(links);
        self.write_inode_full(&mut target)
    }

    /// The first block of a directory that was created: "." and "..".
    fn fc_init_dir(&mut self, dir: &mut Inode, parent: u32) -> Result<()> {
        let bs = self.block_size as usize;
        let (mut runs, nodes) = self.fc_tree(dir)?;
        let phys = match runs.iter().find(|r| r.eb == 0) {
            Some(r) => r.phys,
            None => {
                let g = self.group_of_ino(dir.number)?;
                let plan = self.plan_alloc(1, g)?;
                let p = plan.runs[0].phys;
                self.fc_mark_blocks(&[(p, 1)], true)?;
                runs.push(ExtentRun { eb: 0, phys: p, len: 1, uninit: false });
                runs.sort_by_key(|r| r.eb);
                p
            }
        };
        let limit = self.dir_tail_start().unwrap_or(bs);
        let mut blk = vec![0u8; bs];
        let dot = self.entry_bytes(".", dir.number, 2, 12);
        blk[..12].copy_from_slice(&dot);
        let dotdot = self.entry_bytes("..", parent, 2, limit - 12);
        blk[12..12 + dotdot.len()].copy_from_slice(&dotdot);
        self.update_dir_tail(&mut blk, dir.number, le32(&dir.raw, 0x64));
        self.write_phys(phys, &blk)?;
        dir.patch_size(self.block_size);
        self.fc_store(dir, &runs, &nodes)
    }

    fn fc_unlink(&mut self, val: &[u8], dirs: &mut BTreeSet<u32>) -> Result<()> {
        let (parent, n) = (le32(val, 0), le32(val, 4));
        let Some(name) = Self::fc_name(val) else {
            return Ok(());
        };
        let (Ok(mut dir), Ok(mut target)) = (self.read_inode(parent), self.read_inode(n)) else {
            return Ok(());
        };
        if !dir.is_dir() || target.mode == 0 || self.find_in_dir(&dir, &name)?.is_none() {
            return Ok(());
        }
        dirs.insert(parent);
        let was_dir = target.is_dir();
        if was_dir {
            let kids = self.list_dir_ino(&target)?;
            if kids.iter().any(|(_, k)| k != "." && k != "..") {
                return Ok(());
            }
        }
        let gone = was_dir || target.links <= 1;
        let runs = if gone { self.blocks_to_free(&target)? } else { Vec::new() };
        self.delete_entry(&mut dir, &name)?;
        if !gone {
            target.patch_links(target.links - 1);
            return self.write_inode_full(&mut target);
        }
        let freed: Vec<(u64, u64)> = runs.iter().map(|r| (r.phys, u64::from(r.len))).collect();
        self.fc_mark_blocks(&freed, false)?;
        self.uncharge_value_refs(&mut target)?;
        self.release_body_refs(&target)?;
        self.release_attr_block(&target)?;
        self.blank_inode(&mut target)?;
        self.fc_inode_free(n, was_dir)
    }

    /// Gives an inode back (bitmap, counters), once.
    fn fc_inode_free(&mut self, ino: u32, dir: bool) -> Result<()> {
        let g = self.group_of_ino(ino)?;
        let bit = (u64::from(ino) - 1) % self.sb.inodes_per_group;
        let bmp = self.inode_bitmap_of(g)?;
        if bmp[(bit / 8) as usize] & (1 << (bit % 8)) == 0 {
            return Ok(());
        }
        self.commit_inode_free(ino)?;
        if dir {
            let ud = self.groups[g as usize].used_dirs;
            self.groups[g as usize].set_used_dirs(ud.saturating_sub(1));
            self.write_gd(g)?;
        }
        Ok(())
    }

    // ---------------- end ----------------

    /// Every inode the records touched takes the blocks it now maps, has
    /// its block count worked out again, and the volume totals follow the
    /// groups.
    fn fc_settle(&mut self, modified: &BTreeSet<u32>, dirs: &BTreeSet<u32>) -> Result<()> {
        let bs = self.block_size;
        for &n in modified {
            let Ok(mut ino) = self.read_inode(n) else {
                continue;
            };
            if ino.mode == 0 || ino.links == 0 || ino.flags & FLAG_EXTENTS == 0 || ino.flags & FLAG_INLINE != 0
            {
                continue;
            }
            let (runs, nodes) = self.fc_tree(&ino)?;
            let all: Vec<(u64, u64)> = runs
                .iter()
                .map(|r| (r.phys, u64::from(r.len)))
                .chain(nodes.iter().map(|&p| (p, 1)))
                .collect();
            self.fc_mark_blocks(&all, true)?;
            let want = all.iter().map(|a| a.1).sum::<u64>() * bs / 512;
            // the extended attribute block, if any, is not in the tree
            let acl = if ino.file_acl != 0 { bs / 512 } else { 0 };
            if ino.blocks_512 != want + acl {
                ino.patch_blocks_512(want + acl);
                self.write_inode_full(&mut ino)?;
            }
        }
        // a folder's link count is two plus its subfolders
        let mut every: BTreeSet<u32> = dirs.clone();
        every.extend(modified.iter().copied());
        for n in every {
            let Ok(mut d) = self.read_inode(n) else {
                continue;
            };
            if !d.is_dir() || d.links == 0 || d.links == 1 {
                continue;
            }
            let mut subs = 0u32;
            for (c, name) in self.list_dir_ino(&d)? {
                if name == "." || name == ".." {
                    continue;
                }
                if self.read_inode(c).is_ok_and(|k| k.is_dir()) {
                    subs += 1;
                }
            }
            let want = (2 + subs).min(u32::from(u16::MAX)) as u16;
            if d.links != want && want < 65000 {
                d.patch_links(want);
                self.write_inode_full(&mut d)?;
            }
        }
        let free_blocks: u64 = self.groups.iter().map(|g| u64::from(g.free_blocks)).sum();
        let free_inodes: u64 = self.groups.iter().map(|g| u64::from(g.free_inodes)).sum();
        self.sb.patch_free_blocks(free_blocks);
        self.sb.patch_free_inodes(free_inodes);
        self.write_super()
    }
}
