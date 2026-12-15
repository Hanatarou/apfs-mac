//! ext2/3/4 write path (extents or the legacy block map).
//!
//! Architecture: *plan in memory, then commit*.
//! - `plan_alloc`/`plan_inode_alloc` are pure (they read bitmaps, never write);
//! - if the plan is viable, the commits write bitmaps/descriptors/inodes;
//! - the superblock is updated exactly once at the end (`finish_op`);
//! - metadata checksums (superblock, descriptors, bitmaps, inodes, tails
//!   of directory blocks and extent nodes) are recomputed on every write,
//!   using the e2fsprogs (csum.c) formulas validated empirically.
//!
//! Each operation is one journal transaction (see `fs_ext4_journal`): an
//! interruption leaves the volume as before or as after it. On a volume
//! without a journal the changes are held back until the operation worked,
//! but a power cut while they are written needs e2fsck.
//!
//! - writing requires an unmounted volume; a pending journal is replayed.
//! - groups left uninitialized by mkfs (BLOCK_UNINIT/INODE_UNINIT) get
//!   their bitmaps built when first used.

use std::collections::BTreeMap;
use std::io::Read;

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::blockmap;
use crate::fs_ext4::extents::{self, ExtentRun};
use crate::fs_ext4::group;
use crate::fs_ext4::inode::{
    FLAG_APPEND, FLAG_CASEFOLD, FLAG_EA_INODE, FLAG_EXTENTS, FLAG_IMMUTABLE, FLAG_INDEX,
    FLAG_INLINE, FLAG_VERITY, Inode,
};
use crate::fs_ext4::super_::INCOMPAT_META_BG;
use crate::fs_ext4::super_::{
    BG_BLOCK_UNINIT, BG_INODE_UNINIT, INCOMPAT_FILETYPE, RO_LARGE_FILE, RO_METADATA_CSUM,
};
use crate::fs_ext4::util;

/// Where the content of a write comes from.
enum Source<'a> {
    /// The whole content, read in order.
    Stream(&'a mut dyn Read),
    /// The file as it is, with `data` laid over it from byte `offset`.
    Patch { offset: u64, data: &'a [u8] },
}

/// Reads the old file with a patch over it (zeros where the file was short).
struct Patched<'a> {
    fs: &'a Ext4Fs,
    old: &'a Inode,
    offset: u64,
    patch: &'a [u8],
    pos: u64,
}

impl Read for Patched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let end = self.pos + buf.len() as u64;
        buf.fill(0);
        if self.pos < self.old.size {
            let n = (buf.len() as u64).min(self.old.size - self.pos) as usize;
            self.fs
                .read_inode_range(self.old, self.pos, &mut buf[..n])
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        let from = self.offset.max(self.pos);
        let to = (self.offset + self.patch.len() as u64).min(end);
        if from < to {
            buf[(from - self.pos) as usize..(to - self.pos) as usize]
                .copy_from_slice(&self.patch[(from - self.offset) as usize..(to - self.offset) as usize]);
        }
        self.pos = end;
        Ok(buf.len())
    }
}

pub(crate) struct BlockAlloc {
    pub(crate) runs: Vec<ExtentRun>,
    bits: BTreeMap<u32, Vec<u64>>,
    /// Blocks charged to the owner: whole clusters on a `bigalloc` volume.
    pub(crate) total: u64,
}

/// Takes the first `count` blocks of the allocation for the tree; the rest
/// stays with the file, renumbered from logical block 0.
fn take_nodes(runs: &[ExtentRun], count: usize) -> (Vec<u64>, Vec<ExtentRun>) {
    let mut data = runs.to_vec();
    let mut nodes = Vec::with_capacity(count);
    while nodes.len() < count && !data.is_empty() {
        nodes.push(data[0].phys);
        data[0].phys += 1;
        data[0].len -= 1;
        if data[0].len == 0 {
            data.remove(0);
        }
    }
    let mut eb = 0u64;
    for r in &mut data {
        r.eb = eb;
        eb += u64::from(r.len);
    }
    (nodes, data)
}

pub(crate) fn single_blocks(blocks: &[u64]) -> Vec<ExtentRun> {
    blocks
        .iter()
        .map(|&phys| ExtentRun {
            eb: 0,
            phys,
            len: 1,
            uninit: false,
        })
        .collect()
}

pub(crate) fn now_secs() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

impl Ext4Fs {
    // ================= infrastructure =================

    pub(crate) fn checksum_seed(&self) -> u32 {
        crate::fs_ext4::super_::checksum_seed(&self.sb)
    }

    pub(crate) fn meta_csum(&self) -> bool {
        self.sb.features.ro_compat & RO_METADATA_CSUM != 0
    }

    fn assert_writable(&self) -> Result<()> {
        if !self.writable {
            return Err(FsError::WriteRefused(
                "opened read-only; use --write (CLI) or enable write mode (GUI)".into(),
            ));
        }
        Ok(())
    }

    fn begin_op(&mut self) {
        self.d_free_blocks = 0;
        self.d_alloc_blocks = 0;
        self.d_free_inodes = 0;
        self.d_alloc_inodes = 0;
    }

    pub(crate) fn finish_op(&mut self) -> Result<()> {
        if self.d_alloc_blocks == 0
            && self.d_free_blocks == 0
            && self.d_alloc_inodes == 0
            && self.d_free_inodes == 0
        {
            return self.src.flush().map_err(FsError::Io);
        }
        let nb = (self.sb.free_blocks as i64 + self.d_free_blocks - self.d_alloc_blocks).max(0);
        let ni = (self.sb.free_inodes as i64 + self.d_free_inodes - self.d_alloc_inodes).max(0);
        self.sb.patch_free_blocks(nb as u64);
        self.sb.patch_free_inodes(ni as u64);
        self.write_super()?;
        // Applied once: a recursive delete finishes many operations in a row.
        self.begin_op();
        self.src.flush().map_err(FsError::Io)
    }

    pub(crate) fn write_super(&mut self) -> Result<()> {
        if self.meta_csum() {
            let c = util::crc32c_raw(0xFFFF_FFFF, &self.sb.raw[..0x3FC]);
            util::put32(&mut self.sb.raw, 0x3FC, c);
        }
        self.src
            .write_at(self.base + 1024, &self.sb.raw)
            .map_err(FsError::Io)?;
        Ok(())
    }

    pub(crate) fn write_gd(&mut self, g: u32) -> Result<()> {
        group::apply_gd_checksum(&self.sb, g, &mut self.groups[g as usize]);
        // s_desc_size is only meaningful with 64bit (otherwise often zero).
        let ds = self.groups[g as usize].raw.len();
        let per_block = self.block_size / ds as u64;
        let index = u64::from(g) / per_block;
        // With meta_bg each later block of descriptors sits in the first
        // group of the ones it describes.
        let block = if self.in_meta_bg(index) {
            let home = index * per_block;
            u64::from(self.sb.first_data_block)
                + home * self.sb.blocks_per_group
                + u64::from(self.has_super_copy(home as u32))
        } else {
            crate::fs_ext4::super_::gdt_start(&self.sb) + index
        };
        let off = self.base + block * self.block_size + u64::from(g) % per_block * ds as u64;
        self.src
            .write_at(off, &self.groups[g as usize].raw)
            .map_err(FsError::Io)?;
        Ok(())
    }

    /// Recomputes the inode checksum (e2fsprogs: seed + inum + generation +
    /// whole inode with the checksums zeroed) and writes it to the table.
    pub(crate) fn write_inode_full(&self, ino: &mut Inode) -> Result<()> {
        if self.meta_csum() {
            let has_hi = self.sb.inode_size > 128 && util::le16(&ino.raw, 0x80) >= 4; // EXT4_INODE_CSUM_HI_EXTRA_END
            ino.raw[0x7C..0x7E].fill(0);
            if has_hi {
                ino.raw[0x82..0x84].fill(0);
            }
            let gen_n = util::le32(&ino.raw, 0x64);
            let c = util::crc32c_raw(
                util::crc32c_raw(
                    util::crc32c_raw(self.checksum_seed(), &ino.number.to_le_bytes()),
                    &gen_n.to_le_bytes(),
                ),
                &ino.raw,
            );
            util::put16(&mut ino.raw, 0x7C, (c & 0xFFFF) as u16);
            if has_hi {
                util::put16(&mut ino.raw, 0x82, ((c >> 16) & 0xFFFF) as u16);
            }
        }
        if self.has_quota() {
            let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
            self.account(ino, &mut usage)?;
        }
        let (off, len) = self.inode_abs_offset(ino.number)?;
        self.src
            .write_at(off, &ino.raw[..len as usize])
            .map_err(FsError::Io)?;
        Ok(())
    }

    /// Runs one operation as a transaction: all of it reaches the volume, or
    /// nothing does.
    pub(crate) fn atomic(&mut self, work: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.assert_writable()?;
        self.mmp_tick()?;
        let before = (self.sb.clone(), self.groups.clone());
        self.begin_op();
        self.src.begin();
        self.usage.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let done = work(self).and_then(|()| {
            let usage = std::mem::take(&mut *self.usage.lock().unwrap_or_else(|e| e.into_inner()));
            self.apply_usage(&usage)?;
            // a quota file may have taken a block
            self.finish_op()
        });
        let blocks = self.src.take().unwrap_or_default();
        if let Err(e) = done {
            (self.sb, self.groups) = before;
            // a feature turned on by the operation went with it
            self.has_extents = self.sb.features.incompat & crate::fs_ext4::super_::INCOMPAT_EXTENTS != 0;
            return Err(e);
        }
        let result = self.commit_blocks(&blocks);
        if result.is_err() {
            // What is on the volume is no longer what is in memory; the next
            // open replays the journal.
            self.writable = false;
        }
        result
    }

    fn commit_blocks(&mut self, blocks: &BTreeMap<u64, Vec<u8>>) -> Result<()> {
        // The content written for this operation is on the medium first.
        self.src.flush()?;
        if blocks.is_empty() {
            return Ok(());
        }
        let journaled = self.journal.as_ref().is_some_and(|j| {
            j.fits(blocks.len()) && blocks.keys().next_back().is_none_or(|&n| j.reaches(n))
        });
        if !journaled {
            for (n, data) in blocks {
                self.write_phys(*n, data)?;
            }
            return Ok(self.src.flush()?);
        }
        // The superblock copy in the log says "recovering", like the volume.
        let mut blocks = blocks.clone();
        let metadata = self.meta_csum();
        let (sb_block, sb_at) = (1024 / self.block_size, (1024 % self.block_size) as usize);
        if let Some(data) = blocks.get_mut(&sb_block) {
            crate::fs_ext4::journal::mark_recovery(&mut data[sb_at..sb_at + 1024], true, metadata);
        }
        let Some(mut journal) = self.journal.take() else {
            return Err(FsError::Corrupt("journal: bad superblock".into()));
        };
        let sequence = journal.next_sequence();
        let result = (|| -> Result<()> {
            let (js, jb) = self.jio();
            journal.write_transaction(js, jb, &blocks)?;
            self.mark_recovery_on_disk(true)?;
            journal.set_log(js, jb, true, sequence)?;
            for (n, data) in &blocks {
                self.write_phys(*n, data)?;
            }
            self.src.flush()?;
            journal.set_log(js, jb, false, sequence.wrapping_add(1))?;
            self.mark_recovery_on_disk(false)
        })();
        self.journal = Some(journal);
        result
    }

    /// A blank inode; large ones say how much of the extra area is in use.
    pub(crate) fn new_inode(&self, number: u32) -> Inode {
        let mut inode = Inode::parse(vec![0u8; self.sb.inode_size as usize], number);
        if inode.raw.len() > 128 {
            util::put16(&mut inode.raw, 0x80, 32);
        }
        inode
    }

    // ================= directory block tails =================

    /// Offset of the directory block checksum tail (Some = fs with csum).
    pub(crate) fn dir_tail_start(&self) -> Option<usize> {
        if self.meta_csum() {
            Some(self.block_size as usize - 12)
        } else {
            None
        }
    }

    fn block_has_tail(data: &[u8], tail: usize) -> bool {
        // struct ext2_dir_entry_tail: zero1 u32, rec_len 0x0C @+4,
        // reserved_zero2 @+6, det_reserved_name_len = 0xDE @+7, checksum @+8
        util::le32(data, tail) == 0
            && util::le16(data, tail + 4) == 12
            && data[tail + 6] == 0
            && data[tail + 7] == 0xDE
    }

    /// Writes/updates the checksum tail of the directory block `data`.
    pub(crate) fn update_dir_tail(&self, data: &mut [u8], dir_ino: u32, gen_n: u32) {
        let Some(t) = self.dir_tail_start() else {
            return;
        };
        if !Self::block_has_tail(data, t) {
            data[t..t + 4].fill(0);
            util::put16(data, t + 4, 12);
            data[t + 6] = 0;
            data[t + 7] = 0xDE;
        }
        let c = util::crc32c_raw(
            util::crc32c_raw(
                util::crc32c_raw(self.checksum_seed(), &dir_ino.to_le_bytes()),
                &gen_n.to_le_bytes(),
            ),
            &data[..t],
        );
        data[t + 8..t + 12].copy_from_slice(&c.to_le_bytes());
    }

    /// Everything that must return to the free bitmaps when the contents of
    /// `ino` go away: data and extent tree blocks. Fails, before anything is
    /// written, for layouts this writer cannot walk.
    pub(crate) fn blocks_to_free(&self, ino: &Inode) -> Result<Vec<ExtentRun>> {
        // a short link target or inline data lives in the inode itself
        if self.is_fast_symlink(ino) || ino.flags & FLAG_INLINE != 0 {
            return Ok(Vec::new());
        }
        if ino.flags & FLAG_EXTENTS == 0 {
            let special = !(ino.is_reg() || ino.is_dir() || ino.is_symlink());
            if special || ino.blocks_512 == 0 {
                return Ok(Vec::new());
            }
            let map = self.block_map_of(ino)?;
            let mut all = map.data;
            all.extend(map.pointers);
            return Ok(single_blocks(&all));
        }
        let mut runs = extents::collect(&ino.iblock, self.block_size, &mut |p, b| {
            self.read_phys_block(p, b)
        })?;
        let nodes = extents::index_blocks(&ino.iblock, self.block_size, &mut |p, b| {
            self.read_phys_block(p, b)
        })?;
        runs.extend(single_blocks(&nodes));
        Ok(runs)
    }

    // ================= guards (pure) =================

    /// Names may only be added to a directory that is neither immutable nor
    /// case-insensitive (this writer compares names byte by byte).
    pub(crate) fn check_can_add(dir: &Inode) -> Result<()> {
        if dir.flags & FLAG_IMMUTABLE != 0 {
            return Err(FsError::WriteRefused(
                "the folder is marked immutable".into(),
            ));
        }
        Ok(())
    }

    /// In a folder that ignores case, a name that folds to an existing one
    /// (Unicode 12.1 rules, as the kernel) is a collision.
    pub(crate) fn check_name_free(&self, dir: &Inode, name: &str, except: u32) -> Result<()> {
        if dir.flags & FLAG_CASEFOLD == 0 {
            return Ok(());
        }
        for (ino, other) in self.list_dir_ino(dir)? {
            if (except == 0 || ino != except) && super::casefold::same(&other, name) {
                return Err(FsError::WriteRefused(format!("'{}' already exists", other)));
            }
        }
        Ok(())
    }

    pub(crate) fn check_can_remove(dir: &Inode, target: &Inode) -> Result<()> {
        Self::check_can_add(dir)?;
        if dir.flags & FLAG_APPEND != 0 {
            return Err(FsError::WriteRefused(
                "the folder is marked append-only".into(),
            ));
        }
        Self::check_can_change(target)
    }

    pub(crate) fn check_can_change(target: &Inode) -> Result<()> {
        if target.flags & FLAG_IMMUTABLE != 0 {
            return Err(FsError::WriteRefused("the file is marked immutable".into()));
        }
        if target.flags & FLAG_APPEND != 0 {
            return Err(FsError::WriteRefused(
                "the file is marked append-only".into(),
            ));
        }
        Ok(())
    }

    /// Walks a whole tree before a recursive delete, so that a refusal comes
    /// before the first file is gone.
    fn check_tree_removable(&self, dir: &Inode, depth: u32) -> Result<()> {
        if depth > 256 {
            return Err(FsError::Corrupt("directory tree too deep".into()));
        }
        for (cino, cname) in self.list_dir_ino(dir)? {
            if cname == "." || cname == ".." {
                continue;
            }
            let child = self.read_inode(cino)?;
            Self::check_can_remove(dir, &child)?;
            self.blocks_to_free(&child)?;
            if child.is_dir() {
                self.check_tree_removable(&child, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Drops one reference to the external attribute block of an inode that
    /// is going away; the block is freed with the last reference.
    pub(crate) fn release_attr_block(&mut self, ino: &Inode) -> Result<()> {
        if ino.file_acl == 0 {
            return Ok(());
        }
        let block = ino.file_acl;
        let mut data = vec![0u8; self.block_size as usize];
        self.read_phys_block(block, &mut data)?;
        if util::le32(&data, 0) != 0xEA02_0000 {
            return Err(FsError::Corrupt("bad extended attribute block".into()));
        }
        let refs = util::le32(&data, 4);
        if refs <= 1 {
            // The values kept in inodes of their own lose this reference.
            for (_, inum, _) in crate::fs_ext4::meta::entry_refs(&data, 32, 0)? {
                self.ea_change_refs(inum, -1)?;
            }
            return self.commit_free(&single_blocks(&[block]));
        }
        util::put32(&mut data, 4, refs - 1);
        if self.meta_csum() {
            util::put32(&mut data, 0x10, 0);
            let c = util::crc32c_raw(
                util::crc32c_raw(self.checksum_seed(), &block.to_le_bytes()),
                &data,
            );
            util::put32(&mut data, 0x10, c);
        }
        self.write_phys(block, &data)
    }

    /// Drops the references of an inode that goes away to the values kept in
    /// inodes of their own (the ones in the inode itself; the block's are
    /// dropped by `release_attr_block`).
    pub(crate) fn release_body_refs(&mut self, ino: &Inode) -> Result<()> {
        for (_, inum, _) in self.body_refs(ino)? {
            self.ea_change_refs(inum, -1)?;
        }
        Ok(())
    }

    /// Adds `delta` to the reference count of an inode that holds an
    /// attribute value; with the last reference gone the inode is freed.
    pub(crate) fn ea_change_refs(&mut self, number: u32, delta: i64) -> Result<()> {
        let mut inode = self.read_inode(number)?;
        if inode.flags & FLAG_EA_INODE == 0 {
            return Err(FsError::Corrupt(
                "an attribute value points at an inode that is not one".into(),
            ));
        }
        // The count is split in two: the high half in the change time, the
        // low half in the version.
        let held = (u64::from(util::le32(&inode.raw, 0x0C)) << 32)
            | u64::from(util::le32(&inode.raw, 0x24));
        let now = i128::from(held) + i128::from(delta);
        if now <= 0 {
            let runs = self.blocks_to_free(&inode)?;
            if !runs.is_empty() {
                self.commit_free(&runs)?;
            }
            self.blank_inode(&mut inode)?;
            return self.commit_inode_free(number);
        }
        util::put32(&mut inode.raw, 0x0C, (now >> 32) as u32);
        util::put32(&mut inode.raw, 0x24, now as u32);
        self.write_inode_full(&mut inode)
    }

    /// Stores `value` in an inode of its own, with one reference. Returns the
    /// inode number and the hash of the value (what entries point at).
    pub(crate) fn make_value_inode(&mut self, near: u32, value: &[u8]) -> Result<(u32, u32)> {
        self.want_extents()?;
        let len = value.len() as u64;
        let need = len.div_ceil(self.block_size);
        let csum = self.meta_csum();
        // A volume without extents keeps the value in a block-mapped inode.
        let mapped = !self.has_extents;
        let mut tree = if mapped {
            blockmap::pointer_blocks(need, self.block_size)? as usize
        } else {
            0
        };
        let (plan, nodes, runs) = loop {
            let (plan, nodes, runs) = self.plan_content(need, tree, near)?;
            if mapped {
                break (plan, nodes, runs);
            }
            let needed = extents::nodes_needed(runs.len(), self.block_size, csum);
            if needed <= tree {
                break (plan, nodes, runs);
            }
            tree = needed;
        };
        let mut reader: &[u8] = value;
        self.write_data(&runs, len, &mut reader, None)?;
        let (group, bit, number) = self.plan_inode_alloc()?;
        self.commit_alloc(&plan)?;
        self.commit_inode_alloc(group, bit)?;
        let ctx = csum.then(|| (self.checksum_seed(), number, 0));
        let (iblock, blocks) = if mapped {
            blockmap::build(&blockmap::blocks_of(&runs), &nodes, self.block_size)?
        } else {
            extents::build(&runs, &nodes, self.block_size, ctx)?
        };
        for (at, content) in &blocks {
            self.write_phys(*at, content)?;
        }
        let spare = &nodes[blocks.len()..];
        if !spare.is_empty() {
            self.commit_free(&single_blocks(spare))?;
        }
        self.src.flush().map_err(FsError::Io)?;
        let used = plan.total - spare.len() as u64 * self.ratio;
        let hash = util::crc32c_raw(self.checksum_seed(), value);
        let mut inode = self.new_inode(number);
        inode.patch_mode(0o100600);
        inode.patch_links(1);
        inode.patch_flags(if mapped { FLAG_EA_INODE } else { FLAG_EXTENTS | FLAG_EA_INODE });
        inode.patch_size(len);
        inode.patch_blocks_512(used * self.block_size / 512);
        inode.patch_iblock(&iblock);
        // The hash of the value rides in the access time, the reference
        // count (one) in the version.
        inode.patch_times(hash, now_secs(), 0);
        util::put32(&mut inode.raw, 0x24, 1);
        self.write_inode_full(&mut inode)?;
        Ok((number, hash))
    }

    // ================= plans (pure) =================

    /// Whether block `index` of the descriptor table is placed by meta_bg.
    fn in_meta_bg(&self, index: u64) -> bool {
        self.sb.features.incompat & INCOMPAT_META_BG != 0
            && index >= u64::from(util::le32(&self.sb.raw, 0x104))
    }

    /// Whether group `g` holds a copy of the superblock and descriptors.
    fn has_super_copy(&self, g: u32) -> bool {
        crate::fs_ext4::super_::has_super_copy(&self.sb, u64::from(g))
    }

    /// The block bitmap of a group. One that mkfs never wrote is worked out:
    /// superblock copies, every bitmap and inode table that lies in the group
    /// and the bits past its end are taken.
    pub(crate) fn block_bitmap_of(&self, g: u32) -> Result<Vec<u8>> {
        if self.groups[g as usize].flags() & BG_BLOCK_UNINIT == 0 {
            return self.read_group_block_bitmap(g);
        }
        let bpg = self.sb.blocks_per_group;
        let ratio = self.ratio;
        let start = u64::from(self.sb.first_data_block) + u64::from(g) * bpg;
        let end = (start + bpg).min(self.sb.blocks_count);
        let mut bmp = vec![0u8; self.block_size as usize];
        // One bit per cluster: a cluster is taken when any block of it is.
        let mut take = |from: u64, count: u64| {
            for b in from.max(start)..(from + count).min(end) {
                let bit = ((b - start) / ratio) as usize;
                bmp[bit / 8] |= 1 << (bit % 8);
            }
        };
        let per_block = self.block_size / self.groups[0].raw.len() as u64;
        let super_here = self.has_super_copy(g);
        if self.in_meta_bg(u64::from(g) / per_block) {
            if super_here {
                take(start, 1);
            }
            // the first, second and last group of each set keep the block
            let place = u64::from(g) % per_block;
            if place == 0 || place == 1 || place == per_block - 1 {
                take(start + u64::from(super_here), 1);
            }
        } else if super_here {
            let mut descriptors = (self.groups.len() as u64).div_ceil(per_block);
            if self.sb.features.incompat & INCOMPAT_META_BG != 0 {
                descriptors = descriptors.min(u64::from(util::le32(&self.sb.raw, 0x104)));
            }
            let reserved = u64::from(util::le16(&self.sb.raw, 0xCE));
            take(start, 1 + descriptors + reserved);
        }
        let table =
            (self.sb.inodes_per_group * u64::from(self.sb.inode_size)).div_ceil(self.block_size);
        for gd in &self.groups {
            take(gd.block_bitmap, 1);
            take(gd.inode_bitmap, 1);
            take(gd.inode_table, table);
        }
        for bit in (end - start).div_ceil(ratio)..(self.block_size * 8) {
            bmp[(bit / 8) as usize] |= 1 << (bit % 8);
        }
        Ok(bmp)
    }

    /// Sectors a unit of allocation takes in an inode's count: a block, or a
    /// whole cluster on a volume with `bigalloc`.
    pub(crate) fn unit_sectors(&self) -> u64 {
        self.ratio * self.block_size / 512
    }

    /// Allocation plan for `n` units (blocks; clusters on a volume with
    /// `bigalloc`): the free runs of the groups in order, starting from the
    /// preferred one. Writes nothing. The runs count blocks.
    pub(crate) fn plan_alloc(&self, n: u64, prefer_group: u32) -> Result<BlockAlloc> {
        let ratio = self.ratio;
        let mut plan = BlockAlloc {
            runs: Vec::new(),
            bits: BTreeMap::new(),
            total: n * ratio,
        };
        let fdb = u64::from(self.sb.first_data_block);
        let bpg = self.sb.blocks_per_group;
        let ngroups = self.groups.len() as u32;
        let mut remaining = n;
        let mut logical = 0u64;
        for step in 0..ngroups {
            if remaining == 0 {
                break;
            }
            let g = (prefer_group % ngroups + step) % ngroups;
            if self.groups[g as usize].free_blocks == 0 {
                continue;
            }
            let bmp = self.block_bitmap_of(g)?;
            let inside = (bpg.min(self.sb.blocks_count - fdb - u64::from(g) * bpg)).div_ceil(ratio);
            let free = |bit: u64| bmp[(bit / 8) as usize] & (1 << (bit % 8)) == 0;
            let longest = (u64::from(extents::MAX_LEN) / ratio).max(1);
            let mut bit = 0u64;
            while bit < inside && remaining > 0 {
                if !free(bit) {
                    bit += 1;
                    continue;
                }
                let from = bit;
                while bit < inside && free(bit) && bit - from < remaining.min(longest) {
                    bit += 1;
                }
                let len = (bit - from) * ratio;
                plan.runs.push(ExtentRun {
                    eb: logical,
                    phys: fdb + u64::from(g) * bpg + from * ratio,
                    len: len as u32,
                    uninit: false,
                });
                plan.bits.entry(g).or_default().extend(from..bit);
                logical += len;
                remaining -= bit - from;
            }
        }
        if remaining > 0 {
            return Err(FsError::WriteRefused(format!(
                "insufficient space in the filesystem: {} blocks missing",
                remaining * ratio
            )));
        }
        plan.runs = extents::merge(&plan.runs);
        Ok(plan)
    }

    /// Room for a file's content (`data` blocks) and `tree` nodes of its
    /// extent tree: the plan, the blocks of the nodes and the runs of the
    /// content (numbered from logical block 0). On a volume with `bigalloc`
    /// every node takes a whole cluster of its own and the content takes
    /// whole clusters, the last one partly.
    pub(crate) fn plan_content(
        &self,
        data: u64,
        tree: usize,
        prefer: u32,
    ) -> Result<(BlockAlloc, Vec<u64>, Vec<ExtentRun>)> {
        let ratio = self.ratio;
        if ratio == 1 {
            let plan = self.plan_alloc(data + tree as u64, prefer)?;
            let (nodes, runs) = take_nodes(&plan.runs, tree);
            return Ok((plan, nodes, runs));
        }
        let plan = self.plan_alloc(data.div_ceil(ratio) + tree as u64, prefer)?;
        let mut units = Vec::new();
        for r in &plan.runs {
            let mut at = r.phys;
            while at < r.phys + u64::from(r.len) {
                units.push(at);
                at += ratio;
            }
        }
        let (nodes, rest) = units.split_at(tree.min(units.len()));
        let mut runs: Vec<ExtentRun> = Vec::new();
        let mut left = data;
        let mut eb = 0u64;
        for &phys in rest {
            let take = left.min(ratio);
            if take == 0 {
                break;
            }
            match runs.last_mut() {
                Some(last)
                    if last.phys + u64::from(last.len) == phys
                        && u64::from(last.len) + take <= u64::from(extents::MAX_LEN)
                        && u64::from(last.len) % ratio == 0 =>
                {
                    last.len += take as u32;
                }
                _ => runs.push(ExtentRun {
                    eb,
                    phys,
                    len: take as u32,
                    uninit: false,
                }),
            }
            eb += take;
            left -= take;
        }
        Ok((plan, nodes.to_vec(), runs))
    }

    /// The inode bitmap of a group; one never used is empty but for the bits
    /// past the last inode.
    pub(crate) fn inode_bitmap_of(&self, g: u32) -> Result<Vec<u8>> {
        if self.groups[g as usize].flags() & BG_INODE_UNINIT == 0 {
            return self.read_group_inode_bitmap(g);
        }
        let mut bmp = vec![0u8; self.block_size as usize];
        for bit in self.sb.inodes_per_group..self.block_size * 8 {
            bmp[(bit / 8) as usize] |= 1 << (bit % 8);
        }
        Ok(bmp)
    }

    /// Inode allocation plan: the first free bit (>= s_first_ino).
    pub(crate) fn plan_inode_alloc(&self) -> Result<(u32, u64, u32)> {
        let ipg = self.sb.inodes_per_group;
        let first_ino = self.sb.first_ino.max(11) as u64;
        for g in 0..self.groups.len() as u32 {
            if self.groups[g as usize].free_inodes == 0 {
                continue;
            }
            let bmp = self.inode_bitmap_of(g)?;
            for bit in 0..ipg {
                let ino = g as u64 * ipg + bit + 1;
                if ino < first_ino || ino > self.sb.inodes_count {
                    continue;
                }
                let used = (bmp[(bit / 8) as usize] >> (bit % 8)) & 1;
                if used == 0 {
                    return Ok((g, bit, ino as u32));
                }
            }
        }
        Err(FsError::WriteRefused(
            "no free inodes in the filesystem".into(),
        ))
    }

    // ================= commits =================

    pub(crate) fn commit_alloc(&mut self, plan: &BlockAlloc) -> Result<()> {
        let meta = self.meta_csum();
        let seed = self.checksum_seed();
        let bmp_size = (self.sb.blocks_per_group / self.ratio / 8) as usize;
        let groups_bits: Vec<(u32, Vec<u64>)> =
            plan.bits.iter().map(|(k, v)| (*k, v.clone())).collect();
        for (g, bits) in groups_bits {
            let mut bmp = self.block_bitmap_of(g)?;
            for &bit in &bits {
                bmp[(bit / 8) as usize] |= 1 << (bit % 8);
            }
            let gd = &mut self.groups[g as usize];
            gd.set_flags(gd.flags() & !BG_BLOCK_UNINIT);
            gd.set_free_blocks(gd.free_blocks - bits.len() as u32);
            if meta {
                let c = util::crc32c_raw(seed, &bmp[..bmp_size]);
                gd.set_block_bitmap_csum(c);
            }
            let bphys = gd.block_bitmap;
            self.src
                .write_at(self.base + bphys * self.block_size, &bmp)
                .map_err(FsError::Io)?;
            self.write_gd(g)?;
        }
        self.d_alloc_blocks += plan.total as i64;
        Ok(())
    }

    pub(crate) fn commit_free(&mut self, runs: &[ExtentRun]) -> Result<()> {
        let meta = self.meta_csum();
        let seed = self.checksum_seed();
        let ratio = self.ratio;
        let bmp_size = (self.sb.blocks_per_group / ratio / 8) as usize;
        let fdb = self.sb.first_data_block as u64;
        let bpg = self.sb.blocks_per_group;
        // Blocks of one cluster free it once.
        let mut bits: BTreeMap<u32, std::collections::BTreeSet<u64>> = BTreeMap::new();
        for r in runs {
            for b in 0..r.len as u64 {
                let phys = r.phys + b;
                let g = self.group_of_block(phys)?;
                bits.entry(g)
                    .or_default()
                    .insert((phys - fdb - g as u64 * bpg) / ratio);
            }
        }
        let total: u64 = bits.values().map(|s| s.len() as u64 * ratio).sum();
        let groups_bits: Vec<(u32, Vec<u64>)> = bits
            .into_iter()
            .map(|(g, set)| (g, set.into_iter().collect()))
            .collect();
        for (g, gbits) in groups_bits {
            let mut bmp = self.read_group_block_bitmap(g)?;
            for &bit in &gbits {
                bmp[(bit / 8) as usize] &= !(1 << (bit % 8));
            }
            let gd = &mut self.groups[g as usize];
            gd.set_free_blocks(gd.free_blocks + gbits.len() as u32);
            if meta {
                let c = util::crc32c_raw(seed, &bmp[..bmp_size]);
                gd.set_block_bitmap_csum(c);
            }
            let bphys = gd.block_bitmap;
            self.src
                .write_at(self.base + bphys * self.block_size, &bmp)
                .map_err(FsError::Io)?;
            self.write_gd(g)?;
        }
        self.d_free_blocks += total as i64;
        Ok(())
    }

    pub(crate) fn commit_inode_alloc(&mut self, g: u32, bit: u64) -> Result<()> {
        let meta = self.meta_csum();
        let seed = self.checksum_seed();
        let mut bmp = self.inode_bitmap_of(g)?;
        bmp[(bit / 8) as usize] |= 1 << (bit % 8);
        let ipg = self.sb.inodes_per_group;
        let gd = &mut self.groups[g as usize];
        let fresh = gd.flags() & BG_INODE_UNINIT != 0;
        gd.set_flags(gd.flags() & !BG_INODE_UNINIT);
        if fresh {
            gd.set_itable_unused(ipg as u32);
        }
        gd.set_free_inodes(gd.free_inodes - 1);
        // the unused-inodes watermark at the end of the table can only decrease
        gd.set_itable_unused(gd.itable_unused.min((ipg - bit - 1) as u32));
        if meta {
            let c = util::crc32c_raw(seed, &bmp[..(ipg / 8) as usize]);
            gd.set_inode_bitmap_csum(c);
        }
        let bphys = gd.inode_bitmap;
        self.src
            .write_at(self.base + bphys * self.block_size, &bmp)
            .map_err(FsError::Io)?;
        self.write_gd(g)?;
        self.d_alloc_inodes += 1;
        Ok(())
    }

    pub(crate) fn commit_inode_free(&mut self, ino: u32) -> Result<()> {
        let meta = self.meta_csum();
        let seed = self.checksum_seed();
        let g = self.group_of_ino(ino)?;
        let bit = (ino as u64 - 1) % self.sb.inodes_per_group;
        let mut bmp = self.read_group_inode_bitmap(g)?;
        bmp[(bit / 8) as usize] &= !(1 << (bit % 8));
        let gd = &mut self.groups[g as usize];
        gd.set_free_inodes(gd.free_inodes + 1);
        if meta {
            let c = util::crc32c_raw(seed, &bmp[..(self.sb.inodes_per_group / 8) as usize]);
            gd.set_inode_bitmap_csum(c);
        }
        let bphys = gd.inode_bitmap;
        self.src
            .write_at(self.base + bphys * self.block_size, &bmp)
            .map_err(FsError::Io)?;
        self.write_gd(g)?;
        self.d_free_inodes += 1;
        Ok(())
    }

    // ================= directory helpers =================

    pub(crate) fn dir_block_at(&self, dir: &Inode, b: u64) -> Result<(u64, Vec<u8>)> {
        match self.resolve_logical(dir, b)? {
            extents::Hit::Data(p) => {
                let mut buf = vec![0u8; self.block_size as usize];
                self.read_phys_block(p, &mut buf)?;
                Ok((p, buf))
            }
            _ => Err(FsError::Corrupt(format!(
                "block {} of directory {} is missing",
                b, dir.number
            ))),
        }
    }

    pub(crate) fn entry_bytes(&self, name: &str, ino: u32, ftype: u8, rec_len: usize) -> Vec<u8> {
        self.entry_bytes_raw(name.as_bytes(), ino, ftype, rec_len)
    }

    /// The name as it is stored in `dir`: the bytes themselves, or their
    /// ciphertext in an encrypted folder (whose "." and ".." stay plain).
    pub(crate) fn stored_name(&self, dir: &Inode, name: &str) -> Result<Vec<u8>> {
        if !self.is_encrypted(dir) || name == "." || name == ".." {
            return Ok(name.as_bytes().to_vec());
        }
        let (_, fc) = self.fscrypt_dir_writer(dir)?;
        fc.encrypt_name(name.as_bytes(), 255).ok_or_else(|| {
            FsError::WriteRefused("the name is too long once encrypted".into())
        })
    }

    /// Like `stored_name`, for taking an entry out. A placeholder name
    /// (`<encrypted name ...>`, what a locked folder shows) names the entry
    /// whose stored bytes it was made from, so it can be removed without the
    /// key: nothing in the removal needs the plain name.
    pub(crate) fn stored_name_for_removal(&self, dir: &Inode, name: &str) -> Result<Vec<u8>> {
        if self.is_encrypted(dir) && crate::fs_crypt::is_nokey_name(name) {
            return self
                .raw_dir_names(dir)?
                .into_iter()
                .find(|(_, raw)| crate::fs_crypt::nokey_name(raw) == name)
                .map(|(_, raw)| raw)
                .ok_or_else(|| FsError::NotFound(name.to_string()));
        }
        self.stored_name(dir, name)
    }

    pub(crate) fn entry_bytes_raw(
        &self,
        nb: &[u8],
        ino: u32,
        ftype: u8,
        rec_len: usize,
    ) -> Vec<u8> {
        self.entry_bytes_hashed(nb, ino, ftype, rec_len, None)
    }

    /// Smallest `rec_len` of an entry named `nb` in `dir`: the name rounded
    /// up to 4 bytes after the 8-byte header, plus 8 bytes for the hash in a
    /// folder that keeps it with the entry. "." and ".." and an empty entry
    /// never carry one.
    pub(crate) fn min_rec_len(&self, dir: &Inode, nb: &[u8]) -> usize {
        let base = util::align4(8 + nb.len());
        if self.hash_in_dirent(dir) && !nb.is_empty() && nb != b"." && nb != b".." {
            base + 8
        } else {
            base
        }
    }

    /// An entry that may carry the hash and minor hash of its name right
    /// after the name, at the next 4-byte boundary.
    pub(crate) fn entry_bytes_hashed(
        &self,
        nb: &[u8],
        ino: u32,
        ftype: u8,
        rec_len: usize,
        hashes: Option<(u32, u32)>,
    ) -> Vec<u8> {
        // Without "filetype" the byte belongs to the name length.
        let ftype = if self.sb.features.incompat & INCOMPAT_FILETYPE != 0 {
            ftype
        } else {
            0
        };
        let mut v = vec![0u8; rec_len];
        util::put32(&mut v, 0, ino);
        util::put16(&mut v, 4, rec_len as u16);
        v[6] = nb.len() as u8;
        v[7] = ftype;
        v[8..8 + nb.len()].copy_from_slice(nb);
        if let Some((h, m)) = hashes {
            let at = util::align4(8 + nb.len());
            v[at..at + 4].copy_from_slice(&h.to_le_bytes());
            v[at + 4..at + 8].copy_from_slice(&m.to_le_bytes());
        }
        v
    }

    /// Drops the directory htree index (EXT4_INDEX_FL) before modifying it.
    /// A linear dir is always valid. With metadata_csum the index blocks
    /// carry another kind of checksum, so they are rewritten as ordinary
    /// directory blocks (the checker can rebuild the index: `e2fsck -D`).
    pub(crate) fn downgrade_index(&mut self, dir: &mut Inode) -> Result<()> {
        let indexed = dir.flags & FLAG_INDEX != 0;
        if indexed {
            let now = now_secs();
            dir.patch_flags(dir.flags & !FLAG_INDEX);
            dir.patch_times(dir.atime, now, now);
        }
        self.write_inode_full(dir)?;
        let Some(limit) = self.dir_tail_start() else {
            return Ok(());
        };
        if !indexed {
            return Ok(());
        }
        let bs = self.block_size as usize;
        let generation = util::le32(&dir.raw, 0x64);
        for b in 0..dir.size.div_ceil(self.block_size) {
            let (phys, mut data) = self.dir_block_at(dir, b)?;
            // The root is the first block of an indexed folder, whatever its
            // last bytes look like: the kernel makes it out of a linear block
            // and leaves that block's old tail behind, past the index.
            let node = b != 0 && util::le32(&data, 0) == 0 && util::le16(&data, 4) as usize == bs;
            if b != 0 && !node {
                continue; // a leaf: an ordinary directory block already
            }
            if b == 0 {
                // The root: "." (12 bytes), then ".." up to the tail.
                util::put16(&mut data, 16, (limit - 12) as u16);
                data[24..].fill(0);
            } else {
                // An interior index node: one empty entry.
                data.fill(0);
                util::put16(&mut data, 4, limit as u16);
            }
            self.update_dir_tail(&mut data, dir.number, generation);
            self.write_phys(phys, &data)?;
        }
        Ok(())
    }

    pub(crate) fn insert_entry(
        &mut self,
        dir: &mut Inode,
        name: &str,
        ino: u32,
        ftype: u8,
    ) -> Result<()> {
        let bs = self.block_size as usize;
        self.uninline(dir)?;
        let name_v = self.stored_name(dir, name)?;
        let name_b: &[u8] = &name_v;
        if name_b.len() > 255 {
            return Err(FsError::Unsupported("name longer than 255 bytes".into()));
        }
        let need = self.min_rec_len(dir, name_b);
        let hashes = if self.hash_in_dirent(dir) {
            Some(self.dirent_hash(dir, name)?)
        } else {
            None
        };
        if dir.flags & FLAG_INDEX != 0 {
            if self.insert_indexed(dir, name_b, ino, ftype)? {
                self.write_inode_full(dir)?;
                return Ok(());
            }
            self.downgrade_index(dir)?;
        } else {
            self.write_inode_full(dir)?;
        }
        let tail_start = self.dir_tail_start();
        let limit = tail_start.unwrap_or(bs);
        // 1) try to reuse the slack of the last real entry of each block
        let nblocks = dir.size.div_ceil(self.block_size);
        for b in 0..nblocks {
            let (phys, mut data) = self.dir_block_at(dir, b)?;
            if tail_start.is_some() && !Self::block_has_tail(&data, tail_start.unwrap()) {
                continue; // block without a tail in a csum fs: leave it alone
            }
            let mut p = 0usize;
            let mut last_off = None;
            while p + 8 <= limit {
                let rec = util::le16(&data, p + 4) as usize;
                if rec < 8 || p + rec > limit {
                    break;
                }
                last_off = Some(p);
                p += rec;
            }
            let lo = match last_off {
                Some(v) if p == limit => v,
                _ => continue,
            };
            let last_rec = util::le16(&data, lo + 4) as usize;
            let last_name_len = data[lo + 6] as usize;
            let last_min = self
                .min_rec_len(dir, &data[lo + 8..lo + 8 + last_name_len.min(limit - lo - 8)])
                .max(8);
            if last_min > last_rec {
                continue;
            }
            let slack = last_rec - last_min;
            if need <= slack {
                let new_off = lo + last_min;
                let new_rec = limit - new_off;
                util::put16(&mut data, lo + 4, last_min as u16);
                let e = self.entry_bytes_hashed(name_b, ino, ftype, new_rec, hashes);
                data[new_off..new_off + new_rec].copy_from_slice(&e);
                if tail_start.is_some() {
                    self.update_dir_tail(&mut data, dir.number, util::le32(&dir.raw, 0x64));
                }
                self.write_phys(phys, &data)?;
                return Ok(());
            }
        }
        // 2) grow the directory with a new block
        let (_, phys) = self.append_dir_block(dir)?;
        let mut nb = vec![0u8; bs];
        let e = self.entry_bytes_hashed(name_b, ino, ftype, limit, hashes);
        nb[..e.len()].copy_from_slice(&e);
        self.update_dir_tail(&mut nb, dir.number, util::le32(&dir.raw, 0x64));
        self.write_phys(phys, &nb)
    }

    /// Gives the folder one more block and returns (logical, volume block);
    /// the caller writes its content.
    pub(crate) fn append_dir_block(&mut self, dir: &mut Inode) -> Result<(u64, u64)> {
        let logical = dir.size / self.block_size;
        if dir.flags & FLAG_EXTENTS == 0 {
            // clusters have no block map: the folder gets an extent tree
            if self.ratio == 1 {
                return Ok((logical, self.grow_mapped_dir(dir)?));
            }
            self.dir_to_extents(dir)?;
        }
        let old_runs = extents::collect(&dir.iblock, self.block_size, &mut |p, b| {
            self.read_phys_block(p, b)
        })?;
        let old_nodes = extents::index_blocks(&dir.iblock, self.block_size, &mut |p, b| {
            self.read_phys_block(p, b)
        })?;
        let csum = self.meta_csum();
        let nodes = extents::nodes_needed(old_runs.len() + 1, self.block_size, csum);
        // With bigalloc the next block may lie in a cluster the folder owns.
        let ratio = self.ratio;
        let room = if ratio > 1 && logical % ratio != 0 {
            match self.resolve_logical(dir, logical - 1)? {
                extents::Hit::Data(p) => Some(p + 1),
                _ => None,
            }
        } else {
            None
        };
        let units = nodes as u64 + u64::from(room.is_none());
        let plan = self.plan_alloc(units, self.group_of_ino(dir.number)?)?;
        let mut free: Vec<u64> = if ratio == 1 {
            plan.runs
                .iter()
                .flat_map(|r| r.phys..r.phys + u64::from(r.len))
                .collect()
        } else {
            plan.runs
                .iter()
                .flat_map(|r| (r.phys..r.phys + u64::from(r.len)).step_by(ratio as usize))
                .collect()
        };
        let data_phys = match room {
            Some(p) => p,
            None => free
                .pop()
                .ok_or_else(|| FsError::Corrupt("empty allocation".into()))?,
        };
        self.commit_alloc(&plan)?;
        let mut new_runs = old_runs;
        new_runs.push(ExtentRun {
            eb: dir.size / self.block_size,
            phys: data_phys,
            len: 1,
            uninit: false,
        });
        let new_runs = extents::merge(&new_runs);
        let csum_ctx = if self.meta_csum() {
            Some((self.checksum_seed(), dir.number, util::le32(&dir.raw, 0x64)))
        } else {
            None
        };
        let (ib, blocks) = extents::build(&new_runs, &free, self.block_size, csum_ctx)?;
        for (at, content) in &blocks {
            self.write_phys(*at, content)?;
        }
        // Merging may leave a reserved block without use.
        let spare = &free[blocks.len()..];
        if !spare.is_empty() {
            self.commit_free(&single_blocks(spare))?;
        }
        dir.patch_iblock(&ib);
        dir.patch_size(dir.size + self.block_size);
        let sectors = self.unit_sectors();
        let added = u64::from(room.is_none()) + blocks.len() as u64;
        dir.patch_blocks_512(
            (dir.blocks_512 + added * sectors).saturating_sub(old_nodes.len() as u64 * sectors),
        );
        self.write_inode_full(dir)?;
        // The previous tree nodes were replaced by the new one.
        if !old_nodes.is_empty() {
            self.commit_free(&single_blocks(&old_nodes))?;
        }
        Ok((logical, data_phys))
    }

    /// A folder with the old block map gets one more block.
    fn grow_mapped_dir(&mut self, dir: &mut Inode) -> Result<u64> {
        let old = self.block_map_of(dir)?;
        let count = old.data.len() as u64 + 1;
        if count != dir.size / self.block_size + 1 {
            return Err(FsError::Corrupt("directory with holes".into()));
        }
        let need = blockmap::pointer_blocks(count, self.block_size)?;
        let plan = self.plan_alloc(1 + need, self.group_of_ino(dir.number)?)?;
        let mut free = blockmap::blocks_of(&plan.runs);
        let phys = free
            .pop()
            .ok_or_else(|| FsError::Corrupt("empty allocation".into()))?;
        self.commit_alloc(&plan)?;
        let mut data = old.data;
        data.push(phys);
        let iblock = self.rebuild_map(&data, &free)?;
        dir.patch_iblock(&iblock);
        dir.patch_size(dir.size + self.block_size);
        let sectors = self.block_size / 512;
        dir.patch_blocks_512(
            (dir.blocks_512 + (1 + need) * sectors)
                .saturating_sub(old.pointers.len() as u64 * sectors),
        );
        self.write_inode_full(dir)?;
        if !old.pointers.is_empty() {
            self.commit_free(&single_blocks(&old.pointers))?;
        }
        Ok(phys)
    }

    pub(crate) fn delete_entry(&mut self, dir: &mut Inode, name: &str) -> Result<()> {
        self.uninline(dir)?;
        let bs = self.block_size as usize;
        let name_v = self.stored_name_for_removal(dir, name)?;
        let name_b: &[u8] = &name_v;
        self.write_inode_full(dir)?;
        let tail_start = self.dir_tail_start();
        let limit = tail_start.unwrap_or(bs);
        let nblocks = dir.size.div_ceil(self.block_size);
        for b in 0..nblocks {
            let (phys, mut data) = self.dir_block_at(dir, b)?;
            if tail_start.is_some() && !Self::block_has_tail(&data, tail_start.unwrap()) {
                continue;
            }
            let mut p = 0usize;
            let mut prev_off: Option<usize> = None;
            let mut found: Option<usize> = None;
            while p + 8 <= limit {
                let rec = util::le16(&data, p + 4) as usize;
                if rec < 8 || p + rec > limit {
                    break;
                }
                let nl = data[p + 6] as usize;
                let ino_here = util::le32(&data, p);
                if ino_here != 0 && nl == name_b.len() && &data[p + 8..p + 8 + nl] == name_b {
                    found = Some(p);
                    break;
                }
                prev_off = Some(p);
                p += rec;
            }
            if let Some(off) = found {
                let rec = util::le16(&data, off + 4) as usize;
                match prev_off {
                    Some(po) => {
                        let prev_rec = util::le16(&data, po + 4) as usize;
                        util::put16(&mut data, po + 4, (prev_rec + rec) as u16);
                    }
                    None => {
                        util::put32(&mut data, off, 0);
                        data[off + 7] = 0;
                    }
                }
                if tail_start.is_some() {
                    self.update_dir_tail(&mut data, dir.number, util::le32(&dir.raw, 0x64));
                }
                self.write_phys(phys, &data)?;
                return Ok(());
            }
        }
        Err(FsError::NotFound(name.into()))
    }

    // ================= public operations =================

    /// Creates or replaces `path` with the contents `data`.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_from(path, data.len() as u64, &mut &*data)
    }

    /// Creates or replaces `path` with `len` bytes read from `data`, a piece
    /// at a time.
    pub fn write_from(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        self.atomic(|fs| fs.write_from_in(path, len, data))
    }

    /// Writes `data` at byte `offset` of the existing file `path`, growing it
    /// (zeros in between) when the range ends past its size. Blocks of an
    /// encrypted file are enciphered with the tweak of their own number, so
    /// the range may start and end anywhere. Like every write of this
    /// engine the new content goes to free blocks and is switched in as one
    /// transaction: a cut leaves the old file or the new one.
    pub fn write_range(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.atomic(|fs| fs.write_range_in(path, offset, data))
    }

    fn write_range_in(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        let (dir_ino, name) = self.lookup_parent(path)?;
        let dir = self.read_inode(dir_ino)?;
        let ino = self
            .find_in_dir(&dir, &name)?
            .ok_or_else(|| FsError::NotFound(name.clone()))?;
        let old = self.read_inode(ino)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| FsError::WriteRefused("the range is past the largest file".into()))?;
        self.write_content_in(path, old.size.max(end), Source::Patch { offset, data })
    }

    fn write_from_in(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        self.write_content_in(path, len, Source::Stream(data))
    }

    fn write_content_in(&mut self, path: &str, len: u64, mut source: Source<'_>) -> Result<()> {
        self.want_extents()?;
        let (dir_ino, name) = self.lookup_parent(path)?;
        let mut dir = self.read_inode(dir_ino)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", dir_ino)));
        }
        let existing = self.find_in_dir(&dir, &name)?;
        if existing.is_none() {
            Self::check_can_add(&dir)?;
            self.check_name_free(&dir, &name, 0)?;
        }
        let mut target = match existing {
            Some(ino) => Some(self.replaceable_file(ino)?),
            None => None,
        };
        let runs_old = match &target {
            Some(t) => self.blocks_to_free(t)?,
            None => Vec::new(),
        };
        let need_data = len.div_ceil(self.block_size);
        let prefer = self.group_of_ino(dir.number)?;
        let inode_plan = if existing.is_none() {
            Some(self.plan_inode_alloc()?)
        } else {
            None
        };
        // The content and, when it is fragmented, the extent tree blocks (or
        // the pointer blocks of the old map).
        let csum = self.meta_csum();
        let mapped = !self.has_extents;
        let mut tree = if mapped {
            blockmap::pointer_blocks(need_data, self.block_size)? as usize
        } else {
            0
        };
        if mapped && (need_data + tree as u64) * (self.block_size / 512) > u64::from(u32::MAX) {
            return Err(FsError::WriteRefused(
                "the file is too large for the old block map".into(),
            ));
        }
        let (plan, nodes, data_runs) = loop {
            let (plan, nodes, runs) = self.plan_content(need_data, tree, prefer)?;
            if mapped {
                break (plan, nodes, runs);
            }
            let needed = extents::nodes_needed(runs.len(), self.block_size, csum);
            if needed <= tree {
                break (plan, nodes, runs);
            }
            tree = needed;
        };
        if inode_plan.is_some() {
            // Room for the folder to grow, checked before anything changes.
            self.plan_alloc(plan.total / self.ratio + 4, prefer)?;
        }
        // In an encrypted folder the file is encrypted: with the context it
        // has, or with a new one of the folder's policy.
        let (new_ctx, file_cipher) = match &target {
            Some(t) if self.is_encrypted(t) => (
                None,
                Some(self.fscrypt_writer(t, crate::fs_crypt::Kind::Contents)?.1),
            ),
            Some(_) => (None, None),
            None => match self.child_context(&dir, 0o100644)? {
                Some(c) => {
                    let number = inode_plan.map_or(0, |p| p.2);
                    let fc = self.new_inode_cipher(&c, number, crate::fs_crypt::Kind::Contents)?;
                    (Some(c), Some(fc))
                }
                None => (None, None),
            },
        };
        // The content goes into blocks that are still free: a failure while
        // reading it leaves the volume as it was.
        match &mut source {
            Source::Stream(data) => {
                self.write_data(&data_runs, len, &mut **data, file_cipher.as_ref())?
            }
            Source::Patch { offset, data } => {
                let old = target.as_ref().ok_or_else(|| FsError::NotFound(name.clone()))?;
                let mut patched = Patched {
                    fs: self,
                    old,
                    offset: *offset,
                    patch: data,
                    pos: 0,
                };
                self.write_data(&data_runs, len, &mut patched, file_cipher.as_ref())?
            }
        }
        // commits: allocate, point the inode at the content, and only then
        // free the old blocks
        self.commit_alloc(&plan)?;
        let new_ino = match inode_plan {
            Some((g, bit, ino)) => {
                self.commit_inode_alloc(g, bit)?;
                ino
            }
            None => target.as_ref().unwrap().number,
        };
        let csum_ctx = if csum {
            let gen_n = match &target {
                Some(t) => util::le32(&t.raw, 0x64),
                None => 0,
            };
            Some((self.checksum_seed(), new_ino, gen_n))
        } else {
            None
        };
        let (ib, blocks) = if mapped {
            blockmap::build(&blockmap::blocks_of(&data_runs), &nodes, self.block_size)?
        } else {
            extents::build(&data_runs, &nodes, self.block_size, csum_ctx)?
        };
        for (at, content) in &blocks {
            self.write_phys(*at, content)?;
        }
        let spare = &nodes[blocks.len()..];
        let map_flag = if mapped { 0 } else { FLAG_EXTENTS };
        if !spare.is_empty() {
            self.commit_free(&single_blocks(spare))?;
        }
        if len > 0x7FFF_FFFF && self.sb.features.ro_compat & RO_LARGE_FILE == 0 {
            self.sb.features.ro_compat |= RO_LARGE_FILE;
            util::put32(&mut self.sb.raw, 0x64, self.sb.features.ro_compat);
        }
        self.src.flush().map_err(FsError::Io)?;
        let used = plan.total - spare.len() as u64 * self.ratio;
        self.store_file_inode(&mut dir, &name, &mut target, new_ino, new_ctx.as_ref(), len, used, &ib, map_flag)?;
        if !runs_old.is_empty() {
            self.src.flush().map_err(FsError::Io)?;
            self.commit_free(&runs_old)?;
        }
        self.finish_op()
    }

    /// The file a write replaces, refused when it is a folder, a link, or
    /// sealed; an inline file is moved out to blocks first.
    fn replaceable_file(&mut self, ino: u32) -> Result<Inode> {
        let t = self.read_inode(ino)?;
        if t.is_dir() {
            return Err(FsError::WriteRefused(
                "a directory already exists with this name".into(),
            ));
        }
        if t.is_symlink() {
            return Err(FsError::WriteRefused(
                "a symbolic link already exists with this name; delete it first".into(),
            ));
        }
        Self::check_can_change(&t)?;
        let mut t = t;
        self.uninline(&mut t)?;
        if t.flags & FLAG_VERITY != 0 {
            return Err(FsError::WriteRefused(
                "the file is sealed by fs-verity".into(),
            ));
        }
        Ok(t)
    }

    /// Points the inode at the written content: a new inode and its entry,
    /// or the replaced file's own inode.
    #[allow(clippy::too_many_arguments)]
    fn store_file_inode(
        &mut self,
        dir: &mut Inode,
        name: &str,
        target: &mut Option<Inode>,
        new_ino: u32,
        new_ctx: Option<&crate::fs_crypt::Context>,
        len: u64,
        used: u64,
        ib: &[u8; 60],
        map_flag: u32,
    ) -> Result<()> {
        if target.is_none() {
            let mut ni = self.new_inode(new_ino);
            ni.patch_mode(0o100644);
            ni.patch_links(1);
            ni.patch_flags(
                map_flag
                    | if new_ctx.is_some() {
                        super::inode::FLAG_ENCRYPT
                    } else {
                        0
                    },
            );
            ni.patch_dtime(0);
            ni.patch_size(len);
            ni.patch_blocks_512(used * self.block_size / 512);
            ni.patch_iblock(ib);
            let now = now_secs();
            ni.patch_times(now, now, now);
            self.write_inode_full(&mut ni)?;
            if let Some(c) = new_ctx {
                self.put_context(&mut ni, c)?;
            }
            self.insert_entry(dir, name, new_ino, 1)?;
        } else {
            let t = target.as_mut().unwrap();
            // The attribute block stays with the file and counts as its own.
            let blocks = used + u64::from(t.file_acl != 0) * self.ratio;
            let values = self.value_inode_sectors(t)?;
            t.patch_size(len);
            t.patch_blocks_512(blocks * self.block_size / 512 + values);
            t.patch_iblock(ib);
            t.patch_flags((t.flags & !FLAG_EXTENTS) | map_flag);
            t.patch_dtime(0);
            let now = now_secs();
            t.patch_times(t.atime, now, now);
            self.write_inode_full(t)?;
        }
        Ok(())
    }

    fn write_data(
        &self,
        runs: &[ExtentRun],
        len: u64,
        data: &mut dyn Read,
        enc: Option<&crate::fs_crypt::FileCipher>,
    ) -> Result<()> {
        let bs = self.block_size;
        let mut left = len;
        let mut chunk = vec![0u8; 1 << 20];
        for r in runs {
            let mut at = self.base + r.phys * bs;
            let mut room = u64::from(r.len) * bs;
            let mut logical = u64::from(r.eb);
            while room > 0 && left > 0 {
                let take = (chunk.len() as u64).min(room).min(left) as usize;
                // A long copy keeps the volume marked as in use.
                self.mmp_tick()?;
                data.read_exact(&mut chunk[..take]).map_err(FsError::Io)?;
                // The rest of the last block is zeroed, not left with old data.
                let whole = take.next_multiple_of(bs as usize);
                chunk[take..whole].fill(0);
                if let Some(fc) = enc {
                    for blk in chunk[..whole].chunks_mut(bs as usize) {
                        fc.encrypt_block(logical, blk)
                            .map_err(|e| FsError::Corrupt(format!("encryption failed: {e}")))?;
                        logical += 1;
                    }
                }
                let n = self
                    .src
                    .write_direct(at, &chunk[..whole])
                    .map_err(FsError::Io)?;
                if n < whole {
                    return Err(FsError::Corrupt("short write of data".into()));
                }
                at += whole as u64;
                room -= whole as u64;
                left -= take as u64;
            }
        }
        Ok(())
    }

    /// Creates a new directory.
    pub fn make_dir(&mut self, path: &str) -> Result<()> {
        self.atomic(|fs| fs.make_dir_in(path))
    }

    fn make_dir_in(&mut self, path: &str) -> Result<()> {
        self.want_extents()?;
        let (dir_ino, name) = self.lookup_parent(path)?;
        let mut dir = self.read_inode(dir_ino)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", dir_ino)));
        }
        if self.find_in_dir(&dir, &name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{}' already exists", name)));
        }
        Self::check_can_add(&dir)?;
        self.check_name_free(&dir, &name, 0)?;
        let ctx = self.child_context(&dir, 0o040755)?;
        let ip = self.plan_inode_alloc()?;
        // Its own block plus room for the parent to grow.
        self.plan_alloc(3, self.group_of_ino(dir.number)?)?;
        let bp = self.plan_alloc(1, self.group_of_ino(dir.number)?)?;
        if bp.runs.len() != 1 {
            return Err(FsError::WriteRefused("fragmented block allocation".into()));
        }
        self.commit_inode_alloc(ip.0, ip.1)?;
        self.commit_alloc(&bp)?;
        let data_phys = bp.runs[0].phys;
        let bs = self.block_size as usize;
        // block with ".", ".." and the csum tail (when applicable)
        let limit = self.dir_tail_start().unwrap_or(bs);
        let mut blk = vec![0u8; bs];
        let dot = self.entry_bytes(".", ip.2, 2, 12);
        blk[..12].copy_from_slice(&dot);
        let dotdot = self.entry_bytes("..", dir.number, 2, limit - 12);
        blk[12..12 + dotdot.len()].copy_from_slice(&dotdot);
        self.update_dir_tail(&mut blk, ip.2, 0);
        self.write_phys(data_phys, &blk)?;
        // inode of the new directory
        let mut ni = self.new_inode(ip.2);
        ni.patch_mode(0o040755);
        ni.patch_links(2);
        // A folder inside one that ignores case ignores it too.
        let inherited = dir.flags & FLAG_CASEFOLD;
        let encrypted = if ctx.is_some() {
            super::inode::FLAG_ENCRYPT
        } else {
            0
        };
        ni.patch_flags(inherited | encrypted | if self.has_extents { FLAG_EXTENTS } else { 0 });
        ni.patch_dtime(0);
        ni.patch_size(self.block_size);
        ni.patch_blocks_512(self.unit_sectors());
        let runs = vec![ExtentRun {
            eb: 0,
            phys: data_phys,
            len: 1,
            uninit: false,
        }];
        let ib = if self.has_extents {
            extents::build(&runs, &[], self.block_size, None)?.0
        } else {
            blockmap::build(&[data_phys], &[], self.block_size)?.0
        };
        ni.patch_iblock(&ib);
        let now = now_secs();
        ni.patch_times(now, now, now);
        self.write_inode_full(&mut ni)?;
        if let Some(c) = &ctx {
            self.put_context(&mut ni, c)?;
        }
        // parent: links_count += 1
        dir.patch_links(dir.links + 1);
        self.write_inode_full(&mut dir)?;
        // used_dirs of the group of the new directory
        let g = self.group_of_ino(ip.2)?;
        let ud = self.groups[g as usize].used_dirs;
        self.groups[g as usize].set_used_dirs(ud + 1);
        self.write_gd(g)?;
        // entry in the parent
        self.insert_entry(&mut dir, &name, ip.2, 2)?;
        self.finish_op()
    }

    /// Deletes a file (recursive=false) or a directory recursively.
    /// A folder is emptied one entry at a time, each its own transaction.
    pub fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.assert_writable()?;
        if recursive {
            let (dir_ino, name) = self.lookup_parent(path)?;
            let dir = self.read_inode(dir_ino)?;
            if let Some(ino) = self.find_in_dir(&dir, &name)? {
                let target = self.read_inode(ino)?;
                if target.is_dir() {
                    Self::check_can_remove(&dir, &target)?;
                    self.check_tree_removable(&target, 0)?;
                    let base = path.trim_end_matches('/').to_string();
                    for (_, child) in self.list_dir_ino(&target)? {
                        if child != "." && child != ".." {
                            self.delete(&format!("{base}/{child}"), true)?;
                        }
                    }
                }
            }
        }
        self.atomic(|fs| fs.delete_in(path))
    }

    fn delete_in(&mut self, path: &str) -> Result<()> {
        let (dir_ino, name) = self.lookup_parent(path)?;
        let mut dir = self.read_inode(dir_ino)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", dir_ino)));
        }
        let ino = self
            .find_in_dir(&dir, &name)?
            .ok_or_else(|| FsError::NotFound(name.clone()))?;
        let mut target = self.read_inode(ino)?;
        Self::check_can_remove(&dir, &target)?;
        if target.is_dir() {
            let kids = self.list_dir_ino(&target)?;
            if kids.iter().any(|(_, n)| n != "." && n != "..") {
                return Err(FsError::WriteRefused(
                    "directory is not empty; use recursive deletion".into(),
                ));
            }
            self.rmdir_entry(&mut dir, &name, ino, &mut target)?;
        } else {
            self.unlink_entry(&mut dir, &name, &mut target)?;
        }
        self.finish_op()
    }

    pub(crate) fn unlink_entry(
        &mut self,
        parent: &mut Inode,
        name: &str,
        target: &mut Inode,
    ) -> Result<()> {
        // What to free is read first: a layout this writer cannot walk must
        // refuse before the name is gone.
        let runs = if target.links > 1 {
            Vec::new()
        } else {
            self.blocks_to_free(target)?
        };
        // 1) directory entry first: if it fails, nothing was written
        self.delete_entry(parent, name)?;
        if target.links > 1 {
            // hard link: just decrement
            let now = now_secs();
            target.patch_links(target.links - 1);
            target.patch_times(target.atime, now, now);
            self.write_inode_full(target)?;
            return Ok(());
        }
        // 2) free blocks; 3) free inode
        if !runs.is_empty() {
            self.commit_free(&runs)?;
        }
        self.uncharge_value_refs(target)?;
        self.release_body_refs(target)?;
        self.release_attr_block(target)?;
        self.blank_inode(target)?;
        self.commit_inode_free(target.number)
    }

    /// Frees an inode's contents on disk: no mode, links or size, an empty
    /// block map, then written back.
    pub(crate) fn blank_inode(&self, target: &mut Inode) -> Result<()> {
        target.patch_mode(0);
        target.patch_links(0);
        target.patch_size(0);
        self.clear_deleted(target)?;
        self.write_inode_full(target)
    }

    /// Empties the block map of a deleted inode. An inode with the extents
    /// flag keeps a valid, empty extent header: all zeros reads as garbage
    /// to the checker.
    pub(crate) fn clear_deleted(&self, target: &mut Inode) -> Result<()> {
        target.patch_blocks_512(0);
        target.patch_file_acl(0);
        let iblock = if target.flags & FLAG_EXTENTS != 0 {
            extents::build(&[], &[], self.block_size, None)?.0
        } else {
            [0u8; 60]
        };
        target.patch_iblock(&iblock);
        target.patch_dtime(now_secs());
        Ok(())
    }

    pub(crate) fn rmdir_entry(
        &mut self,
        parent: &mut Inode,
        name: &str,
        ino: u32,
        target: &mut Inode,
    ) -> Result<()> {
        if !target.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", ino)));
        }
        let kids = self.list_dir_ino(target)?;
        if kids.iter().any(|(_, n)| n != "." && n != "..") {
            return Err(FsError::WriteRefused("directory is not empty".into()));
        }
        let runs = self.blocks_to_free(target)?;
        // 1) entry in the parent first
        self.delete_entry(parent, name)?;
        // 2) free blocks; 3) free inode
        if !runs.is_empty() {
            self.commit_free(&runs)?;
        }
        self.uncharge_value_refs(target)?;
        self.release_body_refs(target)?;
        self.release_attr_block(target)?;
        self.blank_inode(target)?;
        self.commit_inode_free(ino)?;
        // used_dirs-- in the group of the deleted directory
        let g = self.group_of_ino(ino)?;
        let ud = self.groups[g as usize].used_dirs;
        self.groups[g as usize].set_used_dirs(ud.saturating_sub(1));
        self.write_gd(g)?;
        // parent: links--
        parent.patch_links(parent.links.saturating_sub(1));
        self.write_inode_full(parent)
    }
}
