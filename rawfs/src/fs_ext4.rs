//! fs_ext4 — user-mode reader AND writer for ext2/3/4 filesystems.
//!
//! Read: ext2, ext3 and ext4 (extents + legacy block map).
//! Write: ext2, ext3 and ext4, with extents or the legacy block map.
//!
//! Write safety rules:
//! - the filesystem must be clean (`s_state` valid); a journal left by an
//!   interrupted session is replayed first, as mounting does;
//! - every operation is staged in memory and committed as one JBD2
//!   transaction, so a cut leaves the old or the new state (a volume
//!   without a journal has no such guarantee: see `fs_ext4_write`);
//! - refuses what the writer does not keep: an external journal that is not
//!   given, unknown feature bits, and bigalloc with a non-zero first data
//!   block (the kernel refuses that geometry too; bigalloc, inline_data,
//!   ea_inode, meta_bg, mmp, quota usage, casefold names and fscrypt are
//!   otherwise handled). A bigalloc volume without extents gets the feature
//!   when something is first written (see `fs_ext4_feat`);
//! - metadata checksums (metadata_csum / gdt_csum) are recomputed.

#[path = "fs_ext4_blockmap.rs"]
pub(crate) mod blockmap;
#[path = "fs_ext4_casefold.rs"]
pub(crate) mod casefold;
#[path = "fs_ext4_casefold_data.rs"]
mod casefold_data;
#[path = "fs_ext4_crypt.rs"]
mod crypt;
#[path = "fs_ext4_dir.rs"]
pub mod dir;
#[path = "fs_ext4_extents.rs"]
pub mod extents;
#[path = "fs_ext4_fc.rs"]
mod fc;
#[path = "fs_ext4_feat.rs"]
mod feat;
#[path = "fs_ext4_file.rs"]
pub mod file;
#[path = "fs_ext4_group.rs"]
pub mod group;
#[path = "fs_ext4_htree.rs"]
mod htree;
#[path = "fs_ext4_inode.rs"]
pub mod inode;
#[path = "fs_ext4_journal.rs"]
pub mod journal;
#[path = "fs_ext4_orphan.rs"]
mod orphan;
#[path = "fs_ext4_meta.rs"]
pub(crate) mod meta;
#[path = "fs_ext4_mmp.rs"]
pub mod mmp;
#[path = "fs_ext4_quota.rs"]
pub(crate) mod quota;
#[path = "fs_ext4_super.rs"]
pub mod super_;
#[path = "fs_ext4_undel.rs"]
pub mod undel;
#[path = "fs_ext4_util.rs"]
pub mod util;
#[path = "fs_ext4_write.rs"]
pub mod write;

use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result};
use crate::fs_engine::WriteBlock;

use crate::disk::DiskSource;
use group::GroupDesc;
use inode::Inode;

/// Open options.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Allows reading a filesystem with a pending journal (read-only).
    pub allow_dirty: bool,
    /// Opens for writing (the source must have been opened in read+write mode).
    pub writable: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions {
            allow_dirty: false,
            writable: false,
        }
    }
}

pub struct Ext4Fs {
    pub(crate) src: journal::Staged,
    /// The volume's own journal, loaded for writing.
    pub(crate) journal: Option<journal::Journal>,
    /// The device holding an external journal, and where it starts.
    pub(crate) jdev: Option<(Box<dyn DiskSource>, u64)>,
    pub(crate) base: u64,
    pub(crate) sb: super_::SuperBlock,
    pub(crate) block_size: u64,
    pub(crate) groups: Vec<GroupDesc>,
    pub(crate) has_extents: bool,
    /// Blocks in a cluster (1 unless the volume has `bigalloc`): the
    /// bitmaps, the group counts and every allocation work in clusters.
    pub(crate) ratio: u64,
    pub(crate) writable: bool,
    pub(crate) warnings: Vec<String>,
    /// Deltas accumulated during a write operation (applied to the
    /// superblock at the end). Difference in free blocks and free inodes.
    pub(crate) d_free_blocks: i64,
    pub(crate) d_alloc_blocks: i64,
    pub(crate) d_free_inodes: i64,
    pub(crate) d_alloc_inodes: i64,
    /// Quota usage changed by the operation in progress.
    pub(crate) usage: std::sync::Mutex<quota::Usage>,
    /// The volume held through multi-mount protection, when it has it.
    pub(crate) mmp: mmp::MmpState,
    /// fscrypt keys and the encrypted folders found (read only).
    pub(crate) crypt: crate::fs_crypt::State,
}

impl Drop for Ext4Fs {
    fn drop(&mut self) {
        self.mmp_release();
    }
}

/// The UUID of the journal device the volume at `base` of `src` uses, when
/// its journal is external (journal feature on, no internal journal inode).
pub fn external_journal_uuid(src: &dyn DiskSource, base: u64) -> Option<[u8; 16]> {
    let mut sb = vec![0u8; 1024];
    (src.read_at(base + 1024, &mut sb).ok()? == 1024).then_some(())?;
    let compat = u32::from_le_bytes(sb[0x5C..0x60].try_into().ok()?);
    let inum = u32::from_le_bytes(sb[0xE0..0xE4].try_into().ok()?);
    let uuid: [u8; 16] = sb[0xD0..0xE0].try_into().ok()?;
    (u16::from_le_bytes([sb[0x38], sb[0x39]]) == 0xEF53 && compat & 4 != 0 && inum == 0 && uuid != [0; 16])
        .then_some(uuid)
}

/// Whether the device at `offset` of `src` is the journal device with this
/// UUID (an ext superblock with the journal-device feature).
pub fn is_journal_device(src: &dyn DiskSource, offset: u64, uuid: &[u8; 16]) -> bool {
    let mut sb = vec![0u8; 1024];
    matches!(src.read_at(offset + 1024, &mut sb), Ok(1024))
        && u16::from_le_bytes([sb[0x38], sb[0x39]]) == 0xEF53
        && u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]) & 0x8 != 0
        && &sb[0x68..0x78] == uuid
}

/// Why a volume that is not clean is not written (shown when opening for
/// writing and in the list of blockers).
const NOT_CLEAN: &str = "filesystem flagged as not clean (s_state); run e2fsck before writing";
const PENDING_JOURNAL: &str = "journal has pending transactions; write only to a clean unmounted volume";

/// A journal marked for recovery that is not inside the volume: it cannot be
/// replayed from here.
fn external_recovery(sb: &super_::SuperBlock, journal_here: bool) -> bool {
    sb.features.incompat & super_::INCOMPAT_RECOVER != 0 && sb.journal_inum == 0 && !journal_here
}

impl Ext4Fs {
    /// Every reason this volume cannot be written, whether it was opened for
    /// writing or not (empty when it can be).
    pub fn write_blockers(&self) -> Vec<WriteBlock> {
        let mut out = Vec::new();
        let f = self.sb.features;
        let (_names, unknown) = super_::describe_features(f);
        let unk_ro: Vec<String> = unknown
            .iter()
            .filter(|u| u.starts_with("ro_compat"))
            .map(|u| u.to_string())
            .collect();
        if !unk_ro.is_empty() {
            out.push(WriteBlock::feature(
                unk_ro.join(", "),
                format!("unknown ro_compat bits ({}) — open read-only instead", unk_ro.join(", ")),
            ));
        }
        if self.sb.state != 1 {
            out.push(WriteBlock::dirty(NOT_CLEAN));
        }
        if external_recovery(&self.sb, self.journal.is_some()) {
            out.push(WriteBlock::dirty(PENDING_JOURNAL));
        }
        if f.ro_compat & super_::RO_BIGALLOC != 0 && self.sb.first_data_block != 0 {
            out.push(WriteBlock::feature(
                "bigalloc",
                "bigalloc with a non-zero first data block is not written (the kernel refuses that geometry)",
            ));
        }
        out
    }

    /// Whether the volume accepts writes.
    pub fn writable(&self) -> bool {
        self.writable
    }

    pub fn open(src: Box<dyn DiskSource>, base: u64, opts: &OpenOptions) -> Result<Ext4Fs> {
        Self::open_with_journal(src, base, None, opts)
    }

    /// Opens a volume whose journal lives on another device (`journal`: the
    /// device and the offset of its ext superblock).
    pub fn open_with_journal(
        src: Box<dyn DiskSource>,
        base: u64,
        journal: Option<(Box<dyn DiskSource>, u64)>,
        opts: &OpenOptions,
    ) -> Result<Ext4Fs> {
        let mut sb_buf = vec![0u8; 1024];
        let n = src.read_at(base + 1024, &mut sb_buf)?;
        if n < 1024 {
            return Err(FsError::BadImage(
                "source too short to contain an ext superblock".into(),
            ));
        }
        let sb = super_::SuperBlock::parse(&sb_buf)?;
        let block_size = 1024u64 << sb.log_block_size;
        // Opening for writing replays the journal first, as mounting does.
        let mut warnings = super_::check_support(
            sb.features,
            opts.allow_dirty || opts.writable,
            opts.writable,
        )?;

        if opts.writable {
            Self::check_writable(src.as_ref(), base, &sb, journal.is_some())?;
        }
        let groups = Self::load_groups(src.as_ref(), base, &sb, &mut warnings)?;
        let has_extents = sb.features.incompat & super_::INCOMPAT_EXTENTS != 0;
        let ratio = Self::cluster_ratio(&sb, opts.writable)?;

        let mut fs = Ext4Fs {
            src: journal::Staged::new(src, base, block_size),
            journal: None,
            jdev: journal,
            base,
            sb,
            block_size,
            groups,
            has_extents,
            ratio,
            writable: opts.writable,
            warnings,
            d_free_blocks: 0,
            d_alloc_blocks: 0,
            d_free_inodes: 0,
            d_alloc_inodes: 0,
            usage: Default::default(),
            mmp: Default::default(),
            crypt: Default::default(),
        };
        if opts.writable && fs.sb.features.incompat & super_::INCOMPAT_MMP != 0 {
            fs.mmp_claim()?;
        }
        fs.recover()?;
        if fs.writable {
            fs.clean_orphans()?;
        }
        Ok(fs)
    }

    /// The checks that opening for writing adds: the source takes writes,
    /// the volume is clean and no journal is waiting on another device.
    fn check_writable(
        src: &dyn DiskSource,
        base: u64,
        sb: &super_::SuperBlock,
        has_journal_dev: bool,
    ) -> Result<()> {
        if let Err(e) = src.write_at(base, &[]) {
            return Err(FsError::WriteRefused(format!(
                "the source does not accept writes (open in read+write mode): {}",
                e
            )));
        }
        if sb.state != 1 {
            return Err(FsError::WriteRefused(NOT_CLEAN.into()));
        }
        if external_recovery(sb, has_journal_dev) {
            return Err(FsError::WriteRefused(PENDING_JOURNAL.into()));
        }
    
        Ok(())
    }

    /// The geometry checks and the group descriptors (with their crc16 when
    /// the volume has no metadata_csum).
    fn load_groups(
        src: &dyn DiskSource,
        base: u64,
        sb: &super_::SuperBlock,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<GroupDesc>> {
        let bpg = sb.blocks_per_group;
        if bpg == 0 {
            return Err(FsError::Corrupt("blocks_per_group = 0".into()));
        }
        if sb.inodes_per_group == 0 {
            return Err(FsError::Corrupt("inodes_per_group = 0".into()));
        }
        let groups_n = (sb.blocks_count - sb.first_data_block as u64 + bpg - 1) / bpg;
        if groups_n == 0 || groups_n > (1 << 24) {
            return Err(FsError::Corrupt(format!(
                "implausible number of groups ({})",
                groups_n
            )));
        }
        let is64 = sb.features.incompat & super_::INCOMPAT_64BIT != 0;
        let desc_size = if is64 {
            if sb.desc_size < 64 {
                return Err(FsError::Corrupt(
                    "64bit requires 64-byte descriptors".into(),
                ));
            }
            sb.desc_size as usize
        } else {
            32
        };
        let gdt = read_group_table(src, base, sb, groups_n, desc_size)?;
        let mut groups = Vec::with_capacity(groups_n as usize);
        for g in 0..groups_n as usize {
            let off = g * desc_size;
            let gd = GroupDesc::parse(gdt[off..off + desc_size].to_vec(), is64);
            if gd.inode_table >= sb.blocks_count {
                return Err(FsError::Corrupt(format!(
                    "inode table of group {} is outside the filesystem",
                    g
                )));
            }
            // crc16 checksum (gdt_csum) when there is no metadata_csum
            if sb.features.ro_compat & super_::RO_GDT_CSUM != 0
                && sb.features.ro_compat & super_::RO_METADATA_CSUM == 0
            {
                let stored = util::le16(&gd.raw, 0x1E);
                let calc = group::gdt_crc16(&sb.uuid, g as u32, &gd.raw);
                if stored != calc {
                    warnings.push(format!(
                        "group {} checksum mismatch (crc16) — image may be corrupted",
                        g
                    ));
                }
            }
            groups.push(gd);
        }
        Ok(groups)
    }

    /// Blocks per allocation cluster (1 without bigalloc).
    fn cluster_ratio(sb: &super_::SuperBlock, writable: bool) -> Result<u64> {
        if sb.features.ro_compat & super_::RO_BIGALLOC != 0 {
            let log = util::le32(&sb.raw, 0x1C).saturating_sub(sb.log_block_size);
            if log > 16 || sb.blocks_per_group % (1u64 << log) != 0 {
                return Err(FsError::Corrupt("bigalloc: bad cluster size".into()));
            }
            if writable && sb.first_data_block != 0 {
                return Err(FsError::Unsupported(
                    "bigalloc with a non-zero first data block is not written (the kernel refuses that geometry)".into(),
                ));
            }
            Ok(1u64 << log)
        } else {
            Ok(1)
        }
    }

    /// Loads the journal and applies what an interrupted session left in it:
    /// to the volume when open for writing, only in memory otherwise.
    fn recover(&mut self) -> Result<()> {
        let dirty = self.sb.features.incompat & super_::INCOMPAT_RECOVER != 0;
        if !self.sb.has_journal
            || (self.sb.journal_inum == 0 && self.jdev.is_none())
            || !(dirty || self.writable)
        {
            return Ok(());
        }
        let journal = match self.load_journal() {
            Ok(journal) => journal,
            // Reading a volume as it is stays possible.
            Err(_) if !self.writable => return Ok(()),
            Err(e) => return Err(e),
        };
        if !dirty && !journal.pending() {
            self.journal = Some(journal);
            return Ok(());
        }
        let replayed = {
            let (js, jb) = self.jio();
            journal.replay(js, jb, self.sb.blocks_count)
        };
        let (blocks, sequence) = match replayed {
            Ok(found) => found,
            Err(_) if !self.writable => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut journal = journal;
        let fast = if journal.pending() {
            let (js, jb) = self.jio();
            journal.fast_commits(js, jb, sequence)
        } else {
            Vec::new()
        };
        if !self.writable {
            self.src.show(blocks.clone());
            self.reload()?;
            if !fast.is_empty() {
                // Worked out in memory over the log's blocks; nothing is written.
                self.src.begin();
                let done = self.replay_fast_commit(&fast);
                let more = self.src.take().unwrap_or_default();
                match done {
                    Ok(()) => {
                        let mut all = blocks;
                        all.extend(more);
                        self.src.show(all);
                    }
                    Err(e) => self
                        .warnings
                        .push(format!("fast commit records were not applied: {e}")),
                }
                self.reload()?;
            }
            return Ok(());
        }
        for (n, data) in &blocks {
            self.write_phys(*n, data)?;
        }
        self.src.flush()?;
        if !fast.is_empty() {
            self.reload()?;
            self.replay_fast_commit(&fast)?;
            self.src.flush()?;
        }
        {
            let (js, jb) = self.jio();
            journal.set_log(js, jb, false, sequence.wrapping_add(1))?;
        }
        self.mark_recovery_on_disk(false)?;
        self.journal = Some(journal);
        self.warnings
            .retain(|w| !w.starts_with("journal with pending"));
        self.reload()
    }

    /// Where the journal's blocks are read and written.
    pub(crate) fn jio(&self) -> (&dyn DiskSource, u64) {
        match &self.jdev {
            Some((d, b)) => (d.as_ref(), *b),
            None => (&self.src, self.base),
        }
    }

    /// The journal of a journal device: its blocks follow the ext superblock.
    fn load_external_journal(&self, dev: &dyn DiskSource, jbase: u64) -> Result<journal::Journal> {
        let bad = |why: &str| FsError::Corrupt(format!("journal device: {why}"));
        let mut esb = vec![0u8; 1024];
        if dev.read_at(jbase + 1024, &mut esb)? < 1024 || util::le16(&esb, 0x38) != 0xEF53 {
            return Err(bad("no ext superblock"));
        }
        if util::le32(&esb, 0x60) & 0x0008 == 0 {
            return Err(bad("not a journal device"));
        }
        let bs = 1024u64 << util::le32(&esb, 0x18);
        if bs != self.block_size {
            return Err(bad("block size differs from the volume's"));
        }
        let wanted = &self.sb.raw[0xD0..0xE0];
        if wanted.iter().any(|&b| b != 0) && wanted != &esb[0x68..0x78] {
            return Err(bad("it is not this volume's journal"));
        }
        let start = if bs == 1024 { 2 } else { 1 };
        let mut head = vec![0u8; bs as usize];
        if dev.read_at(jbase + start * bs, &mut head)? < head.len() {
            return Err(bad("short read"));
        }
        let maxlen = u64::from(u32::from_be_bytes([head[0x10], head[0x11], head[0x12], head[0x13]]));
        if maxlen == 0 || maxlen > (1 << 22) {
            return Err(bad("inconsistent size"));
        }
        // Journal blocks are the device's own; the superblock is block `start`.
        let map: Vec<u64> = (0..maxlen).collect();
        Ok(journal::Journal::parse(head, map, bs)?.with_sb_at(start as u32))
    }

    fn load_journal(&self) -> Result<journal::Journal> {
        if let Some((dev, jbase)) = &self.jdev {
            return self.load_external_journal(dev.as_ref(), *jbase);
        }
        let inode = self.read_inode(self.sb.journal_inum)?;
        let count = inode.size / self.block_size;
        if count == 0 || count > (1 << 22) {
            return Err(FsError::Corrupt("journal: inconsistent size".into()));
        }
        let mut map = Vec::with_capacity(count as usize);
        if inode.flags & inode::FLAG_EXTENTS != 0 {
            let runs = extents::collect(&inode.iblock, self.block_size, &mut |p, b| {
                self.read_phys_block(p, b)
            })?;
            for run in runs {
                if run.eb != map.len() as u64 {
                    return Err(FsError::Corrupt("journal: inconsistent size".into()));
                }
                map.extend(run.phys..run.phys + u64::from(run.len));
            }
        } else {
            for logical in 0..count {
                match self.resolve_logical(&inode, logical)? {
                    extents::Hit::Data(p) => map.push(p),
                    _ => return Err(FsError::Corrupt("journal: inconsistent size".into())),
                }
            }
        }
        let first = *map
            .first()
            .ok_or_else(|| FsError::Corrupt("journal: inconsistent size".into()))?;
        let mut head = vec![0u8; self.block_size as usize];
        self.read_phys_block(first, &mut head)?;
        journal::Journal::parse(head, map, self.block_size)
    }

    /// Reads the superblock and the group descriptors again.
    pub(crate) fn reload(&mut self) -> Result<()> {
        let mut raw = vec![0u8; 1024];
        if self.src.read_at(self.base + 1024, &mut raw)? < 1024 {
            return Err(FsError::Corrupt(
                "short read — truncated image/device".into(),
            ));
        }
        self.sb = super_::SuperBlock::parse(&raw)?;
        let size = self.groups.first().map_or(32, |g| g.raw.len());
        let table = read_group_table(
            &self.src,
            self.base,
            &self.sb,
            self.groups.len() as u64,
            size,
        )?;
        let is64 = self.sb.features.incompat & super_::INCOMPAT_64BIT != 0;
        for (g, group) in self.groups.iter_mut().enumerate() {
            let gd = GroupDesc::parse(table[g * size..(g + 1) * size].to_vec(), is64);
            *group = gd;
        }
        // The superblock image kept for writing never carries "recovering".
        if self.writable {
            let metadata = self.sb.features.ro_compat & super_::RO_METADATA_CSUM != 0;
            journal::mark_recovery(&mut self.sb.raw, false, metadata);
            self.sb.features.incompat &= !super_::INCOMPAT_RECOVER;
        }
        Ok(())
    }

    /// Sets or clears "needs recovery" in the superblock of the volume.
    pub(crate) fn mark_recovery_on_disk(&self, on: bool) -> Result<()> {
        let mut raw = vec![0u8; 1024];
        if self.src.read_at(self.base + 1024, &mut raw)? < 1024 {
            return Err(FsError::Corrupt(
                "short read — truncated image/device".into(),
            ));
        }
        let metadata = self.sb.features.ro_compat & super_::RO_METADATA_CSUM != 0;
        journal::mark_recovery(&mut raw, on, metadata);
        self.src.write_at(self.base + 1024, &raw)?;
        self.src.flush()?;
        Ok(())
    }

    /// Friendly type name (ext2/ext3/ext4).
    pub fn kind_name(&self) -> &'static str {
        if self.has_extents {
            "ext4"
        } else if self.sb.has_journal && self.sb.rev_level >= 1 {
            "ext3"
        } else {
            "ext2"
        }
    }

    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    /// The block of the inode table that holds inode `ino`, and where in it.
    fn inode_slot(&self, ino: u32) -> Result<(u64, usize)> {
        if ino == 0 || ino > self.sb.inodes_count as u32 {
            return Err(FsError::Corrupt(format!("inode {} out of range", ino)));
        }
        let ipg = self.sb.inodes_per_group;
        let g = ((ino as u64 - 1) / ipg) as usize;
        if g >= self.groups.len() {
            return Err(FsError::Corrupt(format!(
                "inode {} in a nonexistent group",
                ino
            )));
        }
        let idx = (ino as u64 - 1) % ipg;
        let isz = self.sb.inode_size as u64;
        let off_in_table = idx * isz;
        let block = self.groups[g].inode_table + off_in_table / self.block_size;
        let off_in_block = (off_in_table % self.block_size) as usize;
        if off_in_block + self.sb.inode_size as usize > self.block_size as usize {
            return Err(FsError::Corrupt("inode crosses a block boundary".into()));
        }
        Ok((block, off_in_block))
    }

    pub fn read_inode(&self, ino: u32) -> Result<Inode> {
        let (block, off_in_block) = self.inode_slot(ino)?;
        let mut buf = vec![0u8; self.block_size as usize];
        self.read_phys_block(block, &mut buf)?;
        Ok(Inode::parse(
            buf[off_in_block..off_in_block + self.sb.inode_size as usize].to_vec(),
            ino,
        ))
    }

    /// Absolute offset of the inode on the source, and the inode size.
    pub(crate) fn inode_abs_offset(&self, ino: u32) -> Result<(u64, u64)> {
        let (block, off_in_block) = self.inode_slot(ino)?;
        Ok((
            self.base + block * self.block_size + off_in_block as u64,
            self.sb.inode_size as u64,
        ))
    }

    pub fn read_phys_block(&self, phys: u64, buf: &mut [u8]) -> Result<()> {
        if phys >= self.sb.blocks_count {
            return Err(FsError::Corrupt(format!(
                "block {} is outside the filesystem (total {})",
                phys, self.sb.blocks_count
            )));
        }
        let off = self.base + phys * self.block_size;
        let n = self.src.read_at(off, buf)?;
        if n < buf.len() {
            return Err(FsError::Corrupt(
                "short read — truncated image/device".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn read_group_block_bitmap(&self, g: u32) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.block_size as usize];
        self.read_phys_block(self.groups[g as usize].block_bitmap, &mut b)?;
        Ok(b)
    }

    pub(crate) fn read_group_inode_bitmap(&self, g: u32) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.block_size as usize];
        self.read_phys_block(self.groups[g as usize].inode_bitmap, &mut b)?;
        Ok(b)
    }

    /// Group of a physical block.
    pub(crate) fn group_of_block(&self, phys: u64) -> Result<u32> {
        let fdb = self.sb.first_data_block as u64;
        if phys < fdb {
            return Ok(0);
        }
        let g = ((phys - fdb) / self.sb.blocks_per_group) as u32;
        if g as usize >= self.groups.len() {
            return Err(FsError::Corrupt(format!(
                "block {} is outside the groups",
                phys
            )));
        }
        Ok(g)
    }

    /// Group of an inode.
    pub(crate) fn group_of_ino(&self, ino: u32) -> Result<u32> {
        let g = ((ino as u64 - 1) / self.sb.inodes_per_group) as u32;
        if g as usize >= self.groups.len() {
            return Err(FsError::Corrupt(format!(
                "inode {} is outside the groups",
                ino
            )));
        }
        Ok(g)
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// The group descriptors, in order. With `meta_bg`, each block of them past
/// the first meta group lives in the first group it describes.
fn read_group_table(
    src: &dyn DiskSource,
    base: u64,
    sb: &super_::SuperBlock,
    groups: u64,
    desc_size: usize,
) -> Result<Vec<u8>> {
    let block = 1024u64 << sb.log_block_size;
    let blocks = (groups * desc_size as u64).div_ceil(block);
    if blocks > 1 << 16 {
        return Err(FsError::Corrupt(
            "implausible group descriptor table (meta_bg?)".into(),
        ));
    }
    let meta = sb.features.incompat & super_::INCOMPAT_META_BG != 0;
    let first_meta = u64::from(util::le32(&sb.raw, 0x104));
    let per_block = block / desc_size as u64;
    let mut table = vec![0u8; (blocks * block) as usize];
    for (i, part) in table.chunks_mut(block as usize).enumerate() {
        let i = i as u64;
        let at = if meta && i >= first_meta {
            let group = i * per_block;
            let copy = super_::has_super_copy(sb, group);
            u64::from(sb.first_data_block) + group * sb.blocks_per_group + u64::from(copy)
        } else {
            super_::gdt_start(sb) + i
        };
        if src.read_at(base + at * block, part)? < part.len() {
            return Err(FsError::Corrupt(
                "short read of the group descriptor table".into(),
            ));
        }
    }
    Ok(table)
}

impl FileSystem for Ext4Fs {
    fn info(&self) -> FsInfo {
        let (names, unknown) = super_::describe_features(self.sb.features);
        FsInfo {
            kind: self.kind_name().to_string(),
            label: self.sb.label.clone(),
            uuid: super_::uuid_display(&self.sb),
            block_size: self.block_size,
            block_count: self.sb.blocks_count,
            free_blocks: self.sb.free_blocks,
            free_inodes: self.sb.free_inodes,
            features: names,
            unknown_features: unknown,
            needs_journal_recovery: self.sb.features.incompat & super_::INCOMPAT_RECOVER != 0,
            warnings: self.warnings.clone(),
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let (ino, name) = self.lookup_inode(path)?;
        self.entry_from_inode(ino, name)
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let (ino, _name) = self.lookup_inode(path)?;
        let dir_ino = self.read_inode(ino)?;
        if !dir_ino.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for (cino, cname) in self.list_dir_ino(&dir_ino)? {
            if cname == "." || cname == ".." {
                continue;
            }
            if let Ok(e) = self.entry_from_inode(cino, cname) {
                out.push(e);
            }
        }
        Ok(out)
    }

    fn locked(&self) -> Vec<crate::fs_core::LockedPart> {
        self.fscrypt_locked()
    }

    fn unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        self.fscrypt_unlock(part, secret)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (ino_num, _) = self.lookup_inode(path)?;
        let ino = self.read_inode(ino_num)?;
        if ino.is_dir() {
            return Err(FsError::NotAFile(format!("{} is a directory", path)));
        }
        if ino.is_symlink() {
            return Err(FsError::NotAFile(
                "path is a symbolic link; read the target directly".into(),
            ));
        }
        self.read_inode_range(&ino, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let (ino_num, _) = self.lookup_inode(path)?;
        let ino = self.read_inode(ino_num)?;
        if ino.is_dir() {
            return Err(FsError::NotAFile(format!("{} is a directory", path)));
        }
        if ino.size > limit {
            return Err(FsError::Unsupported(format!(
                "file is larger than the {} byte limit",
                limit
            )));
        }
        let mut out = vec![0u8; ino.size as usize];
        let n = self.read_inode_range(&ino, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
}
