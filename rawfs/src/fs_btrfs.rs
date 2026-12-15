//! fs_btrfs — user-mode reader AND writer for btrfs filesystems (no driver).
//!
//! Reading supports:
//! - superblock (offsets validated against btrfs-progs 6.14);
//! - logical→physical mapping via sys_chunk_array + full chunk tree;
//! - the FS_TREE (default subvolume, objectid 5): listing and lookup;
//! - file reading with REGULAR/INLINE/PREALLOC extents and holes;
//! - every block group profile, over one or several devices;
//! - compressed extents (zlib, LZO, zstd);
//! - checksums (CRC32C, xxhash, SHA256, BLAKE2b) verified on tree blocks and
//!   data, falling back to the other copies.
//!
//! Writing (see [`write`]) is a copy-on-write transaction: only the tree
//! blocks that change are written, shared blocks keep their references, and
//! the superblocks go last, so an interrupted commit leaves the previous
//! generation intact.
//!
//! Write mode refuses RAID 5/6, zoned and other layouts it does not know,
//! volumes without the free space tree, and missing devices.

#[path = "fs_btrfs_crc32c.rs"]
mod crc32c;
#[path = "fs_btrfs_data.rs"]
mod data;
#[path = "fs_btrfs_volume.rs"]
mod volume;
#[path = "fs_btrfs_write.rs"]
mod write;

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result};
use crate::fs_engine::WriteBlock;
use volume::{Chunk, Device};
pub use volume::{Member, identify};

/// Magic `_BHRfS_M` found at 0x10040 inside the superblock.
pub const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";

/// Offset of the primary superblock copy, relative to the volume start.
pub const SUPER_OFFSET: u64 = 0x10000;

const KEY_INODE_ITEM: u8 = 1;
const KEY_DIR_INDEX: u8 = 96;
const KEY_EXTENT_DATA: u8 = 108;
const KEY_ROOT_ITEM: u8 = 132;
const KEY_CHUNK_ITEM: u8 = 228;
const KEY_EXTENT_CSUM: u8 = 128;
const CSUM_TREE_OBJECTID: u64 = 7;
/// Objectid of the checksum items (-10).
const EXTENT_CSUM_OBJECTID: u64 = u64::MAX - 9;

const FS_TREE_OBJECTID: u64 = 5;
const FIRST_FREE_OBJECTID: u64 = 256;

/// btrfs incompat feature bits this build understands.
const INCOMPAT_MIXED_BACKREF: u64 = 1 << 0;
const INCOMPAT_DEFAULT_SUBVOL: u64 = 1 << 1;
const INCOMPAT_MIXED_GROUPS: u64 = 1 << 2;
const INCOMPAT_COMPRESS_LZO: u64 = 1 << 3;
const INCOMPAT_COMPRESS_ZSTD: u64 = 1 << 4;
const INCOMPAT_BIG_METADATA: u64 = 1 << 5;
const INCOMPAT_64BIT: u64 = 1 << 6;
const INCOMPAT_RAID56: u64 = 1 << 7;
const INCOMPAT_SKINNY_METADATA: u64 = 1 << 8;
const INCOMPAT_NO_HOLES: u64 = 1 << 9;
const INCOMPAT_METADATA_UUID: u64 = 1 << 10;
const INCOMPAT_RAID1C34: u64 = 1 << 11;
const INCOMPAT_ZONED: u64 = 1 << 12;
const INCOMPAT_SIMPLE_QUOTA: u64 = 1 << 16;

/// Everything else (raid56, zoned, extent-tree-v2, metadata-uuid, ...) makes
/// writes unsafe; reads still work when the magic and chunk layout are fine.
const WRITABLE_INCOMPAT_MASK: u64 = INCOMPAT_MIXED_BACKREF
    | INCOMPAT_DEFAULT_SUBVOL
    | INCOMPAT_MIXED_GROUPS
    | INCOMPAT_COMPRESS_LZO
    | INCOMPAT_COMPRESS_ZSTD
    | INCOMPAT_BIG_METADATA
    | INCOMPAT_64BIT
    | INCOMPAT_SKINNY_METADATA
    | INCOMPAT_NO_HOLES
    | INCOMPAT_METADATA_UUID
    | INCOMPAT_RAID1C34
    | INCOMPAT_RAID56
    | INCOMPAT_ZONED
    | INCOMPAT_SIMPLE_QUOTA;

/// compat_ro bits the writer maintains: free space tree and its valid flag.
const WRITABLE_COMPAT_RO_MASK: u64 = (1 << 0) | (1 << 1);
const COMPAT_RO_BLOCK_GROUP_TREE: u64 = 1 << 3;
/// Superblock flag of a seed device, which must never change.
const SUPER_FLAG_SEEDING: u64 = 1 << 32;
const KEY_ROOT_REF: u8 = 156;

/// A DIR_ITEM / DIR_INDEX record: where it points `loc` (objectid, type,
/// offset), the transaction that made it, the kind of entry and its name.
pub(crate) fn dir_item_bytes(loc: (u64, u8, u64), transid: u64, ftype: u8, name: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(30 + name.len());
    d.extend_from_slice(&loc.0.to_le_bytes());
    d.push(loc.1);
    d.extend_from_slice(&loc.2.to_le_bytes());
    d.extend_from_slice(&transid.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes()); // data_len
    d.extend_from_slice(&(name.len() as u16).to_le_bytes());
    d.push(ftype);
    d.extend_from_slice(name);
    d
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(v)
}

// Superblock field offsets.
pub(crate) const SB_MAGIC: usize = 0x40;
pub(crate) const SB_GENERATION: usize = 0x48;
pub(crate) const SB_ROOT: usize = 0x50;
pub(crate) const SB_CHUNK_ROOT: usize = 0x58;
pub(crate) const SB_BYTES_USED: usize = 0x78;
pub(crate) const SB_CSUM_TYPE: usize = 0xC4;
pub(crate) const SB_SYS_CHUNK_ARRAY: usize = 0x32B;

const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_SYMLINK: u8 = 7;
const FT_XATTR: u8 = 8;

/// The directory-entry file type of a mode (`BTRFS_FT_*`; 0 for a mode that
/// names none).
fn file_type(mode: u32) -> u8 {
    match mode & 0xF000 {
        0x8000 => FT_REG_FILE,
        0x4000 => FT_DIR,
        0x2000 => 3,
        0x6000 => 4,
        0x1000 => 5,
        0xC000 => 6,
        0xA000 => FT_SYMLINK,
        _ => 0,
    }
}

fn hex_uuid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// On-disk b-tree key: (objectid, type, offset) in that byte order.
#[derive(Debug, Clone, Copy)]
pub struct DiskKey {
    pub objectid: u64,
    pub typ: u8,
    pub offset: u64,
}

impl DiskKey {
    fn parse(b: &[u8], o: usize) -> DiskKey {
        DiskKey {
            objectid: le64(b, o),
            typ: b[o + 8],
            offset: le64(b, o + 9),
        }
    }
}

const SEED_WHY: &str = "this is a seed device; it must not change";

/// What the writer cannot take in the superblock's checksum type, seed flag
/// and feature bits: the one list the open and the volume information use.
fn feature_blockers(csum_known: bool, seeding: bool, incompat: u64, compat_ro: u64) -> Vec<WriteBlock> {
    let mut out = Vec::new();
    if !csum_known {
        out.push(WriteBlock::general("unknown checksum type"));
    }
    if seeding {
        out.push(WriteBlock::general(SEED_WHY));
    }
    if incompat & !WRITABLE_INCOMPAT_MASK != 0 {
        let bad = incompat & !WRITABLE_INCOMPAT_MASK;
        let mut names = Vec::new();
        let mut short = Vec::new();
        if bad & (1 << 13) != 0 {
            names.push("extent_tree_v2 (an unfinished, unstable format)");
            short.push("extent_tree_v2");
        }
        if bad & (1 << 14) != 0 {
            names.push("raid_stripe_tree (experimental: no released kernel mounts it)");
            short.push("raid_stripe_tree");
        }
        let names = if names.is_empty() {
            String::new()
        } else {
            format!(": {}", names.join(", "))
        };
        let why = format!(
            "btrfs has incompat feature bits this writer does not support (0x{bad:X}){names}"
        );
        out.push(if short.is_empty() {
            WriteBlock::general(why)
        } else {
            WriteBlock::feature(short.join(", "), why)
        });
    }
    if compat_ro & !(WRITABLE_COMPAT_RO_MASK | COMPAT_RO_BLOCK_GROUP_TREE) != 0 {
        out.push(WriteBlock::general(format!(
            "btrfs has read-only feature bits this writer does not support (0x{:X})",
            compat_ro & !WRITABLE_COMPAT_RO_MASK
        )));
    }
    if compat_ro & WRITABLE_COMPAT_RO_MASK != WRITABLE_COMPAT_RO_MASK {
        out.push(WriteBlock::general(
            "writing requires a valid free space tree (mkfs default since 5.15)",
        ));
    }
    out
}

/// An opened btrfs filesystem: its devices, trees and, when open for
/// writing, the transaction state.
pub struct BtrfsFs {
    devices: Vec<Device>,
    label: String,
    uuid: String,
    total_bytes: u64,
    bytes_used: u64,
    sector_size: u32,
    node_size: u32,
    generation: u64,
    incompat: u64,
    compat_ro: u64,
    num_devices: u64,
    root: u64,
    root_level: u8,
    chunk_root: u64,
    chunk_root_level: u8,
    chunks: Vec<Chunk>,
    /// Free bytes (data, metadata) left by the last commit.
    room: Option<(u64, u64)>,
    writable: bool,
    /// The superblock marks a seed device (it must not change).
    seeding: bool,
    /// None for an algorithm this version does not know (not verified).
    csum: Option<data::Csum>,
}

/// A file or directory: the subvolume tree and the inode inside it.
#[derive(Debug, Clone, Copy)]
struct Node {
    tree: u64,
    ino: u64,
}

/// Stands for the empty folder a snapshot shows for a nested subvolume.
const EMPTY_SUBVOL_DIR: u64 = 2;

/// Options for opening a btrfs volume.
pub struct OpenOptions {
    /// Open for writing; the source must have been opened read+write.
    pub writable: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions { writable: false }
    }
}

impl BtrfsFs {
    /// Opens a btrfs filesystem read-only.
    pub fn open(src: Box<dyn DiskSource>, base: u64) -> Result<BtrfsFs> {
        Self::open_with_opts(src, base, &OpenOptions::default())
    }

    /// Opens a btrfs filesystem, optionally with write support.
    pub fn open_with_opts(
        src: Box<dyn DiskSource>,
        base: u64,
        opts: &OpenOptions,
    ) -> Result<BtrfsFs> {
        Self::open_devices(vec![(src, base)], opts)
    }

    /// Opens a volume from its devices, each with the offset where the
    /// filesystem starts. Writing needs all of them.
    pub fn open_devices(
        sources: Vec<(Box<dyn DiskSource>, u64)>,
        opts: &OpenOptions,
    ) -> Result<BtrfsFs> {
        let mut devices: Vec<Device> = Vec::new();
        // The newest superblock describes the volume.
        let mut sb = Vec::new();
        for (src, base) in sources {
            let mut this = vec![0u8; 4096];
            let n = src.read_at(base + SUPER_OFFSET, &mut this)?;
            if n < 4096 {
                return Err(FsError::BadImage(
                    "source too short to contain the btrfs superblock".into(),
                ));
            }
            if &this[SB_MAGIC..SB_MAGIC + 8] != BTRFS_MAGIC {
                return Err(FsError::BadImage(
                    "btrfs magic (_BHRfS_M) missing at 0x10040".into(),
                ));
            }
            if !sb.is_empty() && this[0x20..0x30] != sb[0x20..0x30] {
                return Err(FsError::BadImage(
                    "the devices belong to different volumes".into(),
                ));
            }
            if !sb.is_empty() && opts.writable && le64(&this, SB_GENERATION) != le64(&sb, SB_GENERATION) {
                return Err(FsError::WriteRefused(
                    "the devices are not at the same state; mount the volume on Linux first".into(),
                ));
            }
            let id = le64(&this, 0xC9);
            if devices.iter().all(|d| d.id != id) {
                devices.push(Device {
                    id,
                    src,
                    base,
                    total: le64(&this, 0xD1),
                });
            }
            if sb.is_empty() || le64(&this, SB_GENERATION) > le64(&sb, SB_GENERATION) {
                // the system chunk array and the roots come from here
                sb = this;
            }
        }
        if sb.is_empty() {
            return Err(FsError::BadImage("no device given".into()));
        }
        let mut fsid = [0u8; 16];
        fsid.copy_from_slice(&sb[0x20..0x30]);
        let label_area = &sb[0x12B..0x12B + 256];
        let label_end = label_area.iter().position(|&c| c == 0).unwrap_or(256);
        let label = String::from_utf8_lossy(&label_area[..label_end]).into_owned();
        let total_bytes = le64(&sb, 0x70);
        let bytes_used = le64(&sb, SB_BYTES_USED);
        let sector_size = le32(&sb, 0x90);
        let node_size = le32(&sb, 0x94);
        let generation = le64(&sb, SB_GENERATION);
        let compat_ro = le64(&sb, 0xB4);
        let incompat = le64(&sb, 0xBC);
        let num_devices = le64(&sb, 0x88);
        let root = le64(&sb, SB_ROOT);
        let chunk_root = le64(&sb, SB_CHUNK_ROOT);
        let root_level = sb[0xC6];
        let (log_root, log_level) = (le64(&sb, 0x60), sb[0xC8]);
        let chunk_root_level = sb[0xC7];

        if opts.writable {
            if (devices.len() as u64) < num_devices {
                return Err(FsError::WriteRefused(format!(
                    "the volume spans {} devices and only {} were found",
                    num_devices,
                    devices.len()
                )));
            }
        }
        if opts.writable {
            let seeding = le64(&sb, 0x38) & SUPER_FLAG_SEEDING != 0;
            let csum_known = data::Csum::from_type(le16(&sb, SB_CSUM_TYPE)).is_some();
            if let Some(b) = feature_blockers(csum_known, seeding, incompat, compat_ro)
                .into_iter()
                .next()
            {
                // The seed device is a refusal; the rest, formats not handled.
                return Err(if seeding && b.why == SEED_WHY {
                    FsError::WriteRefused(b.why)
                } else {
                    FsError::Unsupported(b.why)
                });
            }
            if sector_size == 0 || node_size == 0 || node_size > 65536 || sector_size > 65536 {
                return Err(FsError::Corrupt("implausible sector/nodesize".into()));
            }
            if sector_size < 512 || !sector_size.is_power_of_two() {
                return Err(FsError::Corrupt(
                    "sector size must be a power of two".into(),
                ));
            }
        }

        let mut fs = BtrfsFs {
            devices,
            label,
            uuid: hex_uuid(&fsid),
            total_bytes,
            bytes_used,
            sector_size,
            node_size,
            generation,
            incompat,
            compat_ro,
            num_devices,
            root,
            root_level,
            chunk_root,
            chunk_root_level,
            chunks: Vec::new(),
            room: None,
            writable: opts.writable,
            seeding: le64(&sb, 0x38) & SUPER_FLAG_SEEDING != 0,
            csum: data::Csum::from_type(le16(&sb, SB_CSUM_TYPE)),
        };
        fs.load_chunks()?;
        if opts.writable {
            // Fail fast (before any user operation) when the trees cannot be
            // loaded consistently.
            let mut txn = write::Txn::new(&mut fs)?;
            if log_root != 0 {
                // What Linux confirmed after the last commit: put into the
                // trees now, and the log is gone with the commit.
                txn.replay_log(log_root, log_level)?;
                txn.commit()?;
            }
        }
        Ok(fs)
    }

    /// Every reason this volume cannot be written, whether it was opened for
    /// writing or not (empty when it can be).
    pub fn write_blockers(&self) -> Vec<WriteBlock> {
        let mut out = Vec::new();
        if (self.devices.len() as u64) < self.num_devices {
            out.push(WriteBlock::general(format!(
                "the volume spans {} devices and only {} were found",
                self.num_devices,
                self.devices.len()
            )));
        }
        out.extend(feature_blockers(
            self.csum.is_some(),
            self.seeding,
            self.incompat,
            self.compat_ro,
        ));
        out
    }

    /// Returns whether this volume accepts writes.
    pub fn writable(&self) -> bool {
        self.writable
    }

    // ============ b-tree ============

    const HEADER_ITEMS: usize = 0x65; // 101-byte header; items start right after

    /// Reads a tree block and checks it, trying the second copy of a DUP
    /// chunk when the first one is bad.
    fn read_node(&self, logical: u64) -> Result<Vec<u8>> {
        let mut node = vec![0u8; self.node_size as usize];
        if node.len() < Self::HEADER_ITEMS {
            return Err(FsError::Corrupt("implausible sector/nodesize".into()));
        }
        self.read_logical(logical, &mut node)?;
        let Some(csum) = self.csum else {
            return Ok(node);
        };
        if csum.matches(&node, &node[32..]) {
            return Ok(node);
        }
        for which in 0..self.copies(logical)? {
            if self.read_copy(logical, &mut node, which)? && csum.matches(&node, &node[32..]) {
                return Ok(node);
            }
        }
        Err(FsError::Corrupt(format!(
            "checksum mismatch in tree block {}",
            logical
        )))
    }

    /// Collects the items with `low <= key < high`, in order.
    fn walk_keys(
        &self,
        logical: u64,
        level: u8,
        low: (u64, u8, u64),
        high: (u64, u8, u64),
        out: &mut Vec<(DiskKey, Vec<u8>)>,
    ) -> Result<()> {
        if level > 8 {
            return Err(FsError::Corrupt("implausible tree level".into()));
        }
        let node = self.read_node(logical)?;
        let nritems = le32(&node, 0x60) as usize;
        let order = |k: &DiskKey| (k.objectid, k.typ, k.offset);
        let step = if level == 0 { 25 } else { 33 };
        if nritems > (node.len() - Self::HEADER_ITEMS) / step {
            return Err(FsError::Corrupt("leaf item out of block bounds".into()));
        }
        let mut kids = std::collections::HashSet::new();
        for i in 0..nritems {
            let o = Self::HEADER_ITEMS + i * step;
            let key = DiskKey::parse(&node, o);
            if order(&key) >= high {
                break;
            }
            if level == 0 {
                if order(&key) < low {
                    continue;
                }
                // btrfs_item.offset is relative to the start of the data area
                // (right after the 101-byte header)
                let data_off = Self::HEADER_ITEMS + le32(&node, o + 17) as usize;
                let data_size = le32(&node, o + 21) as usize;
                if data_off > node.len() || data_size > node.len() - data_off {
                    return Err(FsError::Corrupt("item data out of block bounds".into()));
                }
                out.push((key, node[data_off..data_off + data_size].to_vec()));
            } else {
                // The child holds the keys before the next pointer's key.
                if i + 1 < nritems && order(&DiskKey::parse(&node, o + step)) <= low {
                    continue;
                }
                let child = le64(&node, o + 17);
                if !kids.insert(child) {
                    return Err(FsError::Corrupt("a tree node lists the same child twice".into()));
                }
                self.walk_keys(child, level - 1, low, high, out)?;
            }
        }
        Ok(())
    }

    /// Collects items of an objectid range [min_oid, max_oid).
    fn walk_tree(
        &self,
        logical: u64,
        level: u8,
        min_oid: u64,
        max_oid: u64,
        out: &mut Vec<(DiskKey, Vec<u8>)>,
    ) -> Result<()> {
        self.walk_keys(logical, level, (min_oid, 0, 0), (max_oid, 0, 0), out)
    }

    // ============ data ============

    /// Reads file data from the disk, verifying the sectors that have a
    /// checksum (files marked nodatasum have none).
    fn read_data(&self, logical: u64, buf: &mut [u8]) -> Result<()> {
        let sector = u64::from(self.sector_size.max(512));
        let start = logical - logical % sector;
        let end = (logical + buf.len() as u64).div_ceil(sector) * sector;
        let mut whole = vec![0u8; (end - start) as usize];
        self.read_logical(start, &mut whole)?;
        if let Some(csum) = self.csum {
            self.verify(csum, start, &mut whole)?;
        }
        let from = (logical - start) as usize;
        buf.copy_from_slice(&whole[from..from + buf.len()]);
        Ok(())
    }

    fn verify(&self, csum: data::Csum, start: u64, whole: &mut [u8]) -> Result<()> {
        // A volume without the checksum tree is read as it is.
        let Ok((root, level)) = self.tree_root(CSUM_TREE_OBJECTID) else {
            return Ok(());
        };
        let sector = u64::from(self.sector_size.max(512));
        let size = csum.size();
        // One item never covers more than its leaf can describe.
        let cover = u64::from(self.node_size) / size as u64 * sector;
        let end = start + whole.len() as u64;
        let mut items = Vec::new();
        self.walk_keys(
            root,
            level,
            (
                EXTENT_CSUM_OBJECTID,
                KEY_EXTENT_CSUM,
                start.saturating_sub(cover),
            ),
            (EXTENT_CSUM_OBJECTID, KEY_EXTENT_CSUM, end),
            &mut items,
        )?;
        for (key, sums) in items {
            for (i, stored) in sums.chunks_exact(size).enumerate() {
                let at = key.offset + i as u64 * sector;
                if at < start || at >= end {
                    continue;
                }
                let from = (at - start) as usize;
                // A sum that starts between sectors, or runs past the data
                // asked for, is not one this read can check.
                let Some(piece) = whole.get_mut(from..from + sector as usize) else {
                    continue;
                };
                if csum.matches(stored, piece) {
                    continue;
                }
                let mut repaired = false;
                for which in 0..self.copies(at)? {
                    if self.read_copy(at, piece, which)? && csum.matches(stored, piece) {
                        repaired = true;
                        break;
                    }
                }
                if !repaired {
                    return Err(FsError::Corrupt(format!(
                        "checksum mismatch in file data at {}",
                        at
                    )));
                }
            }
        }
        Ok(())
    }

    /// Items of an objectid range [min, max) with a type filter.
    fn items_range(
        &self,
        root_logical: u64,
        root_level: u8,
        min_oid: u64,
        max_oid: u64,
        want: impl Fn(&DiskKey) -> bool,
    ) -> Result<Vec<(DiskKey, Vec<u8>)>> {
        let mut out = Vec::new();
        self.walk_tree(root_logical, root_level, min_oid, max_oid, &mut out)?;
        Ok(out.into_iter().filter(|(k, _)| want(k)).collect())
    }

    // ============ subvolume trees ============

    /// Root block and level of a subvolume tree (5 is the top level).
    fn tree_root(&self, tree: u64) -> Result<(u64, u8)> {
        let items = self.items_range(self.root, self.root_level, tree, tree + 1, |k| {
            k.objectid == tree && k.typ == KEY_ROOT_ITEM
        })?;
        let (_, data) = items
            .into_iter()
            .next_back()
            .ok_or_else(|| FsError::Corrupt(format!("ROOT_ITEM {} missing", tree)))?;
        if data.len() < 239 {
            return Err(FsError::Corrupt("truncated root item".into()));
        }
        Ok((le64(&data, 176), data[238]))
    }

    /// Whether `child` is a subvolume that really lives inside `parent`. A
    /// snapshot keeps the name of a nested subvolume, but not its content.
    fn is_child_subvolume(&self, parent: u64, child: u64) -> Result<bool> {
        let refs = self.items_range(self.root, self.root_level, parent, parent + 1, |k| {
            k.objectid == parent && k.typ == KEY_ROOT_REF && k.offset == child
        })?;
        Ok(!refs.is_empty())
    }

    /// Names in a directory and where each one leads. An entry that is a
    /// subvolume leads to the first inode of another tree.
    fn dir_entries(&self, dir: Node) -> Result<Vec<(String, Node)>> {
        if dir.ino == EMPTY_SUBVOL_DIR {
            return Ok(Vec::new());
        }
        let (root, level) = self.tree_root(dir.tree)?;
        let items = self.items_range(root, level, dir.ino, dir.ino + 1, |k| {
            k.typ == KEY_DIR_INDEX && k.objectid == dir.ino
        })?;
        let mut out = Vec::new();
        for (_k, data) in items {
            if data.len() < 30 {
                continue;
            }
            let loc = DiskKey::parse(&data, 0);
            let name_len = le16(&data, 27) as usize;
            if 30 + name_len > data.len() {
                continue;
            }
            let name = String::from_utf8_lossy(&data[30..30 + name_len]).into_owned();
            let node = if loc.typ != KEY_ROOT_ITEM {
                Node {
                    tree: dir.tree,
                    ino: loc.objectid,
                }
            } else if self.is_child_subvolume(dir.tree, loc.objectid)? {
                Node {
                    tree: loc.objectid,
                    ino: FIRST_FREE_OBJECTID,
                }
            } else {
                Node {
                    tree: dir.tree,
                    ino: EMPTY_SUBVOL_DIR,
                }
            };
            out.push((name, node));
        }
        Ok(out)
    }

    fn inode_item(&self, node: Node) -> Result<(u64, u32, u64)> {
        if node.ino == EMPTY_SUBVOL_DIR {
            return Ok((0, 0o040755, 0));
        }
        let ino = node.ino;
        let (root, level) = self.tree_root(node.tree)?;
        let items = self.items_range(root, level, ino, ino + 1, |k| {
            k.typ == KEY_INODE_ITEM && k.objectid == ino
        })?;
        for (_, d) in items {
            if d.len() >= 40 {
                // The inode item may be the modern format (leading generation
                // and transid written by mkfs.btrfs >= 6.x) or the classic
                // 144-byte one. Detect by item size.
                let (size, mode, flags) = if d.len() >= 160 {
                    (le64(&d, 16), le32(&d, 52), le64(&d, 64))
                } else {
                    (le64(&d, 0), le32(&d, 36), 0)
                };
                return Ok((size, mode, flags));
            }
        }
        Err(FsError::NotFound(format!("inode {}", ino)))
    }

    fn extent_items(&self, node: Node) -> Result<Vec<(u64, Vec<u8>)>> {
        let ino = node.ino;
        let (root, level) = self.tree_root(node.tree)?;
        let items = self.items_range(root, level, ino, ino + 1, |k| {
            k.typ == KEY_EXTENT_DATA && k.objectid == ino
        })?;
        let mut v: Vec<(u64, Vec<u8>)> = items.into_iter().map(|(k, d)| (k.offset, d)).collect();
        v.sort_by_key(|(o, _)| *o);
        Ok(v)
    }

    // ============ paths ============

    fn resolve(&self, path: &str) -> Result<(Node, String)> {
        let comps = crate::fs_core::split_path(path)?;
        let mut cur = Node {
            tree: FS_TREE_OBJECTID,
            ino: FIRST_FREE_OBJECTID,
        };
        let mut name = String::from("/");
        for c in comps {
            let entries = self.dir_entries(cur)?;
            match entries.iter().find(|(n, _)| n == &c) {
                Some((_, node)) => {
                    cur = *node;
                    name = c;
                }
                None => return Err(FsError::NotFound(c)),
            }
        }
        Ok((cur, name))
    }

    // ============ information ============

    pub fn info(&self) -> FsInfo {
        let mut features = vec![
            format!("nodesize {}", self.node_size),
            format!("generation {}", self.generation),
        ];
        if self.writable {
            features.insert(0, "read+write".into());
        } else {
            features.insert(0, "read".into());
        }
        FsInfo {
            kind: "btrfs".into(),
            label: self.label.clone(),
            uuid: self.uuid.clone(),
            block_size: self.sector_size as u64,
            block_count: self.total_bytes / self.sector_size.max(1) as u64,
            free_blocks: 0,
            free_inodes: 0,
            features,
            unknown_features: vec![],
            needs_journal_recovery: false,
            warnings: vec![],
        }
    }

    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn uuid(&self) -> &str {
        &self.uuid
    }
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    pub fn bytes_used(&self) -> u64 {
        self.bytes_used
    }
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }
    pub fn node_size(&self) -> u32 {
        self.node_size
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl FileSystem for BtrfsFs {
    fn info(&self) -> FsInfo {
        BtrfsFs::info(self)
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let (node, name) = self.resolve(path)?;
        let (size, mode, flags) = self.inode_item(node)?;
        Ok(Entry {
            name,
            inode: node.ino as u32,
            is_dir: mode & 0xF000 == 0x4000,
            is_symlink: mode & 0xF000 == 0xA000,
            size,
            mode,
            marks: marks_of(flags),
        })
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let (dir, _) = self.resolve(path)?;
        let (_, mode, _) = self.inode_item(dir)?;
        if mode & 0xF000 != 0x4000 {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for (name, child) in self.dir_entries(dir)? {
            if let Ok((size, m, flags)) = self.inode_item(child) {
                out.push(Entry {
                    name,
                    inode: child.ino as u32,
                    is_dir: m & 0xF000 == 0x4000,
                    is_symlink: m & 0xF000 == 0xA000,
                    size,
                    mode: m,
                    marks: marks_of(flags),
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (node, _) = self.resolve(path)?;
        let (size, mode, _) = self.inode_item(node)?;
        if mode & 0xF000 == 0x4000 {
            return Err(FsError::NotAFile(format!("{} is a directory", path)));
        }
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = ((buf.len() as u64).min(size - offset)) as usize;
        let extents = self.extent_items(node)?;
        let sector = self.sector_size.max(512) as usize;
        let mut done = 0usize;
        while done < want {
            let foff = offset + done as u64;
            let rest = &mut buf[done..want];
            // The extent that starts at or before this position, and where
            // the next one starts (a gap between them is a hole).
            let after = extents.partition_point(|(start, _)| *start <= foff);
            let next = extents.get(after).map_or(u64::MAX, |(start, _)| *start);
            let gap = (rest.len() as u64).min(next - foff) as usize;
            let Some((start, d)) = after.checked_sub(1).map(|i| &extents[i]) else {
                rest[..gap].fill(0);
                done += gap;
                continue;
            };
            if d.len() < 21 {
                return Err(FsError::Corrupt("truncated extent".into()));
            }
            let ram_bytes = le64(d, 8) as usize;
            let compression = d[16];
            if d[17] != 0 || le16(d, 18) != 0 {
                return Err(FsError::Unsupported("encoded file data".into()));
            }
            let within = foff - start;
            match d[20] {
                0 => {
                    // INLINE: the data is in the item itself
                    let plain;
                    let content = if compression == 0 {
                        &d[21..]
                    } else {
                        plain = data::decompress(compression, &d[21..], ram_bytes, sector)?;
                        &plain[..]
                    };
                    let content = &content[..content.len().min(ram_bytes)];
                    let from = (within.min(content.len() as u64)) as usize;
                    let take = (content.len() - from).min(rest.len());
                    if take == 0 {
                        rest[..gap].fill(0);
                        done += gap;
                    } else {
                        rest[..take].copy_from_slice(&content[from..from + take]);
                        done += take;
                    }
                }
                kind @ (1 | 2) => {
                    // REGULAR / PREALLOC
                    if d.len() < 53 {
                        return Err(FsError::Corrupt("truncated regular extent".into()));
                    }
                    let disk_bytenr = le64(d, 21);
                    let disk_len = le64(d, 29);
                    // Where this item starts inside the (shared) extent.
                    let skip = le64(d, 37);
                    let num_bytes = le64(d, 45);
                    if within >= num_bytes {
                        rest[..gap].fill(0);
                        done += gap;
                        continue;
                    }
                    let take = (rest.len() as u64).min(num_bytes - within) as usize;
                    let take = take.min(4 << 20);
                    let out = &mut rest[..take];
                    if disk_bytenr == 0 || kind == 2 {
                        // a hole, or preallocated and never written
                        out.fill(0);
                    } else if compression == 0 {
                        self.read_data(disk_bytenr + skip + within, out)?;
                    } else {
                        if disk_len > 1 << 20 {
                            return Err(FsError::Corrupt(
                                "compressed data cannot be decompressed".into(),
                            ));
                        }
                        let mut packed = vec![0u8; disk_len as usize];
                        self.read_data(disk_bytenr, &mut packed)?;
                        let plain = data::decompress(compression, &packed, ram_bytes, sector)?;
                        let from = (skip + within) as usize;
                        let part = plain.get(from..from + take).ok_or_else(|| {
                            FsError::Corrupt("compressed data cannot be decompressed".into())
                        })?;
                        out.copy_from_slice(part);
                    }
                    done += take;
                }
                t => return Err(FsError::Corrupt(format!("unknown extent type {}", t))),
            }
        }
        Ok(want)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let entry = self.lookup(path)?;
        if entry.size > limit {
            return Err(FsError::Unsupported(format!(
                "file is larger than the {} byte limit",
                limit
            )));
        }
        let mut out = vec![0u8; entry.size as usize];
        let n = self.read_file(path, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

// ============ write operations ============

impl BtrfsFs {
    /// Creates or replaces a file with `data` at `path` (COW transaction).
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_from(path, data.len() as u64, &mut &*data)
    }

    /// Creates or replaces `path` with `len` bytes read from `data`, a piece
    /// at a time.
    pub fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        self.transact(len, |t| t.write_file(path, len, data))
    }

    /// Runs one change as a transaction that needs `len` bytes of room.
    fn transact(
        &mut self,
        len: u64,
        run: impl FnOnce(&mut write::Txn<'_>) -> Result<()>,
    ) -> Result<()> {
        self.require_writable()?;
        write::make_room(self, len)?;
        let mut txn = write::Txn::new(self)?;
        run(&mut txn)?;
        txn.commit()
    }

    /// Creates a directory (and missing parents) at `path`.
    pub fn make_dir(&mut self, path: &str) -> Result<()> {
        self.transact(0, |t| t.make_dir(path))
    }

    /// Creates an empty subvolume at `path` (its folder must exist).
    pub fn make_subvolume(&mut self, path: &str) -> Result<()> {
        self.transact(0, |t| t.make_subvolume(path))
    }

    /// Deletes a file, or a directory with all its contents when `recursive`.
    pub fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.transact(0, |t| t.delete(path, recursive))
    }

    fn require_writable(&self) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(FsError::WriteRefused(
                "volume opened read-only; enable write mode and open the source read+write".into(),
            ))
        }
    }
}

/// The marks of an Entry from the inode flags (immutable bit 6, append bit 5).
fn marks_of(flags: u64) -> u8 {
    u8::from(flags & (1 << 6) != 0) | (u8::from(flags & (1 << 5) != 0) << 1)
}
