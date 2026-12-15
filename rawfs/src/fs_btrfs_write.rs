//! btrfs write engine — offline COW transaction.
//!
//! A transaction loads the five mutable trees (root, extent, fs, csum, free
//! space) into memory, applies item-level changes, and re-serializes every
//! changed tree with copy-on-write semantics: new nodes are allocated from
//! the free space model, both DUP stripe copies are written, the extent tree,
//! block-group counters, checksum tree and free space tree are kept
//! consistent, and the superblock is written last so that an interrupted
//! commit leaves the previous generation intact.
//!
//! Build order (bottom-up to avoid circular dependencies):
//! 1. old nodes of every changed tree are released (pinned until the commit);
//! 2. fs tree and checksum tree are planned and their nodes allocated;
//! 3. root tree nodes are planned (layout is value-independent) and allocated;
//! 4-5. the extent tree and the free space tree describe their own blocks:
//!    their nodes are allocated, the need is counted on the result, and the
//!    allocation is redone until both counts agree;
//! 6. block group usage counters are recomputed from the final model;
//! 7. the extent tree is built (self items rewritten once with the real
//!    levels/first keys, then rebuilt — sizes are unchanged so the layout is
//!    identical);
//! 8. root items are updated and the root tree is built and written;
//! 9. data blocks, all new nodes and finally the superblock hit the disk.
//!
//! On-disk formats were verified against images produced by mkfs.btrfs and
//! btrfs-convert 6.14 and are validated by `btrfs check` in CI.

use super::crc32c::{crc32c, name_hash};
use super::data::Csum;
use super::volume::{
    BG_DUP, BG_PROFILES, BG_RAID0, BG_RAID1, BG_RAID1C3, BG_RAID1C4, BG_RAID5, BG_RAID6, BG_RAID10,
};
use super::{
    BtrfsFs, DiskKey, FIRST_FREE_OBJECTID, FS_TREE_OBJECTID, INCOMPAT_MIXED_BACKREF,
    INCOMPAT_SIMPLE_QUOTA, INCOMPAT_SKINNY_METADATA, INCOMPAT_ZONED,
};
use super::{
    FT_DIR, FT_REG_FILE, KEY_ROOT_ITEM, KEY_ROOT_REF, SB_BYTES_USED, SB_CHUNK_ROOT, SB_GENERATION,
    SB_ROOT, file_type, le16 as get16, le32 as get32, le64 as get64,
};
use crate::fs_core::{FsError, Result};
use std::io::Read;

#[path = "fs_btrfs_cow.rs"]
mod cow;
#[path = "fs_btrfs_log.rs"]
pub(super) mod log;
#[path = "fs_btrfs_meta.rs"]
mod meta;
use cow::{BackRef, Block, emit, plan_tree};

// ---- key types -----------------------------------------------------------

const T_INODE_ITEM: u8 = 1;
const T_INODE_REF: u8 = 12;
const T_INODE_EXTREF: u8 = 13;
const T_XATTR_ITEM: u8 = 24;
const T_DIR_ITEM: u8 = 84;
const T_DIR_INDEX: u8 = 96;
const T_EXTENT_DATA: u8 = 108;
const T_EXTENT_CSUM: u8 = 128;
const T_ROOT_BACKREF: u8 = 144;
const T_EXTENT_ITEM: u8 = 168;
const T_METADATA_ITEM: u8 = 169;
const T_EXTENT_OWNER_REF: u8 = 172;
const T_TREE_BLOCK_REF: u8 = 176;
const T_EXTENT_DATA_REF: u8 = 178;
const T_SHARED_BLOCK_REF: u8 = 182;
const T_SHARED_DATA_REF: u8 = 184;
const T_BLOCK_GROUP_ITEM: u8 = 192;
const T_FREE_SPACE_INFO: u8 = 198;
const T_FREE_SPACE_EXTENT: u8 = 199;
const T_FREE_SPACE_BITMAP: u8 = 200;

// ---- root objectids ------------------------------------------------------

const ROOT_TREE: u64 = 1;
const EXTENT_TREE: u64 = 2;
const FS_TREE: u64 = FS_TREE_OBJECTID;
const CSUM_TREE: u64 = 7;
const FST_TREE: u64 = 10;
const BLOCK_GROUP_TREE: u64 = 11;
const T_QGROUP_STATUS: u8 = 240;
const QGROUP_INCONSISTENT: u64 = 1 << 2;
const QGROUP_SIMPLE_MODE: u64 = 1 << 3;
const T_QGROUP_INFO: u8 = 242;
const T_QGROUP_LIMIT: u8 = 244;
const T_QGROUP_RELATION: u8 = 246;
const EXTENT_FLAG_FULL_BACKREF: u64 = 1 << 8;
const CHUNK_TREE: u64 = 3;
const DEV_TREE: u64 = 4;

const T_DEV_EXTENT: u8 = 204;
const T_DEV_ITEM: u8 = 216;
const T_CHUNK_ITEM: u8 = 228;
const BG_SYSTEM: u64 = 1 << 1;
const FIRST_CHUNK_OBJECTID: u64 = 256;
/// Space each stripe of a chunk is divided into.
const STRIPE_LEN: u64 = 64 * 1024;

// ---- flags ----------------------------------------------------------------

const EXTENT_FLAG_DATA: u64 = 1;
const EXTENT_FLAG_TREE_BLOCK: u64 = 2;
const BG_DATA: u64 = 1 << 0;
const BG_METADATA: u64 = 1 << 2;
const FST_USING_BITMAPS: u32 = 1;

/// Quota tree: its counters would go stale.
const QUOTA_TREE: u64 = 8;
const UUID_TREE: u64 = 9;
/// Subvolume and snapshot ids run from 256 up to this one.
const LAST_FREE_OBJECTID: u64 = u64::MAX - 255;

/// Inode item flags (`btrfs_inode_item.flags`).
const INODE_NODATASUM: u64 = 1 << 0;
const INODE_APPEND: u64 = 1 << 5;
const INODE_IMMUTABLE: u64 = 1 << 6;

/// objectid shared by all extent checksum items (`-10` in the kernel).
const CSUM_OBJECTID: u64 = u64::MAX - 9;

/// Largest data extent written at once (the format allows up to 128 MiB).
const EXTENT_BYTES: u64 = 8 * 1024 * 1024;

/// Tree header field offsets (see `btrfs_header`).
const H_BYTENR: usize = 48;
const H_FSID: usize = 32;
const H_FLAGS: usize = 56;
const H_CHUNK_TREE_UUID: usize = 64;
const H_GENERATION: usize = 80;
const H_OWNER: usize = 88;
const H_NRITEMS: usize = 96;
const H_LEVEL: usize = 100;
const HEADER_SIZE: usize = 101;

const SUPER_COPIES: [u64; 2] = [0x400_0000, 0x40_0000_0000];

const LEAF_ITEM_SIZE: usize = 25; // key(17) + offset(4) + size(4)
const NODE_PTR_SIZE: usize = 33; // key(17) + blockptr(8) + generation(8)

type Key = (u64, u8, u64);
type Items = Vec<(Key, Vec<u8>)>;

fn k(objectid: u64, typ: u8, offset: u64) -> Key {
    (objectid, typ, offset)
}

fn put64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn put16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}
// ---------------------------------------------------------------------------
// free space model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BlockGroup {
    start: u64,
    len: u64,
    used: u64,
    /// BTRFS_BLOCK_GROUP_* type flags (DATA/SYSTEM/METADATA | profile bits).
    flags: u64,
    /// Flags of the free space info item (bitmaps or extents mode).
    fst_flags: u32,
    using_bitmaps: bool,
    /// Free ranges [start, len), sorted, non-overlapping.
    free: Vec<(u64, u64)>,
    /// Released by this transaction: free once it commits, but the volume
    /// on disk still points there, so nothing may be written over them.
    pinned: Vec<(u64, u64)>,
}

impl BlockGroup {
    /// The free space as it will be after the commit.
    fn free_after_commit(&self) -> Vec<(u64, u64)> {
        merge_ranges(self.free.iter().chain(&self.pinned).copied().collect())
    }

    fn total_free(&self) -> u64 {
        self.free_after_commit().iter().map(|(_, l)| l).sum()
    }

    /// Keeps whatever is free of [start, start+len) from being allocated,
    /// while still counting it as free.
    fn reserve(&mut self, start: u64, len: u64) {
        let end = start + len;
        let overlaps: Vec<(u64, u64)> = self
            .free
            .iter()
            .filter(|(s, l)| *s < end && s + l > start)
            .map(|(s, l)| {
                let from = (*s).max(start);
                (from, (s + l).min(end) - from)
            })
            .collect();
        for (from, len) in overlaps {
            if self.take(from, len) {
                self.pinned.push((from, len));
            }
        }
    }

    /// Removes [start, start+len) from the free model. Fails when the range
    /// is not fully inside a single free run.
    fn take(&mut self, start: u64, len: u64) -> bool {
        let end = start + len;
        let mut out = Vec::with_capacity(self.free.len() + 1);
        for (s, l) in &self.free {
            let e = s + l;
            if end <= *s || start >= e {
                out.push((*s, *l));
                continue;
            }
            if start < *s || end > e {
                return false;
            }
            if start > *s {
                out.push((*s, start - *s));
            }
            if end < e {
                out.push((end, e - end));
            }
        }
        self.free = out;
        true
    }

    /// Adds [start, start+len) back to the free model, merging neighbors.
    #[cfg(test)]
    fn give(&mut self, start: u64, len: u64) {
        let mut acc = (start, len);
        let mut rest = Vec::new();
        for (s, l) in std::mem::take(&mut self.free) {
            let e = s + l;
            if e >= acc.0 && s <= acc.0 + acc.1 {
                let lo = s.min(acc.0);
                let hi = e.max(acc.0 + acc.1);
                acc = (lo, hi - lo);
            } else {
                rest.push((s, l));
            }
        }
        rest.push(acc);
        rest.sort();
        self.free = rest;
    }

    /// First-fit allocation of `size` bytes with the given alignment.
    fn alloc(&mut self, size: u64, align: u64) -> Option<u64> {
        let snapshot = self.free.clone();
        for (s, l) in snapshot {
            let aligned = ((s + align - 1) / align) * align;
            if aligned + size <= s + l && self.take(aligned, size) {
                return Some(aligned);
            }
        }
        None
    }
}

/// A zoned volume's zone size: its chunks are one zone per stripe, so the
/// smallest single/mirrored chunk gives it (256 MiB for emulated zones).
fn zone_size_of(chunks: &[super::Chunk]) -> u64 {
    chunks
        .iter()
        .filter(|c| c.type_bits & BG_PROFILES & !(BG_DUP | BG_RAID1 | BG_RAID1C3 | BG_RAID1C4) == 0)
        .map(|c| c.len)
        .filter(|l| l.is_power_of_two())
        .min()
        .unwrap_or(256 << 20)
}

fn merge_ranges(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.sort();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (s, l) in v {
        match out.last_mut() {
            Some(last) if last.0 + last.1 >= s => {
                last.1 = last.1.max(s + l - last.0);
            }
            _ => out.push((s, l)),
        }
    }
    out
}

fn count_runs(v: &[(u64, u64)]) -> usize {
    merge_ranges(v.to_vec()).len()
}

// ---------------------------------------------------------------------------
// tree planning / serialization
// ---------------------------------------------------------------------------

fn disk_key(kt: Key) -> DiskKey {
    DiskKey {
        objectid: kt.0,
        typ: kt.1,
        offset: kt.2,
    }
}

/// A tree block with its header filled in: the filesystem and chunk tree
/// UUIDs, where it lives, its generation and owner, how many items it holds,
/// its level, and the WRITTEN flag with the backref revision in the top bits
/// (mixed backref = 1).
#[allow(clippy::too_many_arguments)]
fn node_header(
    node_size: usize,
    fsid: &[u8; 16],
    chunk_tree_uuid: &[u8; 16],
    logical: u64,
    generation: u64,
    owner: u64,
    nritems: usize,
    level: u8,
    backref_rev: u64,
) -> Vec<u8> {
    let mut buf = vec![0u8; node_size];
    buf[H_FSID..H_FSID + 16].copy_from_slice(fsid);
    buf[H_BYTENR..H_BYTENR + 8].copy_from_slice(&logical.to_le_bytes());
    buf[H_FLAGS..H_FLAGS + 8].copy_from_slice(&(1u64 | (backref_rev << 56)).to_le_bytes());
    buf[H_CHUNK_TREE_UUID..H_CHUNK_TREE_UUID + 16].copy_from_slice(chunk_tree_uuid);
    buf[H_GENERATION..H_GENERATION + 8].copy_from_slice(&generation.to_le_bytes());
    buf[H_OWNER..H_OWNER + 8].copy_from_slice(&owner.to_le_bytes());
    buf[H_NRITEMS..H_NRITEMS + 4].copy_from_slice(&(nritems as u32).to_le_bytes());
    buf[H_LEVEL] = level;
    buf
}

fn serialize_leaf(
    items: &[(Key, Vec<u8>)],
    logical: u64,
    generation: u64,
    owner: u64,
    fsid: &[u8; 16],
    chunk_tree_uuid: &[u8; 16],
    node_size: usize,
    backref_rev: u64,
) -> Vec<u8> {
    let mut buf = node_header(
        node_size,
        fsid,
        chunk_tree_uuid,
        logical,
        generation,
        owner,
        items.len(),
        0,
        backref_rev,
    );
    let mut key_off = HEADER_SIZE;
    let mut data_off = node_size;
    for (kt, data) in items {
        let (oid, typ, off) = *kt;
        buf[key_off..key_off + 8].copy_from_slice(&oid.to_le_bytes());
        buf[key_off + 8] = typ;
        buf[key_off + 9..key_off + 17].copy_from_slice(&off.to_le_bytes());
        data_off -= data.len();
        buf[key_off + 17..key_off + 21]
            .copy_from_slice(&((data_off - HEADER_SIZE) as u32).to_le_bytes());
        buf[key_off + 21..key_off + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
        buf[data_off..data_off + data.len()].copy_from_slice(data);
        key_off += LEAF_ITEM_SIZE;
    }
    finish_node(&mut buf);
    buf
}

fn serialize_node(
    ptrs: &[(DiskKey, u64, u64)],
    logical: u64,
    level: u8,
    generation: u64,
    owner: u64,
    fsid: &[u8; 16],
    chunk_tree_uuid: &[u8; 16],
    node_size: usize,
    backref_rev: u64,
) -> Vec<u8> {
    let mut buf = node_header(
        node_size,
        fsid,
        chunk_tree_uuid,
        logical,
        generation,
        owner,
        ptrs.len(),
        level,
        backref_rev,
    );
    let mut off = HEADER_SIZE;
    for (kx, ptr, ptr_generation) in ptrs {
        buf[off..off + 8].copy_from_slice(&kx.objectid.to_le_bytes());
        buf[off + 8] = kx.typ;
        buf[off + 9..off + 17].copy_from_slice(&kx.offset.to_le_bytes());
        buf[off + 17..off + 25].copy_from_slice(&ptr.to_le_bytes());
        buf[off + 25..off + 33].copy_from_slice(&ptr_generation.to_le_bytes());
        off += NODE_PTR_SIZE;
    }
    finish_node(&mut buf);
    buf
}

/// Computes the CRC32C over [32..end) and stores it in the header.
fn finish_node(buf: &mut [u8]) {
    let c = crc32c(&buf[32..]);
    buf[0..4].copy_from_slice(&c.to_le_bytes());
}

// ---------------------------------------------------------------------------
// queued metadata allocations
// ---------------------------------------------------------------------------

/// One new tree block: allocated address, level, owner root and first key.
#[derive(Debug, Clone)]
struct MetaNode {
    logical: u64,
    level: u8,
    owner: u64,
    first_key: DiskKey,
}

/// Extent-tree item for a new tree block (skinny and classic layouts).
fn meta_item(q: &MetaNode, skinny: bool, node_size: u64, generation: u64) -> (Key, Vec<u8>) {
    let mut body = Vec::with_capacity(64);
    put64(&mut body, 1); // refs
    put64(&mut body, generation);
    put64(&mut body, EXTENT_FLAG_TREE_BLOCK);
    if skinny {
        body.push(T_TREE_BLOCK_REF);
        put64(&mut body, q.owner);
        (k(q.logical, T_METADATA_ITEM, q.level as u64), body)
    } else {
        body.extend_from_slice(&q.first_key.objectid.to_le_bytes());
        body.push(q.first_key.typ);
        body.extend_from_slice(&q.first_key.offset.to_le_bytes());
        body.push(q.level);
        body.push(T_TREE_BLOCK_REF);
        put64(&mut body, q.owner);
        (k(q.logical, T_EXTENT_ITEM, node_size), body)
    }
}

/// Assembles the extent-tree item set: old items plus one item per queued
/// new tree block.
fn assemble(
    base: &Items,
    queue: &[MetaNode],
    skinny: bool,
    node_size_u: u64,
    new_gen: u64,
) -> Items {
    let mut v = base.clone();
    for q in queue {
        let (kk, body) = meta_item(q, skinny, node_size_u, new_gen);
        match v.binary_search_by(|(a, _)| a.cmp(&kk)) {
            Ok(i) => v[i].1 = body,
            Err(i) => v.insert(i, (kk, body)),
        }
    }
    v
}

// ---------------------------------------------------------------------------
// transaction
// ---------------------------------------------------------------------------

/// Creates the chunks a write of `len` bytes needs, each in a transaction of
/// its own, so the volume is whole after every one of them.
pub(super) fn make_room(fs: &mut BtrfsFs, len: u64) -> Result<()> {
    // Checksums and tree items for the data, plus room to copy the trees.
    let sum = fs.csum.map_or(4, |c| c.size()) as u64;
    let metadata = len / u64::from(fs.sector_size.max(512)) * sum * 2 + 8 * (1 << 20);
    // Plenty left after the last commit: no need to load the volume again.
    const SPARE: u64 = 16 << 20;
    if let Some((data, meta)) = fs.room {
        if data >= len.saturating_add(SPARE) && meta >= metadata + SPARE {
            return Ok(());
        }
    }
    loop {
        let mut txn = Txn::new(fs)?;
        let kind = if txn.available(BG_METADATA) < metadata {
            BG_METADATA
        } else if txn.available(BG_DATA) < len {
            BG_DATA
        } else {
            return Ok(());
        };
        let before = txn.available(kind);
        // A full device is reported by the write itself, if it does not fit.
        if !txn.add_chunk(kind)? {
            if kind == BG_METADATA && txn.available(BG_DATA) < len && txn.add_chunk(BG_DATA)? {
                txn.commit()?;
                continue;
            }
            return Ok(());
        }
        txn.commit()?;
        if Txn::new(fs)?.available(kind) <= before {
            return Ok(());
        }
    }
}

pub(super) struct Txn<'a> {
    fs: &'a mut BtrfsFs,
    trees: std::collections::HashMap<u64, Items>,
    bgs: Vec<BlockGroup>,
    /// The blocks of each loaded tree, as they are on disk.
    old: std::collections::HashMap<u64, Vec<Block>>,
    /// The root block of each loaded tree.
    old_roots: std::collections::HashMap<u64, u64>,
    changed: std::collections::HashSet<u64>,
    new_gen: u64,
    fsid: [u8; 16],
    chunk_tree_uuid: [u8; 16],
    max_csum_body: usize,
    inline_max: usize,
    /// Backref revision preserved from the original filesystem (1 = mixed).
    backref_rev: u64,
    /// References gained and lost, not yet in the extent tree.
    pending: std::collections::HashMap<(u64, BackRef), i64>,
    /// A chunk this transaction creates, usable once it commits.
    new_chunk: Option<super::Chunk>,
    /// The subvolume tree the current operation changes.
    tree: u64,
    /// Where block group items live (their own tree on newer volumes).
    bg_tree: u64,
    /// Checksum algorithm of the volume.
    csum: Csum,
    /// Zoned volume: the zone size. Space is only handed out at the end of
    /// each block group (zones are written in order).
    zone_size: Option<u64>,
    /// Simple quotas: the generation they were enabled in. Extents older
    /// than that are not counted.
    squota: Option<u64>,
    /// Bytes gained (or lost, negative) by each subvolume's qgroup.
    sq_delta: std::collections::HashMap<u64, i64>,
    /// Owner (header) of the old tree blocks seen while they are released.
    sq_owner: std::collections::HashMap<u64, u64>,
}

/// A device with the gaps of unallocated space on it.
struct Room {
    id: u64,
    item: Vec<u8>,
    gaps: Vec<(u64, u64)>,
    free: u64,
}

/// The rooms of the devices: the gaps between their extents, in units of
/// `unit`, and the total size of the devices.
fn device_rooms(fs: &BtrfsFs, chunks: &Items, dev: &Items, unit: u64) -> (Vec<Room>, u64) {
    let mut rooms = Vec::new();
    let mut total = 0u64;
    for (key, item) in chunks
        .iter()
        .filter(|(kk, d)| kk.1 == T_DEV_ITEM && d.len() >= 98)
    {
        let devid = key.2;
        if fs.device(devid).is_none() {
            continue;
        }
        let mut used: Vec<(u64, u64)> = dev
            .iter()
            .filter(|(kk, d)| kk.0 == devid && kk.1 == T_DEV_EXTENT && d.len() >= 48)
            .map(|(kk, d)| (kk.2, get64(d, 24)))
            .collect();
        used.sort_unstable();
        used.push((get64(item, 8) / unit * unit, 0));
        total += get64(item, 8);
        let mut gaps = Vec::new();
        let mut at = unit;
        for (start, len) in used {
            let from = at.next_multiple_of(unit);
            if start > from {
                gaps.push((from, (start - from) / unit * unit));
            }
            at = at.max(start + len);
        }
        let free = gaps.iter().map(|g| g.1).sum();
        rooms.push(Room {
            id: devid,
            item: item.clone(),
            gaps,
            free,
        });
    }
    (rooms, total)
}

/// What a profile needs: (stripes per device, fewest devices, most devices).
fn layout_shape(layout: u64) -> Option<(u64, usize, usize)> {
    Some(match layout {
        0 => (1, 1, 1),
        BG_DUP => (2, 1, 1),
        BG_RAID0 => (1, 2, usize::MAX),
        BG_RAID1 => (1, 2, 2),
        BG_RAID1C3 => (1, 3, 3),
        BG_RAID1C4 => (1, 4, 4),
        BG_RAID10 => (1, 4, usize::MAX),
        BG_RAID5 => (1, 2, usize::MAX),
        BG_RAID6 => (1, 3, usize::MAX),
        _ => return None,
    })
}

/// Does `room` have room for `per_device` stripes of `size`?
fn fits(room: &Room, size: u64, per_device: u64) -> bool {
    room.gaps.iter().map(|(_, l)| l / size).sum::<u64>() >= per_device
}

/// Where the stripes go: `per_device` of `size` on each of the first `count`
/// devices that have room, as (device, offset on it).
fn stripe_places(rooms: &[Room], size: u64, per_device: u64, count: usize) -> Vec<(u64, u64)> {
    let mut places = Vec::new();
    for room in rooms
        .iter()
        .filter(|r| fits(r, size, per_device))
        .take(count)
    {
        let mut taken = 0;
        for (start, len) in &room.gaps {
            for i in 0..len / size {
                if taken < per_device {
                    places.push((room.id, start + i * size));
                    taken += 1;
                }
            }
        }
    }
    places
}

/// What phase 4 of a commit plans: the extent and free space trees.
struct ExtentFstPlan {
    extent_items: Items,
    extent_shape: cow::Shape,
    extent_allocs: Vec<u64>,
    fst_items: Items,
    fst_shape: cow::Shape,
    fst_allocs: Vec<u64>,
}

/// The block groups the block group items describe, by start.
fn load_block_groups(items: &Items) -> Result<Vec<BlockGroup>> {
    let mut bgs: Vec<BlockGroup> = Vec::new();
    for (key, data) in items {
        if key.1 == T_BLOCK_GROUP_ITEM {
            if data.len() < 24 {
                return Err(FsError::Corrupt("truncated block group item".into()));
            }
            bgs.push(BlockGroup {
                start: key.0,
                len: key.2,
                used: get64(data, 0),
                flags: get64(data, 16),
                fst_flags: 0,
                using_bitmaps: false,
                pinned: Vec::new(),
                free: Vec::new(),
            });
        }
    }
    if bgs.is_empty() {
        return Err(FsError::Corrupt("no block groups found".into()));
    }
    bgs.sort_by_key(|b| b.start);
    Ok(bgs)
}

/// Fills in the free space of each block group from the free space tree, and
/// checks that used plus free adds up to the length of each.
fn load_free_space(bgs: &mut [BlockGroup], fst: &Items, sector: u64) -> Result<()> {
    // free space model from the free space tree
    for b in bgs.iter_mut() {
        for (key, data) in fst {
            if key.0 < b.start || key.0 >= b.start + b.len {
                continue;
            }
            match key.1 {
                T_FREE_SPACE_INFO => {
                    if data.len() >= 8 {
                        b.fst_flags = get32(data, 4);
                        if b.fst_flags & FST_USING_BITMAPS != 0 {
                            b.using_bitmaps = true;
                        }
                    }
                }
                T_FREE_SPACE_EXTENT => b.free.push((key.0, key.2)),
                T_FREE_SPACE_BITMAP => {
                    b.using_bitmaps = true;
                    let mut run_start: Option<u64> = None;
                    for (si, byte) in data.iter().enumerate() {
                        for bit in 0..8u32 {
                            let logical = key.0 + ((si as u64) * 8 + bit as u64) * sector;
                            if logical >= b.start + b.len {
                                break;
                            }
                            let is_free = byte & (1 << bit) != 0;
                            if is_free {
                                if run_start.is_none() {
                                    run_start = Some(logical);
                                }
                            } else if let Some(rs) = run_start.take() {
                                b.free.push((rs, logical - rs));
                            }
                        }
                    }
                    if let Some(rs) = run_start.take() {
                        b.free.push((rs, b.start + b.len - rs));
                    }
                }
                _ => {}
            }
        }
        // damaged records may claim anything
        let end = b.start.saturating_add(b.len);
        let inside =
            |&(s, l): &(u64, u64)| s >= b.start && s.checked_add(l).is_some_and(|e| e <= end);
        if !b.free.iter().all(inside) {
            return Err(FsError::Corrupt("implausible chunk".into()));
        }
        b.free = merge_ranges(std::mem::take(&mut b.free));
        // consistency: used + free must equal the block group length
        let free_total = b.total_free();
        if b.used.checked_add(free_total) != Some(b.len) {
            return Err(FsError::Corrupt(format!(
                "block group at {}: used {} + free {} != length {}",
                b.start, b.used, free_total, b.len
            )));
        }
    }
    Ok(())
}

/// The fsid, chunk tree uuid and backref revision, from the root node header.
fn header_ids(fs: &mut BtrfsFs) -> Result<([u8; 16], [u8; 16], u64)> {
    let mut root_node = vec![0u8; fs.node_size as usize];
    fs.read_logical(fs.root, &mut root_node)?;
    let mut fsid = [0u8; 16];
    fsid.copy_from_slice(&root_node[H_FSID..H_FSID + 16]);
    let mut chunk_tree_uuid = [0u8; 16];
    chunk_tree_uuid.copy_from_slice(&root_node[H_CHUNK_TREE_UUID..H_CHUNK_TREE_UUID + 16]);
    // backref revision lives in the header flags top bits; modern mkfs
    // always sets mixed backref (1)
    let node_flags = get64(&root_node, H_FLAGS);
    let mut backref_rev = (node_flags >> 56) & 0xFF;
    if backref_rev == 0 {
        backref_rev = if fs.incompat & INCOMPAT_MIXED_BACKREF != 0 {
            1
        } else {
            0
        };
    }

    Ok((fsid, chunk_tree_uuid, backref_rev))
}

impl<'a> Txn<'a> {
    /// Loads all mutable trees, block groups and the free space model.
    pub(super) fn new(fs: &'a mut BtrfsFs) -> Result<Txn<'a>> {
        let mut trees: std::collections::HashMap<u64, Items> = std::collections::HashMap::new();
        let mut old: std::collections::HashMap<u64, Vec<Block>> = std::collections::HashMap::new();
        let mut old_roots = std::collections::HashMap::new();

        let (root_items, root_nodes) = collect_tree(fs, fs.root, fs.root_level)?;
        let quota = root_items
            .iter()
            .any(|(key, _)| key.1 == KEY_ROOT_ITEM && key.0 == QUOTA_TREE);
        trees.insert(ROOT_TREE, root_items);
        old.insert(ROOT_TREE, root_nodes);

        let bg_tree = if fs.compat_ro & super::COMPAT_RO_BLOCK_GROUP_TREE != 0 {
            BLOCK_GROUP_TREE
        } else {
            EXTENT_TREE
        };
        let mut wanted = vec![EXTENT_TREE, FS_TREE, CSUM_TREE, FST_TREE];
        if bg_tree != EXTENT_TREE {
            wanted.push(bg_tree);
        }
        if quota {
            wanted.push(QUOTA_TREE);
        }
        for rid in wanted {
            let (bytenr, level) = root_of(&trees[&ROOT_TREE], rid)?;
            let (items, nodes) = collect_tree(fs, bytenr, level)?;
            trees.insert(rid, items);
            old.insert(rid, nodes);
            old_roots.insert(rid, bytenr);
        }

        let mut bgs = load_block_groups(&trees[&bg_tree])?;
        load_free_space(&mut bgs, &trees[&FST_TREE], u64::from(fs.sector_size))?;
        let (fsid, chunk_tree_uuid, backref_rev) = header_ids(fs)?;

        let node_size = fs.node_size as usize;
        let max_csum_body = node_size - HEADER_SIZE - 2 * LEAF_ITEM_SIZE;
        let csum = fs
            .csum
            .ok_or_else(|| FsError::Unsupported("unknown checksum type".into()))?;
        let inline_max = node_size / 2 - 512;

        let fs_incompat_zoned = fs.incompat & INCOMPAT_ZONED != 0;
        let mut txn = Txn {
            new_gen: fs.generation + 1,
            tree: FS_TREE,
            bg_tree,
            csum,
            fs,
            trees,
            bgs,
            old,
            old_roots,
            changed: std::collections::HashSet::new(),
            fsid,
            chunk_tree_uuid,
            max_csum_body,
            inline_max,
            backref_rev,
            new_chunk: None,
            pending: std::collections::HashMap::new(),
            zone_size: None,
            squota: None,
            sq_delta: std::collections::HashMap::new(),
            sq_owner: std::collections::HashMap::new(),
        }
        .reserve_super_copies();
        if fs_incompat_zoned {
            txn.zone_size = Some(zone_size_of(&txn.fs.chunks));
            txn.append_only();
        }
        if quota {
            txn.squota = txn.simple_quota_gen();
            if txn.squota.is_none() {
                txn.distrust_quota();
            }
        }
        Ok(txn)
    }

    /// Zoned volumes only grow at the end of a block group: what lies below
    /// the last used byte stays free on disk but is not handed out (a zone
    /// is freed whole, by moving what is left). The rest is the same
    /// model: those ranges wait like the ones released by this transaction.
    fn append_only(&mut self) {
        for b in &mut self.bgs {
            let end = b.start + b.len;
            let tail = match b.free.last() {
                Some(&(s, l)) if s + l == end => b.free.pop(),
                _ => None,
            };
            let below = std::mem::take(&mut b.free);
            b.pinned.extend(below);
            if let Some(t) = tail {
                b.free.push(t);
            }
        }
    }

    /// With simple quotas, the generation they were enabled in.
    fn simple_quota_gen(&self) -> Option<u64> {
        if self.fs.incompat & INCOMPAT_SIMPLE_QUOTA == 0 {
            return None;
        }
        self.items(QUOTA_TREE)
            .iter()
            .find(|(kk, d)| kk.1 == T_QGROUP_STATUS && d.len() >= 40)
            .filter(|(_, d)| get64(d, 16) & QGROUP_SIMPLE_MODE != 0)
            .map(|(_, d)| get64(d, 32))
    }

    /// A subvolume (not a system tree) owns what it allocates.
    pub(super) fn sq_is_fstree(id: u64) -> bool {
        id == FS_TREE || (FIRST_FREE_OBJECTID..=LAST_FREE_OBJECTID).contains(&id)
    }

    /// Notes `bytes` gained or lost by the qgroup of subvolume `root`, for
    /// something created in generation `gen`.
    pub(super) fn sq_account(&mut self, root: u64, born: u64, bytes: i64) {
        if let Some(enabled) = self.squota {
            if born >= enabled && Self::sq_is_fstree(root) && bytes != 0 {
                *self.sq_delta.entry(root).or_insert(0) += bytes;
            }
        }
    }

    /// Writes the noted changes into the quota tree: the qgroup of each
    /// subvolume and of every group above it.
    fn sq_flush(&mut self) {
        if self.squota.is_none() {
            return;
        }
        let born = self.new_gen;
        let mut deltas: Vec<(u64, i64)> = std::mem::take(&mut self.sq_delta).into_iter().collect();
        deltas.sort_unstable();
        // new subvolumes get their qgroup even if nothing was charged yet
        let roots: Vec<u64> = self
            .items(ROOT_TREE)
            .iter()
            .filter(|(kk, _)| kk.1 == KEY_ROOT_ITEM && Self::sq_is_fstree(kk.0))
            .map(|(kk, _)| kk.0)
            .collect();
        for r in roots {
            if self.changed.contains(&r) && !deltas.iter().any(|(d, _)| *d == r) {
                deltas.push((r, 0));
            }
        }
        for (root, bytes) in deltas {
            let mut todo = vec![root];
            let mut seen = std::collections::HashSet::new();
            while let Some(q) = todo.pop() {
                if !seen.insert(q) {
                    continue;
                }
                let key = k(0, T_QGROUP_INFO, q);
                let items = self.items_mut(QUOTA_TREE);
                match items.binary_search_by(|(a, _)| a.cmp(&key)) {
                    Ok(i) => {
                        let d = &mut items[i].1;
                        if d.len() >= 40 {
                            let rfer = get64(d, 8).saturating_add_signed(bytes);
                            let excl = get64(d, 24).saturating_add_signed(bytes);
                            d[0..8].copy_from_slice(&born.to_le_bytes());
                            d[8..16].copy_from_slice(&rfer.to_le_bytes());
                            d[24..32].copy_from_slice(&excl.to_le_bytes());
                        }
                    }
                    Err(i) => {
                        let mut d = Vec::with_capacity(40);
                        put64(&mut d, born);
                        put64(&mut d, bytes.max(0) as u64);
                        put64(&mut d, 0);
                        put64(&mut d, bytes.max(0) as u64);
                        put64(&mut d, 0);
                        items.insert(i, (key, d));
                        let lim = k(0, T_QGROUP_LIMIT, q);
                        if let Err(j) = items.binary_search_by(|(a, _)| a.cmp(&lim)) {
                            items.insert(j, (lim, vec![0u8; 40]));
                        }
                    }
                }
                // parents: relation items (child, RELATION, parent)
                let items = self.items(QUOTA_TREE);
                let from = items.partition_point(|(a, _)| *a < k(q, T_QGROUP_RELATION, 0));
                for (a, _) in &items[from..] {
                    if a.0 != q || a.1 != T_QGROUP_RELATION {
                        break;
                    }
                    todo.push(a.2);
                }
            }
        }
        if let Some((_, d)) = self
            .items_mut(QUOTA_TREE)
            .iter_mut()
            .find(|(kk, d)| kk.1 == T_QGROUP_STATUS && d.len() >= 16)
        {
            d[8..16].copy_from_slice(&born.to_le_bytes());
        }
        self.mark(QUOTA_TREE);
    }

    /// Quota numbers are not kept here: they are marked as needing a rescan,
    /// which Linux honours.
    fn distrust_quota(&mut self) {
        let generation = self.new_gen;
        let items = self.items_mut(QUOTA_TREE);
        if let Some((_, d)) = items
            .iter_mut()
            .find(|(kk, d)| kk.1 == T_QGROUP_STATUS && d.len() >= 32)
        {
            d[8..16].copy_from_slice(&generation.to_le_bytes());
            let flags = get64(d, 16) | QGROUP_INCONSISTENT;
            d[16..24].copy_from_slice(&flags.to_le_bytes());
        }
        self.mark(QUOTA_TREE);
    }

    /// Makes `tree` the one the operation changes.
    fn select_tree(&mut self, tree: u64) -> Result<()> {
        if !self.trees.contains_key(&tree) {
            let (bytenr, level) = root_of(self.items(ROOT_TREE), tree)?;
            let (items, blocks) = collect_tree(self.fs, bytenr, level)?;
            self.trees.insert(tree, items);
            self.old.insert(tree, blocks);
            self.old_roots.insert(tree, bytenr);
        }
        self.tree = tree;
        Ok(())
    }

    /// A read-only snapshot must not change.
    fn check_not_read_only(&self, tree: u64) -> Result<()> {
        let item = self
            .items(ROOT_TREE)
            .iter()
            .find(|(kk, _)| kk.0 == tree && kk.1 == KEY_ROOT_ITEM);
        // BTRFS_ROOT_SUBVOL_RDONLY
        if item.is_some_and(|(_, d)| d.len() >= 216 && get64(d, 208) & 1 != 0) {
            return Err(FsError::WriteRefused("the snapshot is read-only".into()));
        }
        Ok(())
    }

    /// Follows a directory entry, into another subvolume when it is one.
    fn enter(&mut self, loc: Key) -> Result<u64> {
        if loc.1 != KEY_ROOT_ITEM {
            return Ok(loc.0);
        }
        if !self.fs.is_child_subvolume(self.tree, loc.0)? {
            return Err(FsError::WriteRefused(
                "this folder only marks a subvolume left out of the snapshot".into(),
            ));
        }
        self.select_tree(loc.0)?;
        Ok(FIRST_FREE_OBJECTID)
    }

    /// The copies of the superblock sit inside chunks: nothing may be
    /// allocated over them.
    fn reserve_super_copies(mut self) -> Self {
        for b in &mut self.bgs {
            let Some(chunk) = self.fs.chunks.iter().find(|c| c.logical == b.start) else {
                continue;
            };
            for copy in SUPER_COPIES {
                for (start, len) in chunk.logical_over(copy, STRIPE_LEN) {
                    b.reserve(start, len);
                }
            }
        }
        self
    }

    /// Bytes this transaction can still allocate in block groups of `kind`.
    fn available(&self, kind: u64) -> u64 {
        self.bgs
            .iter()
            .filter(|b| b.flags & kind != 0)
            .flat_map(|b| &b.free)
            .map(|(_, l)| l)
            .sum()
    }

    // ---- chunks -------------------------------------------------------------

    /// Adds a block group of `kind` in unallocated device space, with the
    /// profile of the existing ones. Returns false when the device has no
    /// room for one.
    fn add_chunk(&mut self, kind: u64) -> Result<bool> {
        let Some(profile) = self
            .bgs
            .iter()
            .rev()
            .find(|b| b.flags & kind != 0)
            .map(|b| b.flags)
        else {
            return Ok(false);
        };
        // Never mixed data and metadata groups.
        let profile = profile & (kind | BG_PROFILES);
        let layout = profile & BG_PROFILES;
        let Some((per_device, fewest, most_devices)) = layout_shape(layout) else {
            return Ok(false);
        };

        let (root, level) = root_of(&self.trees[&ROOT_TREE], DEV_TREE)?;
        let (dev, dev_nodes) = collect_tree(self.fs, root, level)?;
        let (chunks, chunk_nodes) =
            collect_tree(self.fs, self.fs.chunk_root, self.fs.chunk_root_level)?;

        // The gaps between the device extents, past the first megabyte.
        const MIB: u64 = 1 << 20;
        // Zoned: every stripe is one whole zone, on a zone boundary, and the
        // first zone (superblock) is left alone.
        let zone = self.zone_size;
        let unit = zone.unwrap_or(MIB);
        let (mut rooms, total) = device_rooms(self.fs, &chunks, &dev, unit);
        // The emptiest devices first.
        rooms.sort_by_key(|r| (std::cmp::Reverse(r.free), r.id));

        let most = if kind == BG_DATA {
            1024 * MIB
        } else {
            256 * MIB
        };
        let tenth = (total / 10).max(32 * MIB);
        let mut size = most.min(tenth) / MIB * MIB;
        if let Some(z) = zone {
            size = z;
        }
        // Shrink until enough devices have room for their stripes.
        let enough =
            |size: u64| rooms.iter().filter(|r| fits(r, size, per_device)).count() >= fewest;
        while zone.is_none() && size >= 8 * MIB && !enough(size) {
            size -= MIB;
        }
        if zone.is_some() && !enough(size) {
            return Ok(false);
        }
        if size < 8 * MIB {
            return Ok(false);
        }
        let mut count = rooms
            .iter()
            .filter(|r| fits(r, size, per_device))
            .count()
            .min(most_devices);
        if layout == BG_RAID10 {
            count -= count % 2;
        }
        let places = stripe_places(&rooms, size, per_device, count);
        let stripes = places.len() as u64;
        let sub_stripes = if layout == BG_RAID10 { 2 } else { 1 };
        let data_stripes = match layout {
            BG_RAID0 => stripes,
            BG_RAID10 => stripes / 2,
            BG_RAID5 => stripes - 1,
            BG_RAID6 => stripes - 2,
            _ => 1,
        };
        let length = size * data_stripes;
        let logical = self
            .fs
            .chunks
            .iter()
            .map(|c| c.logical + c.len)
            .max()
            .ok_or_else(|| FsError::Corrupt("no chunks".into()))?;

        self.trees.insert(DEV_TREE, dev);
        self.old.insert(DEV_TREE, dev_nodes);
        self.trees.insert(CHUNK_TREE, chunks);
        self.old.insert(CHUNK_TREE, chunk_nodes);

        for &(devid, phys) in &places {
            let mut d = Vec::with_capacity(48);
            put64(&mut d, CHUNK_TREE);
            put64(&mut d, FIRST_CHUNK_OBJECTID);
            put64(&mut d, logical);
            put64(&mut d, size);
            d.extend_from_slice(&self.chunk_tree_uuid);
            self.tree_insert(DEV_TREE, k(devid, T_DEV_EXTENT, phys), d);
        }

        let mut item = Vec::new();
        put64(&mut item, length);
        put64(&mut item, EXTENT_TREE);
        put64(&mut item, STRIPE_LEN);
        put64(&mut item, profile);
        put32(&mut item, STRIPE_LEN as u32);
        put32(&mut item, STRIPE_LEN as u32);
        put32(&mut item, self.fs.sector_size);
        put16(&mut item, stripes as u16);
        put16(&mut item, sub_stripes);
        for &(devid, phys) in &places {
            let room = rooms.iter().find(|r| r.id == devid).expect("chosen above");
            put64(&mut item, devid);
            put64(&mut item, phys);
            item.extend_from_slice(&room.item[66..82]);
        }
        self.tree_insert(
            CHUNK_TREE,
            k(FIRST_CHUNK_OBJECTID, T_CHUNK_ITEM, logical),
            item,
        );
        for room in &rooms {
            let mine = places.iter().filter(|p| p.0 == room.id).count() as u64;
            if mine == 0 {
                continue;
            }
            let mut grown = room.item.clone();
            let taken = get64(&grown, 16) + size * mine;
            grown[16..24].copy_from_slice(&taken.to_le_bytes());
            self.tree_insert(CHUNK_TREE, k(1, T_DEV_ITEM, room.id), grown);
        }

        let mut group = Vec::with_capacity(24);
        put64(&mut group, 0);
        put64(&mut group, FIRST_CHUNK_OBJECTID);
        put64(&mut group, profile);
        self.tree_insert(self.bg_tree, k(logical, T_BLOCK_GROUP_ITEM, length), group);
        self.mark(self.bg_tree);
        self.bgs.push(BlockGroup {
            start: logical,
            len: length,
            used: 0,
            flags: profile,
            fst_flags: 0,
            using_bitmaps: false,
            free: Vec::new(),
            pinned: vec![(logical, length)],
        });
        self.new_chunk = Some(super::Chunk {
            logical,
            len: length,
            stripe_len: STRIPE_LEN,
            sub_stripes: u64::from(sub_stripes),
            type_bits: profile,
            stripes: places,
        });
        self.mark(DEV_TREE);
        self.mark(CHUNK_TREE);
        self.mark(FST_TREE);
        Ok(true)
    }

    // ---- free model / allocation ------------------------------------------

    /// A block for the chunk tree, which lives in the system block groups.
    fn alloc_system(&mut self) -> Result<u64> {
        let node_size = u64::from(self.fs.node_size);
        self.bgs
            .iter_mut()
            .filter(|b| b.flags & BG_SYSTEM != 0)
            .find_map(|b| b.alloc(node_size, node_size))
            .ok_or_else(|| {
                FsError::WriteRefused("insufficient free system space for the chunk tree".into())
            })
    }

    fn alloc_meta(&mut self) -> Result<u64> {
        let node_size = self.fs.node_size as u64;
        for b in &mut self.bgs {
            if b.flags & 0x7 & BG_METADATA == 0 {
                continue;
            }
            if let Some(l) = b.alloc(node_size, node_size) {
                return Ok(l);
            }
        }
        Err(FsError::WriteRefused(
            "insufficient free metadata space for a new tree block".into(),
        ))
    }

    fn alloc_data(&mut self, size: u64) -> Result<u64> {
        let sector = self.fs.sector_size as u64;
        for b in &mut self.bgs {
            if b.flags & 0x7 & BG_DATA == 0 {
                continue;
            }
            if let Some(l) = b.alloc(size, sector) {
                return Ok(l);
            }
        }
        Err(FsError::WriteRefused(
            "insufficient free data space for the file contents".into(),
        ))
    }

    fn free_range(&mut self, logical: u64, len: u64) {
        if let Some(b) = self
            .bgs
            .iter_mut()
            .find(|b| logical >= b.start && logical < b.start + b.len)
        {
            let len = len.min(b.start.saturating_add(b.len) - logical);
            b.pinned.push((logical, len));
        }
    }

    // ---- item helpers -------------------------------------------------------

    fn items(&self, root: u64) -> &Items {
        &self.trees[&root]
    }

    fn items_mut(&mut self, root: u64) -> &mut Items {
        self.trees.get_mut(&root).expect("tree loaded")
    }

    fn tree_insert(&mut self, root: u64, key: Key, data: Vec<u8>) {
        let items = self.items_mut(root);
        match items.binary_search_by(|(k2, _)| k2.cmp(&key)) {
            Ok(i) => items[i].1 = data,
            Err(i) => items.insert(i, (key, data)),
        }
    }

    fn tree_remove(&mut self, root: u64, key: Key) {
        let items = self.items_mut(root);
        if let Ok(i) = items.binary_search_by(|(k2, _)| k2.cmp(&key)) {
            items.remove(i);
        }
    }

    fn mark(&mut self, root: u64) {
        self.changed.insert(root);
    }

    // ---- extent tree maintenance -------------------------------------------

    /// Removes the extent-tree item of an old tree block and frees the range.
    fn remove_meta_extent(&mut self, logical: u64, level: u8) -> Result<()> {
        let skinny = self.fs.incompat & INCOMPAT_SKINNY_METADATA != 0;
        let node_size = self.fs.node_size as u64;
        let key = if skinny {
            k(logical, T_METADATA_ITEM, level as u64)
        } else {
            k(logical, T_EXTENT_ITEM, node_size)
        };
        let items = self.items(EXTENT_TREE);
        if let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&key)) {
            let len = if items[i].0.1 == T_EXTENT_ITEM {
                items[i].0.2
            } else {
                node_size
            };
            self.tree_remove(EXTENT_TREE, key);
            self.free_range(logical, len);
            self.mark(FST_TREE);
            Ok(())
        } else {
            Err(FsError::Corrupt(format!(
                "extent item for tree block {} not found",
                logical
            )))
        }
    }

    /// Adds the extent-tree item of a new data extent; its references are
    /// counted when the leaves that name it are written.
    fn add_data_extent(&mut self, logical: u64, len: u64) {
        let mut body = Vec::with_capacity(64);
        put64(&mut body, 0); // refs
        put64(&mut body, self.new_gen);
        put64(&mut body, EXTENT_FLAG_DATA);
        if self.squota.is_some() {
            // the owner is the first inline reference
            let owner = self.tree;
            body.push(T_EXTENT_OWNER_REF);
            put64(&mut body, owner);
            let born = self.new_gen;
            self.sq_account(owner, born, len as i64);
        }
        self.tree_insert(EXTENT_TREE, k(logical, T_EXTENT_ITEM, len), body);
        self.mark(EXTENT_TREE);
    }

    /// Removes the checksum items covering [logical, logical+len).
    fn remove_data_csums(&mut self, logical: u64, len: u64) -> Result<()> {
        let sector = self.fs.sector_size as u64;
        let r0 = logical;
        let r1 = logical + len;
        let mut removals: Vec<Key> = Vec::new();
        let mut replacements: Vec<(Key, Vec<u8>)> = Vec::new();
        // Only the items that can reach the range: the checksum items are
        // sorted by their start, so those are the last one starting at or
        // before `r0` and every one starting before `r1`.
        let overlapping: Vec<(Key, Vec<u8>)> = {
            let items = self.items(CSUM_TREE);
            let first = items.partition_point(|(kk, _)| *kk < k(CSUM_OBJECTID, T_EXTENT_CSUM, r0));
            let from = first.saturating_sub(1);
            items[from..]
                .iter()
                .take_while(|(kk, _)| kk.1 == T_EXTENT_CSUM && kk.2 < r1)
                .cloned()
                .collect()
        };
        for (key, data) in overlapping {
            if key.1 != T_EXTENT_CSUM {
                continue;
            }
            let s0 = key.2;
            let size = self.csum.size() as u64;
            let s1 = s0 + (data.len() as u64 / size) * sector;
            if s1 <= r0 || r1 <= s0 {
                continue;
            }
            let ov0 = r0.max(s0);
            let ov1 = r1.min(s1);
            let bo0 = (((ov0 - s0) / sector) * size) as usize;
            let bo1 = (((ov1 - s0) / sector) * size) as usize;
            let left = data[..bo0].to_vec();
            let right = data[bo1..].to_vec();
            removals.push(key);
            if !left.is_empty() {
                replacements.push((key, left));
            }
            if !right.is_empty() {
                replacements.push((k(CSUM_OBJECTID, T_EXTENT_CSUM, ov1), right));
            }
        }
        for key in removals {
            self.tree_remove(CSUM_TREE, key);
        }
        for (key, body) in replacements {
            self.tree_insert(CSUM_TREE, key, body);
        }
        self.mark(CSUM_TREE);
        Ok(())
    }

    /// Adds checksum items for a data extent (split so each fits a leaf).
    fn add_data_csums(&mut self, logical: u64, data: &[u8]) {
        let sector = self.fs.sector_size as usize;
        let n = data.len() / sector;
        let size = self.csum.size();
        // the kernel's limit for one item
        let per_item = self.max_csum_body / size - 1;
        let mut s = 0usize;
        while s < n {
            let take = (n - s).min(per_item);
            let mut body = Vec::with_capacity(take * size);
            for i in 0..take {
                let c = self.csum.of(&data[(s + i) * sector..(s + i + 1) * sector]);
                body.extend_from_slice(&c[..size]);
            }
            let start = logical + (s as u64) * sector as u64;
            self.tree_insert(CSUM_TREE, k(CSUM_OBJECTID, T_EXTENT_CSUM, start), body);
            s += take;
        }
        self.mark(CSUM_TREE);
    }

    // ---- fs tree helpers ----------------------------------------------------

    fn fs_items(&self) -> &Items {
        self.items(self.tree)
    }

    /// Resolves `path` over the in-memory fs tree into
    /// (parent_oid, name, oid, location key).
    fn resolve_parts(&mut self, path: &str) -> Result<(u64, String, u64, Key)> {
        let comps = crate::fs_core::split_path(path)?;
        if comps.is_empty() {
            return Err(FsError::WriteRefused(
                "cannot operate on the root path".into(),
            ));
        }
        self.select_tree(FS_TREE)?;
        let mut cur = FIRST_FREE_OBJECTID;
        let (last, parents) = comps.split_last().expect("checked not empty");
        for c in parents {
            let Some((loc, _idx)) = self.find_child(cur, c)? else {
                return Err(FsError::NotFound(c.clone()));
            };
            cur = self.enter(loc)?;
        }
        let Some((loc, _idx)) = self.find_child(cur, last)? else {
            return Err(FsError::NotFound(last.clone()));
        };
        // the parent directory is the one we just searched in
        Ok((cur, last.clone(), loc.0, loc))
    }

    /// The DIR_INDEX items of a directory: the items are sorted by key, so
    /// they are one contiguous run.
    fn dir_index_items(&self, dir_oid: u64) -> &[(Key, Vec<u8>)] {
        let items = self.fs_items();
        let from = items.partition_point(|(kk, _)| *kk < k(dir_oid, T_DIR_INDEX, 0));
        let len = items[from..].partition_point(|(kk, _)| kk.0 == dir_oid && kk.1 == T_DIR_INDEX);
        &items[from..from + len]
    }

    /// Finds a child by name using DIR_INDEX items → (location, index).
    pub(super) fn find_child(&self, dir_oid: u64, name: &str) -> Result<Option<(Key, u64)>> {
        for (key, data) in self.dir_index_items(dir_oid) {
            if data.len() >= 30 {
                let name_len = get16(data, 27) as usize;
                if 30 + name_len <= data.len() {
                    let n = String::from_utf8_lossy(&data[30..30 + name_len]);
                    if n == name {
                        let loc = DiskKey::parse(data, 0);
                        return Ok(Some(((loc.objectid, loc.typ, loc.offset), key.2)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Resolves a directory path (possibly the root) to its objectid over
    /// the in-memory fs tree.
    pub(super) fn resolve_dir(&mut self, path: &str) -> Result<u64> {
        let comps = crate::fs_core::split_path(path)?;
        self.select_tree(FS_TREE)?;
        let mut cur = FIRST_FREE_OBJECTID;
        for c in comps {
            match self.find_child(cur, &c)? {
                Some((loc, _)) => cur = self.enter(loc)?,
                None => return Err(FsError::NotFound(c)),
            }
        }
        let mode = self
            .inode_mode(cur)
            .ok_or_else(|| FsError::NotFound(format!("inode {}", cur)))?;
        if mode & 0xF000 != 0x4000 {
            return Err(FsError::NotADirectory(path.to_string()));
        }
        Ok(cur)
    }

    /// Lists children of a directory from DIR_INDEX items.
    pub(super) fn children(&self, dir_oid: u64) -> Vec<(String, Key, u64)> {
        let mut out = Vec::new();
        for (key, data) in self.dir_index_items(dir_oid) {
            if data.len() >= 30 {
                let name_len = get16(data, 27) as usize;
                if 30 + name_len <= data.len() {
                    let name = String::from_utf8_lossy(&data[30..30 + name_len]).into_owned();
                    let loc = DiskKey::parse(data, 0);
                    out.push((name, (loc.objectid, loc.typ, loc.offset), key.2));
                }
            }
        }
        out
    }

    fn next_dir_index(&self, dir_oid: u64) -> u64 {
        // The run is sorted, so the last one is the highest index.
        let last = self
            .dir_index_items(dir_oid)
            .last()
            .map_or(0, |(kk, _)| kk.2);
        last.max(1) + 1
    }

    fn next_oid(&self) -> u64 {
        let mut max = FIRST_FREE_OBJECTID;
        for (key, _) in self.fs_items() {
            if key.0 >= FIRST_FREE_OBJECTID && key.0 > max {
                max = key.0;
            }
        }
        max + 1
    }

    fn inode_mode(&self, oid: u64) -> Option<u32> {
        let items = self.fs_items();
        if let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&k(oid, T_INODE_ITEM, 0))) {
            let d = &items[i].1;
            if d.len() >= 160 {
                return Some(get32(d, 52));
            }
        }
        None
    }

    fn make_inode_item(&self, size: u64, mode: u32, nlink: u32, nbytes: u64) -> Vec<u8> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut d = Vec::with_capacity(160);
        put64(&mut d, self.new_gen); // generation
        put64(&mut d, self.new_gen); // transid
        put64(&mut d, size);
        put64(&mut d, nbytes);
        put64(&mut d, 0); // block_group
        put32(&mut d, nlink);
        put32(&mut d, 0); // uid
        put32(&mut d, 0); // gid
        put32(&mut d, mode);
        put64(&mut d, 0); // rdev
        put64(&mut d, 0); // flags
        put64(&mut d, 0); // sequence
        for _ in 0..4 {
            put64(&mut d, 0); // reserved
        }
        for _ in 0..4 {
            put64(&mut d, now);
            put32(&mut d, 0);
        }
        d
    }

    fn make_dir_entry(&self, loc: Key, ftype: u8, name: &str) -> Vec<u8> {
        super::dir_item_bytes(loc, self.new_gen, ftype, name.as_bytes())
    }

    fn make_inode_ref(&self, index: u64, name: &str) -> Vec<u8> {
        let mut d = Vec::with_capacity(10 + name.len());
        put64(&mut d, index);
        put16(&mut d, name.len() as u16);
        d.extend_from_slice(name.as_bytes());
        d
    }

    /// Adds a name to a directory: DIR_ITEM + DIR_INDEX + INODE_REF.
    fn add_dir_entry(&mut self, parent: u64, name: &str, loc: Key, ftype: u8) {
        let index = self.next_dir_index(parent);
        let hash = name_hash(name.as_bytes()) as u64;
        let entry = self.make_dir_entry(loc, ftype, name);
        // names with the same hash share one item
        let mut same_hash = self
            .fs_item(k(parent, T_DIR_ITEM, hash))
            .unwrap_or_default();
        same_hash.extend_from_slice(&entry);
        self.tree_insert(self.tree, k(parent, T_DIR_ITEM, hash), same_hash);
        self.tree_insert(self.tree, k(parent, T_DIR_INDEX, index), entry);
        // Several names of one inode in one folder share the item. A
        // subvolume is referenced from the root tree instead.
        if loc.1 == T_INODE_ITEM {
            let mut iref = self
                .fs_item(k(loc.0, T_INODE_REF, parent))
                .unwrap_or_default();
            iref.extend_from_slice(&self.make_inode_ref(index, name));
            self.tree_insert(self.tree, k(loc.0, T_INODE_REF, parent), iref);
        }
        self.bump_dir_size(parent, (name.len() * 2) as i64);
        self.mark(self.tree);
    }

    fn fs_item(&self, key: Key) -> Option<Vec<u8>> {
        let items = self.fs_items();
        items
            .binary_search_by(|(kk, _)| kk.cmp(&key))
            .ok()
            .map(|i| items[i].1.clone())
    }

    /// Takes the entry called `name` out of an item that holds several
    /// (`header` bytes before each name, its length at `len_at`); the item
    /// goes away with its last entry.
    fn drop_name(&mut self, key: Key, header: usize, len_at: usize, name: &[u8]) {
        let Some(data) = self.fs_item(key) else {
            return;
        };
        let mut kept = Vec::with_capacity(data.len());
        let mut p = 0usize;
        while p + header <= data.len() {
            let nl = get16(&data, p + len_at) as usize;
            // DIR_ITEM entries also carry data_len bytes after the name.
            let extra = if header == 30 {
                get16(&data, p + 25) as usize
            } else {
                0
            };
            let end = p + header + nl + extra;
            if end > data.len() {
                break;
            }
            if &data[p + header..p + header + nl] != name {
                kept.extend_from_slice(&data[p..end]);
            }
            p = end;
        }
        if kept.is_empty() {
            self.tree_remove(self.tree, key);
        } else {
            self.tree_insert(self.tree, key, kept);
        }
    }

    /// Removes a name from a directory (DIR_ITEM, DIR_INDEX, INODE_REF/EXTREF).
    fn remove_dir_entry(&mut self, parent: u64, name: &str, child_oid: u64) {
        let idx = match self.find_child(parent, name) {
            Ok(found) => found.map(|(_, idx)| idx),
            Err(_) => None,
        };
        if let Some(idx) = idx {
            self.tree_remove(self.tree, k(parent, T_DIR_INDEX, idx));
        }
        let bytes = name.as_bytes();
        let hash = name_hash(bytes) as u64;
        self.drop_name(k(parent, T_DIR_ITEM, hash), 30, 27, bytes);
        self.drop_name(k(child_oid, T_INODE_REF, parent), 10, 8, bytes);
        let extended: Vec<Key> = {
            let items = self.fs_items();
            let from = items.partition_point(|(kk, _)| *kk < k(child_oid, T_INODE_EXTREF, 0));
            items[from..]
                .iter()
                .take_while(|(kk, _)| kk.0 == child_oid && kk.1 == T_INODE_EXTREF)
                .filter(|(_, d)| d.len() >= 18 && get64(d, 0) == parent)
                .map(|(kk, _)| *kk)
                .collect()
        };
        for key in extended {
            self.drop_name(key, 18, 16, bytes);
        }
        self.bump_dir_size(parent, -(name.len() as i64 * 2));
        self.mark(self.tree);
    }

    // ---- protected inodes ----------------------------------------------------

    fn inode_flags(&self, oid: u64) -> u64 {
        match self.fs_item(k(oid, T_INODE_ITEM, 0)) {
            Some(d) if d.len() >= 160 => get64(&d, 64),
            _ => 0,
        }
    }

    fn inode_links(&self, oid: u64) -> u32 {
        match self.fs_item(k(oid, T_INODE_ITEM, 0)) {
            Some(d) if d.len() >= 160 => get32(&d, 40),
            _ => 1,
        }
    }

    fn check_can_add(&self, dir: u64) -> Result<()> {
        if self.inode_flags(dir) & INODE_IMMUTABLE != 0 {
            return Err(FsError::WriteRefused(
                "the folder is marked immutable".into(),
            ));
        }
        Ok(())
    }

    fn check_can_change(&self, oid: u64) -> Result<()> {
        let flags = self.inode_flags(oid);
        if flags & INODE_IMMUTABLE != 0 {
            return Err(FsError::WriteRefused("the file is marked immutable".into()));
        }
        if flags & INODE_APPEND != 0 {
            return Err(FsError::WriteRefused(
                "the file is marked append-only".into(),
            ));
        }
        Ok(())
    }

    fn check_can_remove(&self, dir: u64, oid: u64) -> Result<()> {
        self.check_can_add(dir)?;
        if self.inode_flags(dir) & INODE_APPEND != 0 {
            return Err(FsError::WriteRefused(
                "the folder is marked append-only".into(),
            ));
        }
        self.check_can_change(oid)
    }

    fn bump_dir_size(&mut self, oid: u64, delta: i64) {
        let items = self.items_mut(self.tree);
        if let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&k(oid, T_INODE_ITEM, 0))) {
            if items[i].1.len() >= 160 {
                let size = get64(&items[i].1, 16);
                let nsize = (size as i64 + delta).max(0) as u64;
                items[i].1[16..24].copy_from_slice(&nsize.to_le_bytes());
            }
        }
        self.mark(self.tree);
    }

    // ---- data extents -------------------------------------------------------

    /// Whether a file of this length lives inside its tree item.
    fn is_inline(&self, len: u64) -> bool {
        len <= self.inline_max as u64 && len < u64::from(self.fs.sector_size)
    }

    /// Writes `len` bytes of `data` as extents of inode `oid`, from file
    /// offset 0. The extents go straight to free space, which nothing on the
    /// volume refers to until the commit.
    fn put_file_data(&mut self, oid: u64, len: u64, data: &mut dyn Read) -> Result<()> {
        let sector = u64::from(self.fs.sector_size);
        if len == 0 {
            return Ok(()); // an empty file has no extent item at all
        }
        // inline data must stay below one sector
        if self.is_inline(len) {
            let mut d = Vec::with_capacity(21 + len as usize);
            put64(&mut d, self.new_gen);
            put64(&mut d, len);
            d.push(0); // compression
            d.push(0); // encryption
            put16(&mut d, 0); // other_encoding
            d.push(0); // type = inline
            d.resize(21 + len as usize, 0);
            data.read_exact(&mut d[21..]).map_err(FsError::Io)?;
            self.tree_insert(self.tree, k(oid, T_EXTENT_DATA, 0), d);
            self.mark(self.tree);
            return Ok(());
        }
        let mut off = 0u64;
        let mut chunk = Vec::new();
        while off < len {
            let remaining = len - off;
            let mut best: u64 = 0;
            for b in &self.bgs {
                if b.flags & 0x7 & BG_DATA == 0 {
                    continue;
                }
                for (_, l) in &b.free {
                    if *l > best {
                        best = *l;
                    }
                }
            }
            // extents are sector-aligned; the final tail is rounded UP and
            // zero-padded (the file size keeps the exact length)
            let want = remaining.min(best).min(EXTENT_BYTES);
            let take = want.div_ceil(sector).min(best / sector) * sector;
            if take == 0 {
                return Err(FsError::WriteRefused(
                    "insufficient contiguous free space for a data extent".into(),
                ));
            }
            let logical = self.alloc_data(take)?;
            chunk.clear();
            chunk.resize(take as usize, 0);
            let c = remaining.min(take);
            data.read_exact(&mut chunk[..c as usize])
                .map_err(FsError::Io)?;
            self.fs.write_logical(logical, &chunk)?;
            let mut d = Vec::with_capacity(53);
            put64(&mut d, self.new_gen); // generation
            put64(&mut d, take); // ram_bytes
            d.push(0); // compression
            d.push(0); // encryption
            put16(&mut d, 0); // other_encoding
            d.push(1); // type = regular
            put64(&mut d, logical); // disk_bytenr
            put64(&mut d, take); // disk_num_bytes
            put64(&mut d, 0); // offset
            put64(&mut d, take); // num_bytes
            self.tree_insert(self.tree, k(oid, T_EXTENT_DATA, off), d);
            self.mark(self.tree);
            self.add_data_extent(logical, take);
            // checksums cover the padded extent content on disk
            if self.inode_flags(oid) & INODE_NODATASUM == 0 {
                self.add_data_csums(logical, &chunk);
            }
            off += c;
        }
        Ok(())
    }

    /// Removes all data of inode `oid`. The extents lose their references
    /// when the leaves that named them are released.
    fn remove_file_data(&mut self, oid: u64) -> Result<()> {
        let tree = self.tree;
        self.items_mut(tree)
            .retain(|(kk, _)| kk.0 != oid || kk.1 != T_EXTENT_DATA);
        self.mark(self.tree);
        Ok(())
    }

    // ---- operations ----------------------------------------------------------

    /// Creates or replaces a file.
    pub(super) fn write_file(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        let comps = crate::fs_core::split_path(path)?;
        if comps.is_empty() {
            return Err(FsError::WriteRefused("cannot write the root path".into()));
        }
        let name = comps.last().expect("checked").clone();
        let parent_path = comps[..comps.len() - 1].join("/");
        let parent = self.resolve_dir(&parent_path)?;
        let existing = self.find_child(parent, &name)?;
        let oid = match existing {
            Some((loc, _)) if loc.1 == KEY_ROOT_ITEM => {
                return Err(FsError::NotAFile(format!("{} is a directory", path)));
            }
            Some((loc, _)) => loc.0,
            None => 0,
        };
        match self.inode_mode(oid) {
            Some(m) if m & 0xF000 == 0x4000 => {
                return Err(FsError::NotAFile(format!("{} is a directory", path)));
            }
            Some(m) if m & 0xF000 == 0xA000 => {
                return Err(FsError::WriteRefused(
                    "path is a symbolic link; delete it first".into(),
                ));
            }
            Some(_) => {
                self.check_can_change(oid)?;
                let gen_n = self.new_gen;
                let sector_u = u64::from(self.fs.sector_size);
                let nbytes = if self.is_inline(len) {
                    len
                } else {
                    len.next_multiple_of(sector_u)
                };
                self.remove_file_data(oid)?;
                self.put_file_data(oid, len, data)?;
                let items = self.items_mut(self.tree);
                if let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&k(oid, T_INODE_ITEM, 0))) {
                    let d = &mut items[i].1;
                    if d.len() >= 160 {
                        d[0..8].copy_from_slice(&gen_n.to_le_bytes());
                        d[8..16].copy_from_slice(&gen_n.to_le_bytes());
                        d[16..24].copy_from_slice(&len.to_le_bytes());
                        d[24..32].copy_from_slice(&nbytes.to_le_bytes());
                    }
                }
                self.mark(self.tree);
            }
            None => {
                self.check_can_add(parent)?;
                let new_oid = self.next_oid();
                let sector_u = u64::from(self.fs.sector_size);
                let nbytes = if self.is_inline(len) {
                    len // inline: nbytes = ram_bytes
                } else {
                    len.next_multiple_of(sector_u) // padded extents
                };
                let inode = self.make_inode_item(len, 0o100644, 1, nbytes);
                self.tree_insert(self.tree, k(new_oid, T_INODE_ITEM, 0), inode);
                self.put_file_data(new_oid, len, data)?;
                self.add_dir_entry(parent, &name, (new_oid, T_INODE_ITEM, 0), FT_REG_FILE);
            }
        }
        Ok(())
    }

    /// Creates a directory (parents are created on demand).
    pub(super) fn make_dir(&mut self, path: &str) -> Result<()> {
        let comps = crate::fs_core::split_path(path)?;
        if comps.is_empty() {
            return Err(FsError::WriteRefused("cannot create the root path".into()));
        }
        self.select_tree(FS_TREE)?;
        let mut cur = FIRST_FREE_OBJECTID;
        for (i, c) in comps.iter().enumerate() {
            let last = i + 1 == comps.len();
            match self.find_child(cur, c)? {
                Some((loc, _)) => {
                    if last {
                        return Err(FsError::WriteRefused(format!("'{}' already exists", c)));
                    }
                    cur = self.enter(loc)?;
                }
                None => {
                    self.check_can_add(cur)?;
                    let oid = self.next_oid();
                    let inode = self.make_inode_item(0, 0o040755, 1, 0);
                    self.tree_insert(self.tree, k(oid, T_INODE_ITEM, 0), inode);
                    self.add_dir_entry(cur, c, (oid, T_INODE_ITEM, 0), FT_DIR);
                    cur = oid;
                }
            }
        }
        Ok(())
    }

    /// A random-looking 16-byte id: SHA-256 of the clock, the generation and
    /// the number of trees, cut to 16 bytes (version 4, variant 1 bits).
    fn fresh_uuid(&self) -> [u8; 16] {
        use sha2::Digest;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut h = sha2::Sha256::new();
        h.update(now.to_le_bytes());
        h.update(self.new_gen.to_le_bytes());
        h.update((self.trees.len() as u64).to_le_bytes());
        h.update(self.fsid);
        h.update(std::process::id().to_le_bytes());
        let d = h.finalize();
        let mut u = [0u8; 16];
        u.copy_from_slice(&d[..16]);
        u[6] = (u[6] & 0x0F) | 0x40;
        u[8] = (u[8] & 0x3F) | 0x80;
        u
    }

    /// Registers (or forgets) a subvolume under its uuid in the UUID tree,
    /// when the volume has one (UUID_KEY_SUBVOL: key = the two halves of the
    /// uuid, value = the list of subvolume ids that carry it).
    fn uuid_tree_update(&mut self, uuid: [u8; 16], id: u64, add: bool) -> Result<()> {
        const UUID_KEY_SUBVOL: u8 = 251;
        if uuid == [0u8; 16] || root_of(self.items(ROOT_TREE), UUID_TREE).is_err() {
            return Ok(());
        }
        let back = self.tree;
        self.select_tree(UUID_TREE)?;
        let key = k(get64(&uuid, 0), UUID_KEY_SUBVOL, get64(&uuid, 8));
        let items = self.items_mut(UUID_TREE);
        let at = items.binary_search_by(|(kk, _)| kk.cmp(&key));
        let mut ids: Vec<u64> = match at {
            Ok(i) => items[i].1.chunks_exact(8).map(|c| get64(c, 0)).collect(),
            Err(_) => Vec::new(),
        };
        if add {
            if !ids.contains(&id) {
                ids.push(id);
            }
        } else {
            ids.retain(|&x| x != id);
        }
        let mut val = Vec::new();
        for x in &ids {
            put64(&mut val, *x);
        }
        if at.is_ok() {
            self.tree_remove(UUID_TREE, key);
        }
        if !ids.is_empty() {
            self.tree_insert(UUID_TREE, key, val);
        }
        self.mark(UUID_TREE);
        self.tree = back;
        Ok(())
    }

    /// Creates an empty subvolume called as the last component of `path`
    /// inside an existing folder (of the main tree or of another subvolume).
    pub(super) fn make_subvolume(&mut self, path: &str) -> Result<()> {
        let comps = crate::fs_core::split_path(path)?;
        let Some((name, above)) = comps.split_last() else {
            return Err(FsError::WriteRefused("cannot create the root path".into()));
        };
        let parent = self.resolve_dir(&format!("/{}", above.join("/")))?;
        let ptree = self.tree;
        self.check_not_read_only(ptree)?;
        if self.find_child(parent, name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{}' already exists", name)));
        }
        self.check_can_add(parent)?;
        let gen_n = self.new_gen;
        let node = self.fs.node_size as u64;
        let id = self
            .items(ROOT_TREE)
            .iter()
            .filter(|(kk, _)| {
                kk.1 == KEY_ROOT_ITEM && (FIRST_FREE_OBJECTID..=LAST_FREE_OBJECTID).contains(&kk.0)
            })
            .map(|(kk, _)| kk.0 + 1)
            .max()
            .unwrap_or(FIRST_FREE_OBJECTID)
            .max(FIRST_FREE_OBJECTID);

        // the new tree: its root folder, which is its own parent ("..")
        let root_dir = self.make_inode_item(0, 0o040755, 1, 0);
        let up = self.make_inode_ref(0, "..");
        let tree: Items = vec![
            (k(FIRST_FREE_OBJECTID, T_INODE_ITEM, 0), root_dir),
            (k(FIRST_FREE_OBJECTID, T_INODE_REF, FIRST_FREE_OBJECTID), up),
        ];
        self.trees.insert(id, tree);
        self.old.insert(id, Vec::new());
        self.changed.insert(id);

        // its root item (the root block's address is set when it is written)
        let mut item = self.make_inode_item(3, 0o040755, 1, node);
        item.resize(439, 0);
        item[160..168].copy_from_slice(&gen_n.to_le_bytes());
        item[168..176].copy_from_slice(&FIRST_FREE_OBJECTID.to_le_bytes());
        item[192..200].copy_from_slice(&node.to_le_bytes());
        item[216..220].copy_from_slice(&1u32.to_le_bytes());
        item[239..247].copy_from_slice(&gen_n.to_le_bytes());
        let uuid = self.fresh_uuid();
        item[247..263].copy_from_slice(&uuid);
        item[295..303].copy_from_slice(&gen_n.to_le_bytes());
        item[303..311].copy_from_slice(&gen_n.to_le_bytes());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        item[339..347].copy_from_slice(&now.to_le_bytes());
        self.tree_insert(ROOT_TREE, k(id, KEY_ROOT_ITEM, 0), item);
        self.uuid_tree_update(uuid, id, true)?;

        // the name in the parent folder, and the links between the roots
        let index = self.next_dir_index(parent);
        self.tree = ptree;
        self.add_dir_entry(parent, name, (id, KEY_ROOT_ITEM, u64::MAX), FT_DIR);
        let mut link = Vec::new();
        put64(&mut link, parent);
        put64(&mut link, index);
        put16(&mut link, name.len() as u16);
        link.extend_from_slice(name.as_bytes());
        self.tree_insert(ROOT_TREE, k(ptree, KEY_ROOT_REF, id), link.clone());
        self.tree_insert(ROOT_TREE, k(id, T_ROOT_BACKREF, ptree), link);
        self.mark(ROOT_TREE);
        Ok(())
    }

    /// Deletes a subvolume or snapshot (with everything in it) that the
    /// folder `parent` holds under `name`. What other trees still share
    /// (snapshots) stays for them.
    fn delete_subvolume(
        &mut self,
        parent: u64,
        name: &str,
        id: u64,
        recursive: bool,
    ) -> Result<()> {
        if !recursive {
            return Err(FsError::WriteRefused(
                "a subvolume is deleted with everything in it; use recursive deletion".into(),
            ));
        }
        let ptree = self.tree;
        self.check_not_read_only(ptree)?;
        if id == FS_TREE || !(FIRST_FREE_OBJECTID..=LAST_FREE_OBJECTID).contains(&id) {
            return Err(FsError::WriteRefused(
                "this subvolume cannot be deleted".into(),
            ));
        }
        // the default subvolume is what the volume mounts
        let default = self
            .items(ROOT_TREE)
            .iter()
            .find(|(kk, d)| kk.0 == 6 && kk.1 == T_DIR_ITEM && d.len() >= 17)
            .map(|(_, d)| get64(d, 0));
        if default == Some(id) {
            return Err(FsError::WriteRefused(
                "this is the default subvolume of the volume".into(),
            ));
        }
        let uuid: [u8; 16] = self
            .items(ROOT_TREE)
            .iter()
            .find(|(kk, d)| kk.0 == id && kk.1 == KEY_ROOT_ITEM && d.len() >= 263)
            .map_or([0; 16], |(_, d)| d[247..263].try_into().unwrap());
        self.select_tree(id)?;
        let nested = self.trees[&id]
            .iter()
            .any(|(kk, d)| kk.1 == T_DIR_INDEX && d.len() >= 17 && d[8] == KEY_ROOT_ITEM);
        if nested {
            self.tree = ptree;
            return Err(FsError::WriteRefused(
                "the subvolume holds other subvolumes; delete those first".into(),
            ));
        }
        let old = self.old.remove(&id).unwrap_or_default();
        let root = self
            .old_roots
            .remove(&id)
            .ok_or_else(|| FsError::Corrupt(format!("root block of subvolume {id} unknown")))?;
        self.release(
            &old,
            &std::collections::HashSet::new(),
            root,
            BackRef::Tree(id),
        )?;
        self.apply_refs()?;
        self.trees.remove(&id);
        self.changed.remove(&id);
        self.tree = ptree;
        // its root item(s) and the links
        let keys: Vec<Key> = self
            .items(ROOT_TREE)
            .iter()
            .filter(|(kk, _)| {
                (kk.0 == id && (kk.1 == KEY_ROOT_ITEM || kk.1 == T_ROOT_BACKREF))
                    || (kk.0 == ptree && kk.1 == KEY_ROOT_REF && kk.2 == id)
            })
            .map(|(kk, _)| *kk)
            .collect();
        for key in keys {
            self.tree_remove(ROOT_TREE, key);
        }
        self.mark(ROOT_TREE);
        self.uuid_tree_update(uuid, id, false)?;
        self.tree = ptree;
        self.remove_dir_entry(parent, name, id);
        Ok(())
    }

    /// Deletes a file or a directory tree.
    pub(super) fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        let (parent, name, oid, loc) = self.resolve_parts(path)?;
        if loc.1 == KEY_ROOT_ITEM {
            return self.delete_subvolume(parent, &name, oid, recursive);
        }
        self.delete_oid(parent, &name, oid, recursive)
    }

    pub(super) fn delete_oid(
        &mut self,
        parent: u64,
        name: &str,
        oid: u64,
        recursive: bool,
    ) -> Result<()> {
        self.delete_oid_in(parent, name, oid, recursive, &mut Vec::new())
    }

    /// `open` holds the folders being emptied above this one: a folder that
    /// lists one of them (a loop in a damaged volume) is refused instead of
    /// being followed for ever.
    fn delete_oid_in(
        &mut self,
        parent: u64,
        name: &str,
        oid: u64,
        recursive: bool,
        open: &mut Vec<u64>,
    ) -> Result<()> {
        self.check_can_remove(parent, oid)?;
        let mode = self
            .inode_mode(oid)
            .ok_or_else(|| FsError::NotFound(format!("inode {}", oid)))?;
        if mode & 0xF000 == 0x4000 {
            let children = self.children(oid);
            if !children.is_empty() {
                if !recursive {
                    return Err(FsError::WriteRefused(
                        "directory is not empty; use recursive deletion".into(),
                    ));
                }
                if open.contains(&oid) {
                    return Err(FsError::Corrupt("a folder holds itself".into()));
                }
                // Folders nest far less deep than this in a sound volume.
                if open.len() >= 64 {
                    return Err(FsError::Corrupt("folders nested too deep".into()));
                }
                open.push(oid);
                for (cname, cloc, _) in children {
                    if cloc.1 == KEY_ROOT_ITEM {
                        return Err(FsError::Unsupported(
                            "subvolumes are not supported for writing".into(),
                        ));
                    }
                    self.delete_oid_in(oid, &cname, cloc.0, true, open)?;
                }
                open.pop();
            }
            self.remove_dir_entry(parent, name, oid);
            self.remove_inode_items(oid);
        } else {
            let links = self.inode_links(oid);
            if links > 1 {
                // another name remains: the data stays
                self.remove_dir_entry(parent, name, oid);
                let items = self.items_mut(self.tree);
                if let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&k(oid, T_INODE_ITEM, 0))) {
                    items[i].1[40..44].copy_from_slice(&(links - 1).to_le_bytes());
                }
                self.mark(self.tree);
            } else {
                self.remove_dir_entry(parent, name, oid);
                self.remove_file_data(oid)?;
                self.remove_inode_items(oid);
            }
        }
        Ok(())
    }

    /// Removes INODE_ITEM, remaining refs and XATTR items of an inode.
    fn remove_inode_items(&mut self, oid: u64) {
        let keys: Vec<Key> = self
            .fs_items()
            .iter()
            .filter(|(kk, _)| {
                kk.0 == oid
                    && (kk.1 == T_INODE_ITEM
                        || kk.1 == T_INODE_REF
                        || kk.1 == T_INODE_EXTREF
                        || kk.1 == T_XATTR_ITEM
                        || kk.1 == T_EXTENT_DATA)
            })
            .map(|(kk, _)| *kk)
            .collect();
        for kk in keys {
            self.tree_remove(self.tree, kk);
        }
        self.mark(self.tree);
    }

    // ---- free space tree -------------------------------------------------------

    /// Builds the FST items for the given block group state (pure function).
    fn fst_items(&self, bgs: &[BlockGroup]) -> Items {
        let sector = self.fs.sector_size as u64;
        let bitmap_range = sector * 1024 * 8; // 1024-byte bitmap bodies
        let mut out: Items = Vec::new();
        for b in bgs {
            let mut has_bitmap = b.using_bitmaps;
            if !has_bitmap {
                has_bitmap =
                    self.trees
                        .get(&FST_TREE)
                        .expect("fst loaded")
                        .iter()
                        .any(|(kk, _)| {
                            kk.1 == T_FREE_SPACE_BITMAP && kk.0 >= b.start && kk.0 < b.start + b.len
                        });
            }
            let runs = count_runs(&b.free_after_commit());
            let flags = if has_bitmap {
                b.fst_flags | FST_USING_BITMAPS
            } else {
                b.fst_flags & !FST_USING_BITMAPS
            };
            let mut info = Vec::with_capacity(8);
            put32(&mut info, runs as u32);
            put32(&mut info, flags);
            out.push((k(b.start, T_FREE_SPACE_INFO, b.len), info));
            let free = b.free_after_commit();
            if !has_bitmap {
                for (s, l) in free {
                    out.push((k(s, T_FREE_SPACE_EXTENT, l), Vec::new()));
                }
            } else {
                let mut t = b.start;
                let end = b.start + b.len;
                while t < end {
                    let tlen = (end - t).min(bitmap_range);
                    let bits = ((tlen + sector - 1) / sector) as usize;
                    let mut body = vec![0u8; bits.div_ceil(8)];
                    for &(s, l) in &free {
                        if s + l <= t || s >= t + tlen {
                            continue;
                        }
                        let b0 = ((s.max(t) - t) / sector) as usize;
                        let b1 = (((s.min(t + tlen) + l) - t) / sector) as usize;
                        for bit in b0..b1.min(bits) {
                            body[bit / 8] |= 1 << (bit % 8);
                        }
                    }
                    out.push((k(t, T_FREE_SPACE_BITMAP, tlen), body));
                    t += tlen;
                }
            }
        }
        out.sort_by(|a, b2| a.0.cmp(&b2.0));
        out
    }

    // ---- commit ---------------------------------------------------------------

    /// Phase 1 of a commit: the subvolume trees get their new paths, then
    /// the old ones are let go. Returns the subvolumes it handled.
    fn commit_subvolumes(
        &mut self,
        plans: &mut std::collections::HashMap<u64, Vec<Vec<u8>>>,
        queue: &mut Vec<MetaNode>,
    ) -> Result<Vec<u64>> {
        let node_size = self.fs.node_size as usize;
        let mut subvolumes: Vec<u64> = self
            .changed
            .iter()
            .copied()
            .filter(|&t| t == FS_TREE || (FIRST_FREE_OBJECTID..=LAST_FREE_OBJECTID).contains(&t))
            .collect();
        subvolumes.sort_unstable();
        for &tree in &subvolumes {
            self.check_not_read_only(tree)?;
            self.tree = tree;
            let old = self.old.remove(&tree).unwrap_or_default();
            // A subvolume made in this transaction has no old root.
            let root = self.old_roots.get(&tree).copied();
            let items = self.sorted(tree);
            let shape = plan_tree(&items, &old, &|l| Some(l) != root, node_size)?;
            let kept = shape.kept();
            let allocs = self.queue_blocks(tree, &shape, queue)?;
            // What the new blocks point at gains a reference...
            for (level, slots) in shape.levels.iter().enumerate() {
                for slot in slots {
                    let cow::Slot::New { range, .. } = slot else {
                        continue;
                    };
                    if level == 0 {
                        for (extent, ino, offset) in Self::leaf_extents(&items[range.clone()]) {
                            let by = BackRef::Data {
                                root: tree,
                                ino,
                                offset,
                            };
                            self.pend(extent, by, 1);
                        }
                    } else {
                        for child in &shape.levels[level - 1][range.clone()] {
                            if let cow::Slot::Keep { logical, .. } = child {
                                self.pend(*logical, BackRef::Tree(tree), 1);
                            }
                        }
                    }
                }
            }
            // ...before the old tree loses its own.
            if let Some(root) = root {
                self.release(&old, &kept, root, BackRef::Tree(tree))?;
            }
            self.apply_refs()?;
            plans.insert(
                tree,
                emit(
                    &shape,
                    &items,
                    &allocs,
                    node_size,
                    self.new_gen,
                    tree,
                    &self.fsid,
                    &self.chunk_tree_uuid,
                    self.backref_rev,
                )?,
            );
        }

        self.sq_flush();
        Ok(subvolumes)
    }

    /// Phase 2 of a commit: the checksum, device, chunk, quota and UUID
    /// trees.
    fn commit_other_trees(
        &mut self,
        plans: &mut std::collections::HashMap<u64, Vec<Vec<u8>>>,
        queue: &mut Vec<MetaNode>,
    ) -> Result<()> {
        let node_size = self.fs.node_size as usize;
        for tree in [CSUM_TREE, DEV_TREE, CHUNK_TREE, QUOTA_TREE, UUID_TREE] {
            if !self.changed.contains(&tree) {
                continue;
            }
            let old = self.old.remove(&tree).unwrap_or_default();
            let root = self.old_roots.get(&tree).copied();
            let items = self.sorted(tree);
            let shape = plan_tree(&items, &old, &|l| Some(l) != root, node_size)?;
            let kept = shape.kept();
            for b in old.iter().filter(|b| !kept.contains(&b.logical)) {
                self.remove_meta_extent(b.logical, b.level)?;
            }
            // The chunk tree is found before it is known which tree is
            // which, so it is also described by the root block alone.
            let allocs = self.queue_blocks(tree, &shape, queue)?;
            plans.insert(
                tree,
                emit(
                    &shape,
                    &items,
                    &allocs,
                    node_size,
                    self.new_gen,
                    tree,
                    &self.fsid,
                    &self.chunk_tree_uuid,
                    self.backref_rev,
                )?,
            );
        }
        Ok(())
    }

    /// Phase 3 of a commit: the root tree and the block group tree are
    /// written whole. Their layout does not depend on values, so the blocks
    /// are taken now and filled once the values are known.
    fn plan_whole_trees(
        &mut self,
        queue: &mut Vec<MetaNode>,
    ) -> Result<std::collections::HashMap<u64, (cow::Shape, Vec<u64>)>> {
        let node_size = self.fs.node_size as usize;
        //         does not depend on values, so the blocks are taken now and
        //         filled once the values are known.
        let mut whole = vec![ROOT_TREE];
        if self.bg_tree != EXTENT_TREE {
            whole.push(self.bg_tree);
        }
        let mut whole_blocks = std::collections::HashMap::new();
        for &tree in &whole {
            for b in self.old.remove(&tree).unwrap_or_default() {
                self.remove_meta_extent(b.logical, b.level)?;
            }
            let items = self.sorted(tree);
            let shape = plan_tree(&items, &[], &|_| false, node_size)?;
            let allocs = self.queue_blocks(tree, &shape, queue)?;
            whole_blocks.insert(tree, (shape, allocs));
        }
        Ok(whole_blocks)
    }

    /// Phase 4 of a commit: plans the extent and free space trees.
    fn plan_extent_and_fst(&mut self, queue: &mut Vec<MetaNode>) -> Result<ExtentFstPlan> {
        let node_size = self.fs.node_size as usize;
        let node_size_u = self.fs.node_size as u64;
        let skinny = self.fs.incompat & INCOMPAT_SKINNY_METADATA != 0;
        let base = self.sorted(EXTENT_TREE);
        let new_gen = self.new_gen;
        let extent_old = self.old.remove(&EXTENT_TREE).unwrap_or_default();
        let fst_old = self.old.remove(&FST_TREE).unwrap_or_default();
        let mut released: std::collections::HashSet<u64> =
            [self.old_roots[&EXTENT_TREE], self.old_roots[&FST_TREE]]
                .into_iter()
                .collect();
        let before_bgs = self.bgs.clone();
        let before_queue = queue.len();
        let (mut n_extent, mut n_fst) = (1usize, 1usize);
        // Level and first key of each new extent-tree block, from the last
        // plan: they go into the items the plan is made from, so the plan
        // and what is written agree (a level is part of a skinny key).
        let mut guess: Vec<(u8, Key)> = Vec::new();
        let mut tries = 0;
        let plan = loop {
            tries += 1;
            if tries > 200 {
                return Err(FsError::WriteRefused(
                    "internal: free space tree node count did not converge".into(),
                ));
            }
            self.bgs = before_bgs.clone();
            queue.truncate(before_queue);
            let mut items = base.clone();
            for b in extent_old.iter().chain(&fst_old) {
                if released.contains(&b.logical) {
                    let key = if skinny {
                        k(b.logical, T_METADATA_ITEM, u64::from(b.level))
                    } else {
                        k(b.logical, T_EXTENT_ITEM, node_size_u)
                    };
                    let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&key)) else {
                        return Err(FsError::Corrupt(format!(
                            "extent item for tree block {} not found",
                            b.logical
                        )));
                    };
                    items.remove(i);
                    self.free_range(b.logical, node_size_u);
                }
            }
            let mut allocs = Vec::with_capacity(n_extent + n_fst);
            for i in 0..n_extent + n_fst {
                let l = self.alloc_meta()?;
                allocs.push(l);
                let (level, first) = match guess.get(i) {
                    Some(&g) if i < n_extent => g,
                    _ => (0, (0, 0, 0)),
                };
                queue.push(MetaNode {
                    logical: l,
                    level,
                    owner: if i < n_extent { EXTENT_TREE } else { FST_TREE },
                    first_key: disk_key(first),
                });
            }
            let fst_allocs = allocs.split_off(n_extent);
            // block group usage from the allocations so far
            let used: Vec<(u64, u64, u64)> = self
                .bgs
                .iter()
                .map(|b| (b.start, b.len, b.len.saturating_sub(b.total_free())))
                .collect();
            if self.bg_tree == EXTENT_TREE {
                set_usage(&mut items, &used);
            }
            let fst_items = self.fst_items(&self.bgs);
            let fst_shape =
                plan_tree(&fst_items, &fst_old, &|l| !released.contains(&l), node_size)?;
            let fst_blocks = fst_shape.new_blocks();
            for (q, (level, first)) in queue[before_queue + n_extent..].iter_mut().zip(&fst_blocks)
            {
                q.level = *level;
                q.first_key = disk_key(*first);
            }
            let sim = assemble(&items, &queue, skinny, node_size_u, new_gen);
            let extent_shape =
                plan_tree(&sim, &extent_old, &|l| !released.contains(&l), node_size)?;
            let extent_blocks = extent_shape.new_blocks();
            let mut settled = true;
            for (old, shape) in [(&extent_old, &extent_shape), (&fst_old, &fst_shape)] {
                let kept = shape.kept();
                for b in old.iter() {
                    if !kept.contains(&b.logical) && released.insert(b.logical) {
                        settled = false;
                    }
                }
            }
            if !settled || extent_blocks.len() != n_extent || fst_blocks.len() != n_fst {
                n_extent = extent_blocks.len();
                n_fst = fst_blocks.len();
                guess = extent_blocks;
                continue;
            }
            for (q, (level, first)) in queue[before_queue..before_queue + n_extent]
                .iter_mut()
                .zip(&extent_blocks)
            {
                q.level = *level;
                q.first_key = disk_key(*first);
            }
            // The level is in the key of a skinny item and the first key in
            // the body of a classic one: if they changed, the plan was made
            // from other items and is made again.
            let items = assemble(&items, &queue, skinny, node_size_u, new_gen);
            if items != sim {
                guess = extent_blocks;
                continue;
            }
            break ExtentFstPlan {
                extent_items: items,
                extent_shape,
                extent_allocs: allocs,
                fst_items,
                fst_shape,
                fst_allocs,
            };
        };
        Ok(plan)
    }

    /// The blocks of one tree, built from its plan.
    fn emit_tree(
        &self,
        shape: &cow::Shape,
        items: &Items,
        allocs: &[u64],
        tree: u64,
    ) -> Result<Vec<Vec<u8>>> {
        emit(
            shape,
            items,
            allocs,
            self.fs.node_size as usize,
            self.new_gen,
            tree,
            &self.fsid,
            &self.chunk_tree_uuid,
            self.backref_rev,
        )
    }

    /// Serializes every changed tree and writes the new superblock.
    pub(super) fn commit(&mut self) -> Result<()> {
        let mut plans: std::collections::HashMap<u64, Vec<Vec<u8>>> =
            std::collections::HashMap::new();
        let mut queue: Vec<MetaNode> = Vec::new();

        let subvolumes = self.commit_subvolumes(&mut plans, &mut queue)?;
        self.commit_other_trees(&mut plans, &mut queue)?;
        let whole_blocks = self.plan_whole_trees(&mut queue)?;

        // ---- 4. extent and free space trees --------------------------------
        // Both describe their own blocks: which old blocks can stay and how
        // many new ones are needed depend on each other. Try, look at the
        // result, and repeat until it agrees with what was assumed.
        let ExtentFstPlan {
            extent_items,
            extent_shape,
            extent_allocs,
            fst_items,
            fst_shape,
            fst_allocs,
        } = self.plan_extent_and_fst(&mut queue)?;
        plans.insert(
            FST_TREE,
            self.emit_tree(&fst_shape, &fst_items, &fst_allocs, FST_TREE)?,
        );
        plans.insert(
            EXTENT_TREE,
            self.emit_tree(&extent_shape, &extent_items, &extent_allocs, EXTENT_TREE)?,
        );
        if self.bg_tree != EXTENT_TREE {
            let used: Vec<(u64, u64, u64)> = self
                .bgs
                .iter()
                .map(|b| (b.start, b.len, b.len.saturating_sub(b.total_free())))
                .collect();
            let mut items = self.sorted(self.bg_tree);
            set_usage(&mut items, &used);
            let (shape, allocs) = &whole_blocks[&self.bg_tree];
            let bufs = self.emit_tree(shape, &items, allocs, self.bg_tree)?;
            plans.insert(self.bg_tree, bufs);
        }

        self.update_root_items(&plans, self.new_gen);
        {
            let items = self.sorted(ROOT_TREE);
            let (shape, allocs) = &whole_blocks[&ROOT_TREE];
            let bufs = self.emit_tree(shape, &items, allocs, ROOT_TREE)?;
            plans.insert(ROOT_TREE, bufs);
        }

        let (root_bytenr, root_level) = self.write_tree_blocks(&plans, &subvolumes)?;
        self.write_superblocks(&plans, root_bytenr, root_level)
    }

    /// Phase 5 of a commit: each written tree's root item gets the new root
    /// block, level and generation.
    fn update_root_items(
        &mut self,
        plans: &std::collections::HashMap<u64, Vec<Vec<u8>>>,
        new_gen: u64,
    ) {
        for (&tree, bufs) in plans {
            // the root block is always written, and comes last
            let Some(root) = bufs.last() else {
                continue;
            };
            let (bytenr, level) = (get64(root, H_BYTENR), root[H_LEVEL]);
            let items = self.trees.get_mut(&ROOT_TREE).expect("root");
            if let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&k(tree, KEY_ROOT_ITEM, 0))) {
                let d = &mut items[i].1;
                if d.len() >= 247 {
                    d[160..168].copy_from_slice(&new_gen.to_le_bytes());
                    d[176..184].copy_from_slice(&bytenr.to_le_bytes());
                    d[238] = level;
                    d[239..247].copy_from_slice(&new_gen.to_le_bytes());
                }
            } else if tree >= FIRST_FREE_OBJECTID && tree <= LAST_FREE_OBJECTID {
                // a snapshot's root item is keyed by its transaction
                if let Some((_, d)) = items
                    .iter_mut()
                    .find(|(kk, d)| kk.0 == tree && kk.1 == KEY_ROOT_ITEM && d.len() >= 247)
                {
                    d[160..168].copy_from_slice(&new_gen.to_le_bytes());
                    d[176..184].copy_from_slice(&bytenr.to_le_bytes());
                    d[238] = level;
                    d[239..247].copy_from_slice(&new_gen.to_le_bytes());
                }
            }
        }
    }

    /// Phase 10 of a commit: the nodes of every tree, children before the
    /// root tree (the data is already written). Returns the new root tree's
    /// address and level.
    fn write_tree_blocks(
        &mut self,
        plans: &std::collections::HashMap<u64, Vec<Vec<u8>>>,
        subvolumes: &[u64],
    ) -> Result<(u64, u8)> {
        let mut root_bytenr = 0u64;
        let mut root_level = 0u8;
        let mut order = subvolumes.to_vec();
        order.extend([CSUM_TREE, DEV_TREE, CHUNK_TREE, QUOTA_TREE, UUID_TREE]);
        if self.bg_tree != EXTENT_TREE {
            order.push(self.bg_tree);
        }
        order.extend([FST_TREE, EXTENT_TREE, ROOT_TREE]);
        for rid in order {
            if let Some(bufs) = plans.get(&rid) {
                for b in bufs {
                    let logical = get64(b, H_BYTENR);
                    // The trees are built with CRC32C; other volumes get
                    // their own checksum here.
                    if self.csum == Csum::Crc32c {
                        self.fs.write_logical(logical, b)?;
                    } else {
                        let mut block = b.clone();
                        let c = self.csum.of(&block[32..]);
                        block[..32].copy_from_slice(&c);
                        self.fs.write_logical(logical, &block)?;
                    }
                }
                if rid == ROOT_TREE && !bufs.is_empty() {
                    let last = &bufs[bufs.len() - 1];
                    root_bytenr = get64(last, H_BYTENR);
                    root_level = last[H_LEVEL];
                }
            }
        }

        // Everything above must be on the medium before the commit point.
        self.fs.flush()?;
        Ok((root_bytenr, root_level))
    }

    /// The superblocks (written last: the commit point), one per device and
    /// their copies, then the new state in memory.
    fn write_superblocks(
        &mut self,
        plans: &std::collections::HashMap<u64, Vec<Vec<u8>>>,
        root_bytenr: u64,
        root_level: u8,
    ) -> Result<()> {
        let total_used: u64 = self
            .bgs
            .iter()
            .map(|b| b.len.saturating_sub(b.total_free()))
            .sum();
        // The chunk tree is found through the superblock itself.
        let chunk_root = plans
            .get(&CHUNK_TREE)
            .and_then(|bufs| bufs.last())
            .map(|b| (get64(b, H_BYTENR), b[H_LEVEL]));
        let mut supers = Vec::with_capacity(self.fs.devices.len());
        for device in &self.fs.devices {
            let mut sb = vec![0u8; 4096];
            let n = device
                .src
                .read_at(device.base + super::SUPER_OFFSET, &mut sb)
                .map_err(FsError::Io)?;
            if n < 4096 {
                return Err(FsError::Corrupt("short superblock read".into()));
            }
            sb[SB_GENERATION..SB_GENERATION + 8].copy_from_slice(&self.new_gen.to_le_bytes());
            sb[SB_ROOT..SB_ROOT + 8].copy_from_slice(&root_bytenr.to_le_bytes());
            sb[SB_BYTES_USED..SB_BYTES_USED + 8].copy_from_slice(&total_used.to_le_bytes());
            sb[0xC6] = root_level;
            // the log (if any) has been replayed into the trees above
            sb[0x60..0x70].fill(0);
            sb[0xC8] = 0;
            if let (Some((bytenr, level)), Some(chunk)) = (chunk_root, &self.new_chunk) {
                sb[SB_CHUNK_ROOT..SB_CHUNK_ROOT + 8].copy_from_slice(&bytenr.to_le_bytes());
                sb[0xA4..0xAC].copy_from_slice(&self.new_gen.to_le_bytes());
                sb[0xC7] = level;
                let mine = chunk.stripes.iter().filter(|s| s.0 == device.id).count() as u64;
                let per_stripe = chunk.len / chunk.data_stripes().max(1);
                let taken = get64(&sb, 0xD9) + per_stripe * mine;
                sb[0xD9..0xE1].copy_from_slice(&taken.to_le_bytes());
            }
            supers.push(sb);
        }
        for (device, sb) in self.fs.devices.iter().zip(&mut supers) {
            let c = self.csum.of(&sb[32..]);
            sb[0..32].copy_from_slice(&c);
            device
                .src
                .write_at(device.base + super::SUPER_OFFSET, sb)
                .map_err(FsError::Io)?;
        }
        self.fs.flush()?;
        // the copies at 64 MiB and 256 GiB, each with its own address
        for (device, sb) in self.fs.devices.iter().zip(&mut supers) {
            for copy in SUPER_COPIES {
                if copy + 4096 > device.total {
                    continue;
                }
                sb[0x30..0x38].copy_from_slice(&copy.to_le_bytes());
                let c = self.csum.of(&sb[32..]);
                sb[0..32].copy_from_slice(&c);
                device
                    .src
                    .write_at(device.base + copy, sb)
                    .map_err(FsError::Io)?;
            }
        }
        self.fs.flush()?;

        self.fs.generation = self.new_gen;
        self.fs.root = root_bytenr;
        self.fs.root_level = root_level;
        self.fs.bytes_used = total_used;
        let left = |kind: u64| -> u64 {
            self.bgs
                .iter()
                .filter(|b| b.flags & kind != 0)
                .map(BlockGroup::total_free)
                .sum()
        };
        self.fs.room = Some((left(BG_DATA), left(BG_METADATA)));
        if let (Some((bytenr, level)), Some(chunk)) = (chunk_root, self.new_chunk.take()) {
            self.fs.chunk_root = bytenr;
            self.fs.chunk_root_level = level;
            self.fs.chunks.push(chunk);
        }
        Ok(())
    }

    /// Allocates the new blocks of `shape` and queues their extent items.
    fn queue_blocks(
        &mut self,
        owner: u64,
        shape: &cow::Shape,
        queue: &mut Vec<MetaNode>,
    ) -> Result<Vec<u64>> {
        let mut allocs = Vec::new();
        for (level, first) in shape.new_blocks() {
            let logical = if owner == CHUNK_TREE {
                self.alloc_system()?
            } else {
                self.alloc_meta()?
            };
            allocs.push(logical);
            let (born, nodesize) = (self.new_gen, self.fs.node_size as i64);
            self.sq_account(owner, born, nodesize);
            queue.push(MetaNode {
                logical,
                level,
                owner,
                first_key: disk_key(first),
            });
        }
        Ok(allocs)
    }

    fn sorted(&self, root: u64) -> Items {
        let mut v = self.trees[&root].clone();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Stores (start, length, used) in the block group items.
fn set_usage(items: &mut Items, used: &[(u64, u64, u64)]) {
    for (key, data) in items.iter_mut() {
        if key.1 == T_BLOCK_GROUP_ITEM && data.len() >= 24 {
            if let Some((_, _, u)) = used.iter().find(|(s, l, _)| *s == key.0 && *l == key.2) {
                data[0..8].copy_from_slice(&u.to_le_bytes());
            }
        }
    }
}

/// Extracts the ROOT_ITEM (bytenr, level) of root `rid` from the root tree.
fn root_of(root_items: &Items, rid: u64) -> Result<(u64, u8)> {
    let item = root_items
        .iter()
        .find(|(kk, _)| kk.0 == rid && kk.1 == KEY_ROOT_ITEM)
        .ok_or_else(|| FsError::Corrupt(format!("ROOT_ITEM {} missing", rid)))?;
    let d = &item.1;
    if d.len() < 239 {
        return Err(FsError::Corrupt("truncated root item".into()));
    }
    Ok((get64(d, 176), d[238]))
}

/// Walks a tree collecting every block and every leaf item.
fn collect_tree(fs: &BtrfsFs, logical: u64, level: u8) -> Result<(Items, Vec<Block>)> {
    let mut items = Vec::new();
    let mut blocks = Vec::new();
    collect_rec(fs, logical, level, &mut items, &mut blocks)?;
    Ok((items, blocks))
}

fn collect_rec(
    fs: &BtrfsFs,
    logical: u64,
    level: u8,
    items: &mut Items,
    blocks: &mut Vec<Block>,
) -> Result<()> {
    let mut node = vec![0u8; fs.node_size as usize];
    fs.read_logical(logical, &mut node)?;
    if node[H_LEVEL] != level || level > 7 {
        return Err(FsError::Corrupt("tree block at the wrong level".into()));
    }
    let key_at = |o: usize| (get64(&node, o), node[o + 8], get64(&node, o + 9));
    let nritems = get32(&node, H_NRITEMS) as usize;
    let mut block = Block {
        logical,
        level,
        generation: get64(&node, H_GENERATION),
        owner: get64(&node, H_OWNER),
        first: (0, 0, 0),
        items: Vec::new(),
        children: Vec::new(),
    };
    if level == 0 {
        for i in 0..nritems {
            let o = HEADER_SIZE + i * LEAF_ITEM_SIZE;
            if o + LEAF_ITEM_SIZE > node.len() {
                return Err(FsError::Corrupt("leaf item out of bounds".into()));
            }
            let data_off = HEADER_SIZE + get32(&node, o + 17) as usize;
            let data_size = get32(&node, o + 21) as usize;
            if data_off + data_size > node.len() {
                return Err(FsError::Corrupt("item data out of bounds".into()));
            }
            block
                .items
                .push((key_at(o), node[data_off..data_off + data_size].to_vec()));
        }
        block.first = block.items.first().map_or((0, 0, 0), |i| i.0);
        items.extend_from_slice(&block.items);
        blocks.push(block);
        return Ok(());
    }
    for i in 0..nritems {
        let o = HEADER_SIZE + i * NODE_PTR_SIZE;
        if o + NODE_PTR_SIZE > node.len() {
            return Err(FsError::Corrupt("key_ptr out of bounds".into()));
        }
        block.children.push((key_at(o), get64(&node, o + 17)));
    }
    block.first = block.children.first().map_or((0, 0, 0), |c| c.0);
    let children: Vec<u64> = block.children.iter().map(|c| c.1).collect();
    // A node never lists one child twice; a damaged one that did would have
    // the whole subtree walked once per repeat.
    let mut seen = std::collections::HashSet::new();
    if !children.iter().all(|c| seen.insert(*c)) {
        return Err(FsError::Corrupt(
            "a tree node lists the same child twice".into(),
        ));
    }
    blocks.push(block);
    for child in children {
        collect_rec(fs, child, level - 1, items, blocks)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_btrfs::crc32c::crc32c_seed;

    #[test]
    fn block_group_take_give() {
        let mut b = BlockGroup {
            start: 0,
            len: 100,
            used: 0,
            flags: BG_METADATA,
            fst_flags: 0,
            using_bitmaps: false,
            pinned: Vec::new(),
            free: vec![(0, 100)],
        };
        assert!(b.take(10, 10));
        assert_eq!(b.free, vec![(0, 10), (20, 80)]);
        assert!(!b.take(15, 10));
        b.give(10, 10);
        assert_eq!(b.free, vec![(0, 100)]);
    }

    #[test]
    fn crc32c_seed_chain() {
        let a = crc32c_seed(b"1234", 0xFFFF_FFFF);
        let chained = crc32c_seed(b"56789", !a);
        assert_eq!(chained, crc32c(b"123456789"));
    }

    #[test]
    fn meta_item_layout() {
        let q = MetaNode {
            logical: 0x1234_5678,
            level: 2,
            owner: 5,
            first_key: DiskKey {
                objectid: 256,
                typ: 1,
                offset: 0,
            },
        };
        let (key, body) = meta_item(&q, true, 16384, 9);
        assert_eq!(key, (0x1234_5678, T_METADATA_ITEM, 2));
        assert_eq!(body.len(), 33);
        let (key2, body2) = meta_item(&q, false, 16384, 9);
        assert_eq!(key2, (0x1234_5678, T_EXTENT_ITEM, 16384));
        assert_eq!(body2.len(), 51);
    }
}
