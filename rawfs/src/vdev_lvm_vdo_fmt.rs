//! The on-disk encodings of a dm-vdo volume (`drivers/md/dm-vdo/encodings.c`
//! and friends), every multi-byte field little endian:
//!
//! - the geometry block (PBN 0, magic `dmvdo001`, versions 4.0 and 5.0);
//! - the super block (first block of the data region: header 12.0, volume
//!   version 67.0, vdo component 41.0, layout 3.0, recovery journal 7.0,
//!   slab depot 2.0, block map 2.0, CRC);
//! - block map pages (4.1) and their five byte entries;
//! - recovery journal blocks (both entry formats, metadata types 1 and 3);
//! - slab journal blocks, reference blocks and slab summary entries;
//! - the header of a packed compressed block (1.0).
//!
//! The same versions have been in use since the first release of the
//! kernel module (VDO 6.1) up to the upstream tree; nothing older than
//! those is decoded by any release, and nothing here accepts another one.
//! Parsing never panics and never sizes an allocation from a disk value.

use crate::fs_core::{FsError, Result};

/// The only block size VDO supports.
pub const BLOCK: usize = 4096;
/// The unit that is never torn.
pub const SECTOR: usize = 512;
/// Entries of a block map page.
pub const ENTRIES_PER_PAGE: u64 = 812;
/// Height of a block map tree.
pub const TREE_HEIGHT: usize = 5;
/// Biggest logical size: 2^40 blocks (4 PiB).
pub const MAX_LOGICAL_BLOCKS: u64 = 1 << 40;
/// Biggest physical size: 2^36 blocks (256 TiB).
pub const MAX_PHYSICAL_BLOCKS: u64 = 1 << 36;
/// Most slabs of a depot.
pub const MAX_SLABS: u64 = 8192;
/// Most physical zones.
pub const MAX_ZONES: u64 = 16;
/// Largest slab: 2^23 blocks.
pub const MAX_SLAB_BLOCKS: u64 = 1 << 23;
/// Blocks of the slab summary partition.
pub const SUMMARY_BLOCKS: u64 = (MAX_SLABS / SUMMARY_ENTRIES_PER_BLOCK) * MAX_ZONES;
/// Summary entries of a block (two bytes each).
pub const SUMMARY_ENTRIES_PER_BLOCK: u64 = (BLOCK / 2) as u64;
/// Summary blocks of one zone.
pub const SUMMARY_BLOCKS_PER_ZONE: u64 = MAX_SLABS / SUMMARY_ENTRIES_PER_BLOCK;
/// Reference counts of a sector and of a block.
pub const COUNTS_PER_SECTOR: usize = SECTOR - 8;
pub const COUNTS_PER_BLOCK: usize = COUNTS_PER_SECTOR * (BLOCK / SECTOR);
/// Reference count of a block map page.
pub const MAX_REF: u8 = 254;
/// A reference count that only lives in memory.
pub const PROVISIONAL_REF: u8 = 255;

/// Entries of a recovery journal block: new format (16 bytes each, 31 per
/// sector, 7 sectors) and old one (11 bytes each, 311 per block).
pub const JOURNAL_ENTRIES_PER_SECTOR: usize = (SECTOR - 3) / 16;
pub const JOURNAL_ENTRIES_PER_BLOCK: usize = JOURNAL_ENTRIES_PER_SECTOR * 7;
pub const JOURNAL1_ENTRIES_PER_SECTOR: usize = (SECTOR - 3) / 11;
pub const JOURNAL1_ENTRIES_PER_BLOCK: usize = 311;
/// Slab journal block: header, entries per block (plain and with block map
/// increments), size of the entry type bitmap.
pub const SLAB_JOURNAL_HEADER: usize = 36;
pub const SLAB_JOURNAL_PAYLOAD: usize = BLOCK - SLAB_JOURNAL_HEADER;
pub const SLAB_JOURNAL_FULL_ENTRIES: usize = (SLAB_JOURNAL_PAYLOAD * 8) / 25;
pub const SLAB_JOURNAL_TYPES_SIZE: usize = ((SLAB_JOURNAL_FULL_ENTRIES - 1) / 8) + 1;
pub const SLAB_JOURNAL_ENTRIES: usize = SLAB_JOURNAL_PAYLOAD / 3;

/// Metadata types of journal blocks.
pub const META_RECOVERY_JOURNAL: u8 = 1;
pub const META_SLAB_JOURNAL: u8 = 2;
pub const META_RECOVERY_JOURNAL_2: u8 = 3;

/// States of a VDO (`enum vdo_state`).
pub const STATE_DIRTY: u32 = 0;
pub const STATE_NEW: u32 = 1;
pub const STATE_CLEAN: u32 = 2;
pub const STATE_READ_ONLY: u32 = 3;
pub const STATE_FORCE_REBUILD: u32 = 4;
pub const STATE_RECOVERING: u32 = 5;
pub const STATE_REPLAYING: u32 = 6;
pub const STATE_REBUILD_FOR_UPGRADE: u32 = 7;

/// Block mapping states (`enum block_mapping_state`).
pub const MAP_UNMAPPED: u8 = 0;
pub const MAP_UNCOMPRESSED: u8 = 1;
pub const MAP_COMPRESSED_BASE: u8 = 2;

/// Partition ids of the layout.
pub const PART_BLOCK_MAP: u8 = 0;
pub const PART_SLAB_DEPOT: u8 = 1;
pub const PART_RECOVERY_JOURNAL: u8 = 2;
pub const PART_SLAB_SUMMARY: u8 = 3;

/// Operations of a journal entry.
pub const OP_DATA: u8 = 0;
pub const OP_BLOCK_MAP: u8 = 1;

// The sizes the kernel computes from the structures.
const HEADER_SIZE: usize = 20;
const GEOMETRY_V5_SIZE: u64 = 101;
const GEOMETRY_V4_SIZE: u64 = 93;
const COMPONENT_DATA_SIZE: usize = 414;
/// Offset of the CRC in the super block.
const SUPER_CRC_AT: usize = HEADER_SIZE + COMPONENT_DATA_SIZE;

fn bad(detail: impl std::fmt::Display) -> FsError {
    FsError::BadImage(format!("VDO: {detail}"))
}

/// Reads a little endian integer; 0 past the end (callers check sizes).
pub fn rd16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
pub fn rd32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn rd64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}
fn wr32(b: &mut [u8], o: usize, v: u32) {
    if let Some(s) = b.get_mut(o..o + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}
fn wr64(b: &mut [u8], o: usize, v: u64) {
    if let Some(s) = b.get_mut(o..o + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}
fn wr16(b: &mut [u8], o: usize, v: u16) {
    if let Some(s) = b.get_mut(o..o + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// `vdo_crc32`: the kernel's `crc32_le(0, data)` (no initial inversion)
/// with the result inverted.
pub fn vdo_crc32(data: &[u8]) -> u32 {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    data.iter().fold(0u32, |c, &b| (c >> 8) ^ t[((c ^ b as u32) & 0xFF) as usize]) ^ 0xFFFF_FFFF
}

/// A version number of a versioned structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
}

fn version_at(b: &[u8], o: usize) -> Version {
    Version { major: rd32(b, o), minor: rd32(b, o + 4) }
}

/// A component header (`struct packed_header`).
struct Header {
    id: u32,
    version: Version,
    size: u64,
}

fn header_at(b: &[u8], o: usize) -> Header {
    Header { id: rd32(b, o), version: version_at(b, o + 4), size: rd64(b, o + 12) }
}

fn check_header(b: &[u8], o: usize, id: u32, version: Version, size: u64, exact: bool, name: &str) -> Result<()> {
    let h = header_at(b, o);
    if h.id != id {
        return Err(bad(format!("{name} has component id {} instead of {id}", h.id)));
    }
    if h.version != version {
        return Err(FsError::Unsupported(format!(
            "VDO: {name} is version {}.{}, expected {}.{}",
            h.version.major, h.version.minor, version.major, version.minor
        )));
    }
    if h.size < size || (exact && h.size > size) {
        return Err(FsError::Unsupported(format!("VDO: {name} has size {} instead of {size}", h.size)));
    }
    Ok(())
}

fn put_header(b: &mut [u8], o: usize, id: u32, version: Version, size: u64) {
    wr32(b, o, id);
    wr32(b, o + 4, version.major);
    wr32(b, o + 8, version.minor);
    wr64(b, o + 12, size);
}

// ---------------------------------------------------------------------------
// Geometry block

/// The volume geometry (block 0 of the device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    /// Geometry block version, 4 or 5 (4 has no `bio_offset`).
    pub version: u32,
    pub unused: u32,
    pub nonce: u64,
    pub uuid: [u8; 16],
    /// Added to the number of every block but block 0 to get its position
    /// on the device (`pbn = sector / 8 + bio_offset`).
    pub bio_offset: u64,
    /// `regions[0]` is the index, `regions[1]` the data: (id, first block).
    pub regions: [(u32, u64); 2],
    /// Memory of the dedup index (`enum uds_memory_config` value).
    pub index_mem: u32,
    pub sparse: bool,
}

impl Geometry {
    /// First block of the data region (it holds the super block).
    pub fn data_start(&self) -> u64 {
        self.regions[1].1
    }

    /// Byte position of block `pbn` on the device.
    pub fn byte_of(&self, pbn: u64) -> Option<u64> {
        if pbn == 0 {
            return Some(0);
        }
        pbn.checked_sub(self.bio_offset)?.checked_mul(BLOCK as u64)
    }

    /// Encodes the block (as the kernel's `vdo_encode_volume_geometry`).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; BLOCK];
        b[..8].copy_from_slice(b"dmvdo001");
        let (ver, size) = if self.version > 4 { (5, GEOMETRY_V5_SIZE) } else { (4, GEOMETRY_V4_SIZE) };
        put_header(&mut b, 8, 5, Version { major: ver, minor: 0 }, size);
        let mut o = 28;
        wr32(&mut b, o, self.unused);
        wr64(&mut b, o + 4, self.nonce);
        b[o + 12..o + 28].copy_from_slice(&self.uuid);
        o += 28;
        if self.version > 4 {
            wr64(&mut b, o, self.bio_offset);
            o += 8;
        }
        for (id, start) in self.regions {
            wr32(&mut b, o, id);
            wr64(&mut b, o + 4, start);
            o += 12;
        }
        wr32(&mut b, o, self.index_mem);
        wr32(&mut b, o + 4, 0);
        b[o + 8] = self.sparse as u8;
        o += 9;
        let c = vdo_crc32(&b[..o]);
        wr32(&mut b, o, c);
        b
    }
}

/// Decodes and validates the geometry block.
pub fn parse_geometry(b: &[u8]) -> Result<Geometry> {
    if b.len() < BLOCK || &b[..8] != b"dmvdo001" {
        return Err(bad("no geometry block (bad magic)"));
    }
    let h = header_at(b, 8);
    let v4 = h.version.major <= 4;
    let (want, size) = if v4 {
        (Version { major: 4, minor: 0 }, GEOMETRY_V4_SIZE)
    } else {
        (Version { major: 5, minor: 0 }, GEOMETRY_V5_SIZE)
    };
    check_header(b, 8, 5, want, size, true, "geometry block")?;
    let mut o = 28;
    let unused = rd32(b, o);
    let nonce = rd64(b, o + 4);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&b[o + 12..o + 28]);
    o += 28;
    let bio_offset = if v4 {
        0
    } else {
        let v = rd64(b, o);
        o += 8;
        v
    };
    let mut regions = [(0u32, 0u64); 2];
    for r in regions.iter_mut() {
        *r = (rd32(b, o), rd64(b, o + 4));
        o += 12;
    }
    let index_mem = rd32(b, o);
    let sparse = b[o + 8] != 0;
    o += 9;
    if h.size != (o + 4) as u64 {
        return Err(bad("geometry block size does not match its content"));
    }
    if vdo_crc32(&b[..o]) != rd32(b, o) {
        return Err(bad("geometry block checksum mismatch"));
    }
    Ok(Geometry { version: if v4 { 4 } else { 5 }, unused, nonce, uuid, bio_offset, regions, index_mem, sparse })
}

// ---------------------------------------------------------------------------
// Super block

/// The configuration of the VDO (`struct vdo_config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VdoConfig {
    pub logical_blocks: u64,
    pub physical_blocks: u64,
    pub slab_size: u64,
    pub recovery_journal_size: u64,
    pub slab_journal_blocks: u64,
}

/// One partition of the layout: id, first block, number of blocks, and the
/// unused `base` field that is kept as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    pub id: u8,
    pub offset: u64,
    pub base: u64,
    pub count: u64,
}

/// The state of the slab depot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabConfig {
    pub slab_blocks: u64,
    pub data_blocks: u64,
    pub reference_count_blocks: u64,
    pub slab_journal_blocks: u64,
    pub flushing_threshold: u64,
    pub blocking_threshold: u64,
    pub scrubbing_threshold: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepotState {
    pub slab_config: SlabConfig,
    pub first_block: u64,
    pub last_block: u64,
    pub zone_count: u8,
}

/// The state of the block map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockMapState {
    pub flat_page_origin: u64,
    pub flat_page_count: u64,
    pub root_origin: u64,
    pub root_count: u64,
}

/// The state of the recovery journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalState {
    /// First sequence number that may hold entries still to apply.
    pub journal_start: u64,
    /// Logical blocks mapped.
    pub logical_blocks_used: u64,
    /// Block map pages allocated.
    pub block_map_data_blocks: u64,
}

/// The decoded super block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperBlock {
    pub unused: u32,
    pub volume_version: Version,
    pub component_version: Version,
    pub state: u32,
    pub complete_recoveries: u64,
    pub read_only_recoveries: u64,
    pub config: VdoConfig,
    pub nonce: u64,
    pub first_free: u64,
    pub last_free: u64,
    /// In the order they are stored.
    pub partitions: Vec<Partition>,
    pub journal: JournalState,
    pub depot: DepotState,
    pub block_map: BlockMapState,
}

const VOLUME_VERSION: Version = Version { major: 67, minor: 0 };
const COMPONENT_VERSION: Version = Version { major: 41, minor: 0 };
const SUPER_VERSION: Version = Version { major: 12, minor: 0 };

impl SuperBlock {
    /// The partition `id`.
    pub fn partition(&self, id: u8) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.id == id)
    }

    /// Encodes the super block (one block, the data in the first sector).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; BLOCK];
        put_header(&mut b, 0, 0, SUPER_VERSION, (4 + COMPONENT_DATA_SIZE) as u64);
        let mut o = HEADER_SIZE;
        wr32(&mut b, o, self.unused);
        put_version(&mut b, o + 4, self.volume_version);
        put_version(&mut b, o + 12, self.component_version);
        o += 20;
        wr32(&mut b, o, self.state);
        wr64(&mut b, o + 4, self.complete_recoveries);
        wr64(&mut b, o + 12, self.read_only_recoveries);
        wr64(&mut b, o + 20, self.config.logical_blocks);
        wr64(&mut b, o + 28, self.config.physical_blocks);
        wr64(&mut b, o + 36, self.config.slab_size);
        wr64(&mut b, o + 44, self.config.recovery_journal_size);
        wr64(&mut b, o + 52, self.config.slab_journal_blocks);
        wr64(&mut b, o + 60, self.nonce);
        o += 68;
        put_header(&mut b, o, 1, Version { major: 3, minor: 0 }, 17 + 25 * 4);
        o += HEADER_SIZE;
        wr64(&mut b, o, self.first_free);
        wr64(&mut b, o + 8, self.last_free);
        b[o + 16] = self.partitions.len().min(4) as u8;
        o += 17;
        for p in self.partitions.iter().take(4) {
            b[o] = p.id;
            wr64(&mut b, o + 1, p.offset);
            wr64(&mut b, o + 9, p.base);
            wr64(&mut b, o + 17, p.count);
            o += 25;
        }
        // A layout always has four partitions: the room is reserved.
        o = HEADER_SIZE + 20 + 68 + HEADER_SIZE + 17 + 100;
        put_header(&mut b, o, 2, Version { major: 7, minor: 0 }, 24);
        o += HEADER_SIZE;
        wr64(&mut b, o, self.journal.journal_start);
        wr64(&mut b, o + 8, self.journal.logical_blocks_used);
        wr64(&mut b, o + 16, self.journal.block_map_data_blocks);
        o += 24;
        put_header(&mut b, o, 3, Version { major: 2, minor: 0 }, 73);
        o += HEADER_SIZE;
        let c = &self.depot.slab_config;
        for (i, v) in [
            c.slab_blocks,
            c.data_blocks,
            c.reference_count_blocks,
            c.slab_journal_blocks,
            c.flushing_threshold,
            c.blocking_threshold,
            c.scrubbing_threshold,
            self.depot.first_block,
            self.depot.last_block,
        ]
        .into_iter()
        .enumerate()
        {
            wr64(&mut b, o + i * 8, v);
        }
        b[o + 72] = self.depot.zone_count;
        o += 73;
        put_header(&mut b, o, 4, Version { major: 2, minor: 0 }, 32);
        o += HEADER_SIZE;
        wr64(&mut b, o, self.block_map.flat_page_origin);
        wr64(&mut b, o + 8, self.block_map.flat_page_count);
        wr64(&mut b, o + 16, self.block_map.root_origin);
        wr64(&mut b, o + 24, self.block_map.root_count);
        o += 32;
        debug_assert_eq!(o, SUPER_CRC_AT);
        let crc = vdo_crc32(&b[..o]);
        wr32(&mut b, o, crc);
        b
    }
}

fn put_version(b: &mut [u8], o: usize, v: Version) {
    wr32(b, o, v.major);
    wr32(b, o + 4, v.minor);
}

/// Decodes the super block `b` of the volume whose geometry is `geo`,
/// checking everything the kernel checks (`vdo_decode_super_block`,
/// `vdo_decode_component_states`, `vdo_validate_component_states`).
pub fn parse_super_block(b: &[u8], geo: &Geometry) -> Result<SuperBlock> {
    if b.len() < BLOCK {
        return Err(bad("the super block is short"));
    }
    check_header(b, 0, 0, SUPER_VERSION, 4, false, "super block")?;
    if header_at(b, 0).size > (COMPONENT_DATA_SIZE + 4) as u64 {
        return Err(FsError::Unsupported("VDO: the super block holds more than this version knows".into()));
    }
    if vdo_crc32(&b[..SUPER_CRC_AT]) != rd32(b, SUPER_CRC_AT) {
        return Err(bad("super block checksum mismatch"));
    }
    let mut o = HEADER_SIZE;
    let unused = rd32(b, o);
    let volume_version = version_at(b, o + 4);
    if volume_version != VOLUME_VERSION {
        return Err(FsError::Unsupported(format!(
            "VDO: volume version {}.{} (this version reads {}.{})",
            volume_version.major, volume_version.minor, VOLUME_VERSION.major, VOLUME_VERSION.minor
        )));
    }
    let component_version = version_at(b, o + 12);
    if component_version != COMPONENT_VERSION {
        return Err(FsError::Unsupported(format!(
            "VDO: component data version {}.{} (this version reads {}.{})",
            component_version.major, component_version.minor, COMPONENT_VERSION.major, COMPONENT_VERSION.minor
        )));
    }
    o += 20;
    let state = rd32(b, o);
    let complete_recoveries = rd64(b, o + 4);
    let read_only_recoveries = rd64(b, o + 12);
    let config = VdoConfig {
        logical_blocks: rd64(b, o + 20),
        physical_blocks: rd64(b, o + 28),
        slab_size: rd64(b, o + 36),
        recovery_journal_size: rd64(b, o + 44),
        slab_journal_blocks: rd64(b, o + 52),
    };
    let nonce = rd64(b, o + 60);
    o += 68;
    // Layout 3.0.
    check_header(b, o, 1, Version { major: 3, minor: 0 }, 17 + 25 * 4, false, "layout")?;
    o += HEADER_SIZE;
    let (first_free, last_free, count) = (rd64(b, o), rd64(b, o + 8), b[o + 16] as usize);
    o += 17;
    if count > 4 {
        return Err(bad("the layout has extra partitions"));
    }
    let mut partitions = Vec::new();
    for _ in 0..count {
        partitions.push(Partition { id: b[o], offset: rd64(b, o + 1), base: rd64(b, o + 9), count: rd64(b, o + 17) });
        o += 25;
    }
    o = HEADER_SIZE + 20 + 68 + HEADER_SIZE + 17 + 100;
    let mut start = geo.data_start().checked_add(1).ok_or_else(|| bad("data region start"))?;
    for id in [PART_BLOCK_MAP, PART_SLAB_DEPOT, PART_RECOVERY_JOURNAL, PART_SLAB_SUMMARY] {
        let p = partitions
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| bad(format!("the layout is missing required partition {id}")))?;
        start = start.checked_add(p.count).ok_or_else(|| bad("partition sizes overflow"))?;
    }
    if start != config.physical_blocks {
        return Err(bad("the partitions do not cover the layout"));
    }
    check_header(b, o, 2, Version { major: 7, minor: 0 }, 24, true, "recovery journal")?;
    o += HEADER_SIZE;
    let journal = JournalState { journal_start: rd64(b, o), logical_blocks_used: rd64(b, o + 8), block_map_data_blocks: rd64(b, o + 16) };
    o += 24;
    check_header(b, o, 3, Version { major: 2, minor: 0 }, 73, true, "slab depot")?;
    o += HEADER_SIZE;
    let v = |i: usize| rd64(b, o + i * 8);
    let depot = DepotState {
        slab_config: SlabConfig {
            slab_blocks: v(0),
            data_blocks: v(1),
            reference_count_blocks: v(2),
            slab_journal_blocks: v(3),
            flushing_threshold: v(4),
            blocking_threshold: v(5),
            scrubbing_threshold: v(6),
        },
        first_block: v(7),
        last_block: v(8),
        zone_count: b[o + 72],
    };
    o += 73;
    check_header(b, o, 4, Version { major: 2, minor: 0 }, 32, true, "block map")?;
    o += HEADER_SIZE;
    let block_map = BlockMapState {
        flat_page_origin: rd64(b, o),
        flat_page_count: rd64(b, o + 8),
        root_origin: rd64(b, o + 16),
        root_count: rd64(b, o + 24),
    };
    if block_map.flat_page_origin != 1 || block_map.flat_page_count != 0 {
        return Err(bad("the block map has flat pages"));
    }
    let sb = SuperBlock {
        unused,
        volume_version,
        component_version,
        state,
        complete_recoveries,
        read_only_recoveries,
        config,
        nonce,
        first_free,
        last_free,
        partitions,
        journal,
        depot,
        block_map,
    };
    validate(&sb, geo)?;
    Ok(sb)
}

fn validate(sb: &SuperBlock, geo: &Geometry) -> Result<()> {
    if sb.nonce != geo.nonce {
        return Err(bad("the geometry nonce does not match the super block nonce"));
    }
    let c = &sb.config;
    if c.slab_size == 0 || !c.slab_size.is_power_of_two() || c.slab_size > MAX_SLAB_BLOCKS {
        return Err(bad("the slab size is not a power of two up to 2^23"));
    }
    if c.slab_journal_blocks > c.slab_size {
        return Err(bad("the slab journal is bigger than the slab"));
    }
    if c.physical_blocks == 0 || c.physical_blocks > MAX_PHYSICAL_BLOCKS {
        return Err(bad("the physical size is out of range"));
    }
    if c.logical_blocks > MAX_LOGICAL_BLOCKS {
        return Err(bad("the logical size is out of range"));
    }
    if c.recovery_journal_size == 0 || !c.recovery_journal_size.is_power_of_two() {
        return Err(bad("the recovery journal size is not a power of two"));
    }
    let s = &sb.depot.slab_config;
    if s.slab_blocks != c.slab_size
        || s.slab_journal_blocks != c.slab_journal_blocks
        || s.data_blocks == 0
        || s.data_blocks.checked_add(s.reference_count_blocks).and_then(|x| x.checked_add(s.slab_journal_blocks)) != Some(s.slab_blocks)
        || s.reference_count_blocks < s.data_blocks.div_ceil(COUNTS_PER_BLOCK as u64)
    {
        return Err(bad("the slab configuration is inconsistent"));
    }
    if sb.depot.zone_count as u64 > MAX_ZONES {
        return Err(bad("the zone count is invalid"));
    }
    let d = sb.partition(PART_SLAB_DEPOT).ok_or_else(|| bad("no slab depot partition"))?;
    let slabs = sb.depot.last_block.checked_sub(sb.depot.first_block).map(|n| n / s.slab_blocks);
    if sb.depot.first_block != d.offset
        || slabs.is_none_or(|n| n == 0 || n > MAX_SLABS)
        || sb.depot.last_block.checked_sub(sb.depot.first_block).is_none_or(|n| n % s.slab_blocks != 0 || n > d.count)
    {
        return Err(bad("the slab depot does not fit its partition"));
    }
    let r = sb.partition(PART_RECOVERY_JOURNAL).ok_or_else(|| bad("no recovery journal partition"))?;
    if r.count < c.recovery_journal_size {
        return Err(bad("the recovery journal partition is smaller than the journal"));
    }
    let m = sb.partition(PART_BLOCK_MAP).ok_or_else(|| bad("no block map partition"))?;
    if sb.block_map.root_count == 0 || sb.block_map.root_count > 255 || sb.block_map.root_origin != m.offset || sb.block_map.root_count > m.count {
        return Err(bad("the block map roots do not fit their partition"));
    }
    let y = sb.partition(PART_SLAB_SUMMARY).ok_or_else(|| bad("no slab summary partition"))?;
    if y.count < SUMMARY_BLOCKS {
        return Err(bad("the slab summary partition is too small"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Block map pages

/// A location in the block map: where a logical (or tree) block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Mapping {
    pub pbn: u64,
    pub state: u8,
}

impl Mapping {
    pub const UNMAPPED: Mapping = Mapping { pbn: 0, state: MAP_UNMAPPED };
    pub const ZERO: Mapping = Mapping { pbn: 0, state: MAP_UNCOMPRESSED };

    pub fn is_mapped(&self) -> bool {
        self.state != MAP_UNMAPPED
    }
    pub fn is_compressed(&self) -> bool {
        self.state > MAP_UNCOMPRESSED
    }
    /// `vdo_is_valid_location`.
    pub fn is_valid(&self) -> bool {
        if self.pbn == 0 { !self.is_compressed() } else { self.is_mapped() }
    }
}

/// Five bytes of a block map entry.
pub fn unpack_entry(b: &[u8]) -> Mapping {
    let (b0, low) = (b.first().copied().unwrap_or(0), rd32(b, 1) as u64);
    Mapping { pbn: (((b0 >> 4) as u64) << 32) | low, state: b0 & 0x0F }
}

pub fn pack_entry(m: Mapping, out: &mut [u8]) {
    if out.len() >= 5 {
        out[0] = (m.state & 0x0F) | ((((m.pbn >> 32) & 0x0F) as u8) << 4);
        out[1..5].copy_from_slice(&((m.pbn & 0xFFFF_FFFF) as u32).to_le_bytes());
    }
}

/// Offset of entry `slot` in a page.
pub const fn entry_at(slot: usize) -> usize {
    36 + slot * 5
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageValidity {
    Valid,
    /// Never written or torn: it reads as an empty page.
    Invalid,
    /// A valid page of another place: damage.
    Bad,
}

/// `vdo_validate_block_map_page`.
pub fn validate_page(page: &[u8], nonce: u64, pbn: u64) -> PageValidity {
    if page.len() < BLOCK
        || version_at(page, 0) != (Version { major: 4, minor: 1 })
        || page[32] == 0
        || rd64(page, 8) != nonce
    {
        return PageValidity::Invalid;
    }
    if rd64(page, 16) != pbn { PageValidity::Bad } else { PageValidity::Valid }
}

/// `vdo_format_block_map_page`: an empty page.
pub fn format_page(nonce: u64, pbn: u64, initialized: bool) -> Vec<u8> {
    let mut p = vec![0u8; BLOCK];
    wr32(&mut p, 0, 4);
    wr32(&mut p, 4, 1);
    wr64(&mut p, 8, nonce);
    wr64(&mut p, 16, pbn);
    p[32] = initialized as u8;
    p
}

/// The entry `slot` of a page.
pub fn page_entry(page: &[u8], slot: usize) -> Mapping {
    page.get(entry_at(slot)..entry_at(slot) + 5).map_or(Mapping::UNMAPPED, unpack_entry)
}

pub fn set_page_entry(page: &mut [u8], slot: usize, m: Mapping) {
    if let Some(s) = page.get_mut(entry_at(slot)..entry_at(slot) + 5) {
        pack_entry(m, s);
    }
}

// ---------------------------------------------------------------------------
// Recovery journal

/// The header of a recovery journal block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JournalHeader {
    pub block_map_head: u64,
    pub slab_journal_head: u64,
    pub sequence: u64,
    pub nonce: u64,
    pub metadata_type: u8,
    pub entry_count: u16,
    pub logical_blocks_used: u64,
    pub block_map_data_blocks: u64,
    pub check_byte: u8,
    pub recovery_count: u8,
}

pub fn parse_journal_header(b: &[u8]) -> JournalHeader {
    JournalHeader {
        block_map_head: rd64(b, 0),
        slab_journal_head: rd64(b, 8),
        sequence: rd64(b, 16),
        nonce: rd64(b, 24),
        metadata_type: b.get(32).copied().unwrap_or(0),
        entry_count: rd16(b, 33),
        logical_blocks_used: rd64(b, 35),
        block_map_data_blocks: rd64(b, 43),
        check_byte: b.get(51).copied().unwrap_or(0),
        recovery_count: b.get(52).copied().unwrap_or(0),
    }
}

pub fn put_journal_header(b: &mut [u8], h: &JournalHeader) {
    wr64(b, 0, h.block_map_head);
    wr64(b, 8, h.slab_journal_head);
    wr64(b, 16, h.sequence);
    wr64(b, 24, h.nonce);
    b[32] = h.metadata_type;
    wr16(b, 33, h.entry_count);
    wr64(b, 35, h.logical_blocks_used);
    wr64(b, 43, h.block_map_data_blocks);
    b[51] = h.check_byte;
    b[52] = h.recovery_count;
}

/// `vdo_compute_recovery_journal_check_byte`.
pub fn journal_check_byte(journal_size: u64, sequence: u64) -> u8 {
    (((sequence / journal_size.max(1)) & 0x7F) as u8) | 0x80
}

/// A recovery journal entry (the new format: both locations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalEntry {
    pub operation: u8,
    /// Block map page and slot that hold the mapping.
    pub slot_pbn: u64,
    pub slot: u16,
    pub mapping: Mapping,
    pub unmapping: Mapping,
}

/// Decodes an entry of the new format (16 bytes).
pub fn unpack_journal_entry(b: &[u8]) -> JournalEntry {
    let (b0, b1) = (b.first().copied().unwrap_or(0), b.get(1).copied().unwrap_or(0));
    JournalEntry {
        operation: b0 & 3,
        slot: ((b0 >> 2) as u16) | (((b1 & 0x0F) as u16) << 6),
        slot_pbn: (((b1 >> 4) as u64) << 32) | rd32(b, 2) as u64,
        mapping: b.get(6..11).map_or(Mapping::UNMAPPED, unpack_entry),
        unmapping: b.get(11..16).map_or(Mapping::UNMAPPED, unpack_entry),
    }
}

pub fn pack_journal_entry(e: &JournalEntry, out: &mut [u8]) {
    if out.len() < 16 {
        return;
    }
    out[0] = (e.operation & 3) | (((e.slot & 0x3F) as u8) << 2);
    out[1] = (((e.slot >> 6) & 0x0F) as u8) | ((((e.slot_pbn >> 32) & 0x0F) as u8) << 4);
    out[2..6].copy_from_slice(&((e.slot_pbn & 0xFFFF_FFFF) as u32).to_le_bytes());
    pack_entry(e.mapping, &mut out[6..11]);
    pack_entry(e.unmapping, &mut out[11..16]);
}

/// Decodes an entry of the old format (11 bytes). The operation is 0 data
/// decrement, 1 data increment, 2 block map decrement, 3 block map
/// increment; only increments become entries (they carry the new mapping).
pub fn unpack_journal_entry1(b: &[u8]) -> Option<JournalEntry> {
    let (b0, b1) = (b.first().copied()?, b.get(1).copied()?);
    let operation = match b0 & 3 {
        1 => OP_DATA,
        3 => OP_BLOCK_MAP,
        _ => return None,
    };
    Some(JournalEntry {
        operation,
        slot: ((b0 >> 2) as u16) | (((b1 & 0x0F) as u16) << 6),
        slot_pbn: (((b1 >> 4) as u64) << 32) | rd32(b, 2) as u64,
        mapping: b.get(6..11).map_or(Mapping::UNMAPPED, unpack_entry),
        unmapping: Mapping::UNMAPPED,
    })
}

/// Entries per sector and per block for a metadata type.
pub fn journal_entries_per_sector(meta: u8, sector: usize) -> usize {
    if meta == META_RECOVERY_JOURNAL_2 {
        JOURNAL_ENTRIES_PER_SECTOR
    } else if sector == 7 {
        JOURNAL1_ENTRIES_PER_BLOCK % JOURNAL1_ENTRIES_PER_SECTOR
    } else {
        JOURNAL1_ENTRIES_PER_SECTOR
    }
}

/// `vdo_is_valid_recovery_journal_sector`.
pub fn journal_sector_valid(h: &JournalHeader, block: &[u8], sector: usize) -> bool {
    let s = &block[sector * SECTOR..sector * SECTOR + SECTOR];
    if s[0] != h.check_byte || s[1] != h.recovery_count {
        return false;
    }
    s[2] as usize <= journal_entries_per_sector(h.metadata_type, sector)
}

/// The entries of a block that its header and its sectors vouch for, in
/// order, with the entry index of each inside the block. A torn sector ends
/// the list (the later sectors cannot matter).
pub fn journal_block_entries(block: &[u8], h: &JournalHeader) -> Vec<(usize, JournalEntry)> {
    let mut out = Vec::new();
    if block.len() < BLOCK {
        return out;
    }
    let size = if h.metadata_type == META_RECOVERY_JOURNAL_2 { 16 } else { 11 };
    let per_block = if h.metadata_type == META_RECOVERY_JOURNAL_2 { JOURNAL_ENTRIES_PER_BLOCK } else { JOURNAL1_ENTRIES_PER_BLOCK };
    let mut left = (h.entry_count as usize).min(per_block);
    let mut index = 0usize;
    for s in 1..8 {
        if left == 0 || !journal_sector_valid(h, block, s) {
            break;
        }
        let cap = journal_entries_per_sector(h.metadata_type, s);
        let n = (block[s * SECTOR + 2] as usize).min(left).min(cap);
        for i in 0..n {
            let at = s * SECTOR + 3 + i * size;
            let e = if size == 16 { Some(unpack_journal_entry(&block[at..at + 16])) } else { unpack_journal_entry1(&block[at..at + 11]) };
            if let Some(e) = e {
                out.push((index + i, e));
            }
        }
        index += cap;
        left -= n;
        if n < cap {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Slab journal

/// The header of a slab journal block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlabJournalHeader {
    pub head: u64,
    pub sequence: u64,
    /// Recovery journal point of the last entry: (sequence, entry index in
    /// the expanded numbering: twice the entry, plus one for decrements).
    pub recovery_point: (u64, u16),
    pub nonce: u64,
    pub metadata_type: u8,
    pub has_block_map_increments: bool,
    pub entry_count: u16,
}

pub fn pack_point(p: (u64, u16)) -> u64 {
    (p.0 << 16) | p.1 as u64
}

pub fn unpack_point(v: u64) -> (u64, u16) {
    (v >> 16, (v & 0xFFFF) as u16)
}

pub fn parse_slab_journal_header(b: &[u8]) -> SlabJournalHeader {
    SlabJournalHeader {
        head: rd64(b, 0),
        sequence: rd64(b, 8),
        recovery_point: unpack_point(rd64(b, 16)),
        nonce: rd64(b, 24),
        metadata_type: b.get(32).copied().unwrap_or(0),
        has_block_map_increments: b.get(33).copied().unwrap_or(0) != 0,
        entry_count: rd16(b, 34),
    }
}

pub fn put_slab_journal_header(b: &mut [u8], h: &SlabJournalHeader) {
    wr64(b, 0, h.head);
    wr64(b, 8, h.sequence);
    wr64(b, 16, pack_point(h.recovery_point));
    wr64(b, 24, h.nonce);
    b[32] = h.metadata_type;
    b[33] = h.has_block_map_increments as u8;
    wr16(b, 34, h.entry_count);
}

/// A slab journal entry: block offset in the slab, operation, increment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabEntry {
    pub sbn: u32,
    pub operation: u8,
    pub increment: bool,
}

/// `vdo_decode_slab_journal_entry`.
pub fn slab_journal_entry(block: &[u8], header: &SlabJournalHeader, n: usize) -> Option<SlabEntry> {
    let at = SLAB_JOURNAL_HEADER + n * 3;
    let e = block.get(at..at + 3)?;
    let sbn = (e[0] as u32) | ((e[1] as u32) << 8) | (((e[2] & 0x7F) as u32) << 16);
    let mut operation = OP_DATA;
    if header.has_block_map_increments {
        let t = SLAB_JOURNAL_HEADER + SLAB_JOURNAL_FULL_ENTRIES * 3 + n / 8;
        if block.get(t).copied()? & (1 << (n % 8)) != 0 {
            operation = OP_BLOCK_MAP;
        }
    }
    Some(SlabEntry { sbn, operation, increment: e[2] & 0x80 != 0 })
}

/// Encodes entry `n` (the bitmap of block map entries is kept by the caller).
pub fn put_slab_journal_entry(block: &mut [u8], n: usize, e: &SlabEntry) {
    let at = SLAB_JOURNAL_HEADER + n * 3;
    if let Some(s) = block.get_mut(at..at + 3) {
        s[0] = (e.sbn & 0xFF) as u8;
        s[1] = ((e.sbn >> 8) & 0xFF) as u8;
        s[2] = (((e.sbn >> 16) & 0x7F) as u8) | if e.increment { 0x80 } else { 0 };
    }
    if e.operation == OP_BLOCK_MAP {
        let t = SLAB_JOURNAL_HEADER + SLAB_JOURNAL_FULL_ENTRIES * 3 + n / 8;
        if let Some(x) = block.get_mut(t) {
            *x |= 1 << (n % 8);
        }
    }
}

// ---------------------------------------------------------------------------
// Slab summary, reference blocks, compressed blocks

/// A slab summary entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SummaryEntry {
    pub tail_block_offset: u8,
    pub fullness_hint: u8,
    pub load_ref_counts: bool,
    pub is_dirty: bool,
}

pub fn unpack_summary(b: &[u8]) -> SummaryEntry {
    let (b0, b1) = (b.first().copied().unwrap_or(0), b.get(1).copied().unwrap_or(0));
    SummaryEntry { tail_block_offset: b0, fullness_hint: b1 & 0x3F, load_ref_counts: b1 & 0x40 != 0, is_dirty: b1 & 0x80 != 0 }
}

pub fn pack_summary(e: &SummaryEntry, out: &mut [u8]) {
    if out.len() >= 2 {
        out[0] = e.tail_block_offset;
        out[1] = (e.fullness_hint & 0x3F) | if e.load_ref_counts { 0x40 } else { 0 } | if e.is_dirty { 0x80 } else { 0 };
    }
}

/// `vdo_get_slab_summary_hint_shift`.
pub fn hint_shift(slab_blocks: u64) -> u32 {
    let shift = slab_blocks.max(1).ilog2();
    shift.saturating_sub(6)
}

/// `compute_fullness_hint`.
pub fn fullness_hint(free_blocks: u64, shift: u32) -> u8 {
    if free_blocks == 0 {
        return 0;
    }
    let h = free_blocks >> shift;
    if h == 0 { 1 } else { h.min(63) as u8 }
}

/// What a reference block holds: the counts and the journal point of each
/// sector.
pub fn unpack_ref_block(b: &[u8], counts: &mut [u8]) -> Vec<(u64, u16)> {
    let mut points = Vec::with_capacity(8);
    if b.len() < BLOCK {
        return vec![(0, 0); 8];
    }
    for s in 0..8 {
        let base = s * SECTOR;
        points.push(unpack_point(rd64(b, base)));
        let n = counts.len().saturating_sub(s * COUNTS_PER_SECTOR).min(COUNTS_PER_SECTOR);
        if n > 0 {
            counts[s * COUNTS_PER_SECTOR..s * COUNTS_PER_SECTOR + n].copy_from_slice(&b[base + 8..base + 8 + n]);
        }
    }
    points
}

/// `pack_reference_block`: every sector gets the same journal point.
pub fn pack_ref_block(counts: &[u8], point: (u64, u16)) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK];
    for s in 0..8 {
        let base = s * SECTOR;
        wr64(&mut b, base, pack_point(point));
        let n = counts.len().saturating_sub(s * COUNTS_PER_SECTOR).min(COUNTS_PER_SECTOR);
        if n > 0 {
            b[base + 8..base + 8 + n].copy_from_slice(&counts[s * COUNTS_PER_SECTOR..s * COUNTS_PER_SECTOR + n]);
        }
    }
    b
}

/// Bytes of the header of a compressed block, and the data size after it.
pub const COMPRESSED_HEADER: usize = 8 + 2 * 14;
pub const COMPRESSED_DATA: usize = BLOCK - COMPRESSED_HEADER;

/// `vdo_get_compressed_block_fragment`: (offset into the data, size) of the
/// fragment in `slot` (0..14) of a compressed block.
pub fn compressed_fragment(block: &[u8], slot: usize) -> Option<(usize, usize)> {
    if block.len() < BLOCK || version_at(block, 0) != (Version { major: 1, minor: 0 }) || slot >= 14 {
        return None;
    }
    let size = rd16(block, 8 + 2 * slot) as usize;
    let mut off = 0usize;
    for i in 0..slot {
        off += rd16(block, 8 + 2 * i) as usize;
        if off >= COMPRESSED_DATA {
            return None;
        }
    }
    (off + size <= COMPRESSED_DATA).then_some((off, size))
}

/// Lays out a compressed block from fragments (at most 14, together at most
/// the data size); the rest is zero.
pub fn pack_compressed_block(fragments: &[&[u8]]) -> Option<Vec<u8>> {
    if fragments.len() > 14 || fragments.iter().map(|f| f.len()).sum::<usize>() > COMPRESSED_DATA {
        return None;
    }
    let mut b = vec![0u8; BLOCK];
    wr32(&mut b, 0, 1);
    let mut off = COMPRESSED_HEADER;
    for (i, f) in fragments.iter().enumerate() {
        wr16(&mut b, 8 + 2 * i, f.len() as u16);
        b[off..off + f.len()].copy_from_slice(f);
        off += f.len();
    }
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bit_crc(data: &[u8]) -> u32 {
        // Independent bitwise CRC: init 0, reflected, final inversion.
        let mut c = 0u32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        !c
    }

    #[test]
    fn crc_matches_the_bitwise_definition() {
        for d in [&b""[..], b"123456789", &[0u8; 100]] {
            assert_eq!(vdo_crc32(d), bit_crc(d));
        }
    }

    #[test]
    fn sizes_follow_the_kernel_structures() {
        assert_eq!(JOURNAL_ENTRIES_PER_SECTOR, 31);
        assert_eq!(JOURNAL_ENTRIES_PER_BLOCK, 217);
        assert_eq!(JOURNAL1_ENTRIES_PER_SECTOR, 46);
        assert_eq!(SLAB_JOURNAL_ENTRIES, 1353);
        assert_eq!(SLAB_JOURNAL_FULL_ENTRIES, 1299);
        assert_eq!(SLAB_JOURNAL_TYPES_SIZE, 163);
        assert_eq!(SLAB_JOURNAL_HEADER + SLAB_JOURNAL_FULL_ENTRIES * 3 + SLAB_JOURNAL_TYPES_SIZE, BLOCK);
        assert_eq!(COUNTS_PER_BLOCK, 4032);
        assert_eq!(SUMMARY_BLOCKS, 64);
        assert_eq!(entry_at(811) + 5, 36 + 812 * 5);
    }

    #[test]
    fn entries_round_trip() {
        let m = Mapping { pbn: 0x9_1234_5678, state: 7 };
        let mut b = [0u8; 5];
        pack_entry(m, &mut b);
        assert_eq!(b, [0x97, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!(unpack_entry(&b), m);
        let e = JournalEntry { operation: OP_BLOCK_MAP, slot_pbn: 0xA_0000_0042, slot: 811, mapping: m, unmapping: Mapping::UNMAPPED };
        let mut p = [0u8; 16];
        pack_journal_entry(&e, &mut p);
        assert_eq!(unpack_journal_entry(&p), e);
        let s = SlabEntry { sbn: 0x7F_FFFF, operation: OP_DATA, increment: true };
        let mut blk = vec![0u8; BLOCK];
        put_slab_journal_entry(&mut blk, 3, &s);
        let h = SlabJournalHeader::default();
        assert_eq!(slab_journal_entry(&blk, &h, 3), Some(s));
        let sum = SummaryEntry { tail_block_offset: 9, fullness_hint: 33, load_ref_counts: true, is_dirty: false };
        let mut two = [0u8; 2];
        pack_summary(&sum, &mut two);
        assert_eq!(unpack_summary(&two), sum);
        assert_eq!(two, [9, 33 | 0x40]);
    }

    pub(crate) fn sample() -> (Geometry, SuperBlock) {
        let geo = Geometry {
            version: 5,
            unused: 0,
            nonce: 0x1122_3344_5566_7788,
            uuid: [7; 16],
            bio_offset: 0,
            regions: [(0, 1), (1, 257)],
            index_mem: 0,
            sparse: false,
        };
        let slab = 1u64 << 13;
        let jn = 8u64;
        let refs = (slab - jn).div_ceil(COUNTS_PER_BLOCK as u64);
        let sc = SlabConfig {
            slab_blocks: slab,
            data_blocks: slab - jn - refs,
            reference_count_blocks: refs,
            slab_journal_blocks: jn,
            flushing_threshold: 6,
            blocking_threshold: 7,
            scrubbing_threshold: 7,
        };
        // [super 257] bm 258..262 | depot 262.. | journal | summary.
        let bm = Partition { id: PART_BLOCK_MAP, offset: 258, base: 0, count: 4 };
        let depot_first = 262u64;
        let depot_count = slab * 3;
        let rj = Partition { id: PART_RECOVERY_JOURNAL, offset: depot_first + depot_count, base: 0, count: 64 };
        let sm = Partition { id: PART_SLAB_SUMMARY, offset: rj.offset + 64, base: 0, count: SUMMARY_BLOCKS };
        let total = sm.offset + SUMMARY_BLOCKS;
        let sb = SuperBlock {
            unused: 0,
            volume_version: VOLUME_VERSION,
            component_version: COMPONENT_VERSION,
            state: STATE_CLEAN,
            complete_recoveries: 0,
            read_only_recoveries: 0,
            config: VdoConfig { logical_blocks: 5000, physical_blocks: total, slab_size: slab, recovery_journal_size: 64, slab_journal_blocks: jn },
            nonce: geo.nonce,
            first_free: 0,
            last_free: 0,
            partitions: vec![
                Partition { id: PART_SLAB_DEPOT, offset: depot_first, base: 0, count: depot_count },
                rj,
                sm,
                bm,
            ],
            journal: JournalState { journal_start: 1, logical_blocks_used: 0, block_map_data_blocks: 0 },
            depot: DepotState { slab_config: sc, first_block: depot_first, last_block: depot_first + depot_count, zone_count: 0 },
            block_map: BlockMapState { flat_page_origin: 1, flat_page_count: 0, root_origin: 258, root_count: 4 },
        };
        (geo, sb)
    }

    #[test]
    fn geometry_and_super_block_round_trip() {
        let (geo, sb) = sample();
        let g = geo.encode();
        assert_eq!(parse_geometry(&g).unwrap(), geo);
        let mut g4 = geo.clone();
        g4.version = 4;
        g4.bio_offset = 0;
        assert_eq!(parse_geometry(&g4.encode()).unwrap(), g4);
        let b = sb.encode();
        assert_eq!(parse_super_block(&b, &geo).unwrap(), sb);
        // A flipped bit is a checksum error, a wrong nonce is refused.
        let mut bad = b.clone();
        bad[100] ^= 1;
        assert!(parse_super_block(&bad, &geo).is_err());
        let mut other = geo.clone();
        other.nonce ^= 1;
        assert!(parse_super_block(&b, &other).is_err());
        let mut gb = g.clone();
        gb[40] ^= 1;
        assert!(parse_geometry(&gb).is_err());
    }

    #[test]
    fn pages_and_compressed_blocks() {
        let mut p = format_page(5, 99, true);
        assert_eq!(validate_page(&p, 5, 99), PageValidity::Valid);
        assert_eq!(validate_page(&p, 5, 98), PageValidity::Bad);
        assert_eq!(validate_page(&p, 6, 99), PageValidity::Invalid);
        set_page_entry(&mut p, 811, Mapping { pbn: 1234, state: 1 });
        assert_eq!(page_entry(&p, 811), Mapping { pbn: 1234, state: 1 });
        assert_eq!(page_entry(&p, 0), Mapping::UNMAPPED);
        let c = pack_compressed_block(&[b"aaa", b"bbbbb", b"cc"]).unwrap();
        assert_eq!(compressed_fragment(&c, 0), Some((0, 3)));
        assert_eq!(compressed_fragment(&c, 1), Some((3, 5)));
        assert_eq!(compressed_fragment(&c, 2), Some((8, 2)));
        assert_eq!(&c[COMPRESSED_HEADER + 3..COMPRESSED_HEADER + 8], b"bbbbb");
        assert_eq!(compressed_fragment(&c, 14), None);
    }

    #[test]
    fn journal_blocks_stop_at_a_torn_sector() {
        let mut blk = vec![0u8; BLOCK];
        let h = JournalHeader { sequence: 5, nonce: 9, metadata_type: META_RECOVERY_JOURNAL_2, entry_count: 40, check_byte: 0x81, recovery_count: 3, ..Default::default() };
        put_journal_header(&mut blk, &h);
        for s in 1..3usize {
            blk[s * SECTOR] = 0x81;
            blk[s * SECTOR + 1] = 3;
            blk[s * SECTOR + 2] = if s == 1 { 31 } else { 9 };
            for i in 0..blk[s * SECTOR + 2] as usize {
                let e = JournalEntry { operation: OP_DATA, slot_pbn: 77, slot: i as u16, mapping: Mapping { pbn: s as u64 * 1000 + i as u64, state: 1 }, unmapping: Mapping::UNMAPPED };
                pack_journal_entry(&e, &mut blk[s * SECTOR + 3 + i * 16..s * SECTOR + 3 + i * 16 + 16]);
            }
        }
        let got = journal_block_entries(&blk, &h);
        assert_eq!(got.len(), 40);
        assert_eq!(got[31].0, 31);
        assert_eq!(got[39].1.mapping.pbn, 2008);
        blk[2 * SECTOR] = 0;
        assert_eq!(journal_block_entries(&blk, &h).len(), 31);
    }

    #[test]
    fn ref_blocks_keep_counts_and_points() {
        let counts: Vec<u8> = (0..COUNTS_PER_BLOCK).map(|i| (i % 251) as u8).collect();
        let b = pack_ref_block(&counts, (12, 34));
        let mut back = vec![0u8; COUNTS_PER_BLOCK];
        let pts = unpack_ref_block(&b, &mut back);
        assert_eq!(back, counts);
        assert!(pts.iter().all(|p| *p == (12, 34)));
        assert_eq!(hint_shift(1 << 19), 13);
        assert_eq!(fullness_hint(0, 13), 0);
        assert_eq!(fullness_hint(5, 13), 1);
    }
}
