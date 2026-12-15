//! F2FS on-disk layout: the superblock, the checkpoint packs, the constants
//! that follow from the block size, and the small helpers (CRC, bitmaps)
//! every other part of the engine uses.
//!
//! Volume map (in blocks): two superblock copies in block 0 and 1 (at byte
//! 1024 of each), then the checkpoint area (two packs, one segment each),
//! the SIT and NAT areas (each with two copies of every block, chosen by a
//! version bitmap in the checkpoint), the SSA (one summary block per main
//! segment) and the main area, where every data and node block lives.

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

pub const SUPER_MAGIC: u32 = 0xF2F5_2010;
pub const SUPER_OFFSET: u64 = 1024;
/// Offset of the CRC inside the superblock.
pub const SB_CRC_OFFSET: usize = 3068;

pub const NULL_ADDR: u32 = 0;
pub const NEW_ADDR: u32 = 0xFFFF_FFFF;
pub const COMPRESS_ADDR: u32 = 0xFFFF_FFFE;

// Superblock features.
pub const F_ENCRYPT: u32 = 0x0001;
pub const F_BLKZONED: u32 = 0x0002;
pub const F_ATOMIC_WRITE: u32 = 0x0004;
pub const F_EXTRA_ATTR: u32 = 0x0008;
pub const F_PRJQUOTA: u32 = 0x0010;
pub const F_INODE_CHKSUM: u32 = 0x0020;
pub const F_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
pub const F_QUOTA_INO: u32 = 0x0080;
pub const F_INODE_CRTIME: u32 = 0x0100;
pub const F_LOST_FOUND: u32 = 0x0200;
pub const F_VERITY: u32 = 0x0400;
pub const F_SB_CHKSUM: u32 = 0x0800;
pub const F_CASEFOLD: u32 = 0x1000;
pub const F_COMPRESSION: u32 = 0x2000;
pub const F_RO: u32 = 0x4000;
pub const F_DEVICE_ALIAS: u32 = 0x8000;
pub const F_PACKED_SSA: u32 = 0x1_0000;

/// Feature bits with their names, as `fsck.f2fs` prints them.
pub const FEATURE_NAMES: &[(u32, &str)] = &[
    (F_ENCRYPT, "encrypt"),
    (F_BLKZONED, "blkzoned"),
    (F_ATOMIC_WRITE, "atomic_write"),
    (F_EXTRA_ATTR, "extra_attr"),
    (F_PRJQUOTA, "project_quota"),
    (F_INODE_CHKSUM, "inode_checksum"),
    (F_FLEXIBLE_INLINE_XATTR, "flexible_inline_xattr"),
    (F_QUOTA_INO, "quota_ino"),
    (F_INODE_CRTIME, "inode_crtime"),
    (F_LOST_FOUND, "lost_found"),
    (F_VERITY, "verity"),
    (F_SB_CHKSUM, "sb_checksum"),
    (F_CASEFOLD, "casefold"),
    (F_COMPRESSION, "compression"),
    (F_RO, "ro"),
    (F_DEVICE_ALIAS, "device_alias"),
    (F_PACKED_SSA, "packed_ssa"),
];

/// Features the writer keeps consistent. `atomic_write` only marks files
/// that are being replaced through the atomic-write ioctl; nothing of it is
/// left on disk once the checkpoint is written.
pub const WRITE_OK: u32 = F_ATOMIC_WRITE
    | F_PACKED_SSA
    | F_EXTRA_ATTR
    | F_PRJQUOTA
    | F_QUOTA_INO
    | F_INODE_CHKSUM
    | F_FLEXIBLE_INLINE_XATTR
    | F_INODE_CRTIME
    | F_LOST_FOUND
    | F_SB_CHKSUM
    | F_COMPRESSION
    | F_ENCRYPT
    | F_VERITY
    | F_CASEFOLD
    | F_BLKZONED
    | F_DEVICE_ALIAS;

// Checkpoint flags.
pub const CP_RESIZEFS: u32 = 0x4000;
pub const CP_DISABLED_QUICK: u32 = 0x2000;
pub const CP_DISABLED: u32 = 0x1000;
pub const CP_QUOTA_NEED_FSCK: u32 = 0x0800;
pub const CP_LARGE_NAT_BITMAP: u32 = 0x0400;
pub const CP_NOCRC_RECOVERY: u32 = 0x0200;
pub const CP_CRC_RECOVERY: u32 = 0x0040;
pub const CP_FASTBOOT: u32 = 0x0020;
pub const CP_FSCK: u32 = 0x0010;
pub const CP_ERROR: u32 = 0x0008;
pub const CP_COMPACT_SUM: u32 = 0x0004;
pub const CP_ORPHAN_PRESENT: u32 = 0x0002;
pub const CP_UMOUNT: u32 = 0x0001;

/// Offset of the version bitmaps inside the checkpoint block.
pub const CP_BITMAP_OFFSET: usize = 192;

/// The six logs (current segments): three for data, three for nodes.
pub const LOGS: usize = 6;
pub const HOT_DATA: usize = 0;
pub const WARM_DATA: usize = 1;
pub const COLD_DATA: usize = 2;
pub const WARM_NODE: usize = 4;

pub const SUM_TYPE_DATA: u8 = 0;
pub const SUM_TYPE_NODE: u8 = 1;
pub const SUMMARY_SIZE: usize = 7;
pub const SIT_ENTRY_SIZE: usize = 74;
pub const NAT_ENTRY_SIZE: usize = 9;
pub const SIT_VBLOCKS_MASK: u16 = 0x3FF;

/// Inode offsets.
pub const I_EXTRA: usize = 360;
pub const FOOTER_SIZE: usize = 24;
pub const SLOT_LEN: usize = 8;
pub const DENTRY_SIZE: usize = 11;

pub fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
pub fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
pub fn le64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}
pub fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// F2FS bitmaps of the version bitmaps and the SIT valid maps: the first
/// bit is the highest bit of the first byte.
pub fn test_bit_be(map: &[u8], nr: usize) -> bool {
    map.get(nr / 8).is_some_and(|b| b & (0x80 >> (nr % 8)) != 0)
}
pub fn set_bit_be(map: &mut [u8], nr: usize, on: bool) {
    if let Some(b) = map.get_mut(nr / 8) {
        if on {
            *b |= 0x80 >> (nr % 8);
        } else {
            *b &= !(0x80 >> (nr % 8));
        }
    }
}
/// Directory bitmaps: the first bit is the lowest bit of the first byte.
pub fn test_bit_le(map: &[u8], nr: usize) -> bool {
    map.get(nr / 8).is_some_and(|b| b & (1 << (nr % 8)) != 0)
}
pub fn set_bit_le(map: &mut [u8], nr: usize, on: bool) {
    if let Some(b) = map.get_mut(nr / 8) {
        if on {
            *b |= 1 << (nr % 8);
        } else {
            *b &= !(1 << (nr % 8));
        }
    }
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC_TABLE: [u32; 256] = crc_table();

/// The CRC32 F2FS uses: the reflected 0xEDB88320 polynomial with the seed
/// given and no final inversion.
pub fn crc32(seed: u32, data: &[u8]) -> u32 {
    let mut c = seed;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

/// Everything that follows from the superblock.
#[derive(Clone, Debug)]
pub struct Geo {
    pub raw: Vec<u8>,
    pub bs: usize,
    pub log_bs: u32,
    pub bps: u32,
    pub log_bps: u32,
    pub segs_per_sec: u32,
    pub block_count: u64,
    pub cp_blkaddr: u32,
    pub sit_blkaddr: u32,
    pub nat_blkaddr: u32,
    pub ssa_blkaddr: u32,
    pub main_blkaddr: u32,
    pub main_segs: u32,
    pub sit_segs: u32,
    pub nat_segs: u32,
    pub root_ino: u32,
    pub node_ino: u32,
    pub meta_ino: u32,
    pub features: u32,
    pub cp_payload: u32,
    pub qf_ino: [u32; 3],
    pub max_nid: u32,
    pub nat_per_block: usize,
    pub sit_per_block: usize,
    /// Blocks of one SIT copy.
    pub sit_blocks: u32,
    pub addrs_per_block: usize,
    pub def_addrs_per_inode: usize,
    pub dentries_per_block: usize,
    pub sum_blksize: usize,
    pub entries_in_sum: usize,
    pub sum_journal_size: usize,
    pub uuid: [u8; 16],
    pub chksum_seed: u32,
}

impl Geo {
    pub fn has(&self, f: u32) -> bool {
        self.features & f != 0
    }

    /// Offset of the node footer inside a node block.
    pub fn footer(&self) -> usize {
        self.bs - FOOTER_SIZE
    }

    /// Offset of the five node ids (two direct, two indirect, one double)
    /// inside an inode block.
    pub fn i_nid(&self) -> usize {
        self.bs - FOOTER_SIZE - 20
    }

    pub fn nids_per_block(&self) -> usize {
        self.addrs_per_block
    }

    /// Main-area segment of a block address.
    pub fn segno(&self, blk: u32) -> u32 {
        (blk - self.main_blkaddr) >> self.log_bps
    }

    pub fn seg_start(&self, segno: u32) -> u32 {
        self.main_blkaddr + (segno << self.log_bps)
    }

    /// Whether `blk` is a block of the main area.
    pub fn in_main(&self, blk: u32) -> bool {
        blk >= self.main_blkaddr
            && u64::from(blk - self.main_blkaddr) < u64::from(self.main_segs) << self.log_bps
    }

    /// Dentry block layout: (bitmap size, offset of the dentries, offset of
    /// the names) for `n` slots in `space` bytes.
    pub fn dentry_layout(n: usize, space: usize) -> (usize, usize, usize) {
        let bitmap = n.div_ceil(8);
        let reserved = space - ((DENTRY_SIZE + SLOT_LEN) * n + bitmap);
        let dentries = bitmap + reserved;
        (bitmap, dentries, dentries + DENTRY_SIZE * n)
    }

    /// Byte position of a block on the source.
    pub fn pos(&self, base: u64, blk: u32) -> u64 {
        base + (u64::from(blk) << self.log_bs)
    }
}

fn read_exact(src: &dyn DiskSource, pos: u64, buf: &mut [u8]) -> Result<()> {
    let end = pos + buf.len() as u64;
    crate::disk::read_exact_at(src, pos, buf).map_err(|e| {
        crate::fs_core::eof_or(e, || {
            FsError::BadImage(format!("the source ends before byte {end}"))
        })
    })
}

pub fn read_at(src: &dyn DiskSource, pos: u64, buf: &mut [u8]) -> Result<()> {
    read_exact(src, pos, buf)
}

/// Checks one superblock copy and derives the geometry from it.
fn parse_super(raw: &[u8]) -> std::result::Result<Geo, String> {
    if le32(raw, 0) != SUPER_MAGIC {
        return Err("F2FS magic missing".into());
    }
    let features = le32(raw, FEATURE_AT);
    if features & F_SB_CHKSUM != 0 {
        let at = le32(raw, 0x20) as usize;
        if at != SB_CRC_OFFSET {
            return Err(format!("bad superblock checksum offset {at}"));
        }
        if le32(raw, at) != crc32(SUPER_MAGIC, &raw[..at]) {
            return Err("superblock checksum mismatch".into());
        }
    }
    let log_sectorsize = le32(raw, 8);
    let log_spb = le32(raw, 12);
    let log_bs = le32(raw, 16);
    let log_bps = le32(raw, 20);
    if !(12..=16).contains(&log_bs) {
        return Err(format!("unsupported block size 2^{log_bs}"));
    }
    if !(9..=log_bs).contains(&log_sectorsize) || log_sectorsize + log_spb != log_bs {
        return Err("inconsistent sector size".into());
    }
    if log_bps != 9 {
        return Err(format!("unsupported segment size (2^{log_bps} blocks)"));
    }
    let bs = 1usize << log_bs;
    let bps = 1u32 << log_bps;
    let segs_per_sec = le32(raw, 24);
    let secs_per_zone = le32(raw, 28);
    if segs_per_sec == 0 || secs_per_zone == 0 || segs_per_sec > 1 << 16 {
        return Err("bad section geometry".into());
    }
    let block_count = le64(raw, 0x24);
    let segment_count = le32(raw, 0x30);
    let seg_ckpt = le32(raw, 0x34);
    let seg_sit = le32(raw, 0x38);
    let seg_nat = le32(raw, 0x3C);
    let seg_ssa = le32(raw, 0x40);
    let seg_main = le32(raw, 0x44);
    let seg0 = le32(raw, 0x48);
    let cp_blkaddr = le32(raw, 0x4C);
    let sit_blkaddr = le32(raw, 0x50);
    let nat_blkaddr = le32(raw, 0x54);
    let ssa_blkaddr = le32(raw, 0x58);
    let main_blkaddr = le32(raw, 0x5C);
    // The areas follow each other, each a whole number of segments.
    let seg = |n: u32| u64::from(n) << log_bps;
    let chain = [
        (cp_blkaddr, seg_ckpt),
        (sit_blkaddr, seg_sit),
        (nat_blkaddr, seg_nat),
        (ssa_blkaddr, seg_ssa),
        (main_blkaddr, seg_main),
    ];
    if u64::from(cp_blkaddr) != u64::from(seg0) {
        return Err("checkpoint area does not start at segment 0".into());
    }
    for w in chain.windows(2) {
        if u64::from(w[0].0) + seg(w[0].1) != u64::from(w[1].0) {
            return Err("the metadata areas do not follow each other".into());
        }
    }
    let end = u64::from(main_blkaddr) + seg(seg_main);
    // Block addresses are `__le32` in the NAT, in `i_addr` and in the node
    // footers, with 0xFFFFFFFF (NEW_ADDR) and 0xFFFFFFFE (COMPRESS_ADDR)
    // reserved: no geometry can address more than 2^32 - 2 blocks (16 TiB of
    // 4 KiB blocks, 64 TiB of 16 KiB ones). The kernel's F2FS_MAX_SEGMENT
    // (8 Mi segments of 512 blocks) is the same limit.
    if end > 0xFFFF_FFFE {
        return Err("the areas need block addresses above 32 bits (the format addresses at most 2^32 - 2 blocks)".into());
    }
    if end > block_count || seg_ckpt < 2 || seg_sit < 2 || seg_nat < 2 || seg_main == 0 {
        return Err("the areas do not fit in the volume".into());
    }
    if !seg_sit.is_multiple_of(2) || !seg_nat.is_multiple_of(2) {
        return Err("odd SIT/NAT area".into());
    }
    if segment_count < seg_ckpt + seg_sit + seg_nat + seg_ssa + seg_main {
        return Err("bad segment count".into());
    }
    if u64::from(seg_ssa) << log_bps < u64::from(seg_main) {
        return Err("SSA area too small".into());
    }
    let nat_per_block = bs / NAT_ENTRY_PER_BYTES;
    let sit_per_block = bs / SIT_ENTRY_SIZE;
    let nat_segs = seg_nat / 2;
    let sit_segs = seg_sit / 2;
    let max_nid64 = (u64::from(nat_segs) << log_bps) * nat_per_block as u64;
    let max_nid = max_nid64.min(u64::from(u32::MAX - 1)) as u32;
    if u64::from(sit_segs) << log_bps < u64::from(seg_main).div_ceil(sit_per_block as u64) {
        return Err("SIT area too small".into());
    }
    let root_ino = le32(raw, 0x60);
    let node_ino = le32(raw, 0x64);
    let meta_ino = le32(raw, 0x68);
    if root_ino < 3 || root_ino >= max_nid {
        return Err("bad root inode number".into());
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&raw[0x6C..0x7C]);
    let cp_payload = le32(raw, CP_PAYLOAD_AT);
    if cp_payload > bps / 2 {
        return Err("bad checkpoint payload".into());
    }
    let mut qf_ino = [0u32; 3];
    for (i, q) in qf_ino.iter_mut().enumerate() {
        *q = le32(raw, QF_INO_AT + 4 * i);
    }
    let sum_blksize = if features & F_PACKED_SSA != 0 {
        4096
    } else {
        bs
    };
    let entries_in_sum = sum_blksize / 8;
    let sum_journal_size = sum_blksize - 5 - SUMMARY_SIZE * entries_in_sum;
    let addrs_per_block = (bs - FOOTER_SIZE) / 4;
    let def_addrs_per_inode = (bs - I_EXTRA - 20 - FOOTER_SIZE) / 4;
    let dentries_per_block = 8 * bs / ((DENTRY_SIZE + SLOT_LEN) * 8 + 1);
    Ok(Geo {
        raw: raw.to_vec(),
        bs,
        log_bs,
        bps,
        log_bps,
        segs_per_sec,
        block_count,
        cp_blkaddr,
        sit_blkaddr,
        nat_blkaddr,
        ssa_blkaddr,
        main_blkaddr,
        main_segs: seg_main,
        sit_segs,
        nat_segs,
        root_ino,
        node_ino,
        meta_ino,
        features,
        cp_payload,
        qf_ino,
        max_nid,
        nat_per_block,
        sit_per_block,
        sit_blocks: sit_segs << log_bps,
        addrs_per_block,
        def_addrs_per_inode,
        dentries_per_block,
        sum_blksize,
        entries_in_sum,
        sum_journal_size,
        uuid,
        chksum_seed: crc32(!0, &uuid),
    })
}

/// Byte offsets of a few superblock fields (the structure is packed).
const NAT_ENTRY_PER_BYTES: usize = NAT_ENTRY_SIZE;
/// volume_name (u16[512]) at 0x7C, extension_count at 0x47C, the extension
/// list (64 * 8) at 0x480, cp_payload at 0x680, version and init_version
/// (256 each) at 0x684, feature at 0x884.
pub const CP_PAYLOAD_AT: usize = 0x680;
const FEATURE_AT: usize = 0x884;
/// encryption_level (1) at 0x888, salt (16) at 0x889, devs (8 * 68) at
/// 0x899, qf_ino (3 * 4) at 0xAB9, hot_ext_count (1) at 0xAC5, s_encoding at
/// 0xAC6.
pub const DEVS_AT: usize = 0x899;
pub const QF_INO_AT: usize = 0xAB9;

/// Reads both superblock copies and returns the first valid one, with the
/// reason the other was rejected, if it was.
pub fn read_super(src: &dyn DiskSource, base: u64) -> Result<(Geo, Option<String>)> {
    let mut errors = Vec::new();
    for copy in 0..2u32 {
        let mut raw = vec![0u8; 3072];
        // The copies are at byte 1024 of the first two 4 KiB blocks (block
        // size is at least 4 KiB).
        if read_exact(src, base + u64::from(copy) * 4096 + SUPER_OFFSET, &mut raw).is_err() {
            errors.push(format!("superblock {copy}: unreadable"));
            continue;
        }
        match parse_super(&raw) {
            Ok(g) => {
                let note = (copy == 1).then(|| errors.join("; "));
                return Ok((g, note));
            }
            Err(e) => errors.push(format!("superblock {copy}: {e}")),
        }
    }
    Err(FsError::BadImage(format!(
        "no valid F2FS superblock ({})",
        errors.join("; ")
    )))
}

/// The label (UTF-16LE, up to 512 code units).
pub fn label(g: &Geo) -> String {
    let units: Vec<u16> = (0..512)
        .map(|i| le16(&g.raw, 0x7C + 2 * i))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Whether the volume spans more than one device.
pub fn multi_device(g: &Geo) -> bool {
    g.raw[DEVS_AT] != 0
}

/// A loaded checkpoint pack.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    /// The checkpoint block followed by the payload blocks.
    pub raw: Vec<u8>,
    /// Which pack (0 or 1).
    pub pack: u32,
    pub version: u64,
    pub flags: u32,
    /// Note on the other pack, when it is not valid.
    pub other_invalid: bool,
}

impl Checkpoint {
    pub fn user_block_count(&self) -> u64 {
        le64(&self.raw, 8)
    }
    pub fn valid_block_count(&self) -> u64 {
        le64(&self.raw, 16)
    }
    pub fn rsvd_segment_count(&self) -> u32 {
        le32(&self.raw, 24)
    }
    pub fn free_segment_count(&self) -> u32 {
        le32(&self.raw, 32)
    }
    /// (segno, blkoff) of a log.
    pub fn cur(&self, log: usize) -> (u32, u16) {
        if log < 3 {
            (
                le32(&self.raw, 84 + 4 * log),
                le16(&self.raw, 116 + 2 * log),
            )
        } else {
            let n = log - 3;
            (le32(&self.raw, 36 + 4 * n), le16(&self.raw, 68 + 2 * n))
        }
    }
    pub fn pack_total(&self) -> u32 {
        le32(&self.raw, 136)
    }
    pub fn pack_start_sum(&self) -> u32 {
        le32(&self.raw, 140)
    }
    pub fn valid_node_count(&self) -> u32 {
        le32(&self.raw, 144)
    }
    pub fn valid_inode_count(&self) -> u32 {
        le32(&self.raw, 148)
    }
    pub fn next_free_nid(&self) -> u32 {
        le32(&self.raw, 152)
    }
    pub fn sit_bitmap_size(&self) -> usize {
        le32(&self.raw, 156) as usize
    }
    pub fn nat_bitmap_size(&self) -> usize {
        le32(&self.raw, 160) as usize
    }
    pub fn checksum_offset(&self) -> usize {
        le32(&self.raw, 164) as usize
    }
    pub fn alloc_type(&self, log: usize) -> u8 {
        self.raw[176 + log]
    }
    pub fn crc(&self) -> u32 {
        le32(&self.raw, self.checksum_offset())
    }

    /// (offset, len) of the NAT and SIT version bitmaps inside `raw`.
    pub fn bitmap_spans(&self, g: &Geo) -> ((usize, usize), (usize, usize)) {
        let nat = self.nat_bitmap_size();
        let sit = self.sit_bitmap_size();
        if self.flags & CP_LARGE_NAT_BITMAP != 0 {
            let at = CP_BITMAP_OFFSET + 4;
            ((at, nat), (at + nat, sit))
        } else if g.cp_payload > 0 {
            ((CP_BITMAP_OFFSET, nat), (g.bs, sit))
        } else {
            ((CP_BITMAP_OFFSET + sit, nat), (CP_BITMAP_OFFSET, sit))
        }
    }

    pub fn nat_bitmap(&self, g: &Geo) -> Vec<u8> {
        let ((at, len), _) = self.bitmap_spans(g);
        self.raw[at..at + len].to_vec()
    }
    pub fn sit_bitmap(&self, g: &Geo) -> Vec<u8> {
        let (_, (at, len)) = self.bitmap_spans(g);
        self.raw[at..at + len].to_vec()
    }

    /// First block of this pack.
    pub fn start(&self, g: &Geo) -> u32 {
        g.cp_blkaddr + (self.pack << g.log_bps)
    }

    /// Whether the node summaries of the logs are in the pack.
    pub fn has_node_summaries(&self) -> bool {
        self.flags & (CP_UMOUNT | CP_FASTBOOT) != 0
    }

    /// Block of the summary of data log `log` (normal, not compact, layout).
    pub fn data_sum_blk(&self, g: &Geo, log: usize) -> u32 {
        let base = if self.has_node_summaries() { 6 } else { 3 };
        self.start(g) + self.pack_total() - (base + 1) + log as u32
    }

    /// Block of the summary of node log `log` (3..6) when the pack has them.
    pub fn node_sum_blk(&self, g: &Geo, log: usize) -> u32 {
        self.start(g) + self.pack_total() - 4 + (log - 3) as u32
    }

    /// Number of orphan blocks in the pack.
    pub fn orphan_blocks(&self, g: &Geo) -> u32 {
        self.pack_start_sum().saturating_sub(1 + g.cp_payload)
    }
}

/// CRC of a checkpoint block, as stored at `checksum_offset`.
pub fn cp_crc(block: &[u8]) -> Option<u32> {
    let ofs = le32(block, 164) as usize;
    if !(CP_BITMAP_OFFSET..=block.len() - 4).contains(&ofs) {
        return None;
    }
    let mut c = crc32(SUPER_MAGIC, &block[..ofs]);
    if ofs < block.len() - 4 {
        c = crc32(c, &block[ofs + 4..]);
    }
    Some(c)
}

fn cp_block_ok(block: &[u8]) -> bool {
    let ofs = le32(block, 164) as usize;
    cp_crc(block).is_some_and(|c| c == le32(block, ofs))
}

/// Loads pack `pack` when both of its checkpoint blocks are valid and agree.
fn load_pack(src: &dyn DiskSource, base: u64, g: &Geo, pack: u32) -> Option<Checkpoint> {
    let start = g.cp_blkaddr + (pack << g.log_bps);
    let mut first = vec![0u8; g.bs];
    read_exact(src, g.pos(base, start), &mut first).ok()?;
    if !cp_block_ok(&first) {
        return None;
    }
    let total = le32(&first, 136);
    if total < 2 || total > g.bps {
        return None;
    }
    let mut last = vec![0u8; g.bs];
    read_exact(src, g.pos(base, start + total - 1), &mut last).ok()?;
    if !cp_block_ok(&last) || le64(&last, 0) != le64(&first, 0) {
        return None;
    }
    let mut raw = first;
    for i in 1..=g.cp_payload {
        let mut b = vec![0u8; g.bs];
        read_exact(src, g.pos(base, start + i), &mut b).ok()?;
        raw.extend_from_slice(&b);
    }
    let flags = le32(&raw, 132);
    Some(Checkpoint {
        version: le64(&raw, 0),
        flags,
        raw,
        pack,
        other_invalid: false,
    })
}

/// The newest valid checkpoint.
pub fn read_checkpoint(src: &dyn DiskSource, base: u64, g: &Geo) -> Result<Checkpoint> {
    let a = load_pack(src, base, g, 0);
    let b = load_pack(src, base, g, 1);
    let cp = match (a, b) {
        (Some(a), Some(b)) => {
            // Versions only grow; compare as the kernel does (wrapping).
            if (b.version.wrapping_sub(a.version) as i64) > 0 {
                b
            } else {
                a
            }
        }
        (Some(mut a), None) => {
            a.other_invalid = true;
            a
        }
        (None, Some(mut b)) => {
            b.other_invalid = true;
            b
        }
        (None, None) => {
            return Err(FsError::Corrupt("no valid checkpoint pack".into()));
        }
    };
    validate_cp(g, &cp)?;
    Ok(cp)
}

fn validate_cp(g: &Geo, cp: &Checkpoint) -> Result<()> {
    let bad = |m: &str| Err(FsError::Corrupt(format!("checkpoint: {m}")));
    let nat_needed = (g.nat_segs << g.log_bps).div_ceil(8) as usize;
    let sit_needed = (g.sit_segs << g.log_bps).div_ceil(8) as usize;
    if cp.nat_bitmap_size() < nat_needed || cp.sit_bitmap_size() < sit_needed {
        return bad("version bitmaps too small");
    }
    let ((na, nl), (sa, sl)) = cp.bitmap_spans(g);
    if na + nl > cp.raw.len() || sa + sl > cp.raw.len() {
        return bad("version bitmaps outside the pack");
    }
    if cp.flags & CP_LARGE_NAT_BITMAP == 0
        && g.cp_payload == 0
        && CP_BITMAP_OFFSET + nl + sl > cp.checksum_offset()
    {
        return bad("version bitmaps overlap the checksum");
    }
    if cp.pack_start_sum() < 1 + g.cp_payload || cp.pack_start_sum() >= cp.pack_total() {
        return bad("bad summary start");
    }
    for log in 0..LOGS {
        let (seg, off) = cp.cur(log);
        if seg >= g.main_segs || u32::from(off) >= g.bps {
            return bad("current segment out of range");
        }
    }
    if cp.valid_block_count() > cp.user_block_count()
        || cp.user_block_count() > u64::from(g.main_segs) << g.log_bps
    {
        return bad("block counts out of range");
    }
    Ok(())
}
