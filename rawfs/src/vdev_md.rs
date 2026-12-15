//! vdev_md — Linux software RAID (mdadm / md) as a stacked virtual block
//! device.
//!
//! The members of an array are found by their md superblock (formats 0.90,
//! 1.0, 1.1 and 1.2, magic `0xa92b4efc`); [`MdArray`] puts the members
//! together as one [`DiskSource`] that reads and writes: linear, RAID0
//! (several zones), RAID1, RAID4, RAID5, RAID6 and RAID10 (near, far and
//! offset copies), with every layout the kernel knows. An array with members
//! missing is read from what is left (mirrors, parity, the P/Q syndrome);
//! writes are only accepted by a healthy array and never touch a superblock.
//!
//! What this version refuses, with the reason in the error: an array that is
//! being reshaped, with a write journal, with partial parity logging, with a
//! cluster bitmap, multipath, and an array with too many members missing.
//! The geometry follows the kernel sources (`drivers/md/md.c`, `raid0.c`,
//! `raid5.c`, `raid10.c`, `md-linear.c`).

#[path = "vdev_md_array.rs"]
pub mod array;
#[path = "vdev_md_geom.rs"]
pub mod geom;

pub use array::{ArrayInfo, MdArray, MemberInput};

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

/// `MD_SB_MAGIC`.
pub const MD_MAGIC: u32 = 0xa92b_4efc;
/// The magic as a big-endian host would have written the 0.90 superblock.
const MD_MAGIC_SWAPPED: u32 = 0xfc4e_2ba9;
/// Bytes read for a superblock (`MD_SB_BYTES`, also the room of a v1 one).
const SB_BYTES: usize = 4096;
/// Largest `max_dev` of a v1 superblock that fits its 4 KiB.
const V1_MAX_DEV: u32 = ((SB_BYTES - 256) / 2) as u32;
/// Descriptors of a 0.90 superblock (`MD_SB_DISKS`).
const V090_DISKS: usize = 27;
/// Most bytes of a bitmap that are read to look for dirty bits.
const BITMAP_SCAN_CAP: u64 = 64 << 20;
/// `BITMAP_MAGIC`.
const BITMAP_MAGIC: u32 = 0x6d74_6962;

// feature_map bits of a v1 superblock (include/uapi/linux/raid/md_p.h).
const F_BITMAP_OFFSET: u32 = 1;
const F_RECOVERY_OFFSET: u32 = 2;
const F_RESHAPE_ACTIVE: u32 = 4;
const F_BAD_BLOCKS: u32 = 8;
const F_REPLACEMENT: u32 = 16;
const F_RECOVERY_BITMAP: u32 = 128;
const F_CLUSTERED: u32 = 256;
const F_JOURNAL: u32 = 512;
const F_PPL: u32 = 1024;
const F_MULTIPLE_PPLS: u32 = 2048;
const F_RAID0_LAYOUT: u32 = 4096;
const F_NEW_OFFSET: u32 = 64;
const F_RESHAPE_BACKWARDS: u32 = 32;
/// Every bit the kernel knows (`MD_FEATURE_ALL`).
const F_ALL: u32 = F_BITMAP_OFFSET
    | F_RECOVERY_OFFSET
    | F_RESHAPE_ACTIVE
    | F_BAD_BLOCKS
    | F_REPLACEMENT
    | F_RESHAPE_BACKWARDS
    | F_NEW_OFFSET
    | F_RECOVERY_BITMAP
    | F_CLUSTERED
    | F_JOURNAL
    | F_PPL
    | F_MULTIPLE_PPLS
    | F_RAID0_LAYOUT;

// State bits of a 0.90 descriptor.
const D_FAULTY: u32 = 1 << 0;
const D_ACTIVE: u32 = 1 << 1;
const D_SYNC: u32 = 1 << 2;

/// Where the superblock is and how it is laid out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SbFormat {
    /// 0.90: a 4 KiB block 64 KiB (aligned) before the end of the device.
    V090,
    /// 1.0: at the end of the device (8 KiB before it, 4 KiB aligned).
    V10,
    /// 1.1: at the start of the device.
    V11,
    /// 1.2: 4 KiB from the start of the device.
    V12,
}

impl SbFormat {
    /// Every format, in the order they are looked for.
    pub const ALL: [SbFormat; 4] = [SbFormat::V12, SbFormat::V11, SbFormat::V10, SbFormat::V090];

    /// The name mdadm gives the format.
    pub fn name(self) -> &'static str {
        match self {
            SbFormat::V090 => "0.90",
            SbFormat::V10 => "1.0",
            SbFormat::V11 => "1.1",
            SbFormat::V12 => "1.2",
        }
    }

    /// Where the superblock starts, in bytes from the start of a device of
    /// `dev_bytes` (`None`: the device is too small for one).
    pub fn position(self, dev_bytes: u64) -> Option<u64> {
        let sectors = dev_bytes / 512;
        match self {
            SbFormat::V090 => {
                // MD_NEW_SIZE_SECTORS: round down to 64 KiB, then one 64 KiB back.
                let rounded = sectors & !127;
                (rounded >= 256).then(|| (rounded - 128) * 512)
            }
            SbFormat::V10 => (sectors >= 16 + 8).then(|| ((sectors - 16) & !7) * 512),
            SbFormat::V11 => (sectors >= 16).then_some(0),
            SbFormat::V12 => (sectors >= 24).then_some(4096),
        }
    }
}

/// The RAID level of an array.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// Concatenation.
    Linear,
    /// Striping.
    Raid0,
    /// Mirroring.
    Raid1,
    /// Striping with a parity device.
    Raid4,
    /// Striping with rotating parity.
    Raid5,
    /// Striping with rotating double parity.
    Raid6,
    /// Striped mirrors.
    Raid10,
}

impl Level {
    /// The level of a superblock's number, `None` for those not known here.
    pub fn from_number(n: i32) -> Option<Level> {
        Some(match n {
            -1 => Level::Linear,
            0 => Level::Raid0,
            1 => Level::Raid1,
            4 => Level::Raid4,
            5 => Level::Raid5,
            6 => Level::Raid6,
            10 => Level::Raid10,
            _ => return None,
        })
    }

    /// The name mdadm uses.
    pub fn name(self) -> &'static str {
        match self {
            Level::Linear => "linear",
            Level::Raid0 => "raid0",
            Level::Raid1 => "raid1",
            Level::Raid4 => "raid4",
            Level::Raid5 => "raid5",
            Level::Raid6 => "raid6",
            Level::Raid10 => "raid10",
        }
    }

    /// Parity devices of the level.
    pub fn parity(self) -> usize {
        match self {
            Level::Raid4 | Level::Raid5 => 1,
            Level::Raid6 => 2,
            _ => 0,
        }
    }
}

/// What a superblock says a device is in the array.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// In the array at this position, in sync.
    Active(u32),
    /// In the array at this position, but not (yet) in sync: being rebuilt.
    Rebuilding(u32),
    /// A spare.
    Spare,
    /// Marked failed.
    Faulty,
    /// The write journal of a RAID4/5/6.
    Journal,
}

/// A parsed md superblock: what one member knows of the array and of itself.
#[derive(Clone, Debug)]
pub struct MdSuper {
    /// The format and with it the place of the superblock.
    pub format: SbFormat,
    /// A 0.90 superblock written by a big-endian machine.
    pub big_endian: bool,
    /// Where the superblock is, in bytes from the start of the member.
    pub sb_pos: u64,
    /// The array's UUID (raw bytes, as the kernel keeps them).
    pub uuid: [u8; 16],
    /// The array's name (1.x only, `host:name`).
    pub name: String,
    /// The level, `None` when the number is not one this version knows.
    pub level: Option<Level>,
    /// The level number as stored.
    pub level_number: i32,
    /// The layout word.
    pub layout: u32,
    /// For RAID0: the layout word means something (`MD_FEATURE_RAID0_LAYOUT`).
    pub raid0_layout: bool,
    /// Chunk size in 512-byte sectors.
    pub chunk_sectors: u64,
    /// Devices of the array.
    pub raid_disks: u32,
    /// Size used on each device (`mddev->dev_sectors`), in sectors.
    pub dev_sectors: u64,
    /// Seconds since 1970 when the array was created.
    pub ctime: u64,
    /// Seconds since 1970 of the last superblock update.
    pub utime: u64,
    /// The update counter.
    pub events: u64,
    /// This device's number (index in the role table).
    pub dev_number: u32,
    /// This device's role, from its own table.
    pub role: Role,
    /// The role table (indexed by device number).
    pub table: Vec<Role>,
    /// Where the data starts on this member, in sectors.
    pub data_offset: u64,
    /// Sectors this member offers for data.
    pub data_size: u64,
    /// The array was shut down cleanly (nothing to resync).
    pub clean: bool,
    /// The superblock records errors (0.90 `MD_SB_ERRORS`).
    pub errors: bool,
    /// The member is a replacement being copied in.
    pub replacement: bool,
    /// Mostly-write flag of the member (mirrors read from it last).
    pub write_mostly: bool,
    /// Where the write-intent bitmap starts, in bytes from the member start.
    pub bitmap_pos: Option<u64>,
    /// Where the bad block list is, in bytes from the member start, with its
    /// size in sectors and the shift of its entries.
    pub bad_blocks: Option<(u64, u64, u32)>,
    /// What this version cannot handle in the array, each with its reason.
    pub unsupported: Vec<String>,
}

fn rd32(b: &[u8], o: usize, be: bool) -> u32 {
    let w = [b[o], b[o + 1], b[o + 2], b[o + 3]];
    if be { u32::from_be_bytes(w) } else { u32::from_le_bytes(w) }
}

fn le64(b: &[u8], o: usize) -> u64 {
    crate::disk::le64(b, o)
}

fn le32(b: &[u8], o: usize) -> u32 {
    crate::disk::le32(b, o)
}

fn le16(b: &[u8], o: usize) -> u16 {
    crate::disk::le16(b, o)
}

fn v1_role(raw: u16) -> Role {
    match raw {
        0xffff => Role::Spare,
        0xfffd => Role::Journal,
        r if r < 0xff00 => Role::Active(r as u32),
        _ => Role::Faulty,
    }
}

/// `calc_sb_1_csum`.
fn v1_csum(sb: &[u8], max_dev: usize) -> u32 {
    let size = 256 + max_dev * 2;
    let mut sum: u64 = 0;
    let mut o = 0;
    while o + 4 <= size {
        let w = if o == 216 { 0 } else { le32(sb, o) };
        sum += w as u64;
        o += 4;
    }
    if o + 2 <= size {
        sum += le16(sb, o) as u64;
    }
    ((sum & 0xffff_ffff) + (sum >> 32)) as u32
}

/// `calc_sb_csum` of a 0.90 superblock, folded like `md_csum_fold`.
fn v090_csum(sb: &[u8], be: bool) -> u32 {
    let mut sum: u64 = 0;
    for i in 0..SB_BYTES / 4 {
        let w = if i == 38 { 0 } else { rd32(sb, i * 4, be) };
        sum += w as u64;
    }
    ((sum & 0xffff_ffff) + (sum >> 32)) as u32
}

/// `md_csum_fold`.
fn fold16(c: u32) -> u32 {
    let c = (c & 0xffff) + (c >> 16);
    (c & 0xffff) + (c >> 16)
}

fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Reads the superblock of `format` of the device at `offset` of `src` that
/// is `size` bytes long. `None`: there is none (or it is damaged: the
/// checksum, the position it records, sizes that make no sense).
pub fn read_super(src: &dyn DiskSource, offset: u64, size: u64, format: SbFormat) -> Option<MdSuper> {
    let pos = format.position(size)?;
    let mut buf = vec![0u8; SB_BYTES];
    let got = src.read_at(offset.checked_add(pos)?, &mut buf).ok()?;
    if got < 256 {
        return None;
    }
    // A short read at the very end leaves zeros: the checksum will not match.
    match format {
        SbFormat::V090 => parse_090(&buf, pos),
        _ => parse_v1(&buf, pos, format, size),
    }
}

fn parse_v1(sb: &[u8], pos: u64, format: SbFormat, dev_bytes: u64) -> Option<MdSuper> {
    if le32(sb, 0) != MD_MAGIC || le32(sb, 4) != 1 {
        return None;
    }
    let max_dev = le32(sb, 220);
    if max_dev > V1_MAX_DEV || le64(sb, 144) != pos / 512 {
        return None;
    }
    if v1_csum(sb, max_dev as usize) != le32(sb, 216) {
        return None;
    }
    let feature = le32(sb, 8);
    let data_offset = le64(sb, 128);
    let data_size = le64(sb, 136);
    if data_size < 10 {
        return None;
    }
    let sb_sectors = (256 + max_dev as u64 * 2).div_ceil(512);
    if format != SbFormat::V10 && data_offset < pos / 512 + sb_sectors {
        return None;
    }
    // The data must lie inside the device.
    let room = if format == SbFormat::V10 { pos / 512 } else { (dev_bytes / 512).saturating_sub(data_offset) };
    if data_size > room {
        return None;
    }
    let mut unsupported = Vec::new();
    let level_number = le32(sb, 72) as i32;
    let level = Level::from_number(level_number);
    if level.is_none() {
        unsupported.push(if level_number == -4 {
            "multipath arrays are not supported".to_string()
        } else {
            format!("unknown RAID level {level_number}")
        });
    }
    if feature & !F_ALL != 0 {
        unsupported.push(format!("unknown superblock features 0x{:x}", feature & !F_ALL));
    }
    if feature & F_RESHAPE_ACTIVE != 0 {
        unsupported.push("the array is being reshaped".into());
    }
    if feature & F_JOURNAL != 0 {
        unsupported.push("the array has a write journal".into());
    }
    if feature & (F_PPL | F_MULTIPLE_PPLS) != 0 {
        unsupported.push("the array uses partial parity logging".into());
    }
    if feature & F_CLUSTERED != 0 {
        unsupported.push("the array has a cluster bitmap".into());
    }
    if feature & F_RAID0_LAYOUT != 0 && level != Some(Level::Raid0) {
        unsupported.push("RAID0 layout flag on another level".into());
    }
    // The padding a newer feature could use (the kernel refuses it too):
    // `pad0` and the bytes after `logical_block_size`.
    if le32(sb, 12) != 0 || sb[228..256].iter().any(|&b| b != 0) {
        unsupported.push("the superblock uses fields this version does not know".into());
    }
    let dev_number = le32(sb, 160);
    let table: Vec<Role> = (0..max_dev as usize).map(|i| v1_role(le16(sb, 256 + i * 2))).collect();
    let mut role = table.get(dev_number as usize).copied().unwrap_or(Role::Spare);
    if let Role::Active(r) = role {
        if feature & F_RECOVERY_OFFSET != 0 {
            role = Role::Rebuilding(r);
        }
    }
    if role == Role::Journal && feature & F_JOURNAL == 0 {
        unsupported.push("journal device without the journal feature".into());
    }
    let bitmap_pos = (feature & F_BITMAP_OFFSET != 0)
        .then(|| (pos as i64).checked_add((le32(sb, 96) as i32 as i64) * 512))
        .flatten()
        .and_then(|p| u64::try_from(p).ok());
    if feature & F_BITMAP_OFFSET != 0 && bitmap_pos.is_none() {
        unsupported.push("the bitmap lies outside the device".into());
    }
    let bad_blocks = if feature & F_BAD_BLOCKS != 0 {
        let off = le32(sb, 188) as i32 as i64;
        let size = le16(sb, 186) as u64;
        let at = (pos as i64).checked_add(off * 512).and_then(|p| u64::try_from(p).ok());
        match at {
            Some(at) if off != 0 && size <= 8 && sb[185] < 64 => Some((at, size, sb[185] as u32)),
            _ => {
                unsupported.push("the bad block list is unreadable".into());
                None
            }
        }
    } else {
        None
    };
    let resync = le64(sb, 208);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&sb[16..32]);
    Some(MdSuper {
        format,
        big_endian: false,
        sb_pos: pos,
        uuid,
        name: text(&sb[32..64]),
        level,
        level_number,
        layout: le32(sb, 76),
        raid0_layout: feature & F_RAID0_LAYOUT != 0,
        chunk_sectors: le32(sb, 88) as u64,
        raid_disks: le32(sb, 92),
        dev_sectors: le64(sb, 80),
        ctime: le64(sb, 64) & ((1 << 40) - 1),
        utime: le64(sb, 192) & ((1 << 40) - 1),
        events: le64(sb, 200),
        dev_number,
        role,
        table,
        data_offset,
        data_size,
        clean: resync == u64::MAX,
        errors: false,
        replacement: feature & F_REPLACEMENT != 0,
        write_mostly: sb[184] & 1 != 0,
        bitmap_pos,
        bad_blocks,
        unsupported,
    })
}

fn parse_090(sb: &[u8], pos: u64) -> Option<MdSuper> {
    let magic = le32(sb, 0);
    let be = match magic {
        MD_MAGIC => false,
        MD_MAGIC_SWAPPED => true,
        _ => return None,
    };
    let w = |i: usize| rd32(sb, i * 4, be);
    let (major, minor) = (w(1), w(2));
    if major != 0 || !(90..=91).contains(&minor) {
        return None;
    }
    let raid_disks = w(10);
    if raid_disks == 0 || raid_disks as usize > V090_DISKS {
        return None;
    }
    if fold16(v090_csum(sb, be)) != fold16(w(38)) {
        return None;
    }
    let level_number = w(7) as i32;
    let level = Level::from_number(level_number);
    let mut unsupported = Vec::new();
    if level.is_none() {
        unsupported.push(if level_number == -4 {
            "multipath arrays are not supported".to_string()
        } else {
            format!("unknown RAID level {level_number}")
        });
    }
    if minor >= 91 {
        unsupported.push("the array is being reshaped".into());
    }
    let state = w(33);
    if state & (1 << 5) != 0 {
        unsupported.push("the array has a cluster bitmap".into());
    }
    let desc = |i: usize| -> (u32, u32, u32) {
        let base = 512 + i * 128;
        (rd32(sb, base, be), rd32(sb, base + 12, be), rd32(sb, base + 16, be))
    };
    let decode = |number: u32, raid_disk: u32, st: u32| -> Role {
        let _ = number;
        if st & D_FAULTY != 0 {
            Role::Faulty
        } else if st & D_SYNC != 0 {
            Role::Active(raid_disk)
        } else if st & D_ACTIVE != 0 {
            if minor >= 91 { Role::Rebuilding(raid_disk) } else { Role::Spare }
        } else {
            Role::Spare
        }
    };
    let table: Vec<Role> = (0..V090_DISKS)
        .map(|i| {
            let (n, rd, st) = desc(i);
            decode(n, rd, st)
        })
        .collect();
    let this_base = 3968;
    let dev_number = rd32(sb, this_base, be);
    let role = table.get(dev_number as usize).copied().unwrap_or(Role::Spare);
    let write_mostly = table
        .get(dev_number as usize)
        .map(|_| desc(dev_number as usize).2 & (1 << 9) != 0)
        .unwrap_or(false);
    let (ev_lo, ev_hi) = if be { (w(40), w(39)) } else { (w(39), w(40)) };
    let mut uuid = [0u8; 16];
    for (k, word) in [5usize, 13, 14, 15].iter().enumerate() {
        uuid[k * 4..k * 4 + 4].copy_from_slice(&sb[word * 4..word * 4 + 4]);
    }
    let mut size_sectors = pos / 512;
    // The metadata cannot record more than 4 TiB for the levels with a size.
    if size_sectors >= (2u64 << 32) && level_number >= 1 {
        size_sectors = (2u64 << 32) - 2;
    }
    let dev_sectors = w(8) as u64 * 2;
    if level_number >= 1 && size_sectors < dev_sectors {
        return None;
    }
    Some(MdSuper {
        format: SbFormat::V090,
        big_endian: be,
        sb_pos: pos,
        uuid,
        name: String::new(),
        level,
        level_number,
        layout: w(64),
        raid0_layout: false,
        chunk_sectors: w(65) as u64 / 512,
        raid_disks,
        dev_sectors,
        ctime: w(6) as u64,
        utime: w(32) as u64,
        events: ((ev_hi as u64) << 32) | ev_lo as u64,
        dev_number,
        role,
        table,
        data_offset: 0,
        data_size: size_sectors,
        clean: state & 1 != 0,
        errors: state & 2 != 0,
        replacement: false,
        write_mostly,
        bitmap_pos: (state & (1 << 8) != 0).then_some(pos + SB_BYTES as u64),
        bad_blocks: None,
        unsupported,
    })
}

/// The superblock of the device at `offset` of `src`, `size` bytes long,
/// whatever its format.
pub fn find_super(src: &dyn DiskSource, offset: u64, size: u64) -> Option<MdSuper> {
    SbFormat::ALL
        .iter()
        .find_map(|&f| read_super(src, offset, size, f))
}

/// Whether the device at `offset` of `src` (`size` bytes, or the rest of the
/// source) is a member of an md array.
pub fn is_member(src: &dyn DiskSource, offset: u64, size: Option<u64>) -> bool {
    let size = match size {
        Some(s) => s,
        None => match src.size() {
            Ok(n) if n > offset => n - offset,
            _ => return false,
        },
    };
    find_super(src, offset, size).is_some()
}

/// What the bitmap of a member says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BitmapState {
    /// No bits set: nothing is out of sync.
    Clean,
    /// Bits set (chunks that were being written) or an out-of-date bitmap.
    Dirty(String),
    /// Not readable, or of a kind this version does not read.
    Unusable(String),
}

/// Looks for dirty bits in the write-intent bitmap of a member.
pub fn read_bitmap(src: &dyn DiskSource, offset: u64, member_bytes: u64, sb: &MdSuper) -> BitmapState {
    let Some(bpos) = sb.bitmap_pos else {
        return BitmapState::Clean;
    };
    let mut head = [0u8; 256];
    if bpos.checked_add(256).is_none_or(|e| e > member_bytes)
        || crate::disk::read_exact_at(src, offset + bpos, &mut head).is_err()
    {
        return BitmapState::Unusable("the bitmap cannot be read".into());
    }
    if le32(&head, 0) != BITMAP_MAGIC {
        return BitmapState::Unusable("the bitmap has no valid header".into());
    }
    let version = le32(&head, 4);
    match version {
        3 | 4 => {}
        5 => return BitmapState::Unusable("the array has a cluster bitmap".into()),
        v => return BitmapState::Unusable(format!("unknown bitmap version {v}")),
    }
    if head[8..24] != sb.uuid {
        return BitmapState::Unusable("the bitmap belongs to another array".into());
    }
    let events = le64(&head, 24);
    let sync_sectors = le64(&head, 40);
    let state = le32(&head, 48);
    let chunk_bytes = le32(&head, 52) as u64;
    if state & 3 != 0 {
        return BitmapState::Dirty("the bitmap is marked out of date".into());
    }
    if events < sb.events {
        return BitmapState::Dirty("the bitmap is older than the array".into());
    }
    if chunk_bytes < 512 || chunk_bytes % 512 != 0 {
        return BitmapState::Unusable("the bitmap chunk size is invalid".into());
    }
    let chunks = sync_sectors.div_ceil(chunk_bytes / 512);
    let bytes = chunks.div_ceil(8);
    if bytes > BITMAP_SCAN_CAP {
        return BitmapState::Unusable("the bitmap is too large to check".into());
    }
    let mut done = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    while done < bytes {
        let n = (bytes - done).min(buf.len() as u64) as usize;
        let at = bpos + 256 + done;
        if at.checked_add(n as u64).is_none_or(|e| e > member_bytes)
            || crate::disk::read_exact_at(src, offset + at, &mut buf[..n]).is_err()
        {
            return BitmapState::Unusable("the bitmap cannot be read".into());
        }
        // The bits of the last byte beyond `chunks` do not count.
        let last = done + n as u64 == bytes && chunks % 8 != 0;
        for (i, b) in buf[..n].iter().enumerate() {
            let mut v = *b;
            if last && i == n - 1 {
                v &= (1u8 << (chunks % 8)) - 1;
            }
            if v != 0 {
                return BitmapState::Dirty("the write-intent bitmap has dirty bits".into());
            }
        }
        done += n as u64;
    }
    BitmapState::Clean
}

/// The bad block list of a member: (first sector, sectors) in the data
/// space of the member, sorted. `Err`: the list is damaged.
pub fn read_bad_blocks(src: &dyn DiskSource, offset: u64, member_bytes: u64, sb: &MdSuper) -> Result<Vec<(u64, u64)>> {
    let Some((at, sectors, shift)) = sb.bad_blocks else {
        return Ok(Vec::new());
    };
    let len = (sectors * 512) as usize;
    let mut buf = vec![0u8; len];
    if at.checked_add(len as u64).is_none_or(|e| e > member_bytes) {
        return Err(FsError::Corrupt("md: the bad block list lies outside the device".into()));
    }
    crate::disk::read_exact_at(src, offset + at, &mut buf).map_err(FsError::Io)?;
    let mut out = Vec::new();
    for e in buf.chunks_exact(8) {
        let bb = le64(e, 0);
        if bb.wrapping_add(1) == 0 {
            break;
        }
        let count = (bb & 0x3ff) << shift;
        let sector = (bb >> 10) << shift;
        if count != 0 {
            out.push((sector, count));
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// A readable name of a layout word, for the volume information.
pub fn layout_name(level: Level, layout: u32) -> String {
    match level {
        Level::Raid4 | Level::Raid5 | Level::Raid6 => match (level, layout) {
            (Level::Raid4, _) => "parity-last".to_string(),
            (_, 0) => "left-asymmetric".to_string(),
            (_, 1) => "right-asymmetric".to_string(),
            (_, 2) => "left-symmetric".to_string(),
            (_, 3) => "right-symmetric".to_string(),
            (_, 4) => "parity-first".to_string(),
            (_, 5) => "parity-last".to_string(),
            (_, 8) => "rotating-zero-restart".to_string(),
            (_, 9) => "rotating-n-restart".to_string(),
            (_, 10) => "rotating-n-continue".to_string(),
            (_, 16) => "left-asymmetric-6".to_string(),
            (_, 17) => "right-asymmetric-6".to_string(),
            (_, 18) => "left-symmetric-6".to_string(),
            (_, 19) => "right-symmetric-6".to_string(),
            (_, 20) => "parity-first-6".to_string(),
            (_, n) => format!("layout {n}"),
        },
        Level::Raid10 => {
            let (nc, fc) = (layout & 255, (layout >> 8) & 255);
            let kind = if fc > 1 { if layout & (1 << 16) != 0 { "offset" } else { "far" } } else { "near" };
            let copies = if kind == "near" { nc } else { fc.max(nc) };
            format!("{kind}={copies}")
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A v1 superblock for the tests: 4 devices, RAID5.
    fn v1_block(pos: u64, dev_number: u32) -> Vec<u8> {
        let mut b = vec![0u8; SB_BYTES];
        b[0..4].copy_from_slice(&MD_MAGIC.to_le_bytes());
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[16..32].copy_from_slice(&[7u8; 16]);
        b[32..37].copy_from_slice(b"h:md0");
        b[72..76].copy_from_slice(&5u32.to_le_bytes());
        b[76..80].copy_from_slice(&2u32.to_le_bytes());
        b[80..88].copy_from_slice(&2048u64.to_le_bytes());
        b[88..92].copy_from_slice(&1024u32.to_le_bytes());
        b[92..96].copy_from_slice(&4u32.to_le_bytes());
        b[128..136].copy_from_slice(&2048u64.to_le_bytes());
        b[136..144].copy_from_slice(&4096u64.to_le_bytes());
        b[144..152].copy_from_slice(&(pos / 512).to_le_bytes());
        b[160..164].copy_from_slice(&dev_number.to_le_bytes());
        b[200..208].copy_from_slice(&9u64.to_le_bytes());
        b[208..216].copy_from_slice(&u64::MAX.to_le_bytes());
        b[220..224].copy_from_slice(&4u32.to_le_bytes());
        for i in 0..4u16 {
            b[256 + i as usize * 2..258 + i as usize * 2].copy_from_slice(&i.to_le_bytes());
        }
        let c = v1_csum(&b, 4);
        b[216..220].copy_from_slice(&c.to_le_bytes());
        b
    }

    #[test]
    fn superblock_positions() {
        // 1 GiB device.
        let n = 1u64 << 30;
        assert_eq!(SbFormat::V11.position(n), Some(0));
        assert_eq!(SbFormat::V12.position(n), Some(4096));
        // 1.0: 8 KiB before the end, 4 KiB aligned.
        assert_eq!(SbFormat::V10.position(n), Some(n - 8192));
        assert_eq!(SbFormat::V10.position(n + 3 * 512), Some(n - 8192));
        // 0.90: the last 64 KiB boundary, minus 64 KiB.
        assert_eq!(SbFormat::V090.position(n), Some(n - 65536));
        assert_eq!(SbFormat::V090.position(n + 65535), Some(n - 65536));
        assert_eq!(SbFormat::V090.position(n + 65536), Some(n));
        assert_eq!(SbFormat::V090.position(1000), None);
    }

    #[test]
    fn v1_parse_and_checksum() {
        let b = v1_block(4096, 2);
        let s = parse_v1(&b, 4096, SbFormat::V12, 8 << 20).expect("valid");
        assert_eq!(s.level, Some(Level::Raid5));
        assert_eq!(s.layout, 2);
        assert_eq!(s.chunk_sectors, 1024);
        assert_eq!(s.raid_disks, 4);
        assert_eq!(s.role, Role::Active(2));
        assert_eq!(s.events, 9);
        assert!(s.clean);
        assert_eq!(s.name, "h:md0");
        assert!(s.unsupported.is_empty(), "{:?}", s.unsupported);
        let mut bad = b.clone();
        bad[100] ^= 1;
        assert!(parse_v1(&bad, 4096, SbFormat::V12, 8 << 20).is_none());
        // Recorded position must be the real one.
        assert!(parse_v1(&b, 0, SbFormat::V11, 8 << 20).is_none());
    }

    #[test]
    fn v1_features_are_refused_by_name() {
        for (bit, word) in [(F_RESHAPE_ACTIVE, "reshaped"), (F_JOURNAL, "journal"), (F_PPL, "partial parity"), (F_CLUSTERED, "cluster")] {
            let mut b = v1_block(4096, 0);
            b[8..12].copy_from_slice(&bit.to_le_bytes());
            let c = v1_csum(&b, 4);
            b[216..220].copy_from_slice(&c.to_le_bytes());
            let s = parse_v1(&b, 4096, SbFormat::V12, 8 << 20).expect("parses");
            assert!(s.unsupported.iter().any(|u| u.contains(word)), "{word}: {:?}", s.unsupported);
        }
    }

    #[test]
    fn layout_names() {
        assert_eq!(layout_name(Level::Raid5, 2), "left-symmetric");
        assert_eq!(layout_name(Level::Raid10, 0x102), "near=2");
        assert_eq!(layout_name(Level::Raid10, 0x201), "far=2");
        assert_eq!(layout_name(Level::Raid10, 0x10201), "offset=2");
    }
}
