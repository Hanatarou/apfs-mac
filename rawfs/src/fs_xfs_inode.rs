//! On-disk inodes: the core fields, the two forks and extent records.

use super::sb::Sb;
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const DINODE_MAGIC: u16 = 0x494E; // "IN"

pub const FMT_DEV: u8 = 0;
pub const FMT_LOCAL: u8 = 1;
pub const FMT_EXTENTS: u8 = 2;
pub const FMT_BTREE: u8 = 3;

pub const DIFLAG_REALTIME: u16 = 1 << 0;
pub const DIFLAG_IMMUTABLE: u16 = 1 << 3;
pub const DIFLAG_RTINHERIT: u16 = 1 << 8;
pub const DIFLAG_PROJINHERIT: u16 = 1 << 9;
pub const DIFLAG_APPEND: u16 = 1 << 4;
pub const DIFLAG2_REFLINK: u64 = 1 << 1;
pub const DIFLAG2_BIGTIME: u64 = 1 << 3;
pub const DIFLAG2_NREXT64: u64 = 1 << 4;

pub const S_IFMT: u16 = 0xF000;
pub const S_IFDIR: u16 = 0x4000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFLNK: u16 = 0xA000;

/// Field offsets of the inode core.
pub const DI_MODE: usize = 2;
pub const DI_VERSION: usize = 4;
pub const DI_FORMAT: usize = 5;
pub const DI_ONLINK: usize = 6;
pub const DI_UID: usize = 8;
pub const DI_GID: usize = 12;
pub const DI_NLINK: usize = 16;
pub const DI_BIGNEXT: usize = 24;
pub const DI_ATIME: usize = 32;
pub const DI_MTIME: usize = 40;
pub const DI_CTIME: usize = 48;
pub const DI_SIZE: usize = 56;
pub const DI_NBLOCKS: usize = 64;
pub const DI_NEXTENTS: usize = 76;
pub const DI_ANEXTENTS: usize = 80;
pub const DI_FORKOFF: usize = 82;
pub const DI_AFORMAT: usize = 83;
pub const DI_FLAGS: usize = 90;
pub const DI_GEN: usize = 92;
pub const DI_NEXT_UNLINKED: usize = 96;
pub const DI_CRC: usize = 100;
pub const DI_CHANGECOUNT: usize = 104;
pub const DI_LSN: usize = 112;
pub const DI_FLAGS2: usize = 120;
pub const DI_CRTIME: usize = 144;
pub const DI_INO: usize = 152;
pub const DI_UUID: usize = 160;

/// One mapping of a fork: `len` blocks at file block `off` are at `block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub off: u64,
    pub block: u64,
    pub len: u64,
    pub unwritten: bool,
}

/// Decodes a packed 128-bit extent record.
pub fn decode_extent(r: &[u8]) -> Extent {
    let l0 = be64(r, 0);
    let l1 = be64(r, 8);
    Extent {
        unwritten: l0 >> 63 != 0,
        off: (l0 >> 9) & ((1u64 << 54) - 1),
        block: ((l0 & 0x1FF) << 43) | (l1 >> 21),
        len: l1 & ((1u64 << 21) - 1),
    }
}

/// Packs an extent record.
pub fn encode_extent(e: &Extent, out: &mut [u8]) {
    let l0 = (u64::from(e.unwritten) << 63) | ((e.off & ((1u64 << 54) - 1)) << 9) | (e.block >> 43);
    let l1 = ((e.block & ((1u64 << 43) - 1)) << 21) | (e.len & ((1u64 << 21) - 1));
    put64(out, 0, l0);
    put64(out, 8, l1);
}

/// Longest extent a record can describe.
pub const MAX_EXTLEN: u64 = (1 << 21) - 1;

/// A decoded inode with its raw bytes.
#[derive(Debug, Clone)]
pub struct Inode {
    pub ino: u64,
    pub raw: Vec<u8>,
    pub core: usize,
}

impl Inode {
    /// Decodes and checks the inode `ino` from its raw bytes.
    pub fn parse(sb: &Sb, ino: u64, raw: Vec<u8>) -> Result<Inode> {
        if raw.len() < 100 || be16(&raw, 0) != DINODE_MAGIC {
            return Err(FsError::Corrupt(format!("inode {ino}: bad magic")));
        }
        let version = raw[DI_VERSION];
        if !(1..=3).contains(&version) || (sb.crc() != (version == 3)) {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: bad version {version}"
            )));
        }
        let mut raw = raw;
        let mut version = version;
        if version == 1 {
            // A version 1 inode (a volume made before the NLINK feature)
            // keeps its link count in the 16-bit `di_onlink` field. It is
            // handled as the version 2 inode the kernel turns it into when
            // it writes it back: the count moves to `di_nlink` and the old
            // field is cleared. The 32-bit owner fields are the same.
            let n = u32::from(be16(&raw, DI_ONLINK));
            put32(&mut raw, DI_NLINK, n);
            put16(&mut raw, DI_ONLINK, 0);
            raw[DI_VERSION] = 2;
            version = 2;
        }
        let core = Sb::core_size(version);
        if version == 3 {
            if !crc_ok(&raw, DI_CRC) {
                return Err(FsError::Corrupt(format!("inode {ino}: checksum mismatch")));
            }
            if be64(&raw, DI_INO) != ino {
                return Err(FsError::Corrupt(format!("inode {ino}: wrong inode number")));
            }
        }
        let i = Inode { ino, raw, core };
        let forkoff = i.forkoff();
        if forkoff >= i.raw.len() - core {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: bad attribute fork offset"
            )));
        }
        Ok(i)
    }

    pub fn version(&self) -> u8 {
        self.raw[DI_VERSION]
    }
    pub fn mode(&self) -> u16 {
        be16(&self.raw, DI_MODE)
    }
    pub fn kind(&self) -> u16 {
        self.mode() & S_IFMT
    }
    pub fn is_dir(&self) -> bool {
        self.kind() == S_IFDIR
    }
    pub fn is_reg(&self) -> bool {
        self.kind() == S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        self.kind() == S_IFLNK
    }
    pub fn format(&self) -> u8 {
        self.raw[DI_FORMAT]
    }
    pub fn aformat(&self) -> u8 {
        self.raw[DI_AFORMAT]
    }
    pub fn uid(&self) -> u32 {
        be32(&self.raw, DI_UID)
    }
    pub fn gid(&self) -> u32 {
        be32(&self.raw, DI_GID)
    }
    pub fn nlink(&self) -> u32 {
        be32(&self.raw, DI_NLINK)
    }
    pub fn size(&self) -> u64 {
        be64(&self.raw, DI_SIZE)
    }
    pub fn nblocks(&self) -> u64 {
        be64(&self.raw, DI_NBLOCKS)
    }
    pub fn flags(&self) -> u16 {
        be16(&self.raw, DI_FLAGS)
    }
    pub fn flags2(&self) -> u64 {
        if self.version() == 3 {
            be64(&self.raw, DI_FLAGS2)
        } else {
            0
        }
    }
    pub fn nrext64(&self) -> bool {
        self.flags2() & DIFLAG2_NREXT64 != 0
    }
    pub fn nextents(&self) -> u64 {
        if self.nrext64() {
            be64(&self.raw, DI_BIGNEXT)
        } else {
            u64::from(be32(&self.raw, DI_NEXTENTS))
        }
    }
    pub fn anextents(&self) -> u64 {
        if self.nrext64() {
            u64::from(be32(&self.raw, DI_NEXTENTS))
        } else {
            u64::from(be16(&self.raw, DI_ANEXTENTS))
        }
    }
    /// Attribute fork offset in bytes from the end of the core (0: none).
    pub fn forkoff(&self) -> usize {
        usize::from(self.raw[DI_FORKOFF]) * 8
    }
    pub fn has_attr_fork(&self) -> bool {
        self.raw[DI_FORKOFF] != 0
    }
    /// Size of the data fork area.
    pub fn dfork_size(&self) -> usize {
        if self.has_attr_fork() {
            self.forkoff()
        } else {
            self.raw.len() - self.core
        }
    }
    pub fn dfork(&self) -> &[u8] {
        &self.raw[self.core..self.core + self.dfork_size()]
    }
    pub fn afork(&self) -> &[u8] {
        if self.has_attr_fork() {
            &self.raw[self.core + self.forkoff()..]
        } else {
            &[]
        }
    }
    /// Literal area size (both forks).
    pub fn literal_size(&self) -> usize {
        self.raw.len() - self.core
    }
    /// Linux marks: 1 immutable, 2 append-only.
    pub fn marks(&self) -> u8 {
        let f = self.flags();
        u8::from(f & DIFLAG_IMMUTABLE != 0) | (u8::from(f & DIFLAG_APPEND != 0) << 1)
    }
    pub fn generation(&self) -> u32 {
        be32(&self.raw, DI_GEN)
    }

    // ---- changes (the writer) ------------------------------------------------

    pub fn set_mode(&mut self, m: u16) {
        put16(&mut self.raw, DI_MODE, m);
    }
    pub fn set_nlink(&mut self, n: u32) {
        put32(&mut self.raw, DI_NLINK, n);
    }
    pub fn set_size(&mut self, n: u64) {
        put64(&mut self.raw, DI_SIZE, n);
    }
    pub fn set_nblocks(&mut self, n: u64) {
        put64(&mut self.raw, DI_NBLOCKS, n);
    }
    pub fn set_format(&mut self, f: u8) {
        self.raw[DI_FORMAT] = f;
    }
    pub fn set_aformat(&mut self, f: u8) {
        self.raw[DI_AFORMAT] = f;
    }
    pub fn set_nextents(&mut self, n: u64) {
        if self.nrext64() {
            put64(&mut self.raw, DI_BIGNEXT, n);
        } else {
            put32(&mut self.raw, DI_NEXTENTS, n as u32);
        }
    }
    pub fn set_anextents(&mut self, n: u64) {
        if self.nrext64() {
            put32(&mut self.raw, DI_NEXTENTS, n as u32);
        } else {
            put16(&mut self.raw, DI_ANEXTENTS, n as u16);
        }
    }
    /// Largest data fork extent count the counters can hold.
    pub fn max_nextents(&self) -> u64 {
        if self.nrext64() {
            (1u64 << 48) - 1
        } else {
            (1u64 << 31) - 1
        }
    }
    pub fn max_anextents(&self) -> u64 {
        if self.nrext64() {
            (1u64 << 32) - 1
        } else {
            (1u64 << 15) - 1
        }
    }
    pub fn set_forkoff_bytes(&mut self, b: usize) {
        self.raw[DI_FORKOFF] = (b / 8) as u8;
    }
    pub fn set_flags(&mut self, f: u16) {
        put16(&mut self.raw, DI_FLAGS, f);
    }
    pub fn set_owner(&mut self, uid: u32, gid: u32) {
        put32(&mut self.raw, DI_UID, uid);
        put32(&mut self.raw, DI_GID, gid);
    }
    pub fn dfork_mut(&mut self) -> &mut [u8] {
        let (c, n) = (self.core, self.dfork_size());
        &mut self.raw[c..c + n]
    }
    pub fn afork_mut(&mut self) -> &mut [u8] {
        let c = self.core + self.forkoff();
        &mut self.raw[c..]
    }

    /// Encodes a time into the 8-byte timestamp at `at`.
    pub fn set_time(&mut self, at: usize, secs: i64, nsec: u32) {
        if self.flags2() & DIFLAG2_BIGTIME != 0 {
            let v = (secs + (1i64 << 31)).max(0) as u64 * 1_000_000_000 + u64::from(nsec);
            put64(&mut self.raw, at, v);
        } else {
            let s = secs.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            put32(&mut self.raw, at, s as u32);
            put32(&mut self.raw, at + 4, nsec);
        }
    }

    /// Sets mtime and ctime (and the change counter) to now.
    pub fn touch_modified(&mut self) {
        let (s, n) = now();
        self.set_time(DI_MTIME, s, n);
        self.set_time(DI_CTIME, s, n);
        self.bump_change();
    }

    /// Sets ctime to now (metadata change).
    pub fn touch_changed(&mut self) {
        let (s, n) = now();
        self.set_time(DI_CTIME, s, n);
        self.bump_change();
    }

    fn bump_change(&mut self) {
        if self.version() == 3 {
            let c = be64(&self.raw, DI_CHANGECOUNT).wrapping_add(1);
            put64(&mut self.raw, DI_CHANGECOUNT, c);
        }
    }

}

/// Parses the extent list kept in a fork (`count` records).
pub fn fork_extents(fork: &[u8], count: u64) -> Result<Vec<Extent>> {
    if count > (fork.len() / 16) as u64 {
        return Err(FsError::Corrupt(
            "more extents than the inode fork holds".into(),
        ));
    }
    Ok((0..count as usize)
        .map(|i| decode_extent(&fork[i * 16..i * 16 + 16]))
        .collect())
}

/// The bytes of a free inode: magic, version, both forks as empty extent
/// lists, the generation, no next-unlinked, and for V5 the inode number and
/// the filesystem UUID. The checksum is left to the caller (it covers what
/// the caller adds after this).
pub fn blank_inode(sb: &Sb, raw: &mut [u8], ino: u64, generation: u32) {
    use super::ialloc::NULLAGINO;
    use super::util::*;
    put16(raw, 0, DINODE_MAGIC);
    raw[DI_VERSION] = if sb.crc() { 3 } else { 2 };
    raw[DI_FORMAT] = FMT_EXTENTS;
    raw[DI_AFORMAT] = FMT_EXTENTS;
    put32(raw, DI_GEN, generation);
    put32(raw, DI_NEXT_UNLINKED, NULLAGINO);
    if sb.crc() {
        put64(raw, DI_INO, ino);
        raw[DI_UUID..DI_UUID + 16].copy_from_slice(&sb.meta_uuid);
    }
}
