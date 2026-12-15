//! The XFS superblock: geometry, feature bits and address arithmetic.

use super::util::*;
use crate::fs_core::{FsError, Result};

pub const SB_MAGIC: u32 = 0x5846_5342; // XFSB

// sb_versionnum bits.
pub const VERSION_NUMBITS: u16 = 0x000F;
pub const VERSION_ATTRBIT: u16 = 0x0010;
pub const VERSION_NLINKBIT: u16 = 0x0020;
pub const VERSION_QUOTABIT: u16 = 0x0040;
pub const VERSION_ALIGNBIT: u16 = 0x0080;
pub const VERSION_DALIGNBIT: u16 = 0x0100;
pub const VERSION_SHAREDBIT: u16 = 0x0200;
pub const VERSION_LOGV2BIT: u16 = 0x0400;
pub const VERSION_SECTORBIT: u16 = 0x0800;
pub const VERSION_EXTFLGBIT: u16 = 0x1000;
pub const VERSION_DIRV2BIT: u16 = 0x2000;
pub const VERSION_BORGBIT: u16 = 0x4000;
pub const VERSION_MOREBITSBIT: u16 = 0x8000;

// sb_features2 bits.
pub const F2_LAZYSBCOUNT: u32 = 0x02;
pub const F2_ATTR2: u32 = 0x08;
pub const F2_PARENT: u32 = 0x10;
pub const F2_PROJID32: u32 = 0x80;
pub const F2_CRC: u32 = 0x100;
pub const F2_FTYPE: u32 = 0x200;
const F2_KNOWN: u32 = F2_LAZYSBCOUNT | F2_ATTR2 | F2_PARENT | F2_PROJID32 | F2_CRC | F2_FTYPE;

// V5 feature masks.
pub const RO_FINOBT: u32 = 1 << 0;
pub const RO_RMAPBT: u32 = 1 << 1;
pub const RO_REFLINK: u32 = 1 << 2;
pub const RO_INOBTCNT: u32 = 1 << 3;
const RO_KNOWN: u32 = RO_FINOBT | RO_RMAPBT | RO_REFLINK | RO_INOBTCNT;

pub const IN_FTYPE: u32 = 1 << 0;
pub const IN_SPINODES: u32 = 1 << 1;
pub const IN_META_UUID: u32 = 1 << 2;
pub const IN_BIGTIME: u32 = 1 << 3;
pub const IN_NEEDSREPAIR: u32 = 1 << 4;
pub const IN_NREXT64: u32 = 1 << 5;
pub const IN_EXCHRANGE: u32 = 1 << 6;
pub const IN_PARENT: u32 = 1 << 7;
pub const IN_METADIR: u32 = 1 << 8;
pub const IN_ZONED: u32 = 1 << 9;
pub const IN_ZONE_GAPS: u32 = 1 << 10;
const IN_KNOWN: u32 = IN_FTYPE
    | IN_SPINODES
    | IN_META_UUID
    | IN_BIGTIME
    | IN_NEEDSREPAIR
    | IN_NREXT64
    | IN_EXCHRANGE
    | IN_PARENT
    | IN_METADIR
    | IN_ZONED
    | IN_ZONE_GAPS;
/// Incompatible features the reader understands well enough to show files.
const IN_READABLE: u32 = IN_FTYPE
    | IN_SPINODES
    | IN_META_UUID
    | IN_BIGTIME
    | IN_NEEDSREPAIR
    | IN_NREXT64
    | IN_EXCHRANGE
    | IN_PARENT
    | IN_METADIR;
/// Incompatible features the writer keeps consistent.
pub const IN_WRITABLE: u32 = IN_FTYPE
    | IN_SPINODES
    | IN_META_UUID
    | IN_BIGTIME
    | IN_NREXT64
    | IN_METADIR
    | IN_EXCHRANGE
    | IN_PARENT;
pub const LOG_IN_XATTRS: u32 = 1 << 0;

/// Superblock field offsets.
pub const SB_ICOUNT: usize = 128;
pub const SB_IFREE: usize = 136;
pub const SB_FDBLOCKS: usize = 144;
pub const SB_CRC: usize = 224;
pub const SB_LSN: usize = 240;

/// The superblock, decoded.
#[derive(Debug, Clone)]
pub struct Sb {
    pub raw: Vec<u8>,
    pub blocksize: u32,
    pub dblocks: u64,
    pub rblocks: u64,
    pub uuid: [u8; 16],
    pub meta_uuid: [u8; 16],
    pub logstart: u64,
    pub rootino: u64,
    pub agblocks: u32,
    pub agcount: u32,
    pub logblocks: u32,
    pub versionnum: u16,
    pub sectsize: u16,
    pub inodesize: u16,
    pub inopblock: u16,
    pub label: String,
    pub blocklog: u8,
    pub sectlog: u8,
    pub inodelog: u8,
    pub inopblog: u8,
    pub agblklog: u8,
    pub inprogress: u8,
    pub icount: u64,
    pub ifree: u64,
    pub fdblocks: u64,
    pub uquotino: u64,
    pub gquotino: u64,
    pub pquotino: u64,
    pub qflags: u16,
    pub inoalignmt: u32,
    pub dirblklog: u8,
    pub logsectlog: u8,
    pub logsectsize: u16,
    pub logsunit: u32,
    pub features2: u32,
    pub compat: u32,
    pub ro_compat: u32,
    pub incompat: u32,
    pub log_incompat: u32,
    pub spino_align: u32,
    pub metadirino: u64,
}

impl Sb {
    pub fn parse(raw: &[u8]) -> Result<Sb> {
        if raw.len() < 512 || be32(raw, 0) != SB_MAGIC {
            return Err(FsError::BadImage("no XFS superblock".into()));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[32..48]);
        let label_bytes: Vec<u8> = raw[108..120]
            .iter()
            .copied()
            .take_while(|&c| c != 0)
            .collect();
        let sb = Sb {
            raw: raw.to_vec(),
            blocksize: be32(raw, 4),
            dblocks: be64(raw, 8),
            rblocks: be64(raw, 16),
            uuid,
            meta_uuid: uuid,
            logstart: be64(raw, 48),
            rootino: be64(raw, 56),
            agblocks: be32(raw, 84),
            agcount: be32(raw, 88),
            logblocks: be32(raw, 96),
            versionnum: be16(raw, 100),
            sectsize: be16(raw, 102),
            inodesize: be16(raw, 104),
            inopblock: be16(raw, 106),
            label: String::from_utf8_lossy(&label_bytes).into_owned(),
            blocklog: raw[120],
            sectlog: raw[121],
            inodelog: raw[122],
            inopblog: raw[123],
            agblklog: raw[124],
            inprogress: raw[126],
            icount: be64(raw, SB_ICOUNT),
            ifree: be64(raw, SB_IFREE),
            fdblocks: be64(raw, SB_FDBLOCKS),
            uquotino: be64(raw, 160),
            gquotino: be64(raw, 168),
            qflags: be16(raw, 176),
            inoalignmt: be32(raw, 180),
            dirblklog: raw[192],
            logsectlog: raw[193],
            logsectsize: be16(raw, 194),
            logsunit: be32(raw, 196),
            features2: be32(raw, 200),
            compat: 0,
            ro_compat: 0,
            incompat: 0,
            log_incompat: 0,
            spino_align: 0,
            pquotino: 0,
            metadirino: 0,
        };
        let mut sb = sb;
        if sb.version() == 5 {
            sb.compat = be32(raw, 208);
            sb.ro_compat = be32(raw, 212);
            sb.incompat = be32(raw, 216);
            sb.log_incompat = be32(raw, 220);
            sb.spino_align = be32(raw, 228);
            sb.pquotino = be64(raw, 232);
            if sb.incompat & IN_META_UUID != 0 {
                sb.meta_uuid.copy_from_slice(&raw[248..264]);
            }
            if sb.incompat & IN_METADIR != 0 {
                sb.metadirino = be64(raw, 264);
            }
        }
        sb.validate()?;
        Ok(sb)
    }

    /// Geometry checks: every later computation relies on them.
    fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(FsError::BadImage(format!("XFS superblock: {m}")));
        let v = self.version();
        if !(1..=5).contains(&v) {
            return bad("unknown version");
        }
        if v < 4 {
            return Err(FsError::Unsupported(format!(
                "XFS superblock version {v} (before 1995) is not supported"
            )));
        }
        if !(512..=65536).contains(&self.blocksize)
            || !self.blocksize.is_power_of_two()
            || 1u32 << self.blocklog != self.blocksize
        {
            return bad("block size");
        }
        if !(512..=32768).contains(&self.sectsize)
            || !self.sectsize.is_power_of_two()
            || 1u32 << self.sectlog != u32::from(self.sectsize)
            || u32::from(self.sectsize) > self.blocksize
        {
            return bad("sector size");
        }
        if !(256..=2048).contains(&self.inodesize)
            || !self.inodesize.is_power_of_two()
            || 1u32 << self.inodelog != u32::from(self.inodesize)
            || u32::from(self.inodesize) > self.blocksize
            || u32::from(self.inopblock) != self.blocksize / u32::from(self.inodesize)
            || 1u32 << self.inopblog != u32::from(self.inopblock)
        {
            return bad("inode size");
        }
        if self.agcount == 0
            || self.agblocks < 16
            || self.agblklog > 31
            || (1u64 << self.agblklog) < u64::from(self.agblocks)
            || (self.agblklog > 0 && (1u64 << (self.agblklog - 1)) >= u64::from(self.agblocks))
            || u64::from(self.agcount) * u64::from(self.agblocks) < self.dblocks
            || u64::from(self.agcount - 1) * u64::from(self.agblocks) >= self.dblocks
        {
            return bad("allocation groups");
        }
        if self.dirblklog > 6 || u32::from(self.blocklog) + u32::from(self.dirblklog) > 16 {
            return bad("directory block size");
        }
        if v == 5 && self.inodesize < 512 {
            return bad("V5 inodes are at least 512 bytes");
        }
        Ok(())
    }

    pub fn version(&self) -> u16 {
        self.versionnum & VERSION_NUMBITS
    }

    pub fn crc(&self) -> bool {
        self.version() == 5
    }

    pub fn has_ftype(&self) -> bool {
        if self.crc() {
            self.incompat & IN_FTYPE != 0
        } else {
            self.versionnum & VERSION_MOREBITSBIT != 0 && self.features2 & F2_FTYPE != 0
        }
    }

    pub fn has_finobt(&self) -> bool {
        self.ro_compat & RO_FINOBT != 0
    }

    pub fn has_rmapbt(&self) -> bool {
        self.ro_compat & RO_RMAPBT != 0
    }

    pub fn has_reflink(&self) -> bool {
        self.ro_compat & RO_REFLINK != 0
    }

    pub fn has_inobtcnt(&self) -> bool {
        self.ro_compat & RO_INOBTCNT != 0
    }

    pub fn has_sparse(&self) -> bool {
        self.incompat & IN_SPINODES != 0
    }

    pub fn has_bigtime(&self) -> bool {
        self.incompat & IN_BIGTIME != 0
    }

    pub fn has_nrext64(&self) -> bool {
        self.incompat & IN_NREXT64 != 0
    }

    pub fn has_ascii_ci(&self) -> bool {
        self.versionnum & VERSION_BORGBIT != 0
    }

    pub fn has_logv2(&self) -> bool {
        self.crc() || self.versionnum & VERSION_LOGV2BIT != 0
    }

    pub fn has_parent(&self) -> bool {
        self.incompat & IN_PARENT != 0
    }

    pub fn has_metadir(&self) -> bool {
        self.incompat & IN_METADIR != 0
    }

    pub fn dirblksize(&self) -> usize {
        (self.blocksize as usize) << self.dirblklog
    }

    pub fn bs(&self) -> usize {
        self.blocksize as usize
    }

    /// Byte offset (from the volume start) of filesystem block `fsb`.
    pub fn fsb_to_byte(&self, fsb: u64) -> u64 {
        let agno = fsb >> self.agblklog;
        let agbno = fsb & ((1u64 << self.agblklog) - 1);
        (agno * u64::from(self.agblocks) + agbno) << self.blocklog
    }

    /// Whether `fsb` names a block inside the data device.
    pub fn fsb_valid(&self, fsb: u64) -> bool {
        let agno = fsb >> self.agblklog;
        let agbno = fsb & ((1u64 << self.agblklog) - 1);
        agno < u64::from(self.agcount)
            && agbno < u64::from(self.agblocks)
            && agno * u64::from(self.agblocks) + agbno < self.dblocks
    }

    pub fn agb_to_fsb(&self, agno: u32, agbno: u32) -> u64 {
        (u64::from(agno) << self.agblklog) | u64::from(agbno)
    }

    pub fn fsb_agno(&self, fsb: u64) -> u32 {
        (fsb >> self.agblklog) as u32
    }

    pub fn fsb_agbno(&self, fsb: u64) -> u32 {
        (fsb & ((1u64 << self.agblklog) - 1)) as u32
    }

    /// Blocks in AG `agno` (the last one may be short).
    pub fn ag_len(&self, agno: u32) -> u32 {
        let start = u64::from(agno) * u64::from(self.agblocks);
        (self.dblocks - start).min(u64::from(self.agblocks)) as u32
    }

    /// Byte offset of an AG block.
    pub fn agb_byte(&self, agno: u32, agbno: u32) -> u64 {
        (u64::from(agno) * u64::from(self.agblocks) + u64::from(agbno)) << self.blocklog
    }

    /// Byte offset of an AG-relative sector (the AG headers).
    pub fn ag_sector_byte(&self, agno: u32, sector: u64) -> u64 {
        ((u64::from(agno) * u64::from(self.agblocks)) << self.blocklog) + (sector << self.sectlog)
    }

    pub fn ino_agno(&self, ino: u64) -> u32 {
        (ino >> (u32::from(self.agblklog) + u32::from(self.inopblog))) as u32
    }

    pub fn ino_agino(&self, ino: u64) -> u32 {
        (ino & ((1u64 << (u32::from(self.agblklog) + u32::from(self.inopblog))) - 1)) as u32
    }

    pub fn agino_to_ino(&self, agno: u32, agino: u32) -> u64 {
        (u64::from(agno) << (u32::from(self.agblklog) + u32::from(self.inopblog)))
            | u64::from(agino)
    }

    /// Whether `ino` can name an inode of this volume.
    pub fn ino_valid(&self, ino: u64) -> bool {
        let agno = self.ino_agno(ino);
        let agbno = self.ino_agino(ino) >> self.inopblog;
        agno < self.agcount
            && agbno < self.ag_len(agno)
            && ino >> (u32::from(self.agblklog) + u32::from(self.inopblog) + 32) == 0
    }

    /// Byte offset of inode `ino`.
    pub fn ino_byte(&self, ino: u64) -> u64 {
        let agno = self.ino_agno(ino);
        let agino = self.ino_agino(ino);
        self.agb_byte(agno, agino >> self.inopblog)
            + u64::from(agino & (u32::from(self.inopblock) - 1)) * u64::from(self.inodesize)
    }

    /// Size of the inode core for an inode of `version`.
    pub fn core_size(version: u8) -> usize {
        if version >= 3 { 176 } else { 100 }
    }

    /// Bytes of each block a remote attribute value uses for data.
    pub fn rmt_space(&self) -> usize {
        if self.crc() {
            self.bs() - 56
        } else {
            self.bs()
        }
    }

    /// Names of the features in use and the bits this version does not know.
    pub fn describe(&self) -> (Vec<String>, Vec<String>) {
        let mut names = Vec::new();
        let mut unknown = Vec::new();
        names.push(format!("v{}", self.version()));
        if self.crc() {
            names.push("crc".into());
        }
        let v = self.versionnum;
        for (bit, name) in [
            (VERSION_ATTRBIT, "attr"),
            (VERSION_NLINKBIT, "nlink"),
            (VERSION_QUOTABIT, "quota"),
            (VERSION_ALIGNBIT, "align"),
            (VERSION_DALIGNBIT, "dalign"),
            (VERSION_LOGV2BIT, "logv2"),
            (VERSION_SECTORBIT, "sector"),
            (VERSION_EXTFLGBIT, "extflg"),
            (VERSION_DIRV2BIT, "dirv2"),
            (VERSION_BORGBIT, "ascii-ci"),
        ] {
            if v & bit != 0 && !(self.crc() && bit != VERSION_QUOTABIT && bit != VERSION_BORGBIT) {
                names.push(name.into());
            }
        }
        if v & VERSION_SHAREDBIT != 0 {
            unknown.push("shared".into());
        }
        if v & VERSION_MOREBITSBIT != 0 {
            for (bit, name) in [
                (F2_LAZYSBCOUNT, "lazy-count"),
                (F2_ATTR2, "attr2"),
                (F2_PARENT, "parent(old)"),
                (F2_PROJID32, "projid32bit"),
                (F2_FTYPE, "ftype"),
            ] {
                if self.features2 & bit != 0 && !(self.crc() && bit == F2_FTYPE) {
                    names.push(name.into());
                }
            }
            if self.features2 & !F2_KNOWN != 0 {
                unknown.push(format!("features2 0x{:x}", self.features2 & !F2_KNOWN));
            }
        }
        if self.crc() {
            for (bit, name) in [
                (RO_FINOBT, "finobt"),
                (RO_RMAPBT, "rmapbt"),
                (RO_REFLINK, "reflink"),
                (RO_INOBTCNT, "inobtcount"),
            ] {
                if self.ro_compat & bit != 0 {
                    names.push(name.into());
                }
            }
            for (bit, name) in [
                (IN_FTYPE, "ftype"),
                (IN_SPINODES, "sparse"),
                (IN_META_UUID, "meta_uuid"),
                (IN_BIGTIME, "bigtime"),
                (IN_NEEDSREPAIR, "needsrepair"),
                (IN_NREXT64, "nrext64"),
                (IN_EXCHRANGE, "exchange"),
                (IN_PARENT, "parent"),
                (IN_METADIR, "metadir"),
                (IN_ZONED, "zoned"),
                (IN_ZONE_GAPS, "zone_gaps"),
            ] {
                if self.incompat & bit != 0 {
                    names.push(name.into());
                }
            }
            if self.log_incompat & LOG_IN_XATTRS != 0 {
                names.push("log_xattrs".into());
            }
            if self.compat != 0 {
                unknown.push(format!("compat 0x{:x}", self.compat));
            }
            if self.ro_compat & !RO_KNOWN != 0 {
                unknown.push(format!("ro_compat 0x{:x}", self.ro_compat & !RO_KNOWN));
            }
            if self.incompat & !IN_KNOWN != 0 {
                unknown.push(format!("incompat 0x{:x}", self.incompat & !IN_KNOWN));
            }
            if self.log_incompat & !LOG_IN_XATTRS != 0 {
                unknown.push(format!(
                    "log_incompat 0x{:x}",
                    self.log_incompat & !LOG_IN_XATTRS
                ));
            }
        }
        if self.rblocks > 0 {
            names.push("realtime".into());
        }
        if self.logstart == 0 {
            names.push("external-log".into());
        }
        (names, unknown)
    }

    /// Why the files of this volume cannot be read, if they cannot.
    pub fn read_blocker(&self) -> Option<String> {
        if self.inprogress != 0 {
            return Some("mkfs did not finish on this volume".into());
        }
        if self.crc() && self.incompat & !IN_READABLE != 0 {
            return Some(format!(
                "incompatible XFS features 0x{:x} are not supported",
                self.incompat & !IN_READABLE
            ));
        }
        None
    }

    /// Byte offset on the realtime device of the realtime block at byte
    /// `off` of the block numbering the extents use. With realtime groups
    /// (metadir) a block number is `group << rgblklog | block in group`, and
    /// the groups follow each other on the device without gaps.
    pub fn rt_group_address(&self, off: u64) -> u64 {
        if self.incompat & IN_METADIR == 0 || self.raw.len() < 281 {
            return off;
        }
        let rgextents = u64::from(be32(&self.raw, 276));
        let log = u32::from(self.raw[280]);
        let rextsize = u64::from(be32(&self.raw, 80));
        let bs = u64::from(self.blocksize);
        if rgextents == 0 || rextsize == 0 || bs == 0 || log >= 63 {
            return off;
        }
        group_address(off, bs, rgextents * rextsize, log)
    }

    /// Every reason the superblock rules out writes (all, not the first).
    pub fn write_blockers(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        // Version 1 inodes (no NLINK bit) are read and rewritten as version 2
        // inodes, which is what the kernel does with them (see
        // `Inode::parse`). The checks below are the superblocks the kernel
        // itself refuses (`xfs_sb_good_version`): there the format has no
        // defined behaviour to keep.
        if !self.crc() && self.versionnum & VERSION_DIRV2BIT == 0 {
            out.push(
                "this V4 volume uses version 1 directories, which the Linux kernel and xfs_repair no longer read"
                    .into(),
            );
        }
        if !self.crc() && self.versionnum & VERSION_EXTFLGBIT == 0 {
            out.push(
                "this V4 volume has no unwritten-extent flag, which the Linux kernel and xfs_repair require"
                    .into(),
            );
        }
        if self.versionnum & VERSION_SHAREDBIT != 0 {
            out.push("the shared-superblock flag is set".into());
        }
        if self.incompat & !IN_WRITABLE != 0 {
            out.push(format!(
                "incompatible features 0x{:x} (needsrepair or zoned) are not maintained by this writer",
                self.incompat & !IN_WRITABLE
            ));
        }
        if self.ro_compat & !RO_KNOWN != 0 {
            out.push(format!(
                "unknown read-only-compatible features 0x{:x}",
                self.ro_compat
            ));
        }
        if self.compat != 0 {
            out.push(format!("unknown compatible features 0x{:x}", self.compat));
        }
        // The writer logs buffers, never attribute intents, so a log that is
        // marked as holding them (a kernel that used logged attributes) is
        // no obstacle once it is clean.
        if self.log_incompat & !LOG_IN_XATTRS != 0 {
            out.push("the log has incompatible features in use".into());
        }
        if self.features2 & !F2_KNOWN != 0 || self.features2 & F2_PARENT != 0 {
            out.push("unknown or unsupported features2 bits".into());
        }
        let kinds = [
            ("user", 0x0001u16, 0x0004u16, self.uquotino),
            (
                "project",
                0x0008,
                if self.crc() { 0x0400 } else { 0x0020 },
                if self.crc() { self.pquotino } else { self.gquotino },
            ),
            ("group", 0x0040, if self.crc() { 0x0100 } else { 0x0020 }, self.gquotino),
        ];
        for (name, acct, chkd, ino) in kinds {
            if self.qflags & acct == 0 {
                continue;
            }
            if self.qflags & chkd == 0 || ino == 0 || ino == u64::MAX {
                out.push(format!(
                    "{name} quota accounting was not checked (quotacheck pending); mount it once in Linux first"
                ));
            }
        }
        if self.inprogress != 0 {
            out.push("mkfs did not finish on this volume".into());
        }
        if self.logblocks == 0
            || (u64::from(self.logblocks) << (self.blocklog.max(9) - 9)) < super::log::min_log_bbs(self)
        {
            out.push("the log is too small to hold a record and the unmount record".into());
        }
        let ilen = u32::from(self.inodesize) * 64 / self.blocksize.max(1);
        if self.inoalignmt != 0
            && ilen > 0
            && !self.inoalignmt.is_multiple_of(ilen)
            && !ilen.is_multiple_of(self.inoalignmt)
        {
            out.push("unusual inode chunk alignment".into());
        }
        out
    }

    /// The first reason, as the open reports it.
    pub fn write_blocker(&self) -> Option<String> {
        self.write_blockers().into_iter().next()
    }
}

/// Device byte offset of the realtime block at byte `off` (block size `bs`)
/// when groups of `rgblocks` blocks are numbered with a `log`-bit shift.
fn group_address(off: u64, bs: u64, rgblocks: u64, log: u32) -> u64 {
    let blk = off / bs;
    let (rg, in_rg) = (blk >> log, blk & ((1u64 << log) - 1));
    (rg * rgblocks + in_rg) * bs + off % bs
}

#[cfg(test)]
mod group_tests {
    use super::group_address;

    #[test]
    fn group_numbers_map_to_consecutive_groups() {
        let bs = 4096;
        // 48 MiB groups: 12288 blocks, a 14-bit shift.
        assert_eq!(group_address(0, bs, 12288, 14), 0);
        assert_eq!(group_address(100 * bs, bs, 12288, 14), 100 * bs);
        assert_eq!(group_address((1 << 14) * bs, bs, 12288, 14), 12288 * bs);
        assert_eq!(group_address(((3 << 14) + 7) * bs + 5, bs, 12288, 14), (3 * 12288 + 7) * bs + 5);
        // A power-of-two group is the identity.
        assert_eq!(group_address(((2 << 14) + 9) * bs, bs, 1 << 14, 14), ((2 << 14) + 9) * bs);
    }
}
