//! UFS superblock: locating it, validating it, the geometry derived from it
//! and writing it back (with its check-hash and the summary area).
//!
//! The superblock is kept as the raw bytes read from disk, so fields this
//! engine does not interpret survive a rewrite untouched. Offsets are those
//! of `struct fs` in FreeBSD's `sys/ufs/ffs/fs.h` (1376 bytes, the same on
//! every architecture).

use super::rot::Rot;
use crate::fs_core::{FsError, Result};

/// Where the superblock may live, in the order FreeBSD searches.
pub const SEARCH: [u64; 4] = [65536, 8192, 0, 262144];
pub const SBLOCKSIZE: usize = 8192;

pub const UFS1_MAGIC: u32 = 0x0001_1954;
pub const UFS2_MAGIC: u32 = 0x1954_0119;
/// NetBSD's UFS2 with extended attributes enabled ("UFS2ea").
pub const UFS2EA_MAGIC: u32 = 0x1901_2038;

// struct fs field offsets
pub const SBLKNO: usize = 8;
pub const CBLKNO: usize = 12;
pub const IBLKNO: usize = 16;
pub const DBLKNO: usize = 20;
pub const OLD_CGOFFSET: usize = 24;
pub const OLD_CGMASK: usize = 28;
pub const OLD_TIME: usize = 32;
pub const OLD_SIZE: usize = 36;
pub const OLD_DSIZE: usize = 40;
pub const NCG: usize = 44;
pub const BSIZE: usize = 48;
pub const FSIZE: usize = 52;
pub const FRAG: usize = 56;
pub const MINFREE: usize = 60;
pub const SBSIZE: usize = 104;
pub const NINDIR: usize = 116;
pub const INOPB: usize = 120;
pub const ID: usize = 144;
pub const OLD_CSADDR: usize = 152;
pub const CSSIZE: usize = 156;
pub const CGSIZE: usize = 160;
pub const IPG: usize = 184;
pub const FPG: usize = 188;
pub const OLD_CSTOTAL: usize = 192;
pub const FMOD: usize = 208;
pub const CLEAN: usize = 209;
pub const OLD_FLAGS: usize = 211;
pub const VOLNAME: usize = 680;
pub const UNREFS: usize = 864;
// NetBSD journal fields (overlay FreeBSD's fs_unrefs and what follows)
pub const JOURNAL_VERSION: usize = 864;
pub const JOURNAL_LOCATION: usize = 865;
pub const JOURNAL_FLAGS: usize = 868;
pub const JOURNALLOCS: usize = 872;
/// NetBSD's `FS_DOWAPBL` (FreeBSD's `FS_NFS4ACLS`), `FS_DOQUOTA2`.
pub const FS_DOWAPBL: u32 = 0x100;
pub const FS_DOQUOTA2: u32 = 0x200;
pub const SBLOCKLOC: usize = 1000;
pub const CSTOTAL: usize = 1008;
pub const TIME: usize = 1072;
pub const SIZE: usize = 1080;
pub const DSIZE: usize = 1088;
pub const CSADDR: usize = 1096;
pub const PENDINGBLOCKS: usize = 1104;
pub const PENDINGINODES: usize = 1112;
pub const SNAPINUM: usize = 1116;
pub const MTIME: usize = 1208;
pub const SUJFREE: usize = 1216;
pub const CKHASH: usize = 1304;
pub const METACKHASH: usize = 1308;
pub const FLAGS: usize = 1312;
pub const CONTIGSUMSIZE: usize = 1316;
pub const MAXSYMLINKLEN: usize = 1320;
pub const OLD_INODEFMT: usize = 1324;
pub const MAXFILESIZE: usize = 1328;
pub const MAGIC: usize = 1372;

// fs_flags
pub const FS_UNCLEAN: u32 = 0x01;
pub const FS_DOSOFTDEP: u32 = 0x02;
pub const FS_NEEDSFSCK: u32 = 0x04;
pub const FS_SUJ: u32 = 0x08;
pub const FS_ACLS: u32 = 0x10;
pub const FS_MULTILABEL: u32 = 0x20;
pub const FS_GJOURNAL: u32 = 0x40;
pub const FS_FLAGS_UPDATED: u32 = 0x80;
pub const FS_NFS4ACLS: u32 = 0x100;
pub const FS_METACKHASH: u32 = 0x200;
pub const FS_TRIM: u32 = 0x400;

// fs_metackhash
pub const CK_SUPERBLOCK: u32 = 0x01;
pub const CK_CYLGRP: u32 = 0x02;
pub const CK_INODE: u32 = 0x04;
pub const CK_SUPPORTED: u32 = 0x07;

pub const FS_44INODEFMT: i32 = 2;
/// Every flag this engine knows.
pub const FS_KNOWN: u32 = 0x7FF;

/// Byte order of the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endian {
    pub big: bool,
}

impl Endian {
    /// Writes the check-hash of the block `raw` at `off`: the field is
    /// zeroed, the CRC-32C of the whole block goes in.
    pub fn seal_crc(self, raw: &mut [u8], off: usize) {
        self.p32(raw, off, 0);
        let h = crc32c(raw);
        self.p32(raw, off, h);
    }

    /// Whether the check-hash at `off` is the one `seal_crc` would write.
    pub fn crc_ok(self, raw: &[u8], off: usize) -> bool {
        let mut copy = raw.to_vec();
        self.p32(&mut copy, off, 0);
        crc32c(&copy) == self.g32(raw, off)
    }

    pub fn g16(self, b: &[u8], o: usize) -> u16 {
        let v = [b[o], b[o + 1]];
        if self.big {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        }
    }
    pub fn g32(self, b: &[u8], o: usize) -> u32 {
        let v = [b[o], b[o + 1], b[o + 2], b[o + 3]];
        if self.big {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        }
    }
    pub fn g64(self, b: &[u8], o: usize) -> u64 {
        let mut v = [0u8; 8];
        v.copy_from_slice(&b[o..o + 8]);
        if self.big {
            u64::from_be_bytes(v)
        } else {
            u64::from_le_bytes(v)
        }
    }
    pub fn p16(self, b: &mut [u8], o: usize, v: u16) {
        let x = if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        b[o..o + 2].copy_from_slice(&x);
    }
    pub fn p32(self, b: &mut [u8], o: usize, v: u32) {
        let x = if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        b[o..o + 4].copy_from_slice(&x);
    }
    pub fn p64(self, b: &mut [u8], o: usize, v: u64) {
        let x = if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        b[o..o + 8].copy_from_slice(&x);
    }
    pub fn gi32(self, b: &[u8], o: usize) -> i32 {
        self.g32(b, o) as i32
    }
}

/// CRC-32C as FreeBSD's `calculate_crc32c(~0, ...)` returns it: seeded with
/// all ones and no final inversion (verified against FreeBSD-made volumes).
pub fn crc32c(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    let mut c = !0u32;
    for &b in data {
        c = t[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

/// The superblock and everything derived from it.
#[derive(Clone)]
pub struct Super {
    /// `fs_sbsize` bytes as on disk.
    pub raw: Vec<u8>,
    /// Byte offset of this superblock from the start of the volume.
    pub loc: u64,
    pub e: Endian,
    pub ufs2: bool,
    /// NetBSD UFS2 with extended attributes.
    pub ufs2ea: bool,
    pub sblkno: u64,
    pub cblkno: u64,
    pub iblkno: u64,
    pub dblkno: u64,
    pub old_cgoffset: u64,
    pub old_cgmask: u32,
    pub ncg: u32,
    pub bsize: u64,
    pub fsize: u64,
    pub frag: u64,
    pub nindir: u64,
    pub inopb: u64,
    pub ipg: u64,
    pub fpg: u64,
    pub cgsize: u64,
    pub csaddr: u64,
    /// Volume size in fragments.
    pub size: u64,
    pub dsize: u64,
    pub maxsymlinklen: u64,
    pub contigsumsize: u32,
    pub old_inodefmt: i32,
    /// Size of an on-disk inode (128 for UFS1, 256 for UFS2).
    pub isize: u64,
    /// The flags, from `fs_flags` or (old superblocks) `fs_old_flags`.
    pub flags: u32,
    /// Whether the UFS1 "old" fields hold the sizes (pre-FreeBSD 5 layout:
    /// `FS_FLAGS_UPDATED` clear in `fs_old_flags`).
    pub old_fields: bool,
    /// The rotational geometry of an old UFS1 volume whose cylinder groups
    /// keep `cg_btot` / `cg_b`; `Err` says why it cannot be kept.
    pub rot: Option<std::result::Result<Rot, String>>,
    /// A NetBSD WAPBL journal is declared (`fs_journal_*`, `FS_DOWAPBL`):
    /// bit 0x100 of `fs_flags` is then not NFSv4 ACLs.
    pub wapbl: bool,
}

/// NetBSD records a WAPBL journal in `fs_journal_version`,
/// `fs_journal_location` and `fs_journallocs[]` (the bytes FreeBSD uses for
/// `fs_unrefs` and a provider size). The declaration is taken as such only
/// when all of it fits: version 1, a known place, a power-of-two sector
/// size and a start address.
fn journal_declared(buf: &[u8], e: Endian) -> bool {
    let blksz = e.g64(buf, JOURNALLOCS + 16);
    buf[JOURNAL_VERSION] == 1
        && matches!(buf[JOURNAL_LOCATION], 1 | 2)
        && buf[JOURNAL_LOCATION + 1..JOURNAL_FLAGS] == [0, 0]
        && e.g32(buf, JOURNAL_FLAGS) <= 3
        && e.g64(buf, JOURNALLOCS) != 0
        && e.g64(buf, JOURNALLOCS + 8) != 0
        && (512..=65536).contains(&blksz)
        && blksz.is_power_of_two()
}

impl Super {
    /// Parses and checks the superblock found at `loc` (raw holds at least
    /// SBLOCKSIZE bytes read there). `None` when there is no UFS magic.
    pub fn parse(buf: &[u8], loc: u64) -> Option<Result<Super>> {
        if buf.len() < 1376 {
            return None;
        }
        let le = Endian { big: false };
        let be = Endian { big: true };
        let (e, magic) = [le, be]
            .into_iter()
            .map(|e| (e, e.g32(buf, MAGIC)))
            .find(|(_, m)| [UFS1_MAGIC, UFS2_MAGIC, UFS2EA_MAGIC].contains(m))?;
        Some(Self::parse_as(buf, loc, e, magic))
    }

    fn parse_as(buf: &[u8], loc: u64, e: Endian, magic: u32) -> Result<Super> {
        let bad = |m: &str| Err(FsError::BadImage(format!("UFS superblock at {loc}: {m}")));
        let ufs2 = magic != UFS1_MAGIC;
        let g = |o| e.g32(buf, o) as u64;
        let bsize = g(BSIZE);
        let fsize = g(FSIZE);
        let frag = g(FRAG);
        if !(4096..=65536).contains(&bsize) || !bsize.is_power_of_two() {
            return bad("bad block size");
        }
        if !(512..=bsize).contains(&fsize) || !fsize.is_power_of_two() {
            return bad("bad fragment size");
        }
        if frag == 0 || frag > 8 || bsize / fsize != frag {
            return bad("bad fragments per block");
        }
        let sbsize = g(SBSIZE) as usize;
        if !(1376..=SBLOCKSIZE).contains(&sbsize) {
            return bad("bad superblock size");
        }
        // For UFS1 with 64 KiB blocks the first backup sits where a UFS2
        // superblock would be: FreeBSD skips it there and finds the real one.
        if !ufs2 && bsize == 65536 && loc == 65536 {
            return bad("UFS1 backup superblock at the UFS2 location");
        }
        let flags_old = u32::from(buf[OLD_FLAGS]);
        let flags = if flags_old & FS_FLAGS_UPDATED != 0 {
            e.g32(buf, FLAGS)
        } else {
            flags_old
        };
        let old_fields = !ufs2 && flags_old & FS_FLAGS_UPDATED == 0;
        let (size, dsize, csaddr) = if ufs2 || !old_fields {
            (e.g64(buf, SIZE), e.g64(buf, DSIZE), e.g64(buf, CSADDR))
        } else {
            (g(OLD_SIZE), g(OLD_DSIZE), g(OLD_CSADDR))
        };
        let ncg = e.g32(buf, NCG);
        let ipg = g(IPG);
        let fpg = g(FPG);
        let isize: u64 = if ufs2 { 256 } else { 128 };
        let inopb = g(INOPB);
        let nindir = g(NINDIR);
        let cgsize = g(CGSIZE);
        let cssize = g(CSSIZE);
        let old_inodefmt = e.gi32(buf, OLD_INODEFMT);
        let s = Super {
            raw: buf[..sbsize].to_vec(),
            loc,
            e,
            ufs2,
            ufs2ea: magic == UFS2EA_MAGIC,
            sblkno: g(SBLKNO),
            cblkno: g(CBLKNO),
            iblkno: g(IBLKNO),
            dblkno: g(DBLKNO),
            old_cgoffset: if ufs2 { 0 } else { g(OLD_CGOFFSET) },
            old_cgmask: e.g32(buf, OLD_CGMASK),
            ncg,
            bsize,
            fsize,
            frag,
            nindir,
            inopb,
            ipg,
            fpg,
            cgsize,
            csaddr,
            size,
            dsize,
            maxsymlinklen: if old_inodefmt < FS_44INODEFMT && !ufs2 {
                0
            } else {
                u64::from(e.g32(buf, MAXSYMLINKLEN))
            },
            contigsumsize: e.g32(buf, CONTIGSUMSIZE),
            old_inodefmt,
            isize,
            flags,
            old_fields,
            rot: if old_fields {
                Some(Rot::parse(buf, e))
            } else {
                None
            },
            wapbl: !old_fields && journal_declared(buf, e),
        };
        if ncg == 0 || ipg == 0 || fpg == 0 || fpg % frag != 0 {
            return bad("bad cylinder group geometry");
        }
        if nindir != bsize / if ufs2 { 8 } else { 4 } || inopb != bsize / isize {
            return bad("bad pointer or inode counts");
        }
        if ipg % inopb != 0 || ipg > 0x1000_0000 || u64::from(ncg) * ipg > u64::from(u32::MAX) {
            return bad("bad inodes per group");
        }
        if cgsize == 0 || cgsize > bsize || cgsize < 168 {
            return bad("bad cylinder group size");
        }
        if size == 0 || size > u64::from(ncg) * fpg || size <= (u64::from(ncg) - 1) * fpg {
            return bad("size does not match the cylinder groups");
        }
        if s.dblkno <= s.iblkno || s.iblkno <= s.cblkno || s.cblkno <= s.sblkno {
            return bad("bad cylinder group layout");
        }
        if s.iblkno + ipg / inopb * frag > fpg {
            return bad("inode area larger than a group");
        }
        if cssize < u64::from(ncg) * 16 || csaddr >= size || csaddr + cssize.div_ceil(fsize) > size
        {
            return bad("bad summary area");
        }
        if s.maxsymlinklen > (if ufs2 { 120 } else { 60 }) {
            return bad("bad inline symlink length");
        }
        Ok(s)
    }

    pub fn g32(&self, o: usize) -> u32 {
        self.e.g32(&self.raw, o)
    }
    pub fn g64(&self, o: usize) -> u64 {
        self.e.g64(&self.raw, o)
    }
    pub fn p32(&mut self, o: usize, v: u32) {
        let e = self.e;
        e.p32(&mut self.raw, o, v)
    }
    pub fn p64(&mut self, o: usize, v: u64) {
        let e = self.e;
        e.p64(&mut self.raw, o, v)
    }

    /// The check-hashes FreeBSD keeps on this volume (none when the
    /// volume was last used by a kernel without them).
    pub fn metackhash(&self) -> u32 {
        // (on a NetBSD volume bit 0x200 is quota2, there are no check-hashes)
        if self.flags & FS_METACKHASH == 0 || self.wapbl {
            0
        } else {
            self.g32(METACKHASH)
        }
    }

    pub fn clean(&self) -> bool {
        self.raw[CLEAN] != 0
    }

    /// First fragment of cylinder group `c`.
    pub fn cgbase(&self, c: u64) -> u64 {
        self.fpg * c
    }
    /// Start of the metadata of group `c` (staggered in old UFS1).
    pub fn cgstart(&self, c: u64) -> u64 {
        if self.ufs2 {
            self.cgbase(c)
        } else {
            self.cgbase(c) + self.old_cgoffset * (c & !u64::from(self.old_cgmask))
        }
    }
    /// Fragment address of the cylinder group block.
    pub fn cgtod(&self, c: u64) -> u64 {
        self.cgstart(c) + self.cblkno
    }
    pub fn cgimin(&self, c: u64) -> u64 {
        self.cgstart(c) + self.iblkno
    }
    /// Byte offset (from the volume start) of inode `ino`.
    pub fn inode_offset(&self, ino: u64) -> u64 {
        let c = ino / self.ipg;
        let i = ino % self.ipg;
        let blk = self.cgimin(c) + (i / self.inopb) * self.frag;
        blk * self.fsize + (i % self.inopb) * self.isize
    }
    pub fn max_inode(&self) -> u64 {
        u64::from(self.ncg) * self.ipg
    }
    /// Size of logical block `lbn` of a file of `size` bytes.
    pub fn blksize(&self, size: u64, lbn: u64) -> u64 {
        if lbn >= 12 || size >= (lbn + 1) * self.bsize {
            self.bsize
        } else {
            self.fragroundup(size % self.bsize)
        }
    }
    pub fn fragroundup(&self, n: u64) -> u64 {
        n.div_ceil(self.fsize) * self.fsize
    }
    pub fn numfrags(&self, bytes: u64) -> u64 {
        bytes.div_ceil(self.fsize)
    }

    /// Sets the check-hash (when kept) and returns the bytes to write.
    pub fn serialize(&mut self) -> Vec<u8> {
        if self.metackhash() & CK_SUPERBLOCK != 0 {
            let e = self.e;
            e.seal_crc(&mut self.raw, CKHASH);
        }
        self.raw.clone()
    }

    /// Whether the stored check-hash matches (true when none is kept).
    pub fn hash_ok(&self) -> bool {
        if self.metackhash() & CK_SUPERBLOCK == 0 {
            return true;
        }
        self.e.crc_ok(&self.raw, CKHASH)
    }

    /// Volume label (`fs_volname`).
    pub fn label(&self) -> String {
        let v = &self.raw[VOLNAME..VOLNAME + 32];
        let end = v.iter().position(|&b| b == 0).unwrap_or(32);
        String::from_utf8_lossy(&v[..end]).into_owned()
    }

    /// 4.2BSD inode format (`newfs -O 0`): only the old superblock fields
    /// are maintained.
    pub fn bsd42(&self) -> bool {
        !self.ufs2 && self.old_inodefmt < FS_44INODEFMT
    }

    /// Whether the 64-bit fields of `struct fs` (totals, time, sizes) are
    /// the ones in use; an old UFS1 superblock keeps the 32-bit ones and
    /// the bytes of the 64-bit ones belong to old tables (never written).
    pub fn new_fields(&self) -> bool {
        self.ufs2 || !(self.old_fields || self.bsd42())
    }

    /// NFSv4 ACLs are enabled (FreeBSD's meaning of bit 0x100).
    pub fn nfs4acls(&self) -> bool {
        self.flags & FS_NFS4ACLS != 0 && !self.wapbl
    }

    /// The journal is switched on (NetBSD `FS_DOWAPBL`): a crashed or
    /// still mounted volume, whose log must be replayed before use.
    pub fn dowapbl(&self) -> bool {
        self.wapbl && self.flags & FS_DOWAPBL != 0
    }


    /// The summary totals (ndir, nbfree, nifree, nffree).
    pub fn cstotal(&self) -> [i64; 4] {
        if self.new_fields() {
            let mut t = [0i64; 4];
            for (i, v) in t.iter_mut().enumerate() {
                *v = self.g64(CSTOTAL + 8 * i) as i64;
            }
            t
        } else {
            let mut t = [0i64; 4];
            for (i, v) in t.iter_mut().enumerate() {
                *v = i64::from(self.g32(OLD_CSTOTAL + 4 * i) as i32);
            }
            t
        }
    }

    /// Stores the summary totals (both copies for UFS1, as FreeBSD does).
    pub fn set_cstotal(&mut self, t: [i64; 4]) {
        // 4.2BSD volumes have only the 32-bit totals; the 64-bit slots are
        // unused there and stay as newfs left them (NetBSD fsck_ffs compares
        // them with the alternate superblocks).
        if self.new_fields() {
            for (i, v) in t.iter().enumerate() {
                self.p64(CSTOTAL + 8 * i, *v as u64);
            }
        }
        if !self.ufs2 {
            for (i, v) in t.iter().enumerate() {
                self.p32(OLD_CSTOTAL + 4 * i, *v as i32 as u32);
            }
        }
    }

    /// Records the time of a write (both copies for UFS1).
    pub fn set_time(&mut self, now: u64) {
        if self.new_fields() {
            self.p64(TIME, now);
        }
        if !self.ufs2 {
            self.p32(OLD_TIME, now as u32);
        }
    }

    /// Names of the features the volume declares.
    pub fn feature_names(&self) -> Vec<String> {
        let mut v = vec![if self.ufs2 { "ufs2" } else { "ufs1" }.to_string()];
        if self.ufs2ea {
            v.push("netbsd-ufs2ea".into());
        }
        if self.e.big {
            v.push("big-endian".into());
        }
        let names = [
            (FS_DOSOFTDEP, "soft-updates"),
            (FS_SUJ, "su-journal"),
            (FS_ACLS, "posix-acls"),
            (FS_MULTILABEL, "multilabel"),
            (FS_GJOURNAL, "gjournal"),
            (if self.wapbl { 0 } else { FS_METACKHASH }, "metadata-check-hashes"),
            (FS_TRIM, "trim"),
            (FS_UNCLEAN, "mounted-unclean"),
            (FS_NEEDSFSCK, "needs-fsck"),
        ];
        for (bit, name) in names {
            if self.flags & bit != 0 {
                v.push(name.into());
            }
        }
        let ck = self.metackhash();
        for (bit, name) in [
            (CK_SUPERBLOCK, "ckhash-superblock"),
            (CK_CYLGRP, "ckhash-cylinder-groups"),
            (CK_INODE, "ckhash-inodes"),
        ] {
            if ck & bit != 0 {
                v.push(name.into());
            }
        }
        if self.contigsumsize > 0 {
            v.push("cluster-maps".into());
        }
        if self.nfs4acls() {
            v.push("nfsv4-acls".into());
        }
        if self.wapbl {
            v.push("netbsd-wapbl".into());
        }
        if self.wapbl && self.flags & FS_DOQUOTA2 != 0 {
            v.push("netbsd-quota2".into());
        }
        if !self.snapshots().is_empty() {
            v.push("snapshots".into());
        }
        if self.old_fields {
            v.push("old-superblock".into());
        }
        if self.old_inodefmt < FS_44INODEFMT && !self.ufs2 {
            v.push("4.2bsd-inode-format".into());
        }
        v
    }

    /// Flags this engine does not know.
    pub fn unknown_flags(&self) -> Vec<String> {
        let known = FS_KNOWN;
        let rest = self.flags & !known;
        let mut v = Vec::new();
        for b in 0..32 {
            if rest & (1 << b) != 0 {
                v.push(format!("fs_flags bit {:#x}", 1u32 << b));
            }
        }
        let ck = self.metackhash() & !CK_SUPPORTED;
        for b in 0..32 {
            if ck & (1 << b) != 0 {
                v.push(format!("check-hash bit {:#x}", 1u32 << b));
            }
        }
        v
    }

    /// Snapshot inode numbers in use.
    pub fn snapshots(&self) -> Vec<u32> {
        // an old UFS1 superblock keeps `fs_opostbl` where the list sits
        if self.old_fields {
            return Vec::new();
        }
        (0..20)
            .map(|i| self.g32(SNAPINUM + 4 * i))
            .take_while(|&n| n != 0)
            .collect()
    }
}
