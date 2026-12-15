//! Directory reading: shortform, block, leaf, node and B-tree directories.

use super::Vol;
use super::inode::*;
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const DIR2_BLOCK_MAGIC: u32 = 0x5844_3242; // XD2B
pub const DIR2_DATA_MAGIC: u32 = 0x5844_3244; // XD2D
pub const DIR2_FREE_MAGIC: u32 = 0x5844_3246; // XD2F
pub const DIR3_BLOCK_MAGIC: u32 = 0x5844_4233; // XDB3
pub const DIR3_DATA_MAGIC: u32 = 0x5844_4433; // XDD3
pub const DIR3_FREE_MAGIC: u32 = 0x5844_4633; // XDF3
pub const DA_NODE_MAGIC: u16 = 0xFEBE;
pub const DA3_NODE_MAGIC: u16 = 0x3EBE;
pub const DIR2_LEAF1_MAGIC: u16 = 0xD2F1;
pub const DIR2_LEAFN_MAGIC: u16 = 0xD2FF;
pub const DIR3_LEAF1_MAGIC: u16 = 0x3DF1;
pub const DIR3_LEAFN_MAGIC: u16 = 0x3DFF;

/// Byte offsets of the three directory address spaces.
pub const LEAF_OFFSET: u64 = 1 << 35;
pub const FREE_OFFSET: u64 = 2 << 35;

pub const FT_UNKNOWN: u8 = 0;
pub const FT_REG: u8 = 1;
pub const FT_DIR: u8 = 2;
pub const FT_SYMLINK: u8 = 7;

/// File type byte of a mode.
pub fn ftype_of(mode: u16) -> u8 {
    match mode & S_IFMT {
        0x8000 => FT_REG,
        0x4000 => FT_DIR,
        0x2000 => 3,
        0x6000 => 4,
        0x1000 => 5,
        0xC000 => 6,
        0xA000 => FT_SYMLINK,
        _ => FT_UNKNOWN,
    }
}

/// One name of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEnt {
    pub name: Vec<u8>,
    pub ino: u64,
    pub ftype: u8,
}

/// Size of a data entry with a name of `len` bytes.
pub fn data_entsize(len: usize, ftype: bool) -> usize {
    (8 + 1 + len + usize::from(ftype) + 2).next_multiple_of(8)
}

/// Directory geometry of a volume.
#[derive(Debug, Clone, Copy)]
pub struct DirGeo {
    pub blksize: usize,
    /// Filesystem blocks per directory block.
    pub fsbs: u64,
    pub crc: bool,
    pub ftype: bool,
    /// First filesystem block (dablk) of the leaf and free spaces.
    pub leaf_blk: u64,
    pub free_blk: u64,
}

impl DirGeo {
    /// Every directory block of a V5 volume has the same header size (the
    /// four names below say which kind of block the caller means).
    pub fn data_hdr(&self) -> usize {
        if self.crc { 64 } else { 16 }
    }
    pub fn leaf_hdr(&self) -> usize {
        self.data_hdr()
    }
    pub fn node_hdr(&self) -> usize {
        self.data_hdr()
    }
    pub fn free_hdr(&self) -> usize {
        self.data_hdr()
    }
    pub fn block_magic(&self) -> u32 {
        if self.crc {
            DIR3_BLOCK_MAGIC
        } else {
            DIR2_BLOCK_MAGIC
        }
    }
    pub fn data_magic(&self) -> u32 {
        if self.crc {
            DIR3_DATA_MAGIC
        } else {
            DIR2_DATA_MAGIC
        }
    }
    pub fn free_magic(&self) -> u32 {
        if self.crc {
            DIR3_FREE_MAGIC
        } else {
            DIR2_FREE_MAGIC
        }
    }
    pub fn leaf1_magic(&self) -> u16 {
        if self.crc {
            DIR3_LEAF1_MAGIC
        } else {
            DIR2_LEAF1_MAGIC
        }
    }
    pub fn leafn_magic(&self) -> u16 {
        if self.crc {
            DIR3_LEAFN_MAGIC
        } else {
            DIR2_LEAFN_MAGIC
        }
    }
    pub fn node_magic(&self) -> u16 {
        if self.crc {
            DA3_NODE_MAGIC
        } else {
            DA_NODE_MAGIC
        }
    }
    /// Directory block (in dablk units) holding the byte address `addr<<3`.
    pub fn addr_db(&self, addr: u32) -> u64 {
        (u64::from(addr) << 3) / self.blksize as u64 * self.fsbs
    }
    pub fn addr_off(&self, addr: u32) -> usize {
        ((u64::from(addr) << 3) % self.blksize as u64) as usize
    }
    /// Data pointer of byte `off` of the directory block at dablk `db`.
    pub fn make_addr(&self, db: u64, off: usize) -> u32 {
        ((db / self.fsbs * self.blksize as u64 + off as u64) >> 3) as u32
    }
    /// Leaf entries one leaf block holds.
    pub fn leaf_max_ents(&self) -> usize {
        (self.blksize - self.leaf_hdr()) / 8
    }
    /// Hash/before pairs one node block holds.
    pub fn node_max_ents(&self) -> usize {
        (self.blksize - self.node_hdr()) / 8
    }
    /// Best-free values one free block holds.
    pub fn free_max_bests(&self) -> usize {
        (self.blksize - self.free_hdr()) / 2
    }
}

/// A parsed shortform directory.
pub struct SfDir {
    pub parent: u64,
    pub ents: Vec<DirEnt>,
}

pub fn parse_sf(fork: &[u8], ftype: bool, size: u64) -> Result<SfDir> {
    let bad = || FsError::Corrupt("bad shortform directory".into());
    if fork.len() < 6 || size < 6 || size as usize > fork.len() {
        return Err(bad());
    }
    let d = &fork[..size as usize];
    let count = usize::from(d[0]);
    let i8 = d[1] != 0;
    let isz = if i8 { 8 } else { 4 };
    let get_ino = |at: usize| -> Option<u64> {
        if i8 {
            get64(d, at)
        } else {
            get32(d, at).map(u64::from)
        }
    };
    let parent = get_ino(2).ok_or_else(bad)?;
    let mut at = 2 + isz;
    let mut ents = Vec::with_capacity(count);
    for _ in 0..count {
        let nl = usize::from(*d.get(at).ok_or_else(bad)?);
        let name = d.get(at + 3..at + 3 + nl).ok_or_else(bad)?.to_vec();
        let mut p = at + 3 + nl;
        let ft = if ftype {
            p += 1;
            *d.get(p - 1).ok_or_else(bad)?
        } else {
            FT_UNKNOWN
        };
        let ino = get_ino(p).ok_or_else(bad)?;
        if nl == 0 {
            return Err(bad());
        }
        ents.push(DirEnt {
            name,
            ino,
            ftype: ft,
        });
        at = p + isz;
    }
    Ok(SfDir { parent, ents })
}

/// Entries of a data or block directory block (`end`: end of the data area).
pub fn parse_data_block(
    b: &[u8],
    geo: &DirGeo,
    end: usize,
    out: &mut Vec<(usize, DirEnt)>,
) -> Result<()> {
    let bad = || FsError::Corrupt("bad directory data block".into());
    let mut at = geo.data_hdr();
    while at < end {
        if at + 4 > end {
            return Err(bad());
        }
        if be16(b, at) == 0xFFFF {
            let len = usize::from(be16(b, at + 2));
            if len < 8 || len % 8 != 0 || at + len > end {
                return Err(bad());
            }
            at += len;
            continue;
        }
        let ino = be64(b, at);
        let nl = usize::from(*b.get(at + 8).ok_or_else(bad)?);
        let sz = data_entsize(nl, geo.ftype);
        if nl == 0 || at + sz > end {
            return Err(bad());
        }
        let name = b[at + 9..at + 9 + nl].to_vec();
        let ft = if geo.ftype {
            b[at + 9 + nl]
        } else {
            FT_UNKNOWN
        };
        out.push((
            at,
            DirEnt {
                name,
                ino,
                ftype: ft,
            },
        ));
        at += sz;
    }
    Ok(())
}

impl Vol {
    pub fn dir_geo(&self) -> DirGeo {
        let blksize = self.sb.dirblksize();
        DirGeo {
            blksize,
            fsbs: 1u64 << self.sb.dirblklog,
            crc: self.sb.crc(),
            ftype: self.sb.has_ftype(),
            leaf_blk: LEAF_OFFSET >> self.sb.blocklog,
            free_blk: FREE_OFFSET >> self.sb.blocklog,
        }
    }

    /// Reads directory block `db` (dablk) and checks its header.
    pub fn read_dir_block(&self, map: &[Extent], db: u64, owner: u64) -> Result<Vec<u8>> {
        let geo = self.dir_geo();
        let b = self.read_fork_blocks(map, db, geo.fsbs)?;
        self.check_dir_block(&b, owner, db, map)?;
        Ok(b)
    }

    /// Header checks of a directory block (magic, CRC, owner, block number).
    fn check_dir_block(&self, b: &[u8], owner: u64, db: u64, map: &[Extent]) -> Result<()> {
        let geo = self.dir_geo();
        let m32 = be32(b, 0);
        let m16 = be16(b, 8);
        let bad = |w: &str| {
            Err(FsError::Corrupt(format!(
                "directory {owner}, block {db}: {w}"
            )))
        };
        let (crc_at, blkno_at, owner_at) =
            if [DIR3_BLOCK_MAGIC, DIR3_DATA_MAGIC, DIR3_FREE_MAGIC].contains(&m32) {
                (4, 8, 40)
            } else if [DIR3_LEAF1_MAGIC, DIR3_LEAFN_MAGIC, DA3_NODE_MAGIC].contains(&m16) {
                (12, 16, 48)
            } else if [DIR2_BLOCK_MAGIC, DIR2_DATA_MAGIC, DIR2_FREE_MAGIC].contains(&m32)
                || [DIR2_LEAF1_MAGIC, DIR2_LEAFN_MAGIC, DA_NODE_MAGIC].contains(&m16)
            {
                if geo.crc {
                    return bad("V4 block on a V5 volume");
                }
                return Ok(());
            } else {
                return bad("unknown magic");
            };
        if !geo.crc {
            return bad("V5 block on a V4 volume");
        }
        if !crc_ok(b, crc_at) {
            return bad("checksum mismatch");
        }
        if be64(b, owner_at) != owner {
            return bad("wrong owner");
        }
        let first = Vol::fork_runs(map, db, 1)?[0].0;
        if be64(b, blkno_at) != self.sb.fsb_to_byte(first) >> 9 {
            return bad("wrong block number");
        }
        Ok(())
    }

    /// All names of a directory, without "." and "..".
    pub fn dir_entries(&self, dir: &Inode) -> Result<Vec<DirEnt>> {
        let geo = self.dir_geo();
        if dir.format() == FMT_LOCAL {
            return Ok(parse_sf(dir.dfork(), geo.ftype, dir.size())?.ents);
        }
        let map = self.fork_map(dir, false)?;
        let mut out = Vec::new();
        for (_, b) in self.dir_data_blocks(dir, &map)? {
            let end = self.data_end(&b, &geo)?;
            let mut ents = Vec::new();
            parse_data_block(&b, &geo, end, &mut ents)?;
            out.extend(
                ents.into_iter()
                    .map(|(_, e)| e)
                    .filter(|e| e.name != b"." && e.name != b".."),
            );
        }
        Ok(out)
    }

    /// End of the data area of a data or block-form block.
    pub fn data_end(&self, b: &[u8], geo: &DirGeo) -> Result<usize> {
        let m = be32(b, 0);
        if m == geo.block_magic() {
            let count = be32(b, b.len() - 8) as usize;
            let end = b
                .len()
                .checked_sub(8 + count * 8)
                .filter(|&e| e >= geo.data_hdr())
                .ok_or_else(|| FsError::Corrupt("bad block directory tail".into()))?;
            Ok(end)
        } else if m == geo.data_magic() {
            Ok(b.len())
        } else {
            Err(FsError::Corrupt("not a directory data block".into()))
        }
    }

    /// Every data block (dablk, bytes) of a directory in extent form.
    pub fn dir_data_blocks(&self, dir: &Inode, map: &[Extent]) -> Result<Vec<(u64, Vec<u8>)>> {
        let geo = self.dir_geo();
        let mut out = Vec::new();
        let mut budget: u64 = 1 << 22;
        for e in map {
            if e.off >= geo.leaf_blk {
                break;
            }
            let mut db = e.off.next_multiple_of(geo.fsbs);
            while db < e.off + e.len && db < geo.leaf_blk {
                budget = budget
                    .checked_sub(1)
                    .ok_or_else(|| FsError::Corrupt("directory too large".into()))?;
                out.push((db, self.read_dir_block(map, db, dir.ino)?));
                db += geo.fsbs;
            }
        }
        Ok(out)
    }

    /// The parent folder of a directory.
    pub fn dir_parent(&self, dir: &Inode) -> Result<u64> {
        let geo = self.dir_geo();
        if dir.format() == FMT_LOCAL {
            return Ok(parse_sf(dir.dfork(), geo.ftype, dir.size())?.parent);
        }
        let map = self.fork_map(dir, false)?;
        let b = self.read_dir_block(&map, 0, dir.ino)?;
        let end = self.data_end(&b, &geo)?;
        let mut ents = Vec::new();
        parse_data_block(&b, &geo, end, &mut ents)?;
        ents.into_iter()
            .map(|(_, e)| e)
            .find(|e| e.name == b"..")
            .map(|e| e.ino)
            .ok_or_else(|| FsError::Corrupt(format!("directory {} has no '..'", dir.ino)))
    }

    /// Finds `name` in a directory, using the hash index of large ones.
    pub fn dir_lookup(&self, dir: &Inode, name: &[u8]) -> Result<Option<DirEnt>> {
        let geo = self.dir_geo();
        if dir.format() == FMT_LOCAL {
            return Ok(parse_sf(dir.dfork(), geo.ftype, dir.size())?
                .ents
                .into_iter()
                .find(|e| names_eq(self.sb.has_ascii_ci(), &e.name, name)));
        }
        let map = self.fork_map(dir, false)?;
        let hash = if self.sb.has_ascii_ci() {
            da_hash_ci(name)
        } else {
            da_hash(name)
        };
        let found = self.dir_hash_addrs(dir, &map, hash)?;
        let mut cache: Option<(u64, Vec<u8>)> = None;
        for addr in found {
            let db = geo.addr_db(addr);
            let off = geo.addr_off(addr);
            if cache.as_ref().is_none_or(|c| c.0 != db) {
                cache = Some((db, self.read_dir_block(&map, db, dir.ino)?));
            }
            let b = &cache.as_ref().expect("set").1;
            if off + 9 > b.len() {
                return Err(FsError::Corrupt(
                    "directory leaf points outside the block".into(),
                ));
            }
            let nl = usize::from(b[off + 8]);
            if off + 9 + nl > b.len() {
                return Err(FsError::Corrupt(
                    "directory leaf points outside the block".into(),
                ));
            }
            if names_eq(self.sb.has_ascii_ci(), &b[off + 9..off + 9 + nl], name) {
                let ft = if geo.ftype {
                    b.get(off + 9 + nl).copied().unwrap_or(0)
                } else {
                    0
                };
                return Ok(Some(DirEnt {
                    name: b[off + 9..off + 9 + nl].to_vec(),
                    ino: be64(b, off),
                    ftype: ft,
                }));
            }
        }
        Ok(None)
    }

    /// Data pointers of the leaf entries whose hash is `hash`.
    pub fn dir_hash_addrs(&self, dir: &Inode, map: &[Extent], hash: u32) -> Result<Vec<u32>> {
        let geo = self.dir_geo();
        let leaf_mapped = map
            .iter()
            .any(|e| e.off + e.len > geo.leaf_blk && e.off < geo.free_blk);
        let mut out = Vec::new();
        if !leaf_mapped {
            // Block form: the leaf is at the end of the only block.
            let b = self.read_dir_block(map, 0, dir.ino)?;
            if be32(&b, 0) != geo.block_magic() {
                return Err(FsError::Corrupt(format!("directory {}: no leaf", dir.ino)));
            }
            let count = be32(&b, b.len() - 8) as usize;
            let start = self.data_end(&b, &geo)?;
            collect_hash(&b, start, count, hash, &mut out);
            return Ok(out);
        }
        let b = self.read_dir_block(map, geo.leaf_blk, dir.ino)?;
        let magic = be16(&b, 8);
        if magic == geo.leaf1_magic() {
            let count = usize::from(be16(&b, geo.leaf_hdr() - if geo.crc { 8 } else { 4 }));
            if geo.leaf_hdr() + count * 8 > b.len() {
                return Err(FsError::Corrupt("bad directory leaf".into()));
            }
            collect_hash(&b, geo.leaf_hdr(), count, hash, &mut out);
            return Ok(out);
        }
        if magic != geo.node_magic() {
            return Err(FsError::Corrupt(format!(
                "directory {}: bad leaf block",
                dir.ino
            )));
        }
        let mut leaf = self.da_descend(map, geo.leaf_blk, b, dir.ino, hash)?;
        // Equal hashes may continue in the next leaves.
        for _ in 0..1 << 20 {
            let b = self.read_dir_block(map, leaf, dir.ino)?;
            if be16(&b, 8) != geo.leafn_magic() {
                return Err(FsError::Corrupt("bad directory leaf block".into()));
            }
            let count = usize::from(be16(&b, geo.leaf_hdr() - if geo.crc { 8 } else { 4 }));
            if geo.leaf_hdr() + count * 8 > b.len() {
                return Err(FsError::Corrupt("bad directory leaf".into()));
            }
            collect_hash(&b, geo.leaf_hdr(), count, hash, &mut out);
            let last = if count > 0 {
                be32(&b, geo.leaf_hdr() + (count - 1) * 8)
            } else {
                0
            };
            let forw = u64::from(be32(&b, 0));
            if count == 0 || last > hash || forw == 0 {
                break;
            }
            leaf = forw;
        }
        Ok(out)
    }

    /// Walks a da-btree from the node block `b` (at `db`) down to the leaf
    /// that may hold `hash`; returns the leaf's dablk.
    pub fn da_descend(
        &self,
        map: &[Extent],
        db: u64,
        mut b: Vec<u8>,
        owner: u64,
        hash: u32,
    ) -> Result<u64> {
        let geo = self.dir_geo();
        let mut at = db;
        for _ in 0..8 {
            if be16(&b, 8) != geo.node_magic() {
                return Ok(at);
            }
            let h = geo.node_hdr();
            let count = usize::from(be16(&b, h - if geo.crc { 8 } else { 4 }));
            if count == 0 || h + count * 8 > b.len() {
                return Err(FsError::Corrupt("bad da-btree node".into()));
            }
            let mut pick = be32(&b, h + (count - 1) * 8 + 4);
            for i in 0..count {
                if be32(&b, h + i * 8) >= hash {
                    pick = be32(&b, h + i * 8 + 4);
                    break;
                }
            }
            at = u64::from(pick);
            b = self.read_fork_blocks(map, at, geo.fsbs)?;
            self.check_dir_block(&b, owner, at, map)
                .or_else(|_| self.check_attr_block(&b, owner, at, map))?;
        }
        Err(FsError::Corrupt("da-btree too deep".into()))
    }

    /// Header checks of an attribute fork block (leaf or node).
    pub fn check_attr_block(&self, b: &[u8], owner: u64, db: u64, map: &[Extent]) -> Result<()> {
        let m16 = be16(b, 8);
        let bad = |w: &str| {
            Err(FsError::Corrupt(format!(
                "attributes of {owner}, block {db}: {w}"
            )))
        };
        if m16 == super::attr::ATTR3_LEAF_MAGIC || m16 == DA3_NODE_MAGIC {
            if !self.sb.crc() {
                return bad("V5 block on a V4 volume");
            }
            if !crc_ok(b, 12) {
                return bad("checksum mismatch");
            }
            if be64(b, 48) != owner {
                return bad("wrong owner");
            }
            let first = Vol::fork_runs(map, db, 1)?[0].0;
            if be64(b, 16) != self.sb.fsb_to_byte(first) >> 9 {
                return bad("wrong block number");
            }
            Ok(())
        } else if m16 == super::attr::ATTR_LEAF_MAGIC || m16 == DA_NODE_MAGIC {
            if self.sb.crc() {
                return bad("V4 block on a V5 volume");
            }
            Ok(())
        } else {
            bad("unknown magic")
        }
    }
}

/// Appends the addresses of leaf entries [start, start+count*8) with `hash`.
fn collect_hash(b: &[u8], start: usize, count: usize, hash: u32, out: &mut Vec<u32>) {
    if start + count * 8 > b.len() {
        return;
    }
    let ent = |i: usize| (be32(b, start + i * 8), be32(b, start + i * 8 + 4));
    // First entry with a hash not below `hash`.
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if ent(mid).0 < hash {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    let mut i = lo;
    while i < count && ent(i).0 == hash {
        if ent(i).1 != 0 {
            out.push(ent(i).1);
        }
        i += 1;
    }
}
