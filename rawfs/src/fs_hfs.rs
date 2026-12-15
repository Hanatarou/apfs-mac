//! fs_hfs — classic HFS ("Mac OS Standard") engine, reader and writer.
//!
//! Read: the master directory block, the volume bitmap, the catalog and the
//! extents overflow B-trees (512-byte nodes), data and resource forks,
//! MacRoman names (shown as Unicode; a ':' in a name is shown as '/' as the
//! Linux driver does), the Finder info and the locked flag. HFS has no
//! owners, modes or links: files show 0644 (0444 when locked), folders 0755.
//! A volume wrapping an HFS+ volume is the business of `fs_hfsplus`.
//!
//! Write: the catalog and the extents trees are held in memory. Every
//! operation builds the new data, then new copies of both trees in free
//! blocks, and the master directory block (one sector) is the commit:
//! after a cut the volume holds the old or the new state. Blocks of the
//! old copies are freed after the commit; a cut in between only leaves
//! them marked used, and the next writable open gives them back.

#[path = "fs_hfs_write.rs"]
mod write;

use std::cmp::Ordering;

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, WriteBlock};

pub(crate) const SEC: u64 = 512;
/// Seconds between 1904-01-01 (the HFS epoch) and 1970-01-01.
pub(crate) const MAC_EPOCH: u64 = 2_082_844_800;

pub(crate) const ROOT_PARENT: u32 = 1;
pub(crate) const ROOT_DIR: u32 = 2;
pub(crate) const EXT_ID: u32 = 3;
pub(crate) const CAT_ID: u32 = 4;

/// Opens the classic HFS volume at `base`.
pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(Hfs::open(src, base, writable)?))
}

// ---- MacRoman ---------------------------------------------------------

const MAC_HIGH: [char; 128] = [
    'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è', //
    'ê', 'ë', 'í', 'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û', 'ü', //
    '†', '°', '¢', '£', '§', '•', '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø', //
    '∞', '±', '≤', '≥', '¥', 'µ', '∂', '∑', '∏', 'π', '∫', 'ª', 'º', 'Ω', 'æ', 'ø', //
    '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«', '»', '…', '\u{a0}', 'À', 'Ã', 'Õ', 'Œ', 'œ', //
    '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ', 'Ÿ', '⁄', '€', '‹', '›', 'ﬁ', 'ﬂ', //
    '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í', 'Î', 'Ï', 'Ì', 'Ó', 'Ô', //
    '\u{f8ff}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯', '˘', '˙', '˚', '¸', '˝', '˛', 'ˇ',
];

/// MacRoman bytes to text; a ':' is shown as '/'.
pub fn mac_to_string(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            b':' => '/',
            0..=0x7f => c as char,
            _ => MAC_HIGH[(c - 0x80) as usize],
        })
        .collect()
}

/// Text to MacRoman bytes; a '/' becomes ':'.
pub fn string_to_mac(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for ch in s.chars() {
        let b = if ch == '/' {
            b':'
        } else if (ch as u32) < 0x80 {
            ch as u8
        } else if let Some(i) = MAC_HIGH.iter().position(|&c| c == ch) {
            0x80 + i as u8
        } else {
            return Err(FsError::WriteRefused(format!(
                "hfs: the name '{s}' has a character MacRoman cannot hold ('{ch}')"
            )));
        };
        out.push(b);
    }
    if out.is_empty() || out.len() > 31 {
        return Err(FsError::WriteRefused(format!(
            "hfs: names take 1 to 31 MacRoman characters ('{s}')"
        )));
    }
    Ok(out)
}

/// The sort weight of a name byte. Bytes with the same weight are the same
/// letter for the comparison (a/A, and the accented ones with their capital);
/// the order is that of Apple's `RelString` as the Linux driver implements it
/// (read back from the kernel with tools/hfs_order_table.sh).
const WEIGHT: [u8; 256] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20, 0x21, 0x22, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
    0x46, 0x47, 0x51, 0x52, 0x54, 0x55, 0x5A, 0x5B, 0x5C, 0x5D, 0x62, 0x63, 0x64, 0x65, 0x66, 0x68,
    0x71, 0x72, 0x73, 0x74, 0x76, 0x77, 0x7C, 0x7D, 0x7E, 0x7F, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86,
    0x4D, 0x47, 0x51, 0x52, 0x54, 0x55, 0x5A, 0x5B, 0x5C, 0x5D, 0x62, 0x63, 0x64, 0x65, 0x66, 0x68,
    0x71, 0x72, 0x73, 0x74, 0x76, 0x77, 0x7C, 0x7D, 0x7E, 0x7F, 0x81, 0x87, 0x88, 0x89, 0x8A, 0x8B,
    0x49, 0x4B, 0x53, 0x56, 0x67, 0x69, 0x78, 0x4E, 0x48, 0x4F, 0x49, 0x4A, 0x4B, 0x53, 0x56, 0x57,
    0x58, 0x59, 0x5E, 0x5F, 0x60, 0x61, 0x67, 0x6D, 0x6E, 0x6F, 0x69, 0x6A, 0x79, 0x7A, 0x7B, 0x78,
    0x8C, 0x8D, 0x8E, 0x8F, 0x90, 0x91, 0x92, 0x75, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x4C, 0x6B,
    0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0x50, 0x70, 0xA4, 0x4C, 0x6B,
    0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0x25, 0x26, 0xAC, 0x20, 0x48, 0x4A, 0x6A, 0x6C, 0x6C,
    0xAD, 0xAE, 0x23, 0x24, 0x2C, 0x2D, 0xAF, 0xB0, 0x80, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
    0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
    0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7,
];

fn upper(c: u8) -> u8 {
    WEIGHT[c as usize]
}

pub(crate) fn name_cmp(a: &[u8], b: &[u8]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        match upper(*x).cmp(&upper(*y)) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    a.len().cmp(&b.len())
}

// ---- keys and records -------------------------------------------------

/// A catalog key: the parent folder and the MacRoman name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CKey {
    pub parent: u32,
    pub name: Vec<u8>,
}

impl Ord for CKey {
    fn cmp(&self, o: &Self) -> Ordering {
        self.parent.cmp(&o.parent).then_with(|| name_cmp(&self.name, &o.name))
    }
}
impl PartialOrd for CKey {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl CKey {
    pub fn new(parent: u32, name: &[u8]) -> CKey {
        CKey { parent, name: name.to_vec() }
    }
    /// The key as stored: length byte, reserved byte, parent, name.
    pub fn bytes(&self) -> Vec<u8> {
        let mut v = vec![(6 + self.name.len()) as u8, 0];
        v.extend(self.parent.to_be_bytes());
        v.push(self.name.len() as u8);
        v.extend(&self.name);
        v
    }
    pub fn parse(b: &[u8]) -> Option<CKey> {
        if b.len() < 7 {
            return None;
        }
        let n = b[6] as usize;
        if 7 + n > b.len() {
            return None;
        }
        Some(CKey { parent: be32(b, 2), name: b[7..7 + n].to_vec() })
    }
}

/// An extents overflow key: file, fork (0 data, 0xFF resource), first block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct XKey {
    pub file: u32,
    pub fork: u8,
    pub start: u16,
}

impl XKey {
    pub fn bytes(&self) -> Vec<u8> {
        let mut v = vec![7u8, self.fork];
        v.extend(self.file.to_be_bytes());
        v.extend(self.start.to_be_bytes());
        v
    }
    pub fn parse(b: &[u8]) -> Option<XKey> {
        if b.len() < 8 {
            return None;
        }
        Some(XKey { file: be32(b, 2), fork: b[1], start: be16(b, 6) })
    }
}

pub(crate) fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
pub(crate) fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub(crate) fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_be_bytes());
}
pub(crate) fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}

/// Record sizes and the field offsets of the catalog records.
pub(crate) const DIR_LEN: usize = 70;
pub(crate) const FILE_LEN: usize = 102;
pub(crate) const THREAD_LEN: usize = 46;

pub(crate) type Ext3 = [(u16, u16); 3];

pub(crate) fn ext3_parse(b: &[u8]) -> Ext3 {
    let mut e = [(0u16, 0u16); 3];
    for (i, x) in e.iter_mut().enumerate() {
        *x = (be16(b, 4 * i), be16(b, 4 * i + 2));
    }
    e
}

pub(crate) fn ext3_put(b: &mut [u8], e: &Ext3) {
    for (i, x) in e.iter().enumerate() {
        put16(b, 4 * i, x.0);
        put16(b, 4 * i + 2, x.1);
    }
}

/// One fork of a file: logical length, allocated blocks, first three
/// extents (the rest are in the overflow tree).
#[derive(Clone, Debug, Default)]
pub(crate) struct Fork {
    pub len: u32,
    pub blocks: u32,
    pub ext: [(u16, u16); 3],
}

/// The fork of a file record; `bs` is the allocation block size.
pub(crate) fn file_fork(rec: &[u8], rsrc: bool, bs: u32) -> Fork {
    if rsrc {
        Fork { len: be32(rec, 36), blocks: be32(rec, 40) / bs, ext: ext3_parse(&rec[86..98]) }
    } else {
        Fork { len: be32(rec, 26), blocks: be32(rec, 30) / bs, ext: ext3_parse(&rec[74..86]) }
    }
}

// ---- the volume -------------------------------------------------------

/// The master directory block, kept as it was read and patched on write.
#[derive(Clone)]
pub(crate) struct Mdb {
    pub raw: Vec<u8>,
}

impl Mdb {
    pub fn alloc_blocks(&self) -> u32 {
        be16(&self.raw, 18) as u32
    }
    pub fn block_size(&self) -> u32 {
        be32(&self.raw, 20)
    }
    pub fn first_block_sector(&self) -> u64 {
        be16(&self.raw, 28) as u64
    }
    pub fn bitmap_sector(&self) -> u64 {
        be16(&self.raw, 14) as u64
    }
    pub fn next_id(&self) -> u32 {
        be32(&self.raw, 30)
    }
    pub fn free_blocks(&self) -> u32 {
        be16(&self.raw, 34) as u32
    }
    pub fn name(&self) -> Vec<u8> {
        let n = (self.raw[36] as usize).min(27);
        self.raw[37..37 + n].to_vec()
    }
}

pub struct Hfs {
    pub(crate) src: Box<dyn DiskSource>,
    pub(crate) base: u64,
    pub(crate) writable: bool,
    pub(crate) refusal: Option<String>,
    pub(crate) mdb: Mdb,
    /// The volume bitmap, one bit per allocation block, high bit first.
    pub(crate) bitmap: Vec<u8>,
    /// The catalog: (key, record) sorted by key.
    pub(crate) cat: Vec<(CKey, Vec<u8>)>,
    /// The extents overflow records: key and three extents.
    pub(crate) ext: Vec<(XKey, Ext3)>,
}

fn read_exact(src: &dyn DiskSource, off: u64, buf: &mut [u8]) -> Result<()> {
    crate::disk::read_exact_at(src, off, buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => FsError::BadImage("hfs: the volume ends early".into()),
        _ => e.into(),
    })
}

impl Hfs {
    pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Hfs> {
        let mut raw = vec![0u8; 512];
        read_exact(&*src, base + 1024, &mut raw)?;
        if &raw[0..2] != b"BD" {
            return Err(FsError::BadImage("hfs: no master directory block".into()));
        }
        if be16(&raw, 124) == 0x482B {
            return Err(FsError::Unsupported("hfs: this is an HFS wrapper of an HFS+ volume".into()));
        }
        let mdb = Mdb { raw };
        if mdb.block_size() == 0 || mdb.block_size() % 512 != 0 || mdb.alloc_blocks() == 0 {
            return Err(FsError::BadImage("hfs: bad allocation block size".into()));
        }
        let nbits = mdb.alloc_blocks() as usize;
        let mut bitmap = vec![0u8; nbits.div_ceil(8)];
        read_exact(&*src, base + mdb.bitmap_sector() * SEC, &mut bitmap)?;
        let mut h = Hfs { src, base, writable, refusal: None, mdb, bitmap, cat: Vec::new(), ext: Vec::new() };
        h.load_trees()?;
        h.check_volume();
        if h.writable && h.refusal.is_none() {
            h.give_back_leaks()?;
        }
        Ok(h)
    }

    /// Reads the volume again from the medium (after a failed operation).
    pub(crate) fn reload(&mut self) -> Result<()> {
        let mut raw = vec![0u8; 512];
        read_exact(&*self.src, self.base + 1024, &mut raw)?;
        self.mdb = Mdb { raw };
        let mut bitmap = vec![0u8; (self.mdb.alloc_blocks() as usize).div_ceil(8)];
        read_exact(&*self.src, self.base + self.mdb.bitmap_sector() * SEC, &mut bitmap)?;
        self.bitmap = bitmap;
        self.load_trees()
    }

    /// Byte position of allocation block `n`.
    pub(crate) fn block_pos(&self, n: u32) -> u64 {
        self.base + self.mdb.first_block_sector() * SEC + n as u64 * self.mdb.block_size() as u64
    }

    fn check_volume(&mut self) {
        // The first reason is the one writes report.
        self.refusal = self.blocks().into_iter().next().map(|b| b.why);
    }

    /// Every reason the volume cannot be written (a locked volume that was
    /// also not closed cleanly has both).
    fn blocks(&self) -> Vec<WriteBlock> {
        let atr = be16(&self.mdb.raw, 10);
        let mut out = Vec::new();
        if atr & 0x8000 != 0 || atr & 0x80 != 0 {
            out.push(WriteBlock::general("the volume is locked"));
        }
        if atr & 0x100 == 0 {
            out.push(WriteBlock::dirty("the volume was not unmounted cleanly; run fsck.hfs first"));
        }
        out
    }

    /// Reads a whole file made of `exts` (allocation blocks) of `len` bytes.
    pub(crate) fn read_extents(&self, exts: &[(u32, u32)], len: u64) -> Result<Vec<u8>> {
        // Capacity from what the extents can hold, not from the length alone
        // (a damaged length would ask for gigabytes).
        let room: u64 = exts.iter().map(|e| e.1 as u64).sum::<u64>() * self.mdb.block_size() as u64;
        let mut out = Vec::with_capacity(len.min(room) as usize);
        for &(s, n) in exts {
            let want = (len - out.len() as u64).min(n as u64 * self.mdb.block_size() as u64) as usize;
            if want == 0 {
                break;
            }
            let at = out.len();
            out.resize(at + want, 0);
            read_exact(&*self.src, self.block_pos(s), &mut out[at..])?;
        }
        if (out.len() as u64) < len {
            return Err(FsError::Corrupt("hfs: a file has fewer blocks than its length".into()));
        }
        Ok(out)
    }

    /// Every extent of a fork: the three of the record, then the overflow.
    pub(crate) fn fork_extents(&self, id: u32, rsrc: bool, f: &Fork) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        let mut have = 0u32;
        for &(s, n) in &f.ext {
            if n > 0 {
                out.push((s as u32, n as u32));
                have += n as u32;
            }
        }
        let fork = if rsrc { 0xFFu8 } else { 0 };
        while have < f.blocks {
            let key = XKey { file: id, fork, start: have as u16 };
            let Ok(i) = self.ext.binary_search_by(|(k, _)| k.cmp(&key)) else { break };
            let before = have;
            for &(s, n) in &self.ext[i].1 {
                if n > 0 {
                    out.push((s as u32, n as u32));
                    have += n as u32;
                }
            }
            if have == before {
                break;
            }
        }
        out
    }

    fn load_trees(&mut self) -> Result<()> {
        let bs = self.mdb.block_size() as u64;
        let ext_size = be32(&self.mdb.raw, 130) as u64;
        let ext_exts: Vec<(u32, u32)> = ext3_parse(&self.mdb.raw[134..146])
            .iter()
            .filter(|e| e.1 > 0)
            .map(|e| (e.0 as u32, e.1 as u32))
            .collect();
        let tree = self.read_extents(&ext_exts, ext_size.min(ext_exts.iter().map(|e| e.1 as u64 * bs).sum()))?;
        let recs = tree_records(&tree)?;
        self.ext.clear();
        for (k, d) in recs {
            let (Some(key), true) = (XKey::parse(&k), d.len() >= 12) else {
                return Err(FsError::Corrupt("hfs: bad extents record".into()));
            };
            self.ext.push((key, ext3_parse(&d)));
        }
        let cat_size = be32(&self.mdb.raw, 146) as u64;
        let first = Fork {
            len: cat_size as u32,
            blocks: (cat_size / bs) as u32,
            ext: ext3_parse(&self.mdb.raw[150..162]),
        };
        let cat_exts = self.fork_extents(CAT_ID, false, &first);
        let tree = self.read_extents(&cat_exts, cat_size)?;
        let recs = tree_records(&tree)?;
        self.cat.clear();
        for (k, d) in recs {
            let Some(key) = CKey::parse(&k) else {
                return Err(FsError::Corrupt("hfs: bad catalog key".into()));
            };
            let want = match d.first() {
                Some(1) => DIR_LEN,
                Some(2) => FILE_LEN,
                Some(3) | Some(4) => THREAD_LEN,
                _ => return Err(FsError::Corrupt("hfs: bad catalog record".into())),
            };
            if d.len() < want {
                return Err(FsError::Corrupt("hfs: short catalog record".into()));
            }
            self.cat.push((key, d[..want].to_vec()));
        }
        if self.cat.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(FsError::Corrupt("hfs: the catalog is not in key order".into()));
        }
        Ok(())
    }

    pub(crate) fn find(&self, k: &CKey) -> Option<usize> {
        self.cat.binary_search_by(|(x, _)| x.cmp(k)).ok()
    }

    /// The (index of the) record at `path` and the folder it is in.
    pub(crate) fn resolve(&self, path: &str) -> Result<(usize, u32)> {
        let comps = split_path(path)?;
        let mut at = self
            .find(&CKey::new(ROOT_PARENT, &self.mdb.name()))
            .ok_or_else(|| FsError::Corrupt("hfs: no root folder record".into()))?;
        let mut within = ROOT_PARENT;
        for (i, c) in comps.iter().enumerate() {
            if self.cat[at].1[0] != 1 {
                return Err(FsError::NotADirectory(comps[..i].join("/")));
            }
            let name = string_to_mac(c).map_err(|_| FsError::NotFound(path.into()))?;
            within = be32(&self.cat[at].1, 6);
            at = self.find(&CKey::new(within, &name)).ok_or_else(|| FsError::NotFound(path.into()))?;
        }
        Ok((at, within))
    }

    pub(crate) fn entry(&self, key: &CKey, rec: &[u8]) -> Entry {
        let dir = rec[0] == 1;
        let locked = !dir && rec[2] & 1 != 0;
        Entry {
            name: mac_to_string(&key.name),
            inode: if dir { be32(rec, 6) } else { be32(rec, 20) },
            is_dir: dir,
            is_symlink: false,
            size: if dir { 0 } else { be32(rec, 26) as u64 },
            mode: if dir {
                0o755
            } else if locked {
                0o444
            } else {
                0o644
            },
            marks: u8::from(locked),
        }
    }

    /// The entries of folder `dir`.
    pub(crate) fn children(&self, dir: u32) -> Vec<usize> {
        let lo = self.cat.partition_point(|(k, _)| k.parent < dir);
        (lo..self.cat.len()).take_while(|&i| self.cat[i].0.parent == dir).filter(|&i| self.cat[i].1[0] <= 2).collect()
    }

    fn file_rec(&self, path: &str) -> Result<usize> {
        let (i, _) = self.resolve(path)?;
        match self.cat[i].1[0] {
            2 => Ok(i),
            1 => Err(FsError::NotAFile(path.into())),
            _ => Err(FsError::NotFound(path.into())),
        }
    }

    pub(crate) fn data_of(&self, rec: &[u8], rsrc: bool) -> Result<Vec<u8>> {
        let f = file_fork(rec, rsrc, self.mdb.block_size());
        let id = be32(rec, 20);
        let exts = self.fork_extents(id, rsrc, &f);
        self.read_extents(&exts, f.len as u64)
    }

    pub(crate) fn can_write(&self) -> Result<()> {
        if !self.writable {
            return Err(FsError::WriteRefused("hfs: this volume is open read-only".into()));
        }
        if let Some(r) = &self.refusal {
            return Err(FsError::WriteRefused(format!("hfs: {r}")));
        }
        Ok(())
    }
}

/// The records of a B-tree file, in key order: (key bytes, record bytes).
pub(crate) fn tree_records(tree: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    if tree.len() < 512 {
        return Err(FsError::Corrupt("hfs: a B-tree file is shorter than a node".into()));
    }
    let hdr = &tree[14..14 + 106];
    let first = be32(hdr, 10) as usize;
    let nodes = tree.len() / 512;
    let mut out = Vec::new();
    let mut node = first;
    let mut seen = 0usize;
    while node != 0 {
        if node >= nodes || seen > nodes {
            return Err(FsError::Corrupt("hfs: a B-tree leaf chain is broken".into()));
        }
        seen += 1;
        let n = &tree[node * 512..node * 512 + 512];
        if n[8] != 0xFF {
            return Err(FsError::Corrupt("hfs: a leaf chain reaches a node that is not a leaf".into()));
        }
        let cnt = be16(n, 10) as usize;
        let off = |i: usize| be16(n, 512 - 2 * (i + 1)) as usize;
        for i in 0..cnt {
            let (a, b) = (off(i), off(i + 1));
            if a < 14 || b > 512 - 2 * (cnt + 1) || a >= b || b - a < 2 {
                return Err(FsError::Corrupt("hfs: bad record offsets".into()));
            }
            let rec = &n[a..b];
            let kl = rec[0] as usize;
            if kl == 0 {
                continue;
            }
            let data = (1 + kl + 1) & !1;
            if data > rec.len() {
                return Err(FsError::Corrupt("hfs: a record is shorter than its key".into()));
            }
            out.push((rec[..1 + kl].to_vec(), rec[data..].to_vec()));
        }
        node = be32(n, 0) as usize;
    }
    Ok(out)
}

// ---- FileSystem and Engine --------------------------------------------

impl FileSystem for Hfs {
    fn info(&self) -> FsInfo {
        let bs = self.mdb.block_size() as u64;
        let mut warnings = Vec::new();
        if let Some(r) = &self.refusal {
            warnings.push(r.clone());
        }
        FsInfo {
            kind: "hfs".into(),
            label: mac_to_string(&self.mdb.name()),
            uuid: String::new(),
            block_size: bs,
            block_count: self.mdb.alloc_blocks() as u64,
            free_blocks: self.mdb.free_blocks() as u64,
            free_inodes: 0,
            features: Vec::new(),
            unknown_features: Vec::new(),
            needs_journal_recovery: false,
            warnings,
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let (i, _) = self.resolve(path)?;
        let (k, r) = &self.cat[i];
        if r[0] > 2 {
            return Err(FsError::NotFound(path.into()));
        }
        let mut e = self.entry(k, r);
        if split_path(path)?.is_empty() {
            e.name = String::new();
        }
        Ok(e)
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let (i, _) = self.resolve(path)?;
        if self.cat[i].1[0] != 1 {
            return Err(FsError::NotADirectory(path.into()));
        }
        let dir = be32(&self.cat[i].1, 6);
        Ok(self.children(dir).into_iter().map(|c| self.entry(&self.cat[c].0, &self.cat[c].1)).collect())
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let i = self.file_rec(path)?;
        let rec = &self.cat[i].1;
        let f = file_fork(rec, false, self.mdb.block_size());
        if offset >= f.len as u64 {
            return Ok(0);
        }
        let n = buf.len().min((f.len as u64 - offset) as usize);
        let bs = self.mdb.block_size() as u64;
        let exts = self.fork_extents(be32(rec, 20), false, &f);
        let mut pos = 0u64; // file offset of the start of the extent
        let mut done = 0usize;
        for (s, c) in exts {
            let len = c as u64 * bs;
            if offset + done as u64 >= pos + len {
                pos += len;
                continue;
            }
            let within = offset + done as u64 - pos;
            let take = ((len - within) as usize).min(n - done);
            read_exact(&*self.src, self.block_pos(s) + within, &mut buf[done..done + take])?;
            done += take;
            pos += len;
            if done == n {
                break;
            }
        }
        if done < n {
            return Err(FsError::Corrupt("hfs: a file has fewer blocks than its length".into()));
        }
        Ok(n)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let i = self.file_rec(path)?;
        if be32(&self.cat[i].1, 26) as u64 > limit {
            return Err(FsError::Unsupported(format!("hfs: the file is larger than {limit} bytes")));
        }
        self.data_of(&self.cat[i].1, false)
    }
}

impl Engine for Hfs {
    fn kind_name(&self) -> &'static str {
        "hfs"
    }

    fn writable(&self) -> bool {
        self.writable && self.refusal.is_none()
    }

    fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        self.can_write()?;
        self.w_write_from(path, len, data)
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        self.can_write()?;
        self.w_make_dir(path)
    }

    fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.can_write()?;
        self.w_delete(path, recursive)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.can_write()?;
        self.w_rename(from, to, false)
    }

    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.can_write()?;
        self.w_rename(from, to, true)
    }

    fn hard_link(&mut self, _existing: &str, new: &str) -> Result<()> {
        Err(FsError::WriteRefused(format!("hfs: classic HFS has no links ({new})")))
    }

    fn symlink(&mut self, path: &str, _to: &str) -> Result<()> {
        Err(FsError::WriteRefused(format!("hfs: classic HFS has no symbolic links ({path})")))
    }

    fn set_permissions(&mut self, path: &str, _mode: u16) -> Result<()> {
        Err(FsError::WriteRefused(format!("hfs: classic HFS has no permissions ({path})")))
    }

    fn set_owner(&mut self, path: &str, _uid: u32, _gid: u32) -> Result<()> {
        Err(FsError::WriteRefused(format!("hfs: classic HFS has no owners ({path})")))
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        self.blocks()
            .into_iter()
            .map(|mut b| {
                b.why = format!("hfs: {}", b.why);
                b
            })
            .collect()
    }

    fn property_caps(&self) -> crate::fs_engine::PropCaps {
        // Only the "locked" mark and the Finder's own fields.
        crate::fs_engine::PropCaps {
            modes: false,
            owner: false,
            immutable: true,
            append: false,
            xattrs: true,
        }
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let e = self.lookup(path)?;
        Ok((e.marks & 1 != 0, false))
    }

    fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.can_write()?;
        if append {
            return Err(FsError::WriteRefused("hfs: classic HFS has no append-only mark".into()));
        }
        self.w_set_locked(path, immutable)
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let (i, _) = self.resolve(path)?;
        let rec = &self.cat[i].1;
        let mut out = Vec::new();
        match rec[0] {
            1 => out.push(("com.apple.FinderInfo".to_string(), rec[22..54].to_vec())),
            2 => {
                let mut fi = rec[4..20].to_vec();
                fi.extend(&rec[56..72]);
                out.push(("com.apple.FinderInfo".to_string(), fi));
                if be32(rec, 36) > 0 {
                    out.push(("com.apple.ResourceFork".to_string(), self.data_of(rec, true)?));
                }
            }
            _ => return Err(FsError::NotFound(path.into())),
        }
        Ok(out)
    }

    fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        self.can_write()?;
        self.w_set_attribute(path, name, value)
    }
}
