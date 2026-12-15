//! An APFS volume: its superblock, object map and file-system tree, and
//! reading inodes, directory records, extended attributes and file data
//! (extents, holes and decmpfs compression).

#![allow(clippy::type_complexity, clippy::needless_range_loop)]

use super::compress;
use super::container::{APFS_MAGIC, Container, flag_addr};
use super::obj::*;
use super::unicode;
use crate::fs_core::{FsError, Result};
use std::cmp::Ordering;

/// apfs_incompatible_features bits.
pub(crate) const INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
pub(crate) const INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
pub(crate) const INCOMPAT_INCOMPLETE_RESTORE: u64 = 0x10;
pub(crate) const INCOMPAT_SEALED_VOLUME: u64 = 0x20;
pub(crate) const INCOMPAT_KNOWN: u64 = 0x1ff;
/// apfs_fs_flags bits.
pub(crate) const FS_UNENCRYPTED: u64 = 0x1;
/// Offset of the file extent tree of a sealed volume in the volume superblock.
const SB_FEXT_TREE: usize = 0x408;
/// Offset of the integrity metadata object of a sealed volume.
pub(crate) const SB_INTEGRITY_META: usize = 0x400;
/// Offset of the volume UUID.
pub(crate) const SB_VOL_UUID: usize = 0xf0;
/// Omap value flags.
pub(crate) const OMAP_VAL_DELETED: u32 = 0x1;
pub(crate) const OMAP_VAL_ENCRYPTED: u32 = 0x4;
pub(crate) const OMAP_VAL_NOHEADER: u32 = 0x8;

pub(crate) const ROOT_DIR_INO: u64 = 2;
pub(crate) const PRIV_DIR_INO: u64 = 3;

/// bsd_flags
pub(crate) const UF_IMMUTABLE: u32 = 0x2;
pub(crate) const UF_APPEND: u32 = 0x4;
pub(crate) const UF_COMPRESSED: u32 = 0x20;
pub(crate) const SF_IMMUTABLE: u32 = 0x0002_0000;
pub(crate) const SF_APPEND: u32 = 0x0004_0000;

pub(crate) const INO_EXT_NAME: u8 = 4;
pub(crate) const INO_EXT_FINDER_INFO: u8 = 7;
pub(crate) const INO_EXT_DSTREAM: u8 = 8;
pub(crate) const INO_EXT_DIR_STATS_KEY: u8 = 10;
pub(crate) const INO_EXT_SPARSE_BYTES: u8 = 13;
pub(crate) const INO_EXT_RDEV: u8 = 14;
pub(crate) const DREC_EXT_SIBLING_ID: u8 = 1;

pub(crate) const XATTR_DATA_STREAM: u16 = 1;
pub(crate) const XATTR_DATA_EMBEDDED: u16 = 2;

pub(crate) const S_IFMT: u16 = 0o170000;
pub(crate) const S_IFDIR: u16 = 0o040000;
pub(crate) const S_IFREG: u16 = 0o100000;
pub(crate) const S_IFLNK: u16 = 0o120000;

pub(crate) const SYMLINK_XATTR: &str = "com.apple.fs.symlink";
pub(crate) const DECMPFS_XATTR: &str = "com.apple.decmpfs";
pub(crate) const RSRC_XATTR: &str = "com.apple.ResourceFork";

/// Largest attribute value or symlink read into memory.
const MAX_XATTR: u64 = 64 << 20;

/// A volume (or one of its snapshots) ready for reading.
#[derive(Clone)]
pub(crate) struct Volume {
    /// The volume superblock block.
    pub sb: Vec<u8>,
    /// Block of that superblock.
    pub sb_paddr: u64,
    /// Its virtual object id (the container's fs_oid entry).
    pub oid: u64,
    pub name: String,
    pub incompat: u64,
    /// Root of the volume object map tree.
    pub omap_tree: u64,
    /// The object map object.
    pub omap_oid: u64,
    /// Virtual id of the file-system tree root.
    pub root_oid: u64,
    /// Transaction whose state is read (newest, or a snapshot's).
    pub xid: u64,
    pub hashed: bool,
    pub fold: bool,
    /// Why the contents cannot be read (a locked volume, unknown features...).
    pub unreadable: Option<String>,
    /// The volume is encrypted (it needs its key to be read).
    pub encrypted: bool,
    /// Slot of the volume's key in the container once it is unlocked.
    pub key_slot: Option<usize>,
    /// A sealed volume: integrity metadata, hashed trees, its file extents in
    /// the file extent tree.
    pub sealed: bool,
    pub uuid: [u8; 16],
    /// Snapshots: (name, xid, state as of that snapshot).
    pub snapshots: Vec<(String, u64, Box<Volume>)>,
    pub is_snapshot: bool,
    /// Extent reference tree of each snapshot, read from the snapshot
    /// metadata (for the writer's consistency checks).
    pub snap_extrefs: Vec<u64>,
}

/// A parsed inode record.
#[derive(Clone, Debug, Default)]
pub(crate) struct Inode {
    pub ino: u64,
    pub private_id: u64,
    pub internal_flags: u64,
    /// Children of a folder, links of anything else.
    pub bsd_flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    /// Data stream size, allocated size (None without a stream).
    pub dstream: Option<(u64, u64)>,
    pub rdev: Option<u32>,
    pub raw: Vec<u8>,
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    pub fn size(&self) -> u64 {
        self.dstream.map_or(0, |d| d.0)
    }
}

/// The extended fields of an inode or directory record value starting at
/// `at`: (type, flags, data).
pub(crate) fn xfields(v: &[u8], at: usize) -> Vec<(u8, u8, &[u8])> {
    let mut out = Vec::new();
    if v.len() < at + 4 {
        return out;
    }
    let n = usize::from(le16(v, at));
    let mut data = at + 4 + n * 4;
    for i in 0..n {
        let h = at + 4 + i * 4;
        if h + 4 > v.len() {
            break;
        }
        let size = usize::from(le16(v, h + 2));
        if data + size > v.len() {
            break;
        }
        out.push((v[h], v[h + 1], &v[data..data + size]));
        data += size.div_ceil(8) * 8;
    }
    out
}

pub(crate) fn parse_inode(ino: u64, v: &[u8]) -> Result<Inode> {
    if v.len() < 0x5c {
        return Err(corrupt(format!("inode {ino} record too short")));
    }
    let mut i = Inode {
        ino,
        private_id: le64(v, 8),
        internal_flags: le64(v, 0x30),
        bsd_flags: le32(v, 0x44),
        uid: le32(v, 0x48),
        gid: le32(v, 0x4c),
        mode: le16(v, 0x50),
        dstream: None,
        rdev: None,
        raw: v.to_vec(),
    };
    for (t, _, d) in xfields(v, 0x5c) {
        match t {
            INO_EXT_DSTREAM if d.len() >= 16 => i.dstream = Some((le64(d, 0), le64(d, 8))),
            INO_EXT_RDEV if d.len() >= 4 => i.rdev = Some(le32(d, 0)),
            _ => {}
        }
    }
    Ok(i)
}

/// A directory record: (name, inode id, date added, type flags, sibling id).
#[derive(Clone, Debug)]
pub(crate) struct DirRec {
    pub name: Vec<u8>,
    pub ino: u64,
    pub flags: u16,
    pub sibling: Option<u64>,
    pub key: Vec<u8>,
}

/// Parses a directory record key and value.
pub(crate) fn parse_drec(k: &[u8], v: &[u8], hashed: bool) -> Option<DirRec> {
    let name_at = if hashed { 12 } else { 10 };
    if k.len() <= name_at || v.len() < 0x12 {
        return None;
    }
    let mut name = k[name_at..].to_vec();
    if name.last() == Some(&0) {
        name.pop();
    }
    let sibling = xfields(v, 0x12)
        .into_iter()
        .find(|x| x.0 == DREC_EXT_SIBLING_ID && x.2.len() >= 8)
        .map(|x| le64(x.2, 0));
    Some(DirRec {
        name,
        ino: le64(v, 0),
        flags: le16(v, 0x10),
        sibling,
        key: k.to_vec(),
    })
}

/// The bits of a hashed directory record's key that hold the name hash (the
/// low ten are the name length).
pub(crate) const NAME_HASH_MASK: u32 = 0xffff_fc00;

/// Where to start looking for `name` in a hashed folder: the 12-byte key
/// prefix with the hash only, and the hash itself.
pub(crate) fn drec_probe(parent: u64, name: &[u8], fold: bool) -> (Vec<u8>, u32) {
    let k = drec_key(parent, name, true, fold);
    let hash = le32(&k, 8) & NAME_HASH_MASK;
    let mut probe = k[..8].to_vec();
    probe.extend_from_slice(&hash.to_le_bytes());
    (probe, hash)
}

/// The key of a directory record of `parent` named `name`.
pub(crate) fn drec_key(parent: u64, name: &[u8], hashed: bool, fold: bool) -> Vec<u8> {
    let mut k = key_bytes(parent, T_DIR_REC);
    if hashed {
        let hash = unicode::name_hash(name, fold).unwrap_or(0);
        let len = (name.len() + 1) as u32 & 0x3ff;
        k.extend_from_slice(&((hash << 10) | len).to_le_bytes());
    } else {
        k.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    }
    k.extend_from_slice(name);
    k.push(0);
    k
}

/// The key of an extended attribute.
pub(crate) fn xattr_key(ino: u64, name: &[u8]) -> Vec<u8> {
    let mut k = key_bytes(ino, T_XATTR);
    k.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    k.extend_from_slice(name);
    k.push(0);
    k
}

pub(crate) fn extent_key(id: u64, off: u64) -> Vec<u8> {
    let mut k = key_bytes(id, T_FILE_EXTENT);
    k.extend_from_slice(&off.to_le_bytes());
    k
}

/// A file extent: logical offset, length, physical block (0: hole).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Extent {
    pub off: u64,
    pub len: u64,
    pub pblock: u64,
    pub crypto: u64,
}

pub(crate) fn parse_extent(k: &[u8], v: &[u8]) -> Option<Extent> {
    if k.len() < 16 || v.len() < 24 {
        return None;
    }
    Some(Extent {
        off: le64(k, 8),
        len: le64(v, 0) & 0x00ff_ffff_ffff_ffff,
        pblock: le64(v, 8),
        crypto: le64(v, 16),
    })
}

/// An attribute value: embedded bytes, or a stream (id, size).
pub(crate) enum XattrData {
    Embedded(Vec<u8>),
    Stream { id: u64, size: u64 },
}

pub(crate) fn parse_xattr(v: &[u8]) -> Result<XattrData> {
    if v.len() < 4 {
        return Err(corrupt("attribute record too short"));
    }
    let flags = le16(v, 0);
    let len = usize::from(le16(v, 2));
    let data = v
        .get(4..4 + len)
        .ok_or_else(|| corrupt("attribute value out of its record"))?;
    if flags & XATTR_DATA_STREAM != 0 {
        if data.len() < 0x30 {
            return Err(corrupt("attribute stream record too short"));
        }
        Ok(XattrData::Stream {
            id: le64(data, 0),
            size: le64(data, 8),
        })
    } else {
        Ok(XattrData::Embedded(data.to_vec()))
    }
}

impl Volume {
    /// Loads the volume whose superblock has virtual id `oid`.
    pub fn load(c: &Container, oid: u64) -> Result<Volume> {
        let (flags, _, paddr) = c
            .omap_lookup(c.omap_tree, oid, c.xid)?
            .ok_or_else(|| corrupt(format!("volume {oid:#x} missing from the object map")))?;
        if flags & OMAP_VAL_DELETED != 0 {
            return Err(corrupt(format!("volume {oid:#x} is deleted")));
        }
        let sb = c.object(paddr, Some(oid))?.to_vec();
        Self::from_super(c, sb, paddr, oid, c.xid, false)
    }

    fn from_super(
        c: &Container,
        sb: Vec<u8>,
        paddr: u64,
        oid: u64,
        xid: u64,
        is_snapshot: bool,
    ) -> Result<Volume> {
        if &sb[32..36] != APFS_MAGIC || header(&sb).otype & OBJ_TYPE_MASK != OBJ_FS {
            return Err(corrupt(format!("volume {oid:#x}: bad superblock")));
        }
        let incompat = le64(&sb, 0x38);
        let fs_flags = le64(&sb, 0x108);
        let raw_name = &sb[0x2c0..0x3c0];
        let end = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        let fold = incompat & INCOMPAT_CASE_INSENSITIVE != 0;
        let hashed = fold || incompat & INCOMPAT_NORMALIZATION_INSENSITIVE != 0;
        let omap_oid = le64(&sb, 0x80);
        let mut unreadable = None;
        let encrypted = fs_flags & FS_UNENCRYPTED == 0;
        let sealed = incompat & INCOMPAT_SEALED_VOLUME != 0;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[SB_VOL_UUID..SB_VOL_UUID + 16]);
        let key_slot = if encrypted { c.key_slot(&uuid) } else { None };
        if encrypted && key_slot.is_none() {
            unreadable = Some(format!(
                "volume '{name}' is encrypted and locked: unlock it with its passphrase or recovery key"
            ));
        } else if incompat & !INCOMPAT_KNOWN != 0 {
            unreadable = Some(format!(
                "volume '{name}' uses unknown incompatible features {:#x}",
                incompat & !INCOMPAT_KNOWN
            ));
        } else if incompat & INCOMPAT_INCOMPLETE_RESTORE != 0 {
            unreadable = Some(format!("volume '{name}' is an incomplete restore"));
        }
        let mut v = Volume {
            sb,
            sb_paddr: paddr,
            oid,
            name,
            incompat,
            omap_tree: 0,
            omap_oid,
            root_oid: 0,
            xid,
            hashed,
            fold,
            unreadable,
            encrypted,
            key_slot,
            sealed,
            uuid,
            snapshots: Vec::new(),
            is_snapshot,
            snap_extrefs: Vec::new(),
        };
        v.root_oid = le64(&v.sb, 0x88);
        let om = c.object(omap_oid, Some(omap_oid))?;
        if header(&om).otype & OBJ_TYPE_MASK != OBJ_OMAP {
            return Err(corrupt(format!("volume '{}': bad object map", v.name)));
        }
        v.omap_tree = le64(&om, 0x30);
        if v.unreadable.is_none() && le32(&om, 0x20) & !1 != 0 {
            v.unreadable = Some(format!(
                "volume '{}': object map is being encrypted or decrypted",
                v.name
            ));
        }
        if !is_snapshot && v.unreadable.is_none() {
            let (snaps, extrefs) = v.load_snapshots(c).unwrap_or_default();
            v.snapshots = snaps;
            v.snap_extrefs = extrefs;
        }
        Ok(v)
    }

    /// The snapshots of the volume, each with the state it preserves.
    fn load_snapshots(&self, c: &Container) -> Result<(Vec<(String, u64, Box<Volume>)>, Vec<u64>)> {
        let tree = le64(&self.sb, 0x98);
        if tree == 0 || le64(&self.sb, 0xd8) == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut extrefs = Vec::new();
        let mut snaps = Vec::new();
        let start = key_bytes(0, T_SNAP_METADATA);
        c.scan(tree, &|o| Ok(o), &|k| extref_cmp(k, &start), &mut |k, v| {
            let (xid, t) = key_head(k);
            if t == T_SNAP_METADATA && v.len() >= 0x32 {
                let nlen = usize::from(le16(v, 0x30));
                let raw = v.get(0x32..0x32 + nlen).unwrap_or(&[]);
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                extrefs.push(le64(v, 0));
                snaps.push((
                    String::from_utf8_lossy(&raw[..end]).into_owned(),
                    xid,
                    le64(v, 8),
                ));
            }
            Ok(snaps.len() < 10_000)
        })?;
        let mut out = Vec::new();
        for (name, xid, sb_paddr) in snaps {
            let Ok(sb) = c.object(sb_paddr, None) else {
                continue;
            };
            // A snapshot is read through the live object map at its xid.
            let mut sb = sb.to_vec();
            put64(&mut sb, 0x80, self.omap_oid);
            if let Ok(v) = Self::from_super(c, sb, sb_paddr, self.oid, xid, true) {
                out.push((name, xid, Box::new(v)));
            }
        }
        Ok((out, extrefs))
    }

    /// For a sealed volume whose seal is broken (`im_broken_xid` of its
    /// integrity metadata is set), what to tell the user.
    pub fn seal_note(&self, c: &Container) -> Option<String> {
        let at = le64(&self.sb, SB_INTEGRITY_META);
        if at == 0 {
            return None;
        }
        let im = c.object(at, None).ok()?;
        let broken = le64(&im, 0x30);
        (im.len() >= 0x38 && broken != 0).then(|| {
            format!(
                "the seal of volume '{}' is broken since transaction {broken}: it was changed after it was sealed",
                self.name
            )
        })
    }

    pub fn check_readable(&self) -> Result<()> {
        match &self.unreadable {
            Some(why) => Err(FsError::Unsupported(why.clone())),
            None => Ok(()),
        }
    }

    /// The block of a file-system tree node.
    pub fn resolve(&self, c: &Container, oid: u64) -> Result<u64> {
        let (flags, size, paddr) = c
            .omap_lookup(self.omap_tree, oid, self.xid)?
            .ok_or_else(|| corrupt(format!("tree node {oid:#x} missing from the object map")))?;
        let slot = if flags & OMAP_VAL_ENCRYPTED != 0 {
            Some(self.key_slot.ok_or_else(|| {
                FsError::Unsupported(format!("volume '{}' is locked", self.name))
            })?)
        } else {
            None
        };
        let nohdr = flags & OMAP_VAL_NOHEADER != 0;
        if flags & OMAP_VAL_DELETED != 0 || (nohdr && !self.sealed) || size as usize != c.bs {
            return Err(corrupt(format!(
                "tree node {oid:#x}: unexpected object map entry"
            )));
        }
        flag_addr(paddr, slot, nohdr)
    }

    /// The record with exactly this key.
    pub fn get(&self, c: &Container, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let hashed = self.hashed;
        let found = c.find_le(self.root_oid, &|o| self.resolve(c, o), &|k| {
            cat_cmp(k, key, hashed)
        })?;
        Ok(found.and_then(|(k, v)| (cat_cmp(&k, key, hashed) == Ordering::Equal).then_some(v)))
    }

    /// The last record with a key <= `key`.
    pub fn get_le(&self, c: &Container, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let hashed = self.hashed;
        c.find_le(self.root_oid, &|o| self.resolve(c, o), &|k| {
            cat_cmp(k, key, hashed)
        })
    }

    /// Visits the records of object `id` and type `typ`, from `start` on.
    pub fn scan_type(
        &self,
        c: &Container,
        start: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let hashed = self.hashed;
        let (id, typ) = key_head(start);
        c.scan(
            self.root_oid,
            &|o| self.resolve(c, o),
            &|k| cat_cmp(k, start, hashed),
            &mut |k, v| {
                if key_head(k) != (id, typ) {
                    return Ok(false);
                }
                visit(k, v)
            },
        )
    }

    pub fn inode(&self, c: &Container, ino: u64) -> Result<Inode> {
        let v = self
            .get(c, &key_bytes(ino, T_INODE))?
            .ok_or_else(|| FsError::NotFound(format!("inode {ino}")))?;
        parse_inode(ino, &v)
    }

    /// Every directory record of a folder.
    pub fn children(&self, c: &Container, dir: u64) -> Result<Vec<DirRec>> {
        let mut out = Vec::new();
        let hashed = self.hashed;
        self.scan_type(c, &key_bytes(dir, T_DIR_REC), &mut |k, v| {
            if let Some(d) = parse_drec(k, v, hashed) {
                out.push(d);
            }
            Ok(out.len() < super::btree::MAX_RANGE)
        })?;
        Ok(out)
    }

    /// The directory record of `name` in `dir`, matched the way the volume
    /// compares names (case and normalization).
    pub fn lookup(&self, c: &Container, dir: u64, name: &[u8]) -> Result<Option<DirRec>> {
        let hashed = self.hashed;
        if !hashed {
            let k = drec_key(dir, name, false, false);
            return Ok(self.get(c, &k)?.and_then(|v| parse_drec(&k, &v, false)));
        }
        let (probe, want) = drec_probe(dir, name, self.fold);
        let mut found = None;
        let fold = self.fold;
        self.scan_type(c, &probe, &mut |k, v| {
            if k.len() < 12 || le32(k, 8) & NAME_HASH_MASK != want {
                return Ok(false);
            }
            if let Some(d) = parse_drec(k, v, true)
                && unicode::same_name(&d.name, name, true, fold)
            {
                found = Some(d);
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }

    pub fn xattr(&self, c: &Container, ino: u64, name: &str) -> Result<Option<XattrData>> {
        match self.get(c, &xattr_key(ino, name.as_bytes()))? {
            Some(v) => parse_xattr(&v).map(Some),
            None => Ok(None),
        }
    }

    /// All the attributes of an inode: (name, data).
    pub fn xattrs(&self, c: &Container, ino: u64) -> Result<Vec<(String, XattrData)>> {
        let mut out = Vec::new();
        self.scan_type(c, &key_bytes(ino, T_XATTR), &mut |k, v| {
            if k.len() > 10 {
                let mut n = k[10..].to_vec();
                if n.last() == Some(&0) {
                    n.pop();
                }
                out.push((String::from_utf8_lossy(&n).into_owned(), parse_xattr(v)?));
            }
            Ok(out.len() < 100_000)
        })?;
        Ok(out)
    }

    /// The whole value of an attribute (streams included).
    pub fn xattr_value(&self, c: &Container, data: &XattrData) -> Result<Vec<u8>> {
        match data {
            XattrData::Embedded(v) => Ok(v.clone()),
            XattrData::Stream { id, size } => {
                if *size > MAX_XATTR {
                    return Err(FsError::Unsupported("attribute larger than 64 MiB".into()));
                }
                let mut out = vec![0u8; *size as usize];
                self.read_stream(c, *id, *size, 0, &mut out)?;
                Ok(out)
            }
        }
    }

    /// Reads from a data stream (file or attribute) of `size` bytes whose
    /// extents are keyed by `id`. Holes read as zeros.
    pub fn read_stream(
        &self,
        c: &Container,
        id: u64,
        size: u64,
        off: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if off >= size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - off) as usize;
        let buf = &mut buf[..want];
        buf.fill(0);
        let end = off + want as u64;
        let exts = self.extents_between(c, id, off, end)?;
        let bs = c.bs as u64;
        for e in exts {
            let (s, t) = (e.off.max(off), e.off.saturating_add(e.len).min(end));
            if s >= t || e.pblock == 0 {
                continue;
            }
            let (dev, at) = c
                .locate(e.pblock, e.len.div_ceil(bs))
                .map_err(|_| corrupt("file extent outside the container"))?;
            let dst = &mut buf[(s - off) as usize..(t - off) as usize];
            match self.key_slot {
                // The extent's crypto id is the tweak of its first block;
                // 0 and "unassigned" mean the extent is not encrypted.
                Some(slot) if e.crypto != 0 && e.crypto != u64::MAX => {
                    let x = c
                        .xts(slot)
                        .ok_or_else(|| FsError::Unsupported("the volume is locked".into()))?;
                    // Whole 512 byte units are decrypted, so read them whole.
                    let (rs, rt) = (s - e.off, t - e.off);
                    let (a, b) = (rs & !511, (rt + 511) & !511);
                    let mut tmp = vec![0u8; (b - a) as usize];
                    super::container::read_exact(dev, at + a, &mut tmp)?;
                    let cs = (c.bs / super::crypt::XTS_UNIT) as u64;
                    let first = e.crypto.wrapping_mul(cs).wrapping_add(a / 512);
                    let r = super::crypt::decrypt_units(&x, first, &mut tmp);
                    if r.is_ok() {
                        dst.copy_from_slice(&tmp[(rs - a) as usize..(rs - a) as usize + dst.len()]);
                    }
                    crate::crypto::wipe(&mut tmp);
                    r?;
                }
                _ => super::container::read_exact(dev, at + (s - e.off), dst)?,
            }
        }
        Ok(want)
    }

    /// The extents of the stream `id` that overlap `off..end`, in order: the
    /// records of the file-system tree, or those of the file extent tree of a
    /// sealed volume (whose extents are never encrypted separately).
    fn extents_between(&self, c: &Container, id: u64, off: u64, end: u64) -> Result<Vec<Extent>> {
        let mut exts: Vec<Extent> = Vec::new();
        let fext = le64(&self.sb, SB_FEXT_TREE);
        if self.sealed && fext != 0 {
            let at = |k: &[u8], want: (u64, u64)| (le64(k, 0), le64(k, 8)).cmp(&want);
            let one = |k: &[u8], v: &[u8]| {
                (k.len() >= 16 && v.len() >= 16).then(|| Extent {
                    off: le64(k, 8),
                    len: le64(v, 0) & 0x00ff_ffff_ffff_ffff,
                    pblock: le64(v, 8),
                    crypto: 0,
                })
            };
            let floor = (id, off);
            if let Some((k, v)) = c.find_le(fext, &|o| Ok(o), &|k| at(k, floor))?
                && k.len() >= 16
                && le64(&k, 0) == id
                && let Some(e) = one(&k, &v)
            {
                exts.push(e);
            }
            let next = (id, off.saturating_add(1));
            c.scan(fext, &|o| Ok(o), &|k| at(k, next), &mut |k, v| {
                if k.len() < 16 || le64(k, 0) != id || le64(k, 8) >= end {
                    return Ok(false);
                }
                if let Some(e) = one(k, v) {
                    exts.push(e);
                }
                Ok(exts.len() < 1_000_000)
            })?;
            return Ok(exts);
        }
        if let Some((k, v)) = self.get_le(c, &extent_key(id, off))?
            && key_head(&k) == (id, T_FILE_EXTENT)
            && let Some(e) = parse_extent(&k, &v)
        {
            exts.push(e);
        }
        self.scan_type(
            c,
            &extent_key(id, off + 1),
            &mut |k, v| match parse_extent(k, v) {
                Some(e) if e.off < end => {
                    exts.push(e);
                    Ok(exts.len() < 1_000_000)
                }
                _ => Ok(false),
            },
        )?;
        Ok(exts)
    }

    /// Reads a file's bytes, decompressing when it is compressed.
    pub fn read_inode_data(
        &self,
        c: &Container,
        ino: &Inode,
        off: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if ino.bsd_flags & UF_COMPRESSED != 0
            && let Some(h) = self.xattr(c, ino.ino, DECMPFS_XATTR)?
        {
            return self.read_compressed(c, ino, &h, off, buf);
        }
        match ino.dstream {
            Some((size, _)) => self.read_stream(c, ino.private_id, size, off, buf),
            None => Ok(0),
        }
    }

    /// The size a file shows: the uncompressed size of compressed files.
    pub fn file_size(&self, c: &Container, ino: &Inode) -> u64 {
        if ino.bsd_flags & UF_COMPRESSED != 0
            && let Ok(Some(h)) = self.xattr(c, ino.ino, DECMPFS_XATTR)
            && let Ok(v) = self.xattr_value(c, &h)
            && let Ok((_, size)) = compress::header(&v)
        {
            return size;
        }
        ino.size()
    }

    fn read_compressed(
        &self,
        c: &Container,
        ino: &Inode,
        hdr: &XattrData,
        off: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let attr = self.xattr_value(c, hdr)?;
        let (algo, size) = compress::header(&attr)?;
        compress::supported(algo)?;
        if off >= size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - off) as usize;
        if !compress::in_rsrc(algo) {
            if size > compress::CHUNK {
                return Err(corrupt("inline compressed data larger than a chunk"));
            }
            let data = compress::decode_chunk(algo, &attr[16..], size as usize)?;
            if (data.len() as u64) < size {
                return Err(corrupt("compressed data shorter than the file"));
            }
            buf[..want].copy_from_slice(&data[off as usize..off as usize + want]);
            return Ok(want);
        }
        let rsrc = self
            .xattr(c, ino.ino, RSRC_XATTR)?
            .ok_or_else(|| corrupt("compressed file without its resource fork"))?;
        let (rid, rlen, embedded) = match &rsrc {
            XattrData::Stream { id, size } => (*id, *size, None),
            XattrData::Embedded(v) => (0, v.len() as u64, Some(v.clone())),
        };
        let mut read = |o: u64, b: &mut [u8]| -> Result<()> {
            if o + b.len() as u64 > rlen {
                return Err(corrupt("resource fork read out of bounds"));
            }
            match &embedded {
                Some(v) => {
                    b.copy_from_slice(&v[o as usize..o as usize + b.len()]);
                    Ok(())
                }
                None => self.read_stream(c, rid, rlen, o, b).map(|_| ()),
            }
        };
        let mut done = 0usize;
        while done < want {
            let pos = off + done as u64;
            let idx = pos / compress::CHUNK;
            let chunk_len = (size - idx * compress::CHUNK).min(compress::CHUNK) as usize;
            let (co, cl) = compress::rsrc_chunk(algo, idx, rlen, &mut read)?;
            let mut raw = vec![0u8; cl as usize];
            read(co, &mut raw)?;
            let data = compress::decode_chunk(algo, &raw, chunk_len)?;
            if data.len() < chunk_len {
                return Err(corrupt("compressed chunk shorter than expected"));
            }
            let within = (pos % compress::CHUNK) as usize;
            let take = (chunk_len - within).min(want - done);
            buf[done..done + take].copy_from_slice(&data[within..within + take]);
            done += take;
        }
        Ok(want)
    }

    /// The target of a symbolic link.
    pub fn link_target(&self, c: &Container, ino: u64) -> Result<Vec<u8>> {
        let x = self
            .xattr(c, ino, SYMLINK_XATTR)?
            .ok_or_else(|| corrupt(format!("symbolic link {ino} without a target")))?;
        let mut v = self.xattr_value(c, &x)?;
        if v.last() == Some(&0) {
            v.pop();
        }
        Ok(v)
    }
}
