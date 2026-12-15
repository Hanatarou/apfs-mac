//! Node layer: the volume handle, NAT lookups (blocks plus the journal kept
//! in the checkpoint), node blocks, inodes and the map from a file block to
//! its address through direct, indirect and double indirect nodes.

use std::cell::RefCell;
use std::collections::HashMap;

use super::layout::*;
use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

// Inode flags (i_flags).
/// In the inode block: where the extent cache starts (`i_ext`), the length
/// of the name, and where its bytes start.
pub const I_EXT_ADDR: usize = 348;
pub const I_NAME_LEN: usize = 88;
pub const I_NAME: usize = 92;

/// Blocks a file of `len` bytes needs: (data blocks, node blocks).
pub fn space_for(len: u64, bs: usize, addrs_per_block: usize) -> (u64, u64) {
    let need = len.div_ceil(bs as u64);
    (need, need / addrs_per_block as u64 + 4)
}

pub const FL_COMPR: u32 = 0x0000_0004;
pub const FL_IMMUTABLE: u32 = 0x0000_0010;
pub const FL_APPEND: u32 = 0x0000_0020;
pub const FL_CASEFOLD: u32 = 0x4000_0000;
pub const FL_DEVICE_ALIAS: u32 = 0x8000_0000;
// i_inline bits.
pub const INLINE_XATTR: u8 = 0x01;
pub const INLINE_DATA: u8 = 0x02;
pub const INLINE_DENTRY: u8 = 0x04;
pub const DATA_EXIST: u8 = 0x08;
pub const EXTRA_ATTR: u8 = 0x20;
pub const COMPRESS_RELEASED: u8 = 0x80;
// i_advise bits.
pub const ADVISE_ENCRYPT: u8 = 0x04;
pub const ADVISE_VERITY: u8 = 0x40;

pub const DEFAULT_INLINE_XATTR_ADDRS: usize = 50;
/// Size of the extra attributes the kernel gives every new inode.
pub const TOTAL_EXTRA_ATTR_SIZE: usize = 36;

/// Most NAT blocks kept in the read cache.
const NAT_CACHE: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatEntry {
    pub version: u8,
    pub ino: u32,
    pub blk: u32,
}

impl NatEntry {
    pub fn parse(b: &[u8]) -> NatEntry {
        NatEntry {
            version: b[0],
            ino: le32(b, 1),
            blk: le32(b, 5),
        }
    }
    pub fn store(&self, b: &mut [u8]) {
        b[0] = self.version;
        put32(b, 1, self.ino);
        put32(b, 5, self.blk);
    }
}

/// The open volume: source, geometry, the checkpoint in use and the NAT as
/// it is now (committed state plus, during a change, the entries changed).
pub struct Vol {
    pub src: Box<dyn DiskSource>,
    pub base: u64,
    pub g: Geo,
    pub cp: Checkpoint,
    pub nat_bitmap: Vec<u8>,
    pub sit_bitmap: Vec<u8>,
    /// NAT entries of the checkpoint's journal.
    pub nat_journal: HashMap<u32, NatEntry>,
    /// NAT entries changed by the change in progress.
    pub nat_dirty: HashMap<u32, NatEntry>,
    /// Node blocks changed by the change in progress, not written yet.
    pub node_dirty: HashMap<u32, Vec<u8>>,
    /// Directory blocks changed by the change in progress: (ino, file
    /// block) to content.
    pub data_dirty: HashMap<(u32, u64), Vec<u8>>,
    nat_cache: RefCell<HashMap<u32, std::sync::Arc<Vec<u8>>>>,
    /// The address array of the last direct node read: (ino, first file
    /// block, addresses).
    pub run_cache: RefCell<Option<RunCache>>,
    /// Zoned devices of a zoned volume (see `fs_f2fs_zone`).
    pub zones: Vec<super::zone::Handle>,
}

/// (inode, first block index, addresses).
pub type RunCache = (u32, u64, std::sync::Arc<Vec<u32>>);

impl Vol {
    pub fn new(src: Box<dyn DiskSource>, base: u64, g: Geo, cp: Checkpoint) -> Result<Vol> {
        let nat_bitmap = cp.nat_bitmap(&g);
        let sit_bitmap = cp.sit_bitmap(&g);
        let mut v = Vol {
            src,
            base,
            g,
            cp,
            nat_bitmap,
            sit_bitmap,
            nat_journal: HashMap::new(),
            nat_dirty: HashMap::new(),
            node_dirty: HashMap::new(),
            data_dirty: HashMap::new(),
            nat_cache: RefCell::new(HashMap::new()),
            run_cache: RefCell::new(None),
            zones: Vec::new(),
        };
        v.load_nat_journal()?;
        Ok(v)
    }

    pub fn read_block(&self, blk: u32) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.g.bs];
        read_at(&*self.src, self.g.pos(self.base, blk), &mut b)?;
        Ok(b)
    }

    /// Where the summary of segment `segno` sits: its SSA block and the
    /// offset in it (`packed_ssa` puts several 4 KiB summaries in a block).
    pub(crate) fn summary_at(&self, segno: u32) -> (u32, usize) {
        let g = &self.g;
        if g.sum_blksize < g.bs {
            let per = (g.bs / g.sum_blksize) as u32;
            (g.ssa_blkaddr + segno / per, (segno % per) as usize * g.sum_blksize)
        } else {
            (g.ssa_blkaddr + segno, 0)
        }
    }

    /// The summary block of a segment.
    pub fn read_summary(&self, segno: u32) -> Result<Vec<u8>> {
        let (blk, at) = self.summary_at(segno);
        let b = self.read_block(blk)?;
        Ok(b[at..at + self.g.sum_blksize].to_vec())
    }

    pub fn read_blocks(&self, blk: u32, buf: &mut [u8]) -> Result<()> {
        read_at(&*self.src, self.g.pos(self.base, blk), buf)
    }

    /// The journal area of a summary block of the checkpoint: hot data has
    /// the NAT journal, cold data the SIT journal.
    pub fn cp_journal(&self, sit: bool) -> Result<Vec<u8>> {
        let g = &self.g;
        let size = g.sum_journal_size;
        if self.cp.flags & CP_COMPACT_SUM != 0 {
            let b = self.read_block(self.cp.start(g) + self.cp.pack_start_sum())?;
            let at = if sit { size } else { 0 };
            Ok(b[at..at + size].to_vec())
        } else {
            let log = if sit { COLD_DATA } else { HOT_DATA };
            let b = self.read_block(self.cp.data_sum_blk(g, log))?;
            let at = g.entries_in_sum * SUMMARY_SIZE;
            Ok(b[at..at + size].to_vec())
        }
    }

    fn load_nat_journal(&mut self) -> Result<()> {
        let j = self.cp_journal(false)?;
        let n = usize::from(le16(&j, 0));
        if 2 + n * 13 > j.len() {
            return Err(FsError::Corrupt("NAT journal too long".into()));
        }
        for i in 0..n {
            let at = 2 + i * 13;
            let nid = le32(&j, at);
            self.nat_journal
                .insert(nid, NatEntry::parse(&j[at + 4..at + 13]));
        }
        Ok(())
    }

    /// Address of the current copy of NAT block `idx`.
    pub fn nat_block_addr(&self, idx: u32, other: bool) -> u32 {
        let g = &self.g;
        let seg_off = idx >> g.log_bps;
        let mut addr = g.nat_blkaddr + (seg_off << g.log_bps << 1) + (idx & (g.bps - 1));
        if test_bit_be(&self.nat_bitmap, idx as usize) != other {
            addr += g.bps;
        }
        addr
    }

    /// The committed NAT block `idx` (journal not applied).
    pub fn nat_block(&self, idx: u32) -> Result<std::sync::Arc<Vec<u8>>> {
        if let Some(b) = self.nat_cache.borrow().get(&idx) {
            return Ok(b.clone());
        }
        let b = std::sync::Arc::new(self.read_block(self.nat_block_addr(idx, false))?);
        let mut c = self.nat_cache.borrow_mut();
        if c.len() >= NAT_CACHE {
            c.clear();
        }
        c.insert(idx, b.clone());
        Ok(b)
    }

    pub fn clear_caches(&self) {
        self.nat_cache.borrow_mut().clear();
        *self.run_cache.borrow_mut() = None;
    }

    /// The NAT entry of `nid` as committed by the checkpoint.
    pub fn nat_committed(&self, nid: u32) -> Result<NatEntry> {
        if nid >= self.g.max_nid {
            return Err(FsError::Corrupt(format!("node id {nid} out of range")));
        }
        if let Some(e) = self.nat_journal.get(&nid) {
            return Ok(*e);
        }
        let per = self.g.nat_per_block as u32;
        let b = self.nat_block(nid / per)?;
        let at = (nid % per) as usize * NAT_ENTRY_SIZE;
        Ok(NatEntry::parse(&b[at..at + NAT_ENTRY_SIZE]))
    }

    /// The NAT entry of `nid` now.
    pub fn nat(&self, nid: u32) -> Result<NatEntry> {
        if let Some(e) = self.nat_dirty.get(&nid) {
            return Ok(*e);
        }
        self.nat_committed(nid)
    }

    /// Reads node `nid` and checks that the block is that node.
    pub fn read_node(&self, nid: u32) -> Result<Vec<u8>> {
        if let Some(b) = self.node_dirty.get(&nid) {
            return Ok(b.clone());
        }
        let e = self.nat(nid)?;
        if e.blk == NULL_ADDR || e.blk == NEW_ADDR || !self.g.in_main(e.blk) {
            return Err(FsError::Corrupt(format!(
                "node {nid} has no valid address (0x{:x})",
                e.blk
            )));
        }
        let b = self.read_block(e.blk)?;
        let f = self.g.footer();
        if le32(&b, f) != nid || le32(&b, f + 4) != e.ino {
            return Err(FsError::Corrupt(format!(
                "node block 0x{:x} is not node {nid}",
                e.blk
            )));
        }
        Ok(b)
    }

    pub fn read_inode(&self, ino: u32) -> Result<Inode> {
        let raw = self.read_node(ino)?;
        let f = self.g.footer();
        if le32(&raw, f + 4) != ino {
            return Err(FsError::Corrupt(format!("node {ino} is not an inode")));
        }
        // With inode checksums the kernel refuses an inode whose CRC is
        // wrong (EFSBADCRC); reading it as data would show corruption as
        // content.
        // A changed node in memory gets its CRC only when it is written.
        if self.g.has(F_INODE_CHKSUM)
            && !self.node_dirty.contains_key(&ino)
            && raw[3] & EXTRA_ATTR != 0
            && le16(&raw, I_EXTRA) as usize >= 12
            && le32(&raw, I_EXTRA + 8) != super::ops::inode_checksum(&self.g, &raw)
        {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: the inode checksum does not match"
            )));
        }
        Inode::parse(&self.g, ino, raw)
    }

    /// The node below `parent` on a path from the inode, checked to belong
    /// to `ino`.
    fn child_node(&self, ino: u32, nid: u32) -> Result<Vec<u8>> {
        let b = self.read_node(nid)?;
        if le32(&b, self.g.footer() + 4) != ino || nid == ino {
            return Err(FsError::Corrupt(format!(
                "node {nid} does not belong to inode {ino}"
            )));
        }
        Ok(b)
    }

    /// The addresses of the direct node (or the inode itself) that maps file
    /// block `idx`, as (first file block, addresses). A missing node is a
    /// hole: the result is then all NULL_ADDR over what it would map.
    pub fn addrs_run(&self, inode: &Inode, idx: u64) -> Result<(u64, std::sync::Arc<Vec<u32>>)> {
        if !self.node_dirty.is_empty() {
            let (start, run) = self.addrs_run_uncached(inode, idx)?;
            return Ok((start, std::sync::Arc::new(run)));
        }
        if let Some((ino, start, run)) = &*self.run_cache.borrow()
            && *ino == inode.ino
            && idx >= *start
            && idx < start + run.len() as u64
        {
            return Ok((*start, run.clone()));
        }
        let (start, run) = self.addrs_run_uncached(inode, idx)?;
        let run = std::sync::Arc::new(run);
        *self.run_cache.borrow_mut() = Some((inode.ino, start, run.clone()));
        Ok((start, run))
    }

    fn addrs_run_uncached(&self, inode: &Inode, idx: u64) -> Result<(u64, Vec<u32>)> {
        let g = &self.g;
        if inode.flags & FL_DEVICE_ALIAS != 0 {
            let (fofs, blk, len) = inode.ext();
            let mut v = vec![NULL_ADDR; 1];
            if idx >= u64::from(fofs) && idx < u64::from(fofs) + u64::from(len) {
                v[0] = blk + (idx - u64::from(fofs)) as u32;
            }
            return Ok((idx, v));
        }
        let api = inode.addrs_per_inode(g) as u64;
        let apb = inode.addrs_per_block(g) as u64;
        let npb = g.nids_per_block() as u64;
        if idx < api {
            let v = (0..api as usize).map(|i| inode.addr(i)).collect();
            return Ok((0, v));
        }
        let rel = idx - api;
        let hole = |start: u64, len: u64| -> Result<(u64, Vec<u32>)> {
            // Holes larger than one direct node are given a direct node at
            // a time, so the result stays small.
            let first = start + (idx - start) / apb * apb;
            let n = apb.min(start + len - first);
            Ok((first, vec![NULL_ADDR; n as usize]))
        };
        let Some((slot, levels, mut rel)) = address_tier(rel, apb, npb) else {
            return Err(FsError::Corrupt(
                "file block beyond the largest file".into(),
            ));
        };
        let base = idx - rel;
        let mut span = apb * npb.pow(levels - 1);
        let mut start = base;
        let mut nid = inode.i_nid(g, slot);
        for level in (1..=levels).rev() {
            if nid == 0 {
                return hole(start, span);
            }
            let b = self.child_node(inode.ino, nid)?;
            if level == 1 {
                let v = (0..apb as usize).map(|i| le32(&b, 4 * i)).collect();
                return Ok((start, v));
            }
            span /= npb;
            let k = rel / span;
            rel %= span;
            start += k * span;
            nid = le32(&b, 4 * k as usize);
        }
        unreachable!()
    }
}

/// A parsed inode (the whole node block is kept).
#[derive(Clone, Debug)]
pub struct Inode {
    pub ino: u32,
    pub raw: Vec<u8>,
    pub mode: u16,
    pub advise: u8,
    pub inline: u8,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub size: u64,
    pub depth: u32,
    pub xattr_nid: u32,
    pub flags: u32,
    pub dir_level: u8,
    /// Bytes of extra attributes (0 without them).
    pub extra: usize,
    /// Inline xattr area, in 4-byte words.
    pub inline_xattr: usize,
    /// log2 of the cluster size when the file is compressed.
    pub cluster_log: Option<u32>,
}

impl Inode {
    pub fn parse(g: &Geo, ino: u32, raw: Vec<u8>) -> Result<Inode> {
        let inline = raw[3];
        let extra = if inline & EXTRA_ATTR != 0 {
            let n = usize::from(le16(&raw, I_EXTRA));
            if !(4..=TOTAL_EXTRA_ATTR_SIZE).contains(&n) || n % 4 != 0 {
                return Err(FsError::Corrupt(format!(
                    "inode {ino}: bad extra attribute size {n}"
                )));
            }
            n
        } else {
            0
        };
        let inline_xattr = if g.has(F_FLEXIBLE_INLINE_XATTR) && extra >= 4 {
            usize::from(le16(&raw, I_EXTRA + 2))
        } else if inline & (INLINE_XATTR | INLINE_DENTRY) != 0 {
            DEFAULT_INLINE_XATTR_ADDRS
        } else {
            0
        };
        if inline_xattr + extra / 4 + 1 > g.def_addrs_per_inode {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: bad inline xattr size"
            )));
        }
        let mode = le16(&raw, 0);
        let flags = le32(&raw, 80);
        let cluster_log = if mode & 0xF000 == 0x8000 && flags & FL_COMPR != 0 {
            if extra < TOTAL_EXTRA_ATTR_SIZE {
                return Err(FsError::Corrupt(format!(
                    "inode {ino}: compressed without compression attributes"
                )));
            }
            let l = u32::from(raw[393]);
            if !(2..=8).contains(&l) {
                return Err(FsError::Corrupt(format!("inode {ino}: bad cluster size")));
            }
            Some(l)
        } else {
            None
        };
        Ok(Inode {
            ino,
            mode,
            advise: raw[2],
            inline,
            uid: le32(&raw, 4),
            gid: le32(&raw, 8),
            links: le32(&raw, 12),
            size: le64(&raw, 16),
            depth: le32(&raw, 72),
            xattr_nid: le32(&raw, 76),
            flags,
            dir_level: raw[347],
            extra,
            inline_xattr,
            cluster_log,
            raw,
        })
    }

    pub fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
    pub fn is_reg(&self) -> bool {
        self.mode & 0xF000 == 0x8000
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & 0xF000 == 0xA000
    }
    pub fn encrypted(&self) -> bool {
        self.advise & ADVISE_ENCRYPT != 0
    }

    /// Address slots of the inode (data block pointers).
    pub fn addrs_per_inode(&self, g: &Geo) -> usize {
        let n = g.def_addrs_per_inode - self.extra / 4 - self.inline_xattr;
        match self.cluster_log {
            Some(l) => n >> l << l,
            None => n,
        }
    }
    pub fn addrs_per_block(&self, g: &Geo) -> usize {
        match self.cluster_log {
            Some(l) => g.addrs_per_block >> l << l,
            None => g.addrs_per_block,
        }
    }
    /// Byte offset of data address slot 0.
    pub fn addr_at(&self) -> usize {
        I_EXTRA + self.extra
    }
    pub fn addr(&self, i: usize) -> u32 {
        le32(&self.raw, self.addr_at() + 4 * i)
    }
    pub fn i_nid(&self, g: &Geo, k: usize) -> u32 {
        le32(&self.raw, g.i_nid() + 4 * k)
    }
    /// Bytes of inline data the inode holds at most.
    pub fn max_inline(&self, g: &Geo) -> usize {
        4 * (g.def_addrs_per_inode - self.extra / 4 - self.inline_xattr - 1)
    }
    /// Byte range of the inline data (or inline dentries).
    pub fn inline_span(&self, g: &Geo) -> (usize, usize) {
        let at = self.addr_at() + 4;
        (at, at + self.max_inline(g))
    }
    /// Byte range of the inline xattrs, when the inode has them.
    pub fn inline_xattr_span(&self, g: &Geo) -> Option<(usize, usize)> {
        if self.inline & INLINE_XATTR == 0 || self.inline_xattr == 0 {
            return None;
        }
        let end = I_EXTRA + 4 * g.def_addrs_per_inode;
        Some((end - 4 * self.inline_xattr, end))
    }
    /// The largest-extent cache: (file block, address, length).
    pub fn ext(&self) -> (u32, u32, u32) {
        (
            le32(&self.raw, I_EXT_ADDR),
            le32(&self.raw, 352),
            le32(&self.raw, 356),
        )
    }
    /// (algorithm, log cluster size, compress flag).
    pub fn compression(&self) -> (u8, u32, u16) {
        (
            self.raw[392],
            u32::from(self.raw[393]),
            le16(&self.raw, 394),
        )
    }
}

// ---- extended attributes ---------------------------------------------------

pub const XATTR_MAGIC: u32 = 0xF2F5_2011;
pub const XATTR_HEADER: usize = 24;

/// Name prefixes by on-disk index.
pub const XATTR_PREFIXES: &[(u8, &str)] = &[
    (1, "user."),
    (2, "system.posix_acl_access"),
    (3, "system.posix_acl_default"),
    (4, "trusted."),
    (5, "lustre."),
    (6, "security."),
    (7, "system."),
    (9, "encryption."),
    (11, "verity."),
];

/// One stored attribute: (index, name, value).
pub type Xattr = (u8, Vec<u8>, Vec<u8>);

pub fn xattr_full_name(index: u8, name: &[u8]) -> String {
    let prefix = XATTR_PREFIXES
        .iter()
        .find(|p| p.0 == index)
        .map_or("unknown.", |p| p.1);
    format!("{prefix}{}", String::from_utf8_lossy(name))
}

impl Vol {
    /// The whole attribute space of an inode: the inline part followed by
    /// the xattr node (without its footer), as the kernel joins them.
    pub fn xattr_space(&self, inode: &Inode) -> Result<Vec<u8>> {
        let mut space = Vec::new();
        if let Some((a, b)) = inode.inline_xattr_span(&self.g) {
            space.extend_from_slice(&inode.raw[a..b]);
        }
        if inode.xattr_nid != 0 {
            let b = self.child_node(inode.ino, inode.xattr_nid)?;
            space.extend_from_slice(&b[..self.g.footer()]);
        }
        Ok(space)
    }

    pub fn xattrs(&self, inode: &Inode) -> Result<Vec<Xattr>> {
        let space = self.xattr_space(inode)?;
        parse_xattrs(&space, inode.ino)
    }
}

pub fn parse_xattrs(space: &[u8], ino: u32) -> Result<Vec<Xattr>> {
    let mut out = Vec::new();
    if space.len() < XATTR_HEADER + 4 {
        return Ok(out);
    }
    let magic = le32(space, 0);
    if magic == 0 {
        // Never written: no attributes.
        return Ok(out);
    }
    if magic != XATTR_MAGIC {
        return Err(FsError::Corrupt(format!("inode {ino}: bad xattr magic")));
    }
    let mut at = XATTR_HEADER;
    while at + 4 <= space.len() && le32(space, at) != 0 {
        let index = space[at];
        let nlen = usize::from(space[at + 1]);
        let vlen = usize::from(le16(space, at + 2));
        let end = at + 4 + nlen + vlen;
        if end > space.len() {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: xattr entry overflows"
            )));
        }
        let name = space[at + 4..at + 4 + nlen].to_vec();
        let value = space[at + 4 + nlen..end].to_vec();
        out.push((index, name, value));
        at = (end + 3) & !3;
    }
    Ok(out)
}

/// Lays attributes out in an attribute space of `len` bytes. `None` when they
/// do not fit (the four zero bytes that end the list included).
pub fn build_xattrs(all: &[Xattr], len: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; len];
    if all.is_empty() {
        return Some(b);
    }
    if len < XATTR_HEADER + 4 {
        return None;
    }
    put32(&mut b, 0, XATTR_MAGIC);
    put32(&mut b, 4, 1);
    let mut at = XATTR_HEADER;
    for (index, name, value) in all {
        let end = at + 4 + name.len() + value.len();
        if (end + 3) & !3 > len - 4 {
            return None;
        }
        b[at] = *index;
        b[at + 1] = name.len() as u8;
        put16(&mut b, at + 2, value.len() as u16);
        b[at + 4..at + 4 + name.len()].copy_from_slice(name);
        b[at + 4 + name.len()..end].copy_from_slice(value);
        at = (end + 3) & !3;
    }
    Some(b)
}

/// Walks `path` from `root`; `read` loads an inode and `find` looks a name up
/// in a folder (by stored names or by the decrypted ones). Returns the inode
/// reached and the last component.
pub(crate) fn resolve_with(
    root: u32,
    path: &str,
    read: impl Fn(u32) -> Result<Inode>,
    find: impl Fn(&Inode, &str) -> Result<Option<u32>>,
) -> Result<(u32, String)> {
    let parts = crate::fs_core::split_path(path)?;
    let mut ino = root;
    for (i, name) in parts.iter().enumerate() {
        let dir = read(ino)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(parts[..i].join("/")));
        }
        ino = find(&dir, name)?.ok_or_else(|| FsError::NotFound(path.into()))?;
    }
    Ok((ino, parts.last().cloned().unwrap_or_default()))
}

/// The index, among the blocks counted from the end of the inode's own
/// addresses, of the first block that the node at offset `nofs` (a direct
/// node, 1 or more) maps: the inverse of `address_tier`.
pub(crate) fn direct_node_start(nofs: u64, apb: u64, npb: u64) -> u64 {
    let indirect = 2 * npb + 4;
    if nofs <= 2 {
        (nofs - 1) * apb
    } else if nofs <= indirect {
        (nofs - 2 - (nofs - 4) / (npb + 1)) * apb
    } else {
        (nofs - 5 - (nofs - indirect - 3) / (npb + 1)) * apb
    }
}

/// Which tier of the address tree holds block `rel` (counted from the end of
/// the inode's own addresses): the slot of `i_nid`, the levels of node
/// blocks below it, and `rel` made relative to the start of that tier.
/// Two direct nodes, two indirect, one double indirect.
pub(crate) fn address_tier(rel: u64, apb: u64, npb: u64) -> Option<(usize, u32, u64)> {
    let d = 2 * apb;
    let ind = apb * npb;
    if rel < apb {
        Some((0, 1, rel))
    } else if rel < d {
        Some((1, 1, rel - apb))
    } else if rel < d + ind {
        Some((2, 2, rel - d))
    } else if rel < d + 2 * ind {
        Some((3, 2, rel - d - ind))
    } else if rel < d + 2 * ind + ind * npb {
        Some((4, 3, rel - d - 2 * ind))
    } else {
        None
    }
}
