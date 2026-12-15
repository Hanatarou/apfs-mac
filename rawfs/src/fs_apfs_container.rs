//! The APFS container: the latest valid checkpoint (superblock, checkpoint
//! map and ephemeral objects, all checksum-verified), physical and virtual
//! B-tree lookups, and the object maps.

#![allow(clippy::type_complexity, clippy::needless_range_loop)]

use super::obj::*;
use crate::crypto::Xts;
use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub(crate) const NX_MAGIC: &[u8; 4] = b"NXSB";
pub(crate) const APFS_MAGIC: &[u8; 4] = b"APSB";
/// nx_incompatible_features bits.
pub(crate) const NX_INCOMPAT_VERSION1: u64 = 1;
pub(crate) const NX_INCOMPAT_VERSION2: u64 = 2;
pub(crate) const NX_INCOMPAT_FUSION: u64 = 0x100;
/// Byte address where the tier 2 device of a Fusion container starts.
pub(crate) const FUSION_TIER2_BYTE_ADDR: u64 = 0x4000_0000_0000_0000;
/// Largest number of checkpoint map blocks and ephemeral objects read.
const MAX_EPHEMERAL: usize = 4096;
/// Most B-tree levels followed.
pub(crate) const MAX_DEPTH: usize = 12;
/// Blocks kept by the read cache.
const CACHE_BLOCKS: usize = 4096;

/// Flags carried by the block addresses the volume's object map hands out
/// (never by an address on disk, which stays far below bit 56 apart from the
/// tier 2 flag at bit 62): the block is encrypted with the volume key in the
/// given slot (tweak: the block address), and/or it is a B-tree node of a
/// sealed volume that has no object header (no checksum to verify).
pub(crate) const ADDR_ENC: u64 = 1 << 63;
pub(crate) const ADDR_NOHDR: u64 = 1 << 61;
const ADDR_SLOT_SHIFT: u32 = 56;
const ADDR_SLOT_MASK: u64 = 0x1f << ADDR_SLOT_SHIFT;
/// Most volumes whose keys one container can hold at a time.
pub(crate) const MAX_KEY_SLOTS: usize = 31;

/// The disk address inside a flagged address.
pub(crate) fn plain_addr(a: u64) -> u64 {
    a & !(ADDR_ENC | ADDR_NOHDR | ADDR_SLOT_MASK)
}

/// Adds the flags to a disk address (an address that already uses those bits
/// cannot be flagged: it is damaged).
pub(crate) fn flag_addr(paddr: u64, slot: Option<usize>, nohdr: bool) -> Result<u64> {
    if paddr & (ADDR_ENC | ADDR_NOHDR | ADDR_SLOT_MASK) != 0 {
        return Err(corrupt(format!("block address {paddr:#x} out of range")));
    }
    let mut a = paddr;
    if let Some(s) = slot {
        a |= ADDR_ENC | ((s as u64) << ADDR_SLOT_SHIFT);
    }
    if nohdr {
        a |= ADDR_NOHDR;
    }
    Ok(a)
}

/// One ephemeral object of the checkpoint, as its mapping describes it.
#[derive(Clone)]
pub(crate) struct Ephemeral {
    pub otype: u32,
    pub subtype: u32,
    pub fs_oid: u64,
    pub oid: u64,
    pub data: Vec<u8>,
}

/// The second device of a Fusion container (the slow tier).
pub(crate) struct Tier2 {
    pub src: Box<dyn DiskSource>,
    pub base: u64,
    pub blocks: u64,
}

pub(crate) struct Container {
    pub src: Box<dyn DiskSource>,
    /// Fusion containers: the tier 2 device. Its blocks are addressed from
    /// `tier2_first`.
    pub tier2: Option<Tier2>,
    /// Blocks of the main device (all of them when there is no tier 2).
    pub main_blocks: u64,
    pub base: u64,
    pub bs: usize,
    pub block_count: u64,
    /// The superblock of the checkpoint in use.
    pub nxsb: Vec<u8>,
    pub xid: u64,
    /// Ephemeral objects of that checkpoint.
    pub eph: Vec<Ephemeral>,
    /// Root of the container object map tree.
    pub omap_tree: u64,
    /// A newer checkpoint superblock exists but could not be used.
    pub fell_back: Option<String>,
    /// Block zero does not hold the latest checkpoint (unclean unmount).
    pub unclean: bool,
    /// The source is shorter than the container.
    pub short: bool,
    /// Volume keys given by the user: (volume UUID, AES-XTS key). A slot is
    /// never reused; the keys are wiped when the container is dropped.
    keys: Mutex<Vec<([u8; 16], Arc<Xts>)>>,
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
}

impl Drop for Container {
    fn drop(&mut self) {
        // The decrypted blocks of the cache do not outlive the keys.
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        for (a, mut b) in c.drain() {
            if a & (ADDR_ENC | ADDR_NOHDR) != 0
                && let Some(v) = Arc::get_mut(&mut b)
            {
                crate::crypto::wipe(v);
            }
        }
        self.keys.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl Container {
    /// First block address of the tier 2 device (a Fusion container).
    pub fn tier2_first(&self) -> u64 {
        FUSION_TIER2_BYTE_ADDR / self.bs as u64
    }

    /// The device and the byte offset of `n` blocks at `paddr`.
    pub fn locate(&self, paddr: u64, n: u64) -> Result<(&dyn DiskSource, u64)> {
        if let Some(t) = &self.tier2
            && paddr >= self.tier2_first()
        {
            let idx = paddr - self.tier2_first();
            if idx.saturating_add(n) > t.blocks {
                return Err(corrupt(format!("block {paddr:#x} outside the tier 2 device")));
            }
            return Ok((&*t.src, t.base + idx * self.bs as u64));
        }
        if paddr.saturating_add(n) > self.main_blocks {
            return Err(corrupt(format!("block {paddr:#x} outside the container")));
        }
        Ok((&*self.src, self.base + paddr * self.bs as u64))
    }

    /// Reads `n` blocks at `paddr`.
    pub fn read_blocks(&self, paddr: u64, n: usize) -> Result<Vec<u8>> {
        let (dev, off) = self.locate(paddr, n as u64)?;
        let mut b = vec![0u8; n * self.bs];
        read_exact(dev, off, &mut b)?;
        Ok(b)
    }

    /// The slot of the key held for the volume with this UUID.
    pub fn key_slot(&self, uuid: &[u8; 16]) -> Option<usize> {
        let k = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        k.iter().position(|(u, _)| u == uuid)
    }

    /// The AES-XTS key of a slot.
    pub fn xts(&self, slot: usize) -> Option<Arc<Xts>> {
        let k = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        k.get(slot).map(|(_, x)| x.clone())
    }

    /// Keeps the 32 byte AES-XTS key of the volume with this UUID; returns
    /// its slot (the same slot when the volume already has a key).
    pub fn add_key(&self, uuid: [u8; 16], key: &[u8]) -> Result<usize> {
        let x = Xts::new(key).map_err(|_| corrupt("volume key length"))?;
        let mut k = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = k.iter().position(|(u, _)| *u == uuid) {
            k[i].1 = Arc::new(x);
            return Ok(i);
        }
        if k.len() >= MAX_KEY_SLOTS {
            return Err(FsError::Unsupported("too many unlocked volumes".into()));
        }
        k.push((uuid, Arc::new(x)));
        Ok(k.len() - 1)
    }

    /// Reads a block through the cache. A flagged address (see [`ADDR_ENC`])
    /// is decrypted first.
    pub fn block(&self, addr: u64) -> Result<Arc<Vec<u8>>> {
        if let Some(b) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
        {
            return Ok(b.clone());
        }
        let paddr = plain_addr(addr);
        let mut raw = self.read_blocks(paddr, 1)?;
        if addr & ADDR_ENC != 0 {
            let slot = ((addr & ADDR_SLOT_MASK) >> ADDR_SLOT_SHIFT) as usize;
            let x = self
                .xts(slot)
                .ok_or_else(|| FsError::Unsupported("the volume is locked".into()))?;
            super::crypt::decrypt_units(
                &x,
                paddr.wrapping_mul((self.bs / super::crypt::XTS_UNIT) as u64),
                &mut raw,
            )?;
        }
        if addr & ADDR_NOHDR != 0 {
            raw = normalize_nohdr(raw)?;
        }
        let b = Arc::new(raw);
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= CACHE_BLOCKS {
            c.clear();
        }
        c.insert(addr, b.clone());
        Ok(b)
    }

    /// Flushes both devices.
    pub fn flush_all(&self) -> std::io::Result<()> {
        self.src.flush()?;
        if let Some(t) = &self.tier2 {
            t.src.flush()?;
        }
        Ok(())
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Reads an object block and verifies its checksum and object id (a
    /// B-tree node flagged as having no header has neither).
    pub fn object(&self, addr: u64, oid: Option<u64>) -> Result<Arc<Vec<u8>>> {
        let b = self.block(addr)?;
        if addr & ADDR_NOHDR != 0 {
            return Ok(b);
        }
        let paddr = plain_addr(addr);
        if !checksum_ok(&b) {
            return Err(corrupt(format!(
                "bad checksum on object at block {paddr:#x}"
            )));
        }
        if let Some(oid) = oid
            && header(&b).oid != oid
        {
            return Err(corrupt(format!(
                "object at block {paddr:#x} is not object {oid:#x}"
            )));
        }
        Ok(b)
    }

    /// The ephemeral object with this id.
    pub fn ephemeral(&self, oid: u64) -> Option<&Ephemeral> {
        self.eph.iter().find(|e| e.oid == oid)
    }

    pub fn nx_u64(&self, off: usize) -> u64 {
        le64(&self.nxsb, off)
    }
    pub fn nx_u32(&self, off: usize) -> u32 {
        le32(&self.nxsb, off)
    }

    /// Looks `oid` up in an object map tree: the newest version not newer
    /// than `xid`. Returns (flags, size, paddr).
    pub fn omap_lookup(&self, tree: u64, oid: u64, xid: u64) -> Result<Option<(u32, u32, u64)>> {
        let mut target = [0u8; 16];
        put64(&mut target, 0, oid);
        put64(&mut target, 8, xid);
        let cmp = |k: &[u8]| omap_cmp(k, &target);
        let found = self.find_le(tree, &|o| Ok(o), &cmp)?;
        Ok(found.and_then(|(k, v)| {
            if le64(&k, 0) == oid && v.len() >= 16 {
                Some((le32(&v, 0), le32(&v, 4), le64(&v, 8)))
            } else {
                None
            }
        }))
    }

    /// The last record of a B-tree whose key is <= the target (`cmp` tells
    /// how a key compares with it). `resolve` maps child ids to blocks.
    pub fn find_le(
        &self,
        root: u64,
        resolve: &dyn Fn(u64) -> Result<u64>,
        cmp: &dyn Fn(&[u8]) -> Ordering,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut oid = root;
        for _ in 0..MAX_DEPTH {
            let paddr = resolve(oid)?;
            let b = self.object(paddr, Some(oid))?;
            let n = parse_node_ro(&b)?;
            let Some(i) = last_le(&n, cmp) else {
                return Ok(None);
            };
            if n.is_leaf() {
                return Ok(Some((n.key(i).to_vec(), n.val(i).to_vec())));
            }
            oid = child_oid(&n, i, root);
        }
        Err(corrupt("B-tree too deep"))
    }

    /// Visits, in order, the records whose keys are >= the start (`cmp`
    /// compares a key with the start) until `visit` returns false.
    pub fn scan(
        &self,
        root: u64,
        resolve: &dyn Fn(u64) -> Result<u64>,
        cmp: &dyn Fn(&[u8]) -> Ordering,
        visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        self.scan_node(root, root, resolve, cmp, visit, 0).map(|_| ())
    }

    fn scan_node(
        &self,
        root: u64,
        oid: u64,
        resolve: &dyn Fn(u64) -> Result<u64>,
        cmp: &dyn Fn(&[u8]) -> Ordering,
        visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>,
        depth: usize,
    ) -> Result<bool> {
        if depth > MAX_DEPTH {
            return Err(corrupt("B-tree too deep"));
        }
        let paddr = resolve(oid)?;
        let b = self.object(paddr, Some(oid))?;
        let n = parse_node_ro(&b)?;
        if n.is_leaf() {
            let first = n
                .recs
                .iter()
                .enumerate()
                .position(|(i, _)| cmp(n.key(i)) != Ordering::Less)
                .unwrap_or(n.recs.len());
            for i in first..n.recs.len() {
                if !visit(n.key(i), n.val(i))? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let start = last_le(&n, cmp).unwrap_or(0);
        for i in start..n.recs.len() {
            if !self.scan_node(root, child_oid(&n, i, root), resolve, cmp, visit, depth + 1)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The id of the child an index record names. In the hashed index nodes of
/// a sealed volume the stored id is relative to the id of the tree's root.
fn child_oid(n: &NodeView<'_>, i: usize, root: u64) -> u64 {
    if n.flags & BTNODE_HASHED != 0 {
        n.child(i).wrapping_add(root)
    } else {
        n.child(i)
    }
}

/// A B-tree node of a sealed volume that is flagged as having no object
/// header. Its fields are laid out either like any node (the flag only
/// meaning there is no checksum to verify) or without the 32 byte header in
/// front; the one that parses is used, and a node without a header is
/// returned with 32 zero bytes in front so every offset stays the same.
fn normalize_nohdr(raw: Vec<u8>) -> Result<Vec<u8>> {
    let headerless = raw.len() > 2 && le16(&raw, 0) & BTNODE_NOHEADER != 0;
    let shifted = |r: &[u8]| {
        let mut v = vec![0u8; 32];
        v.extend_from_slice(r);
        v
    };
    if headerless {
        let v = shifted(&raw);
        if parse_node_ro(&v).is_ok() {
            return Ok(v);
        }
    }
    if parse_node_ro(&raw).is_ok() {
        return Ok(raw);
    }
    let v = shifted(&raw);
    if parse_node_ro(&v).is_ok() {
        return Ok(v);
    }
    Err(corrupt("B-tree node of a sealed volume cannot be read"))
}

pub(crate) fn read_exact(src: &dyn DiskSource, off: u64, buf: &mut [u8]) -> Result<()> {
    crate::disk::read_exact_at(src, off, buf).map_err(|e| {
        crate::fs_core::eof_or(e, || FsError::BadImage("the container is cut short".into()))
    })
}


/// Opens a container; a Fusion container also needs its tier 2 device.
pub(crate) fn open_with(
    src: Box<dyn DiskSource>,
    base: u64,
    tier2: Option<(Box<dyn DiskSource>, u64)>,
) -> Result<Container> {
    let mut b0 = vec![0u8; 4096];
    read_exact(&*src, base, &mut b0)?;
    if &b0[32..36] != NX_MAGIC {
        return Err(FsError::BadImage("no APFS container superblock".into()));
    }
    let bs = le32(&b0, 0x24) as usize;
    if !(4096..=65536).contains(&bs) || !bs.is_power_of_two() {
        return Err(FsError::BadImage(format!("APFS block size {bs}")));
    }
    if bs != b0.len() {
        b0 = vec![0u8; bs];
        read_exact(&*src, base, &mut b0)?;
    }
    let fusion = le64(&b0, 0x40) & NX_INCOMPAT_FUSION != 0;
    let block_count = le64(&b0, 0x28);
    let tier2 = match (fusion, tier2) {
        (true, None) => {
            return Err(FsError::Unsupported(
                "this is a Fusion container: it needs its second (tier 2) device".into(),
            ));
        }
        (true, Some((t, tbase))) => {
            let blocks = t.size().unwrap_or(0).saturating_sub(tbase) / bs as u64;
            if blocks == 0 || blocks >= block_count {
                return Err(FsError::BadImage(
                    "the tier 2 device of a Fusion container is empty or too big".into(),
                ));
            }
            Some(Tier2 { src: t, base: tbase, blocks })
        }
        (false, _) => None,
    };
    let main_blocks = block_count - tier2.as_ref().map_or(0, |t| t.blocks);
    let size = src.size().unwrap_or(u64::MAX).saturating_sub(base);
    if block_count == 0 || block_count > (1 << 48) {
        return Err(FsError::BadImage(format!("APFS block count {block_count}")));
    }
    // A source a little short of the container is still read (the missing
    // tail is usually free space), but never written.
    let short = main_blocks.saturating_mul(bs as u64) > size;
    if short && size < main_blocks.saturating_mul(bs as u64) / 2 {
        return Err(FsError::BadImage(format!(
            "the container needs {} bytes, the source has {}",
            main_blocks.saturating_mul(bs as u64),
            size
        )));
    }
    let mut c = Container {
        src,
        tier2,
        main_blocks,
        base,
        bs,
        block_count,
        nxsb: b0.clone(),
        xid: 0,
        eph: Vec::new(),
        omap_tree: 0,
        fell_back: None,
        unclean: false,
        short,
        keys: Mutex::new(Vec::new()),
        cache: Mutex::new(HashMap::new()),
    };
    let desc_blocks = le32(&b0, 0x68);
    if desc_blocks & 0x8000_0000 != 0 {
        return Err(FsError::Unsupported(
            "checkpoint descriptor area stored as a B-tree".into(),
        ));
    }
    let desc_base = le64(&b0, 0x70);
    let desc_blocks = u64::from(desc_blocks);
    if desc_blocks == 0 || desc_base.saturating_add(desc_blocks) > main_blocks {
        return Err(corrupt("checkpoint descriptor area outside the container"));
    }
    let mut cands: Vec<(u64, u64, Vec<u8>)> = Vec::new();
    for i in 0..desc_blocks {
        let Ok(b) = c.read_blocks(desc_base + i, 1) else {
            continue;
        };
        let h = header(&b);
        if &b[32..36] == NX_MAGIC && h.otype & OBJ_TYPE_MASK == OBJ_NX_SUPERBLOCK && checksum_ok(&b)
        {
            cands.push((h.xid, desc_base + i, b));
        }
    }
    cands.sort_by_key(|c| std::cmp::Reverse(c.0));
    let mut skipped: Vec<String> = Vec::new();
    for (xid, _, sb) in cands {
        match load_checkpoint(&c, &sb) {
            Ok((eph, omap_tree)) => {
                c.unclean = le64(&b0, 16) != xid;
                c.nxsb = sb;
                c.xid = xid;
                c.eph = eph;
                c.omap_tree = omap_tree;
                if !skipped.is_empty() {
                    c.fell_back = Some(skipped.join("; "));
                }
                return Ok(c);
            }
            Err(e) => skipped.push(format!("checkpoint {xid}: {e}")),
        }
    }
    Err(corrupt(if skipped.is_empty() {
        "no valid checkpoint superblock".to_string()
    } else {
        format!("no usable checkpoint ({})", skipped.join("; "))
    }))
}

/// Reads the checkpoint map and ephemeral objects of a checkpoint and the
/// container object map, verifying them all.
fn load_checkpoint(c: &Container, sb: &[u8]) -> Result<(Vec<Ephemeral>, u64)> {
    if le32(sb, 0x24) as usize != c.bs || le64(sb, 0x28) != c.block_count {
        return Err(corrupt("geometry differs from block zero"));
    }
    if (le64(sb, 0x40) & NX_INCOMPAT_FUSION != 0) != c.tier2.is_some() {
        return Err(corrupt("the Fusion flag differs from block zero"));
    }
    let xid = header(sb).xid;
    let desc_base = le64(sb, 0x70);
    let desc_blocks = u64::from(le32(sb, 0x68));
    let data_base = le64(sb, 0x78);
    let data_blocks = u64::from(le32(sb, 0x6c));
    let desc_index = u64::from(le32(sb, 0x88));
    let desc_len = u64::from(le32(sb, 0x8c));
    if desc_blocks == 0 || desc_len == 0 || desc_len > desc_blocks || desc_index >= desc_blocks {
        return Err(corrupt("checkpoint descriptor indexes"));
    }
    if data_blocks == 0 || data_base.saturating_add(data_blocks) > c.block_count {
        return Err(corrupt("checkpoint data area outside the container"));
    }
    let mut eph = Vec::new();
    // Every block of the checkpoint but the last (the superblock) is a map.
    for i in 0..desc_len - 1 {
        let bno = desc_base + (desc_index + i) % desc_blocks;
        let m = c.read_blocks(bno, 1)?;
        let h = header(&m);
        if !checksum_ok(&m) || h.otype & OBJ_TYPE_MASK != OBJ_CHECKPOINT_MAP || h.xid != xid {
            return Err(corrupt("bad checkpoint map"));
        }
        let count = le32(&m, 0x24) as usize;
        if 0x28 + count * 0x28 > m.len() {
            return Err(corrupt("checkpoint map overflows its block"));
        }
        for j in 0..count {
            let e = 0x28 + j * 0x28;
            let size = le32(&m, e + 8) as usize;
            let paddr = le64(&m, e + 0x20);
            if size == 0 || !size.is_multiple_of(c.bs) || size > 64 * c.bs {
                return Err(corrupt("ephemeral object size"));
            }
            if paddr < data_base || paddr >= data_base + data_blocks {
                return Err(corrupt("ephemeral object outside the data area"));
            }
            // Objects may wrap around the end of the ring.
            let mut data = Vec::with_capacity(size);
            let mut at = paddr - data_base;
            for _ in 0..size / c.bs {
                data.extend_from_slice(&c.read_blocks(data_base + at, 1)?);
                at = (at + 1) % data_blocks;
            }
            let oid = le64(&m, e + 0x18);
            let oh = header(&data);
            if !checksum_ok(&data) || oh.oid != oid || oh.xid > xid {
                return Err(corrupt(format!("bad ephemeral object {oid:#x}")));
            }
            eph.push(Ephemeral {
                otype: le32(&m, e),
                subtype: le32(&m, e + 4),
                fs_oid: le64(&m, e + 0x10),
                oid,
                data,
            });
            if eph.len() > MAX_EPHEMERAL {
                return Err(corrupt("too many ephemeral objects"));
            }
        }
        let last = le32(&m, 0x20) & 1 != 0;
        if last != (i + 2 == desc_len) {
            return Err(corrupt("checkpoint map chain"));
        }
    }
    let omap_oid = le64(sb, 0xa0);
    if omap_oid >= c.block_count {
        return Err(corrupt("container object map outside the container"));
    }
    let om = c.read_blocks(omap_oid, 1)?;
    let oh = header(&om);
    if !checksum_ok(&om) || oh.otype & OBJ_TYPE_MASK != OBJ_OMAP || oh.oid != omap_oid {
        return Err(corrupt("invalid container object map"));
    }
    let tree = le64(&om, 0x30);
    if tree >= c.block_count {
        return Err(corrupt("invalid container object map tree"));
    }
    let root = c.read_blocks(tree, 1)?;
    if !checksum_ok(&root) || header(&root).oid != tree {
        return Err(corrupt("invalid container object map tree"));
    }
    // The spaceman must be among the ephemeral objects.
    let sm = le64(sb, 0x98);
    if !eph
        .iter()
        .any(|e| e.oid == sm && e.otype & OBJ_TYPE_MASK == OBJ_SPACEMAN)
    {
        return Err(corrupt("space manager missing from the checkpoint"));
    }
    Ok((eph, tree))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flagged_addresses_round_trip_and_damaged_ones_are_refused() {
        let tier2 = FUSION_TIER2_BYTE_ADDR + 77;
        for p in [0u64, 5, 0xffff_ffff, tier2] {
            for slot in [None, Some(0usize), Some(MAX_KEY_SLOTS - 1)] {
                for nohdr in [false, true] {
                    let a = flag_addr(p, slot, nohdr).unwrap();
                    assert_eq!(plain_addr(a), p);
                    assert_eq!(a & ADDR_ENC != 0, slot.is_some());
                    assert_eq!(a & ADDR_NOHDR != 0, nohdr);
                    if let Some(s) = slot {
                        assert_eq!(((a & ADDR_SLOT_MASK) >> ADDR_SLOT_SHIFT) as usize, s);
                    }
                }
            }
        }
        assert_eq!(flag_addr(9, None, false).unwrap(), 9);
        assert!(flag_addr(1 << 60, None, false).is_err());
        assert!(flag_addr(ADDR_ENC | 1, None, false).is_err());
    }

    #[test]
    fn a_node_without_a_header_is_found_in_either_layout() {
        // a minimal empty root leaf, laid out with the 32 byte header
        let bs = 4096usize;
        let mut with = vec![0u8; bs];
        put16(&mut with, 0x20, BTNODE_ROOT | BTNODE_LEAF | BTNODE_NOHEADER);
        put16(&mut with, 0x22, 0);
        put32(&mut with, 0x24, 0);
        put16(&mut with, 0x2a, 0x10);
        assert!(parse_node_ro(&with).is_ok());
        assert_eq!(normalize_nohdr(with.clone()).unwrap(), with);
        // the same node as it is stored without the header: 32 bytes shorter
        // at the front, so the root info stays at the end
        let mut without = with[32..].to_vec();
        without.extend_from_slice(&[0u8; 32]);
        let fixed = normalize_nohdr(without.clone()).unwrap();
        assert_eq!(fixed.len(), without.len() + 32);
        assert_eq!(&fixed[32..], &without[..]);
        assert!(parse_node_ro(&fixed).is_ok());
        // garbage is an error
        assert!(normalize_nohdr(vec![0xffu8; bs]).is_err());
    }
}
