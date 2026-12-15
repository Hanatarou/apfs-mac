//! The APFS writer: one copy-on-write transaction per operation.
//!
//! A transaction loads the trees it changes (file-system tree, volume and
//! container object maps, extent reference tree) as [`MemTree`]s, allocates
//! only blocks that are free in the checkpoint on disk, and at commit:
//! writes every changed node to new blocks, updates the object maps, writes
//! a new volume superblock, rewrites the changed space-manager bitmaps and
//! chunk-info blocks in the internal pool, and then writes a new checkpoint
//! (ephemeral objects, checkpoint map, and last the container superblock in
//! the next descriptor slot). Until that last block is written the previous
//! checkpoint is intact and untouched; after it, the new one is complete.
//! Blocks freed by the transaction become free in the new checkpoint only.

#![allow(clippy::type_complexity, clippy::needless_range_loop)]

use super::ApfsFs;
use super::btree::{Kind, MemTree};
use super::container::Container;
use super::obj::*;
use super::volume::{self, Volume};
use crate::fs_core::{FsError, Result};
use std::collections::{BTreeMap, HashSet};

/// Writer name stored in the volume's modified_by history.
const WRITER_ID: &[u8] = b"RawFSManager apfs";
/// Blocks kept free for the metadata of a commit.
pub(crate) const META_RESERVE: u64 = 256;

fn refuse(why: impl Into<String>) -> FsError {
    FsError::WriteRefused(format!("apfs: {}", why.into()))
}

fn no_space() -> FsError {
    refuse("not enough free space in the container")
}

const FEATURE_DEFRAG_PRERELEASE: u64 = 0x1;
const FEATURE_HARDLINK_MAP_RECORDS: u64 = 0x2;
/// Defrag, strict access times, system volume inode space: none changes
/// the records this writer makes.
const FEATURES_KNOWN: u64 = 0x1f;

/// Container-level checks: what makes every write unsafe.
pub(crate) fn check_writable(fs: &ApfsFs) -> std::result::Result<(), String> {
    match write_blocks(fs).into_iter().next() {
        Some(why) => Err(why),
        None => Ok(()),
    }
}

/// Every container-level reason the volume is not written (all of them).
pub(crate) fn write_blocks(fs: &ApfsFs) -> Vec<String> {
    let c = &fs.c;
    let mut out: Vec<String> = Vec::new();
    if c.short {
        out.push("the source is shorter than the container".into());
    }
    if c.src.size().is_err() {
        out.push("the source size is unknown".into());
    }
    if c.unclean {
        out.push(
            "the container was not unmounted cleanly (block zero is older than the \
                    newest checkpoint); mount and unmount it once, or check it with fsck_apfs"
                .into(),
        );
    }
    if let Some(why) = &c.fell_back {
        out.push(format!("the newest checkpoint is damaged ({why})"));
    }
    let incompat = c.nx_u64(0x40);
    if incompat & !(super::container::NX_INCOMPAT_VERSION2 | super::container::NX_INCOMPAT_FUSION) != 0 {
        out.push(format!("container incompatible features {incompat:#x}"));
    }
    if c.nx_u64(0x38) != 0 {
        out.push("container read-only compatible features are set".into());
    }
    if c.nx_u64(0x30) & !3 != 0 {
        out.push("unknown container features".into());
    }
    match c.ephemeral(c.nx_u64(0x98)) {
        None => out.push("space manager missing".into()),
        Some(sm) => {
            let d = &sm.data;
            if le32(d, 0x20) as usize != c.bs || u64::from(le32(d, 0x24)) != c.bs as u64 * 8 {
                out.push("unexpected space manager geometry".into());
            }
            if c.tier2.is_some() {
                // Fusion: data goes to the main device only. The tier 2 device, the
                // write-back cache and the middle tree are left as they are, so they
                // must be empty (nothing cached or moving between the tiers).
                if let Some(why) = fusion_refusal(c) {
                    out.push(why);
                }
                if le64(d, 0x30 + 0x30) != c.block_count - c.main_blocks {
                    out.push("space manager size of the tier 2 device differs from its device".into());
                }
            } else if le64(d, 0x30 + 0x30) != 0 {
                out.push("the container has a second (tier 2) device".into());
            }
            if le64(d, 0x30) != c.main_blocks {
                out.push("space manager size differs from the container".into());
            }
            let ip_bm_blocks = le32(d, 0xa0);
            if ip_bm_blocks == 0 || ip_bm_blocks > 64 {
                out.push("unexpected internal pool bitmaps".into());
            }
        }
    }
    if fs.vols.iter().all(|v| volume_refusal(c, v).is_some()) {
        let why = fs
            .vols
            .iter()
            .filter_map(|v| volume_refusal(c, v))
            .collect::<Vec<_>>()
            .join("; ");
        out.push(why);
    }
    let desc = u64::from(c.nx_u32(0x68));
    let data = u64::from(c.nx_u32(0x6c));
    if desc < 8 || data < 8 {
        out.push("checkpoint areas too small".into());
    }
    out
}

/// Fusion containers are written only when the write-back cache and the
/// middle tree hold nothing.
fn fusion_refusal(c: &Container) -> Option<String> {
    let mt = c.nx_u64(0x548);
    if mt != 0 {
        match c.object(mt, None) {
            Ok(b) => {
                if le32(&b, 0x24) != 0 {
                    return Some("the Fusion middle tree holds mappings".into());
                }
            }
            Err(_) => return Some("the Fusion middle tree cannot be read".into()),
        }
    }
    let wbc = c.nx_u64(0x550);
    if wbc != 0 {
        match c.ephemeral(wbc) {
            Some(e) if le64(&e.data, 0x28) == 0 && le64(&e.data, 0x30) == 0 => {}
            Some(_) => return Some("the Fusion write-back cache is not empty".into()),
            None => return Some("the Fusion write-back cache state is missing".into()),
        }
    }
    None
}

/// Why a volume cannot be written, if it cannot.
pub(crate) fn volume_refusal(c: &Container, v: &Volume) -> Option<String> {
    let sb = &v.sb;
    let n = &v.name;
    if let Some(why) = &v.unreadable {
        return Some(why.clone());
    }
    if v.encrypted {
        return Some(format!(
            "volume '{n}' is encrypted: it can be read with its passphrase but not written"
        ));
    }
    if v.sealed {
        return Some(format!(
            "volume '{n}' is a sealed system volume: it is read-only"
        ));
    }
    if v.is_snapshot {
        return Some("snapshots are read-only".into());
    }
    if let Some(why) = snapshot_refusal(c, v) {
        return Some(why);
    }
    let incompat = v.incompat;
    let ok = volume::INCOMPAT_CASE_INSENSITIVE | volume::INCOMPAT_NORMALIZATION_INSENSITIVE;
    if incompat & !ok != 0 {
        return Some(format!(
            "volume '{n}' uses incompatible features {:#x}",
            incompat & !ok
        ));
    }
    if le64(sb, 0x30) != 0 {
        return Some(format!("volume '{n}' has read-only compatible features"));
    }
    let features = le64(sb, 0x28);
    if features & FEATURE_HARDLINK_MAP_RECORDS == 0 || features & FEATURE_DEFRAG_PRERELEASE != 0 {
        return Some(format!(
            "volume '{n}' uses the pre-release format of macOS 10.12 (hard links without sibling maps)"
        ));
    }
    if features & !FEATURES_KNOWN != 0 {
        return Some(format!(
            "volume '{n}' uses unknown optional features {features:#x}"
        ));
    }
    if le64(sb, 0xa0) != 0 || le64(sb, 0xa8) != 0 {
        return Some(format!("volume '{n}' has a pending revert"));
    }
    if le64(sb, 0x3d0) != 0 {
        return Some(format!("volume '{n}' is being encrypted or decrypted"));
    }
    for (off, what) in [
        (0x400, "integrity metadata"),
        (0x408, "a file extent tree"),
        (0x430, "a document id tree"),
        (0x448, "a secondary root tree"),
    ] {
        if le64(sb, off) != 0 {
            return Some(format!("volume '{n}' has {what}"));
        }
    }
    // Extended snapshot metadata is a physical object that only names the
    // newest snapshot; it needs snapshots (which are preserved) and is kept.
    if le64(sb, 0x3e8) != 0 && v.snapshots.is_empty() {
        return Some(format!(
            "volume '{n}' has snapshot extended metadata without snapshots"
        ));
    }
    if le32(sb, 0x74) != OBJ_BTREE || le32(sb, 0x78) != (OBJ_PHYSICAL | OBJ_BTREE) {
        return Some(format!("volume '{n}' has unexpected tree types"));
    }
    if le64(sb, 0x108) & !(volume::FS_UNENCRYPTED | 0x40) != 0 {
        return Some(format!("volume '{n}' has flags {:#x}", le64(sb, 0x108)));
    }
    None
}

/// A volume with snapshots can be written when everything the snapshots
/// hold is accounted for: the preserving rules (object map records and
/// extent reference updates) rely on it.
fn snapshot_refusal(c: &Container, v: &Volume) -> Option<String> {
    let sb = &v.sb;
    let n = &v.name;
    let count = le64(sb, 0xd8);
    if count == 0 && v.snapshots.is_empty() {
        return None;
    }
    if count != v.snapshots.len() as u64 || v.snap_extrefs.len() != v.snapshots.len() {
        return Some(format!(
            "volume '{n}': {count} snapshots recorded but {} could be read",
            v.snapshots.len()
        ));
    }
    let live = le64(sb, 0x90);
    if v.snap_extrefs.contains(&live) || v.snap_extrefs.iter().any(|&e| e == 0) {
        return Some(format!(
            "volume '{n}' shares its extent reference tree with a snapshot"
        ));
    }
    let newest = v.snapshots.iter().map(|s| s.1).max().unwrap_or(0);
    match latest_snapshot_xid(c, v) {
        Some(x) if x == newest => None,
        _ => Some(format!(
            "volume '{n}': the object map does not record the newest snapshot"
        )),
    }
}

/// `om_most_recent_snap` of the volume's object map.
pub(crate) fn latest_snapshot_xid(c: &Container, v: &Volume) -> Option<u64> {
    let om = c.object(v.omap_oid, Some(v.omap_oid)).ok()?;
    (om.len() >= 0x48).then(|| le64(&om, 0x40))
}

// ======================= space manager =======================

struct Chunk {
    /// Index of the CIB and of the entry in it.
    cib: usize,
    entry: usize,
    /// 0 = main device, 1 = tier 2 of a Fusion container.
    dev: usize,
    addr: u64,
    blocks: u32,
    free: u32,
    bitmap_addr: u64,
    bitmap: Option<Vec<u8>>,
    dirty: bool,
}

/// Allocation state of a transaction.
pub(crate) struct Space {
    bs: usize,
    sm: Vec<u8>,
    /// CIB block numbers and contents.
    cibs: Vec<(u64, Vec<u8>)>,
    cib_dirty: Vec<bool>,
    /// Device and position (in that device's list) of each CIB.
    cib_at: Vec<(usize, usize)>,
    /// CAB block numbers and contents (empty when CIBs are listed inline),
    /// with the device and position of each.
    cabs: Vec<(u64, Vec<u8>)>,
    cab_at: Vec<(usize, usize)>,
    /// First block address of the tier 2 device (`u64::MAX` without one) and
    /// how many chunks the main device has (tier 2 chunks follow them).
    t2_first: u64,
    main_chunks: usize,
    chunks: Vec<Chunk>,
    /// Internal pool bitmaps (current contents) and whether changed.
    ip_bitmaps: Vec<Vec<u8>>,
    ip_dirty: Vec<bool>,
    ip_base: u64,
    ip_count: u64,
    /// Frees deferred to the commit (main device, internal pool).
    main_frees: Vec<(u64, u64)>,
    ip_frees: Vec<u64>,
    /// Blocks handed out and given back, per device.
    allocated: [u64; 2],
    freed: [u64; 2],
    free_count: [u64; 2],
    cursor: [usize; 2],
    /// Ephemeral objects replaced (Some) or dropped (None) at commit.
    pub eph_changes: Vec<(u64, Option<Vec<u8>>)>,
}

impl Space {
    pub fn load(c: &Container) -> Result<Space> {
        let bs = c.bs;
        let sm = c
            .ephemeral(c.nx_u64(0x98))
            .ok_or_else(|| corrupt("space manager missing"))?
            .data
            .clone();
        let chunks_per_cib = le32(&sm, 0x28) as usize;
        let ndev = if c.tier2.is_some() { 2 } else { 1 };
        let mut cibs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cib_at = Vec::new();
        let mut cabs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cab_at = Vec::new();
        let mut chunks = Vec::new();
        let mut main_chunks = 0;
        for dev in 0..ndev {
            // spaceman_device #dev: block count, chunk count, CIB count,
            // CAB count, free count, address offset.
            let d = 0x30 + 0x30 * dev;
            let cib_count = le32(&sm, d + 16) as usize;
            let cab_count = le32(&sm, d + 20) as usize;
            let addr_off = le32(&sm, d + 32) as usize;
            let mut cib_addrs = Vec::new();
            if cab_count == 0 {
                for i in 0..cib_count {
                    let o = addr_off + 8 * i;
                    if o + 8 > sm.len() {
                        return Err(corrupt("CIB address out of the space manager"));
                    }
                    cib_addrs.push(le64(&sm, o));
                }
            } else {
                for i in 0..cab_count {
                    let o = addr_off + 8 * i;
                    if o + 8 > sm.len() {
                        return Err(corrupt("CAB address out of the space manager"));
                    }
                    let a = le64(&sm, o);
                    let b = c.object(a, Some(a))?.to_vec();
                    let n = le32(&b, 0x24) as usize;
                    for j in 0..n {
                        cib_addrs.push(le64(&b, 0x28 + 8 * j));
                    }
                    cabs.push((a, b));
                    cab_at.push((dev, i));
                }
                if cib_addrs.len() != cib_count {
                    return Err(corrupt("CIB count differs from the CABs"));
                }
            }
            for (k, &a) in cib_addrs.iter().enumerate() {
                let b = c.object(a, Some(a))?.to_vec();
                if header(&b).otype & OBJ_TYPE_MASK != OBJ_SPACEMAN_CIB {
                    return Err(corrupt("bad chunk-info block"));
                }
                let n = le32(&b, 0x24) as usize;
                if n > chunks_per_cib || 0x28 + 32 * n > bs {
                    return Err(corrupt("chunk-info block overflows"));
                }
                let ci = cibs.len();
                for e in 0..n {
                    let o = 0x28 + 32 * e;
                    chunks.push(Chunk {
                        cib: ci,
                        entry: e,
                        dev,
                        // The chunk addresses of the tier 2 device count from
                        // its own start; its blocks are numbered from tier2_first.
                        addr: le64(&b, o + 8) + if dev == 1 { c.tier2_first() } else { 0 },
                        blocks: le32(&b, o + 16) & 0xfffff,
                        free: le32(&b, o + 20) & 0xfffff,
                        bitmap_addr: le64(&b, o + 24),
                        bitmap: None,
                        dirty: false,
                    });
                }
                cibs.push((a, b));
                cib_at.push((dev, k));
            }
            if dev == 0 {
                main_chunks = chunks.len();
            }
        }
        let ip_base = le64(&sm, 0xb0);
        let ip_count = le64(&sm, 0x98);
        let nbm = le32(&sm, 0xa0) as usize;
        let ring_base = le64(&sm, 0xa8);
        let ring_len = le32(&sm, 0xa4) as u64;
        let bmoff = le32(&sm, 0x148) as usize;
        let mut ip_bitmaps = Vec::new();
        for i in 0..nbm {
            let idx = u64::from(le16(&sm, bmoff + 2 * i));
            if idx >= ring_len {
                return Err(corrupt("internal pool bitmap index"));
            }
            ip_bitmaps.push(c.read_blocks(ring_base + idx, 1)?);
        }
        let free_count = [le64(&sm, 0x30 + 24), if ndev == 2 { le64(&sm, 0x60 + 24) } else { 0 }];
        Ok(Space {
            bs,
            cib_dirty: vec![false; cibs.len()],
            cibs,
            cib_at,
            cabs,
            cab_at,
            t2_first: if ndev == 2 { c.tier2_first() } else { u64::MAX },
            main_chunks,
            chunks,
            ip_dirty: vec![false; ip_bitmaps.len()],
            ip_bitmaps,
            ip_base,
            ip_count,
            main_frees: Vec::new(),
            ip_frees: Vec::new(),
            allocated: [0; 2],
            freed: [0; 2],
            free_count,
            sm,
            cursor: [0; 2],
            eph_changes: Vec::new(),
        })
        .and_then(|mut s| {
            s.drain_ip_queue(c)?;
            Ok(s)
        })
    }

    /// The chunk that holds block `b` (and where the block sits in it).
    fn chunk_of(&self, b: u64) -> Result<(usize, usize)> {
        let bpc = self.bs as u64 * 8;
        let ci = if b >= self.t2_first {
            self.main_chunks + ((b - self.t2_first) / bpc) as usize
        } else {
            (b / bpc) as usize
        };
        match self.chunks.get(ci) {
            Some(ch) if b >= ch.addr && b < ch.addr + u64::from(ch.blocks) => Ok((ci, (b - ch.addr) as usize)),
            _ => Err(corrupt("block outside every chunk")),
        }
    }

    /// Releases every block waiting in the internal pool's free queue.
    /// They were freed by transactions up to the newest checkpoint, which
    /// no longer uses them, and no older checkpoint is ever mounted again
    /// once a newer one is committed (writes are refused otherwise).
    fn drain_ip_queue(&mut self, c: &Container) -> Result<()> {
        const FQ_IP: usize = 0xc8;
        let count = le64(&self.sm, FQ_IP);
        if count == 0 {
            return Ok(());
        }
        let root = le64(&self.sm, FQ_IP + 8);
        let mut nodes = vec![root];
        let mut i = 0;
        let mut found = 0u64;
        let mut blocks = Vec::new();
        let mut root_raw = None;
        while i < nodes.len() {
            if nodes.len() > 4096 {
                return Err(corrupt("free queue too big"));
            }
            let oid = nodes[i];
            i += 1;
            let e = c
                .ephemeral(oid)
                .ok_or_else(|| corrupt("free queue node missing"))?;
            let n = parse_node(&e.data)?;
            if oid == root {
                root_raw = Some(e.data.clone());
            }
            for r in 0..n.recs.len() {
                if n.is_leaf() {
                    let k = n.key(r);
                    let v = n.val(r);
                    let len = if v.len() >= 8 { le64(v, 0) } else { 1 };
                    blocks.push((le64(k, 8), len));
                    found += len;
                } else {
                    nodes.push(n.child(r));
                }
            }
        }
        if found != count {
            return Err(corrupt("internal pool free queue count"));
        }
        for (start, len) in blocks {
            for b in start..start + len {
                self.ip_clear(b)?;
            }
        }
        // An empty root leaf replaces the tree.
        let mut r = root_raw.expect("root read first");
        let bs = self.bs;
        let toc = (bs - NODE_HEADER) / (16 + 8 + 4) * 4;
        put16(
            &mut r,
            0x20,
            BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE,
        );
        put16(&mut r, 0x22, 0);
        put32(&mut r, 0x24, 0);
        put16(&mut r, 0x28, 0);
        put16(&mut r, 0x2a, toc as u16);
        put16(&mut r, 0x2c, 0);
        put16(&mut r, 0x2e, (bs - NODE_HEADER - toc - INFO_SIZE) as u16);
        put16(&mut r, 0x30, BTOFF_INVALID);
        put16(&mut r, 0x32, 0);
        put16(&mut r, 0x34, BTOFF_INVALID);
        put16(&mut r, 0x36, 0);
        r[NODE_HEADER..bs - INFO_SIZE].fill(0);
        put64(&mut r, bs - INFO_SIZE + 0x18, 0);
        put64(&mut r, bs - INFO_SIZE + 0x20, 1);
        self.eph_changes.push((root, Some(r)));
        for &oid in &nodes[1..] {
            self.eph_changes.push((oid, None));
        }
        put64(&mut self.sm, FQ_IP, 0);
        put64(&mut self.sm, FQ_IP + 16, 0);
        Ok(())
    }

    /// Free blocks of the main device (what metadata may use).
    pub fn free_blocks(&self) -> u64 {
        self.free_count[0] - self.allocated[0]
    }

    /// Free blocks of the tier 2 device (0 without one).
    pub fn free_tier2(&self) -> u64 {
        self.free_count[1] - self.allocated[1]
    }

    fn bitmap(&mut self, c: &Container, i: usize) -> Result<()> {
        if self.chunks[i].bitmap.is_none() {
            let ch = &self.chunks[i];
            let b = if ch.bitmap_addr == 0 {
                vec![0u8; self.bs]
            } else {
                if ch.bitmap_addr < self.ip_base || ch.bitmap_addr >= self.ip_base + self.ip_count {
                    return Err(corrupt("chunk bitmap outside the internal pool"));
                }
                c.read_blocks(ch.bitmap_addr, 1)?
            };
            self.chunks[i].bitmap = Some(b);
        }
        Ok(())
    }

    /// Allocates up to `want` contiguous blocks (at least one) on the main
    /// device; returns (start, count).
    pub fn alloc(&mut self, c: &Container, want: u64) -> Result<(u64, u64)> {
        if self.free_blocks() <= META_RESERVE / 4 {
            return Err(no_space());
        }
        self.alloc_dev(c, 0, want)
    }

    /// Like `alloc`, but file data may also land on the tier 2 device when
    /// the main one has no room left for it.
    pub fn alloc_file_data(&mut self, c: &Container, want: u64, main_floor: u64, pin: u8) -> Result<(u64, u64)> {
        if pin == 2 && self.t2_first != u64::MAX {
            // Pinned to the secondary device: never on the main one.
            if self.free_tier2() > 0 {
                return self.alloc_dev(c, 1, want);
            }
            return Err(no_space());
        }
        let free = self.free_blocks();
        if free >= main_floor {
            // Never eat into the reserve the metadata of this commit needs.
            return self.alloc_dev(c, 0, want.min(free - META_RESERVE));
        }
        if pin != 1 && self.t2_first != u64::MAX && self.free_tier2() > 0 {
            return self.alloc_dev(c, 1, want);
        }
        Err(no_space())
    }

    fn alloc_dev(&mut self, c: &Container, dev: usize, want: u64) -> Result<(u64, u64)> {
        let (lo, hi) = if dev == 0 { (0, self.main_chunks) } else { (self.main_chunks, self.chunks.len()) };
        let n = hi - lo;
        for step in 0..n {
            let i = lo + (self.cursor[dev] + step) % n;
            if self.chunks[i].free == 0 {
                continue;
            }
            self.bitmap(c, i)?;
            let ch = &mut self.chunks[i];
            let bm = ch.bitmap.as_mut().expect("loaded");
            let blocks = ch.blocks as usize;
            let mut b = 0usize;
            while b < blocks {
                if bm[b / 8] & (1 << (b % 8)) != 0 {
                    b += 1;
                    continue;
                }
                let mut e = b;
                while e < blocks && (e - b) < want as usize && bm[e / 8] & (1 << (e % 8)) == 0 {
                    e += 1;
                }
                for x in b..e {
                    bm[x / 8] |= 1 << (x % 8);
                }
                let got = (e - b) as u64;
                ch.free -= got as u32;
                ch.dirty = true;
                self.cib_dirty[ch.cib] = true;
                self.allocated[dev] += got;
                self.cursor[dev] = i - lo;
                return Ok((ch.addr + b as u64, got));
            }
            // The counters said there was room but the bitmap is full.
            return Err(corrupt("chunk free count disagrees with its bitmap"));
        }
        Err(no_space())
    }

    pub fn alloc1(&mut self, c: &Container) -> Result<u64> {
        self.alloc(c, 1).map(|r| r.0)
    }

    /// Takes back blocks allocated by this transaction and never used.
    pub fn release(&mut self, start: u64, count: u64) -> Result<()> {
        for b in start..start + count {
            let (ci, o) = self.chunk_of(b)?;
            let ch = &mut self.chunks[ci];
            let dev = ch.dev;
            let bm = ch
                .bitmap
                .as_mut()
                .ok_or_else(|| corrupt("released block was never allocated"))?;
            bm[o / 8] &= !(1 << (o % 8));
            ch.free += 1;
            self.allocated[dev] -= 1;
        }
        Ok(())
    }

    /// Frees blocks at commit.
    pub fn free(&mut self, start: u64, count: u64) {
        if count > 0 {
            self.main_frees.push((start, count));
            let dev = usize::from(start >= self.t2_first);
            self.freed[dev] += count;
        }
    }

    fn in_ip(&self, b: u64) -> bool {
        b >= self.ip_base && b < self.ip_base + self.ip_count
    }

    fn ip_alloc(&mut self) -> Result<u64> {
        let bits = self.bs * 8;
        for (i, bm) in self.ip_bitmaps.iter_mut().enumerate() {
            for byte in 0..self.bs {
                if bm[byte] == 0xff {
                    continue;
                }
                for bit in 0..8 {
                    let off = (i * bits + byte * 8 + bit) as u64;
                    if off >= self.ip_count {
                        return Err(refuse("the internal pool is full"));
                    }
                    if bm[byte] & (1 << bit) == 0 {
                        bm[byte] |= 1 << bit;
                        self.ip_dirty[i] = true;
                        return Ok(self.ip_base + off);
                    }
                }
            }
        }
        Err(refuse("the internal pool is full"))
    }

    fn ip_clear(&mut self, b: u64) -> Result<()> {
        if !self.in_ip(b) {
            return Err(corrupt("internal pool block expected"));
        }
        let off = (b - self.ip_base) as usize;
        let bits = self.bs * 8;
        let bm = &mut self.ip_bitmaps[off / bits];
        let o = off % bits;
        if bm[o / 8] & (1 << (o % 8)) == 0 {
            return Err(corrupt("internal pool block already free"));
        }
        bm[o / 8] &= !(1 << (o % 8));
        self.ip_dirty[off / bits] = true;
        Ok(())
    }

    /// Applies the frees, moves changed bitmaps and CIBs to new internal
    /// pool blocks and returns the blocks to write (address, contents).
    pub fn finish(&mut self, c: &Container, xid: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut out = Vec::new();
        // Frees (main and tier 2).
        let frees = std::mem::take(&mut self.main_frees);
        for (start, count) in frees {
            for b in start..start + count {
                let (ci, o) = self.chunk_of(b).map_err(|_| corrupt("freed block outside every chunk"))?;
                self.bitmap(c, ci)?;
                let ch = &mut self.chunks[ci];
                let bm = ch.bitmap.as_mut().expect("loaded");
                if bm[o / 8] & (1 << (o % 8)) == 0 {
                    return Err(corrupt(format!("block {b:#x} freed twice")));
                }
                bm[o / 8] &= !(1 << (o % 8));
                ch.free += 1;
                ch.dirty = true;
                self.cib_dirty[ch.cib] = true;
            }
        }
        // New homes for changed bitmaps.
        for i in 0..self.chunks.len() {
            if !self.chunks[i].dirty {
                continue;
            }
            let nb = self.ip_alloc()?;
            let old = self.chunks[i].bitmap_addr;
            if old != 0 {
                self.ip_frees.push(old);
            }
            let ch = &mut self.chunks[i];
            ch.bitmap_addr = nb;
            out.push((nb, ch.bitmap.clone().expect("dirty chunks are loaded")));
            let (cib, e) = (ch.cib, ch.entry);
            let (blocks, free) = (ch.blocks, ch.free);
            let cb = &mut self.cibs[cib].1;
            let o = 0x28 + 32 * e;
            put64(cb, o, xid);
            let hi = le32(cb, o + 16) & !0xfffff;
            put32(cb, o + 16, hi | blocks);
            let hi = le32(cb, o + 20) & !0xfffff;
            put32(cb, o + 20, hi | free);
            put64(cb, o + 24, nb);
        }
        // New homes for changed CIBs.
        let cibs_per_cab = le32(&self.sm, 0x2c) as usize;
        let mut cab_dirty = vec![false; self.cabs.len()];
        for ci in 0..self.cibs.len() {
            if !self.cib_dirty[ci] {
                continue;
            }
            let (dev, k) = self.cib_at[ci];
            let addr_off = le32(&self.sm, 0x30 + 0x30 * dev + 32) as usize;
            let nb = self.ip_alloc()?;
            self.ip_frees.push(self.cibs[ci].0);
            let cib = &mut self.cibs[ci];
            cib.0 = nb;
            set_header(&mut cib.1, nb, xid, OBJ_PHYSICAL | OBJ_SPACEMAN_CIB, 0);
            set_checksum(&mut cib.1);
            out.push((nb, cib.1.clone()));
            let cab_of_dev = self.cab_at.iter().position(|&(d, _)| d == dev);
            match cab_of_dev {
                None => put64(&mut self.sm, addr_off + 8 * k, nb),
                Some(first) => {
                    let (cab, j) = (first + k / cibs_per_cab.max(1), k % cibs_per_cab.max(1));
                    put64(&mut self.cabs[cab].1, 0x28 + 8 * j, nb);
                    cab_dirty[cab] = true;
                }
            }
        }
        for (k, dirty) in cab_dirty.into_iter().enumerate() {
            if !dirty {
                continue;
            }
            let (dev, idx) = self.cab_at[k];
            let addr_off = le32(&self.sm, 0x30 + 0x30 * dev + 32) as usize;
            let nb = self.ip_alloc()?;
            self.ip_frees.push(self.cabs[k].0);
            let cab = &mut self.cabs[k];
            cab.0 = nb;
            set_header(&mut cab.1, nb, xid, OBJ_PHYSICAL | OBJ_SPACEMAN_CAB, 0);
            set_checksum(&mut cab.1);
            out.push((nb, cab.1.clone()));
            put64(&mut self.sm, addr_off + 8 * idx, nb);
        }
        for b in std::mem::take(&mut self.ip_frees) {
            self.ip_clear(b)?;
        }
        // Changed internal pool bitmaps rotate through their ring.
        let sm = &mut self.sm;
        let bmoff = le32(sm, 0x148) as usize;
        let xidoff = le32(sm, 0x144) as usize;
        let nextoff = le32(sm, 0x14c) as usize;
        let ring_base = le64(sm, 0xa8);
        let ring_len = le32(sm, 0xa4) as u16;
        for i in 0..self.ip_bitmaps.len() {
            if !self.ip_dirty[i] {
                continue;
            }
            let cur = le16(sm, bmoff + 2 * i);
            // Free the current slot at the tail, take the head.
            let tail = le16(sm, 0x142);
            put16(sm, nextoff + 2 * usize::from(tail), cur);
            put16(sm, 0x142, cur);
            let head = le16(sm, 0x140);
            if head >= ring_len {
                return Err(corrupt("internal pool bitmap ring"));
            }
            let next = le16(sm, nextoff + 2 * usize::from(head));
            put16(sm, 0x140, next);
            put16(sm, nextoff + 2 * usize::from(head), 0xffff);
            if next >= ring_len || head == cur {
                return Err(corrupt("internal pool bitmap ring is empty"));
            }
            put16(sm, bmoff + 2 * i, head);
            put64(sm, xidoff + 8 * i, xid);
            out.push((ring_base + u64::from(head), self.ip_bitmaps[i].clone()));
        }
        let free = self.free_count[0] - self.allocated[0] + self.freed[0];
        put64(&mut self.sm, 0x30 + 24, free);
        if self.t2_first != u64::MAX {
            let free = self.free_count[1] - self.allocated[1] + self.freed[1];
            put64(&mut self.sm, 0x60 + 24, free);
        }
        Ok(out)
    }

    pub fn spaceman(&self) -> &[u8] {
        &self.sm
    }
}

// ======================= transaction =======================

pub(crate) struct Txn<'a> {
    pub fs: &'a ApfsFs,
    pub xid: u64,
    pub vi: usize,
    pub cat: MemTree,
    pub vomap: MemTree,
    pub extref: MemTree,
    pub space: Space,
    pub next_obj_id: u64,
    pub next_oid: u64,
    /// Transaction of the newest snapshot (0 without snapshots): object
    /// map records up to it are still seen by a snapshot.
    pub latest_snap: u64,
    /// Changes of the volume counters.
    pub files: i64,
    pub dirs: i64,
    pub symlinks: i64,
    pub other: i64,
    /// Blocks allocated and freed for the volume.
    pub vol_alloc: u64,
    pub vol_free: u64,
    /// Folder statistics changes (children, bytes) by record id.
    pub ds: BTreeMap<u64, (i64, i64)>,
    /// Where the data being written must go on a Fusion container: 0 where
    /// there is room, 1 the main device only, 2 the tier 2 device only.
    pub pin: u8,
    /// Metadata blocks to write at commit.
    writes: BTreeMap<u64, Vec<u8>>,
    pub now: u64,
}

pub(crate) fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

impl<'a> Txn<'a> {
    pub fn new(fs: &'a ApfsFs, vi: usize) -> Result<Txn<'a>> {
        let c = &fs.c;
        let v = &fs.vols[vi];
        if let Some(why) = volume_refusal(c, v) {
            return Err(refuse(why));
        }
        let bs = c.bs;
        let rd_phys =
            |oid: u64| -> Result<(u64, Vec<u8>)> { Ok((oid, c.object(oid, Some(oid))?.to_vec())) };
        let rd_virt = |oid: u64| -> Result<(u64, Vec<u8>)> {
            let p = v.resolve(c, oid)?;
            Ok((p, c.object(p, Some(oid))?.to_vec()))
        };
        let cat = MemTree::open(Kind::Catalog { hashed: v.hashed }, bs, v.root_oid, &rd_virt)?;
        let vomap = MemTree::open(Kind::Omap, bs, v.omap_tree, &rd_phys)?;
        let extref = MemTree::open(Kind::ExtentRef, bs, le64(&v.sb, 0x90), &rd_phys)?;
        Ok(Txn {
            fs,
            xid: c.nx_u64(0x60),
            vi,
            cat,
            vomap,
            extref,
            space: Space::load(c)?,
            next_obj_id: le64(&v.sb, 0xb0),
            next_oid: c.nx_u64(0x58),
            latest_snap: latest_snapshot_xid(c, v).unwrap_or(0),
            files: 0,
            dirs: 0,
            symlinks: 0,
            other: 0,
            vol_alloc: 0,
            vol_free: 0,
            ds: BTreeMap::new(),
            pin: 0,
            writes: BTreeMap::new(),
            now: now_ns(),
        })
    }

    pub fn c(&self) -> &Container {
        &self.fs.c
    }
    pub fn vol(&self) -> &Volume {
        &self.fs.vols[self.vi]
    }

    // ---- file-system tree access ----

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let rd = self.rd_virt_owned();
        self.cat.get(key, &*rd)
    }

    pub fn put(&mut self, key: Vec<u8>, val: Vec<u8>) -> Result<()> {
        let rd = self.rd_virt_owned();
        self.cat.put(key, val, &*rd)
    }

    pub fn remove(&mut self, key: &[u8]) -> Result<bool> {
        let rd = self.rd_virt_owned();
        self.cat.remove(key, &*rd)
    }

    /// The records from `from` on while `keep` accepts their keys.
    pub fn range(
        &mut self,
        from: &[u8],
        keep: &dyn Fn(&[u8]) -> bool,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let rd = self.rd_virt_owned();
        self.cat.range(from, keep, &*rd)
    }

    /// The first `max` records of that range.
    pub fn range_limit(
        &mut self,
        from: &[u8],
        keep: &dyn Fn(&[u8]) -> bool,
        max: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let rd = self.rd_virt_owned();
        self.cat.range_limit(from, keep, max, &*rd)
    }

    /// A reader of file-system tree nodes that does not borrow the
    /// transaction (it only reads the checkpoint on disk).
    fn rd_virt_owned(&self) -> Box<dyn Fn(u64) -> Result<(u64, Vec<u8>)> + 'a> {
        let fs: &'a ApfsFs = self.fs;
        let vi = self.vi;
        Box::new(move |oid| {
            let c = &fs.c;
            let v = &fs.vols[vi];
            let p = v.resolve(c, oid)?;
            Ok((p, c.object(p, Some(oid))?.to_vec()))
        })
    }

    fn rd_phys_owned(&self) -> Box<dyn Fn(u64) -> Result<(u64, Vec<u8>)> + 'a> {
        let fs: &'a ApfsFs = self.fs;
        Box::new(move |oid| Ok((oid, fs.c.object(oid, Some(oid))?.to_vec())))
    }

    pub fn extref_get_le(&mut self, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let rd = self.rd_phys_owned();
        self.extref.get_le(key, &*rd)
    }
    pub fn extref_put(&mut self, key: Vec<u8>, val: Vec<u8>) -> Result<()> {
        let rd = self.rd_phys_owned();
        self.extref.put(key, val, &*rd)
    }
    pub fn extref_remove(&mut self, key: &[u8]) -> Result<bool> {
        let rd = self.rd_phys_owned();
        self.extref.remove(key, &*rd)
    }

    // ---- allocation ----

    /// Data blocks for the volume: up to `want` contiguous ones.
    pub fn alloc_data(&mut self, want: u64) -> Result<(u64, u64)> {
        let quota = le64(&self.vol().sb, 0x50);
        let used = le64(&self.vol().sb, 0x58) + self.vol_alloc
            - self
                .vol_free
                .min(self.vol_alloc + le64(&self.vol().sb, 0x58));
        if quota != 0 && used + want > quota {
            return Err(refuse("the volume quota is reached"));
        }
        let fs = self.fs;
        // File data goes to the main device while it keeps its reserve for
        // metadata; after that to the tier 2 device of a Fusion container.
        let r = self
            .space
            .alloc_file_data(&fs.c, want, META_RESERVE + want.min(META_RESERVE), self.pin)?;
        self.vol_alloc += r.1;
        Ok(r)
    }

    /// Gives back blocks this transaction allocated and did not use.
    pub fn release_data(&mut self, start: u64, count: u64) -> Result<()> {
        self.space.release(start, count)?;
        self.vol_alloc -= count;
        Ok(())
    }

    /// Returns data blocks of the volume to the free space (at commit).
    pub fn free_data(&mut self, start: u64, count: u64) {
        self.space.free(start, count);
        self.vol_free += count;
    }

    pub fn new_obj_id(&mut self) -> u64 {
        let id = self.next_obj_id;
        self.next_obj_id += 1;
        id
    }

    /// Writes file data straight to blocks this transaction allocated
    /// (free in the checkpoint on disk, so nothing live is touched).
    pub fn write_data(&mut self, block: u64, data: &[u8]) -> Result<()> {
        write_block(self.c(), block, data)
    }

    // ---- commit ----

    pub fn commit(self) -> Result<()> {
        let Txn {
            fs,
            xid,
            vi,
            mut cat,
            mut vomap,
            mut extref,
            mut space,
            next_obj_id,
            mut next_oid,
            latest_snap,
            files,
            dirs,
            symlinks,
            other,
            mut vol_alloc,
            mut vol_free,
            ds: _,
            pin: _,
            mut writes,
            now,
        } = self;
        let c = &fs.c;
        let v = &fs.vols[vi];
        let bs = c.bs;
        let rd: Box<dyn Fn(u64) -> Result<(u64, Vec<u8>)>> =
            Box::new(move |oid| Ok((oid, c.object(oid, Some(oid))?.to_vec())));

        // Flushes a tree to new blocks; the closure counts volume blocks.
        let flush = |t: &mut MemTree,
                     space: &mut Space,
                     writes: &mut BTreeMap<u64, Vec<u8>>,
                     next_oid: &mut u64,
                     count: &mut u64|
         -> Result<super::btree::Flushed> {
            let mut alloc = || -> Result<u64> {
                *count += 1;
                space.alloc1(c)
            };
            let mut new_oid = || {
                let o = *next_oid;
                *next_oid += 1;
                o
            };
            let mut write = |p: u64, mut b: Vec<u8>| -> Result<()> {
                set_checksum(&mut b);
                writes.insert(p, b);
                Ok(())
            };
            t.flush(xid, &mut alloc, &mut new_oid, &mut write)
        };

        // 1. File-system tree nodes: new blocks, new object map entries.
        let f = flush(
            &mut cat,
            &mut space,
            &mut writes,
            &mut next_oid,
            &mut vol_alloc,
        )?;
        let cat_root = f.root;
        // A node version a snapshot still sees keeps its block and its
        // object map record; the new version gets a record of its own.
        let mut kept: HashSet<u64> = HashSet::new();
        for &(oid, paddr) in &f.freed {
            if latest_snap != 0
                && let Some((k, _)) = vomap.get_le(&omap_key(oid, u64::MAX), &*rd)?
                && le64(&k, 0) == oid
                && le64(&k, 8) <= latest_snap
            {
                kept.insert(oid);
                continue;
            }
            space.free(paddr, 1);
            vol_free += 1;
        }
        for &(oid, paddr) in &f.mapped {
            if !kept.contains(&oid) {
                omap_drop(&mut vomap, oid, &*rd)?;
            }
            vomap.put(
                omap_key(oid, xid).to_vec(),
                omap_val(0, bs as u32, paddr).to_vec(),
                &*rd,
            )?;
        }
        for &oid in &f.unmapped {
            if !kept.contains(&oid) {
                omap_drop(&mut vomap, oid, &*rd)?;
            }
        }

        // 2. Extent reference tree and volume object map (physical trees).
        let mut dummy = 0;
        let f = flush(
            &mut extref,
            &mut space,
            &mut writes,
            &mut dummy,
            &mut vol_alloc,
        )?;
        let extref_root = f.root;
        vol_free += release_freed(&mut space, f.freed);
        let f = flush(
            &mut vomap,
            &mut space,
            &mut writes,
            &mut dummy,
            &mut vol_alloc,
        )?;
        vol_free += release_freed(&mut space, f.freed);
        let om_new = rewrite_omap(c, &mut space, &mut writes, v.omap_oid, f.root, xid)?;
        vol_alloc += 1;
        vol_free += 1;

        // 3. The volume superblock (not counted in the volume's blocks).
        let sb_new = space.alloc1(c)?;
        space.free(v.sb_paddr, 1);
        let mut sb = v.sb.clone();
        let add = |sb: &mut Vec<u8>, off: usize, d: i64| {
            let x = le64(sb, off) as i64 + d;
            put64(sb, off, x.max(0) as u64);
        };
        put64(&mut sb, 0x80, om_new);
        put64(&mut sb, 0x88, cat_root);
        put64(&mut sb, 0x90, extref_root);
        put64(&mut sb, 0xb0, next_obj_id);
        add(&mut sb, 0xb8, files);
        add(&mut sb, 0xc0, dirs);
        add(&mut sb, 0xc8, symlinks);
        add(&mut sb, 0xd0, other);
        add(&mut sb, 0x58, vol_alloc as i64 - vol_free as i64);
        add(&mut sb, 0xe0, vol_alloc as i64);
        add(&mut sb, 0xe8, vol_free as i64);
        put64(&mut sb, 0x100, now);
        set_modified_by(&mut sb, now, xid);
        let st = header(&sb);
        set_header(&mut sb, v.oid, xid, st.otype, st.subtype);
        set_checksum(&mut sb);
        writes.insert(sb_new, sb);

        // 4. Container object map: the volume superblock moved.
        let mut comap = MemTree::open(Kind::Omap, bs, c.omap_tree, &*rd)?;
        omap_drop(&mut comap, v.oid, &*rd)?;
        comap.put(
            omap_key(v.oid, xid).to_vec(),
            omap_val(0, bs as u32, sb_new).to_vec(),
            &*rd,
        )?;
        let f = flush(&mut comap, &mut space, &mut writes, &mut dummy, &mut 0)?;
        release_freed(&mut space, f.freed);
        let nx_omap_new = rewrite_omap(c, &mut space, &mut writes, c.nx_u64(0xa0), f.root, xid)?;

        // 5. Space manager: bitmaps and chunk-info blocks (checksummed).
        for (p, b) in space.finish(c, xid)? {
            writes.insert(p, b);
        }

        // 6. Every block of the new state, then the checkpoint.
        for (p, b) in &writes {
            write_block(c, *p, b)?;
        }
        c.flush_all()?;
        write_checkpoint(
            c,
            xid,
            next_oid,
            nx_omap_new,
            space.spaceman(),
            &space.eph_changes,
        )
    }
}

/// Gives the blocks a flush replaced back to the space manager; how many.
fn release_freed(space: &mut Space, freed: Vec<(u64, u64)>) -> u64 {
    let n = freed.len() as u64;
    for (_, p) in freed {
        space.free(p, 1);
    }
    n
}

/// Writes a copy of the object map `old` at a new block, pointing at the
/// tree `root`, and frees the old block. Returns the new block.
fn rewrite_omap(
    c: &Container,
    space: &mut Space,
    writes: &mut BTreeMap<u64, Vec<u8>>,
    old: u64,
    root: u64,
    xid: u64,
) -> Result<u64> {
    let new = space.alloc1(c)?;
    let mut om = c.object(old, Some(old))?.to_vec();
    put64(&mut om, 0x30, root);
    let ot = header(&om);
    set_header(&mut om, new, xid, ot.otype, ot.subtype);
    set_checksum(&mut om);
    writes.insert(new, om);
    space.free(old, 1);
    Ok(new)
}

/// Removes the newest mapping of `oid` from an object map tree.
fn omap_drop(t: &mut MemTree, oid: u64, rd: &super::btree::NodeReader<'_>) -> Result<()> {
    if let Some((k, _)) = t.get_le(&omap_key(oid, u64::MAX), rd)?
        && le64(&k, 0) == oid
    {
        t.remove(&k, rd)?;
    }
    Ok(())
}
/// Updates the modified_by history of a volume superblock.
fn set_modified_by(sb: &mut [u8], now: u64, xid: u64) {
    let first = 0x140;
    let entry = 48;
    let same = sb[first..first + WRITER_ID.len()] == *WRITER_ID && sb[first + WRITER_ID.len()] == 0;
    if !same {
        // Shift the history down by one.
        sb.copy_within(first..first + entry * 7, first + entry);
        sb[first..first + 32].fill(0);
        sb[first..first + WRITER_ID.len()].copy_from_slice(WRITER_ID);
    }
    put64(sb, first + 32, now);
    put64(sb, first + 40, xid);
}

pub(crate) fn omap_key(oid: u64, xid: u64) -> [u8; 16] {
    let mut k = [0u8; 16];
    put64(&mut k, 0, oid);
    put64(&mut k, 8, xid);
    k
}

pub(crate) fn omap_val(flags: u32, size: u32, paddr: u64) -> [u8; 16] {
    let mut v = [0u8; 16];
    put32(&mut v, 0, flags);
    put32(&mut v, 4, size);
    put64(&mut v, 8, paddr);
    v
}

fn write_block(c: &Container, paddr: u64, b: &[u8]) -> Result<()> {
    let (dev, off) = c.locate(paddr, (b.len() as u64).div_ceil(c.bs as u64).max(1))?;
    crate::disk::write_all_at(&*dev, off, b)?;
    Ok(())
}

/// Writes the ephemeral objects, the checkpoint map and finally the
/// container superblock of a new checkpoint.
fn write_checkpoint(
    c: &Container,
    xid: u64,
    next_oid: u64,
    omap: u64,
    sm: &[u8],
    changes: &[(u64, Option<Vec<u8>>)],
) -> Result<()> {
    let bs = c.bs;
    let mut nx = c.nxsb.clone();
    let desc_base = le64(&nx, 0x70);
    let desc_blocks = u64::from(le32(&nx, 0x68));
    let data_base = le64(&nx, 0x78);
    let data_blocks = u64::from(le32(&nx, 0x6c));
    let desc_next = u64::from(le32(&nx, 0x80));
    let data_next = u64::from(le32(&nx, 0x84));
    let sm_oid = le64(&nx, 0x98);
    // Ephemeral objects, the space manager replaced.
    let mut objs: Vec<(u32, u32, u64, u64, Vec<u8>)> = Vec::new();
    for e in &c.eph {
        let mut d = match changes.iter().find(|x| x.0 == e.oid) {
            Some((_, None)) => continue,
            Some((_, Some(d))) => d.clone(),
            None if e.oid == sm_oid => sm.to_vec(),
            None => e.data.clone(),
        };
        put64(&mut d, 16, xid);
        objs.push((e.otype, e.subtype, e.fs_oid, e.oid, d));
    }
    let per_map = (bs - 0x28) / 0x28;
    let nmaps = objs.len().div_ceil(per_map).max(1) as u64;
    let data_len: u64 = objs.iter().map(|o| (o.4.len() / bs) as u64).sum();
    if data_len > data_blocks / 4 || nmaps + 1 > desc_blocks / 4 {
        return Err(refuse(
            "the checkpoint areas are too small for this container",
        ));
    }
    // Data area: objects one after another, wrapping around the ring.
    let mut at = data_next;
    let mut maps: Vec<Vec<u8>> = Vec::new();
    for (i, (otype, subtype, fs_oid, oid, mut d)) in objs.into_iter().enumerate() {
        if i % per_map == 0 {
            maps.push(vec![0u8; bs]);
        }
        let m = maps.last_mut().expect("pushed");
        let j = i % per_map;
        let e = 0x28 + j * 0x28;
        put32(m, e, otype);
        put32(m, e + 4, subtype);
        put32(m, e + 8, d.len() as u32);
        put64(m, e + 0x10, fs_oid);
        put64(m, e + 0x18, oid);
        put64(m, e + 0x20, data_base + at);
        put32(m, 0x24, j as u32 + 1);
        set_checksum(&mut d);
        for blk in d.chunks(bs) {
            write_block(c, data_base + at, blk)?;
            at = (at + 1) % data_blocks;
        }
    }
    if maps.is_empty() {
        maps.push(vec![0u8; bs]);
    }
    let mut desc_at = desc_next;
    let n = maps.len();
    for (i, mut m) in maps.into_iter().enumerate() {
        let bno = desc_base + desc_at;
        set_header(&mut m, bno, xid, OBJ_PHYSICAL | OBJ_CHECKPOINT_MAP, 0);
        put32(&mut m, 0x20, u32::from(i + 1 == n));
        set_checksum(&mut m);
        write_block(c, bno, &m)?;
        desc_at = (desc_at + 1) % desc_blocks;
    }
    let sb_slot = desc_at;
    desc_at = (desc_at + 1) % desc_blocks;
    put64(&mut nx, 0x58, next_oid);
    put64(&mut nx, 0x60, xid + 1);
    put32(&mut nx, 0x80, desc_at as u32);
    put32(&mut nx, 0x84, at as u32);
    put32(&mut nx, 0x88, desc_next as u32);
    put32(&mut nx, 0x8c, n as u32 + 1);
    put32(&mut nx, 0x90, data_next as u32);
    put32(&mut nx, 0x94, data_len as u32);
    put64(&mut nx, 0xa0, omap);
    set_header(&mut nx, 1, xid, OBJ_EPHEMERAL | OBJ_NX_SUPERBLOCK, 0);
    set_checksum(&mut nx);
    c.flush_all()?;
    // The commit point.
    write_block(c, desc_base + sb_slot, &nx)?;
    c.flush_all()?;
    // Block zero mirrors the newest checkpoint. The change is made
    // already: should this fail, the container only reads as uncleanly
    // unmounted (and further writes are refused until it is mounted).
    if write_block(c, 0, &nx).is_ok() {
        let _ = c.flush_all();
    }
    Ok(())
}

impl ApfsFs {
    /// Runs one change as a transaction on the volume the paths belong
    /// to; `run` gets the components of each path inside that volume.
    pub(crate) fn change(
        &mut self,
        paths: &[&str],
        run: impl FnOnce(&mut Txn<'_>, &[Vec<String>]) -> Result<()>,
    ) -> Result<()> {
        self.refuse()?;
        let mut vol = None;
        let mut comps = Vec::new();
        for p in paths {
            let (vi, cs) = self.route(p)?;
            let vi = vi.ok_or_else(|| refuse("the list of volumes cannot be changed"))?;
            if vol.is_some_and(|v| v != vi) {
                return Err(refuse("files cannot be moved or linked between volumes"));
            }
            if !self.vols[vi].snapshots.is_empty()
                && cs.first().map(String::as_str) == Some(super::SNAPSHOT_DIR)
            {
                return Err(refuse("the snapshots are read-only"));
            }
            vol = Some(vi);
            comps.push(cs);
        }
        let vi = vol.unwrap_or(0);
        let result = {
            let mut t = Txn::new(self, vi)?;
            run(&mut t, &comps)
                .and_then(|()| t.stats_flush())
                .and_then(|()| t.commit())
        };
        crate::disk::clear_read_cache();
        self.c.clear_cache();
        // Whatever happened, read the state on disk again.
        let reloaded = self.reload();
        result?;
        reloaded
    }

    /// Re-reads the newest checkpoint after a commit (or a failed one).
    fn reload(&mut self) -> Result<()> {
        let src = std::mem::replace(&mut self.c.src, Box::new(NullSource));
        let tier2 = self.c.tier2.take().map(|t| (t.src, t.base));
        let base = self.c.base;
        // The source goes into the new container: if that fails there is
        // nothing to put back, so the engine must say it can no longer write.
        match super::container::open_with(src, base, tier2) {
            Ok(c) => self.c = c,
            Err(e) => {
                self.writable = false;
                self.refusal = Some("the volume could not be read again after a change".into());
                return Err(e);
            }
        }
        self.load_volumes()
    }
}

/// Placeholder source while the container is reopened.
struct NullSource;

impl crate::disk::DiskSource for NullSource {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(0)
    }
}
