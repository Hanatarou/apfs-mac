//! Log recovery: replays the committed transactions of a dirty log into an
//! overlay of whole blocks, the way the kernel does at mount.
//!
//! Handled item types: buffers (plain, inode-unlink and cancel buffers),
//! inodes, inode chunk creation, and the intent/done pairs of extent
//! freeing, rmap, refcount and bmap updates when every intent has its done
//! item (their changes are then already in the logged buffers). Logged
//! attribute intents (ATTRI) without their done item (ATTRD) are collected
//! and redone after the replay (`fs_xfs_attri.rs`). Anything else, and the
//! other kinds of intents without a done item (the kernel would redo them with
//! new transactions), make the log "not replayable here".
//!
//! Order within one transaction follows `xlog_recover_reorder_trans`:
//! plain buffers and inode creations, then the other items (inodes,
//! intents), then inode-unlink buffers, then buffer cancels.

use std::collections::{BTreeMap, HashMap};

use super::attri::{self, AttrIntent};
use super::inode::{DI_CRC, DI_LSN, blank_inode, DIFLAG2_BIGTIME, DIFLAG2_NREXT64, DINODE_MAGIC};
use super::log::{BLF_CANCEL, BLF_CHUNK, LI_BUF, buf_lsn, cmp_lsn};
use super::util::*;
use super::{MAX_BUF, Vol};
use crate::fs_core::{FsError, Result};

pub(super) type Overlay = BTreeMap<u64, Vec<u8>>;

pub const LI_EFI: u16 = 0x1236;
pub const LI_EFD: u16 = 0x1237;
pub const LI_INODE: u16 = 0x123B;
pub const LI_DQUOT: u16 = 0x123D;
pub const LI_QUOTAOFF: u16 = 0x123E;
pub const LI_ICREATE: u16 = 0x123F;
pub const LI_RUI: u16 = 0x1240;
pub const LI_RUD: u16 = 0x1241;
pub const LI_CUI: u16 = 0x1242;
pub const LI_CUD: u16 = 0x1243;
pub const LI_BUI: u16 = 0x1244;
pub const LI_BUD: u16 = 0x1245;
/// Attribute intent and done items (parent pointers and logged attributes).
pub const LI_ATTRI: u16 = 0x1246;
pub const LI_ATTRD: u16 = 0x1247;

const BLF_INODE_BUF: u16 = 1;

const ILOG_DDATA: u32 = 0x002;
const ILOG_DEXT: u32 = 0x004;
const ILOG_DBROOT: u32 = 0x008;
const ILOG_DEV: u32 = 0x010;
const ILOG_ADATA: u32 = 0x040;
const ILOG_AEXT: u32 = 0x080;
const ILOG_ABROOT: u32 = 0x100;
const ILOG_OWNER: u32 = 0x200 | 0x400;
const ILOG_DFORK: u32 = ILOG_DDATA | ILOG_DEXT | ILOG_DBROOT;
const ILOG_AFORK: u32 = ILOG_ADATA | ILOG_AEXT | ILOG_ABROOT;

/// A committed transaction: the LSN of the record it started in and the
/// regions of its payload (the first is the transaction header).
pub(super) struct Tr {
    pub lsn: u64,
    pub regions: Vec<Vec<u8>>,
}

struct Item {
    typ: u16,
    f: Vec<u8>,
    regions: Vec<Vec<u8>>,
}

/// Puts a block into the overlay; older blocks that overlap it lose the
/// overlapped bytes (the newer content wins whatever the offsets).
pub(super) fn overlay_put(map: &mut Overlay, off: u64, data: Vec<u8>) {
    let end = off + data.len() as u64;
    let hit: Vec<u64> = map
        .range(off.saturating_sub(MAX_BUF)..end)
        .filter(|(k, v)| **k + v.len() as u64 > off)
        .map(|(k, _)| *k)
        .collect();
    for k in hit {
        let v = map.remove(&k).expect("listed");
        let vend = k + v.len() as u64;
        if k < off {
            map.insert(k, v[..(off - k) as usize].to_vec());
        }
        if vend > end {
            map.insert(end, v[(end - k) as usize..].to_vec());
        }
    }
    map.insert(off, data);
}

fn unsupported(what: String) -> FsError {
    FsError::Unsupported(what)
}

impl Vol {
    /// Replays the committed transactions (in commit order) into an overlay.
    pub(super) fn replay_trans(&self, done: Vec<Tr>) -> Result<(Overlay, Vec<AttrIntent>)> {
        // Split every transaction into items.
        let mut parsed: Vec<(u64, Vec<Item>)> = Vec::new();
        for t in &done {
            let mut items = Vec::new();
            let mut i = 1;
            if t.regions
                .first()
                .is_none_or(|r| r.len() < 16 || le32(r, 0) != super::log::TRANS_MAGIC)
            {
                return Err(FsError::Corrupt("bad transaction header in the log".into()));
            }
            while i < t.regions.len() {
                let f = &t.regions[i];
                if f.len() < 4 {
                    return Err(FsError::Corrupt("bad log item".into()));
                }
                let typ = le16(f, 0);
                let size = usize::from(le16(f, 2));
                if size == 0 || i + size > t.regions.len() {
                    return Err(FsError::Corrupt("log item cut short".into()));
                }
                items.push(Item {
                    typ,
                    f: f.clone(),
                    regions: t.regions[i + 1..i + size].to_vec(),
                });
                i += size;
            }
            // The kernel's order.
            let rank = |it: &Item| -> u8 {
                match it.typ {
                    LI_BUF if it.f.len() >= 6 => {
                        let fl = le16(&it.f, 4);
                        if fl & BLF_CANCEL != 0 {
                            3
                        } else if fl & BLF_INODE_BUF != 0 {
                            2
                        } else {
                            0
                        }
                    }
                    LI_ICREATE => 0,
                    _ => 1,
                }
            };
            let mut ordered: Vec<Item> = Vec::new();
            for r in 0..4u8 {
                let mut part: Vec<Item> = Vec::new();
                let mut rest = Vec::new();
                for it in items {
                    if rank(&it) == r {
                        part.push(it);
                    } else {
                        rest.push(it);
                    }
                }
                items = rest;
                // Lists filled with list_move() end up in reverse order.
                if r >= 2 {
                    part.reverse();
                }
                ordered.extend(part);
            }
            parsed.push((t.lsn, ordered));
        }
        // Cancel records, counted over the whole log first.
        let mut cancels: HashMap<(i64, u16), u32> = HashMap::new();
        for (_, items) in &parsed {
            for it in items {
                if it.typ == LI_BUF && it.f.len() >= 20 && le16(&it.f, 4) & BLF_CANCEL != 0 {
                    *cancels
                        .entry((le64(&it.f, 8) as i64, le16(&it.f, 6)))
                        .or_default() += 1;
                }
            }
        }
        let mut ov: Overlay = BTreeMap::new();
        let mut intents: HashMap<(u16, u64), ()> = HashMap::new();
        // Logged attribute operations without their done item, in log order.
        let mut attris: Vec<AttrIntent> = Vec::new();
        for (lsn, items) in parsed {
            for it in items {
                match it.typ {
                    LI_BUF => self.replay_buf(&mut ov, lsn, &it, &mut cancels)?,
                    LI_INODE => self.replay_inode(&mut ov, lsn, &it, &cancels)?,
                    LI_ICREATE => self.replay_icreate(&mut ov, &it, &cancels)?,
                    LI_ATTRI => {
                        let regions = it.regions.as_slice();
                        attris.push(attri::parse(
                            &it.f,
                            regions,
                            self.sb.log_incompat & super::sb::LOG_IN_XATTRS != 0,
                            self.sb.has_parent(),
                        )?);
                    }
                    LI_ATTRD => {
                        if it.f.len() < 16 {
                            return Err(FsError::Corrupt("short done item in the log".into()));
                        }
                        let id = le64(&it.f, 8);
                        if let Some(k) = attris.iter().rposition(|a| a.id == id) {
                            attris.remove(k);
                        }
                    }
                    LI_EFI | LI_RUI | LI_CUI | LI_BUI => {
                        if it.f.len() < 16 {
                            return Err(FsError::Corrupt("short intent item in the log".into()));
                        }
                        intents.insert((it.typ, le64(&it.f, 8)), ());
                    }
                    LI_EFD | LI_RUD | LI_CUD | LI_BUD => {
                        if it.f.len() < 16 {
                            return Err(FsError::Corrupt("short done item in the log".into()));
                        }
                        intents.remove(&(it.typ - 1, le64(&it.f, 8)));
                    }
                    LI_DQUOT | LI_QUOTAOFF => {
                        return Err(unsupported(
                            "the log holds quota items, which only the kernel replays".into(),
                        ));
                    }
                    t => {
                        return Err(unsupported(format!(
                            "the log holds item type 0x{t:x}, which only the kernel replays"
                        )));
                    }
                }
            }
        }
        if !intents.is_empty() {
            return Err(unsupported(format!(
                "the log holds {} unfinished intent item(s) (extent free, rmap, refcount or \
                 bmap updates); only the kernel finishes those",
                intents.len()
            )));
        }
        self.check_replayed_sb(&ov)?;
        Ok((ov, attris))
    }

    /// A replayed superblock that changes the geometry is a grown volume:
    /// not handled here.
    fn check_replayed_sb(&self, ov: &Overlay) -> Result<()> {
        let Some(b) = ov.get(&0) else {
            return Ok(());
        };
        let new = super::sb::Sb::parse(b)?;
        let old = &self.sb;
        if new.dblocks != old.dblocks
            || new.agcount != old.agcount
            || new.agblocks != old.agblocks
            || new.blocksize != old.blocksize
            || new.inodesize != old.inodesize
            || new.rootino != old.rootino
            || new.logblocks != old.logblocks
            || new.features2 != old.features2
            || new.incompat != old.incompat
            || new.ro_compat != old.ro_compat
        {
            return Err(unsupported(
                "the log changes the superblock geometry or features (a grown volume?)".into(),
            ));
        }
        Ok(())
    }

    fn read_ov(&self, ov: &Overlay, off: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_with(off, &mut buf, Some(ov), false)?;
        Ok(buf)
    }

    fn replay_buf(
        &self,
        ov: &mut Overlay,
        lsn: u64,
        it: &Item,
        cancels: &mut HashMap<(i64, u16), u32>,
    ) -> Result<()> {
        let f = &it.f;
        if f.len() < 20 {
            return Err(FsError::Corrupt("short buffer log item".into()));
        }
        let flags = le16(f, 4);
        let len_bb = le16(f, 6);
        let blkno = le64(f, 8) as i64;
        let map_size = le32(f, 16) as usize;
        if f.len() < 20 + map_size * 4 || blkno < 0 || len_bb == 0 {
            return Err(FsError::Corrupt("bad buffer log item".into()));
        }
        let key = (blkno, len_bb);
        if flags & BLF_CANCEL != 0 {
            if let Some(c) = cancels.get_mut(&key) {
                *c = c.saturating_sub(1);
            }
            return Ok(());
        }
        if cancels.get(&key).is_some_and(|&c| c > 0) {
            return Ok(());
        }
        let off = blkno as u64 * 512;
        let len = usize::from(len_bb) * 512;
        if off + len as u64 > self.sb.dblocks << self.sb.blocklog {
            return Err(FsError::Corrupt("logged buffer outside the volume".into()));
        }
        let mut buf = self.read_ov(ov, off, len)?;
        let inode_buf = flags & BLF_INODE_BUF != 0;
        if !inode_buf
            && let Some(disk_lsn) = buf_lsn(&buf, &self.sb)
            && disk_lsn != 0
            && disk_lsn != u64::MAX
            && cmp_lsn(disk_lsn, lsn) >= 0
        {
            return Ok(());
        }
        // The logged ranges, in order.
        let map: Vec<u32> = (0..map_size).map(|w| le32(f, 20 + w * 4)).collect();
        let bit = |n: usize| n / 32 < map.len() && map[n / 32] & (1 << (n % 32)) != 0;
        let nbits = map_size * 32;
        let mut ranges: Vec<(usize, &[u8])> = Vec::new();
        let (mut n, mut r) = (0usize, 0usize);
        while n < nbits {
            if !bit(n) {
                n += 1;
                continue;
            }
            let mut k = n;
            while k < nbits && bit(k) {
                k += 1;
            }
            let region = it
                .regions
                .get(r)
                .ok_or_else(|| FsError::Corrupt("missing buffer region".into()))?;
            let start = n * BLF_CHUNK;
            let bytes = ((k - n) * BLF_CHUNK)
                .min(region.len())
                .min(len.saturating_sub(start));
            ranges.push((start, &region[..bytes]));
            r += 1;
            n = k;
        }
        if inode_buf {
            // Only the unlinked-list pointers of the inodes are replayed.
            let isz = usize::from(self.sb.inodesize);
            for i in 0..len / isz {
                let nu = i * isz + 96;
                let Some((start, data)) = ranges
                    .iter()
                    .find(|(s, d)| *s <= nu && nu + 4 <= *s + d.len())
                else {
                    continue;
                };
                let v = &data[nu - start..nu - start + 4];
                if v == [0, 0, 0, 0] {
                    return Err(FsError::Corrupt(
                        "inode buffer log record with a zero di_next_unlinked".into(),
                    ));
                }
                buf[nu..nu + 4].copy_from_slice(v);
                if self.sb.crc() {
                    set_crc(&mut buf[i * isz..(i + 1) * isz], DI_CRC);
                }
            }
        } else {
            for (start, data) in ranges {
                buf[start..start + data.len()].copy_from_slice(data);
            }
            super::trans::restamp(&mut buf, &self.sb, lsn);
        }
        overlay_put(ov, off, buf);
        Ok(())
    }

    /// Inode chunk creation: the clusters are initialised as free inodes.
    fn replay_icreate(
        &self,
        ov: &mut Overlay,
        it: &Item,
        cancels: &HashMap<(i64, u16), u32>,
    ) -> Result<()> {
        let f = &it.f;
        let sb = &self.sb;
        if f.len() < 28 || le16(f, 2) != 1 {
            return Err(FsError::Corrupt("bad inode create item in the log".into()));
        }
        let agno = be32(f, 4);
        let agbno = be32(f, 8);
        let count = be32(f, 12);
        let isize = be32(f, 16);
        let length = be32(f, 20);
        let gen_ = be32(f, 24);
        let cb = self.cluster_blocks();
        if agno >= sb.agcount
            || agbno == 0
            || agbno == u32::MAX
            || agbno >= sb.agblocks
            || isize != u32::from(sb.inodesize)
            || count == 0
            || length == 0
            || length >= sb.agblocks
            || length % cb != 0
            || length > self.chunk_blocks()
            || (count >> sb.inopblog) != length
        {
            return Err(FsError::Corrupt("bad inode create item in the log".into()));
        }
        let clen = (cb as usize) << sb.blocklog;
        let nbufs = length / cb;
        // All or none of the clusters are cancelled; skip when any is.
        for j in 0..nbufs {
            let off = sb.agb_byte(agno, agbno + j * cb);
            if cancels
                .get(&((off / 512) as i64, (clen / 512) as u16))
                .is_some_and(|&c| c > 0)
            {
                return Ok(());
            }
        }
        let v3 = sb.crc();
        let first = sb.agino_to_ino(agno, agbno << sb.inopblog);
        let isz = usize::from(sb.inodesize);
        let mut ino = first;
        for j in 0..nbufs {
            let off = sb.agb_byte(agno, agbno + j * cb);
            if off + clen as u64 > sb.dblocks << sb.blocklog {
                return Err(FsError::Corrupt("inode chunk outside the volume".into()));
            }
            let mut buf = vec![0u8; clen];
            for d in buf.chunks_mut(isz) {
                blank_inode(sb, d, ino, gen_);
                if v3 {
                    set_crc(d, DI_CRC);
                }
                ino += 1;
            }
            overlay_put(ov, off, buf);
        }
        Ok(())
    }

    /// Recovers an inode: the logged core and the logged fork data go into
    /// the inode in its cluster buffer.
    fn replay_inode(
        &self,
        ov: &mut Overlay,
        lsn: u64,
        it: &Item,
        cancels: &HashMap<(i64, u16), u32>,
    ) -> Result<()> {
        let f = &it.f;
        let sb = &self.sb;
        if f.len() != 56 {
            return Err(unsupported(
                "the log holds an inode item in a layout this engine does not replay".into(),
            ));
        }
        let fields = le32(f, 4);
        let nregs = usize::from(le16(f, 2));
        let ino = le64(f, 16);
        let rdev = le32(f, 24);
        let blkno = le64(f, 40) as i64;
        let len_bb = le32(f, 48);
        let boff = le32(f, 52) as usize;
        if blkno < 0 || len_bb == 0 || len_bb > 4096 || nregs < 2 || it.regions.len() + 1 != nregs {
            return Err(FsError::Corrupt("bad inode log item".into()));
        }
        if cancels.get(&(blkno, len_bb as u16)).is_some_and(|&c| c > 0) {
            return Ok(());
        }
        if fields & ILOG_OWNER != 0 {
            return Err(unsupported(
                "the log holds an inode owner change (extent swap), which only the kernel \
                 replays"
                    .into(),
            ));
        }
        let isz = usize::from(sb.inodesize);
        let off = blkno as u64 * 512;
        let blen = len_bb as usize * 512;
        if boff + isz > blen || off + blen as u64 > sb.dblocks << sb.blocklog {
            return Err(FsError::Corrupt("inode log item outside its buffer".into()));
        }
        let mut buf = self.read_ov(ov, off, blen)?;
        let l = &it.regions[0];
        let v3disk = sb.crc();
        let lsize = if v3disk { 176 } else { 96 };
        if l.len() < 96 || l.len() > lsize || le16(l, 0) != DINODE_MAGIC {
            return Err(FsError::Corrupt("bad log dinode".into()));
        }
        let dip = &mut buf[boff..boff + isz];
        if be16(dip, 0) != DINODE_MAGIC {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: bad magic in the inode buffer"
            )));
        }
        if dip[4] >= 3 {
            let dl = be64(dip, DI_LSN);
            if dl != 0 && dl != u64::MAX && cmp_lsn(dl, lsn) > 0 {
                return Ok(());
            }
        }
        let version = l[4];
        if version >= 3 && l.len() < 176 {
            return Err(FsError::Corrupt("short log dinode".into()));
        }
        let mut flushiter = le16(l, 30);
        if !v3disk {
            let dflush = be16(dip, 30);
            if flushiter < dflush {
                if dflush == 0x7FFF && flushiter < (0x7FFF >> 1) {
                    // wrapped: replay
                } else {
                    return Ok(());
                }
            }
            flushiter = 0;
        }
        let mode = le16(l, 2);
        let format = l[5];
        match mode & 0o170000 {
            0o100000 if !(format == 2 || format == 3) => {
                return Err(FsError::Corrupt("bad log dinode data fork format".into()));
            }
            0o040000 if !(1..=3).contains(&format) => {
                return Err(FsError::Corrupt("bad log dinode data fork format".into()));
            }
            _ => {}
        }
        let flags2 = if version >= 3 { le64(l, 120) } else { 0 };
        let nrext64 = version >= 3 && flags2 & DIFLAG2_NREXT64 != 0;
        let nblocks = le64(l, 64);
        let (nextents, anextents) = if nrext64 {
            if le16(l, 80) != 0 {
                return Err(FsError::Corrupt("bad log dinode extent counts".into()));
            }
            (le64(l, 24), u64::from(le32(l, 76)))
        } else {
            if version >= 3 && le64(l, 24) != 0 {
                return Err(FsError::Corrupt("bad log dinode padding".into()));
            }
            (u64::from(le32(l, 76)), u64::from(le16(l, 80)))
        };
        if nextents.saturating_add(anextents) > nblocks {
            return Err(FsError::Corrupt("bad log dinode extent counts".into()));
        }
        let forkoff = usize::from(l[82]);
        if forkoff > isz {
            return Err(FsError::Corrupt("bad log dinode fork offset".into()));
        }
        let counts = LoggedCounts {
            version,
            mode,
            format,
            nblocks,
            flags2,
            flushiter,
            nrext64,
            nextents,
            anextents,
        };
        put_logged_core(dip, l, lsn, &counts);
        put_logged_forks(dip, it, fields, nregs, forkoff, rdev, version, sb.crc())?;
        if v3disk {
            set_crc(dip, DI_CRC);
        }
        overlay_put(ov, off, buf);
        Ok(())
    }

    /// Free blocks, free inodes and allocated inodes as the AG headers
    /// (with `ov` applied) count them: what the kernel puts back into the
    /// lazily counted superblock fields at mount.
    pub(super) fn counters_from_ags(&self, ov: &Overlay) -> Result<(u64, u64, u64)> {
        let (mut ic, mut fi, mut fb) = (0u64, 0u64, 0u64);
        for agno in 0..self.sb.agcount {
            let f = self.read_ov(ov, self.agf_off(agno), 512)?;
            let i = self.read_ov(ov, self.agi_off(agno), 512)?;
            if be32(&f, 0) != super::alloc::magic::AGF || be32(&i, 0) != super::alloc::magic::AGI {
                return Err(FsError::Corrupt("AG header damaged".into()));
            }
            fb += u64::from(be32(&f, 52)) + u64::from(be32(&f, 48)) + u64::from(be32(&f, 60));
            ic += u64::from(be32(&i, super::alloc::AGI_COUNT));
            fi += u64::from(be32(&i, super::alloc::AGI_FREECOUNT));
        }
        Ok((ic, fi, fb))
    }
}

/// `xfs_bmbt_to_bmdr`: the in-memory root of a block map btree (a long
/// format btree block) to the packed root stored in the inode fork.
fn bmbt_to_bmdr(src: &[u8], dst: &mut [u8], crc: bool) -> Result<()> {
    let hdr = if crc { 72 } else { 24 };
    if src.len() < hdr || dst.len() < 4 {
        return Err(FsError::Corrupt("bad block map root in the log".into()));
    }
    let level = be16(src, 4);
    let numrecs = usize::from(be16(src, 6));
    let smax = (src.len() - hdr) / 16;
    let dmax = (dst.len() - 4) / 16;
    if numrecs > smax || numrecs > dmax {
        return Err(FsError::Corrupt("bad block map root in the log".into()));
    }
    dst[..4].fill(0);
    put16(dst, 0, level);
    put16(dst, 2, numrecs as u16);
    for i in 0..numrecs {
        let k = hdr + i * 8;
        dst[4 + i * 8..12 + i * 8].copy_from_slice(&src[k..k + 8]);
        let p = hdr + smax * 8 + i * 8;
        let q = 4 + dmax * 8 + i * 8;
        dst[q..q + 8].copy_from_slice(&src[p..p + 8]);
    }
    Ok(())
}

/// The values of a logged inode core that were checked and decoded before
/// the core is written.
#[derive(Clone, Copy)]
struct LoggedCounts {
    version: u8,
    mode: u16,
    format: u8,
    nblocks: u64,
    flags2: u64,
    flushiter: u16,
    nrext64: bool,
    nextents: u64,
    anextents: u64,
}

/// The logged core (little-endian) goes to the disk inode (big-endian).
fn put_logged_core(dip: &mut [u8], l: &[u8], lsn: u64, c: &LoggedCounts) {
    let LoggedCounts {
        version,
        mode,
        format,
        nblocks,
        flags2,
        flushiter,
        nrext64,
        nextents,
        anextents,
    } = *c;
    let bigtime = version >= 3 && flags2 & DIFLAG2_BIGTIME != 0;
    let ts = |dip: &mut [u8], at: usize| {
        if bigtime {
            put64(dip, at, le64(l, at));
        } else {
            put32(dip, at, le32(l, at));
            put32(dip, at + 4, le32(l, at + 4));
        }
    };
    put16(dip, 0, le16(l, 0));
    put16(dip, 2, mode);
    dip[4] = version;
    dip[5] = format;
    put16(dip, 6, le16(l, 6));
    put32(dip, 8, le32(l, 8));
    put32(dip, 12, le32(l, 12));
    put32(dip, 16, le32(l, 16));
    put16(dip, 20, le16(l, 20));
    put16(dip, 22, le16(l, 22));
    ts(dip, 32);
    ts(dip, 40);
    ts(dip, 48);
    put64(dip, 56, le64(l, 56));
    put64(dip, 64, nblocks);
    put32(dip, 72, le32(l, 72));
    dip[82] = l[82];
    dip[83] = l[83];
    put32(dip, 84, le32(l, 84));
    put16(dip, 88, le16(l, 88));
    put16(dip, 90, le16(l, 90));
    put32(dip, 92, le32(l, 92));
    if version >= 3 {
        put64(dip, 104, le64(l, 104));
        ts(dip, 144);
        put64(dip, 120, flags2);
        put32(dip, 128, le32(l, 128));
        put64(dip, 152, le64(l, 152));
        put64(dip, DI_LSN, lsn);
        dip[132..144].fill(0);
        dip[160..176].copy_from_slice(&l[160..176]);
        dip[24..32].fill(0);
    } else {
        put16(dip, 30, flushiter);
        dip[24..30].fill(0);
    }
    if nrext64 {
        put64(dip, 24, nextents);
        put32(dip, 76, anextents as u32);
        put16(dip, 80, 0);
    } else {
        put32(dip, 76, nextents as u32);
        put16(dip, 80, anextents as u16);
    }
}

/// The fork regions of a logged inode and its device number, written into
/// the disk inode.
#[allow(clippy::too_many_arguments)]
fn put_logged_forks(
    dip: &mut [u8],
    it: &Item,
    fields: u32,
    nregs: usize,
    forkoff: usize,
    rdev: u32,
    version: u8,
    crc: bool,
) -> Result<()> {
    let isz = dip.len();
    let core = if version >= 3 { 176 } else { 100 };
    let dsize = if forkoff != 0 {
        forkoff << 3
    } else {
        isz - core
    };
    let dsize = dsize.min(isz - core);
    let asize = if forkoff != 0 {
        (isz - core).saturating_sub(forkoff << 3)
    } else {
        0
    };
    if fields & ILOG_DEV != 0 {
        put32(dip, core, rdev);
    }
    if nregs > 2 {
        let mut at = 1;
        if fields & ILOG_DFORK != 0 {
            let src = it
                .regions
                .get(at)
                .ok_or_else(|| FsError::Corrupt("missing inode fork region".into()))?;
            at += 1;
            match fields & ILOG_DFORK {
                ILOG_DDATA | ILOG_DEXT => {
                    if src.len() > dsize {
                        return Err(FsError::Corrupt("inode fork region too long".into()));
                    }
                    dip[core..core + src.len()].copy_from_slice(src);
                }
                ILOG_DBROOT => {
                    bmbt_to_bmdr(src, &mut dip[core..core + dsize], crc)?;
                }
                _ => return Err(FsError::Corrupt("bad inode log fork flags".into())),
            }
        }
        if fields & ILOG_AFORK != 0 {
            let src = it
                .regions
                .get(at)
                .ok_or_else(|| FsError::Corrupt("missing inode fork region".into()))?;
            let a0 = core + (forkoff << 3);
            if forkoff == 0 || a0 + asize > isz {
                return Err(FsError::Corrupt("inode attribute fork missing".into()));
            }
            match fields & ILOG_AFORK {
                ILOG_ADATA | ILOG_AEXT => {
                    if src.len() > asize {
                        return Err(FsError::Corrupt("inode fork region too long".into()));
                    }
                    dip[a0..a0 + src.len()].copy_from_slice(src);
                }
                ILOG_ABROOT => {
                    bmbt_to_bmdr(src, &mut dip[a0..a0 + asize], crc)?;
                }
                _ => return Err(FsError::Corrupt("bad inode log fork flags".into())),
            }
        }
    }
    Ok(())
}

