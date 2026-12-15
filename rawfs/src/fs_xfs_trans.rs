//! Transactions: the metadata blocks an operation changes, kept in memory
//! until the commit logs them, writes them in place and marks the log clean.

use std::collections::BTreeMap;

use super::log::{self, Blft, BufItem};
use super::sb::Sb;
use super::util::*;
use super::{Vol, XfsFs};
use crate::fs_core::{FsError, Result};

/// One changed metadata buffer.
pub struct TBuf {
    pub data: Vec<u8>,
    pub old: Vec<u8>,
    pub kind: Blft,
    /// Pieces of one metadata block that lies in several extents: the byte
    /// offsets of the pieces after this one (the first), or `part` = 2 for
    /// a later piece (stamped together with the first).
    pub follow: Vec<u64>,
    pub part: u8,
}

/// The open transaction.
pub struct Txn {
    /// Buffers by byte offset.
    pub bufs: BTreeMap<u64, TBuf>,
    /// LSN the commit will give to every changed block.
    pub lsn: u64,
    /// Extents to free once the operation is done: until the commit the
    /// volume on disk still uses them, so nothing may be written there.
    pub frees: Vec<super::alloc::PendingFree>,
}

impl Vol {
    /// The transaction buffer at `off` (loaded on first use).
    pub fn tget(&mut self, off: u64, len: usize, kind: Blft) -> Result<&mut Vec<u8>> {
        Ok(&mut self.tbuf(off, len, kind)?.data)
    }

    /// The whole buffer at `off` (loaded on first use).
    fn tbuf(&mut self, off: u64, len: usize, kind: Blft) -> Result<&mut TBuf> {
        let present = self.tx.as_ref().is_some_and(|t| t.bufs.contains_key(&off));
        if !present {
            let mut old = vec![0u8; len];
            self.read_with(off, &mut old, None, false)?;
            let mut cur = old.clone();
            self.read_exact(off, &mut cur)?;
            let t = self
                .tx
                .as_mut()
                .ok_or_else(|| FsError::WriteRefused("no open transaction".into()))?;
            t.bufs.insert(
                off,
                TBuf {
                    data: cur,
                    old,
                    kind,
                    follow: Vec::new(),
                    part: 0,
                },
            );
        }
        let b = self
            .tx
            .as_mut()
            .expect("open")
            .bufs
            .get_mut(&off)
            .expect("present");
        if b.data.len() != len {
            return Err(FsError::Corrupt(format!(
                "buffer at {off} used with two sizes"
            )));
        }
        Ok(b)
    }

    /// A buffer for a block that gets new content (its old bytes are kept
    /// only to log the difference).
    pub fn tnew(&mut self, off: u64, len: usize, kind: Blft) -> Result<&mut Vec<u8>> {
        let b = self.tbuf(off, len, kind)?;
        b.data.fill(0);
        b.kind = kind;
        Ok(&mut b.data)
    }

    /// Forgets a buffer of the transaction (a block freed again).
    pub fn tdrop(&mut self, off: u64) {
        if let Some(t) = self.tx.as_mut()
            && let Some(b) = t.bufs.get(&off)
        {
            // Back to what is on disk: nothing to log for it.
            if b.data != b.old {
                let old = b.old.clone();
                t.bufs.get_mut(&off).expect("present").data = old;
            }
        }
    }

}

/// Stamps LSNs and recomputes checksums of a V5 metadata buffer by its
/// magic number (the way the kernel's write verifiers do).
pub fn restamp(b: &mut [u8], sb: &Sb, lsn: u64) {
    if !sb.crc() || b.len() < 64 {
        return;
    }
    let m32 = be32(b, 0);
    if m32 == super::alloc::magic::ATTR_RMT {
        let bs = sb.bs();
        for blk in b.chunks_mut(bs) {
            if be32(blk, 0) == m32 {
                put64(blk, 48, lsn);
                set_crc(blk, 12);
            }
        }
        return;
    }
    if let Some((lsn_at, crc_at)) = log::crc_layout(m32, be16(b, 8)) {
        put64(b, lsn_at, lsn);
        set_crc(b, crc_at);
        return;
    }
    if be16(b, 0) == super::inode::DINODE_MAGIC {
        let isz = usize::from(sb.inodesize);
        for ino in b.chunks_mut(isz) {
            if be16(ino, 0) == super::inode::DINODE_MAGIC && ino[4] == 3 {
                put64(ino, super::inode::DI_LSN, lsn);
                set_crc(ino, super::inode::DI_CRC);
            }
        }
    }
}

impl Txn {
    /// The piece of a block in several extents at `at`, as the whole block
    /// would be stamped (checksum, LSN).
    pub fn stamped_piece(&self, at: u64, sb: &Sb) -> Vec<u8> {
        let first = if self.bufs[&at].part == 1 {
            at
        } else {
            self.bufs
                .iter()
                .find(|(_, b)| b.part == 1 && b.follow.contains(&at))
                .map_or(at, |(&o, _)| o)
        };
        let mut offs = vec![first];
        offs.extend(self.bufs[&first].follow.iter().copied());
        let mut whole: Vec<u8> = offs.iter().flat_map(|o| self.bufs[o].data.clone()).collect();
        restamp(&mut whole, sb, self.lsn);
        let skip: usize = offs.iter().take_while(|&&o| o != at).map(|o| self.bufs[o].data.len()).sum();
        whole[skip..skip + self.bufs[&at].data.len()].to_vec()
    }
}

impl Vol {
    /// Says that the buffers at `offs` are the pieces, in order, of one block.
    pub fn tgroup(&mut self, offs: &[u64]) {
        let Some(t) = self.tx.as_mut() else { return };
        for (i, o) in offs.iter().enumerate() {
            if let Some(b) = t.bufs.get_mut(o) {
                b.part = if i == 0 { 1 } else { 2 };
                b.follow = if i == 0 { offs[1..].to_vec() } else { Vec::new() };
            }
        }
    }
}

impl XfsFs {
    /// Runs `work` as one transaction and commits it.
    pub(crate) fn op<T>(&mut self, work: impl FnOnce(&mut XfsFs) -> Result<T>) -> Result<T> {
        self.require_writable()?;
        if self.needs_recovery {
            self.recover_log()?;
        }
        let st = self
            .log_state
            .clone()
            .ok_or_else(|| FsError::WriteRefused("no log".into()))?;
        let lsn = (u64::from(st.cycle) << 32) | st.head;
        self.vol.tx = Some(Txn {
            bufs: BTreeMap::new(),
            lsn,
            frees: Vec::new(),
        });
        self.forget_maps();
        let r = work(self)
            .and_then(|v| self.vol.finish_frees().map(|_| v))
            .and_then(|v| self.vol.quota_update().map(|_| v));
        let r = match r {
            Ok(v) => self.commit().map(|_| v),
            Err(e) => {
                self.vol.tx = None;
                Err(e)
            }
        };
        self.forget_maps();
        crate::disk::clear_read_cache();
        r
    }

    /// Logs, writes in place and checkpoints the open transaction.
    fn commit(&mut self) -> Result<()> {
        let mut tx = self
            .vol
            .tx
            .take()
            .ok_or_else(|| FsError::WriteRefused("no transaction".into()))?;
        let geo = self
            .log_geo
            .clone()
            .ok_or_else(|| FsError::WriteRefused("no log".into()))?;
        let st = self
            .log_state
            .clone()
            .ok_or_else(|| FsError::WriteRefused("no log".into()))?;
        let sb = self.vol.sb.clone();
        // A block in several pieces is stamped as a whole.
        let groups: Vec<(u64, Vec<u64>)> = tx
            .bufs
            .iter()
            .filter(|(_, b)| b.part == 1)
            .map(|(&o, b)| (o, b.follow.clone()))
            .collect();
        for (first, follow) in groups {
            let offs: Vec<u64> = std::iter::once(first).chain(follow).collect();
            if offs.iter().all(|o| tx.bufs[o].data == tx.bufs[o].old) {
                continue;
            }
            let mut whole: Vec<u8> = offs.iter().flat_map(|o| tx.bufs[o].data.clone()).collect();
            restamp(&mut whole, &sb, tx.lsn);
            let mut at = 0;
            for o in offs {
                let b = tx.bufs.get_mut(&o).expect("piece");
                let n = b.data.len();
                b.data.copy_from_slice(&whole[at..at + n]);
                at += n;
            }
        }
        // Stamp what changed.
        for b in tx.bufs.values_mut() {
            if b.part != 0 || b.data == b.old {
                continue;
            }
            if b.kind == Blft::Dino {
                let isz = usize::from(sb.inodesize);
                for (i, ino) in b.data.chunks_mut(isz).enumerate() {
                    if ino[..] != b.old[i * isz..(i + 1) * isz]
                        && be16(ino, 0) == super::inode::DINODE_MAGIC
                        && ino[4] == 3
                    {
                        put64(ino, super::inode::DI_LSN, tx.lsn);
                        set_crc(ino, super::inode::DI_CRC);
                    }
                }
            } else if super::quota::QKind::of_blft(b.kind).is_some() {
                if sb.crc() {
                    super::quota::restamp_dquots(&mut b.data, &b.old, tx.lsn);
                }
            } else {
                restamp(&mut b.data, &sb, tx.lsn);
            }
        }
        let items: Vec<BufItem> = tx
            .bufs
            .iter()
            .filter(|(_, b)| b.data != b.old)
            .map(|(&off, b)| BufItem {
                daddr: off / 512,
                kind: b.kind,
                data: &b.data,
                old: &b.old,
            })
            .collect();
        if items.is_empty() {
            return Ok(());
        }
        let tid = (tx.lsn as u32) ^ 0x5852_4653 ^ ((tx.lsn >> 32) as u32).rotate_left(16);
        let (recs, _first, after) = log::build_transaction(&geo, &st, tid, &items)?;
        // Data written before the commit must be on the medium first.
        self.vol.flush_all()?;
        let fail = |fs: &mut XfsFs, e: FsError| {
            fs.broken = Some(e.to_string());
            e
        };
        for r in &recs {
            if let Err(e) = self.write_log(&geo, r) {
                return Err(fail(self, e));
            }
        }
        if let Err(e) = self.vol.flush_all() {
            return Err(fail(self, e.into()));
        }
        // The transaction is committed: from here a cut is replayed.
        self.log_state = Some(log::LogState { clean: false, ..after.clone() });
        for it in &items {
            if let Err(e) = self.vol.write_raw(it.daddr * 512, it.data) {
                return Err(fail(self, e));
            }
        }
        if let Err(e) = self.vol.flush_all() {
            return Err(fail(self, e.into()));
        }
        let (u, clean) = log::build_unmount(&geo, &after);
        if let Err(e) = self.write_log(&geo, &u) {
            return Err(fail(self, e));
        }
        if let Err(e) = self.vol.flush_all() {
            return Err(fail(self, e.into()));
        }
        self.log_state = Some(clean);
        // Keep the in-memory superblock in step.
        if let Some(b) = tx.bufs.get(&0)
            && let Ok(s) = Sb::parse(&b.data)
        {
            self.vol.sb = s;
        }
        Ok(())
    }

    /// Log recovery, the way the kernel does it at mount: replays the
    /// committed transactions (buffers, inodes, inode chunk creations),
    /// writes the result in place, refreshes the lazily counted superblock
    /// counters from the AG headers, then writes an unmount record so that
    /// the log is clean. A cut at any point leaves the log dirty and the
    /// next recovery redoes it (replay skips blocks that are already
    /// newer). Returns the number of blocks written.
    pub fn recover_log(&mut self) -> Result<usize> {
        if !self.needs_recovery {
            return Ok(0);
        }
        let geo = self
            .log_geo
            .clone()
            .ok_or_else(|| FsError::Unsupported("no log".into()))?;
        let st = self.vol.log_scan(&geo)?;
        if st.clean {
            self.needs_recovery = false;
            return Ok(0);
        }
        let (mut ov, attris) = self.vol.log_replay(&geo, &st)?;
        // Lazy counters: the kernel recounts them from the AG headers.
        let (ic, fi, fb) = self.vol.counters_from_ags(&ov)?;
        {
            let len = usize::from(self.vol.sb.sectsize);
            let mut b = self.vol.read_vec(0, len)?;
            let mut raw = vec![0u8; len];
            self.vol.read_with(0, &mut raw, Some(&ov), false)?;
            b.copy_from_slice(&raw);
            if be64(&b, super::sb::SB_ICOUNT) != ic
                || be64(&b, super::sb::SB_IFREE) != fi
                || be64(&b, super::sb::SB_FDBLOCKS) != fb
            {
                put64(&mut b, super::sb::SB_ICOUNT, ic);
                put64(&mut b, super::sb::SB_IFREE, fi);
                put64(&mut b, super::sb::SB_FDBLOCKS, fb);
                restamp(&mut b, &self.vol.sb, (u64::from(st.cycle) << 32) | st.head);
                super::recover::overlay_put(&mut ov, 0, b);
            }
        }
        for (off, b) in &ov {
            self.vol.write_raw(*off, b)?;
        }
        self.vol.flush_all()?;
        // Unfinished logged attribute operations are redone now, in one
        // transaction whose commit is also what makes the log clean.
        let (u, clean) = log::build_unmount(&geo, &st);
        let redo = !attris.is_empty();
        let n = if redo { 1 } else { u.bytes.len() as u64 / 512 };
        if !redo {
            self.write_log(&geo, &u)?;
        }
        // Blocks a torn record left after the head get the previous cycle,
        // so that the head is found right after the unmount record.
        for k in 0..160u64 {
            let b = st.head + n + k;
            let (blk, cycle) = if b < geo.bbs {
                (b, st.cycle.wrapping_sub(1))
            } else {
                (b - geo.bbs, st.cycle)
            };
            if blk == st.head {
                break;
            }
            let mut z = vec![0u8; 512];
            z[..4].copy_from_slice(&cycle.to_be_bytes());
            self.vol.log_raw_write(&geo, blk * 512, &z)?;
        }
        self.vol.flush_all()?;
        self.log_state = Some(if redo {
            log::LogState { clean: false, ..st.clone() }
        } else {
            clean
        });
        self.needs_recovery = false;
        // The volume now holds what the overlay showed.
        self.vol.overlay.clear();
        self.vol.attr_patch.clear();
        crate::disk::clear_read_cache();
        let mut raw = vec![0u8; usize::from(self.vol.sb.sectsize)];
        self.vol.read_raw(0, &mut raw)?;
        self.vol.sb = Sb::parse(&raw)?;
        self.forget_maps();
        if redo && let Err(e) = self.redo_attris(&geo, &attris) {
            // Still dirty: the next recovery starts again from the log.
            self.needs_recovery = true;
            self.log_state = Some(st);
            return Err(e);
        }
        Ok(ov.len())
    }

    /// Completes the unfinished attribute operations of a recovered log (see
    /// `fs_xfs_attri.rs`): every changed attribute fork is written in one
    /// transaction; the log is dirty until its commit (or, when nothing had to
    /// change, until the unmount record written here).
    fn redo_attris(
        &mut self,
        geo: &log::LogGeo,
        attris: &[super::attri::AttrIntent],
    ) -> Result<()> {
        let plan = self.vol.attri_plan(attris)?;
        self.op(|fs| {
            for (ino, list) in plan {
                let mut i = fs.vol.read_inode(ino)?;
                if fs.vol.attrs_all(&i)? == list {
                    continue;
                }
                fs.vol.attr_store(&mut i, list)?;
                fs.vol.iput(&i)?;
            }
            Ok(())
        })?;
        let Some(st) = self.log_state.clone() else {
            return Ok(());
        };
        if !st.clean {
            let (u, clean) = log::build_unmount(geo, &st);
            self.write_log(geo, &u)?;
            self.vol.flush_all()?;
            self.log_state = Some(clean);
        }
        Ok(())
    }

    /// Writes a committed transaction of the given log items (each a list of
    /// regions, the first one its format) at the head of the log and leaves the
    /// log dirty, without changing any block: the image of a crash between
    /// the logging of an operation and its end. For tests of log recovery.
    #[doc(hidden)]
    pub fn log_items_without_effect(&mut self, items: &[Vec<Vec<u8>>]) -> Result<()> {
        self.require_writable()?;
        if self.needs_recovery {
            self.recover_log()?;
        }
        let geo = self
            .log_geo
            .clone()
            .ok_or_else(|| FsError::WriteRefused("no log".into()))?;
        let st = self
            .log_state
            .clone()
            .ok_or_else(|| FsError::WriteRefused("no log".into()))?;
        let tid = (st.head as u32) ^ 0x5852_4654;
        let (recs, _, after) = log::build_item_transaction(&geo, &st, tid, items)?;
        for r in &recs {
            self.write_log(&geo, r)?;
        }
        self.vol.flush_all()?;
        // The first record is the new tail of a log that was clean.
        let tail = if st.clean { st.head } else { st.tail };
        self.log_state = Some(log::LogState { clean: false, tail, ..after });
        Ok(())
    }

    fn write_log(&mut self, geo: &log::LogGeo, r: &log::Record) -> Result<()> {
        let bbs = geo.bbs;
        let n = r.bytes.len() as u64 / 512;
        if r.blk + n <= bbs {
            self.vol.log_raw_write(geo, r.blk * 512, &r.bytes)
        } else {
            let first = ((bbs - r.blk) * 512) as usize;
            self.vol
                .log_raw_write(geo, r.blk * 512, &r.bytes[..first])?;
            self.vol.log_raw_write(geo, 0, &r.bytes[first..])
        }
    }
}

impl Vol {
    /// Writes straight to the source.
    pub fn write_raw(&self, off: u64, data: &[u8]) -> Result<()> {
        crate::disk::write_all_at(&*self.src, self.base + off, data)?;
        crate::disk::DEVICE_WRITTEN
            .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}
