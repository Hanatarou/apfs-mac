//! The XFS log (internal log only): finding the head, telling a clean log
//! from a dirty one, replaying buffer transactions, and writing records.
//!
//! Layout reminders (all from the on-disk format documentation):
//! - the log is a ring of 512-byte basic blocks (BB); each record is a
//!   header block followed by data blocks, and the first word of every
//!   data block is replaced by the record's cycle number (the original
//!   words are kept in the header's `h_cycle_data`);
//! - the head is where the cycle number drops; the last record before the
//!   head is an unmount record when the log is clean;
//! - operations inside records carry a transaction id, a client id and
//!   flags (start, commit, continue, was-continued, end, unmount).

use std::collections::{BTreeMap, HashMap};

use super::Vol;
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const HEADER_MAGIC: u32 = 0xFEED_BABE;
pub const BB: u64 = 512;
/// Data bytes covered by the cycle words of one header block.
const HEADER_CYCLE_SIZE: usize = 32 * 1024;
/// Iclog size we write (and the largest record data we emit).
pub const ICLOG_SIZE: usize = 32 * 1024;
/// Bytes of the record header covered by its checksum.
const REC_CRC_SIZE: usize = 328;
const H_CRC: usize = 32;

pub const CLIENT_TRANS: u8 = 0x69;
pub const CLIENT_LOG: u8 = 0xAA;
pub const OP_START: u8 = 0x01;
pub const OP_COMMIT: u8 = 0x02;
pub const OP_CONTINUE: u8 = 0x04;
pub const OP_WAS_CONT: u8 = 0x08;
pub const OP_END: u8 = 0x10;
pub const OP_UNMOUNT: u8 = 0x20;

pub const TRANS_MAGIC: u32 = 0x5452_414E; // "TRAN"
pub const TRANS_CHECKPOINT: u32 = 40;
pub const LI_BUF: u16 = 0x123C;
pub const BLF_CANCEL: u16 = 1 << 1;
pub const BLF_CHUNK: usize = 128;

/// Buffer types (`XFS_BLFT_*`), stored in the top 5 bits of `blf_flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Blft {
    UDquot = 1,
    PDquot = 2,
    GDquot = 3,
    Btree = 4,
    Agf = 5,
    Agfl = 6,
    Agi = 7,
    Dino = 8,
    Symlink = 9,
    DirBlock = 10,
    DirData = 11,
    DirFree = 12,
    DirLeaf1 = 13,
    DirLeafN = 14,
    DaNode = 15,
    AttrLeaf = 16,
    AttrRmt = 17,
    Sb = 18,
    RtBitmap = 19,
    RtSummary = 20,
}

/// Where the log is and how it is written.
#[derive(Debug, Clone)]
pub struct LogGeo {
    /// Byte offset of the first log block (relative to the volume).
    pub start: u64,
    /// Size in basic blocks.
    pub bbs: u64,
    /// Records are padded to a multiple of this many bytes.
    pub roundoff: usize,
    /// Most payload bytes one record carries (a small log takes smaller
    /// records, so that two of them and the unmount record always fit).
    pub rec_cap: usize,
    /// Basic blocks of the unmount record (header, padded data).
    pub um_bbs: u64,
    pub uuid: [u8; 16],
    pub v2: bool,
    /// The log is on its own device (it starts at byte 0 of it).
    pub external: bool,
}

/// Smallest log (basic blocks) the scanner works on: a header block and a
/// data block for a record, and the same again for the record before it.
pub const MIN_LOG_BBS: u64 = 4;
/// Payload bytes of the unmount record (one operation header, the unmount
/// body).
const UNMOUNT_PAYLOAD: usize = 20;

/// The largest record (header block and data, padded) written to a log of
/// `bbs` basic blocks: the iclog size, or for a small log half of it, so
/// that a record never covers more than half the ring.
fn max_record(bbs: u64) -> usize {
    let half = (bbs / 2).clamp(2, (ICLOG_SIZE / 512) as u64) as usize;
    half * 512
}

/// The padding unit of the records: the log stripe unit or the sector
/// size, cut so that two padded units fit a record of the log.
fn roundoff_for(sb: &super::sb::Sb, bbs: u64) -> usize {
    let sect = usize::from(sb.logsectsize).max(512);
    let sunit = if sb.has_logv2() && sb.logsunit > 1 {
        sb.logsunit as usize
    } else {
        512
    };
    // A stripe unit past half a record cannot be real (it would leave no
    // room for a payload): cut there, so no sum can go below zero.
    let cut = (max_record(bbs) / 2) / 512 * 512;
    sunit.max(sect).min(cut.max(512))
}

/// Basic blocks of the unmount record for a padding unit.
fn unmount_bbs(roundoff: usize) -> u64 {
    ((512 + UNMOUNT_PAYLOAD).next_multiple_of(roundoff) / 512) as u64
}

/// The smallest log, in basic blocks, the writer can keep a transaction
/// in: the smallest transaction record, the unmount record and one spare
/// block (so the head can always be told from the tail by its cycle).
pub fn min_log_bbs(sb: &super::sb::Sb) -> u64 {
    let bbs = u64::from(sb.logblocks) << (sb.blocklog.max(9) - 9);
    let ro = roundoff_for(sb, bbs.max(MIN_LOG_BBS));
    let trans = ((512usize + 1).next_multiple_of(ro) / 512) as u64;
    (trans + unmount_bbs(ro) + 1).max(MIN_LOG_BBS)
}

/// The cycle after `c` (the magic number of a record header is never used
/// as a cycle, and 0 is the cycle of an unwritten block).
fn next_cycle(c: u32) -> u32 {
    let mut n = c.wrapping_add(1);
    if n == HEADER_MAGIC || n == 0 {
        n = n.wrapping_add(1);
    }
    n
}

/// The state of the log found on disk.
#[derive(Debug, Clone)]
pub struct LogState {
    /// Block where the next record goes.
    pub head: u64,
    /// Cycle of the next record.
    pub cycle: u32,
    /// Block of the last record before the head.
    pub prev: u64,
    pub clean: bool,
    /// Tail block of the last record (where recovery would start).
    pub tail: u64,
}

impl LogGeo {
    pub fn of(vol: &Vol) -> Option<LogGeo> {
        let sb = &vol.sb;
        let external = sb.logstart == 0;
        if external && vol.logdev.is_none() {
            return None;
        }
        let bbs = u64::from(sb.logblocks) << (sb.blocklog.max(9) - 9);
        let roundoff = roundoff_for(sb, bbs.max(MIN_LOG_BBS));
        // Whole padding units only: a padded record never passes the cap.
        let rec = max_record(bbs.max(MIN_LOG_BBS)) / roundoff * roundoff;
        let cap = rec.saturating_sub(roundoff.max(512));
        Some(LogGeo {
            start: if external { 0 } else { sb.fsb_to_byte(sb.logstart) },
            bbs,
            roundoff,
            rec_cap: cap - cap % 8,
            um_bbs: unmount_bbs(roundoff),
            uuid: sb.uuid,
            v2: sb.has_logv2(),
            external,
        })
    }
}

/// Cycle number stamped in a block (the header's cycle for header blocks).
fn block_cycle(b: &[u8]) -> u32 {
    if be32(b, 0) == HEADER_MAGIC {
        be32(b, 4)
    } else {
        be32(b, 0)
    }
}

/// One parsed record header.
#[derive(Debug, Clone)]
struct RecHdr {
    cycle: u32,
    len: usize,
    lsn: u64,
    tail_lsn: u64,
    num_logops: u32,
    hblks: u64,
}

fn parse_rec_hdr(b: &[u8]) -> Option<RecHdr> {
    if be32(b, 0) != HEADER_MAGIC {
        return None;
    }
    let version = be32(b, 8);
    if version != 1 && version != 2 {
        return None;
    }
    let len = be32(b, 12) as usize;
    let size = be32(b, 320) as usize;
    let hblks = if version == 2 && size > HEADER_CYCLE_SIZE {
        size.div_ceil(HEADER_CYCLE_SIZE) as u64
    } else {
        1
    };
    if len == 0 || len > 256 * 1024 || hblks > 8 {
        return None;
    }
    Some(RecHdr {
        cycle: be32(b, 4),
        len,
        lsn: be64(b, 16),
        tail_lsn: be64(b, 24),
        num_logops: be32(b, 40),
        hblks,
    })
}

impl Vol {
    fn log_read(&self, geo: &LogGeo, blk: u64, n: u64) -> Result<Vec<u8>> {
        // Reads n blocks starting at blk, wrapping at the end of the log.
        let mut out = vec![0u8; (n * BB) as usize];
        let mut done = 0u64;
        while done < n {
            let b = (blk + done) % geo.bbs;
            let k = (geo.bbs - b).min(n - done);
            let at = (done * BB) as usize;
            self.log_raw_read(geo, b * BB, &mut out[at..at + (k * BB) as usize])?;
            done += k;
        }
        Ok(out)
    }

    fn log_cycle(&self, geo: &LogGeo, blk: u64) -> Result<u32> {
        Ok(block_cycle(&self.log_read(geo, blk, 1)?))
    }

    /// Finds the head and decides whether the log is clean.
    pub fn log_scan(&self, geo: &LogGeo) -> Result<LogState> {
        let bbs = geo.bbs;
        if bbs < MIN_LOG_BBS {
            return Err(FsError::Corrupt("log too small".into()));
        }
        let first = self.log_cycle(geo, 0)?;
        if first == 0 {
            return Ok(LogState {
                head: 0,
                cycle: 1,
                prev: 0,
                clean: true,
                tail: 0,
            });
        }
        let last = self.log_cycle(geo, bbs - 1)?;
        // `head` is the first block of the stale cycle.
        let (mut head, stop) = if last == 0 {
            // Never wrapped: first zeroed block.
            (self.first_with(geo, 0, bbs - 1, |c| c == 0)?, 0)
        } else if first == last {
            (bbs, last.wrapping_sub(1))
        } else {
            (self.first_with(geo, 0, bbs - 1, |c| c == last)?, last)
        };
        // Out-of-order writes can leave holes: move the head back to the
        // earliest stale block of the window before it.
        let window = bbs.min(4096);
        let from = head.saturating_sub(window);
        let blocks = self.log_read(geo, from, head - from)?;
        for i in 0..(head - from) {
            let c = block_cycle(&blocks[(i * BB) as usize..]);
            if c == stop {
                head = from + i;
                break;
            }
        }
        // A stale block of the current cycle shortly after the head means
        // writes went out of order: refuse to call that clean.
        let head_cycle_of_records = if head == bbs || head == 0 {
            // Last records end at the physical end.
            self.log_cycle(geo, bbs - 1)?
        } else {
            self.log_cycle(geo, head - 1)?
        };
        let mut holes = false;
        if head < bbs {
            let span = window.min(bbs - head);
            let after = self.log_read(geo, head, span)?;
            for i in 0..span {
                if block_cycle(&after[(i * BB) as usize..]) == head_cycle_of_records {
                    holes = true;
                    break;
                }
            }
        }
        // The last record before the head.
        let (rblk, rh) = self.last_record_before(geo, head % bbs, head_cycle_of_records)?;
        let end = rblk + rh.hblks + (rh.len as u64).div_ceil(BB);
        if end % bbs != head % bbs {
            // That record is cut short: recovery would start the head there.
            return Ok(LogState {
                head: rblk,
                cycle: rh.cycle,
                prev: rblk,
                clean: false,
                tail: rh.tail_lsn & 0xFFFF_FFFF,
            });
        }
        let mut clean = false;
        if rh.num_logops == 1 {
            let op = self.log_read(geo, (rblk + rh.hblks) % bbs, 1)?;
            // tid, len, client id, then the flags byte.
            clean = op[9] & OP_UNMOUNT != 0;
        }
        Ok(LogState {
            head: end % bbs,
            cycle: if end >= bbs { next_cycle(rh.cycle) } else { rh.cycle },
            prev: rblk,
            clean: clean && !holes,
            tail: rh.tail_lsn & 0xFFFF_FFFF,
        })
    }

    /// Binary search for the first block in [lo, hi] whose cycle satisfies
    /// `pred`, given that the blocks before it do not.
    fn first_with(
        &self,
        geo: &LogGeo,
        mut lo: u64,
        mut hi: u64,
        pred: impl Fn(u32) -> bool,
    ) -> Result<u64> {
        if !pred(self.log_cycle(geo, hi)?) {
            return Ok(hi + 1);
        }
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if pred(self.log_cycle(geo, mid)?) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Ok(lo)
    }

    /// Searches backwards from `head` for a record header of `cycle`.
    fn last_record_before(&self, geo: &LogGeo, head: u64, cycle: u32) -> Result<(u64, RecHdr)> {
        let mut b = head;
        for _ in 0..geo.bbs.min(1 << 20) {
            b = if b == 0 { geo.bbs - 1 } else { b - 1 };
            let blk = self.log_read(geo, b, 1)?;
            if be32(&blk, 0) == HEADER_MAGIC
                && let Some(h) = parse_rec_hdr(&blk)
                && h.lsn & 0xFFFF_FFFF == b
                && (h.cycle == cycle || h.cycle.wrapping_add(1) == cycle)
            {
                return Ok((b, h));
            }
        }
        Err(FsError::Corrupt(
            "no log record found before the log head".into(),
        ))
    }

    /// Reads, checks and unpacks the record at `blk`: (header, data).
    fn read_record(&self, geo: &LogGeo, blk: u64) -> Result<(RecHdr, Vec<u8>)> {
        let hb = self.log_read(geo, blk, 1)?;
        let h = parse_rec_hdr(&hb)
            .ok_or_else(|| FsError::Corrupt("bad log record header".into()))?;
        let hdrs = self.log_read(geo, blk, h.hblks)?;
        let nblk = (h.len as u64).div_ceil(BB);
        let mut data = self.log_read(geo, blk + h.hblks, nblk)?;
        // Checksum over the header, extra headers and data as written.
        if self.sb.crc() {
            let mut crc = crc32c_update(0xFFFF_FFFF, &hdrs[..H_CRC]);
            crc = crc32c_update(crc, &[0; 4]);
            crc = crc32c_update(crc, &hdrs[H_CRC + 4..REC_CRC_SIZE]);
            for x in 1..h.hblks as usize {
                crc = crc32c_update(crc, &hdrs[x * 512..x * 512 + 4 + 256]);
            }
            crc = crc32c_update(crc, &data[..h.len]);
            if !crc != le32(&hdrs, H_CRC) {
                return Err(FsError::Corrupt(format!(
                    "log record at block {blk}: checksum mismatch"
                )));
            }
        }
        // Restore the words the cycle stamps replaced.
        for i in 0..nblk as usize {
            let (x, j) = (i / 64, i % 64);
            let src = if x == 0 {
                44 + j * 4
            } else {
                x * 512 + 4 + j * 4
            };
            if src + 4 > hdrs.len() {
                break;
            }
            data[i * 512..i * 512 + 4].copy_from_slice(&hdrs[src..src + 4]);
        }
        data.truncate(h.len);
        Ok((h, data))
    }

    /// Replays the committed buffer transactions between the tail and the
    /// head into an overlay. Fails (Unsupported) when the log holds other
    /// kinds of items, which only the kernel can replay.
    pub fn log_replay(
        &self,
        geo: &LogGeo,
        st: &LogState,
    ) -> Result<(BTreeMap<u64, Vec<u8>>, Vec<super::attri::AttrIntent>)> {
        let mut blk = st.tail;
        let mut recs: Vec<(RecHdr, Vec<u8>)> = Vec::new();
        let mut guard = 0u64;
        while blk != st.head {
            guard += 1;
            if guard > geo.bbs {
                return Err(FsError::Corrupt("log walk does not reach the head".into()));
            }
            // A record that fails its checksum is a torn write: the log ends.
            let (h, d) = self.read_record(geo, blk)?;
            blk = (blk + h.hblks + (h.len as u64).div_ceil(BB)) % geo.bbs;
            recs.push((h, d));
        }
        // Reassemble transactions.
        use super::recover::Tr;
        let mut open: HashMap<u32, Tr> = HashMap::new();
        let mut done: Vec<Tr> = Vec::new();
        for (h, d) in &recs {
            let mut at = 0usize;
            for _ in 0..h.num_logops {
                if at + 12 > d.len() {
                    return Err(FsError::Corrupt(
                        "log operation header past the record end".into(),
                    ));
                }
                let tid = be32(d, at);
                let len = be32(d, at + 4) as usize;
                let client = d[at + 8];
                let flags = d[at + 9];
                at += 12;
                if at + len > d.len() {
                    return Err(FsError::Corrupt("log operation past the record end".into()));
                }
                let payload = &d[at..at + len];
                at += len;
                if client != CLIENT_TRANS && client != CLIENT_LOG {
                    return Err(FsError::Corrupt("bad log client id".into()));
                }
                if let std::collections::hash_map::Entry::Vacant(e) = open.entry(tid) {
                    if flags & OP_START != 0 {
                        e.insert(Tr {
                            lsn: h.lsn,
                            regions: Vec::new(),
                        });
                    }
                    continue;
                }
                let mut f = flags & !OP_END;
                if f & OP_WAS_CONT != 0 {
                    f &= !OP_CONTINUE;
                }
                match f {
                    0 | OP_CONTINUE => {
                        if !payload.is_empty() {
                            open.get_mut(&tid)
                                .expect("open")
                                .regions
                                .push(payload.to_vec());
                        }
                    }
                    OP_WAS_CONT => {
                        let t = open.get_mut(&tid).expect("open");
                        match t.regions.last_mut() {
                            Some(r) => r.extend_from_slice(payload),
                            None => t.regions.push(payload.to_vec()),
                        }
                    }
                    OP_COMMIT => done.push(open.remove(&tid).expect("open")),
                    _ => {
                        open.remove(&tid);
                    }
                }
            }
        }
        self.replay_trans(done)
    }
}

/// Compares two LSNs (cycle, then block).
pub fn cmp_lsn(a: u64, b: u64) -> i32 {
    let (ca, cb) = (a >> 32, b >> 32);
    if ca != cb {
        return if ca < cb { -1 } else { 1 };
    }
    let (ba, bb) = (a & 0xFFFF_FFFF, b & 0xFFFF_FFFF);
    if ba == bb {
        0
    } else if ba < bb {
        -1
    } else {
        1
    }
}

/// Where a V5 metadata block keeps its LSN and its checksum: (LSN at, CRC
/// at), by the magic of its first four bytes or, for the directory and
/// attribute leaf and node blocks, of the two bytes at 8. The one table the
/// reader (`buf_lsn`) and the writer (`restamp`) share.
pub(crate) fn crc_layout(m32: u32, m16: u16) -> Option<(usize, usize)> {
    use super::alloc::magic as m;
    Some(match m32 {
        m::ABTB3 | m::ABTC3 | m::IBT3 | m::FIBT3 | m::RMAP3 | m::REFC3 => (24, 52),
        m::BMAP3 | m::RTRMAP3 | m::RTREFC3 => (32, 64),
        m::AGF => (208, 216),
        m::AGI => (320, 312),
        m::AGFL => (24, 32),
        super::sb::SB_MAGIC => (super::sb::SB_LSN, super::sb::SB_CRC),
        // Realtime group bitmap ("BMPZ") and summary ("SUMY") blocks.
        0x424D_505A | 0x5355_4D59 => (24, 4),
        m::DIR3_BLOCK | m::DIR3_DATA | m::DIR3_FREE => (16, 4),
        // One header and one checksum for the whole extent.
        m::SYMLINK | m::ATTR_RMT => (48, 12),
        _ => match m16 {
            super::dir::DIR3_LEAF1_MAGIC
            | super::dir::DIR3_LEAFN_MAGIC
            | super::attr::ATTR3_LEAF_MAGIC
            | super::dir::DA3_NODE_MAGIC => (24, 12),
            _ => return None,
        },
    })
}

/// The LSN stamped in a V5 metadata block, when it has one.
pub fn buf_lsn(b: &[u8], sb: &super::sb::Sb) -> Option<u64> {
    if !sb.crc() || b.len() < 64 {
        return None;
    }
    let m32 = be32(b, 0);
    // The remote attribute blocks are stamped one filesystem block at a
    // time: there is no single LSN for a run of them.
    if m32 == super::alloc::magic::ATTR_RMT {
        return None;
    }
    crc_layout(m32, be16(b, 8)).map(|(lsn_at, _)| be64(b, lsn_at))
}

/// One buffer to log: where it is, its type, and its new and old bytes.
pub struct BufItem<'a> {
    pub daddr: u64,
    pub kind: Blft,
    pub data: &'a [u8],
    pub old: &'a [u8],
}

/// Builds the op stream (flags, payload) of one transaction.
fn transaction_ops(items: &[BufItem]) -> Vec<(u8, Vec<u8>)> {
    let mut ops: Vec<(u8, Vec<u8>)> = vec![(OP_START, Vec::new())];
    let mut logged = Vec::new();
    for it in items {
        let chunks = it.data.len().div_ceil(BLF_CHUNK);
        let dirty: Vec<bool> = (0..chunks)
            .map(|c| {
                let s = c * BLF_CHUNK;
                let e = (s + BLF_CHUNK).min(it.data.len());
                it.data[s..e] != it.old[s..e]
            })
            .collect();
        if !dirty.iter().any(|&d| d) {
            continue;
        }
        let map_size = chunks.div_ceil(32);
        let mut regions: Vec<Vec<u8>> = Vec::new();
        let mut c = 0;
        while c < chunks {
            if !dirty[c] {
                c += 1;
                continue;
            }
            let mut k = c;
            while k < chunks && dirty[k] {
                k += 1;
            }
            let mut r = it.data[c * BLF_CHUNK..(k * BLF_CHUNK).min(it.data.len())].to_vec();
            r.resize((k - c) * BLF_CHUNK, 0);
            regions.push(r);
            c = k;
        }
        let mut f = vec![0u8; 20 + map_size * 4];
        f[0..2].copy_from_slice(&LI_BUF.to_le_bytes());
        f[2..4].copy_from_slice(&((1 + regions.len()) as u16).to_le_bytes());
        // The buffer type in the top bits; a dquot block also says which
        // kind of quota it holds (XFS_BLF_UDQUOT_BUF).
        let quota_bit: u16 = super::quota::QKind::of_blft(it.kind).map_or(0, |k| k.blf_bit());
        f[4..6].copy_from_slice(&(((it.kind as u16) << 11) | quota_bit).to_le_bytes());
        f[6..8].copy_from_slice(&((it.data.len() / 512) as u16).to_le_bytes());
        f[8..16].copy_from_slice(&(it.daddr as i64).to_le_bytes());
        f[16..20].copy_from_slice(&(map_size as u32).to_le_bytes());
        for (i, d) in dirty.iter().enumerate() {
            if *d {
                let w = 20 + (i / 32) * 4;
                let v = le32(&f, w) | (1 << (i % 32));
                f[w..w + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        logged.push((f, regions));
    }
    let mut th = Vec::with_capacity(16);
    th.extend_from_slice(&TRANS_MAGIC.to_le_bytes());
    th.extend_from_slice(&TRANS_CHECKPOINT.to_le_bytes());
    th.extend_from_slice(&0u32.to_le_bytes());
    th.extend_from_slice(&(logged.len() as u32).to_le_bytes());
    ops.push((0, th));
    for (f, regions) in logged {
        ops.push((0, f));
        for r in regions {
            ops.push((0, r));
        }
    }
    ops.push((OP_COMMIT, Vec::new()));
    ops
}

/// One record ready to be written: start block and bytes.
pub struct Record {
    pub blk: u64,
    pub bytes: Vec<u8>,
}

/// Lays out the records of a transaction from the head on. Returns the
/// records, the LSN of the first one and the new head state.
pub fn build_transaction(
    geo: &LogGeo,
    st: &LogState,
    tid: u32,
    items: &[BufItem],
) -> Result<(Vec<Record>, u64, LogState)> {
    let ops = transaction_ops(items);
    if ops.len() == 3 {
        // Nothing changed.
        return Ok((Vec::new(), 0, st.clone()));
    }
    layout_ops(geo, st, tid, ops)
}

/// A transaction of whole log items (each a list of regions, the first one
/// the item's format) as the op stream of `build_transaction`: used to put
/// intent items into a log (a crash image for tests).
pub fn build_item_transaction(
    geo: &LogGeo,
    st: &LogState,
    tid: u32,
    items: &[Vec<Vec<u8>>],
) -> Result<(Vec<Record>, u64, LogState)> {
    let mut ops: Vec<(u8, Vec<u8>)> = vec![(OP_START, Vec::new())];
    let mut th = Vec::with_capacity(16);
    th.extend_from_slice(&TRANS_MAGIC.to_le_bytes());
    th.extend_from_slice(&TRANS_CHECKPOINT.to_le_bytes());
    th.extend_from_slice(&0u32.to_le_bytes());
    th.extend_from_slice(&(items.len() as u32).to_le_bytes());
    ops.push((0, th));
    for it in items {
        for r in it {
            ops.push((0, r.clone()));
        }
    }
    ops.push((OP_COMMIT, Vec::new()));
    layout_ops(geo, st, tid, ops)
}

/// Packs an op stream into records from the head on.
fn layout_ops(
    geo: &LogGeo,
    st: &LogState,
    tid: u32,
    ops: Vec<(u8, Vec<u8>)>,
) -> Result<(Vec<Record>, u64, LogState)> {
    // Pack ops into record payloads, splitting long ones.
    let cap = geo.rec_cap;
    if cap < 64 {
        return Err(FsError::WriteRefused("the log is too small to write to".into()));
    }
    let mut payloads: Vec<(Vec<u8>, u32)> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut nops = 0u32;
    for (flags, data) in &ops {
        let mut rest: &[u8] = data;
        let mut first = true;
        loop {
            if cur.len() + 12 + 16 > cap && !(rest.is_empty() && cur.len() + 12 <= cap) {
                payloads.push((std::mem::take(&mut cur), nops));
                nops = 0;
            }
            let room = cap - cur.len() - 12;
            let take = rest.len().min(room);
            let mut f = *flags;
            let more = take < rest.len();
            if !first {
                f |= OP_WAS_CONT;
                if !more {
                    f |= OP_END;
                }
            }
            if more {
                f |= OP_CONTINUE;
            }
            cur.extend_from_slice(&tid.to_be_bytes());
            cur.extend_from_slice(&(take as u32).to_be_bytes());
            cur.push(CLIENT_TRANS);
            cur.push(f);
            cur.extend_from_slice(&[0, 0]);
            cur.extend_from_slice(&rest[..take]);
            nops += 1;
            rest = &rest[take..];
            first = false;
            if rest.is_empty() {
                break;
            }
        }
    }
    if !cur.is_empty() {
        payloads.push((cur, nops));
    }
    let mut out = Vec::new();
    let mut s = st.clone();
    let first_lsn = (u64::from(s.cycle) << 32) | s.head;
    // On a clean log this transaction is the oldest record that matters;
    // on a dirty one (attribute intents being redone after a recovery, see
    // `fs_xfs_attri.rs`) the records of the log keep being needed until the
    // unmount record, so the tail stays where it is.
    let (tail_lsn, live) = if st.clean {
        (first_lsn, 0)
    } else {
        let c = if st.tail <= st.head { st.cycle } else { st.cycle.wrapping_sub(1) };
        ((u64::from(c) << 32) | st.tail, (st.head + geo.bbs - st.tail) % geo.bbs)
    };
    let mut total = 0u64;
    for (p, n) in payloads {
        let rec = pack_record(geo, &s, tail_lsn, &p, n);
        total += rec.len() as u64 / BB;
        let blk = s.head;
        advance(geo, &mut s, rec.len() as u64 / BB, blk);
        out.push(Record { blk, bytes: rec });
    }
    // The records, the unmount record after them and a spare margin must
    // all fit in the ring without the head reaching the tail (the start
    // of this transaction).
    let margin = geo.um_bbs + 1 + (geo.bbs / 16).min(61);
    if total + live + margin > geo.bbs {
        return Err(FsError::WriteRefused(
            "the change is too large for the log".into(),
        ));
    }
    Ok((out, first_lsn, s))
}

/// The unmount record that marks the log clean, at the head.
pub fn build_unmount(geo: &LogGeo, st: &LogState) -> (Record, LogState) {
    let mut p = Vec::with_capacity(20);
    p.extend_from_slice(&0xB0C0_D0D0u32.to_be_bytes());
    p.extend_from_slice(&8u32.to_be_bytes());
    p.push(CLIENT_LOG);
    p.push(OP_UNMOUNT);
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&0x556Eu16.to_le_bytes());
    p.extend_from_slice(&[0; 6]);
    let lsn = (u64::from(st.cycle) << 32) | st.head;
    let rec = pack_record(geo, st, lsn, &p, 1);
    let mut s = st.clone();
    let blk = s.head;
    advance(geo, &mut s, rec.len() as u64 / BB, blk);
    s.clean = true;
    (Record { blk, bytes: rec }, s)
}

/// Moves the head past a record of `n` blocks written at `blk`.
fn advance(geo: &LogGeo, s: &mut LogState, n: u64, blk: u64) {
    let end = blk + n;
    s.prev = blk;
    if end >= geo.bbs {
        s.head = end - geo.bbs;
        s.cycle = next_cycle(s.cycle);
    } else {
        s.head = end;
    }
    s.clean = false;
}

/// Header plus padded, cycle-stamped data of one record.
fn pack_record(geo: &LogGeo, s: &LogState, tail_lsn: u64, payload: &[u8], nops: u32) -> Vec<u8> {
    let total = (512 + payload.len()).next_multiple_of(geo.roundoff);
    let dlen = total - 512;
    let mut rec = vec![0u8; total];
    rec[512..512 + payload.len()].copy_from_slice(payload);
    let lsn = (u64::from(s.cycle) << 32) | s.head;
    let h = &mut rec[..512];
    put32(h, 0, HEADER_MAGIC);
    put32(h, 4, s.cycle);
    put32(h, 8, if geo.v2 { 2 } else { 1 });
    put32(h, 12, dlen as u32);
    put64(h, 16, lsn);
    put64(h, 24, tail_lsn);
    put32(h, 36, s.prev as u32);
    put32(h, 40, nops);
    put32(h, 300, 1); // little-endian Linux format
    h[304..320].copy_from_slice(&geo.uuid);
    put32(h, 320, ICLOG_SIZE as u32);
    // Cycle stamps.
    let nblk = dlen / 512;
    for i in 0..nblk {
        let at = 512 + i * 512;
        let word: [u8; 4] = rec[at..at + 4].try_into().expect("4");
        rec[44 + i * 4..48 + i * 4].copy_from_slice(&word);
        let phys = s.head + 1 + i as u64;
        let mut c = s.cycle;
        if phys >= geo.bbs {
            c = next_cycle(c);
        }
        put32(&mut rec, at, c);
    }
    let mut crc = crc32c_update(0xFFFF_FFFF, &rec[..H_CRC]);
    crc = crc32c_update(crc, &[0; 4]);
    crc = crc32c_update(crc, &rec[H_CRC + 4..REC_CRC_SIZE]);
    crc = crc32c_update(crc, &rec[512..512 + dlen]);
    rec[H_CRC..H_CRC + 4].copy_from_slice(&(!crc).to_le_bytes());
    rec
}

#[cfg(test)]
mod tiny_log_tests {
    use super::*;

    #[test]
    fn cycles_skip_the_header_magic_and_zero() {
        assert_eq!(next_cycle(1), 2);
        assert_eq!(next_cycle(HEADER_MAGIC - 1), HEADER_MAGIC + 1);
        // Zero is the cycle of a block that was never written.
        assert_eq!(next_cycle(u32::MAX), 1);
    }

    #[test]
    fn unmount_record_sizes() {
        // 512 bytes of header and 20 of payload: two blocks at 512 bytes
        // of padding, one 4 KiB unit at a 4 KiB padding.
        assert_eq!(unmount_bbs(512), 2);
        assert_eq!(unmount_bbs(4096), 8);
    }

    #[test]
    fn the_largest_record_shrinks_with_the_log() {
        assert!(max_record(4) < max_record(64));
        assert!(max_record(64) <= max_record(1 << 20));
    }
}
