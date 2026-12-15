//! NetBSD's WAPBL journal (`vfs_wapbl.c`, `ffs_wapbl.c`): reading it,
//! replaying it and writing every change through it.
//!
//! # The log
//!
//! `fs_journal_version` / `fs_journal_location` / `fs_journallocs[]` of the
//! superblock say where the log is: at the end of the partition (after
//! the file system, `ADDR * BLKSZ` bytes from the start of the volume) or
//! in a file of the file system (`SF_LOG`, contiguous, no name). The first
//! two sectors (`BLKSZ`, a power of two of at least 512 bytes) hold two
//! commit headers; a commit is written to the slot `generation % 2` and the
//! reader takes the one with the higher generation. The rest, from
//! `circ_off = 2 * BLKSZ`, is a circular buffer of `circ_size` bytes,
//! `head` and `tail` being byte offsets from the start of the log (both 0
//! when it is empty). Everything is in the byte order of the volume.
//!
//! The buffer holds records of whole sectors: BLOCKS (a sector with up to
//! `(BLKSZ - 16) / 16` entries of (512-byte address, length), then the
//! data of the entries), REVOCATIONS (the same without data: those blocks
//! are not to be written), INODES (unlinked but open inodes, to be
//! deleted after a replay; `clear` drops the earlier list). A transaction
//! is its BLOCKS, its REVOCATIONS and at least one INODES record; the
//! commit header that moves `head` is what makes it count.
//!
//! # Replay
//!
//! `wapbl_replay_process` walks from `tail` to `head`; every block of a
//! BLOCKS record is entered (a later one for the same address replaces an
//! earlier one), a REVOCATIONS record removes them again, and each record
//! must end exactly where its `wc_len` says. What is left is written to
//! its place in the file system.
//!
//! # Writing here
//!
//! With a log declared, every change of metadata goes through it, as
//! the kernel does:
//!
//! 1. the log is switched on (`FS_DOWAPBL` and `fs_clean = FS_WASCLEAN`
//!    in the superblock, as at a mount) unless it already is;
//! 2. the changed sectors are collected; when they are many, or the
//!    operation ends, they are written to the log, the commit header
//!    (new `head`, `tail`, `generation`) is written after a flush, then the
//!    sectors go to their places, and finally a header with an empty log;
//! 3. at the end the superblock gets its earlier flags back (the unmount).
//!
//! A log of any size the header describes is read and replayed (the
//! kernel's `wapbl_replay_start` checks none); writing through one needs
//! at least `MAXPHYS` bytes, which is what `wapbl_start` demands, and room
//! for the largest metadata write of the volume.
//!
//! A power cut leaves either no commit (the volume as it was), or a commit
//! that the next mount or `fsck_ffs` replays. File data is written to
//! its blocks before the commit, as the kernel does not journal it.
//! `wc_checksum` is written as 0: the kernel does not compute it
//! ("XXX Calc checksum here") and the replay does not read it.
//!
//! Every on-disk size is checked before it is used, and the number of
//! blocks a replay may enter is bounded.

use std::collections::BTreeMap;

use super::sb::{self, Endian, Super};
use crate::fs_core::{FsError, Result};

pub const WC_HEADER: u32 = 0x5741_424c;
pub const WC_INODES: u32 = 0x5741_424d;
pub const WC_REVOCATIONS: u32 = 0x5741_424e;
pub const WC_BLOCKS: u32 = 0x5741_424f;
const WC_VERSION: u32 = 1;
/// `fs_journal_location` values.
pub const LOC_END_PARTITION: u8 = 1;
pub const LOC_IN_FILESYSTEM: u8 = 2;
/// `wapbl_start` refuses a log of fewer than `MAXPHYS` bytes (`ENOSPC`:
/// `if ((count * blksize) < MAXPHYS)`). `MAXPHYS` is 64 KiB in
/// `sys/param.h` and the smallest value any port gives it is 0xe000
/// (sun2, sun3): a log under that is one no NetBSD kernel logs into. The
/// replay (`wapbl_replay_start`) checks no size at all, so a smaller log
/// is still read and replayed, but nothing is written through it.
const KERNEL_MIN_LOG_BYTES: u64 = 0xe000;
/// Blocks one replay may enter.
const MAX_REPLAY_BLOCKS: usize = 1 << 21;
/// Most sectors collected before a transaction is committed.
pub const MAX_STAGE_BYTES: u64 = 16 << 20;

/// Where the log is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub in_fs: bool,
    /// Inode of the log file (in-file-system logs).
    pub ino: u64,
    /// Byte offset from the start of the volume.
    pub start: u64,
    pub len: u64,
    pub blksz: u64,
}

impl Geometry {
    pub fn circ_off(&self) -> u64 {
        2 * self.blksz
    }
    pub fn circ_size(&self) -> u64 {
        self.len.saturating_sub(self.circ_off()) / self.blksz * self.blksz
    }
    /// Entries of one BLOCKS or REVOCATIONS record.
    pub fn per_record(&self) -> u64 {
        (self.blksz - 16) / 16
    }
    fn shift(&self) -> u32 {
        self.blksz.trailing_zeros()
    }
}

/// The log location the superblock declares, checked against the sizes of
/// the file system (`fs_bytes`) and of the volume (`vol_bytes`, when known).
pub fn geometry(
    s: &Super,
    fs_bytes: u64,
    vol_bytes: Option<u64>,
) -> std::result::Result<Geometry, String> {
    let loc = s.raw[sb::JOURNAL_LOCATION];
    let l = |i: usize| s.g64(sb::JOURNALLOCS + 8 * i);
    let (addr, count, blksz) = (l(0), l(1), l(2));
    if !(512..=65536).contains(&blksz) || !blksz.is_power_of_two() {
        return Err("the journal sector size is not a power of two of 512 to 65536".into());
    }
    let overflow = "the journal address or size overflows";
    let start = addr.checked_mul(blksz).ok_or(overflow)?;
    let len = count.checked_mul(blksz).ok_or(overflow)?;
    let end = start.checked_add(len).ok_or(overflow)?;
    // two header sectors and at least one sector of circular buffer
    if len < 3 * blksz {
        return Err("the journal has no room for a single record".into());
    }
    match loc {
        LOC_END_PARTITION => {
            if start < fs_bytes || vol_bytes.is_some_and(|v| end > v) {
                return Err("the end-of-partition journal starts inside the file system or reaches past the device".into());
            }
            Ok(Geometry { in_fs: false, ino: 0, start, len, blksz })
        }
        LOC_IN_FILESYSTEM => {
            let ino = l(3);
            if ino < 3 || ino >= s.max_inode() || end > fs_bytes {
                return Err("the in-file-system journal has an inode out of range or reaches past the file system".into());
            }
            Ok(Geometry { in_fs: true, ino, start, len, blksz })
        }
        _ => Err("unknown journal location".into()),
    }
}

/// A commit header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub generation: u32,
    pub fsid: [u32; 2],
    pub time: u64,
    pub timensec: u32,
    pub head: u64,
    pub tail: u64,
}

/// Reads and checks a commit header sector.
pub fn parse_header(b: &[u8], e: Endian, g: &Geometry) -> std::result::Result<Header, String> {
    const BAD: &str = "the journal header is not valid";
    if b.len() < 80 || e.g32(b, 0) != WC_HEADER {
        return Err(BAD.into());
    }
    if u64::from(e.g32(b, 4)) != g.blksz
        || e.g32(b, 36) != WC_VERSION
        || e.g32(b, 40) != g.shift()
        || e.g32(b, 44) != g.shift()
        || e.g64(b, 64) != g.circ_off()
        || e.g64(b, 72) != g.circ_size()
    {
        return Err(BAD.into());
    }
    let (head, tail) = (e.g64(b, 48), e.g64(b, 56));
    let (lo, hi) = (g.circ_off(), g.circ_off() + g.circ_size());
    let ok = |v: u64| v >= lo && v < hi && v % g.blksz == 0;
    if !((head == 0 && tail == 0) || (ok(head) && ok(tail) && head != tail)) {
        return Err(BAD.into());
    }
    Ok(Header {
        generation: e.g32(b, 12),
        fsid: [e.g32(b, 16), e.g32(b, 20)],
        time: e.g64(b, 24),
        timensec: e.g32(b, 32),
        head,
        tail,
    })
}

/// One commit header sector.
pub fn build_header(g: &Geometry, e: Endian, h: &Header) -> Vec<u8> {
    let mut b = vec![0u8; g.blksz as usize];
    e.p32(&mut b, 0, WC_HEADER);
    e.p32(&mut b, 4, g.blksz as u32);
    // 8: wc_checksum, 0 as the kernel writes it
    e.p32(&mut b, 12, h.generation);
    e.p32(&mut b, 16, h.fsid[0]);
    e.p32(&mut b, 20, h.fsid[1]);
    e.p64(&mut b, 24, h.time);
    e.p32(&mut b, 32, h.timensec);
    e.p32(&mut b, 36, WC_VERSION);
    e.p32(&mut b, 40, g.shift());
    e.p32(&mut b, 44, g.shift());
    e.p64(&mut b, 48, h.head);
    e.p64(&mut b, 56, h.tail);
    e.p64(&mut b, 64, g.circ_off());
    e.p64(&mut b, 72, g.circ_size());
    b
}

/// The header to use out of the two slots: the one with the greater
/// generation among those that parse. `Err` carries why none does.
pub fn best_header(
    slots: [&[u8]; 2],
    e: Endian,
    g: &Geometry,
) -> std::result::Result<Header, String> {
    let a = parse_header(slots[0], e, g);
    let b = parse_header(slots[1], e, g);
    match (a, b) {
        (Ok(a), Ok(b)) => Ok(if b.generation > a.generation { b } else { a }),
        (Ok(a), Err(_)) => Ok(a),
        // the kernel looks at the first slot's type only; with an unusable
        // first slot nothing can be trusted
        (Err(m), _) => Err(m),
    }
}

// ---- the circular buffer ----------------------------------------------

/// `wapbl_space_used`.
pub fn space_used(avail: u64, head: u64, tail: u64) -> u64 {
    if tail == 0 {
        0
    } else {
        ((head + (avail - 1) - tail) % avail) + 1
    }
}

/// `wapbl_advance`: `off` is the start of the buffer, `size` its size.
pub fn advance(size: u64, off: u64, oldoff: u64, delta: u64) -> u64 {
    if oldoff == 0 && delta != 0 {
        off + delta
    } else if oldoff + delta < size + off {
        oldoff + delta
    } else {
        oldoff + delta - size
    }
}

/// `wapbl_advance_head`: the head and tail after `delta` bytes were added.
pub fn advance_head(size: u64, off: u64, delta: u64, head: u64, tail: u64) -> (u64, u64) {
    let head = advance(size, off, head, delta);
    let tail = if tail == 0 && head != 0 { off } else { tail };
    (head, tail)
}

/// Position after `len` bytes at `off` (wrapping inside the buffer).
fn circ_step(g: &Geometry, off: u64, len: u64) -> u64 {
    let lo = g.circ_off();
    let mut o = if off < lo { lo } else { off };
    o += len;
    if o >= lo + g.circ_size() {
        o -= g.circ_size();
    }
    o
}

// ---- records -------------------------------------------------------------

/// The INODES records of `list` (`wapbl_write_inodes`): the first has
/// `clear` set, an empty list is one empty record.
pub fn encode_inodes(list: &[(u32, u32)], g: &Geometry, e: Endian) -> Vec<u8> {
    let bs = g.blksz as usize;
    let per = (bs - 16) / 8;
    let mut out = Vec::new();
    let mut i = 0usize;
    loop {
        let n = per.min(list.len() - i);
        let mut r = vec![0u8; bs];
        e.p32(&mut r, 0, WC_INODES);
        e.p32(&mut r, 4, bs as u32);
        e.p32(&mut r, 8, n as u32);
        e.p32(&mut r, 12, u32::from(i == 0));
        for (k, (ino, mode)) in list[i..i + n].iter().enumerate() {
            e.p32(&mut r, 16 + k * 8, *ino);
            e.p32(&mut r, 20 + k * 8, *mode);
        }
        out.extend_from_slice(&r);
        i += n;
        if i >= list.len() {
            return out;
        }
    }
}

/// The most bytes `encode_txn` makes of `staged` bytes of sectors: every
/// sector its own entry, one INODES record.
pub fn worst_txn_bytes(g: &Geometry, staged: u64) -> u64 {
    let sectors = staged.div_ceil(g.blksz);
    staged + sectors.div_ceil(g.per_record()) * g.blksz + g.blksz
}

/// The records of one transaction for `units` (sector-aligned byte offset
/// in the volume -> the sector's new contents): BLOCKS records with the
/// data, then the INODES records that close a transaction (`inodes`, the
/// unlinked-but-open inodes that survive it; empty with `clear` set when
/// none does). Also where the INODES records start inside the result.
pub fn encode_txn(
    units: &BTreeMap<u64, Vec<u8>>,
    g: &Geometry,
    e: Endian,
    inodes: &[(u32, u32)],
) -> std::result::Result<(Vec<u8>, u64), String> {
    let bs = g.blksz;
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &off in units.keys() {
        match runs.last_mut() {
            Some(last) if last.0 + last.1 == off => last.1 += bs,
            _ => runs.push((off, bs)),
        }
    }
    let mut out = Vec::new();
    for chunk in runs.chunks(g.per_record() as usize) {
        let data: u64 = chunk.iter().map(|r| r.1).sum();
        if bs + data > i32::MAX as u64 {
            return Err("the change does not fit the NetBSD journal".into());
        }
        let mut h = vec![0u8; bs as usize];
        e.p32(&mut h, 0, WC_BLOCKS);
        e.p32(&mut h, 4, (bs + data) as u32);
        e.p32(&mut h, 8, chunk.len() as u32);
        for (i, (off, len)) in chunk.iter().enumerate() {
            let at = 16 + i * 16;
            e.p64(&mut h, at, off / 512);
            e.p32(&mut h, at + 12, *len as u32);
        }
        out.extend_from_slice(&h);
        for (off, len) in chunk {
            for k in 0..len / bs {
                match units.get(&(off + k * bs)) {
                    Some(u) => out.extend_from_slice(u),
                    None => return Err("the journal records are corrupted".into()),
                }
            }
        }
    }
    let ino_at = out.len() as u64;
    out.extend_from_slice(&encode_inodes(inodes, g, e));
    Ok((out, ino_at))
}

/// What a replay finds.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Replay {
    /// Sector (byte offset in the volume) -> where its newest contents are
    /// in the log (byte offset from the start of the log).
    pub blocks: BTreeMap<u64, u64>,
    /// (inode, mode) of the unlinked inodes still to be deleted.
    pub inodes: Vec<(u32, u32)>,
    /// Where (from the start of the log) the last group of INODES records
    /// starts, when nothing but INODES records follows it: a tail moved
    /// there drops every block record and keeps the list.
    pub inodes_at: Option<u64>,
}

/// `wapbl_replay_process`: reads the log from `tail` to `head`. `read`
/// reads `buf.len()` bytes at an offset from the start of the log.
/// `fs_bytes` bounds where a block may go.
pub fn scan(
    g: &Geometry,
    e: Endian,
    h: &Header,
    fs_bytes: u64,
    read: &dyn Fn(u64, &mut [u8]) -> std::result::Result<(), String>,
) -> std::result::Result<Replay, String> {
    let mut rp = Replay::default();
    if h.head == h.tail {
        return Ok(rp);
    }
    let bs = g.blksz;
    const CORRUPT: &str = "the journal records are corrupted";
    let bad = |_: &str| Err(CORRUPT.to_string());
    let mut off = h.tail;
    let mut sector = vec![0u8; bs as usize];
    let max_records = g.circ_size() / bs + 1;
    let mut records = 0u64;
    while off != h.head {
        records += 1;
        if records > max_records {
            return bad("the log does not end at its head");
        }
        let saveoff = off;
        read(circ_step(g, off, 0).max(g.circ_off()), &mut sector)?;
        off = circ_step(g, off, bs);
        let ty = e.g32(&sector, 0);
        let len = u64::from(e.g32(&sector, 4));
        if len < bs || len % bs != 0 || len > g.circ_size() {
            return bad("a record has a wrong length");
        }
        match ty {
            WC_BLOCKS | WC_REVOCATIONS => {
                let cnt = e.g32(&sector, 8) as u64;
                if cnt > g.per_record() {
                    return bad("a record has too many entries");
                }
                let mut entries = Vec::new();
                for i in 0..cnt as usize {
                    let at = 16 + i * 16;
                    let daddr = e.g64(&sector, at);
                    let dlen = u64::from(e.g32(&sector, at + 12));
                    if dlen % bs != 0 || (e.g32(&sector, at + 12) as i32) < 0 {
                        return bad("a block has a wrong length");
                    }
                    let home = daddr
                        .checked_mul(512)
                        .ok_or_else(|| CORRUPT.to_string())?;
                    entries.push((home, dlen));
                }
                for (home, dlen) in entries {
                    for k in 0..dlen / bs {
                        let at = home + k * bs;
                        if ty == WC_REVOCATIONS {
                            rp.blocks.remove(&at);
                            continue;
                        }
                        if at + bs > fs_bytes {
                            return bad("a block lies outside the file system");
                        }
                        if rp.blocks.len() >= MAX_REPLAY_BLOCKS {
                            return bad("too many blocks");
                        }
                        rp.blocks.insert(at, off);
                        off = circ_step(g, off, bs);
                    }
                }
                rp.inodes_at = None;
            }
            WC_INODES => {
                let cnt = u64::from(e.g32(&sector, 8));
                if cnt > (bs - 16) / 8 {
                    return bad("an inode record has too many entries");
                }
                if e.g32(&sector, 12) != 0 {
                    rp.inodes.clear();
                    rp.inodes_at = Some(circ_step(g, saveoff, 0));
                }
                for i in 0..cnt as usize {
                    let at = 16 + i * 8;
                    rp.inodes.push((e.g32(&sector, at), e.g32(&sector, at + 4)));
                }
            }
            _ => return bad("an unknown record type"),
        }
        if off != circ_step(g, saveoff, len) {
            return bad("corrupted records");
        }
    }
    Ok(rp)
}

// ---- state of an open volume -----------------------------------------------

/// The journal of an open volume.
#[derive(Default)]
pub struct WState {
    pub geo: Option<Geometry>,
    /// The newest commit header on disk (`None` when there is none a
    /// reader would accept).
    pub hdr: Option<Header>,
    /// Generation of the next commit header.
    pub gen_next: u32,
    /// Why writing through the journal is not possible.
    pub problem: Option<String>,
    /// Writes go through the journal.
    pub on: bool,
    /// Replayed blocks shown without being written (read-only volumes):
    /// sector -> offset of its contents in the log.
    pub shown: BTreeMap<u64, u64>,
    /// Unlinked inodes of the log, to delete after a replay.
    pub orphans: Vec<(u32, u32)>,
    /// Where the log's last INODES group starts (see `Replay::inodes_at`).
    pub orphans_at: Option<u64>,
    /// Unlinked inodes of a replayed log not cleaned yet: every
    /// transaction written meanwhile lists them, so a power cut at any
    /// point leaves the list in the log.
    pub cleanup: Vec<(u32, u32)>,
    /// Sectors of the transaction being collected.
    pub stage: BTreeMap<u64, Vec<u8>>,
    /// Space freed in this operation, released when it ends.
    pub freed: Vec<(u64, u64)>,
    /// The superblock was switched to "log in use" by this writer.
    pub mounted_by_us: bool,
    /// Superblock flags and `fs_clean` before that.
    pub saved: (u32, u8),
    /// A commit header was written and its sectors may not all be home.
    pub torn: bool,
}

impl WState {
    pub fn blksz(&self) -> u64 {
        self.geo.as_ref().map_or(512, |g| g.blksz)
    }
}

impl UfsFs {
    /// Reads the volume as it is on disk, without the journal's overlay.
    fn read_disk(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        super::read_exact(self.src.as_ref(), self.base + off, buf)
    }

    /// What reads of the volume see of the journal: the sectors of a
    /// transaction being collected and, on a read-only volume, those of a
    /// log that has not been replayed.
    pub(super) fn overlay(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let Some(g) = &self.jw.geo else { return Ok(()) };
        if buf.is_empty() {
            return Ok(());
        }
        let bs = g.blksz;
        let first = off / bs * bs;
        let last = (off + buf.len() as u64 - 1) / bs * bs;
        let mut tmp = vec![0u8; bs as usize];
        for (&u, &logoff) in self.jw.shown.range(first..=last) {
            if self.jw.stage.contains_key(&u) {
                continue;
            }
            self.read_disk(g.start + logoff, &mut tmp)?;
            copy_overlap(u, &tmp, off, buf);
        }
        for (&u, data) in self.jw.stage.range(first..=last) {
            copy_overlap(u, data, off, buf);
        }
        Ok(())
    }

    /// Opens the journal the superblock declares: reads it and, when it
    /// is in use, finds what a replay would write.
    pub(super) fn open_journal(&mut self) {
        let mut w = WState::default();
        if !self.sb.wapbl {
            self.jw = w;
            return;
        }
        let fs_bytes = self.sb.size * self.sb.fsize;
        let vol = self.src.size().ok().map(|n| n.saturating_sub(self.base));
        let g = match geometry(&self.sb, fs_bytes, vol) {
            Ok(g) => g,
            Err(m) => {
                w.problem = Some(m);
                self.jw = w;
                return;
            }
        };
        let e = self.sb.e;
        let mut slots = vec![0u8; 2 * g.blksz as usize];
        if let Err(er) = self.read_disk(g.start, &mut slots) {
            w.problem = Some(format!("the journal cannot be read: {er}"));
            w.geo = Some(g);
            self.jw = w;
            return;
        }
        let (a, b) = slots.split_at(g.blksz as usize);
        let best = best_header(
            [a, b],
            e,
            &g,
        );
        match best {
            Ok(h) => {
                w.gen_next = h.generation.wrapping_add(1);
                w.hdr = Some(h);
            }
            Err(m) => {
                // a log that was never used has no header yet; one that is
                // switched on must have one
                if self.sb.dowapbl() {
                    w.problem = Some(format!("the journal of a mounted volume is unreadable: {m}"));
                }
            }
        }
        if self.sb.dowapbl() && w.problem.is_none() {
            if let Some(h) = &w.hdr {
                let read = |at: u64, buf: &mut [u8]| {
                    self.read_disk(g.start + at, buf).map_err(|er| er.to_string())
                };
                match scan(&g, e, h, fs_bytes, &read) {
                    Ok(rp) => {
                        w.shown = rp.blocks;
                        w.orphans = rp.inodes;
                        w.orphans_at = rp.inodes_at;
                    }
                    Err(m) => w.problem = Some(m),
                }
            }
        }
        let jflags = self.sb.g32(sb::JOURNAL_FLAGS);
        if jflags != 0 {
            w.problem = Some("the superblock asks the next mount to create or clear the journal".into());
        }
        if self.sb.flags & sb::FS_DOQUOTA2 != 0 {
            w.problem = Some("the volume keeps quota2 files, which this writer does not maintain".into());
        }
        w.geo = Some(g);
        self.jw = w;
    }

    /// For an in-file-system log: the log inode is marked `SF_LOG` and its
    /// blocks are one run, as the superblock says.
    pub(super) fn check_log_inode(&self) -> std::result::Result<(), String> {
        const BAD: &str =
            "the journal inode is not the marked, contiguous log file the superblock describes";
        let Some(g) = &self.jw.geo else { return Ok(()) };
        if !g.in_fs {
            return Ok(());
        }
        let d = self.read_inode(g.ino).map_err(|_| BAD.to_string())?;
        let bs = self.sb.bsize;
        let first = g.start / self.sb.fsize;
        let nblk = g.len.div_ceil(bs);
        if d.flags() & super::inode::SF_LOG == 0
            || d.size() < g.len
            || g.start % bs != 0
            || nblk > 1 << 22
        {
            return Err(BAD.into());
        }
        for i in 0..nblk {
            match self.bmap(&d, i) {
                Ok(a) if a == first + i * self.sb.frag => {}
                _ => return Err(BAD.into()),
            }
        }
        Ok(())
    }

    /// Reasons a write cannot go through the journal.
    pub(super) fn journal_blockers(&self) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        if !self.sb.wapbl {
            return out;
        }
        if let Some(p) = &self.jw.problem {
            out.push((false, format!("the NetBSD journal cannot be used: {p}")));
            return out;
        }
        let Some(g) = &self.jw.geo else { return out };
        let pending = !self.jw.shown.is_empty() || !self.jw.orphans.is_empty();
        if g.len < KERNEL_MIN_LOG_BYTES {
            // read and replayed, never written through: wapbl_start of every
            // NetBSD port answers ENOSPC for it
            if !pending {
                out.push((
                    false,
                    "the NetBSD journal is smaller than MAXPHYS, which no NetBSD kernel logs into".into(),
                ));
            }
        } else {
            // the largest metadata write must fit the empty log, in the worst
            // encoding (every sector its own entry)
            let m = self.sb.bsize.max(8192).max(self.sb.ncg as u64 * 16);
            let cap = self.stage_cap(g).max(m) + 2 * g.blksz;
            if worst_txn_bytes(g, cap) >= g.circ_size() {
                out.push((
                    false,
                    "the NetBSD journal is too small for one block of this file system".into(),
                ));
            }
        }
        if (self.sb.size * self.sb.fsize) % g.blksz != 0 {
            out.push((false, "the file system does not end on a journal sector".into()));
        }
        if pending {
            out.push((
                true,
                "the NetBSD journal holds changes that were not replayed yet".into(),
            ));
        }
        out
    }

    // ---- writing ----------------------------------------------------------

    /// Collects a write of metadata into the transaction (cutting the
    /// transaction first when it has grown large).
    pub(super) fn stage_write(&mut self, off: u64, buf: &[u8]) -> Result<()> {
        let bs = self.jw.blksz();
        let staged = self.jw.stage.len() as u64 * bs;
        if staged > 0 && staged + buf.len() as u64 > self.stage_limit() {
            self.commit_txn()?;
        }
        self.ind_cache.borrow_mut().clear();
        let end = off + buf.len() as u64;
        let mut u = off / bs * bs;
        let vol_end = self.sb.size * self.sb.fsize;
        while u < end {
            if u + bs > vol_end {
                return Err(FsError::WriteRefused(
                    "metadata at the end of the volume does not fill a journal sector".into(),
                ));
            }
            if !self.jw.stage.contains_key(&u) {
                let mut cur = vec![0u8; bs as usize];
                self.read_at(u, &mut cur)?;
                self.jw.stage.insert(u, cur);
            }
            if let Some(unit) = self.jw.stage.get_mut(&u) {
                copy_into_unit(u, unit, off, buf);
            }
            u += bs;
        }
        Ok(())
    }

    /// Where a transaction is cut.
    fn stage_limit(&self) -> u64 {
        self.jw.geo.as_ref().map_or(0, |g| self.stage_cap(g))
    }

    /// A quarter of the buffer, in whole sectors, at most `MAX_STAGE_BYTES`.
    fn stage_cap(&self, g: &Geometry) -> u64 {
        (g.circ_size() / 4).min(MAX_STAGE_BYTES).max(g.blksz)
    }

    /// A direct write (data) that lands on sectors already collected
    /// keeps them current.
    pub(super) fn patch_stage(&mut self, off: u64, buf: &[u8]) {
        if self.jw.stage.is_empty() || buf.is_empty() {
            return;
        }
        let bs = self.jw.blksz();
        let first = off / bs * bs;
        let last = (off + buf.len() as u64 - 1) / bs * bs;
        for (&u, unit) in self.jw.stage.range_mut(first..=last) {
            copy_into_unit(u, unit, off, buf);
        }
    }

    /// The first change of an operation: the log is switched on like a
    /// mount does it when it was off.
    pub(super) fn journal_begin(&mut self) -> Result<()> {
        self.marked = true;
        let Some(g) = self.jw.geo.clone() else { return Ok(()) };
        self.jw.saved = (self.sb.flags, self.sb.raw[sb::CLEAN]);
        if self.sb.dowapbl() {
            return Ok(());
        }
        // an empty log with a fresh header (the kernel's wapbl_start)
        self.jw.torn = false;
        self.write_header(&g, 0, 0)?;
        self.flush()?;
        let flags = self.sb.flags | sb::FS_DOWAPBL;
        self.sb.flags = flags;
        self.sb.p32(sb::FLAGS, flags);
        if self.sb.raw[sb::CLEAN] & 2 == 0 {
            self.sb.raw[sb::CLEAN] = 2;
        }
        let raw = self.sb.serialize();
        let loc = self.sb.loc;
        self.put_direct(loc, &raw)?;
        self.flush()?;
        self.jw.mounted_by_us = true;
        Ok(())
    }

    /// The end of an operation: the superblock goes back to what it was
    /// (the unmount) when this writer switched the log on.
    pub(super) fn journal_end(&mut self) -> Result<()> {
        self.marked = false;
        if !self.jw.mounted_by_us {
            return Ok(());
        }
        self.jw.mounted_by_us = false;
        let (flags, clean) = self.jw.saved;
        self.sb.flags = flags;
        self.sb.p32(sb::FLAGS, flags);
        self.sb.raw[sb::CLEAN] = clean;
        let raw = self.sb.serialize();
        let loc = self.sb.loc;
        self.put_direct(loc, &raw)?;
        self.flush()
    }

    /// Writes a commit header (to the slot of its generation) and counts
    /// the generation up; a generation of 0 is written twice, as the
    /// kernel does, so that a roll-over cannot make the older header win.
    fn write_header(&mut self, g: &Geometry, head: u64, tail: u64) -> Result<()> {
        loop {
            let gen_now = self.jw.gen_next;
            let t = super::write::now();
            let h = Header {
                generation: gen_now,
                fsid: self.jw.hdr.as_ref().map_or([0, 0], |h| h.fsid),
                time: t.0 as u64,
                timensec: t.1,
                head,
                tail,
            };
            let b = build_header(g, self.sb.e, &h);
            self.put_direct(g.start + u64::from(gen_now % 2) * g.blksz, &b)?;
            self.flush()?;
            self.jw.hdr = Some(h);
            self.jw.gen_next = gen_now.wrapping_add(1);
            if gen_now != 0 {
                return Ok(());
            }
        }
    }

    /// Writes the collected sectors as one transaction and makes it count:
    /// log first, the commit header after a flush, then the sectors in
    /// their places, then an empty log.
    pub(super) fn commit_txn(&mut self) -> Result<()> {
        if self.jw.stage.is_empty() {
            return Ok(());
        }
        let Some(g) = self.jw.geo.clone() else { return Ok(()) };
        let list = self.jw.cleanup.clone();
        let (rec, ino_at) = encode_txn(&self.jw.stage, &g, self.sb.e, &list)
            .map_err(FsError::WriteRefused)?;
        let (head0, tail0) = self.jw.hdr.as_ref().map_or((0, 0), |h| (h.head, h.tail));
        let size = g.circ_size();
        let free = size - space_used(size, head0, tail0);
        if rec.len() as u64 >= free {
            return Err(FsError::WriteRefused(
                "the change does not fit the NetBSD journal".into(),
            ));
        }
        // 1. the records
        let start = if head0 == 0 { g.circ_off() } else { head0 };
        self.ring_write(&g, start, &rec)?;
        self.flush()?;
        // 2. the commit
        let (head, tail) = advance_head(size, g.circ_off(), rec.len() as u64, head0, tail0);
        self.jw.torn = true;
        self.write_header(&g, head, tail)?;
        // 3. home
        let stage = std::mem::take(&mut self.jw.stage);
        let r = self.apply_units(&stage, g.blksz);
        self.jw.stage = stage;
        r?;
        self.flush()?;
        // 4. empty again; when unlinked inodes are still to be cleaned the
        // log keeps just their list (the INODES records this transaction
        // wrote), so that a cut here cannot lose it
        if list.is_empty() {
            self.write_header(&g, 0, 0)?;
        } else {
            self.write_header(&g, head, circ_step(&g, start, ino_at))?;
        }
        self.jw.torn = false;
        self.jw.stage.clear();
        Ok(())
    }

    /// Writes `data` into the circular buffer from `off` on, wrapping.
    fn ring_write(&mut self, g: &Geometry, mut off: u64, data: &[u8]) -> Result<()> {
        let size = g.circ_size();
        let mut rest = data;
        while !rest.is_empty() {
            let room = (g.circ_off() + size - off) as usize;
            let n = room.min(rest.len());
            self.put_direct(g.start + off, &rest[..n])?;
            rest = &rest[n..];
            off += n as u64;
            if off >= g.circ_off() + size {
                off = g.circ_off();
            }
        }
        Ok(())
    }

    /// Writes sectors to their places (neighbours in one write).
    fn apply_units(&mut self, units: &BTreeMap<u64, Vec<u8>>, bs: u64) -> Result<()> {
        let mut run_start = 0u64;
        let mut run: Vec<u8> = Vec::new();
        for (&u, data) in units {
            if !run.is_empty() && run_start + run.len() as u64 != u {
                self.put_direct(run_start, &run)?;
                run.clear();
            }
            if run.is_empty() {
                run_start = u;
            }
            run.extend_from_slice(data);
            if run.len() as u64 >= (1 << 20) {
                self.put_direct(run_start, &run)?;
                run.clear();
            }
        }
        if !run.is_empty() {
            self.put_direct(run_start, &run)?;
        }
        let _ = bs;
        Ok(())
    }

    /// Releases the space freed during the operation (the groups only
    /// learn of it now, so nothing in the transaction can be given the
    /// space of a file whose inode change is not durable yet).
    pub(super) fn apply_deferred_frees(&mut self) -> Result<()> {
        let list = std::mem::take(&mut self.jw.freed);
        for (a, n) in list {
            self.free_run_raw(a, n)?;
        }
        Ok(())
    }

    /// Writes a replay's blocks to their places and empties the log, unless
    /// unlinked inodes are still to be cleaned: then the log is cut down to
    /// the records that list them (one header write, after the blocks are
    /// home and flushed), and only the transaction that cleans the last of
    /// them empties it. At every point of this a power cut leaves a log
    /// whose replay is the same blocks again and the same list. The
    /// superblock and the summaries are read again afterwards.
    pub(super) fn replay_apply(&mut self) -> Result<()> {
        let Some(g) = self.jw.geo.clone() else { return Ok(()) };
        let shown = std::mem::take(&mut self.jw.shown);
        let mut buf = vec![0u8; g.blksz as usize];
        for (&home, &logoff) in &shown {
            self.read_disk(g.start + logoff, &mut buf)?;
            self.put_direct(home, &buf)?;
        }
        self.flush()?;
        let list = std::mem::take(&mut self.jw.orphans);
        let at = self.jw.orphans_at.take();
        let (head, tail) = self.jw.hdr.as_ref().map_or((0, 0), |h| (h.head, h.tail));
        if list.is_empty() || head == 0 {
            self.write_header(&g, 0, 0)?;
        } else if let Some(at) = at {
            self.write_header(&g, head, at)?;
        } else {
            // not the shape the kernel writes: the list goes to fresh records
            let size = g.circ_size();
            let rec = encode_inodes(&list, &g, self.sb.e);
            if rec.len() as u64 >= size - space_used(size, head, tail) {
                return Err(FsError::WriteRefused(
                    "no room in the NetBSD journal for the list of unlinked inodes".into(),
                ));
            }
            self.ring_write(&g, head, &rec)?;
            self.flush()?;
            let (h2, _) = advance_head(size, g.circ_off(), rec.len() as u64, head, tail);
            self.write_header(&g, h2, head)?;
        }
        self.jw.cleanup = list;
        self.jw.torn = false;
        let sb = self.find_super_view()?;
        self.sb = sb;
        self.cs = self.read_summary()?;
        Ok(())
    }

    /// `ffs_wapbl_replay_finish`: the unlinked inodes the log lists are
    /// deleted (a mode-0 inode is only released), all in one operation;
    /// each transaction of it still lists those not done, and the one that
    /// finishes the last empties the log.
    pub(super) fn replay_finish(&mut self) -> Result<()> {
        if self.jw.cleanup.is_empty() {
            return Ok(());
        }
        self.op("/", |fs| {
            while let Some(&(ino, _mode)) = fs.jw.cleanup.first() {
                let ino = u64::from(ino);
                if ino >= super::ROOT_INO && ino < fs.sb.max_inode() {
                    fs.orphan_cleanup(ino)?;
                }
                fs.jw.cleanup.remove(0);
            }
            Ok(())
        })?;
        // nothing was written (no inode needed work): the list is dropped now
        let live = self.jw.hdr.as_ref().is_some_and(|h| h.head != 0 || h.tail != 0);
        if live && self.jw.stage.is_empty() {
            if let Some(g) = self.jw.geo.clone() {
                self.write_header(&g, 0, 0)?;
            }
        }
        Ok(())
    }

    fn orphan_cleanup(&mut self, ino: u64) -> Result<()> {
        let d = self.read_inode_unchecked(ino)?;
        if d.nlink() != 0 {
            return Ok(());
        }
        if d.mode() == 0 {
            let c = ino / self.sb.ipg;
            let i = ino % self.sb.ipg;
            if self.cg(c)?.inode_used(i) {
                self.free_inode(ino, false)?;
                self.commit_cgs()?;
            }
            return Ok(());
        }
        self.drop_link(ino)
    }
}

use super::UfsFs;

/// Copies the part of `src` (which sits at `src_at` in the volume) that
/// overlaps `buf` (at `buf_at`) into `buf`.
fn copy_overlap(src_at: u64, src: &[u8], buf_at: u64, buf: &mut [u8]) {
    let lo = src_at.max(buf_at);
    let hi = (src_at + src.len() as u64).min(buf_at + buf.len() as u64);
    if lo < hi {
        buf[(lo - buf_at) as usize..(hi - buf_at) as usize]
            .copy_from_slice(&src[(lo - src_at) as usize..(hi - src_at) as usize]);
    }
}

/// Copies the part of `data` (at `data_at`) that overlaps the sector `unit`
/// (at `unit_at`) into it.
fn copy_into_unit(unit_at: u64, unit: &mut [u8], data_at: u64, data: &[u8]) {
    let lo = unit_at.max(data_at);
    let hi = (unit_at + unit.len() as u64).min(data_at + data.len() as u64);
    if lo < hi {
        unit[(lo - unit_at) as usize..(hi - unit_at) as usize]
            .copy_from_slice(&data[(lo - data_at) as usize..(hi - data_at) as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geo(blksz: u64, sectors: u64) -> Geometry {
        Geometry { in_fs: false, ino: 0, start: 0, len: blksz * sectors, blksz }
    }

    const LE: Endian = Endian { big: false };

    #[test]
    fn circular_arithmetic_of_the_kernel() {
        // an empty log: nothing used
        assert_eq!(space_used(1000, 0, 0), 0);
        // head and tail apart: bytes from tail up to head
        assert_eq!(space_used(1000, 600, 100), 500);
        // wrapped: head before tail
        assert_eq!(space_used(1000, 100, 600), 500);
        // first records of an empty log start at the buffer's start
        assert_eq!(advance_head(4096, 1024, 1536, 0, 0), (2560, 1024));
        // later ones move the head only
        assert_eq!(advance_head(4096, 1024, 512, 2560, 1024), (3072, 1024));
        // a head that reaches the end of the buffer wraps to its start
        assert_eq!(advance(4096, 1024, 4608, 512), 1024);
        assert_eq!(advance(4096, 1024, 2560, 3072), 1536);
    }

    #[test]
    fn header_layout_and_roundtrip() {
        let g = geo(512, 512); // 256 KiB
        let h = Header {
            generation: 7,
            fsid: [1, 2],
            time: 0x0102_0304_0506_0708,
            timensec: 9,
            head: 1536,
            tail: 1024,
        };
        let b = build_header(&g, LE, &h);
        assert_eq!(b.len(), 512);
        // "WABL" magic, length, version, shifts, offsets of struct wapbl_wc_header
        assert_eq!(&b[0..4], &0x5741_424cu32.to_le_bytes());
        assert_eq!(&b[4..8], &512u32.to_le_bytes());
        assert_eq!(&b[8..12], &[0, 0, 0, 0]);
        assert_eq!(&b[12..16], &7u32.to_le_bytes());
        assert_eq!(&b[24..32], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&b[36..40], &1u32.to_le_bytes());
        assert_eq!(&b[40..44], &9u32.to_le_bytes());
        assert_eq!(&b[44..48], &9u32.to_le_bytes());
        assert_eq!(&b[48..56], &1536u64.to_le_bytes());
        assert_eq!(&b[56..64], &1024u64.to_le_bytes());
        assert_eq!(&b[64..72], &1024u64.to_le_bytes());
        assert_eq!(&b[72..80], &g.circ_size().to_le_bytes());
        assert_eq!(parse_header(&b, LE, &g).unwrap(), h);
        // big-endian volumes keep the journal big-endian
        let be = Endian { big: true };
        let bb = build_header(&g, be, &h);
        assert_eq!(&bb[0..4], &0x5741_424cu32.to_be_bytes());
        assert_eq!(parse_header(&bb, be, &g).unwrap(), h);
    }

    #[test]
    fn header_checks() {
        let g = geo(512, 512);
        let mut h = Header { head: 1536, tail: 1024, ..Header::default() };
        let b = build_header(&g, LE, &h);
        // wrong geometry
        assert!(parse_header(&b, LE, &geo(512, 600)).is_err());
        // tail without head
        h.head = 0;
        assert!(parse_header(&build_header(&g, LE, &h), LE, &g).is_err());
        // head not on a sector
        h.head = 1537;
        assert!(parse_header(&build_header(&g, LE, &h), LE, &g).is_err());
        // outside the buffer
        h.head = g.circ_off() + g.circ_size();
        assert!(parse_header(&build_header(&g, LE, &h), LE, &g).is_err());
    }

    #[test]
    fn the_newer_header_wins() {
        let g = geo(512, 512);
        let a = build_header(&g, LE, &Header { generation: 4, ..Header::default() });
        let b = build_header(&g, LE, &Header { generation: 5, ..Header::default() });
        assert_eq!(best_header([&a, &b], LE, &g).unwrap().generation, 5);
        assert_eq!(best_header([&b, &a], LE, &g).unwrap().generation, 5);
        let junk = vec![0u8; 512];
        assert_eq!(best_header([&a, &junk], LE, &g).unwrap().generation, 4);
        assert!(best_header([&junk, &a], LE, &g).is_err());
    }

    /// A log image with `txn` written the way `commit_txn` does, and the
    /// replay of it.
    fn log_with(units: &BTreeMap<u64, Vec<u8>>, g: &Geometry) -> (Vec<u8>, Header) {
        let (rec, _) = encode_txn(units, g, LE, &[]).unwrap();
        let mut log = vec![0u8; g.len as usize];
        let at = g.circ_off() as usize;
        log[at..at + rec.len()].copy_from_slice(&rec);
        let (head, tail) = advance_head(g.circ_size(), g.circ_off(), rec.len() as u64, 0, 0);
        (log, Header { generation: 1, head, tail, ..Header::default() })
    }

    fn reader(log: &[u8]) -> impl Fn(u64, &mut [u8]) -> std::result::Result<(), String> + '_ {
        move |at, buf| {
            let at = at as usize;
            buf.copy_from_slice(log.get(at..at + buf.len()).ok_or("past the log")?);
            Ok(())
        }
    }

    #[test]
    fn a_transaction_replays_to_what_was_staged() {
        let g = geo(512, 512);
        let mut units = BTreeMap::new();
        for (u, fill) in [(4096u64, 1u8), (4608, 2), (65536, 3)] {
            units.insert(u, vec![fill; 512]);
        }
        let (log, h) = log_with(&units, &g);
        let rp = scan(&g, LE, &h, 1 << 20, &reader(&log)).unwrap();
        assert_eq!(rp.blocks.len(), 3);
        // the data of each sector is where the map says
        for (u, data) in &units {
            let at = rp.blocks[u] as usize;
            assert_eq!(&log[at..at + 512], &data[..]);
        }
        assert!(rp.inodes.is_empty());
        // two neighbours share an entry: one header, three data sectors, one
        // INODES record
        let (rec, ino_at) = encode_txn(&units, &g, LE, &[]).unwrap();
        assert_eq!(ino_at, rec.len() as u64 - 512);
        assert_eq!(rec.len(), 512 + 3 * 512 + 512);
        assert_eq!(&rec[0..4], &WC_BLOCKS.to_le_bytes());
        assert_eq!(&rec[4..8], &(512u32 + 1536).to_le_bytes());
        assert_eq!(&rec[8..12], &2u32.to_le_bytes());
        // first entry: address in 512-byte units, length in bytes
        assert_eq!(&rec[16..24], &8u64.to_le_bytes());
        assert_eq!(&rec[28..32], &1024u32.to_le_bytes());
        assert_eq!(&rec[32..40], &128u64.to_le_bytes());
        assert_eq!(&rec[44..48], &512u32.to_le_bytes());
        let ino = &rec[rec.len() - 512..];
        assert_eq!(&ino[0..4], &WC_INODES.to_le_bytes());
        assert_eq!(&ino[8..12], &0u32.to_le_bytes());
        assert_eq!(&ino[12..16], &1u32.to_le_bytes());
    }

    #[test]
    fn a_later_block_replaces_an_earlier_one_and_revocations_remove() {
        let g = geo(512, 512);
        let bs = 512usize;
        // hand-made log: BLOCKS(A=1) BLOCKS(A=2, B=3) REVOCATIONS(B) INODES
        let mut rec: Vec<u8> = Vec::new();
        let blocks = |ty: u32, entries: &[(u64, u32)], fills: &[u8]| {
            let mut h = vec![0u8; bs];
            let len = bs + fills.len() * bs;
            h[0..4].copy_from_slice(&ty.to_le_bytes());
            h[4..8].copy_from_slice(&(len as u32).to_le_bytes());
            h[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            for (i, (d, l)) in entries.iter().enumerate() {
                h[16 + i * 16..24 + i * 16].copy_from_slice(&d.to_le_bytes());
                h[28 + i * 16..32 + i * 16].copy_from_slice(&l.to_le_bytes());
            }
            for f in fills {
                h.extend(vec![*f; bs]);
            }
            h
        };
        rec.extend(blocks(WC_BLOCKS, &[(8, 512)], &[1]));
        rec.extend(blocks(WC_BLOCKS, &[(8, 512), (16, 512)], &[2, 3]));
        let mut r = blocks(WC_REVOCATIONS, &[(16, 512)], &[]);
        r[4..8].copy_from_slice(&512u32.to_le_bytes());
        rec.extend(r);
        let mut i = vec![0u8; bs];
        i[0..4].copy_from_slice(&WC_INODES.to_le_bytes());
        i[4..8].copy_from_slice(&512u32.to_le_bytes());
        i[8..12].copy_from_slice(&2u32.to_le_bytes());
        i[12..16].copy_from_slice(&1u32.to_le_bytes());
        i[16..20].copy_from_slice(&77u32.to_le_bytes());
        i[20..24].copy_from_slice(&0o100644u32.to_le_bytes());
        i[24..28].copy_from_slice(&78u32.to_le_bytes());
        rec.extend(i);
        let mut log = vec![0u8; g.len as usize];
        let at = g.circ_off() as usize;
        log[at..at + rec.len()].copy_from_slice(&rec);
        let (head, tail) = advance_head(g.circ_size(), g.circ_off(), rec.len() as u64, 0, 0);
        let h = Header { head, tail, ..Header::default() };
        let rp = scan(&g, LE, &h, 1 << 20, &reader(&log)).unwrap();
        // A (sector at byte 4096) holds the second version, B was revoked
        assert_eq!(rp.blocks.len(), 1);
        let at = rp.blocks[&4096] as usize;
        assert_eq!(log[at], 2);
        assert_eq!(rp.inodes, vec![(77, 0o100644), (78, 0)]);
        // a record that does not end where it says is refused
        let mut bad = log.clone();
        let p = g.circ_off() as usize;
        bad[p + 4..p + 8].copy_from_slice(&1536u32.to_le_bytes());
        assert!(scan(&g, LE, &h, 1 << 20, &reader(&bad)).is_err());
        // so is a block outside the file system
        assert!(scan(&g, LE, &h, 4096, &reader(&log)).is_err());
    }

    #[test]
    fn the_log_wraps_inside_its_buffer() {
        let g = geo(512, 300); // circ_size = 298 sectors
        let size = g.circ_size();
        assert_eq!(size, 298 * 512);
        // a record that starts 2 sectors before the end continues at the start
        let near_end = g.circ_off() + size - 1024;
        assert_eq!(circ_step(&g, near_end, 512), near_end + 512);
        assert_eq!(circ_step(&g, near_end, 1024), g.circ_off());
        assert_eq!(circ_step(&g, near_end, 1536), g.circ_off() + 512);
    }

    #[test]
    fn many_blocks_take_several_records() {
        let g = geo(512, 4096);
        let per = g.per_record() as usize;
        assert_eq!(per, 31);
        // every other sector, so no neighbours merge
        let mut units = BTreeMap::new();
        for k in 0..40u64 {
            units.insert(k * 1024, vec![k as u8; 512]);
        }
        let (rec, _) = encode_txn(&units, &g, LE, &[]).unwrap();
        // two BLOCKS records (31 + 9 entries), 40 data sectors, one INODES
        assert_eq!(rec.len(), (2 + 40 + 1) * 512);
        let (log, h) = log_with(&units, &g);
        let rp = scan(&g, LE, &h, 1 << 20, &reader(&log)).unwrap();
        assert_eq!(rp.blocks.len(), 40);
    }

    #[test]
    fn journal_location_checks() {
        // the superblock bytes the checks read
        let mut raw = vec![0u8; 1376];
        let e = LE;
        raw[sb::JOURNAL_VERSION] = 1;
        raw[sb::JOURNAL_LOCATION] = 1;
        e.p64(&mut raw, sb::JOURNALLOCS, 4096);
        e.p64(&mut raw, sb::JOURNALLOCS + 8, 2048);
        e.p64(&mut raw, sb::JOURNALLOCS + 16, 512);
        // the checks only need the journal fields and the inode count
        let s = fake_super(raw);
        let g = geometry(&s, 1 << 20, Some(4 << 20)).unwrap();
        assert_eq!((g.start, g.len, g.blksz), (4096 * 512, 2048 * 512, 512));
        assert_eq!(g.circ_off(), 1024);
        assert_eq!(g.circ_size(), 2046 * 512);
        // inside the file system
        assert!(geometry(&s, 3 << 20, Some(4 << 20)).is_err());
        // past the device
        assert!(geometry(&s, 1 << 20, Some(2 << 20)).is_err());
    }

    #[test]
    fn a_small_log_is_a_valid_geometry_and_the_inode_list_survives() {
        // 3 sectors: two headers and one sector of buffer
        let g = geo(512, 3);
        assert_eq!(g.circ_size(), 512);
        // 96 KiB: below the old 128 KiB bound, a log the kernel uses
        let g = geo(512, 192);
        assert_eq!(g.circ_size(), 190 * 512);
        // one transaction with 40 unlinked inodes (two INODES records: the
        // first one clears, the second continues)
        let mut units = BTreeMap::new();
        units.insert(8192u64, vec![5u8; 512]);
        let list: Vec<(u32, u32)> = (0..40).map(|i| (100 + i, 0o100644)).collect();
        let (rec, ino_at) = encode_txn(&units, &g, LE, &list).unwrap();
        assert_eq!(ino_at, 2 * 512);
        assert_eq!(rec.len() as u64, ino_at + 2 * 512);
        assert_eq!(worst_txn_bytes(&g, 512), 512 + 512 + 512);
        let mut log = vec![0u8; g.len as usize];
        let at = g.circ_off() as usize;
        log[at..at + rec.len()].copy_from_slice(&rec);
        let (head, tail) = advance_head(g.circ_size(), g.circ_off(), rec.len() as u64, 0, 0);
        let h = Header { generation: 1, head, tail, ..Header::default() };
        let rp = scan(&g, LE, &h, 1 << 20, &reader(&log)).unwrap();
        assert_eq!(rp.inodes, list);
        assert_eq!(rp.blocks.len(), 1);
        // a tail moved to the INODES group keeps the list and drops the blocks
        let at = rp.inodes_at.unwrap();
        assert_eq!(at, tail + ino_at);
        let cut = Header { tail: at, ..h.clone() };
        assert!(parse_header(&build_header(&g, LE, &cut), LE, &g).is_ok());
        let rp2 = scan(&g, LE, &cut, 1 << 20, &reader(&log)).unwrap();
        assert!(rp2.blocks.is_empty());
        assert_eq!(rp2.inodes, list);
        assert_eq!(rp2.inodes_at, Some(at));
        // the list of a later transaction replaces the earlier one
        let (rec2, _) = encode_txn(&BTreeMap::new(), &g, LE, &list[..3]).unwrap();
        assert_eq!(rec2.len(), 512);
    }

    fn fake_super(raw: Vec<u8>) -> Super {
        Super {
            raw,
            loc: 0,
            e: LE,
            ufs2: true,
            ufs2ea: false,
            sblkno: 0,
            cblkno: 0,
            iblkno: 0,
            dblkno: 0,
            old_cgoffset: 0,
            old_cgmask: 0,
            ncg: 1,
            bsize: 8192,
            fsize: 1024,
            frag: 8,
            nindir: 1024,
            inopb: 32,
            ipg: 32,
            fpg: 1 << 20,
            cgsize: 4096,
            csaddr: 0,
            size: 1 << 20,
            dsize: 0,
            maxsymlinklen: 0,
            contigsumsize: 0,
            old_inodefmt: 2,
            isize: 256,
            flags: 0,
            old_fields: false,
            rot: None,
            wapbl: true,
        }
    }
}
