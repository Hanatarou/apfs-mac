//! JBD2: replaying a journal left by an interrupted session, and writing each
//! operation of this program as one transaction.
//!
//! [`Staged`] sits between the engine and the volume. While an operation is
//! open, metadata writes stay in memory (reads see them); file content goes
//! straight to blocks that are still free. At the end the metadata is written
//! to the journal, committed, and only then copied to its place.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::Mutex;

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};
use crate::fs_ext4::util::{crc32c_raw, le32, put32};

const MAGIC: u32 = 0xC03B_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPER_V1: u32 = 3;
const SUPER_V2: u32 = 4;
const REVOKE: u32 = 5;

const COMPAT_CHECKSUM: u32 = 1;
const INCOMPAT_REVOKE: u32 = 1;
const INCOMPAT_64BIT: u32 = 2;
const INCOMPAT_ASYNC_COMMIT: u32 = 4;
const INCOMPAT_CSUM_V2: u32 = 8;
const INCOMPAT_CSUM_V3: u32 = 0x10;
const INCOMPAT_FAST_COMMIT: u32 = 0x20;

const TAG_ESCAPE: u32 = 1;
const TAG_SAME_UUID: u32 = 2;
const TAG_DELETED: u32 = 4;
const TAG_LAST: u32 = 8;

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn set_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// Whole filesystem blocks held in memory, by block number.
type Blocks = BTreeMap<u64, Vec<u8>>;

/// A data source with an overlay of filesystem blocks.
pub struct Staged {
    inner: Box<dyn DiskSource>,
    base: u64,
    block: u64,
    /// The blocks of the operation in progress (`None`: writes go through).
    open: Mutex<Option<Blocks>>,
    /// Blocks recovered from the journal of a volume opened read-only.
    recovered: Mutex<Blocks>,
}

impl Staged {
    pub fn new(inner: Box<dyn DiskSource>, base: u64, block: u64) -> Staged {
        Staged {
            inner,
            base,
            block,
            open: Mutex::new(None),
            recovered: Mutex::new(Blocks::new()),
        }
    }

    pub fn begin(&self) {
        *self.open.lock().unwrap_or_else(|e| e.into_inner()) = Some(Blocks::new());
    }

    /// Ends the operation and hands back what it changed (`None` when no
    /// operation was open).
    pub fn take(&self) -> Option<Blocks> {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Shows `blocks` to every later read without writing them.
    pub fn show(&self, blocks: Blocks) {
        *self.recovered.lock().unwrap_or_else(|e| e.into_inner()) = blocks;
    }

    /// Writes to the volume at once, whatever is open: for file content.
    pub fn write_direct(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        if let Some(open) = self.open.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            let first = offset.saturating_sub(self.base) / self.block;
            let end = (offset.saturating_sub(self.base) + buf.len() as u64).div_ceil(self.block);
            let gone: Vec<u64> = open.range(first..end).map(|(k, _)| *k).collect();
            for key in gone {
                open.remove(&key);
            }
        }
        self.inner.write_at(offset, buf)
    }

    fn patch(&self, blocks: &Blocks, offset: u64, buf: &mut [u8]) {
        if blocks.is_empty() || offset < self.base {
            return;
        }
        let from = offset - self.base;
        let to = from + buf.len() as u64;
        for (&n, data) in blocks.range(from / self.block..to.div_ceil(self.block)) {
            let start = n * self.block;
            let lo = start.max(from);
            let hi = (start + self.block).min(to);
            if lo < hi {
                buf[(lo - from) as usize..(hi - from) as usize]
                    .copy_from_slice(&data[(lo - start) as usize..(hi - start) as usize]);
            }
        }
    }
}

impl DiskSource for Staged {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        let recovered = self.recovered.lock().unwrap_or_else(|e| e.into_inner());
        self.patch(&recovered, offset, &mut buf[..n]);
        if let Some(open) = self.open.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            self.patch(open, offset, &mut buf[..n]);
        }
        Ok(n)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let Some(open) = guard.as_mut() else {
            return self.inner.write_at(offset, buf);
        };
        if buf.is_empty() {
            return Ok(0);
        }
        let from = offset
            .checked_sub(self.base)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write before volume"))?;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = from + done as u64;
            let n = pos / self.block;
            let inside = (pos % self.block) as usize;
            let take = (buf.len() - done).min(self.block as usize - inside);
            if !open.contains_key(&n) {
                let mut data = vec![0u8; self.block as usize];
                if take < data.len() {
                    let got = self.inner.read_at(self.base + n * self.block, &mut data)?;
                    if got < data.len() {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
                    }
                    // what the log recovered is what the volume holds
                    let rec = self.recovered.lock().unwrap_or_else(|e| e.into_inner());
                    self.patch(&rec, self.base + n * self.block, &mut data);
                }
                open.insert(n, data);
            }
            if let Some(data) = open.get_mut(&n) {
                data[inside..inside + take].copy_from_slice(&buf[done..done + take]);
            }
            done += take;
        }
        Ok(buf.len())
    }

    fn flush(&self) -> io::Result<()> {
        // Nothing of an open operation has reached the volume yet.
        if self
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Ok(());
        }
        self.inner.flush()
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

/// The journal of a volume: its superblock and where its blocks are.
pub struct Journal {
    /// First 1024 bytes (the journal superblock).
    sb: Vec<u8>,
    /// Volume block of every journal block.
    map: Vec<u64>,
    block: u64,
    /// Journal block holding the superblock (0, or 1 on a journal device).
    sb_at: u32,
}

impl Journal {
    /// `map` holds the volume block of each journal block, `first` the
    /// content of journal block 0.
    pub fn parse(first: Vec<u8>, map: Vec<u64>, block: u64) -> Result<Journal> {
        let bad = |why: &str| FsError::Corrupt(format!("journal: {why}"));
        if first.len() < 1024 || be32(&first, 0) != MAGIC {
            return Err(bad("bad superblock"));
        }
        let kind = be32(&first, 4);
        if kind != SUPER_V1 && kind != SUPER_V2 {
            return Err(bad("bad superblock"));
        }
        let journal = Journal {
            sb: first,
            map,
            block,
            sb_at: 0,
        };
        let maxlen = journal.maxlen();
        if u64::from(be32(&journal.sb, 0x0C)) != block
            || journal.first() == 0
            || journal.first() >= maxlen
            || maxlen as usize > journal.map.len()
        {
            return Err(bad("inconsistent size"));
        }
        let known = INCOMPAT_REVOKE
            | INCOMPAT_64BIT
            | INCOMPAT_ASYNC_COMMIT
            | INCOMPAT_CSUM_V2
            | INCOMPAT_CSUM_V3
            | INCOMPAT_FAST_COMMIT;
        if journal.incompat() & !known != 0 {
            return Err(FsError::Unsupported(
                "the journal uses features this version does not know".into(),
            ));
        }
        Ok(journal)
    }

    /// The superblock sits at journal block `n` (journal devices).
    pub fn with_sb_at(mut self, n: u32) -> Journal {
        self.sb_at = n;
        self
    }

    fn v2(&self) -> bool {
        be32(&self.sb, 4) == SUPER_V2
    }
    fn compat(&self) -> u32 {
        if self.v2() { be32(&self.sb, 0x24) } else { 0 }
    }
    fn incompat(&self) -> u32 {
        if self.v2() { be32(&self.sb, 0x28) } else { 0 }
    }
    fn maxlen(&self) -> u32 {
        be32(&self.sb, 0x10)
    }
    fn first(&self) -> u32 {
        be32(&self.sb, 0x14)
    }
    fn sequence(&self) -> u32 {
        be32(&self.sb, 0x18)
    }
    fn start(&self) -> u32 {
        be32(&self.sb, 0x1C)
    }
    /// Transactions are waiting to be applied.
    pub fn pending(&self) -> bool {
        self.start() != 0
    }
    fn csum(&self) -> bool {
        self.incompat() & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0
    }
    fn seed(&self) -> u32 {
        crc32c_raw(0xFFFF_FFFF, &self.sb[0x30..0x40])
    }
    /// End of the circular part (the fast commit area, if any, follows it).
    fn last(&self) -> u32 {
        if self.incompat() & INCOMPAT_FAST_COMMIT != 0 {
            let fc = be32(&self.sb, 0x54);
            let fc = if fc == 0 { 256 } else { fc };
            self.maxlen().saturating_sub(fc)
        } else {
            self.maxlen()
        }
    }

    fn tag_bytes(&self) -> usize {
        if self.incompat() & INCOMPAT_CSUM_V3 != 0 {
            return 16;
        }
        let mut size = 12;
        if self.incompat() & INCOMPAT_CSUM_V2 != 0 {
            size += 2;
        }
        if self.incompat() & INCOMPAT_64BIT == 0 {
            size -= 4;
        }
        size
    }

    fn next(&self, at: u32) -> u32 {
        if at + 1 >= self.last() {
            self.first()
        } else {
            at + 1
        }
    }

    fn read(&self, src: &dyn DiskSource, base: u64, at: u32) -> Result<Vec<u8>> {
        let mut data = vec![0u8; self.block as usize];
        let phys = self.map[at as usize];
        if src.read_at(base + phys * self.block, &mut data)? < data.len() {
            return Err(FsError::Corrupt("journal: short read".into()));
        }
        Ok(data)
    }

    fn block_csum_ok(&self, data: &[u8], at: usize) -> bool {
        let mut copy = data.to_vec();
        copy[at..at + 4].fill(0);
        crc32c_raw(self.seed(), &copy) == be32(data, at)
    }

    /// (volume block, flags) of every tag of a descriptor block.
    fn tags(&self, data: &[u8]) -> Vec<(u64, u32)> {
        let end = data.len() - if self.csum() { 4 } else { 0 };
        let size = self.tag_bytes();
        let v3 = self.incompat() & INCOMPAT_CSUM_V3 != 0;
        let wide = self.incompat() & INCOMPAT_64BIT != 0;
        let mut at = 12;
        let mut out = Vec::new();
        while at + size <= end {
            let flags = if v3 {
                be32(data, at + 4)
            } else {
                u32::from(u16::from_be_bytes([data[at + 6], data[at + 7]]))
            };
            let mut block = u64::from(be32(data, at));
            if wide {
                block |= u64::from(be32(data, at + 8)) << 32;
            }
            out.push((block, flags));
            at += size;
            if flags & TAG_SAME_UUID == 0 {
                at += 16;
            }
            if flags & TAG_LAST != 0 {
                break;
            }
        }
        out
    }

    /// Reads the log and returns the newest committed content of every block
    /// it carries, and the sequence number for the next transaction.
    pub fn replay(&self, src: &dyn DiskSource, base: u64, limit: u64) -> Result<(Blocks, u32)> {
        struct Update {
            sequence: u32,
            to: u64,
            at: u32,
            flags: u32,
        }
        let mut updates: Vec<Update> = Vec::new();
        let mut revoked: HashMap<u64, u32> = HashMap::new();
        let mut at = self.start();
        let mut sequence = self.sequence();
        if at == 0 {
            return Ok((Blocks::new(), sequence));
        }
        if at < self.first() || at >= self.last() {
            return Err(FsError::Corrupt("journal: start outside the log".into()));
        }
        let mut now: Vec<Update> = Vec::new();
        let mut now_revoked: Vec<u64> = Vec::new();
        // The plain CRC32 of the old "checksum" feature is not verified.
        let mut steps = 0u32;
        while steps <= self.last() {
            let data = self.read(src, base, at)?;
            if be32(&data, 0) != MAGIC || be32(&data, 8) != sequence {
                break;
            }
            match be32(&data, 4) {
                DESCRIPTOR => {
                    if self.csum() && !self.block_csum_ok(&data, data.len() - 4) {
                        break;
                    }
                    for (to, flags) in self.tags(&data) {
                        at = self.next(at);
                        steps += 1;
                        now.push(Update {
                            sequence,
                            to,
                            at,
                            flags,
                        });
                    }
                }
                COMMIT => {
                    if self.csum() && !self.block_csum_ok(&data, 0x10) {
                        break;
                    }
                    updates.append(&mut now);
                    for block in now_revoked.drain(..) {
                        revoked.insert(block, sequence);
                    }
                    sequence = sequence.wrapping_add(1);
                }
                REVOKE => {
                    if self.csum() && !self.block_csum_ok(&data, data.len() - 4) {
                        break;
                    }
                    let used = (be32(&data, 12) as usize).min(data.len());
                    let wide = self.incompat() & INCOMPAT_64BIT != 0;
                    let size = if wide { 8 } else { 4 };
                    let mut p = 16;
                    while p + size <= used {
                        let mut block = u64::from(be32(&data, p));
                        if wide {
                            block = block << 32 | u64::from(be32(&data, p + 4));
                        }
                        now_revoked.push(block);
                        p += size;
                    }
                }
                _ => break,
            }
            at = self.next(at);
            steps += 1;
        }
        let mut blocks = Blocks::new();
        for u in updates {
            if u.flags & TAG_DELETED != 0 || revoked.get(&u.to).is_some_and(|&r| u.sequence <= r) {
                continue;
            }
            if u.to >= limit {
                return Err(FsError::Corrupt(
                    "journal: block outside the filesystem".into(),
                ));
            }
            let mut data = self.read(src, base, u.at)?;
            if u.flags & TAG_ESCAPE != 0 {
                set_be32(&mut data, 0, MAGIC);
            }
            blocks.insert(u.to, data);
        }
        Ok((blocks, sequence))
    }

    fn put(&self, src: &dyn DiskSource, base: u64, at: u32, data: &[u8]) -> Result<()> {
        let phys = self.map[at as usize];
        if src.write_at(base + phys * self.block, data)? < data.len() {
            return Err(FsError::Corrupt("journal: short write".into()));
        }
        Ok(())
    }

    fn header(&self, kind: u32, sequence: u32) -> Vec<u8> {
        let mut b = vec![0u8; self.block as usize];
        set_be32(&mut b, 0, MAGIC);
        set_be32(&mut b, 4, kind);
        set_be32(&mut b, 8, sequence);
        b
    }

    fn tags_per_block(&self) -> usize {
        let tail = if self.csum() { 4 } else { 0 };
        // The first tag of each block carries the journal's uuid.
        (self.block as usize - 12 - tail - 16) / self.tag_bytes()
    }

    /// Whether a transaction of `n` blocks fits.
    pub fn fits(&self, n: usize) -> bool {
        let descriptors = n.div_ceil(self.tags_per_block());
        // A damaged fast-commit size can put `last` before `first`.
        n + descriptors + 1 < self.last().saturating_sub(self.first()) as usize
    }

    /// Writes one committed transaction at the start of the (empty) log.
    /// The caller then marks it pending with [`Journal::set_log`].
    pub fn write_transaction(
        &self,
        src: &dyn DiskSource,
        base: u64,
        blocks: &Blocks,
    ) -> Result<()> {
        let sequence = self.sequence().max(1);
        let list: Vec<(&u64, &Vec<u8>)> = blocks.iter().collect();
        let v3 = self.incompat() & INCOMPAT_CSUM_V3 != 0;
        let wide = self.incompat() & INCOMPAT_64BIT != 0;
        let size = self.tag_bytes();
        let mut at = self.first();
        let mut old_style = !0u32; // the compat "checksum" feature
        for group in list.chunks(self.tags_per_block()) {
            let mut head = self.header(DESCRIPTOR, sequence);
            let mut copies = Vec::with_capacity(group.len());
            let mut p = 12;
            for (i, (to, data)) in group.iter().enumerate() {
                let mut copy = (*data).clone();
                let mut flags = if i > 0 { TAG_SAME_UUID } else { 0 };
                if be32(&copy, 0) == MAGIC {
                    copy[..4].fill(0);
                    flags |= TAG_ESCAPE;
                }
                if i + 1 == group.len() {
                    flags |= TAG_LAST;
                }
                let csum = crc32c_raw(crc32c_raw(self.seed(), &sequence.to_be_bytes()), &copy);
                set_be32(&mut head, p, **to as u32);
                if v3 {
                    set_be32(&mut head, p + 4, flags);
                    set_be32(&mut head, p + 8, (**to >> 32) as u32);
                    set_be32(&mut head, p + 12, csum);
                } else {
                    if self.csum() {
                        head[p + 4..p + 6].copy_from_slice(&(csum as u16).to_be_bytes());
                    }
                    head[p + 6..p + 8].copy_from_slice(&(flags as u16).to_be_bytes());
                    if wide {
                        set_be32(&mut head, p + 8, (**to >> 32) as u32);
                    }
                }
                p += size;
                if i == 0 {
                    head[p..p + 16].copy_from_slice(&self.sb[0x30..0x40]);
                    p += 16;
                }
                copies.push(copy);
            }
            if self.csum() {
                let end = head.len() - 4;
                let c = crc32c_raw(self.seed(), &head);
                set_be32(&mut head, end, c);
            }
            old_style = crc32_be(old_style, &head);
            self.put(src, base, at, &head)?;
            at = self.next(at);
            for copy in copies {
                old_style = crc32_be(old_style, &copy);
                self.put(src, base, at, &copy)?;
                at = self.next(at);
            }
        }
        src.flush()?;
        let mut commit = self.header(COMMIT, sequence);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        commit[48..56].copy_from_slice(&now.to_be_bytes());
        if self.csum() {
            let c = crc32c_raw(self.seed(), &commit);
            set_be32(&mut commit, 0x10, c);
        } else if self.compat() & COMPAT_CHECKSUM != 0 {
            commit[12] = 1; // CRC32
            commit[13] = 4;
            set_be32(&mut commit, 0x10, old_style);
        }
        self.put(src, base, at, &commit)?;
        src.flush()?;
        Ok(())
    }

    /// Updates the journal superblock: `pending` transaction at the start of
    /// the log, or an empty log expecting `sequence`.
    pub fn set_log(
        &mut self,
        src: &dyn DiskSource,
        base: u64,
        pending: bool,
        sequence: u32,
    ) -> Result<()> {
        let start = if pending { self.first() } else { 0 };
        set_be32(&mut self.sb, 0x18, sequence.max(1));
        set_be32(&mut self.sb, 0x1C, start);
        if self.csum() {
            self.sb[0xFC..0x100].fill(0);
            let c = crc32c_raw(0xFFFF_FFFF, &self.sb[..1024]);
            set_be32(&mut self.sb, 0xFC, c);
        }
        let block0 = self.sb.clone();
        self.put(src, base, self.sb_at, &block0)?;
        src.flush()?;
        Ok(())
    }

    /// The fast commits that follow the log: records (tag, value) of every
    /// complete commit whose head names transaction `tid` and whose
    /// checksum holds, in order. The area starts after the circular part;
    /// each commit is HEAD ... TAIL, and anything after the last good TAIL
    /// is ignored (as the kernel's replay scan does).
    pub fn fast_commits(&self, src: &dyn DiskSource, base: u64, tid: u32) -> Vec<(u16, Vec<u8>)> {
        let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
        if !self.has_fast_commit() || !self.pending() {
            return out;
        }
        let first = self.last() + 1;
        let end = self.maxlen().min(self.map.len() as u32);
        let mut pending: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut crc = 0u32;
        let mut at = first;
        'blocks: while at < end {
            let Ok(data) = self.read(src, base, at) else {
                break;
            };
            if at == first && u16::from_le_bytes([data[0], data[1]]) != 9 {
                break;
            }
            let mut cur = 0usize;
            while cur + 4 <= data.len() {
                let tag = u16::from_le_bytes([data[cur], data[cur + 1]]);
                let len = u16::from_le_bytes([data[cur + 2], data[cur + 3]]) as usize;
                let vat = cur + 4;
                if vat + len > data.len() {
                    break 'blocks;
                }
                let val = &data[vat..vat + len];
                let ok_len = match tag {
                    1 => len == 16,
                    2 => len == 12,
                    3..=5 => len >= 8,
                    6 => len >= 4 + 128,
                    7 => true,
                    8 | 9 => len >= 8,
                    _ => false,
                };
                if !ok_len {
                    break 'blocks;
                }
                match tag {
                    8 => {
                        crc = crc32c_raw(crc, &data[cur..cur + 8]);
                        let t = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                        let c = u32::from_le_bytes([val[4], val[5], val[6], val[7]]);
                        if t != tid || c != crc {
                            break 'blocks;
                        }
                        out.append(&mut pending);
                        crc = 0;
                    }
                    9 => {
                        let features = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                        let t = u32::from_le_bytes([val[4], val[5], val[6], val[7]]);
                        if features != 0 || t != tid {
                            break 'blocks;
                        }
                        crc = crc32c_raw(crc, &data[cur..vat + len]);
                    }
                    7 => crc = crc32c_raw(crc, &data[cur..vat + len]),
                    _ => {
                        crc = crc32c_raw(crc, &data[cur..vat + len]);
                        pending.push((tag, val.to_vec()));
                    }
                }
                cur = vat + len;
            }
            at += 1;
        }
        out
    }

    pub fn has_fast_commit(&self) -> bool {
        self.incompat() & INCOMPAT_FAST_COMMIT != 0
    }

    /// Whether the journal can name volume block `n`.
    pub fn reaches(&self, n: u64) -> bool {
        n <= u64::from(u32::MAX) || self.incompat() & INCOMPAT_64BIT != 0
    }

    pub fn next_sequence(&self) -> u32 {
        self.sequence().max(1)
    }
}

/// CRC-32 (polynomial 0x04C11DB7, most significant bit first), as the
/// kernel's `crc32_be`.
fn crc32_be(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Sets or clears "needs recovery" in a superblock image and fixes its
/// checksum.
pub fn mark_recovery(sb: &mut [u8], on: bool, metadata_csum: bool) {
    let mut incompat = le32(sb, 0x60);
    if on {
        incompat |= crate::fs_ext4::super_::INCOMPAT_RECOVER;
    } else {
        incompat &= !crate::fs_ext4::super_::INCOMPAT_RECOVER;
    }
    put32(sb, 0x60, incompat);
    if metadata_csum {
        let c = crc32c_raw(0xFFFF_FFFF, &sb[..0x3FC]);
        put32(sb, 0x3FC, c);
    }
}
