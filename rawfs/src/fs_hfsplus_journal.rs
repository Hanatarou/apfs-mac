//! The HFS+ journal (TN1150 "Journal", and the replay code of xnu and
//! fsck_hfs for the details TN1150 leaves out).
//!
//! [`Staged`] sits between the engine and the source. While an operation
//! is open, metadata writes stay in memory, in units of the journal block
//! size (reads see them); file content goes straight to blocks that are
//! free on disk. At the end the units are written to the journal as one
//! transaction, the journal header is advanced (the commit point), the
//! units are copied to their place and the journal is emptied again.
//!
//! Write order of a transaction, chosen so that every replayer (xnu,
//! fsck_hfs, this file) sees either nothing or the whole transaction:
//! 1. the data of every block, every block list header except the first
//!    unit of the first one, and an invalid header right after the
//!    transaction (so no stale transaction is ever replayed after it);
//! 2. the first unit of the first block list header (it holds the
//!    checksum that makes the transaction valid);
//! 3. the journal header with the new end (the commit point);
//! 4. the blocks at their place;
//! 5. the journal header with start = end.
//!
//! Each step is followed by a flush.

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};
use crate::fs_hfsplus::format::{be32, be64};

pub const JIB_IN_FS: u32 = 1;
pub const JIB_ON_OTHER_DEVICE: u32 = 2;
pub const JIB_NEED_INIT: u32 = 4;

const MAGIC: u32 = 0x4A4E_4C78; // "JNLx"
const ENDIAN: u32 = 0x1234_5678;
const HEADER_CKSUM_SIZE: usize = 44;
const BLHDR_CKSUM_SIZE: usize = 32;
const CHECK_CHECKSUMS: u32 = 1;
const FIRST_HEADER: u32 = 2;
/// Largest block recorded in one journal entry.
const MAX_ENTRY: usize = 64 * 1024;
/// Most data bytes per block list header.
const MAX_LIST_DATA: usize = 2 << 20;

/// The journal checksum (xnu `calc_checksum`).
pub fn checksum(b: &[u8]) -> u32 {
    let mut c: u32 = 0;
    for &x in b {
        c = (c << 8) ^ c.wrapping_add(x as u32);
    }
    !c
}

/// Units held in memory, by unit number from the start of the partition.
pub type Units = BTreeMap<u64, Vec<u8>>;

/// A data source with an overlay of journal-block units.
pub struct Staged {
    inner: Box<dyn DiskSource>,
    /// Absolute offset of the partition (journal block numbers count from it).
    base: u64,
    unit: u64,
    open: Mutex<Option<Units>>,
    recovered: Mutex<Units>,
    /// The device that holds the journal when it is not on the volume
    /// (an external journal) and the offset of its partition on it.
    jsrc: Option<(Box<dyn DiskSource>, u64)>,
}

impl Staged {
    pub fn new(inner: Box<dyn DiskSource>, base: u64) -> Staged {
        Staged {
            inner,
            base,
            unit: 512,
            open: Mutex::new(None),
            recovered: Mutex::new(Units::new()),
            jsrc: None,
        }
    }

    /// Gives the journal its own device (external journal).
    pub fn set_journal_device(&mut self, dev: Box<dyn DiskSource>, base: u64) {
        self.jsrc = Some((dev, base));
    }

    /// Whether the journal lives on a device of its own.
    pub fn has_journal_device(&self) -> bool {
        self.jsrc.is_some()
    }

    /// The source the journal is read from and written to: its own device,
    /// or the volume's source.
    pub fn journal_src(&self) -> &dyn DiskSource {
        match &self.jsrc {
            Some((d, _)) => d.as_ref(),
            None => self.inner.as_ref(),
        }
    }

    /// Where the partition of the journal device starts (0 without one).
    pub fn journal_base(&self) -> u64 {
        self.jsrc.as_ref().map_or(0, |(_, b)| *b)
    }

    pub fn set_unit(&mut self, unit: u64) {
        self.unit = unit;
    }

    pub fn inner(&self) -> &dyn DiskSource {
        self.inner.as_ref()
    }

    pub fn begin(&self) {
        *self.open.lock().unwrap_or_else(|e| e.into_inner()) = Some(Units::new());
    }

    /// Ends the operation and hands back what it changed.
    pub fn take(&self) -> Option<Units> {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Shows `units` to every later read without writing them.
    pub fn show(&self, units: Units) {
        *self.recovered.lock().unwrap_or_else(|e| e.into_inner()) = units;
    }

    /// Takes back what `show` holds (once written home).
    pub fn take_shown(&self) -> Units {
        std::mem::take(&mut *self.recovered.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Writes to the source at once, whatever is open (file content and
    /// fresh blocks).
    pub fn write_direct(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_at(offset, buf)
    }

    fn patch(&self, units: &Units, offset: u64, buf: &mut [u8]) {
        if units.is_empty() || offset < self.base {
            return;
        }
        let from = offset - self.base;
        let to = from + buf.len() as u64;
        for (&n, data) in units.range(from / self.unit..to.div_ceil(self.unit)) {
            let start = n * self.unit;
            let lo = start.max(from);
            let hi = (start + self.unit).min(to);
            if lo < hi {
                buf[(lo - from) as usize..(hi - from) as usize]
                    .copy_from_slice(&data[(lo - start) as usize..(hi - start) as usize]);
            }
        }
    }

    fn read_plain(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        let recovered = self.recovered.lock().unwrap_or_else(|e| e.into_inner());
        self.patch(&recovered, offset, &mut buf[..n]);
        Ok(n)
    }
}

impl DiskSource for Staged {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.read_plain(offset, buf)?;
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
        if offset < self.base {
            return Err(io::Error::other("write before the partition"));
        }
        let from = offset - self.base;
        let to = from + buf.len() as u64;
        for n in from / self.unit..to.div_ceil(self.unit) {
            let start = n * self.unit;
            if let std::collections::btree_map::Entry::Vacant(slot) = open.entry(n) {
                let mut cur = vec![0u8; self.unit as usize];
                let got = self.read_plain(self.base + start, &mut cur)?;
                if got < cur.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unit past the end",
                    ));
                }
                slot.insert(cur);
            }
            let data = open.get_mut(&n).expect("unit");
            let lo = start.max(from);
            let hi = (start + self.unit).min(to);
            data[(lo - start) as usize..(hi - start) as usize]
                .copy_from_slice(&buf[(lo - from) as usize..(hi - from) as usize]);
        }
        Ok(buf.len())
    }

    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

/// The journal info block.
#[derive(Debug, Clone)]
pub struct InfoBlock {
    pub flags: u32,
    /// Byte offset of the journal from the start of the HFS+ volume.
    pub offset: u64,
    pub size: u64,
    /// `device_signature` (8 words) as stored.
    pub signature: [u8; 32],
    /// `ext_jnl_uuid`: the UUID text of the journal device (empty for an
    /// internal journal).
    pub ext_uuid: String,
}

impl InfoBlock {
    pub fn parse(b: &[u8]) -> InfoBlock {
        // JournalInfoBlock: flags 0, device_signature 4..36, offset 36,
        // size 44, ext_jnl_uuid (a 37 byte C string) at 52.
        let mut signature = [0u8; 32];
        signature.copy_from_slice(&b[4..36]);
        let text = &b[52..52 + 37];
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        let ext_uuid = String::from_utf8_lossy(&text[..end]).trim().to_ascii_lowercase();
        InfoBlock {
            flags: be32(b, 0),
            offset: be64(b, 36),
            size: be64(b, 44),
            signature,
            ext_uuid,
        }
    }
}

/// The journal header, in the byte order it was found in.
#[derive(Debug, Clone)]
pub struct JournalHeader {
    pub little: bool,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub blhdr_size: u32,
    pub jhdr_size: u32,
    pub sequence: u32,
}

fn rd32(b: &[u8], at: usize, little: bool) -> u32 {
    let a = [b[at], b[at + 1], b[at + 2], b[at + 3]];
    if little {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    }
}

fn rd64(b: &[u8], at: usize, little: bool) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    if little {
        u64::from_le_bytes(a)
    } else {
        u64::from_be_bytes(a)
    }
}

fn rd16(b: &[u8], at: usize, little: bool) -> u16 {
    let a = [b[at], b[at + 1]];
    if little {
        u16::from_le_bytes(a)
    } else {
        u16::from_be_bytes(a)
    }
}

fn wr32(b: &mut [u8], at: usize, v: u32, little: bool) {
    b[at..at + 4].copy_from_slice(&if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    });
}

fn wr64(b: &mut [u8], at: usize, v: u64, little: bool) {
    b[at..at + 8].copy_from_slice(&if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    });
}

fn wr16(b: &mut [u8], at: usize, v: u16, little: bool) {
    b[at..at + 2].copy_from_slice(&if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    });
}

impl JournalHeader {
    /// Parses a journal header; `None` when it is not one (never
    /// initialized).
    pub fn parse(b: &[u8]) -> Result<Option<JournalHeader>> {
        let little = if u32::from_le_bytes([b[4], b[5], b[6], b[7]]) == ENDIAN {
            true
        } else if u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == ENDIAN {
            false
        } else {
            return Ok(None);
        };
        if rd32(b, 0, little) != MAGIC {
            return Ok(None);
        }
        let mut c = b[..HEADER_CKSUM_SIZE].to_vec();
        c[36..40].fill(0);
        if checksum(&c) != rd32(b, 36, little) {
            return Err(FsError::Corrupt("journal header checksum".into()));
        }
        let h = JournalHeader {
            little,
            start: rd64(b, 8, little),
            end: rd64(b, 16, little),
            size: rd64(b, 24, little),
            blhdr_size: rd32(b, 32, little),
            jhdr_size: rd32(b, 40, little),
            sequence: rd32(b, 44, little),
        };
        let js = h.jhdr_size as u64;
        if !(512..=65536).contains(&js)
            || !js.is_power_of_two()
            || h.size < 4 * js
            || !h.size.is_multiple_of(js)
            || (h.blhdr_size as u64) < js
            || !(h.blhdr_size as u64).is_multiple_of(js)
            || h.blhdr_size as u64 > h.size / 2
            || h.start < js
            || h.start > h.size
            || h.end < js
            || h.end > h.size
        {
            return Err(FsError::Corrupt("journal header fields".into()));
        }
        Ok(Some(h))
    }

    pub fn bytes(&self) -> Vec<u8> {
        let l = self.little;
        let mut b = vec![0u8; self.jhdr_size as usize];
        wr32(&mut b, 0, MAGIC, l);
        wr32(&mut b, 4, ENDIAN, l);
        wr64(&mut b, 8, self.start, l);
        wr64(&mut b, 16, self.end, l);
        wr64(&mut b, 24, self.size, l);
        wr32(&mut b, 32, self.blhdr_size, l);
        wr32(&mut b, 40, self.jhdr_size, l);
        wr32(&mut b, 44, self.sequence, l);
        let c = checksum(&b[..HEADER_CKSUM_SIZE]);
        wr32(&mut b, 36, c, l);
        b
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Wraps an offset of the circular area.
    fn wrap(&self, off: u64) -> u64 {
        if off >= self.size {
            off - self.size + self.jhdr_size as u64
        } else {
            off
        }
    }
}

/// The journal of a volume: where it is and its header.
#[derive(Debug, Clone)]
pub struct Journal {
    /// Absolute offset of the journal on the source.
    pub at: u64,
    pub header: JournalHeader,
}

/// Reads `len` bytes of the circular area from `off`, wrapping.
fn read_circular(
    src: &dyn DiskSource,
    j: &Journal,
    off: u64,
    len: usize,
) -> Result<(Vec<u8>, u64)> {
    let h = &j.header;
    let mut out = vec![0u8; len];
    let mut pos = off;
    let mut done = 0;
    while done < len {
        let n = ((h.size - pos) as usize).min(len - done);
        let got = src.read_at(j.at + pos, &mut out[done..done + n])?;
        if got < n {
            return Err(FsError::Corrupt(
                "journal past the end of the source".into(),
            ));
        }
        done += n;
        pos = h.wrap(pos + n as u64);
    }
    Ok((out, pos))
}

fn write_circular(src: &dyn DiskSource, j: &Journal, off: u64, data: &[u8]) -> Result<u64> {
    let h = &j.header;
    let mut pos = off;
    let mut done = 0;
    while done < data.len() {
        let n = ((h.size - pos) as usize).min(data.len() - done);
        src.write_at(j.at + pos, &data[done..done + n])?;
        done += n;
        pos = h.wrap(pos + n as u64);
    }
    Ok(pos)
}

/// One transaction read back: (block number, bytes) in order.
type Blocks = Vec<(u64, Vec<u8>)>;

/// One block list header and its blocks, read and checked.
struct List {
    blocks: Blocks,
    sequence: u32,
    next: u64,
}

fn read_list(src: &dyn DiskSource, j: &Journal, at: u64) -> Result<Option<List>> {
    let h = &j.header;
    let l = h.little;
    let (b, mut pos) = read_circular(src, j, at, h.blhdr_size as usize)?;
    let mut c = b[..BLHDR_CKSUM_SIZE].to_vec();
    c[8..12].fill(0);
    if checksum(&c) != rd32(&b, 8, l) {
        return Ok(None);
    }
    let max = rd16(&b, 0, l) as usize;
    let num = rd16(&b, 2, l) as usize;
    let bytes_used = rd32(&b, 4, l) as u64;
    let flags = rd32(&b, 12, l);
    let sequence = rd32(&b, 16 + 12, l);
    let limit = h.blhdr_size as usize / 16 - 1;
    if max == 0
        || max > limit
        || num == 0
        || num > max
        || bytes_used < h.blhdr_size as u64
        || bytes_used > h.size
    {
        return Ok(None);
    }
    let mut blocks = Vec::with_capacity(num - 1);
    let mut total = h.blhdr_size as u64;
    for i in 1..num {
        let e = 16 * (i + 1);
        let bnum = rd64(&b, e, l);
        let size = rd32(&b, e + 8, l) as usize;
        let sum = rd32(&b, e + 12, l);
        if size == 0 || size > 16 << 20 {
            return Ok(None);
        }
        total += size as u64;
        if total > bytes_used {
            return Ok(None);
        }
        let (data, p) = read_circular(src, j, pos, size)?;
        pos = p;
        if bnum == u64::MAX {
            continue;
        }
        if flags & CHECK_CHECKSUMS != 0 && sum != 0 && checksum(&data) != sum {
            return Ok(None);
        }
        blocks.push((bnum, data));
    }
    Ok(Some(List {
        blocks,
        sequence,
        next: h.wrap(at + bytes_used),
    }))
}

impl Journal {
    /// Reads every transaction between start and end, and those after the
    /// end that xnu would replay too (valid checksums, next sequence).
    pub fn replay(&self, src: &dyn DiskSource) -> Result<Blocks> {
        let h = &self.header;
        let mut out = Blocks::new();
        if h.is_empty() {
            return Ok(out);
        }
        let mut pos = h.start;
        let mut last_seq = 0u32;
        let mut past_end = false;
        let mut lists = 0u64;
        loop {
            if pos == h.end && !past_end {
                past_end = true;
            }
            lists += 1;
            if lists > h.size / h.jhdr_size as u64 {
                return Err(FsError::Corrupt("journal loops".into()));
            }
            let list = match read_list(src, self, pos)? {
                Some(list) => list,
                None if past_end => break,
                None => return Err(FsError::Corrupt("journal: bad transaction".into())),
            };
            if past_end
                && last_seq != 0
                && list.sequence != last_seq
                && list.sequence != last_seq.wrapping_add(1)
            {
                break;
            }
            if !past_end
                && last_seq != 0
                && list.sequence != 0
                && list.sequence != last_seq
                && list.sequence != last_seq.wrapping_add(1)
            {
                return Err(FsError::Corrupt("journal: sequence out of order".into()));
            }
            if past_end && last_seq == 0 {
                break;
            }
            last_seq = list.sequence;
            out.extend(list.blocks);
            pos = list.next;
            if past_end && pos == h.start {
                break;
            }
        }
        Ok(out)
    }

    /// Splits replayed blocks into units (later blocks win).
    pub fn to_units(blocks: Blocks, unit: u64) -> Result<Units> {
        let mut units = Units::new();
        for (bnum, data) in blocks {
            if !(data.len() as u64).is_multiple_of(unit) {
                return Err(FsError::Corrupt("journal block size".into()));
            }
            // Block numbers count journal header units.
            for (i, chunk) in data.chunks(unit as usize).enumerate() {
                units.insert(bnum + i as u64, chunk.to_vec());
            }
        }
        Ok(units)
    }

    pub fn write_header(&self, src: &dyn DiskSource) -> Result<()> {
        src.write_at(self.at, &self.header.bytes())?;
        Ok(())
    }

    /// Room for a transaction of these units (with the guard unit).
    pub fn fits(&self, units: &Units) -> bool {
        let h = &self.header;
        let need = self.transaction_bytes(units) + h.jhdr_size as u64;
        need < h.size - h.jhdr_size as u64
    }

    fn entries(units: &Units, unit: u64) -> Vec<(u64, Vec<u8>)> {
        let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
        for (&n, data) in units {
            if let Some(last) = out.last_mut()
                && last.0 + last.1.len() as u64 / unit == n
                && last.1.len() + data.len() <= MAX_ENTRY
            {
                last.1.extend_from_slice(data);
                continue;
            }
            out.push((n, data.clone()));
        }
        out
    }

    fn lists(&self, units: &Units) -> Vec<Vec<(u64, Vec<u8>)>> {
        let h = &self.header;
        let per = h.blhdr_size as usize / 16 - 1 - 1;
        let mut lists: Vec<Vec<(u64, Vec<u8>)>> = vec![Vec::new()];
        let mut bytes = 0;
        for e in Journal::entries(units, h.jhdr_size as u64) {
            let cur = lists.last().expect("list");
            if cur.len() >= per || (bytes + e.1.len() > MAX_LIST_DATA && !cur.is_empty()) {
                lists.push(Vec::new());
                bytes = 0;
            }
            bytes += e.1.len();
            lists.last_mut().expect("list").push(e);
        }
        lists
    }

    pub fn transaction_bytes(&self, units: &Units) -> u64 {
        let h = &self.header;
        self.lists(units)
            .iter()
            .map(|l| h.blhdr_size as u64 + l.iter().map(|e| e.1.len() as u64).sum::<u64>())
            .sum()
    }

    /// Writes `units` as one transaction, commits it, writes the blocks
    /// home and empties the journal. `units` count journal-size units from
    /// the start of the partition at `base`.
    pub fn commit(&mut self, src: &dyn DiskSource, base: u64, units: &Units) -> Result<()> {
        self.commit_to(src, src, base, units)
    }

    /// Like `commit` with the journal on `jsrc` (an external journal device
    /// when it is not the volume's source). The order is the same: the
    /// transaction and the commit point reach the journal device first, the
    /// blocks go home only after that, the journal is emptied last.
    pub fn commit_to(
        &mut self,
        jsrc: &dyn DiskSource,
        src: &dyn DiskSource,
        base: u64,
        units: &Units,
    ) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        if !self.fits(units) {
            return Err(FsError::WriteRefused(
                "the change is larger than the journal; make it in smaller steps".into(),
            ));
        }
        let js = self.header.jhdr_size as u64;
        let l = self.header.little;
        let seq = self.header.sequence.wrapping_add(1);
        let lists = self.lists(units);
        let start = self.header.end;
        let mut pos = start;
        let mut first_unit: Option<(u64, Vec<u8>)> = None;
        for (li, list) in lists.iter().enumerate() {
            let bs = self.header.blhdr_size as usize;
            let mut hdr = vec![0u8; bs];
            let data_len: usize = list.iter().map(|e| e.1.len()).sum();
            wr16(&mut hdr, 0, (bs / 16 - 1) as u16, l);
            wr16(&mut hdr, 2, (list.len() + 1) as u16, l);
            wr32(&mut hdr, 4, (bs + data_len) as u32, l);
            let flags = CHECK_CHECKSUMS | if li == 0 { FIRST_HEADER } else { 0 };
            wr32(&mut hdr, 12, flags, l);
            // binfo[0]: the sequence number of the transaction.
            wr32(&mut hdr, 16 + 12, seq, l);
            for (i, (n, data)) in list.iter().enumerate() {
                let e = 16 * (i + 2);
                wr64(&mut hdr, e, *n, l);
                wr32(&mut hdr, e + 8, data.len() as u32, l);
                wr32(&mut hdr, e + 12, checksum(data), l);
            }
            let c = checksum(&hdr[..BLHDR_CKSUM_SIZE]);
            wr32(&mut hdr, 8, c, l);
            let hdr_at = pos;
            if li == 0 {
                // All of the first header but its first unit, for later.
                first_unit = Some((hdr_at, hdr[..js as usize].to_vec()));
                write_circular(
                    jsrc,
                    self,
                    self.header.wrap(hdr_at + js),
                    &hdr[js as usize..],
                )?;
            } else {
                write_circular(jsrc, self, hdr_at, &hdr)?;
            }
            pos = self.header.wrap(hdr_at + bs as u64);
            for (_, data) in list {
                pos = write_circular(jsrc, self, pos, data)?;
            }
        }
        let end = pos;
        // No stale transaction may follow this one.
        write_circular(jsrc, self, end, &vec![0u8; js as usize])?;
        jsrc.flush()?;
        let (at, unit) = first_unit.expect("first header");
        write_circular(jsrc, self, at, &unit)?;
        jsrc.flush()?;
        // The commit point.
        self.header.end = end;
        self.header.sequence = seq;
        self.write_header(jsrc)?;
        jsrc.flush()?;
        for (&n, data) in units {
            src.write_at(base + n * js, data)?;
        }
        src.flush()?;
        self.header.start = end;
        self.write_header(jsrc)?;
        jsrc.flush()?;
        Ok(())
    }
}
