//! Block maps of inode forks: extent lists in the inode and BMBT trees.

use super::Vol;
use super::inode::*;
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const BMAP_MAGIC: u32 = 0x424D_4150; // BMAP
pub const BMAP_CRC_MAGIC: u32 = 0x424D_4133; // BMA3

/// Header size of a long-pointer btree block.
pub fn lblock_hdr(crc: bool) -> usize {
    if crc { 72 } else { 24 }
}

/// Records a BMBT block of `size` bytes holds (leaf: records; node: keys+ptrs).
pub fn bmbt_maxrecs(size: usize, crc: bool) -> usize {
    let room = size - lblock_hdr(crc);
    room / 16
}

/// Records the in-inode BMBT root holds in a fork of `size` bytes.
pub fn bmdr_maxrecs(size: usize) -> usize {
    (size - 4) / 16
}

/// Upper bound on the extents read from one fork (guards corrupt counts).
const MAX_MAP: usize = 1 << 24;

impl Vol {
    /// Every mapping of the data (`attr` false) or attribute fork.
    pub fn fork_map(&self, ino: &Inode, attr: bool) -> Result<Vec<Extent>> {
        let (fork, fmt, count) = if attr {
            (ino.afork(), ino.aformat(), ino.anextents())
        } else {
            (ino.dfork(), ino.format(), ino.nextents())
        };
        if attr && !ino.has_attr_fork() {
            return Ok(Vec::new());
        }
        let mut out = match fmt {
            FMT_EXTENTS => fork_extents(fork, count)?,
            FMT_BTREE => self.bmbt_walk(ino, fork, attr)?,
            FMT_LOCAL | FMT_DEV => Vec::new(),
            f => {
                return Err(FsError::Corrupt(format!(
                    "inode {}: fork format {f}",
                    ino.ino
                )));
            }
        };
        out.retain(|e| e.len > 0);
        out.sort_by_key(|e| e.off);
        for w in out.windows(2) {
            if w[0].off + w[0].len > w[1].off {
                return Err(FsError::Corrupt(format!(
                    "inode {}: overlapping extents",
                    ino.ino
                )));
            }
        }
        // The data of a realtime file is numbered in realtime blocks (with
        // groups: `group << rgblklog | block`), not in AG blocks; the realtime
        // reader checks those against the device.
        let rt_data = !attr && ino.flags() & DIFLAG_REALTIME != 0;
        for e in out.iter().filter(|_| !rt_data) {
            if !self.sb.fsb_valid(e.block) || !self.sb.fsb_valid(e.block + e.len - 1) {
                return Err(FsError::Corrupt(format!(
                    "inode {}: extent outside the volume",
                    ino.ino
                )));
            }
        }
        Ok(out)
    }

    /// Reads a BMBT block and checks its header.
    pub fn read_bmbt_block(&self, fsb: u64, level: u16, owner: u64) -> Result<Vec<u8>> {
        if !self.sb.fsb_valid(fsb) {
            return Err(FsError::Corrupt("BMBT pointer outside the volume".into()));
        }
        let b = self.read_vec(self.sb.fsb_to_byte(fsb), self.sb.bs())?;
        let crc = self.sb.crc();
        let magic = if crc { BMAP_CRC_MAGIC } else { BMAP_MAGIC };
        if be32(&b, 0) != magic || be16(&b, 4) != level {
            return Err(FsError::Corrupt(format!("bad BMBT block {fsb}")));
        }
        if crc && (!crc_ok(&b, 64) || be64(&b, 56) != owner) {
            return Err(FsError::Corrupt(format!(
                "BMBT block {fsb}: checksum or owner mismatch"
            )));
        }
        if usize::from(be16(&b, 6)) > bmbt_maxrecs(b.len(), crc) {
            return Err(FsError::Corrupt(format!(
                "BMBT block {fsb}: too many records"
            )));
        }
        Ok(b)
    }

    /// Walks a BMBT rooted in the inode fork, collecting the leaf records.
    fn bmbt_walk(&self, ino: &Inode, fork: &[u8], _attr: bool) -> Result<Vec<Extent>> {
        if fork.len() < 4 {
            return Err(FsError::Corrupt("BMBT root too small".into()));
        }
        let level = be16(fork, 0);
        let n = usize::from(be16(fork, 2));
        let maxr = bmdr_maxrecs(fork.len());
        if level == 0 || level > 9 || n == 0 || n > maxr {
            return Err(FsError::Corrupt(format!(
                "inode {}: bad BMBT root",
                ino.ino
            )));
        }
        let ptrs: Vec<u64> = (0..n).map(|i| be64(fork, 4 + maxr * 8 + i * 8)).collect();
        let mut out = Vec::new();
        let mut budget = MAX_MAP;
        for p in ptrs {
            self.bmbt_descend(ino.ino, p, level - 1, &mut out, &mut budget)?;
        }
        Ok(out)
    }

    fn bmbt_descend(
        &self,
        owner: u64,
        fsb: u64,
        level: u16,
        out: &mut Vec<Extent>,
        budget: &mut usize,
    ) -> Result<()> {
        if *budget == 0 {
            return Err(FsError::Corrupt("BMBT too large".into()));
        }
        *budget -= 1;
        let crc = self.sb.crc();
        let b = self.read_bmbt_block(fsb, level, owner)?;
        let n = usize::from(be16(&b, 6));
        let h = lblock_hdr(crc);
        if level == 0 {
            if out.len() + n > MAX_MAP {
                return Err(FsError::Corrupt("too many extents".into()));
            }
            for i in 0..n {
                out.push(decode_extent(&b[h + i * 16..h + i * 16 + 16]));
            }
        } else {
            let maxr = bmbt_maxrecs(b.len(), crc);
            for i in 0..n {
                let p = be64(&b, h + maxr * 8 + i * 8);
                self.bmbt_descend(owner, p, level - 1, out, budget)?;
            }
        }
        Ok(())
    }

    /// The BMBT blocks of a fork (to free them or to count them).
    pub fn bmbt_blocks(&self, ino: &Inode, attr: bool) -> Result<Vec<u64>> {
        let (fork, fmt) = if attr {
            (ino.afork(), ino.aformat())
        } else {
            (ino.dfork(), ino.format())
        };
        if fmt != FMT_BTREE || (attr && !ino.has_attr_fork()) {
            return Ok(Vec::new());
        }
        let level = be16(fork, 0);
        let n = usize::from(be16(fork, 2));
        let maxr = bmdr_maxrecs(fork.len());
        if level == 0 || level > 9 || n == 0 || n > maxr {
            return Err(FsError::Corrupt("bad BMBT root".into()));
        }
        let mut todo: Vec<(u64, u16)> = (0..n)
            .map(|i| (be64(fork, 4 + maxr * 8 + i * 8), level - 1))
            .collect();
        let mut out = Vec::new();
        while let Some((fsb, lvl)) = todo.pop() {
            if out.len() > MAX_MAP {
                return Err(FsError::Corrupt("BMBT too large".into()));
            }
            out.push(fsb);
            if lvl > 0 {
                let b = self.read_bmbt_block(fsb, lvl, ino.ino)?;
                let h = lblock_hdr(self.sb.crc());
                let maxr = bmbt_maxrecs(b.len(), self.sb.crc());
                for i in 0..usize::from(be16(&b, 6)) {
                    todo.push((be64(&b, h + maxr * 8 + i * 8), lvl - 1));
                }
            }
        }
        Ok(out)
    }

    /// Reads `buf.len()` bytes at byte `pos` of a mapped fork; holes and
    /// unwritten extents read as zeros. `limit` is the fork's byte size.
    pub fn read_mapped(&self, map: &[Extent], pos: u64, buf: &mut [u8]) -> Result<()> {
        self.read_mapped_on(map, pos, buf, false)
    }

    /// Like `read_mapped`; `rt` reads the extents from the realtime device,
    /// where a block number counts blocks from its start.
    pub fn read_mapped_on(
        &self,
        map: &[Extent],
        pos: u64,
        buf: &mut [u8],
        rt: bool,
    ) -> Result<()> {
        let bs = self.sb.bs() as u64;
        buf.fill(0);
        let end = pos + buf.len() as u64;
        let first = pos / bs;
        let i0 = map.partition_point(|e| e.off + e.len <= first);
        for e in &map[i0..] {
            let e_start = e.off * bs;
            if e_start >= end {
                break;
            }
            if e.unwritten {
                continue;
            }
            let e_end = (e.off + e.len) * bs;
            let s = pos.max(e_start);
            let t = end.min(e_end);
            if s >= t {
                continue;
            }
            let at = (s - pos) as usize;
            if rt {
                let phys = e.block * bs + (s - e_start);
                self.read_rt(phys, &mut buf[at..at + (t - s) as usize])?;
                continue;
            }
            let phys = self.sb.fsb_to_byte(e.block) + (s - e_start);
            self.read_exact(phys, &mut buf[at..at + (t - s) as usize])?;
        }
        Ok(())
    }

    /// Reads logical block range [`blk`, `blk + count`) of a fork into one
    /// buffer (directory and attribute blocks). Fails on holes.
    pub fn read_fork_blocks(&self, map: &[Extent], blk: u64, count: u64) -> Result<Vec<u8>> {
        let bs = self.sb.bs();
        let mut out = vec![0u8; bs * count as usize];
        let mut b = blk;
        while b < blk + count {
            let i = map.partition_point(|e| e.off + e.len <= b);
            let e = map.get(i).filter(|e| e.off <= b).ok_or_else(|| {
                FsError::Corrupt(format!(
                    "hole at block {b} of a directory or attribute fork"
                ))
            })?;
            let n = (e.off + e.len - b).min(blk + count - b);
            let at = ((b - blk) as usize) * bs;
            self.read_exact(
                self.sb.fsb_to_byte(e.block + (b - e.off)),
                &mut out[at..at + n as usize * bs],
            )?;
            b += n;
        }
        Ok(out)
    }

    /// Physical runs (fsb, count) of logical blocks [`blk`, `blk + count`).
    pub fn fork_runs(map: &[Extent], blk: u64, count: u64) -> Result<Vec<(u64, u64)>> {
        let mut out = Vec::new();
        let mut b = blk;
        while b < blk + count {
            let i = map.partition_point(|e| e.off + e.len <= b);
            let e = map
                .get(i)
                .filter(|e| e.off <= b)
                .ok_or_else(|| FsError::Corrupt(format!("hole at block {b} of a fork")))?;
            let n = (e.off + e.len - b).min(blk + count - b);
            out.push((e.block + (b - e.off), n));
            b += n;
        }
        Ok(out)
    }
}
