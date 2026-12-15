//! The devices of a volume and the map from logical addresses to them, for
//! every block group profile.

use crate::fs_btrfs::{SB_GENERATION, SB_MAGIC, SB_SYS_CHUNK_ARRAY};
use super::*;

pub(super) const BG_RAID0: u64 = 1 << 3;
pub(super) const BG_RAID1: u64 = 1 << 4;
pub(super) const BG_DUP: u64 = 1 << 5;
pub(super) const BG_RAID10: u64 = 1 << 6;
pub(super) const BG_RAID5: u64 = 1 << 7;
pub(super) const BG_RAID6: u64 = 1 << 8;
pub(super) const BG_RAID1C3: u64 = 1 << 9;
pub(super) const BG_RAID1C4: u64 = 1 << 10;
pub(super) const BG_PROFILES: u64 =
    BG_RAID0 | BG_RAID1 | BG_DUP | BG_RAID10 | BG_RAID5 | BG_RAID6 | BG_RAID1C3 | BG_RAID1C4;

pub(super) struct Device {
    pub id: u64,
    pub src: Box<dyn DiskSource>,
    pub base: u64,
    /// Bytes of the device the volume uses.
    pub total: u64,
}

#[derive(Debug, Clone)]
pub(super) struct Chunk {
    pub logical: u64,
    pub len: u64,
    pub stripe_len: u64,
    pub sub_stripes: u64,
    pub type_bits: u64,
    /// (device id, offset on the device) of every stripe.
    pub stripes: Vec<(u64, u64)>,
}

/// Where a stretch of a chunk lives.
pub(super) struct Run {
    /// (device id, offset on the device) of each copy.
    pub copies: Vec<(u64, u64)>,
    /// Bytes that continue there.
    pub len: u64,
}

impl Chunk {
    /// Stripes that hold different data (the others repeat or check them).
    pub fn data_stripes(&self) -> u64 {
        let n = self.stripes.len() as u64;
        if self.type_bits & BG_RAID0 != 0 {
            n
        } else if self.type_bits & BG_RAID10 != 0 {
            n / self.sub_stripes.max(1)
        } else if self.type_bits & BG_RAID5 != 0 {
            n.saturating_sub(1)
        } else if self.type_bits & BG_RAID6 != 0 {
            n.saturating_sub(2)
        } else {
            1
        }
    }

    pub fn map(&self, logical: u64) -> Result<Run> {
        let off = logical - self.logical;
        let n = self.stripes.len() as u64;
        let data = self.data_stripes();
        let striped = self.type_bits & (BG_RAID0 | BG_RAID10 | BG_RAID5 | BG_RAID6) != 0;
        if n == 0 || data == 0 || (striped && self.stripe_len == 0) {
            return Err(FsError::Corrupt("implausible chunk".into()));
        }
        let at = |i: u64, within: u64| {
            let (dev, phys) = self.stripes[i as usize];
            (dev, phys + within)
        };
        if !striped {
            return Ok(Run {
                copies: (0..n).map(|i| at(i, off)).collect(),
                len: self.len - off,
            });
        }
        let number = off / self.stripe_len;
        let inside = off % self.stripe_len;
        let within = (number / data) * self.stripe_len + inside;
        let copies = if self.type_bits & BG_RAID0 != 0 {
            vec![at(number % data, within)]
        } else if self.type_bits & BG_RAID10 != 0 {
            let first = (number % data) * self.sub_stripes;
            (first..first + self.sub_stripes)
                .map(|i| at(i, within))
                .collect()
        } else {
            // parity rotates by one device on every row
            vec![at((number / data + number % data) % n, within)]
        };
        Ok(Run {
            copies,
            len: (self.stripe_len - inside).min(self.len - off),
        })
    }

    /// Logical ranges of this chunk that touch [start, start+STRIPE) on a
    /// device, where a copy of the superblock sits.
    pub fn logical_over(&self, start: u64, length: u64) -> Vec<(u64, u64)> {
        let data = self.data_stripes().max(1);
        let per_device = self.len / data;
        let unit = self.stripe_len.max(1);
        let striped = self.type_bits & (BG_RAID0 | BG_RAID10) != 0;
        let mut out = Vec::new();
        if self.type_bits & (BG_RAID5 | BG_RAID6) != 0 {
            // A copy of the superblock on a data or a parity strip: the whole
            // row is kept out of use, as its parity could not hold both.
            let row_len = data * unit;
            for &(_, phys) in &self.stripes {
                if start < phys || start >= phys + per_device {
                    continue;
                }
                let row = (start - phys) / unit;
                let first = self.logical + row * row_len;
                if first < self.logical + self.len && !out.contains(&(first, row_len)) {
                    out.push((first, row_len));
                }
            }
            return out;
        }
        for (i, &(_, phys)) in self.stripes.iter().enumerate() {
            if start < phys || start >= phys + per_device {
                continue;
            }
            let off = (start - phys) / length * length;
            let logical = if striped {
                let group = i as u64
                    / if self.type_bits & BG_RAID10 != 0 {
                        self.sub_stripes.max(1)
                    } else {
                        1
                    };
                self.logical + (off / unit * data + group) * unit
            } else {
                self.logical + off
            };
            out.push((logical, length));
        }
        out
    }
}

/// (chunk, bytes consumed) of a chunk item starting at `o`.
pub(super) fn parse_chunk(buf: &[u8], o: usize, logical: u64) -> Result<(Chunk, usize)> {
    if o + 48 > buf.len() {
        return Err(FsError::Corrupt("truncated chunk".into()));
    }
    let num_stripes = le16(buf, o + 44) as usize;
    if num_stripes == 0 || o + 48 + num_stripes * 32 > buf.len() {
        return Err(FsError::Corrupt("truncated stripes".into()));
    }
    let stripes = (0..num_stripes)
        .map(|i| {
            let at = o + 48 + i * 32;
            (le64(buf, at), le64(buf, at + 8))
        })
        .collect();
    Ok((
        Chunk {
            logical,
            len: le64(buf, o),
            stripe_len: le64(buf, o + 16),
            sub_stripes: u64::from(le16(buf, o + 46)),
            type_bits: le64(buf, o + 24),
            stripes,
        },
        48 + num_stripes * 32,
    ))
}

/// What a superblock says about which volume and device it is on.
#[derive(Debug, Clone, Copy)]
pub struct Member {
    pub fsid: [u8; 16],
    pub device: u64,
    pub devices: u64,
    pub generation: u64,
}

/// Reads the identity of the btrfs volume starting at `base`, if one does.
pub fn identify(src: &dyn DiskSource, base: u64) -> Option<Member> {
    let mut sb = vec![0u8; 4096];
    let n = src.read_at(base + SUPER_OFFSET, &mut sb).ok()?;
    if n < 4096 || &sb[SB_MAGIC..SB_MAGIC + 8] != BTRFS_MAGIC {
        return None;
    }
    let mut fsid = [0u8; 16];
    fsid.copy_from_slice(&sb[0x20..0x30]);
    Some(Member {
        fsid,
        device: le64(&sb, 0xC9),
        devices: le64(&sb, 0x88),
        generation: le64(&sb, SB_GENERATION),
    })
}

impl BtrfsFs {
    pub(super) fn load_chunks(&mut self) -> Result<()> {
        // 1) sys_chunk_array from the superblock: bootstrap map
        let mut sb = vec![0u8; 4096];
        let first = &self.devices[0];
        first.src.read_at(first.base + SUPER_OFFSET, &mut sb)?;
        let array_size = le32(&sb, 0xA0) as usize;
        if array_size > 2048 {
            return Err(FsError::Corrupt("implausible sys_chunk_array_size".into()));
        }
        let arr = &sb[SB_SYS_CHUNK_ARRAY..SB_SYS_CHUNK_ARRAY + array_size];
        let mut p = 0usize;
        while p + 17 + 48 <= arr.len() {
            let key = DiskKey::parse(arr, p);
            p += 17;
            if key.typ != KEY_CHUNK_ITEM {
                return Err(FsError::Corrupt(
                    "unexpected item in sys_chunk_array".into(),
                ));
            }
            let (chunk, used) = parse_chunk(arr, p, key.offset)?;
            p += used;
            self.chunks.push(chunk);
        }
        // 2) full chunk tree @chunk_root (covers the remaining chunks)
        let (cr, clevel) = (self.chunk_root, self.chunk_root_level);
        let mut items = Vec::new();
        self.walk_tree(cr, clevel, 0, u64::MAX, &mut items)?;
        for (k, data) in items {
            if k.typ == KEY_CHUNK_ITEM && !self.chunks.iter().any(|c| c.logical == k.offset) {
                self.chunks.push(parse_chunk(&data, 0, k.offset)?.0);
            }
        }
        self.chunks.sort_by_key(|c| c.logical);
        Ok(())
    }

    pub(super) fn chunk_containing(&self, logical: u64) -> Result<&Chunk> {
        let i = self.chunks.partition_point(|c| c.logical <= logical);
        i.checked_sub(1)
            .map(|i| &self.chunks[i])
            .filter(|c| logical < c.logical + c.len)
            .ok_or_else(|| {
                FsError::Corrupt(format!("logical address {} outside known chunks", logical))
            })
    }

    pub(super) fn device(&self, id: u64) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == id)
    }

    /// Reads one copy of a stretch; `false` when that copy is not there.
    fn read_from(&self, (dev, phys): (u64, u64), buf: &mut [u8]) -> Result<bool> {
        let Some(device) = self.device(dev) else {
            return Ok(false);
        };
        let n = device
            .src
            .read_at(device.base + phys, buf)
            .map_err(FsError::Io)?;
        Ok(n == buf.len())
    }

    /// Reads a logical range, taking another copy when one cannot be read.
    pub(super) fn read_logical(&self, logical: u64, buf: &mut [u8]) -> Result<()> {
        let mut off = 0usize;
        while off < buf.len() {
            let at = logical + off as u64;
            let run = self.chunk_containing(at)?.map(at)?;
            let piece = (buf.len() - off).min(run.len as usize);
            let mut failure = None;
            let mut done = false;
            for &copy in &run.copies {
                match self.read_from(copy, &mut buf[off..off + piece]) {
                    Ok(true) => {
                        done = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(e) => failure = Some(e),
                }
            }
            if !done {
                let chunk = self.chunk_containing(at)?;
                if failure.is_none() && chunk.type_bits & (BG_RAID5 | BG_RAID6) != 0 {
                    // a strip that is not there is rebuilt from the rest of its row
                    self.read_rebuilt(chunk, at, &mut buf[off..off + piece])?;
                    off += piece;
                    continue;
                }
                return Err(failure.unwrap_or_else(|| {
                    FsError::Corrupt("a device of the volume is missing or too short".into())
                }));
            }
            off += piece;
        }
        Ok(())
    }

    /// Reads a stretch of a RAID 5/6 chunk whose strip is on a device that is
    /// not there: the row is read, and what is missing (up to one strip for
    /// RAID 5, two for RAID 6) is worked out from P and Q.
    fn read_rebuilt(&self, chunk: &Chunk, at: u64, out: &mut [u8]) -> Result<()> {
        let (n, data, unit) = (chunk.stripes.len() as u64, chunk.data_stripes(), chunk.stripe_len);
        let six = chunk.type_bits & BG_RAID6 != 0;
        let off = at - chunk.logical;
        let row_len = data * unit;
        let (row, j, within) = (off / row_len, ((off % row_len) / unit) as usize, (off % unit) as usize);
        let total = data as usize + if six { 2 } else { 1 };
        let mut strips: Vec<Option<Vec<u8>>> = Vec::with_capacity(total);
        for k in 0..total as u64 {
            let (dev, phys) = chunk.stripes[((k + row) % n) as usize];
            let mut b = vec![0u8; unit as usize];
            strips.push(match self.read_from((dev, phys + row * unit), &mut b)? {
                true => Some(b),
                false => None,
            });
        }
        if !rebuild_row(&mut strips, data as usize, six) {
            return Err(FsError::Corrupt(
                "devices of the volume are missing: the row cannot be rebuilt".into(),
            ));
        }
        let strip = strips[j].as_ref().expect("rebuilt");
        out.copy_from_slice(&strip[within..within + out.len()]);
        Ok(())
    }

    /// Reads copy number `which` of a range that stays within one stripe;
    /// `false` when there is no such copy.
    pub(super) fn read_copy(&self, logical: u64, buf: &mut [u8], which: usize) -> Result<bool> {
        let run = self.chunk_containing(logical)?.map(logical)?;
        match run.copies.get(which) {
            Some(&copy) if buf.len() as u64 <= run.len => self.read_from(copy, buf),
            _ => Ok(false),
        }
    }

    /// Number of copies of what is at `logical`.
    pub(super) fn copies(&self, logical: u64) -> Result<usize> {
        Ok(self.chunk_containing(logical)?.map(logical)?.copies.len())
    }

    /// Writes every copy of a logical range.
    pub(super) fn write_logical(&self, logical: u64, buf: &[u8]) -> Result<()> {
        let mut off = 0usize;
        while off < buf.len() {
            let at = logical + off as u64;
            let chunk = self.chunk_containing(at)?;
            if chunk.type_bits & (BG_RAID5 | BG_RAID6) != 0 {
                off += self.write_parity_row(chunk, at, &buf[off..])?;
                continue;
            }
            let run = chunk.map(at)?;
            let piece = (buf.len() - off).min(run.len as usize);
            for (dev, phys) in run.copies {
                let device = self.device(dev).ok_or_else(|| {
                    FsError::Corrupt("a device of the volume is missing or too short".into())
                })?;
                device
                    .src
                    .write_at(device.base + phys, &buf[off..off + piece])
                    .map_err(FsError::Io)?;
            }
            off += piece;
        }
        Ok(())
    }

    /// Writes the part of `buf` that falls in one row of a RAID 5/6 chunk
    /// and brings the parity of the row up to date; returns the bytes taken.
    ///
    /// The row is read whole (the strips the write does not touch keep what
    /// they hold) and the parity is computed over all its data strips, the
    /// way Linux does: P is the XOR, Q the sum of g^i * strip i in GF(2^8)
    /// (g = 2, polynomial 0x11d).
    fn write_parity_row(&self, chunk: &Chunk, at: u64, buf: &[u8]) -> Result<usize> {
        let (n, data) = (chunk.stripes.len() as u64, chunk.data_stripes());
        let unit = chunk.stripe_len;
        let row_len = data * unit;
        let off = at - chunk.logical;
        let (row, inside) = (off / row_len, off % row_len);
        let piece = (buf.len() as u64).min(row_len - inside).min(chunk.len - off) as usize;
        let place = |j: u64| -> Result<(&Device, u64)> {
            let (dev, phys) = chunk.stripes[((j + row) % n) as usize];
            let device = self.device(dev).ok_or_else(|| {
                FsError::Corrupt("a device of the volume is missing or too short".into())
            })?;
            Ok((device, phys + row * unit))
        };
        let mut strips: Vec<Vec<u8>> = Vec::with_capacity(data as usize);
        for j in 0..data {
            let (device, phys) = place(j)?;
            let mut strip = vec![0u8; unit as usize];
            device
                .src
                .read_at(device.base + phys, &mut strip)
                .map_err(FsError::Io)?;
            strips.push(strip);
        }
        let mut touched = vec![false; data as usize];
        let mut done = 0usize;
        while done < piece {
            let pos = inside + done as u64;
            let (j, within) = ((pos / unit) as usize, (pos % unit) as usize);
            let k = (piece - done).min(unit as usize - within);
            strips[j][within..within + k].copy_from_slice(&buf[done..done + k]);
            touched[j] = true;
            done += k;
        }
        let (p, q) = parity_of(&strips, chunk.type_bits & BG_RAID6 != 0);
        for (j, strip) in strips.iter().enumerate() {
            if touched[j] {
                let (device, phys) = place(j as u64)?;
                device.src.write_at(device.base + phys, strip).map_err(FsError::Io)?;
            }
        }
        let (device, phys) = place(data)?;
        device.src.write_at(device.base + phys, &p).map_err(FsError::Io)?;
        if let Some(q) = q {
            let (device, phys) = place(data + 1)?;
            device.src.write_at(device.base + phys, &q).map_err(FsError::Io)?;
        }
        Ok(piece)
    }

    /// Rows of RAID 5/6 chunks whose parity differs from what the data
    /// strips give (empty when all is well).
    pub(super) fn parity_problems(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for chunk in &self.chunks {
            if chunk.type_bits & (BG_RAID5 | BG_RAID6) == 0 {
                continue;
            }
            let (n, data, unit) = (chunk.stripes.len() as u64, chunk.data_stripes(), chunk.stripe_len);
            let six = chunk.type_bits & BG_RAID6 != 0;
            for row in 0..chunk.len / (data * unit) {
                let read = |j: u64| -> Result<Vec<u8>> {
                    let (dev, phys) = chunk.stripes[((j + row) % n) as usize];
                    let device = self.device(dev).ok_or_else(|| {
                        FsError::Corrupt("a device of the volume is missing".into())
                    })?;
                    let mut b = vec![0u8; unit as usize];
                    device
                        .src
                        .read_at(device.base + phys + row * unit, &mut b)
                        .map_err(FsError::Io)?;
                    Ok(b)
                };
                let strips = (0..data).map(&read).collect::<Result<Vec<_>>>()?;
                let (p, q) = parity_of(&strips, six);
                // Superblock copies are written straight to the devices and
                // never enter the parity; those bytes are not compared.
                let mut skip = vec![false; unit as usize];
                for j in 0..n {
                    let start = chunk.stripes[((j + row) % n) as usize].1 + row * unit;
                    for mirror in [64u64 << 20, 256u64 << 30] {
                        let (a, b) = (start.max(mirror), (start + unit).min(mirror + 4096));
                        for at in a..b.max(a) {
                            skip[(at - start) as usize] = true;
                        }
                    }
                }
                let differs = |a: &[u8], b: &[u8]| {
                    a.iter().zip(b).zip(&skip).any(|((x, y), s)| !s && x != y)
                };
                if differs(&read(data)?, &p) {
                    out.push(format!("chunk {} row {row}: P differs", chunk.logical));
                }
                if let Some(q) = q
                    && differs(&read(data + 1)?, &q)
                {
                    out.push(format!("chunk {} row {row}: Q differs", chunk.logical));
                }
            }
        }
        Ok(out)
    }

    pub(super) fn flush(&self) -> Result<()> {
        for d in &self.devices {
            d.src.flush().map_err(FsError::Io)?;
        }
        Ok(())
    }
}

/// Exponent and logarithm tables of GF(2^8), polynomial 0x11d, generator 2.
fn gf() -> &'static ([u8; 512], [u8; 256]) {
    static T: std::sync::OnceLock<([u8; 512], [u8; 256])> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let (mut exp, mut log) = ([0u8; 512], [0u8; 256]);
        let mut x = 1u16;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        (exp, log)
    })
}

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let (exp, log) = gf();
    exp[log[a as usize] as usize + log[b as usize] as usize]
}

fn gf_pow2(i: usize) -> u8 {
    gf().0[i % 255]
}

fn gf_inv(a: u8) -> u8 {
    let (exp, log) = gf();
    exp[255 - log[a as usize] as usize]
}

/// Fills in the strips of a row that are `None` (data strips 0..data, then P,
/// then Q for RAID 6). `false` when too many are missing.
fn rebuild_row(strips: &mut [Option<Vec<u8>>], data: usize, six: bool) -> bool {
    let unit = strips.iter().flatten().map(Vec::len).next().unwrap_or(0);
    let lost: Vec<usize> = (0..data).filter(|&i| strips[i].is_none()).collect();
    let p_ok = strips[data].is_some();
    let q_ok = six && strips[data + 1].is_some();
    // P xor the known data, and Q xor g^i * the known data
    let known = |skip: &[usize]| -> (Vec<u8>, Vec<u8>) {
        let (mut p, mut q) = (vec![0u8; unit], vec![0u8; unit]);
        for i in (0..data).filter(|i| !skip.contains(i)) {
            let s = strips[i].as_ref().expect("known");
            let g = gf_pow2(i);
            for k in 0..unit {
                p[k] ^= s[k];
                q[k] ^= gf_mul(g, s[k]);
            }
        }
        (p, q)
    };
    match lost.len() {
        0 => true,
        1 => {
            let x = lost[0];
            let (p, q) = known(&[x]);
            if p_ok {
                let sp = strips[data].as_ref().expect("P");
                strips[x] = Some((0..unit).map(|k| sp[k] ^ p[k]).collect());
                true
            } else if q_ok {
                let sq = strips[data + 1].as_ref().expect("Q");
                let inv = gf_inv(gf_pow2(x));
                strips[x] = Some((0..unit).map(|k| gf_mul(inv, sq[k] ^ q[k])).collect());
                true
            } else {
                false
            }
        }
        2 if p_ok && q_ok => {
            let (x, y) = (lost[0], lost[1]);
            let (p, q) = known(&[x, y]);
            let (sp, sq) = (strips[data].as_ref().expect("P"), strips[data + 1].as_ref().expect("Q"));
            let (gx, gy) = (gf_pow2(x), gf_pow2(y));
            let inv = gf_inv(gx ^ gy);
            let (mut dx, mut dy) = (vec![0u8; unit], vec![0u8; unit]);
            for k in 0..unit {
                let pxy = sp[k] ^ p[k];
                let qxy = sq[k] ^ q[k];
                // D_x + D_y = Pxy; g^x D_x + g^y D_y = Qxy
                dy[k] = gf_mul(inv, qxy ^ gf_mul(gx, pxy));
                dx[k] = pxy ^ dy[k];
            }
            strips[x] = Some(dx);
            strips[y] = Some(dy);
            true
        }
        _ => false,
    }
}

/// P (XOR) and, for RAID 6, Q of the data strips of a row.
fn parity_of(strips: &[Vec<u8>], six: bool) -> (Vec<u8>, Option<Vec<u8>>) {
    let len = strips.first().map_or(0, Vec::len);
    let mut p = vec![0u8; len];
    for s in strips {
        for (a, b) in p.iter_mut().zip(s) {
            *a ^= b;
        }
    }
    if !six {
        return (p, None);
    }
    // Horner: Q = ((D[n-1] * g + D[n-2]) * g + ...) + D[0]
    let mut q = vec![0u8; len];
    for s in strips.iter().rev() {
        for (a, b) in q.iter_mut().zip(s) {
            let x = *a;
            *a = (x << 1) ^ if x & 0x80 != 0 { 0x1d } else { 0 } ^ b;
        }
    }
    (p, Some(q))
}

impl BtrfsFs {
    /// Rows of RAID 5/6 chunks whose parity differs from what the data
    /// strips give (empty when all is well, or when there are none).
    pub fn raid56_problems(&self) -> Result<Vec<String>> {
        self.parity_problems()
    }
}
