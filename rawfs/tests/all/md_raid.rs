//! Linux software RAID (md): the superblocks (0.90, 1.0, 1.1, 1.2), every
//! level and layout of the kernel read and written as one device, arrays with
//! members missing, and the arrays the program refuses (reshape, journal,
//! partial parity log, cluster bitmap, dirty bitmap, resync pending).
//!
//! The members are built in memory by a writer of this file (stripe by
//! stripe, written without the placement code of the program) and, where
//! `mdadm` and `mke2fs` exist, by the tools themselves
//! (`tools/make_md_linux.sh`, `tools/judge_md.sh`).

use std::sync::{Arc, Mutex};

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::vdev_md::{self, Level, MdArray, MemberInput, SbFormat};

// ------------------------------------------------------------------ members

#[derive(Clone)]
struct Mem(Arc<Mutex<Vec<u8>>>);

impl Mem {
    fn new(bytes: Vec<u8>) -> Mem {
        Mem(Arc::new(Mutex::new(bytes)))
    }
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
}

impl DiskSource for Mem {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let v = self.0.lock().unwrap();
        if offset >= v.len() as u64 {
            return Ok(0);
        }
        let n = buf.len().min(v.len() - offset as usize);
        buf[..n].copy_from_slice(&v[offset as usize..offset as usize + n]);
        Ok(n)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<usize> {
        let mut v = self.0.lock().unwrap();
        let end = offset as usize + buf.len();
        if end > v.len() {
            return Err(std::io::Error::other("past the end"));
        }
        v[offset as usize..end].copy_from_slice(buf);
        Ok(buf.len())
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
    }
}

// -------------------------------------------------------------- the builder

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fmt {
    V090,
    V10,
    V11,
    V12,
}

#[derive(Clone, Debug)]
struct Cfg {
    /// The level number of the superblock (-1 linear, 0, 1, 4, 5, 6, 10).
    level: i32,
    layout: u32,
    /// Chunk size in sectors.
    chunk: u64,
    disks: usize,
    fmt: Fmt,
    /// Sectors of each device the array uses (levels with a size).
    dev_sectors: u64,
    /// Sectors of each device (linear and RAID0).
    sizes: Option<Vec<u64>>,
    /// The RAID0 layout flag (needed with devices of different sizes).
    raid0_flag: bool,
}

fn cfg(level: i32, layout: u32, chunk: u64, disks: usize, fmt: Fmt, dev_sectors: u64) -> Cfg {
    Cfg { level, layout, chunk, disks, fmt, dev_sectors, sizes: None, raid0_flag: false }
}

const UUID: [u8; 16] = [0x6f, 0x3a, 0x11, 0x9c, 0x20, 0x44, 0x6d, 0x8e, 0x5a, 0x0b, 0x77, 0xc1, 0xe4, 0x02, 0x93, 0xfd];

fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn pseudo(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len).map(|_| (rng(&mut seed) >> 24) as u8).collect()
}

/// Bitwise GF(2^8) product (polynomial 0x11d), apart from the tables of the
/// program.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

fn gpow(e: usize) -> u8 {
    (0..e).fold(1u8, |x, _| gmul(x, 2))
}

/// Where a member's superblock is (bytes), its data offset and data size
/// (sectors) and its total size (bytes).
struct Geo {
    total: u64,
    data_off: u64,
    data_size: u64,
    sb_pos: u64,
}

fn geo(c: &Cfg, i: usize) -> Geo {
    let want = c.sizes.as_ref().map(|s| s[i]).unwrap_or(c.dev_sectors);
    match c.fmt {
        Fmt::V090 => {
            let total = (want + 512) * 512;
            let sectors = total / 512;
            let pos = ((sectors & !127) - 128) * 512;
            Geo { total, data_off: 0, data_size: pos / 512, sb_pos: pos }
        }
        Fmt::V10 => {
            let total = (want + 128) * 512;
            let pos = (((total / 512) - 16) & !7) * 512;
            Geo { total, data_off: 0, data_size: want, sb_pos: pos }
        }
        Fmt::V11 => Geo { total: (2048 + want + 256) * 512, data_off: 2048, data_size: want, sb_pos: 0 },
        Fmt::V12 => Geo { total: (2048 + want + 256) * 512, data_off: 2048, data_size: want, sb_pos: 4096 },
    }
}

/// What the array of `c` offers, in sectors, by the rules of the kernel.
fn array_sectors(c: &Cfg) -> u64 {
    let n = c.disks as u64;
    let sizes: Vec<u64> = (0..c.disks).map(|i| c.sizes.as_ref().map(|s| s[i]).unwrap_or(c.dev_sectors)).collect();
    match c.level {
        -1 | 0 => (0..c.disks)
            .map(|i| {
                let g = geo(c, i);
                let s = if c.sizes.is_some() || c.fmt == Fmt::V090 { g.data_size } else { sizes[i] };
                s / c.chunk * c.chunk
            })
            .sum(),
        1 => c.dev_sectors,
        4 | 5 => c.dev_sectors / c.chunk * c.chunk * (n - 1),
        6 => c.dev_sectors / c.chunk * c.chunk * (n - 2),
        10 => {
            let (nc, fc) = ((c.layout & 255) as u64, ((c.layout >> 8) & 255) as u64);
            let dev_chunks = c.dev_sectors / c.chunk;
            (dev_chunks / fc * n / nc) * c.chunk
        }
        _ => unreachable!(),
    }
}

/// One stripe of a RAID4/5/6: the devices of P and Q, those of the data
/// chunks in the order of the array, and whether the DDF numbering is used.
fn stripe_plan(level: i32, layout: u32, n: usize, s: usize) -> (usize, Option<usize>, Vec<usize>, bool) {
    let wrap = |start: usize, count: usize, m: usize| (0..count).map(|k| (start + k) % m).collect::<Vec<_>>();
    let asc_skip = |skip: &[usize]| (0..n).filter(|d| !skip.contains(d)).collect::<Vec<_>>();
    let next = |pd: usize| if pd == n - 1 { 0 } else { pd + 1 };
    match level {
        4 => (n - 1, None, (0..n - 1).collect(), false),
        5 => match layout {
            0 => {
                let pd = n - 1 - s % n;
                (pd, None, asc_skip(&[pd]), false)
            }
            1 => {
                let pd = s % n;
                (pd, None, asc_skip(&[pd]), false)
            }
            2 => {
                let pd = n - 1 - s % n;
                (pd, None, wrap(pd + 1, n - 1, n), false)
            }
            3 => {
                let pd = s % n;
                (pd, None, wrap(pd + 1, n - 1, n), false)
            }
            4 => (0, None, (1..n).collect(), false),
            5 => (n - 1, None, (0..n - 1).collect(), false),
            _ => unreachable!(),
        },
        6 => {
            let m = n - 1;
            match layout {
                0 => {
                    let pd = n - 1 - s % n;
                    let qd = next(pd);
                    (pd, Some(qd), asc_skip(&[pd, qd]), false)
                }
                1 => {
                    let pd = s % n;
                    let qd = next(pd);
                    (pd, Some(qd), asc_skip(&[pd, qd]), false)
                }
                2 => {
                    let pd = n - 1 - s % n;
                    (pd, Some((pd + 1) % n), wrap(pd + 2, n - 2, n), false)
                }
                3 => {
                    let pd = s % n;
                    (pd, Some((pd + 1) % n), wrap(pd + 2, n - 2, n), false)
                }
                4 => (0, Some(1), (2..n).collect(), false),
                5 => (n - 2, Some(n - 1), (0..n - 2).collect(), false),
                8 => {
                    let pd = s % n;
                    let qd = next(pd);
                    (pd, Some(qd), asc_skip(&[pd, qd]), true)
                }
                9 => {
                    let pd = n - 1 - (s + 1) % n;
                    let qd = next(pd);
                    (pd, Some(qd), asc_skip(&[pd, qd]), true)
                }
                10 => {
                    let pd = n - 1 - s % n;
                    (pd, Some((pd + n - 1) % n), wrap(pd + 1, n - 2, n), true)
                }
                16 => {
                    let pd = n - 2 - s % m;
                    (pd, Some(n - 1), (0..m).filter(|&d| d != pd).collect(), false)
                }
                17 => {
                    let pd = s % m;
                    (pd, Some(n - 1), (0..m).filter(|&d| d != pd).collect(), false)
                }
                18 => {
                    let pd = n - 2 - s % m;
                    (pd, Some(n - 1), wrap(pd + 1, m - 1, m), false)
                }
                19 => {
                    let pd = s % m;
                    (pd, Some(n - 1), wrap(pd + 1, m - 1, m), false)
                }
                20 => (0, Some(n - 1), (1..m).collect(), false),
                _ => unreachable!(),
            }
        }
        _ => unreachable!(),
    }
}

/// The Q multipliers: (device, exponent) of the data chunks.
fn q_exps(n: usize, qd: usize, data: &[usize], ddf: bool) -> Vec<(usize, usize)> {
    if ddf {
        return data.iter().map(|&d| (d, d)).collect();
    }
    let mut out = Vec::new();
    let mut k = 0;
    for step in 0..n {
        let d = (qd + 1 + step) % n;
        if data.contains(&d) {
            out.push((d, k));
            k += 1;
        }
    }
    out
}

/// The strip zones of a RAID0 of devices with `sizes` sectors: for every
/// zone the rows it starts at and ends at, and its devices.
fn zones0(sizes: &[u64], chunk: u64) -> Vec<(u64, u64, Vec<usize>)> {
    let chunks: Vec<u64> = sizes.iter().map(|s| s / chunk).collect();
    let mut cuts: Vec<u64> = chunks.clone();
    cuts.sort_unstable();
    cuts.dedup();
    let mut zones = Vec::new();
    let mut from = 0;
    for cut in cuts {
        let devs: Vec<usize> = (0..chunks.len()).filter(|&i| chunks[i] > from).collect();
        if !devs.is_empty() && cut > from {
            zones.push((from, cut, devs));
        }
        from = cut;
    }
    zones
}

struct Built {
    members: Vec<Vec<u8>>,
    logical: Vec<u8>,
}

/// Puts `logical` on the members of `c` (data, copies and parity).
fn lay(c: &Cfg, logical: &[u8], members: &mut [Vec<u8>]) {
    let chunk_b = (c.chunk * 512) as usize;
    let n = c.disks;
    let off = |i: usize, row: usize| geo(c, i).data_off as usize * 512 + row * chunk_b;
    let put = |members: &mut [Vec<u8>], i: usize, row: usize, data: &[u8]| {
        let o = off(i, row);
        members[i][o..o + data.len()].copy_from_slice(data);
    };
    let chunks_of = |len: usize| len.div_ceil(chunk_b);
    match c.level {
        -1 => {
            let mut at = 0usize;
            for i in 0..n {
                let g = geo(c, i);
                let sectors = if c.sizes.is_some() || c.fmt == Fmt::V090 { g.data_size } else { c.dev_sectors };
                let size = (sectors / c.chunk * c.chunk) as usize * 512;
                let take = size.min(logical.len() - at);
                let o = g.data_off as usize * 512;
                members[i][o..o + take].copy_from_slice(&logical[at..at + take]);
                at += take;
            }
        }
        0 => {
            let sizes: Vec<u64> = (0..n)
                .map(|i| if c.sizes.is_some() || c.fmt == Fmt::V090 { geo(c, i).data_size } else { c.dev_sectors })
                .collect();
            let zones = zones0(&sizes, c.chunk);
            let multi = zones.len() > 1 && zones[1].2.len() > 1;
            let alt = multi && c.layout == 2;
            let mut chunk_no = 0usize;
            for (from, to, devs) in &zones {
                let nb = devs.len();
                for zc in 0..((to - from) as usize * nb) {
                    if chunk_no * chunk_b >= logical.len() {
                        return;
                    }
                    let dev = devs[if alt { zc % nb } else { chunk_no % nb }];
                    let row = *from as usize + zc / nb;
                    let data = &logical[chunk_no * chunk_b..((chunk_no + 1) * chunk_b).min(logical.len())];
                    put(members, dev, row, data);
                    chunk_no += 1;
                }
            }
        }
        1 => {
            for i in 0..n {
                put(members, i, 0, logical);
            }
        }
        4..=6 => {
            let parity = if c.level == 6 { 2 } else { 1 };
            let nd = n - parity;
            let stripes = chunks_of(logical.len()).div_ceil(nd);
            for s in 0..stripes {
                let (pd, qd, data, ddf) = stripe_plan(c.level, c.layout, n, s);
                let mut cols: Vec<Vec<u8>> = Vec::new();
                for (j, &dev) in data.iter().enumerate() {
                    let ci = s * nd + j;
                    let mut col = vec![0u8; chunk_b];
                    let lo = (ci * chunk_b).min(logical.len());
                    let hi = ((ci + 1) * chunk_b).min(logical.len());
                    col[..hi - lo].copy_from_slice(&logical[lo..hi]);
                    put(members, dev, s, &col);
                    cols.push(col);
                }
                let mut p = vec![0u8; chunk_b];
                for col in &cols {
                    for (a, b) in p.iter_mut().zip(col) {
                        *a ^= *b;
                    }
                }
                put(members, pd, s, &p);
                if let Some(qd) = qd {
                    let mut q = vec![0u8; chunk_b];
                    for (dev, e) in q_exps(n, qd, &data, ddf) {
                        let j = data.iter().position(|&d| d == dev).unwrap();
                        let g = gpow(e);
                        for (a, b) in q.iter_mut().zip(&cols[j]) {
                            *a ^= gmul(g, *b);
                        }
                    }
                    put(members, qd, s, &q);
                }
            }
        }
        10 => {
            let (nc, fc) = ((c.layout & 255) as usize, ((c.layout >> 8) & 255) as usize);
            let offset = c.layout & (1 << 16) != 0;
            let dev_chunks = (c.dev_sectors / c.chunk) as usize;
            for ci in 0..chunks_of(logical.len()) {
                let data = &logical[ci * chunk_b..((ci + 1) * chunk_b).min(logical.len())];
                for t in 0..nc {
                    let slot = ci * nc + t;
                    let (dev0, row0) = (slot % n, slot / n);
                    for f in 0..fc {
                        let dev = (dev0 + f * nc) % n;
                        let row = if offset { row0 * fc + f } else { row0 + f * (dev_chunks / fc) };
                        put(members, dev, row, data);
                    }
                }
            }
        }
        _ => unreachable!(),
    }
}

fn csum_v1(sb: &[u8], max_dev: usize) -> u32 {
    let size = 256 + max_dev * 2;
    let mut sum = 0u64;
    let mut o = 0;
    while o + 4 <= size {
        if o != 216 {
            sum += u32::from_le_bytes(sb[o..o + 4].try_into().unwrap()) as u64;
        }
        o += 4;
    }
    if o + 2 <= size {
        sum += u16::from_le_bytes(sb[o..o + 2].try_into().unwrap()) as u64;
    }
    ((sum & 0xffff_ffff) + (sum >> 32)) as u32
}

/// The superblock of member `i`.
fn superblock(c: &Cfg, i: usize, events: u64, clean: bool) -> Vec<u8> {
    let g = geo(c, i);
    let mut b = vec![0u8; 4096];
    let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    if c.fmt == Fmt::V090 {
        put32(&mut b[..], 0, 0xa92b_4efc);
        put32(&mut b[..], 4, 0);
        put32(&mut b[..], 8, 90);
        put32(&mut b[..], 24, 1_700_000_000);
        put32(&mut b[..], 28, c.level as u32);
        put32(&mut b[..], 32, (c.dev_sectors / 2) as u32);
        put32(&mut b[..], 36, c.disks as u32);
        put32(&mut b[..], 40, c.disks as u32);
        for (w, k) in [(5, 0), (13, 4), (14, 8), (15, 12)] {
            put32(&mut b[..], w * 4, u32::from_le_bytes(UUID[k..k + 4].try_into().unwrap()));
        }
        put32(&mut b[..], 128, 1_700_000_100);
        put32(&mut b[..], 132, clean as u32);
        put32(&mut b[..], 136, c.disks as u32);
        put32(&mut b[..], 140, c.disks as u32);
        put32(&mut b[..], 156, events as u32);
        put32(&mut b[..], 160, (events >> 32) as u32);
        put32(&mut b[..], 164, events as u32);
        put32(&mut b[..], 168, (events >> 32) as u32);
        put32(&mut b[..], 256, c.layout);
        put32(&mut b[..], 260, (c.chunk * 512) as u32);
        for d in 0..c.disks {
            let base = 512 + d * 128;
            put32(&mut b[..], base, d as u32);
            put32(&mut b[..], base + 12, d as u32);
            put32(&mut b[..], base + 16, 6);
        }
        let base = 3968;
        put32(&mut b[..], base, i as u32);
        put32(&mut b[..], base + 12, i as u32);
        put32(&mut b[..], base + 16, 6);
        let mut sum = 0u64;
        for w in 0..1024 {
            sum += u32::from_le_bytes(b[w * 4..w * 4 + 4].try_into().unwrap()) as u64;
        }
        let folded = ((sum & 0xffff_ffff) + (sum >> 32)) as u32;
        put32(&mut b[..], 152, folded);
        return b;
    }
    let max_dev = c.disks + 4;
    put32(&mut b[..], 0, 0xa92b_4efc);
    put32(&mut b[..], 4, 1);
    b[16..32].copy_from_slice(&UUID);
    b[32..37].copy_from_slice(b"test:");
    b[37..40].copy_from_slice(b"md0");
    put64(&mut b[..], 64, 1_700_000_000);
    put32(&mut b[..], 72, c.level as u32);
    put32(&mut b[..], 76, c.layout);
    put64(&mut b[..], 80, c.dev_sectors);
    put32(&mut b[..], 88, c.chunk as u32);
    put32(&mut b[..], 92, c.disks as u32);
    put64(&mut b[..], 128, g.data_off);
    put64(&mut b[..], 136, g.data_size);
    put64(&mut b[..], 144, g.sb_pos / 512);
    put32(&mut b[..], 160, i as u32);
    put64(&mut b[..], 192, 1_700_000_100);
    put64(&mut b[..], 200, events);
    put64(&mut b[..], 208, if clean { u64::MAX } else { 0 });
    put32(&mut b[..], 220, max_dev as u32);
    put32(&mut b[..], 224, 512);
    if c.level == 0 && c.raid0_flag {
        put32(&mut b[..], 8, 4096);
    }
    for d in 0..max_dev {
        let role: u16 = if d < c.disks { d as u16 } else { 0xffff };
        b[256 + d * 2..258 + d * 2].copy_from_slice(&role.to_le_bytes());
    }
    let s = csum_v1(&b, max_dev);
    put32(&mut b[..], 216, s);
    b
}

fn build_with(c: &Cfg, logical: Vec<u8>) -> Built {
    let mut members: Vec<Vec<u8>> = (0..c.disks).map(|i| vec![0u8; geo(c, i).total as usize]).collect();
    lay(c, &logical, &mut members);
    for (i, m) in members.iter_mut().enumerate() {
        let sb = superblock(c, i, 7, true);
        let pos = geo(c, i).sb_pos as usize;
        m[pos..pos + 4096].copy_from_slice(&sb);
    }
    Built { members, logical }
}

fn build(c: &Cfg) -> Built {
    let size = array_sectors(c) as usize * 512;
    build_with(c, pseudo(size, 0x9e37_79b9_7f4a_7c15 ^ (c.level as u64) ^ ((c.layout as u64) << 8)))
}

/// Re-reads the members of `b` as md members (`which`: the ones present).
fn inputs(mems: &[Mem], which: &[usize]) -> Vec<MemberInput> {
    which
        .iter()
        .filter_map(|&i| {
            let m = &mems[i];
            let size = m.size().unwrap();
            let sb = vdev_md::find_super(m, 0, size)?;
            Some(MemberInput { src: Box::new(m.clone()), offset: 0, size, sb, label: format!("m{i}") })
        })
        .collect()
}

fn mems_of(b: &Built) -> Vec<Mem> {
    b.members.iter().cloned().map(Mem::new).collect()
}

fn read_all(a: &dyn DiskSource) -> Vec<u8> {
    let n = a.size().unwrap() as usize;
    let mut v = vec![0u8; n];
    // In pieces of an odd size, so no read lines up with the chunks.
    let mut at = 0;
    while at < n {
        let take = (n - at).min(3001);
        let got = a.read_at(at as u64, &mut v[at..at + take]).unwrap();
        assert_eq!(got, take);
        at += take;
    }
    v
}

fn all_of(n: usize) -> Vec<usize> {
    (0..n).collect()
}

// ------------------------------------------------------------ configurations

/// Every level with the layouts worth checking, in every superblock format.
fn configs() -> Vec<Cfg> {
    let mut v = Vec::new();
    for fmt in [Fmt::V090, Fmt::V10, Fmt::V11, Fmt::V12] {
        v.push(cfg(-1, 0, 16, 3, fmt, 512));
        v.push(cfg(0, 0, 16, 3, fmt, 512));
        v.push(cfg(1, 0, 0, 3, fmt, 512));
        v.push(cfg(4, 5, 16, 4, fmt, 512));
        v.push(cfg(5, 2, 16, 4, fmt, 512));
        v.push(cfg(6, 2, 16, 5, fmt, 512));
        v.push(cfg(10, 0x102, 16, 4, fmt, 192));
    }
    // Every layout of the parity levels (in the newest format).
    for layout in 0..=5u32 {
        v.push(cfg(5, layout, 8, 5, Fmt::V12, 512));
        v.push(cfg(6, layout, 8, 6, Fmt::V12, 512));
    }
    for layout in [8u32, 9, 10, 16, 17, 18, 19, 20] {
        v.push(cfg(6, layout, 8, 5, Fmt::V11, 512));
    }
    v.push(cfg(5, 2, 8, 3, Fmt::V10, 512));
    v.push(cfg(5, 3, 128, 7, Fmt::V12, 1024));
    v.push(cfg(6, 18, 32, 4, Fmt::V090, 1024));
    // RAID10: near, far and offset copies on 3 and 4 devices.
    v.push(cfg(10, 0x102, 8, 3, Fmt::V12, 96));
    v.push(cfg(10, 0x201, 8, 4, Fmt::V12, 96));
    v.push(cfg(10, 0x10201, 8, 3, Fmt::V12, 96));
    v.push(cfg(10, 0x202, 8, 4, Fmt::V12, 96));
    v.push(cfg(10, 0x10202, 8, 4, Fmt::V11, 96));
    v.push(cfg(10, 0x103, 8, 4, Fmt::V10, 96));
    v.push(cfg(10, 0x203, 8, 6, Fmt::V090, 96));
    // RAID0 and linear with devices of different sizes.
    for layout in [1u32, 2] {
        let mut c = cfg(0, layout, 8, 3, Fmt::V12, 0);
        c.sizes = Some(vec![96, 160, 224]);
        c.raid0_flag = true;
        v.push(c);
        let mut c = cfg(0, layout, 8, 4, Fmt::V11, 0);
        c.sizes = Some(vec![64, 64, 128, 192]);
        c.raid0_flag = true;
        v.push(c);
    }
    let mut c = cfg(-1, 0, 16, 3, Fmt::V12, 0);
    c.sizes = Some(vec![100, 300, 52]);
    v.push(c);
    v
}

fn name_of(c: &Cfg) -> String {
    format!("level {} layout {:#x} chunk {} disks {} {:?}", c.level, c.layout, c.chunk, c.disks, c.fmt)
}

// -------------------------------------------------------------------- tests

#[test]
fn every_level_and_layout_reads_back_what_was_written() {
    for c in configs() {
        let b = build(&c);
        let mems = mems_of(&b);
        let a = MdArray::assemble(inputs(&mems, &all_of(c.disks)), false).unwrap_or_else(|e| panic!("{}: {e}", name_of(&c)));
        assert_eq!(a.size().unwrap(), b.logical.len() as u64, "{}", name_of(&c));
        let got = read_all(&a);
        assert!(got == b.logical, "{}: contents differ", name_of(&c));
        let info = a.info();
        assert_eq!(info.present, c.disks);
        assert!(info.write_block.is_none(), "{}: {:?}", name_of(&c), info.write_block);
    }
}

#[test]
fn array_information_names_level_layout_and_members() {
    let c = cfg(5, 2, 16, 4, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    let a = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
    let i = a.info();
    assert_eq!(i.level, Level::Raid5);
    assert_eq!(i.layout, "left-symmetric");
    assert_eq!(i.chunk_kib, 8);
    assert_eq!(i.raid_disks, 4);
    assert_eq!(i.format, SbFormat::V12);
    assert_eq!(i.short_name(), "md0");
    assert_eq!(i.members.len(), 4);
    assert_eq!(i.events, 7);
    assert_eq!(i.uuid, UUID);
    assert_eq!(i.uuid_text, "6f3a119c:20446d8e:5a0b77c1:e40293fd");
}

#[test]
fn writes_keep_the_members_exactly_as_the_builder_would_lay_them() {
    for c in configs() {
        let b = build(&c);
        let mems = mems_of(&b);
        let a = MdArray::assemble(inputs(&mems, &all_of(c.disks)), true).unwrap_or_else(|e| panic!("{}: {e}", name_of(&c)));
        let mut logical = b.logical.clone();
        let mut seed = 0x1234_5678_9abc_def1 ^ c.level as u64 ^ c.layout as u64;
        for round in 0..40 {
            let len = match round % 4 {
                0 => 1 + (rng(&mut seed) % 700) as usize,
                1 => 1 + (rng(&mut seed) % 9000) as usize,
                2 => (c.chunk as usize * 512) * (1 + (rng(&mut seed) % 3) as usize),
                _ => 1 + (rng(&mut seed) % 40000) as usize,
            };
            let len = len.min(logical.len());
            let at = (rng(&mut seed) as usize) % (logical.len() - len + 1);
            let data = pseudo(len, rng(&mut seed));
            assert_eq!(a.write_at(at as u64, &data).unwrap(), len, "{}", name_of(&c));
            logical[at..at + len].copy_from_slice(&data);
        }
        // A write that ends exactly at the end, and one that starts at 0.
        let tail = pseudo(100.min(logical.len()), 5);
        let at = logical.len() - tail.len();
        a.write_at(at as u64, &tail).unwrap();
        logical[at..].copy_from_slice(&tail);
        a.flush().unwrap();
        assert!(read_all(&a) == logical, "{}: read back differs", name_of(&c));
        // The members hold the data, the copies and the parity of the new
        // contents, and not one byte beyond: superblocks and the rest are as
        // they were.
        let mut want: Vec<Vec<u8>> = b.members.iter().map(|m| vec![0u8; m.len()]).collect();
        lay(&c, &logical, &mut want);
        for (i, m) in want.iter_mut().enumerate() {
            let sb = superblock(&c, i, 7, true);
            let pos = geo(&c, i).sb_pos as usize;
            m[pos..pos + 4096].copy_from_slice(&sb);
        }
        for i in 0..c.disks {
            assert!(mems[i].bytes() == want[i], "{}: member {i} differs from the expected layout", name_of(&c));
        }
    }
}

#[test]
fn writing_past_the_end_or_to_a_read_only_array_fails() {
    let c = cfg(5, 2, 16, 4, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    let ro = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
    assert_eq!(ro.write_at(0, b"x").unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    let rw = MdArray::assemble(inputs(&mems, &all_of(4)), true).unwrap();
    let end = rw.size().unwrap();
    assert!(rw.write_at(end - 1, b"xy").is_err());
    assert!(rw.write_at(end, b"x").is_err());
    assert_eq!(rw.read_at(end, &mut [0u8; 4]).unwrap(), 0);
    let mut tail = [0u8; 16];
    assert_eq!(rw.read_at(end - 3, &mut tail).unwrap(), 3);
}

#[test]
fn arrays_with_members_missing_are_read_from_what_is_left() {
    for c in configs() {
        let b = build(&c);
        let mems = mems_of(&b);
        let n = c.disks;
        let mut missing_sets: Vec<Vec<usize>> = Vec::new();
        match c.level {
            1 => {
                missing_sets.push(vec![0]);
                missing_sets.push(vec![1, 2]);
                missing_sets.push(vec![0, 2]);
            }
            4 | 5 => (0..n).for_each(|i| missing_sets.push(vec![i])),
            6 => {
                for i in 0..n {
                    missing_sets.push(vec![i]);
                    for j in i + 1..n {
                        missing_sets.push(vec![i, j]);
                    }
                }
            }
            10 => {
                // One member of each pair of copies.
                missing_sets.push(vec![0]);
                missing_sets.push(vec![n - 1]);
            }
            _ => {}
        }
        for miss in missing_sets {
            let present: Vec<usize> = (0..n).filter(|i| !miss.contains(i)).collect();
            let a = match MdArray::assemble(inputs(&mems, &present), false) {
                Ok(a) => a,
                Err(e) => {
                    // A RAID10 whose copies are all gone is refused, not misread.
                    assert_eq!(c.level, 10, "{} without {miss:?}: {e}", name_of(&c));
                    continue;
                }
            };
            assert_eq!(a.info().present, present.len());
            assert!(a.info().write_block.is_some());
            assert!(read_all(&a) == b.logical, "{} without {miss:?}: contents differ", name_of(&c));
        }
    }
}

#[test]
fn too_many_missing_members_are_refused() {
    let b = build(&cfg(5, 2, 16, 4, Fmt::V12, 512));
    let mems = mems_of(&b);
    assert!(MdArray::assemble(inputs(&mems, &[0, 1]), false).is_err());
    let b = build(&cfg(6, 2, 16, 5, Fmt::V12, 512));
    let mems = mems_of(&b);
    assert!(MdArray::assemble(inputs(&mems, &[0, 1]), false).is_err());
    let b = build(&cfg(0, 0, 16, 3, Fmt::V12, 512));
    let mems = mems_of(&b);
    assert!(MdArray::assemble(inputs(&mems, &[0, 1]), false).is_err());
    let b = build(&cfg(-1, 0, 16, 3, Fmt::V12, 512));
    let mems = mems_of(&b);
    assert!(MdArray::assemble(inputs(&mems, &[0, 2]), false).is_err());
    assert!(MdArray::assemble(Vec::new(), false).is_err());
}

#[test]
fn a_degraded_array_is_never_written() {
    let b = build(&cfg(5, 2, 16, 4, Fmt::V12, 512));
    let mems = mems_of(&b);
    let err = MdArray::assemble(inputs(&mems, &[0, 1, 3]), true).err().expect("refused");
    assert!(matches!(err, FsError::WriteRefused(ref m) if m.contains("missing")), "{err}");
    // The members were not touched by the attempt.
    for (i, m) in mems.iter().enumerate() {
        assert!(m.bytes() == b.members[i]);
    }
}

/// Rewrites fields of the v1 superblock of a member and fixes its checksum.
fn patch(m: &Mem, f: impl FnOnce(&mut [u8])) {
    let size = m.size().unwrap();
    let sb = vdev_md::find_super(m, 0, size).expect("a superblock");
    let pos = sb.sb_pos as usize;
    let mut v = m.0.lock().unwrap();
    f(&mut v[pos..pos + 4096]);
    let max_dev = u32::from_le_bytes(v[pos + 220..pos + 224].try_into().unwrap()) as usize;
    let s = csum_v1(&v[pos..pos + 4096], max_dev);
    v[pos + 216..pos + 220].copy_from_slice(&s.to_le_bytes());
}

fn assemble_err(mems: &[Mem], write: bool) -> String {
    match MdArray::assemble(inputs(mems, &all_of(mems.len())), write) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

#[test]
fn features_the_program_cannot_keep_consistent_are_refused_by_name() {
    for (bit, word) in [
        (4u32, "reshaped"),
        (512, "journal"),
        (1024, "partial parity"),
        (2048, "partial parity"),
        (256, "cluster"),
    ] {
        let b = build(&cfg(5, 2, 16, 4, Fmt::V12, 512));
        let mems = mems_of(&b);
        patch(&mems[1], |sb| sb[8..12].copy_from_slice(&bit.to_le_bytes()));
        let e = assemble_err(&mems, false);
        assert!(e.contains(word), "feature {bit:#x}: {e}");
        // Not even reading: the data could be in the middle of a move.
        assert!(!e.is_empty());
    }
    // A feature bit nobody knows.
    let b = build(&cfg(5, 2, 16, 4, Fmt::V12, 512));
    let mems = mems_of(&b);
    patch(&mems[0], |sb| sb[8..12].copy_from_slice(&(1u32 << 20).to_le_bytes()));
    assert!(assemble_err(&mems, false).contains("unknown superblock features"));
    // Multipath and unknown levels.
    let b = build(&cfg(5, 2, 16, 4, Fmt::V12, 512));
    let mems = mems_of(&b);
    for m in &mems {
        patch(m, |sb| sb[72..76].copy_from_slice(&(-4i32).to_le_bytes()));
    }
    assert!(assemble_err(&mems, false).contains("multipath"));
    for m in &mems {
        patch(m, |sb| sb[72..76].copy_from_slice(&9i32.to_le_bytes()));
    }
    assert!(assemble_err(&mems, false).contains("unknown RAID level 9"));
}

#[test]
fn a_reshape_in_a_090_superblock_is_refused() {
    let c = cfg(5, 2, 16, 4, Fmt::V090, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    for (i, m) in mems.iter().enumerate() {
        let pos = geo(&c, i).sb_pos as usize;
        let mut v = m.0.lock().unwrap();
        v[pos + 8..pos + 12].copy_from_slice(&91u32.to_le_bytes());
        let mut sum = 0u64;
        v[pos + 152..pos + 156].copy_from_slice(&0u32.to_le_bytes());
        for w in 0..1024 {
            sum += u32::from_le_bytes(v[pos + w * 4..pos + w * 4 + 4].try_into().unwrap()) as u64;
        }
        let folded = ((sum & 0xffff_ffff) + (sum >> 32)) as u32;
        v[pos + 152..pos + 156].copy_from_slice(&folded.to_le_bytes());
    }
    assert!(assemble_err(&mems, false).contains("reshaped"));
}

#[test]
fn a_damaged_superblock_is_no_member() {
    let c = cfg(5, 2, 16, 4, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    mems[2].0.lock().unwrap()[4096 + 100] ^= 0x40;
    assert!(vdev_md::find_super(&mems[2], 0, mems[2].size().unwrap()).is_none());
    let a = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
    assert_eq!(a.info().present, 3);
    assert!(read_all(&a) == b.logical);
}

#[test]
fn an_array_that_was_not_closed_cleanly_is_read_but_not_written() {
    let c = cfg(5, 2, 16, 4, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    patch(&mems[0], |sb| sb[208..216].copy_from_slice(&1000u64.to_le_bytes()));
    let a = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
    assert!(read_all(&a) == b.logical);
    let e = assemble_err(&mems, true);
    assert!(e.contains("resync"), "{e}");
    // RAID0 and linear have nothing to resync.
    let b = build(&cfg(0, 0, 16, 3, Fmt::V12, 512));
    let mems = mems_of(&b);
    patch(&mems[0], |sb| sb[208..216].copy_from_slice(&0u64.to_le_bytes()));
    assert_eq!(assemble_err(&mems, true), "");
    // A dirty degraded RAID5 cannot be started safely (the kernel refuses it too).
    let b = build(&c);
    let mems = mems_of(&b);
    for m in &mems {
        patch(m, |sb| sb[208..216].copy_from_slice(&0u64.to_le_bytes()));
    }
    assert!(MdArray::assemble(inputs(&mems, &[0, 1, 2]), false).is_err());
    // ... but a dirty degraded mirror is read.
    let b = build(&cfg(1, 0, 0, 2, Fmt::V12, 512));
    let mems = mems_of(&b);
    for m in &mems {
        patch(m, |sb| sb[208..216].copy_from_slice(&0u64.to_le_bytes()));
    }
    let a = MdArray::assemble(inputs(&mems, &[1]), false).unwrap();
    assert!(read_all(&a) == b.logical);
}

#[test]
fn members_that_are_behind_are_left_out_or_stop_writes() {
    let c = cfg(5, 2, 16, 4, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    // One update behind: still a member (the kernel and mdadm accept that),
    // but nothing is written.
    patch(&mems[2], |sb| sb[200..208].copy_from_slice(&6u64.to_le_bytes()));
    let a = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
    assert_eq!(a.info().present, 4);
    assert!(read_all(&a) == b.logical);
    assert!(assemble_err(&mems, true).contains("same update"));
    // Several updates behind: stale, as if it were absent.
    patch(&mems[2], |sb| sb[200..208].copy_from_slice(&2u64.to_le_bytes()));
    let a = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
    assert_eq!(a.info().present, 3);
    assert!(read_all(&a) == b.logical);
    assert!(assemble_err(&mems, true).contains("missing"));
}

#[test]
fn replacements_and_rebuilding_members_stop_writes() {
    let c = cfg(1, 0, 0, 3, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    // Member 2 is being rebuilt: recovery offset set, not trusted.
    patch(&mems[2], |sb| {
        sb[8..12].copy_from_slice(&2u32.to_le_bytes());
        sb[152..160].copy_from_slice(&64u64.to_le_bytes());
    });
    let a = MdArray::assemble(inputs(&mems, &all_of(3)), false).unwrap();
    assert!(read_all(&a) == b.logical);
    assert_eq!(a.info().present, 2);
    assert!(assemble_err(&mems, true).contains("rebuilt") || assemble_err(&mems, true).contains("missing"));
}

#[test]
fn the_bitmap_decides_whether_the_array_is_written() {
    let c = cfg(5, 2, 16, 4, Fmt::V12, 512);
    for dirty in [false, true] {
        let b = build(&c);
        let mems = mems_of(&b);
        for m in &mems {
            patch(m, |sb| {
                sb[8..12].copy_from_slice(&1u32.to_le_bytes());
                // 8 sectors after the superblock.
                sb[96..100].copy_from_slice(&8u32.to_le_bytes());
            });
            // The bitmap at 4096 + 4096: header, then the bits.
            let mut v = m.0.lock().unwrap();
            let at = 8192;
            v[at..at + 4].copy_from_slice(&0x6d74_6962u32.to_le_bytes());
            v[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
            v[at + 8..at + 24].copy_from_slice(&UUID);
            v[at + 24..at + 32].copy_from_slice(&7u64.to_le_bytes());
            v[at + 32..at + 40].copy_from_slice(&7u64.to_le_bytes());
            // 512 sectors per device, chunks of 64 KiB: 3 bits.
            v[at + 40..at + 48].copy_from_slice(&512u64.to_le_bytes());
            v[at + 52..at + 56].copy_from_slice(&65536u32.to_le_bytes());
            if dirty {
                v[at + 256] = 0b10;
            }
        }
        let a = MdArray::assemble(inputs(&mems, &all_of(4)), false).unwrap();
        assert!(read_all(&a) == b.logical);
        let e = assemble_err(&mems, true);
        if dirty {
            assert!(e.contains("dirty bits"), "{e}");
            assert!(a.info().write_block.as_deref().unwrap_or("").contains("dirty bits"));
        } else {
            assert_eq!(e, "", "a clean bitmap lets the array be written");
        }
    }
}

#[test]
fn a_bitmap_of_another_array_or_a_cluster_bitmap_stops_writes() {
    let c = cfg(1, 0, 0, 2, Fmt::V12, 512);
    for (version, uuid_ok, word) in [(5u32, true, "cluster"), (4, false, "another array"), (9, true, "unknown bitmap version")] {
        let b = build(&c);
        let mems = mems_of(&b);
        for m in &mems {
            patch(m, |sb| {
                sb[8..12].copy_from_slice(&1u32.to_le_bytes());
                sb[96..100].copy_from_slice(&8u32.to_le_bytes());
            });
            let mut v = m.0.lock().unwrap();
            let at = 8192;
            v[at..at + 4].copy_from_slice(&0x6d74_6962u32.to_le_bytes());
            v[at + 4..at + 8].copy_from_slice(&version.to_le_bytes());
            if uuid_ok {
                v[at + 8..at + 24].copy_from_slice(&UUID);
            }
        }
        let e = assemble_err(&mems, true);
        assert!(e.contains(word), "{e}");
        // Reading is allowed.
        assert!(MdArray::assemble(inputs(&mems, &all_of(2)), false).is_ok());
    }
}

#[test]
fn bad_blocks_are_not_read_and_stop_writes() {
    let c = cfg(1, 0, 0, 2, Fmt::V12, 512);
    let b = build(&c);
    let mems = mems_of(&b);
    // Member 0 lists sectors 8..16 of its data as bad, so the mirror is read
    // from member 1 there; the bad block log sits 16 sectors after the
    // superblock.
    for (i, m) in mems.iter().enumerate() {
        patch(m, |sb| {
            sb[8..12].copy_from_slice(&8u32.to_le_bytes());
            sb[184] = 0;
            sb[185] = 0;
            sb[186..188].copy_from_slice(&8u16.to_le_bytes());
            sb[188..192].copy_from_slice(&16u32.to_le_bytes());
        });
        let mut v = m.0.lock().unwrap();
        let at = 4096 + 16 * 512;
        v[at..at + 8 * 512].fill(0xff);
        if i == 0 {
            v[at..at + 8].copy_from_slice(&((8u64 << 10) | 8).to_le_bytes());
        }
    }
    // Damage the bad range of member 0.
    {
        let mut v = mems[0].0.lock().unwrap();
        let o = 2048 * 512 + 8 * 512;
        v[o..o + 8 * 512].fill(0xee);
    }
    let a = MdArray::assemble(inputs(&mems, &all_of(2)), false).unwrap();
    assert!(read_all(&a) == b.logical);
    assert!(assemble_err(&mems, true).contains("bad blocks"));
}

#[test]
fn raid0_of_different_sizes_needs_its_layout_recorded() {
    let mut c = cfg(0, 1, 8, 3, Fmt::V12, 0);
    c.sizes = Some(vec![96, 160, 224]);
    c.raid0_flag = false;
    let b = build(&c);
    let mems = mems_of(&b);
    let e = assemble_err(&mems, false);
    assert!(e.contains("no layout recorded"), "{e}");
    // With the flag, the layout word picks the placement of the second zone.
    for layout in [1u32, 2] {
        c.raid0_flag = true;
        c.layout = layout;
        let b = build(&c);
        let mems = mems_of(&b);
        let a = MdArray::assemble(inputs(&mems, &all_of(3)), false).unwrap();
        assert!(read_all(&a) == b.logical, "layout {layout}");
    }
}

#[test]
fn spares_and_failed_members_are_not_part_of_the_array() {
    let c = cfg(1, 0, 0, 2, Fmt::V12, 512);
    let b = build(&c);
    let mut mems = mems_of(&b);
    // A spare: same array, no role.
    let mut spare = b.members[0].clone();
    let sb_at = 4096usize;
    let max_dev = c.disks + 4;
    spare[sb_at + 160..sb_at + 164].copy_from_slice(&3u32.to_le_bytes());
    let roles = sb_at + 256;
    spare[roles + 6..roles + 8].copy_from_slice(&0xffffu16.to_le_bytes());
    let s = csum_v1(&spare[sb_at..sb_at + 4096], max_dev);
    spare[sb_at + 216..sb_at + 220].copy_from_slice(&s.to_le_bytes());
    // Its data must not be used: fill it with garbage.
    for x in spare[2048 * 512..2048 * 512 + 512 * 512].iter_mut() {
        *x = 0x5a;
    }
    mems.push(Mem::new(spare));
    let a = MdArray::assemble(inputs(&mems, &[0, 1, 2]), false).unwrap();
    assert_eq!(a.info().present, 2);
    assert!(read_all(&a) == b.logical);
    // A member marked failed in its own table is not used either.
    let b = build(&cfg(1, 0, 0, 3, Fmt::V12, 512));
    let mems = mems_of(&b);
    for m in &mems {
        patch(m, |sb| sb[256 + 2 * 2..256 + 2 * 2 + 2].copy_from_slice(&0xfffeu16.to_le_bytes()));
    }
    for x in mems[2].0.lock().unwrap()[2048 * 512..2048 * 512 + 512 * 512].iter_mut() {
        *x = 0x33;
    }
    let a = MdArray::assemble(inputs(&mems, &all_of(3)), false).unwrap();
    assert_eq!(a.info().present, 2);
    assert!(read_all(&a) == b.logical);
}

#[test]
fn members_of_another_array_are_refused() {
    let b = build(&cfg(1, 0, 0, 2, Fmt::V12, 512));
    let mems = mems_of(&b);
    patch(&mems[1], |sb| sb[16] ^= 1);
    assert!(assemble_err(&mems, false).contains("another superblock"));
}

// ----------------------------------------------------------------- probing

fn temp(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rawfs-md-{tag}-{}", std::process::id()))
}

#[test]
fn the_probe_finds_members_in_every_format_and_whatever_starts_them() {
    for fmt in [Fmt::V090, Fmt::V10, Fmt::V11, Fmt::V12] {
        let c = cfg(1, 0, 0, 2, fmt, 512);
        let mut b = build(&c);
        // A mirror of 0.90 and 1.0 members starts with the file system of the
        // array (here: an ext4 magic): the member is still an md member.
        let o = geo(&c, 0).data_off as usize * 512 + 1024 + 56;
        b.members[0][o..o + 2].copy_from_slice(&0xEF53u16.to_le_bytes());
        let path = temp(&format!("probe-{fmt:?}"));
        std::fs::write(&path, &b.members[0]).unwrap();
        let src = FileSource::open(path.to_str().unwrap()).unwrap();
        assert_eq!(rawfscore::disk::probe::probe_fs_at(&src, 0).as_deref(), Some("mdraid"), "{fmt:?}");
        assert!(vdev_md::is_member(&src, 0, None));
        let sb = vdev_md::find_super(&src, 0, src.size().unwrap()).unwrap();
        assert_eq!(sb.format, match fmt {
            Fmt::V090 => SbFormat::V090,
            Fmt::V10 => SbFormat::V10,
            Fmt::V11 => SbFormat::V11,
            Fmt::V12 => SbFormat::V12,
        });
        assert_eq!(sb.sb_pos, geo(&c, 0).sb_pos);
        assert_eq!(sb.uuid, UUID);
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn a_member_inside_a_partition_is_found_with_the_size_of_the_partition() {
    // 1.0 and 0.90 superblocks sit at the end of the partition, not of the disk.
    for fmt in [Fmt::V10, Fmt::V090] {
        let c = cfg(1, 0, 0, 2, fmt, 512);
        let b = build(&c);
        let lead = 1 << 20;
        let mut disk = vec![0u8; lead + b.members[0].len() + (4 << 20)];
        disk[lead..lead + b.members[0].len()].copy_from_slice(&b.members[0]);
        let m = Mem::new(disk);
        let size = b.members[0].len() as u64;
        assert!(vdev_md::is_member(&m, lead as u64, Some(size)), "{fmt:?}");
        assert!(!vdev_md::is_member(&m, lead as u64, None), "the end of the disk is not the end of the partition");
        let sb = vdev_md::find_super(&m, lead as u64, size).unwrap();
        let (src, base) = (Box::new(m.clone()) as Box<dyn DiskSource>, lead as u64);
        let input = MemberInput { src, offset: base, size, sb, label: "p1".into() };
        let a = MdArray::assemble(vec![input], false).unwrap();
        assert!(read_all(&a) == b.logical, "{fmt:?}");
    }
    let m = Mem::new(vec![0u8; 1 << 20]);
    assert!(!vdev_md::is_member(&m, 0, None));
}

// ------------------------------------------------------ a file system inside

/// An ext4 image made by `mke2fs -d` (without root), or `None`.
fn ext4_image(path: &std::path::Path, mib: u64) -> Option<()> {
    let dir = temp("src");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).ok()?;
    std::fs::write(dir.join("hello.txt"), b"hello from a RAID").ok()?;
    std::fs::write(dir.join("sub/big.bin"), pseudo(300_000, 77)).ok()?;
    let f = std::fs::File::create(path).ok()?;
    f.set_len(mib << 20).ok()?;
    let ok = std::process::Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-b", "4096", "-d"])
        .arg(&dir)
        .arg(path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);
    ok.then_some(())
}

/// Splits `image` over the members of `c` and writes them as files in `dir`
/// (`m0.img`, ...), the way the application finds them.
fn members_on_disk(c: &Cfg, image: Vec<u8>, dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let b = build_with(c, image);
    let mut paths = Vec::new();
    for (i, m) in b.members.iter().enumerate() {
        let p = dir.join(format!("m{i}.img"));
        std::fs::write(&p, m).unwrap();
        paths.push(p);
    }
    paths
}

fn fs_cfg(level: i32, layout: u32, disks: usize, fmt: Fmt) -> (Cfg, u64) {
    // 24 MiB of array.
    let mib = 24u64;
    let parity = match level {
        5 | 4 => 1,
        6 => 2,
        _ => 0,
    };
    let dev_sectors = match level {
        1 => mib << 11,
        0 | -1 => (mib << 11) / disks as u64,
        10 => (mib << 11) * 2 / disks as u64,
        _ => (mib << 11) / (disks - parity) as u64,
    };
    let dev_sectors = dev_sectors / 128 * 128;
    let mut c = cfg(level, layout, 128, disks, fmt, dev_sectors);
    if level == 0 || level == -1 {
        c.dev_sectors = dev_sectors;
    }
    let size = array_sectors(&c) * 512;
    (c, size)
}

#[test]
fn an_ext4_volume_on_each_level_opens_reads_and_writes_through_the_array() {
    let tmp = temp("fs");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let cases = [
        fs_cfg(1, 0, 2, Fmt::V12),
        fs_cfg(0, 0, 3, Fmt::V11),
        fs_cfg(-1, 0, 2, Fmt::V10),
        fs_cfg(4, 5, 4, Fmt::V12),
        fs_cfg(5, 2, 4, Fmt::V12),
        fs_cfg(5, 0, 3, Fmt::V090),
        fs_cfg(6, 2, 5, Fmt::V12),
        fs_cfg(10, 0x102, 4, Fmt::V12),
        fs_cfg(10, 0x201, 4, Fmt::V11),
        fs_cfg(10, 0x10201, 3, Fmt::V12),
    ];
    for (c, size) in cases {
        let img = tmp.join("plain.img");
        if ext4_image(&img, size >> 20).is_none() {
            rawfscore_tests_missing("mke2fs");
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
        let mut image = std::fs::read(&img).unwrap();
        image.resize(size as usize, 0);
        let paths = members_on_disk(&c, image, &tmp);
        let srcs: Vec<(Box<dyn DiskSource>, u64)> = paths
            .iter()
            .map(|p| (Box::new(FileSource::open_rw(p.to_str().unwrap()).unwrap()) as Box<dyn DiskSource>, 0))
            .collect();
        let inputs: Vec<MemberInput> = srcs
            .into_iter()
            .enumerate()
            .map(|(i, (src, _))| {
                let sz = src.size().unwrap();
                let sb = vdev_md::find_super(&*src, 0, sz).unwrap();
                MemberInput { src, offset: 0, size: sz, sb, label: format!("m{i}") }
            })
            .collect();
        let arr = MdArray::assemble(inputs, true).unwrap_or_else(|e| panic!("{}: {e}", name_of(&c)));
        let mut fs = rawfscore::fs_ext4::Ext4Fs::open(
            Box::new(arr),
            0,
            &rawfscore::fs_ext4::OpenOptions { allow_dirty: false, writable: true },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", name_of(&c)));
        assert_eq!(fs.read_file_all("/hello.txt", 100).unwrap(), b"hello from a RAID");
        assert!(fs.read_file_all("/sub/big.bin", 1 << 20).unwrap() == pseudo(300_000, 77));
        let fresh = pseudo(500_000, 4242);
        fs.write_file("/written.bin", &fresh).unwrap();
        drop(fs);
        // Read again through a new assembly, read-only.
        let inputs: Vec<MemberInput> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let src: Box<dyn DiskSource> = Box::new(FileSource::open(p.to_str().unwrap()).unwrap());
                let sz = src.size().unwrap();
                let sb = vdev_md::find_super(&*src, 0, sz).unwrap();
                MemberInput { src, offset: 0, size: sz, sb, label: format!("m{i}") }
            })
            .collect();
        let arr = MdArray::assemble(inputs, false).unwrap();
        let logical = read_all(&arr);
        let fs = rawfscore::fs_ext4::Ext4Fs::open(
            Box::new(arr),
            0,
            &rawfscore::fs_ext4::OpenOptions { allow_dirty: false, writable: false },
        )
        .unwrap();
        assert!(fs.read_file_all("/written.bin", 1 << 20).unwrap() == fresh, "{}", name_of(&c));
        // The file system the program wrote is clean by e2fsck.
        let out = tmp.join("after.img");
        std::fs::write(&out, &logical).unwrap();
        if let Ok(o) = std::process::Command::new("e2fsck").arg("-fn").arg(&out).output() {
            assert!(o.status.success(), "{}: e2fsck: {}", name_of(&c), String::from_utf8_lossy(&o.stdout));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

fn rawfscore_tests_missing(tool: &str) {
    eprintln!("skipping: {tool} missing");
    crate::strict::missing(tool);
}

fn open_app(path: &std::path::Path, write: bool) -> rawfscore::App {
    let mut app = rawfscore::App::default();
    app.source_path = path.to_string_lossy().into_owned();
    app.write_mode = write;
    app.open_source();
    app
}

#[test]
fn the_app_finds_the_other_members_and_opens_the_volume_inside() {
    let tmp = temp("app");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let (c, size) = fs_cfg(5, 2, 4, Fmt::V12);
    let img = tmp.join("plain.img");
    if ext4_image(&img, size >> 20).is_none() {
        rawfscore_tests_missing("mke2fs");
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    }
    let mut image = std::fs::read(&img).unwrap();
    image.resize(size as usize, 0);
    std::fs::remove_file(&img).unwrap();
    let paths = members_on_disk(&c, image, &tmp);

    // Given one member, the app finds the others in the same folder.
    let app = open_app(&paths[1], true);
    let t = app.target.as_ref().expect("the volume opened");
    assert_eq!(t.kind(), "ext4");
    assert!(t.writable(), "a healthy array is written: {:?}", app.status);
    assert_eq!(t.read_file_all("/hello.txt", 100).unwrap(), b"hello from a RAID");
    let info = app.volume_info().expect("information");
    assert!(info.rows.iter().any(|(_, v)| v.contains("raid5") && v.contains("left-symmetric")), "{:?}", info.rows);
    assert!(info.rows.iter().any(|(_, v)| v.contains("m0.img") && v.contains("m3.img")), "{:?}", info.rows);
    drop(app);

    // One member gone: the volume is read from the parity and not written.
    let gone = tmp.join("gone");
    std::fs::create_dir_all(&gone).unwrap();
    std::fs::rename(&paths[2], gone.join("m2.img")).unwrap();
    let app = open_app(&paths[0], true);
    let t = app.target.as_ref().expect("the degraded array opened");
    assert!(!t.writable(), "a degraded array is read only");
    assert!(!app.write_mode);
    assert_eq!(t.read_file_all("/hello.txt", 100).unwrap(), b"hello from a RAID");
    assert!(app.write_reasons.iter().any(|r| r.contains("missing")), "{:?}", app.write_reasons);

    // Two gone: no array, and the app asks for the missing device.
    std::fs::rename(&paths[3], gone.join("m3.img")).unwrap();
    let app = open_app(&paths[0], false);
    assert!(app.target.is_none());
    assert_eq!(app.needs_device(), Some("status.pick_member"));
    let _ = std::fs::remove_dir_all(&tmp);
}

// ------------------------------------------------- made by the kernel's tools

/// The members `tools/make_md_linux.sh` makes, with the manifest of the files
/// the array holds (path in hex, type, sha256 of the content).
fn mdadm_members(tag: &str) -> Option<(Vec<std::path::PathBuf>, std::path::PathBuf)> {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/md");
    let manifest = dir.join(format!("md-{tag}.manifest"));
    let mut out = Vec::new();
    for i in 0..8 {
        let gz = dir.join(format!("md-{tag}-{i}.img.gz"));
        let Ok(data) = std::fs::read(&gz) else { break };
        let p = temp(&format!("{tag}-{i}"));
        std::fs::write(&p, crate::ufs_util::gunzip(&data)).unwrap();
        out.push(p);
    }
    if out.is_empty() || !manifest.exists() {
        eprintln!("skipping: fixtures/md/md-{tag}-* missing (tools/make_md_linux.sh)");
        crate::strict::missing(&format!("md-{tag}"));
        return None;
    }
    Some((out, manifest))
}

#[test]
fn arrays_made_by_mdadm_read_back_file_for_file() {
    for tag in ["raid1-12", "raid1-09", "raid0-12", "raid5-12", "raid5-10", "raid5-09", "raid6-12", "raid10-12", "raid4-12", "linear-12"] {
        let Some((paths, manifest)) = mdadm_members(tag) else { continue };
        let inputs: Vec<MemberInput> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let src: Box<dyn DiskSource> = Box::new(FileSource::open(p.to_str().unwrap()).unwrap());
                let sz = src.size().unwrap();
                let sb = vdev_md::find_super(&*src, 0, sz).unwrap_or_else(|| panic!("{tag}: member {i} has no superblock"));
                MemberInput { src, offset: 0, size: sz, sb, label: format!("m{i}") }
            })
            .collect();
        let arr = MdArray::assemble(inputs, false).unwrap_or_else(|e| panic!("{tag}: {e}"));
        let fs = rawfscore::fs_ext4::Ext4Fs::open(
            Box::new(arr),
            0,
            &rawfscore::fs_ext4::OpenOptions { allow_dirty: true, writable: false },
        )
        .unwrap_or_else(|e| panic!("{tag}: {e}"));
        let text = std::fs::read_to_string(&manifest).unwrap();
        let mut n = 0;
        for l in text.lines() {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 3 || f[1] != "f" {
                continue;
            }
            let path: String = (0..f[0].len() / 2).map(|i| u8::from_str_radix(&f[0][2 * i..2 * i + 2], 16).unwrap() as char).collect();
            let d = fs.read_file_all(&format!("/{path}"), 1 << 26).unwrap_or_else(|e| panic!("{tag}: {path}: {e}"));
            assert_eq!(crate::zfs_common::sha(&d), f[2], "{tag}: content of {path}");
            n += 1;
        }
        assert!(n > 0, "{tag}: the manifest lists no file");
        for p in &paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Prepares the arrays the program wrote for the kernel judge
/// (`tools/judge_md.sh`): the members after writes through the array, and the
/// `expect` file with the hash of every file.
#[test]
#[ignore]
fn md_judge_prepare() {
    let Some(dir) = std::env::var_os("MD_JUDGE_DIR").map(std::path::PathBuf::from) else {
        eprintln!("MD_JUDGE_DIR not set");
        return;
    };
    for tag in ["raid1-12", "raid5-12", "raid5-09", "raid6-12", "raid10-12", "raid0-12"] {
        let Some((paths, _manifest)) = mdadm_members(tag) else { return };
        let out = dir.join(tag);
        std::fs::create_dir_all(&out).unwrap();
        let inputs: Vec<MemberInput> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let src: Box<dyn DiskSource> = Box::new(FileSource::open_rw(p.to_str().unwrap()).unwrap());
                let sz = src.size().unwrap();
                let sb = vdev_md::find_super(&*src, 0, sz).unwrap();
                MemberInput { src, offset: 0, size: sz, sb, label: format!("m{i}") }
            })
            .collect();
        let arr = MdArray::assemble(inputs, true).unwrap_or_else(|e| panic!("{tag}: {e}"));
        let mut fs = rawfscore::fs_ext4::Ext4Fs::open(
            Box::new(arr),
            0,
            &rawfscore::fs_ext4::OpenOptions { allow_dirty: false, writable: true },
        )
        .unwrap();
        let mut expect = String::new();
        for k in 0..6u64 {
            let data = pseudo(70_000 * (k as usize + 1), 900 + k);
            let name = format!("/judge{k}.bin");
            fs.write_file(&name, &data).unwrap();
            expect.push_str(&format!("{name} {}\n", crate::zfs_common::sha(&data)));
        }
        drop(fs);
        std::fs::write(out.join("expect"), expect).unwrap();
        for (i, p) in paths.iter().enumerate() {
            std::fs::copy(p, out.join(format!("m{i}.img"))).unwrap();
            let _ = std::fs::remove_file(p);
        }
    }
}
