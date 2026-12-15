//! Where the data of an md array lives: the placement rules of the kernel's
//! `md-linear.c`, `raid0.c`, `raid5.c` (levels 4, 5, 6) and `raid10.c`, as
//! pure functions on byte offsets, plus the GF(2^8) arithmetic of the RAID6
//! syndrome.

use super::Level;

// ---------------------------------------------------------------- GF(2^8)

/// `exp` (twice over, so a sum of two logs indexes it) and `log` tables of
/// GF(2^8) with the polynomial 0x11d and generator 2, as in `lib/raid6`.
const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    let mut j = 255;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    (exp, log)
}

static GF: ([u8; 512], [u8; 256]) = gf_tables();

/// `a * b` in GF(2^8).
pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.0[GF.1[a as usize] as usize + GF.1[b as usize] as usize]
    }
}

/// `g^n` (g = 2).
pub fn gf_pow2(n: u32) -> u8 {
    GF.0[(n % 255) as usize]
}

/// The inverse of `a` (`a` must not be 0).
pub fn gf_inv(a: u8) -> u8 {
    if a == 0 { 0 } else { GF.0[255 - GF.1[a as usize] as usize] }
}

/// `dst ^= src`.
pub fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

/// `dst ^= coef * src`.
pub fn mul_acc(dst: &mut [u8], src: &[u8], coef: u8) {
    if coef == 0 {
        return;
    }
    if coef == 1 {
        return xor_into(dst, src);
    }
    let lc = GF.1[coef as usize] as usize;
    for (d, s) in dst.iter_mut().zip(src) {
        if *s != 0 {
            *d ^= GF.0[GF.1[*s as usize] as usize + lc];
        }
    }
}

/// `buf = coef * buf`.
pub fn mul_in_place(buf: &mut [u8], coef: u8) {
    for b in buf.iter_mut() {
        *b = gf_mul(*b, coef);
    }
}

// ---------------------------------------------------------------- RAID4/5/6

/// `ALGORITHM_*` of `raid5.h`.
pub mod alg {
    /// Rotating parity N with data restart.
    pub const LEFT_ASYMMETRIC: u32 = 0;
    /// Rotating parity 0 with data restart.
    pub const RIGHT_ASYMMETRIC: u32 = 1;
    /// Rotating parity N with data continuation.
    pub const LEFT_SYMMETRIC: u32 = 2;
    /// Rotating parity 0 with data continuation.
    pub const RIGHT_SYMMETRIC: u32 = 3;
    /// P (and Q) on the first devices.
    pub const PARITY_0: u32 = 4;
    /// P (and Q) on the last devices.
    pub const PARITY_N: u32 = 5;
    /// DDF PRL=6 RLQ=1.
    pub const ROTATING_ZERO_RESTART: u32 = 8;
    /// DDF PRL=6 RLQ=2.
    pub const ROTATING_N_RESTART: u32 = 9;
    /// DDF PRL=6 RLQ=3.
    pub const ROTATING_N_CONTINUE: u32 = 10;
    /// RAID5 left-asymmetric with Q on the last device.
    pub const LEFT_ASYMMETRIC_6: u32 = 16;
    /// RAID5 right-asymmetric with Q on the last device.
    pub const RIGHT_ASYMMETRIC_6: u32 = 17;
    /// RAID5 left-symmetric with Q on the last device.
    pub const LEFT_SYMMETRIC_6: u32 = 18;
    /// RAID5 right-symmetric with Q on the last device.
    pub const RIGHT_SYMMETRIC_6: u32 = 19;
    /// P first, Q last.
    pub const PARITY_0_6: u32 = 20;
}

/// Whether the kernel accepts `layout` for the level (`algorithm_valid_*`).
pub fn parity_layout_valid(level: Level, layout: u32) -> bool {
    match level {
        Level::Raid4 => true,
        Level::Raid5 => layout <= 5,
        Level::Raid6 => layout <= 5 || (8..=10).contains(&layout) || (16..=20).contains(&layout),
        _ => false,
    }
}

/// Where a chunk of a RAID4/5/6 array is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Raid5Pos {
    /// The row of the stripe: the chunk number on each device.
    pub stripe: u64,
    /// The device holding the data chunk.
    pub data: usize,
    /// The device holding P.
    pub p: usize,
    /// The device holding Q (RAID6).
    pub q: Option<usize>,
    /// The DDF flavours number their syndrome slots by device.
    pub ddf: bool,
}

/// `raid5_compute_sector` for chunk number `chunk` of the array (counted in
/// data chunks). `None` for a layout the level does not have.
pub fn raid5_locate(level: Level, layout: u32, raid_disks: usize, chunk: u64) -> Option<Raid5Pos> {
    let n = raid_disks as u64;
    let parity = level.parity();
    if raid_disks <= parity || !parity_layout_valid(level, layout) {
        return None;
    }
    let data_disks = n - parity as u64;
    let stripe = chunk / data_disks;
    let mut dd = (chunk % data_disks) as usize;
    let rem = |m: u64| (stripe % m) as usize;
    let nd = raid_disks;
    let data_disks = data_disks as usize;
    let (p, q, ddf);
    match level {
        Level::Raid4 => {
            p = data_disks;
            q = None;
            ddf = false;
        }
        Level::Raid5 => {
            ddf = false;
            q = None;
            match layout {
                alg::LEFT_ASYMMETRIC => {
                    p = data_disks - rem(n);
                    if dd >= p {
                        dd += 1;
                    }
                }
                alg::RIGHT_ASYMMETRIC => {
                    p = rem(n);
                    if dd >= p {
                        dd += 1;
                    }
                }
                alg::LEFT_SYMMETRIC => {
                    p = data_disks - rem(n);
                    dd = (p + 1 + dd) % nd;
                }
                alg::RIGHT_SYMMETRIC => {
                    p = rem(n);
                    dd = (p + 1 + dd) % nd;
                }
                alg::PARITY_0 => {
                    p = 0;
                    dd += 1;
                }
                _ => {
                    p = data_disks;
                }
            }
        }
        _ => {
            // RAID6
            let (pp, qq, dflag);
            match layout {
                alg::LEFT_ASYMMETRIC | alg::RIGHT_ASYMMETRIC | alg::ROTATING_ZERO_RESTART | alg::ROTATING_N_RESTART => {
                    let slot = match layout {
                        alg::LEFT_ASYMMETRIC => nd - 1 - rem(n),
                        alg::RIGHT_ASYMMETRIC | alg::ROTATING_ZERO_RESTART => rem(n),
                        _ => nd - 1 - ((stripe + 1) % n) as usize,
                    };
                    pp = slot;
                    let mut qd = pp + 1;
                    if pp == nd - 1 {
                        dd += 1;
                        qd = 0;
                    } else if dd >= pp {
                        dd += 2;
                    }
                    qq = Some(qd);
                    dflag = layout == alg::ROTATING_ZERO_RESTART || layout == alg::ROTATING_N_RESTART;
                }
                alg::LEFT_SYMMETRIC | alg::RIGHT_SYMMETRIC => {
                    pp = if layout == alg::LEFT_SYMMETRIC { nd - 1 - rem(n) } else { rem(n) };
                    qq = Some((pp + 1) % nd);
                    dd = (pp + 2 + dd) % nd;
                    dflag = false;
                }
                alg::PARITY_0 => {
                    pp = 0;
                    qq = Some(1);
                    dd += 2;
                    dflag = false;
                }
                alg::PARITY_N => {
                    pp = data_disks;
                    qq = Some(data_disks + 1);
                    dflag = false;
                }
                alg::ROTATING_N_CONTINUE => {
                    pp = nd - 1 - rem(n);
                    qq = Some((pp + nd - 1) % nd);
                    dd = (pp + 1 + dd) % nd;
                    dflag = true;
                }
                alg::LEFT_ASYMMETRIC_6 | alg::RIGHT_ASYMMETRIC_6 => {
                    pp = if layout == alg::LEFT_ASYMMETRIC_6 { data_disks - rem(n - 1) } else { rem(n - 1) };
                    if dd >= pp {
                        dd += 1;
                    }
                    qq = Some(nd - 1);
                    dflag = false;
                }
                alg::LEFT_SYMMETRIC_6 | alg::RIGHT_SYMMETRIC_6 => {
                    pp = if layout == alg::LEFT_SYMMETRIC_6 { data_disks - rem(n - 1) } else { rem(n - 1) };
                    dd = (pp + 1 + dd) % (nd - 1);
                    qq = Some(nd - 1);
                    dflag = false;
                }
                alg::PARITY_0_6 => {
                    pp = 0;
                    dd += 1;
                    qq = Some(nd - 1);
                    dflag = false;
                }
                _ => return None,
            }
            p = pp;
            q = qq;
            ddf = dflag;
        }
    }
    if dd >= nd || p >= nd || q.is_some_and(|q| q >= nd) {
        return None;
    }
    Some(Raid5Pos { stripe, data: dd, p, q, ddf })
}

/// The data devices of a stripe in syndrome order: (device, exponent of the
/// generator that multiplies it in Q). RAID6 only; P is the plain XOR.
pub fn syndrome_order(raid_disks: usize, p: usize, q: usize, ddf: bool) -> Vec<(usize, u32)> {
    let mut out = Vec::with_capacity(raid_disks);
    if ddf {
        // d0 is the first device and every position counts, parity ones too.
        for i in 0..raid_disks {
            if i != p && i != q {
                out.push((i, i as u32));
            }
        }
    } else {
        // `raid6_d0`: the device after Q (or the first when Q is last).
        let d0 = if q == raid_disks - 1 { 0 } else { q + 1 };
        let mut i = d0;
        let mut count = 0u32;
        loop {
            if i != p && i != q {
                out.push((i, count));
                count += 1;
            }
            i = if i + 1 < raid_disks { i + 1 } else { 0 };
            if i == d0 {
                break;
            }
        }
    }
    out
}

/// The size of a RAID4/5/6 array in bytes (`raid5_size`).
pub fn raid5_size(level: Level, dev_sectors: u64, chunk_sectors: u64, raid_disks: u64) -> u64 {
    if chunk_sectors == 0 {
        return 0;
    }
    let sectors = dev_sectors & !(chunk_sectors - 1);
    sectors * (raid_disks - level.parity() as u64) * 512
}

// ---------------------------------------------------------------- RAID10

/// The geometry of a RAID10 array, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct R10Geo {
    /// Devices.
    pub raid_disks: u64,
    /// Near copies.
    pub near: u64,
    /// Far copies.
    pub far: u64,
    /// `far_offset`: the far copies follow each chunk, not the device.
    pub offset: bool,
    /// Devices of a far set.
    pub far_set: u64,
    /// Chunk size in bytes (a power of two).
    pub chunk: u64,
    /// Distance between the far copies on a device.
    pub stride: u64,
    /// Bytes used on each device.
    pub dev_bytes: u64,
}

impl R10Geo {
    /// `setup_geo` and `calc_sectors`: `None` for a layout or chunk size the
    /// kernel refuses.
    pub fn new(layout: u32, raid_disks: u64, chunk_sectors: u64, dev_sectors: u64) -> Option<R10Geo> {
        if layout >> 19 != 0 || chunk_sectors < 8 || !chunk_sectors.is_power_of_two() {
            return None;
        }
        let (nc, fc) = ((layout & 255) as u64, ((layout >> 8) & 255) as u64);
        let offset = layout & (1 << 16) != 0;
        if nc == 0 || fc == 0 || nc * fc > raid_disks || raid_disks == 0 {
            return None;
        }
        let far_set = match layout >> 17 {
            0 => raid_disks,
            1 => raid_disks / fc,
            2 => fc * nc,
            _ => return None,
        };
        if far_set == 0 || far_set > raid_disks {
            return None;
        }
        // calc_sectors
        let shift = chunk_sectors.trailing_zeros();
        let mut size = dev_sectors >> shift;
        size /= fc;
        size = size.checked_mul(raid_disks)?;
        size /= nc;
        size = size.checked_mul(nc * fc)?;
        size = size.div_ceil(raid_disks);
        let dev_used = size << shift;
        let stride_sectors = if offset { chunk_sectors } else { (size / fc) << shift };
        Some(R10Geo {
            raid_disks,
            near: nc,
            far: fc,
            offset,
            far_set,
            chunk: chunk_sectors * 512,
            stride: stride_sectors * 512,
            dev_bytes: dev_used * 512,
        })
    }

    /// The size of the array in bytes (`raid10_size`).
    pub fn size(&self) -> u64 {
        let chunks = self.dev_bytes / self.chunk;
        (chunks / self.far * self.raid_disks / self.near) * self.chunk
    }

    /// Every copy of the byte at `off`: (device, offset on the device).
    /// `__raid10_find_phys`.
    pub fn locate(&self, off: u64, out: &mut Vec<(usize, u64)>) {
        out.clear();
        let last_far_set_start = (self.raid_disks / self.far_set - 1) * self.far_set;
        let last_far_set_size = self.far_set + self.raid_disks % self.far_set;
        let chunk = off / self.chunk * self.near;
        let in_chunk = off % self.chunk;
        let mut stripe = chunk / self.raid_disks;
        let mut dev = chunk % self.raid_disks;
        if self.offset {
            stripe *= self.far;
        }
        let mut sector = in_chunk + stripe * self.chunk;
        for _ in 0..self.near {
            let mut d = dev;
            let mut s = sector;
            out.push((d as usize, s));
            for _ in 1..self.far {
                let set = d / self.far_set;
                d += self.near;
                if self.raid_disks % self.far_set != 0 && d > last_far_set_start {
                    d -= last_far_set_start;
                    d %= last_far_set_size;
                    d += last_far_set_start;
                } else {
                    d %= self.far_set;
                    d += self.far_set * set;
                }
                s += self.stride;
                out.push((d as usize, s));
            }
            dev += 1;
            if dev >= self.raid_disks {
                dev = 0;
                sector += self.chunk;
            }
        }
    }
}

// ---------------------------------------------------------------- RAID0

/// One strip zone of a RAID0 array (`struct strip_zone`), in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Where the zone ends in the array.
    pub end: u64,
    /// Where the zone starts on each of its devices.
    pub dev_start: u64,
    /// The devices (indexes into the device list), in order.
    pub devs: Vec<usize>,
}

/// The zones of a RAID0 array whose devices offer `sizes` (bytes, in device
/// order) with chunks of `chunk` bytes, and the size of the array.
/// `create_strip_zones`. `Err`: what makes the kernel refuse it.
pub fn raid0_zones(sizes: &[u64], chunk: u64) -> Result<Vec<Zone>, String> {
    if chunk == 0 || sizes.is_empty() {
        return Err("RAID0 needs a chunk size".into());
    }
    let rounded: Vec<u64> = sizes.iter().map(|s| s / chunk * chunk).collect();
    let mut uniq: Vec<u64> = Vec::new();
    for s in &rounded {
        if !uniq.contains(s) {
            uniq.push(*s);
        }
    }
    let n = rounded.len();
    let smallest = |devs: &[usize]| devs.iter().map(|&d| rounded[d]).min().unwrap_or(0);
    let all: Vec<usize> = (0..n).collect();
    let mut small = smallest(&all);
    let mut zones = vec![Zone { end: small * n as u64, dev_start: 0, devs: all }];
    let mut curr_end = zones[0].end;
    for _ in 1..uniq.len() {
        let dev_start = small;
        let devs: Vec<usize> = (0..n).filter(|&d| rounded[d] > dev_start).collect();
        if devs.is_empty() {
            return Err("RAID0 zones do not add up".into());
        }
        small = smallest(&devs);
        curr_end += (small - dev_start) * devs.len() as u64;
        zones.push(Zone { end: curr_end, dev_start, devs });
    }
    Ok(zones)
}

/// Where the byte at `off` of a RAID0 array is: (index into the zone's
/// device list resolved to the device, offset on it). `orig` selects the
/// original multi-zone layout (`RAID0_ORIG_LAYOUT`).
pub fn raid0_locate(zones: &[Zone], chunk: u64, orig: bool, off: u64) -> Option<(usize, u64)> {
    let zi = zones.iter().position(|z| off < z.end)?;
    let zone = &zones[zi];
    let rel = off - if zi > 0 { zones[zi - 1].end } else { 0 };
    let nb = zone.devs.len() as u64;
    let in_chunk = off % chunk;
    let chunk_no = if orig { off / chunk } else { rel / chunk };
    let in_dev = rel / (chunk * nb);
    let dev = zone.devs[(chunk_no % nb) as usize];
    Some((dev, in_dev * chunk + in_chunk + zone.dev_start))
}


// ---------------------------------------------------------------- P and Q

/// P and Q of the data columns `data` whose generator exponents are `exps`
/// (`P = xor D`, `Q = sum g^e D`).
pub fn raid6_syndrome(exps: &[u32], data: &[&[u8]], p: &mut [u8], q: &mut [u8]) {
    p.fill(0);
    q.fill(0);
    for (d, e) in data.iter().zip(exps) {
        xor_into(p, d);
        mul_acc(q, d, gf_pow2(*e));
    }
}

/// Fills the unknown columns (`None`, one or two of them) of a RAID6 stripe
/// from the others and P and/or Q. `false`: the stripe cannot be recovered
/// (too many columns unknown for what P and Q are present).
pub fn raid6_recover(exps: &[u32], data: &mut [Option<Vec<u8>>], p: Option<&[u8]>, q: Option<&[u8]>, len: usize) -> bool {
    let unknown: Vec<usize> = (0..data.len()).filter(|&i| data[i].is_none()).collect();
    let mut sum_p = vec![0u8; len];
    let mut sum_q = vec![0u8; len];
    for (i, col) in data.iter().enumerate() {
        if let Some(c) = col {
            if c.len() != len {
                return false;
            }
            xor_into(&mut sum_p, c);
            mul_acc(&mut sum_q, c, gf_pow2(exps[i]));
        }
    }
    match unknown.len() {
        0 => true,
        1 => {
            let x = unknown[0];
            if let Some(p) = p.filter(|p| p.len() == len) {
                xor_into(&mut sum_p, p);
                data[x] = Some(sum_p);
                true
            } else if let Some(q) = q.filter(|q| q.len() == len) {
                xor_into(&mut sum_q, q);
                mul_in_place(&mut sum_q, gf_inv(gf_pow2(exps[x])));
                data[x] = Some(sum_q);
                true
            } else {
                false
            }
        }
        2 => {
            let (Some(p), Some(q)) = (p.filter(|p| p.len() == len), q.filter(|q| q.len() == len)) else {
                return false;
            };
            let (x, y) = (unknown[0], unknown[1]);
            // sum_p ^ p = Dx ^ Dy ; sum_q ^ q = g^ex Dx ^ g^ey Dy
            xor_into(&mut sum_p, p);
            xor_into(&mut sum_q, q);
            let (gx, gy) = (gf_pow2(exps[x]), gf_pow2(exps[y]));
            let denom = gx ^ gy;
            if denom == 0 {
                return false;
            }
            // Dx = (Qxy ^ g^ey Pxy) / (g^ex ^ g^ey)
            let mut dx = sum_q;
            mul_acc(&mut dx, &sum_p, gy);
            mul_in_place(&mut dx, gf_inv(denom));
            let mut dy = sum_p;
            xor_into(&mut dy, &dx);
            data[x] = Some(dx);
            data[y] = Some(dy);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_known_answers() {
        // The powers of 2 modulo 0x11d, as in lib/raid6 (raid6_gfexp).
        let first = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1d, 0x3a, 0x74, 0xe8];
        for (i, v) in first.iter().enumerate() {
            assert_eq!(gf_pow2(i as u32), *v, "g^{i}");
        }
        assert_eq!(gf_pow2(254), 0x8e);
        assert_eq!(gf_pow2(255), 1);
        assert_eq!(gf_mul(0x80, 2), 0x1d);
        assert_eq!(gf_mul(0x53, gf_inv(0x53)), 1);
        for a in 1..=255u16 {
            assert_eq!(gf_mul(a as u8, gf_inv(a as u8)), 1);
        }
    }

    fn row(level: Level, layout: u32, disks: usize, stripe: u64) -> (Vec<usize>, usize, Option<usize>) {
        let nd = disks - level.parity();
        let mut data = Vec::new();
        let (mut p, mut q) = (0, None);
        for j in 0..nd as u64 {
            let pos = raid5_locate(level, layout, disks, stripe * nd as u64 + j).unwrap();
            assert_eq!(pos.stripe, stripe);
            data.push(pos.data);
            p = pos.p;
            q = pos.q;
        }
        (data, p, q)
    }

    #[test]
    fn raid5_layouts_known_answers() {
        // 4 devices, left-symmetric (the mdadm default).
        assert_eq!(row(Level::Raid5, alg::LEFT_SYMMETRIC, 4, 0), (vec![0, 1, 2], 3, None));
        assert_eq!(row(Level::Raid5, alg::LEFT_SYMMETRIC, 4, 1), (vec![3, 0, 1], 2, None));
        assert_eq!(row(Level::Raid5, alg::LEFT_SYMMETRIC, 4, 2), (vec![2, 3, 0], 1, None));
        assert_eq!(row(Level::Raid5, alg::LEFT_SYMMETRIC, 4, 3), (vec![1, 2, 3], 0, None));
        assert_eq!(row(Level::Raid5, alg::LEFT_SYMMETRIC, 4, 4), (vec![0, 1, 2], 3, None));
        // left-asymmetric: data keeps its places, parity walks left.
        assert_eq!(row(Level::Raid5, alg::LEFT_ASYMMETRIC, 4, 1), (vec![0, 1, 3], 2, None));
        assert_eq!(row(Level::Raid5, alg::LEFT_ASYMMETRIC, 4, 3), (vec![1, 2, 3], 0, None));
        // right-asymmetric: parity walks right from device 0.
        assert_eq!(row(Level::Raid5, alg::RIGHT_ASYMMETRIC, 4, 0), (vec![1, 2, 3], 0, None));
        assert_eq!(row(Level::Raid5, alg::RIGHT_ASYMMETRIC, 4, 1), (vec![0, 2, 3], 1, None));
        // right-symmetric
        assert_eq!(row(Level::Raid5, alg::RIGHT_SYMMETRIC, 4, 1), (vec![2, 3, 0], 1, None));
        // parity-0 / parity-n
        assert_eq!(row(Level::Raid5, alg::PARITY_0, 4, 7), (vec![1, 2, 3], 0, None));
        assert_eq!(row(Level::Raid5, alg::PARITY_N, 4, 7), (vec![0, 1, 2], 3, None));
        // RAID4: parity on the last device whatever the layout word is.
        assert_eq!(row(Level::Raid4, 0, 5, 9), (vec![0, 1, 2, 3], 4, None));
    }

    #[test]
    fn raid6_layouts_known_answers() {
        // 5 devices, left-symmetric (the mdadm default): P walks left and Q
        // sits on the device after it (wrapping); the expected rows below are
        // (data devices in order, P device, Q device).
        assert_eq!(row(Level::Raid6, alg::LEFT_SYMMETRIC, 5, 0), (vec![1, 2, 3], 4, Some(0)));
        assert_eq!(row(Level::Raid6, alg::LEFT_SYMMETRIC, 5, 1), (vec![0, 1, 2], 3, Some(4)));
        assert_eq!(row(Level::Raid6, alg::LEFT_SYMMETRIC, 5, 2), (vec![4, 0, 1], 2, Some(3)));
        // left-asymmetric: "Q D D D P" on stripe 0, "D D D P Q" on 1, "D D P Q D" on 2.
        assert_eq!(row(Level::Raid6, alg::LEFT_ASYMMETRIC, 5, 0), (vec![1, 2, 3], 4, Some(0)));
        assert_eq!(row(Level::Raid6, alg::LEFT_ASYMMETRIC, 5, 1), (vec![0, 1, 2], 3, Some(4)));
        assert_eq!(row(Level::Raid6, alg::LEFT_ASYMMETRIC, 5, 2), (vec![0, 1, 4], 2, Some(3)));
        // The "_6" layouts keep Q on the last device.
        assert_eq!(row(Level::Raid6, alg::LEFT_SYMMETRIC_6, 5, 0), (vec![0, 1, 2], 3, Some(4)));
        // parity-n
        assert_eq!(row(Level::Raid6, alg::PARITY_N, 5, 3), (vec![0, 1, 2], 3, Some(4)));
    }

    #[test]
    fn every_layout_places_each_device_once_per_stripe() {
        for (level, layouts) in [
            (Level::Raid5, vec![0u32, 1, 2, 3, 4, 5]),
            (Level::Raid6, vec![0, 1, 2, 3, 4, 5, 8, 9, 10, 16, 17, 18, 19, 20]),
        ] {
            for layout in layouts {
                for disks in 4..9usize {
                    for stripe in 0..20u64 {
                        let (data, p, q) = row(level, layout, disks, stripe);
                        let mut all = data.clone();
                        all.push(p);
                        all.extend(q);
                        all.sort_unstable();
                        let want: Vec<usize> = (0..disks).collect();
                        assert_eq!(all, want, "{level:?} layout {layout} disks {disks} stripe {stripe}");
                    }
                }
            }
        }
    }

    #[test]
    fn syndrome_order_follows_the_kernel() {
        // md layouts: the data starts after Q, going round.
        // 5 devices, P=3, Q=4 (Q last): D0 D1 D2 in device order.
        assert_eq!(syndrome_order(5, 3, 4, false), vec![(0, 0), (1, 1), (2, 2)]);
        // P=4, Q=0 (left-symmetric stripe 1 is P=3,Q=4; stripe 4 is P=0,Q=1).
        assert_eq!(syndrome_order(5, 0, 1, false), vec![(2, 0), (3, 1), (4, 2)]);
        // Q in the middle: starts at Q+1 and wraps.
        assert_eq!(syndrome_order(5, 2, 3, false), vec![(4, 0), (0, 1), (1, 2)]);
        // DDF: the exponent is the device number.
        assert_eq!(syndrome_order(5, 3, 4, true), vec![(0, 0), (1, 1), (2, 2)]);
        assert_eq!(syndrome_order(5, 0, 1, true), vec![(2, 2), (3, 3), (4, 4)]);
    }

    #[test]
    fn raid5_size_rounds_to_chunks() {
        // 100 MiB of 512 sectors + 7, chunk 1024 sectors, 4 devices: 3 data.
        let dev = 204_800 + 7;
        assert_eq!(raid5_size(Level::Raid5, dev, 1024, 4), 204_800 * 3 * 512);
        assert_eq!(raid5_size(Level::Raid6, dev, 1024, 4), 204_800 * 2 * 512);
    }

    #[test]
    fn raid10_near_two_on_four_devices() {
        // layout 0x102: 2 near copies, 1 far. Chunks go 0:(d0,d1) 1:(d2,d3) 2:(d0,d1) ...
        let g = R10Geo::new(0x102, 4, 1024, 2048 * 4).unwrap();
        let mut v = Vec::new();
        let c = g.chunk;
        g.locate(0, &mut v);
        assert_eq!(v, vec![(0, 0), (1, 0)]);
        g.locate(c + 5, &mut v);
        assert_eq!(v, vec![(2, 5), (3, 5)]);
        g.locate(2 * c, &mut v);
        assert_eq!(v, vec![(0, c), (1, c)]);
        // Half of the raw space is the array.
        assert_eq!(g.size(), 4 * g.dev_bytes / 2);
    }

    #[test]
    fn raid10_near_two_on_three_devices_wraps_rows() {
        let g = R10Geo::new(0x102, 3, 1024, 3 * 2048).unwrap();
        let c = g.chunk;
        let mut v = Vec::new();
        // chunk 0 -> d0,d1 ; chunk 1 -> d2,d0 (next row) ; chunk 2 -> d1,d2
        g.locate(c, &mut v);
        assert_eq!(v, vec![(2, 0), (0, c)]);
        g.locate(2 * c, &mut v);
        assert_eq!(v, vec![(1, c), (2, c)]);
    }

    #[test]
    fn raid10_far_two_on_four_devices() {
        // layout 0x201: 1 near, 2 far. The second copy is on the next device,
        // half way down.
        let g = R10Geo::new(0x201, 4, 1024, 4096).unwrap();
        let mut v = Vec::new();
        g.locate(0, &mut v);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], (0, 0));
        assert_eq!(v[1].0, 1);
        assert_eq!(v[1].1, g.stride);
        assert_eq!(g.stride, g.dev_bytes / 2);
        // chunk 1 -> d1 and d2
        g.locate(g.chunk, &mut v);
        assert_eq!((v[0].0, v[1].0), (1, 2));
    }

    #[test]
    fn raid10_offset_two_on_three_devices() {
        // layout 0x10201: far_offset, the copy sits one chunk further down
        // the next device.
        let g = R10Geo::new(0x10201, 3, 1024, 3 * 2048).unwrap();
        let c = g.chunk;
        let mut v = Vec::new();
        g.locate(0, &mut v);
        assert_eq!(v, vec![(0, 0), (1, c)]);
        // chunk 1 is next to it on device 1, its copy on device 2 one chunk down.
        g.locate(c, &mut v);
        assert_eq!(v, vec![(1, 0), (2, c)]);
        // the second row of chunks starts two chunks down (copies in between).
        g.locate(3 * c, &mut v);
        assert_eq!(v, vec![(0, 2 * c), (1, 3 * c)]);
    }

    #[test]
    fn raid10_refuses_what_the_kernel_refuses() {
        assert!(R10Geo::new(0x102, 4, 3, 4096).is_none());
        assert!(R10Geo::new(0x102, 4, 4, 4096).is_none());
        assert!(R10Geo::new(0x0, 4, 1024, 4096).is_none());
        assert!(R10Geo::new(0x302, 4, 1024, 4096).is_none());
        assert!(R10Geo::new(1 << 19, 4, 1024, 4096).is_none());
    }

    #[test]
    fn raid0_single_zone() {
        let sizes = [4096 * 512, 4096 * 512];
        let z = raid0_zones(&sizes, 512 * 128).unwrap();
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].end, 2 * 4096 * 512);
        let c = 512 * 128;
        assert_eq!(raid0_locate(&z, c, true, 0), Some((0, 0)));
        assert_eq!(raid0_locate(&z, c, true, c), Some((1, 0)));
        assert_eq!(raid0_locate(&z, c, true, 2 * c + 3), Some((0, c + 3)));
        assert_eq!(raid0_locate(&z, c, true, z[0].end), None);
    }

    #[test]
    fn raid0_two_zones() {
        // Devices of 4, 4 and 8 chunks.
        let c = 512u64 * 64;
        let z = raid0_zones(&[4 * c, 8 * c, 4 * c], c).unwrap();
        assert_eq!(z.len(), 2);
        assert_eq!(z[0].end, 12 * c);
        assert_eq!(z[1].dev_start, 4 * c);
        assert_eq!(z[1].devs, vec![1]);
        assert_eq!(z[1].end, 16 * c);
        // Zone 1 is device 1 alone, whichever layout.
        assert_eq!(raid0_locate(&z, c, true, 12 * c), Some((1, 4 * c)));
        assert_eq!(raid0_locate(&z, c, false, 15 * c + 1), Some((1, 7 * c + 1)));
        // Zone 0, chunk 4: device 1, row 1.
        assert_eq!(raid0_locate(&z, c, true, 4 * c), Some((1, c)));
    }

    #[test]
    fn raid0_orig_and_alt_layouts_differ_in_the_second_zone() {
        // Devices of 3, 5 and 5 chunks: zone 0 is 9 chunks (3 devices), zone 1
        // is 4 chunks on devices 1 and 2. The first chunk of zone 1 is chunk 9
        // of the array: the original layout goes on by the absolute chunk
        // number (9 % 2 = the second device of the zone), the alternative one
        // restarts at the first device of the zone.
        let c = 512u64 * 64;
        let z2 = raid0_zones(&[3 * c, 5 * c, 5 * c], c).unwrap();
        assert_eq!(z2[1].devs, vec![1, 2]);
        assert_eq!(raid0_locate(&z2, c, true, 9 * c), Some((2, 3 * c)));
        assert_eq!(raid0_locate(&z2, c, false, 9 * c), Some((1, 3 * c)));
    }

    #[test]
    fn raid6_recovers_one_or_two_columns() {
        let len = 37;
        let exps: Vec<u32> = (0..5).collect();
        let cols: Vec<Vec<u8>> = (0..5u32)
            .map(|c| (0..len).map(|i| (i as u32 * 31 + c * 77 + 5) as u8).collect())
            .collect();
        let refs: Vec<&[u8]> = cols.iter().map(|c| c.as_slice()).collect();
        let (mut p, mut q) = (vec![0u8; len], vec![0u8; len]);
        raid6_syndrome(&exps, &refs, &mut p, &mut q);
        // The first byte of Q by hand for a single column: Q = g^e * D.
        let one = [cols[2].as_slice()];
        let (mut p1, mut q1) = (vec![0u8; len], vec![0u8; len]);
        raid6_syndrome(&[2], &one, &mut p1, &mut q1);
        assert_eq!(p1, cols[2]);
        assert_eq!(q1[3], gf_mul(4, cols[2][3]));
        for x in 0..5 {
            // one column, from P
            let mut d: Vec<Option<Vec<u8>>> = cols.iter().cloned().map(Some).collect();
            d[x] = None;
            assert!(raid6_recover(&exps, &mut d, Some(&p), None, len));
            assert_eq!(d[x].as_ref(), Some(&cols[x]), "P only, column {x}");
            // one column, from Q
            let mut d: Vec<Option<Vec<u8>>> = cols.iter().cloned().map(Some).collect();
            d[x] = None;
            assert!(raid6_recover(&exps, &mut d, None, Some(&q), len));
            assert_eq!(d[x].as_ref(), Some(&cols[x]), "Q only, column {x}");
            for y in x + 1..5 {
                let mut d: Vec<Option<Vec<u8>>> = cols.iter().cloned().map(Some).collect();
                d[x] = None;
                d[y] = None;
                assert!(raid6_recover(&exps, &mut d, Some(&p), Some(&q), len));
                assert_eq!(d[x].as_ref(), Some(&cols[x]), "columns {x},{y}");
                assert_eq!(d[y].as_ref(), Some(&cols[y]), "columns {x},{y}");
                // two columns need both P and Q
                let mut d: Vec<Option<Vec<u8>>> = cols.iter().cloned().map(Some).collect();
                d[x] = None;
                d[y] = None;
                assert!(!raid6_recover(&exps, &mut d, Some(&p), None, len));
            }
        }
    }
}
