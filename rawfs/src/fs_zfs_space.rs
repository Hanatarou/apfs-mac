//! fs_zfs_space — space maps and the allocator of the writer.
//!
//! The allocated space of the (single) top-level vdev is rebuilt from the
//! metaslab space maps and, with the log_spacemap feature, from the log
//! space maps whose txg is at or after each metaslab's unflushed txg. New
//! blocks come from space that is free in that map and was not freed in the
//! same transaction (the previous txg still references it).

use std::collections::BTreeMap;

use super::dmu::{self, Objset, Zap};
use super::pool::{Pool, corrupt, r64};
use crate::fs_core::Result;

/// A set of disjoint byte ranges [start, end).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ranges(pub BTreeMap<u64, u64>);

impl Ranges {
    pub fn add(&mut self, mut s: u64, mut e: u64) {
        if s >= e {
            return;
        }
        // Merge with every range touching [s, e).
        let touching: Vec<(u64, u64)> = self
            .0
            .range(..=e)
            .rev()
            .take_while(|(_, end)| **end >= s)
            .map(|(&a, &b)| (a, b))
            .collect();
        for (a, b) in touching {
            self.0.remove(&a);
            s = s.min(a);
            e = e.max(b);
        }
        self.0.insert(s, e);
    }

    pub fn remove(&mut self, s: u64, e: u64) {
        if s >= e {
            return;
        }
        let over: Vec<(u64, u64)> = self
            .0
            .range(..e)
            .rev()
            .take_while(|(_, end)| **end > s)
            .map(|(&a, &b)| (a, b))
            .collect();
        for (a, b) in over {
            self.0.remove(&a);
            if a < s {
                self.0.insert(a, s);
            }
            if b > e {
                self.0.insert(e, b);
            }
        }
    }

    /// The part of the set inside [s, e).
    pub fn clip(&self, s: u64, e: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let first = self.0.range(..=s).next_back().map(|(&a, _)| a).unwrap_or(s);
        for (&a, &b) in self.0.range(first..e) {
            let (a, b) = (a.max(s), b.min(e));
            if a < b {
                out.push((a, b));
            }
        }
        out
    }
}

/// One decoded space map entry.
#[derive(Clone, Copy, Debug)]
pub struct SmEntry {
    pub free: bool,
    pub vdev: Option<u64>,
    /// In bytes, relative to the map start.
    pub offset: u64,
    pub run: u64,
}

/// Decodes the entries of a space map (`words` = its data, `shift` = the
/// unit of offsets and runs).
pub fn decode_sm(data: &[u8], len: u64, shift: u32) -> Result<Vec<SmEntry>> {
    let n = (len as usize / 8).min(data.len() / 8);
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let w = r64(data, i * 8, false);
        i += 1;
        match w >> 62 {
            2 => {} // debug entry
            3 => {
                if i >= n {
                    return Err(corrupt("space map ends inside a two-word entry"));
                }
                let w2 = r64(data, i * 8, false);
                i += 1;
                out.push(SmEntry {
                    free: w2 >> 63 != 0,
                    vdev: Some(w & 0xff_ffff),
                    offset: (w2 & !(1 << 63)) << shift,
                    run: (((w >> 24) & ((1 << 36) - 1)) + 1) << shift,
                });
            }
            _ => out.push(SmEntry {
                free: (w >> 15) & 1 != 0,
                vdev: None,
                offset: ((w >> 16) & ((1 << 47) - 1)) << shift,
                run: ((w & 0x7fff) + 1) << shift,
            }),
        }
    }
    Ok(out)
}

/// The on-disk header of a space map object.
#[derive(Clone, Debug, Default)]
pub struct SmPhys {
    pub length: u64,
}

pub fn read_sm(pool: &Pool, mos: &Objset, obj: u64) -> Result<(SmPhys, Vec<u8>)> {
    let dn = mos.dnode(pool, obj)?;
    if dn.ty != dmu::ot::SPACE_MAP {
        return Err(corrupt(format!("object {obj} is not a space map")));
    }
    let b = dn.bonus();
    if b.len() < 24 {
        return Err(corrupt("space map header too short"));
    }
    let ph = SmPhys {
        length: r64(b, 8, dn.be),
    };
    if ph.length > 1 << 32 {
        return Err(corrupt("space map too long"));
    }
    let mut data = vec![0u8; ph.length as usize];
    dmu::read_data(pool, &dn, 0, &mut data)?;
    Ok((ph, data))
}

/// The space state of the top-level vdev.
#[derive(Clone, Debug)]
pub struct Space {
    pub vdev: u64,
    pub ashift: u32,
    pub ms_shift: u32,
    pub ms_count: u64,
    pub ms_array: u64,
    /// Space map object of each metaslab (0 = none yet).
    pub ms_sm: Vec<u64>,
    pub allocated: Ranges,
    /// Log space map mode: the ZAP of log space maps (txg -> object).
    pub log_zap: Option<u64>,
    /// Per-metaslab unflushed txg and the object holding them.
    pub unflushed: Vec<u64>,
    pub unflushed_obj: u64,
    /// 0 normal, 1 special, 2 dedup, 3 log (`allocation_bias`).
    pub class_kind: u8,
    /// dRAID: metaslabs start at a multiple of the group size (1 elsewhere).
    pub ms_align: u64,
}

impl Space {
    /// Where metaslab `ms` really starts and how long it is
    /// (`vdev_draid_metaslab_init` aligns the start up to the group size
    /// and cuts the size to whole groups).
    pub fn ms_bounds(&self, ms: u64) -> (u64, u64) {
        let nominal = ms << self.ms_shift;
        let size = 1u64 << self.ms_shift;
        if self.ms_align <= 1 {
            return (nominal, size);
        }
        let start = nominal.div_ceil(self.ms_align) * self.ms_align;
        let len = (size - (start - nominal)) / self.ms_align * self.ms_align;
        (start, len)
    }

    /// The space of every top-level vdev that takes data (log devices
    /// do not), in vdev order.
    pub fn load_all(pool: &Pool, mos: &Objset, log_zap: Option<u64>) -> Result<Vec<Space>> {
        let mut v = Vec::new();
        for top in pool.tops.iter().flatten().filter(|t| !t.is_log) {
            v.push(Space::load_top(pool, mos, log_zap, top)?);
        }
        Ok(v)
    }

    fn load_top(
        pool: &Pool,
        mos: &Objset,
        log_zap: Option<u64>,
        top: &super::pool::TopVdev,
    ) -> Result<Space> {
        if top.ms_shift == 0 || top.ms_shift > 40 || top.ms_array == 0 {
            return Err(corrupt("top-level vdev without metaslabs"));
        }
        let ms_count = top.asize >> top.ms_shift;
        let arr_dn = mos.dnode(pool, top.ms_array)?;
        let arr = dmu::read_all(pool, &arr_dn, 1 << 24)?;
        let mut ms_sm = Vec::new();
        for i in 0..ms_count as usize {
            ms_sm.push(if (i + 1) * 8 <= arr.len() {
                r64(&arr, i * 8, arr_dn.be)
            } else {
                0
            });
        }
        let top_zap = vdev_top_zap(pool, mos, top.id);
        let mut unflushed = vec![0u64; ms_count as usize];
        let mut unflushed_obj = 0;
        let mut class_kind = 0u8;
        if top_zap != 0 {
            if let Some(e) = Zap::open_obj(pool, mos, top_zap)?
                .lookup(b"org.zfsonlinux:allocation_bias")?
            {
                let name = e.bytes.split(|&c| c == 0).next().unwrap_or(&[]);
                class_kind = match name {
                    b"special" => 1,
                    b"dedup" => 2,
                    b"log" => 3,
                    _ => 0,
                };
            }
            if let Some(o) = Zap::open_obj(pool, mos, top_zap)?
                .lookup_u64("com.delphix:ms_unflushed_phys_txgs")?
            {
                unflushed_obj = o;
                let dn = mos.dnode(pool, o)?;
                let d = dmu::read_all(pool, &dn, 1 << 24)?;
                for (i, u) in unflushed.iter_mut().enumerate() {
                    if (i + 1) * 8 <= d.len() {
                        *u = r64(&d, i * 8, dn.be);
                    }
                }
            }
        }
        let mut allocated = Ranges::default();
        for (i, &obj) in ms_sm.iter().enumerate() {
            if obj == 0 {
                continue;
            }
            let (ph, data) = read_sm(pool, mos, obj)?;
            let start = ms_align_start(top, i as u64);
            for e in decode_sm(&data, ph.length, top.ashift)? {
                let (s, en) = (start + e.offset, start + e.offset + e.run);
                if e.free {
                    allocated.remove(s, en);
                } else {
                    allocated.add(s, en);
                }
            }
        }
        let mut logs = Vec::new();
        if let Some(z) = log_zap {
            for e in Zap::open_obj(pool, mos, z)?.entries()? {
                let txg = u64::from_str_radix(&e.name_str(), 16)
                    .map_err(|_| corrupt("bad log space map key"))?;
                logs.push((txg, e.first()));
            }
            logs.sort_unstable();
            for &(txg, obj) in &logs {
                let (ph, data) = read_sm(pool, mos, obj)?;
                for e in decode_sm(&data, ph.length, 9)? {
                    if e.vdev.unwrap_or(top.id) != top.id {
                        continue;
                    }
                    let ms = (e.offset >> top.ms_shift) as usize;
                    if ms >= unflushed.len() || txg < unflushed[ms] {
                        continue;
                    }
                    if e.free {
                        allocated.remove(e.offset, e.offset + e.run);
                    } else {
                        allocated.add(e.offset, e.offset + e.run);
                    }
                }
            }
        }
        Ok(Space {
            vdev: top.id,
            ashift: top.ashift,
            ms_shift: top.ms_shift,
            ms_count,
            ms_array: top.ms_array,
            ms_sm,
            allocated,
            log_zap,
            unflushed,
            unflushed_obj,
            class_kind,
            ms_align: ms_align_of(top),
        })
    }

}

/// The alignment of a dRAID vdev's metaslab starts (1 for other vdevs).
fn ms_align_of(top: &super::pool::TopVdev) -> u64 {
    match &top.tree {
        super::pool::Vdev::Draid { cfg, .. } => cfg.groupwidth << top.ashift,
        _ => 1,
    }
}

fn ms_align_start(top: &super::pool::TopVdev, i: u64) -> u64 {
    let a = ms_align_of(top);
    let nominal = i << top.ms_shift;
    if a <= 1 { nominal } else { nominal.div_ceil(a) * a }
}

/// The per-vdev ZAP of the top-level vdev (from its label config).
fn find_zap_top(n: &super::nvlist::NvList, want: u64) -> Option<u64> {
    // The root's children are the top-level vdevs.
    n.lists("children")?
        .iter()
        .find(|c| c.u64("id") == Some(want))?
        .u64("com.delphix:vdev_zap_top")
}

pub fn vdev_top_zap(pool: &Pool, mos: &Objset, id: u64) -> u64 {
    // The pool configuration kept in the MOS is the current one; the label
    // copy can predate the per-vdev ZAPs.
    let from_mos = (|| -> Option<u64> {
        let obj = Zap::open_obj(pool, mos, 1)
            .ok()?
            .lookup_u64("config")
            .ok()??;
        let dn = mos.dnode(pool, obj).ok()?;
        let data = dmu::read_all(pool, &dn, 1 << 22).ok()?;
        let cfg = super::nvlist::decode(&data).ok()?;
        find_zap_top(cfg.list("vdev_tree")?, id)
    })();
    if let Some(z) = from_mos {
        return z;
    }
    for m in &pool.members {
        if let Some(t) = m.label.list("vdev_tree") {
            if let Some(z) = find_zap_top(t, id) {
                return z;
            }
        }
    }
    0
}

/// Encodes entries the way `space_map_write` does: a debug entry, then the
/// ranges (one-word entries unless `two_words`), never letting a two-word
/// entry straddle a block. `cur_len` is the map's current length; returns
/// the words to append.
pub fn encode_entries(
    cur_len: u64,
    blksz: u64,
    ranges: &[(u64, u64)],
    free: bool,
    shift: u32,
    two_words: bool,
    vdev: u64,
    txg: u64,
    pass: u64,
) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    let per_block = blksz / 8;
    let pos = |out: &Vec<u64>| (cur_len / 8 + out.len() as u64) % per_block;
    // Debug entry: prefix 2, action, sync pass, txg.
    out.push(
        (2u64 << 62) | ((free as u64) << 60) | ((pass & 0x3ff) << 50) | (txg & ((1 << 50) - 1)),
    );
    for &(s, e) in ranges {
        let mut start = s >> shift;
        let mut size = (e - s) >> shift;
        let run_max = if two_words { 1u64 << 36 } else { 1u64 << 15 };
        while size != 0 {
            if two_words && pos(&out) == per_block - 1 {
                out.push(2u64 << 62);
                continue;
            }
            let run = size.min(run_max);
            if two_words {
                out.push((3u64 << 62) | ((run - 1) << 24) | (vdev & 0xff_ffff));
                out.push(((free as u64) << 63) | start);
            } else {
                out.push((start << 16) | ((free as u64) << 15) | (run - 1));
            }
            start += run;
            size -= run;
        }
    }
    out
}

/// The histogram of free segments of one metaslab: bucket i counts the
/// segments of 2^(i+shift) to 2^(i+shift+1) - 1 bytes.
pub fn histogram(free: &[(u64, u64)], shift: u32) -> [u64; 32] {
    let mut h = [0u64; 32];
    for &(s, e) in free {
        let len = e - s;
        if len == 0 {
            continue;
        }
        let b = (63 - len.leading_zeros()) as i64 - shift as i64;
        let idx = b.clamp(0, 31) as usize;
        h[idx] += 1;
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zfs_space_map_entries_round_trip() {
        let ranges = vec![
            (0u64, 4096u64),
            (1 << 20, (1 << 20) + (300 << 20)),
            (5 << 30, (5 << 30) + 512),
        ];
        for two in [false, true] {
            // Start near a block end so a two-word entry would straddle.
            let start_len = (1 << 14) - 16;
            let words = encode_entries(start_len, 1 << 14, &ranges, true, 9, two, 3, 77, 1);
            let mut data = vec![0u8; start_len as usize];
            for w in &words {
                data.extend_from_slice(&w.to_le_bytes());
            }
            let e = decode_sm(&data[start_len as usize..], words.len() as u64 * 8, 9).unwrap();
            let mut got = Ranges::default();
            for x in &e {
                assert!(x.free);
                if two {
                    assert_eq!(x.vdev, Some(3));
                }
                got.add(x.offset, x.offset + x.run);
            }
            let mut want = Ranges::default();
            for &(s, en) in &ranges {
                want.add(s, en);
            }
            assert_eq!(got, want, "two-word: {two}");
        }
    }
}
