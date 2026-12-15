//! Cylinder groups and allocation.
//!
//! A cylinder group block holds the inode bitmap, the fragment bitmap
//! (1 = free), and what is derived from it: the free counts, the
//! fragment-run summary (`cg_frsum`) and the cluster map and summary. The
//! writer only flips bits; before a group is written everything derived is
//! recomputed from its bitmaps exactly as `fsck_ffs` pass 5 does, so the
//! accounting is right by construction.

use super::UfsFs;
use super::rot::Rot;
use super::sb::{CK_CYLGRP, Endian, Super};
use crate::fs_core::{FsError, Result};

pub const CG_MAGIC: u32 = 0x0009_0255;
const OLD_BTOTOFF: usize = 84;
const OLD_BOFF: usize = 88;
// struct ocg (4.2BSD / 4.3BSD cylinder group block): fixed places
const OCG_BTOT: usize = 84;
const OCG_B: usize = 212;
const OCG_IUSED: usize = 724;
const OCG_MAGIC: usize = 980;
const OCG_FREE: usize = 984;

// struct cg offsets
const MAGIC: usize = 4;
const OLD_TIME: usize = 8;
const CGX: usize = 12;
const NDBLK: usize = 20;
const CS: usize = 24;
const ROTOR: usize = 40;
const FROTOR: usize = 44;
const IROTOR: usize = 48;
const FRSUM: usize = 52;
const IUSEDOFF: usize = 92;
const FREEOFF: usize = 96;
const CLUSTERSUMOFF: usize = 104;
const CLUSTEROFF: usize = 108;
const NCLUSTERBLKS: usize = 112;
const INITEDIBLK: usize = 120;
const CKHASH: usize = 132;
const TIME: usize = 136;

/// One cylinder group block.
#[derive(Clone)]
pub struct Cg {
    pub raw: Vec<u8>,
    e: Endian,
    pub ndblk: u64,
    iused: usize,
    free: usize,
    clustersum: usize,
    cluster: usize,
    nclusterblks: u64,
    /// Rotational counters kept in this group: geometry, offset of
    /// `cg_btot`, of `cg_b` and where the region ends.
    rotc: Option<(Rot, usize, usize, usize)>,
}

impl Cg {
    /// Checks a group block read from disk.
    pub fn parse(sb: &Super, c: u64, raw: Vec<u8>, verify_hash: bool) -> Result<Cg> {
        let e = sb.e;
        let bad = |m: &str| Err(FsError::Corrupt(format!("cylinder group {c}: {m}")));
        let ocg = e.g32(&raw, MAGIC) != CG_MAGIC;
        if ocg
            && (sb.ufs2
                || !sb.old_fields
                || raw.len() < OCG_FREE
                || e.g32(&raw, OCG_MAGIC) != CG_MAGIC)
        {
            return bad("bad magic");
        }
        if u64::from(e.g32(&raw, CGX)) != c {
            return bad("wrong group number");
        }
        if verify_hash && sb.metackhash() & CK_CYLGRP != 0 {
            if !e.crc_ok(&raw, CKHASH) {
                return bad("check-hash mismatch");
            }
        }
        let ndblk = u64::from(e.g32(&raw, NDBLK));
        let (iused, free) = if ocg {
            (OCG_IUSED, OCG_FREE)
        } else {
            (e.g32(&raw, IUSEDOFF) as usize, e.g32(&raw, FREEOFF) as usize)
        };
        let len = raw.len();
        let expect_nd = sb.fpg.min(sb.size - sb.cgbase(c));
        if ndblk != expect_nd {
            return bad("wrong data block count");
        }
        if iused + (sb.ipg as usize).div_ceil(8) > len || free + (sb.fpg as usize).div_ceil(8) > len
        {
            return bad("bitmaps outside the group block");
        }
        if ocg && (iused + (sb.ipg as usize).div_ceil(8) > free || sb.contigsumsize > 0) {
            return bad("the inode map of a 4.2BSD group does not fit");
        }
        let mut rotc = None;
        if let Some(r) = &sb.rot {
            let r = match r {
                Ok(r) => r,
                Err(m) => return bad(&format!("rotational geometry: {m}")),
            };
            let (bt, bo, end) = if ocg {
                (OCG_BTOT, OCG_B, OCG_IUSED)
            } else {
                (
                    e.g32(&raw, OLD_BTOTOFF) as usize,
                    e.g32(&raw, OLD_BOFF) as usize,
                    iused,
                )
            };
            let cpg = r.cpg as usize;
            let nrpos = r.nrpos as usize;
            if bt < 124
                || bt.saturating_add(cpg * 4) > bo
                || bo.saturating_add(cpg * nrpos * 2) > end
                || end > len
                || (ocg && nrpos != 8)
                || !r.fits(ndblk, sb.frag)
            {
                return bad("the rotational summary tables do not fit the group");
            }
            rotc = Some((r.clone(), bt, bo, end));
        }
        let (mut clustersum, mut cluster, mut nclusterblks) = (0, 0, 0);
        if sb.contigsumsize > 0 {
            clustersum = e.g32(&raw, CLUSTERSUMOFF) as usize;
            cluster = e.g32(&raw, CLUSTEROFF) as usize;
            nclusterblks = u64::from(e.g32(&raw, NCLUSTERBLKS));
            if nclusterblks != ndblk / sb.frag
                || clustersum + (sb.contigsumsize as usize + 1) * 4 > len
                || cluster + (nclusterblks as usize).div_ceil(8) > len
            {
                return bad("bad cluster maps");
            }
        }
        Ok(Cg {
            raw,
            e,
            ndblk,
            iused,
            free,
            clustersum,
            cluster,
            nclusterblks,
            rotc,
        })
    }

    pub fn cs(&self) -> [i32; 4] {
        let mut v = [0i32; 4];
        for (i, x) in v.iter_mut().enumerate() {
            *x = self.e.gi32(&self.raw, CS + 4 * i);
        }
        v
    }
    fn set_cs(&mut self, v: [i32; 4]) {
        for (i, x) in v.iter().enumerate() {
            let e = self.e;
            e.p32(&mut self.raw, CS + 4 * i, *x as u32);
        }
    }
    pub fn add_ndir(&mut self, d: i32) {
        let mut cs = self.cs();
        cs[0] += d;
        self.set_cs(cs);
    }
    fn get(&self, o: usize) -> u32 {
        self.e.g32(&self.raw, o)
    }
    fn put(&mut self, o: usize, v: u32) {
        let e = self.e;
        e.p32(&mut self.raw, o, v)
    }

    pub fn inode_used(&self, i: u64) -> bool {
        self.raw[self.iused + (i / 8) as usize] & (1 << (i % 8)) != 0
    }
    pub fn set_inode_used(&mut self, i: u64, used: bool) {
        let b = &mut self.raw[self.iused + (i / 8) as usize];
        if used {
            *b |= 1 << (i % 8);
        } else {
            *b &= !(1 << (i % 8));
        }
    }
    /// Whether fragment `f` (relative to the group start) is free.
    pub fn frag_free(&self, f: u64) -> bool {
        f < self.ndblk && self.raw[self.free + (f / 8) as usize] & (1 << (f % 8)) != 0
    }
    pub fn set_frag_free(&mut self, f: u64, free: bool) {
        let b = &mut self.raw[self.free + (f / 8) as usize];
        if free {
            *b |= 1 << (f % 8);
        } else {
            *b &= !(1 << (f % 8));
        }
    }
    pub fn initediblk(&self) -> u64 {
        u64::from(self.get(INITEDIBLK))
    }
    pub fn set_initediblk(&mut self, v: u64) {
        self.put(INITEDIBLK, v as u32)
    }
    pub fn irotor(&self) -> u64 {
        u64::from(self.get(IROTOR))
    }
    pub fn set_irotor(&mut self, v: u64) {
        self.put(IROTOR, v as u32)
    }
    pub fn rotor(&self) -> u64 {
        u64::from(self.get(ROTOR))
    }
    pub fn set_rotor(&mut self, v: u64) {
        self.put(ROTOR, v as u32)
    }
    pub fn set_frotor(&mut self, v: u64) {
        self.put(FROTOR, v as u32)
    }

    /// Recomputes free counts, fragment summary and cluster maps from the
    /// bitmaps (fsck_ffs pass 5), keeping the directory count.
    pub fn recompute(&mut self, sb: &Super) {
        let frag = sb.frag;
        let mut nbfree = 0i32;
        let mut nffree = 0i32;
        let mut frsum = [0i32; 8];
        let mut cluster_bits = vec![false; self.nclusterblks as usize];
        let mut i = 0u64;
        while i < self.ndblk {
            let mut free = 0;
            for j in 0..frag {
                if self.frag_free(i + j) {
                    free += 1;
                }
            }
            if free == frag {
                nbfree += 1;
                if ((i / frag) as usize) < cluster_bits.len() {
                    cluster_bits[(i / frag) as usize] = true;
                }
            } else if free > 0 {
                nffree += free as i32;
                // maximal runs of free fragments inside the block
                let mut run = 0usize;
                for j in 0..=frag {
                    if j < frag && self.frag_free(i + j) {
                        run += 1;
                    } else {
                        if run > 0 {
                            frsum[run] += 1;
                        }
                        run = 0;
                    }
                }
            }
            i += frag;
        }
        let mut used = 0i32;
        for k in 0..sb.ipg {
            if self.inode_used(k) {
                used += 1;
            }
        }
        let mut cs = self.cs();
        cs[1] = nbfree;
        cs[2] = sb.ipg as i32 - used;
        cs[3] = nffree;
        self.set_cs(cs);
        for (k, v) in frsum.iter().enumerate() {
            self.put(FRSUM + 4 * k, *v as u32);
        }
        if let Some((r, bt, bo, end)) = self.rotc.clone() {
            // Old rotational summaries, as pass 5 of fsck_ffs counts them:
            // every wholly free block raises its cylinder's total and the
            // counter of its rotational position.
            self.raw[bt..end].fill(0);
            let e = self.e;
            let mut i = 0u64;
            while i < self.ndblk {
                if (0..frag).all(|j| self.frag_free(i + j)) {
                    let cyl = r.cylno(i) as usize;
                    let at = bt + cyl * 4;
                    let pos = bo + (cyl * r.nrpos as usize + r.rpos(i) as usize) * 2;
                    if at + 4 <= bo && pos + 2 <= end {
                        let n = e.g32(&self.raw, at).wrapping_add(1);
                        e.p32(&mut self.raw, at, n);
                        let m = e.g16(&self.raw, pos).wrapping_add(1);
                        e.p16(&mut self.raw, pos, m);
                    }
                }
                i += frag;
            }
        }
        if sb.contigsumsize > 0 {
            let max = sb.contigsumsize as usize;
            let mut sum = vec![0u32; max + 1];
            let mut run = 0usize;
            for (k, &f) in cluster_bits.iter().enumerate() {
                let b = &mut self.raw[self.cluster + k / 8];
                if f {
                    *b |= 1 << (k % 8);
                    run += 1;
                } else {
                    *b &= !(1 << (k % 8));
                    if run > 0 {
                        sum[run.min(max)] += 1;
                    }
                    run = 0;
                }
            }
            if run > 0 {
                sum[run.min(max)] += 1;
            }
            // Entry 0 is never used: it overlaps the end of the block map.
            for (k, v) in sum.iter().enumerate().skip(1) {
                self.put(self.clustersum + 4 * k, *v);
            }
        }
    }

    /// Stamps the time and check-hash and returns the block to write.
    pub fn seal(&mut self, sb: &Super, now: u64) -> Vec<u8> {
        if sb.ufs2 {
            let e = self.e;
            e.p64(&mut self.raw, TIME, now);
        } else {
            self.put(OLD_TIME, now as u32);
        }
        if sb.metackhash() & CK_CYLGRP != 0 {
            let e = self.e;
            e.seal_crc(&mut self.raw, CKHASH);
        }
        self.raw.clone()
    }
}

/// A contiguous piece of allocated space, in fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub addr: u64,
    pub frags: u64,
}

impl UfsFs {
    /// The group, read on first use.
    pub(super) fn cg(&mut self, c: u64) -> Result<&mut Cg> {
        if !self.cgs.contains_key(&c) {
            let mut raw = vec![0u8; self.sb.cgsize as usize];
            self.read_at(self.sb.cgtod(c) * self.sb.fsize, &mut raw)?;
            let g = Cg::parse(&self.sb, c, raw, true)?;
            // The group and the summary area must agree before anything is
            // changed; otherwise the volume needs fsck first.
            let mut check = g.clone();
            check.recompute(&self.sb);
            if check.cs() != g.cs() || check.cs() != self.cs[c as usize] {
                return Err(FsError::Dirty(format!(
                    "cylinder group {c} counts disagree with its bitmaps ({:?} {:?} {:?}); run fsck_ffs",
                    check.cs(),
                    g.cs(),
                    self.cs[c as usize]
                )));
            }
            if let Some(at) = check.raw.iter().zip(&g.raw).position(|(a, b)| a != b) {
                return Err(FsError::Dirty(format!(
                    "cylinder group {c} summaries disagree with its bitmaps (byte {at}); run fsck_ffs"
                )));
            }
            self.cgs.insert(c, g);
        }
        Ok(self.cgs.get_mut(&c).unwrap())
    }

    fn touch_cg(&mut self, c: u64) {
        self.dirty_cgs.insert(c, ());
    }

    /// Fragments that must stay free (FreeBSD's minfree reserve).
    fn reserve(&self) -> i64 {
        (self.sb.dsize as i64) * i64::from(self.sb.g32(super::sb::MINFREE) as i32) / 100
    }

    /// Free fragments left above the reserve.
    pub(super) fn free_frags_left(&self) -> i64 {
        let frag = self.sb.frag as i64;
        let free: i64 = self
            .cs
            .iter()
            .map(|c| i64::from(c[1]) * frag + i64::from(c[3]))
            .sum();
        free - self.reserve()
    }

    /// Refuses up front when `frags` more fragments would not fit.
    pub(super) fn check_space(&self, frags: u64) -> Result<()> {
        if (frags as i64) > self.free_frags_left() {
            return Err(FsError::WriteRefused(format!(
                "not enough free space on the volume ({} KiB needed)",
                frags * self.sb.fsize / 1024
            )));
        }
        Ok(())
    }

    fn sync_cs(&mut self, c: u64) {
        let mut g = self.cgs[&c].clone();
        g.recompute(&self.sb);
        self.cs[c as usize] = g.cs();
        self.cgs.insert(c, g);
    }

    /// Chooses the group of a new directory (FreeBSD's `ffs_dirpref`).
    pub(super) fn dirpref(&self, parent: &super::Dinode) -> u64 {
        let ncg = u64::from(self.sb.ncg);
        let tot: [i64; 4] = self.cs.iter().fold([0; 4], |mut a, c| {
            for i in 0..4 {
                a[i] += i64::from(c[i]);
            }
            a
        });
        let avgifree = tot[2] / ncg as i64;
        let avgbfree = tot[1] / ncg as i64;
        let avgndir = tot[0] / ncg as i64;
        let depth = parent.dirdepth().min(63);
        let range = (ncg >> depth) as i64;
        let curcg = (parent.ino / self.sb.ipg) as i64;
        let numdirs = i64::from(parent.nlink()).saturating_sub(1).max(0);
        let power = 64 - (numdirs as u64).leading_zeros() as i64;
        let (numerator, denominator) = if power == 0 {
            (1, 1)
        } else {
            ((numdirs & !(1 << (power - 1))) * 2 + 1, 1i64 << power)
        };
        let mut prefcg = curcg - range / 2 + range * numerator / denominator;
        prefcg = prefcg.rem_euclid(ncg as i64);
        if depth == 0 && parent.ino != super::ROOT_INO {
            prefcg = curcg;
        }
        let maxndir = (avgndir + (1i64 << depth.min(30))).min(self.sb.ipg as i64);
        let minifree = (avgifree - avgifree / 4).max(1);
        let minbfree = (avgbfree - avgbfree / 4).max(1);
        let order = (prefcg as u64..ncg).chain(0..prefcg as u64);
        for c in order.clone() {
            let s = self.cs[c as usize];
            if i64::from(s[0]) < maxndir
                && i64::from(s[2]) >= minifree
                && i64::from(s[1]) >= minbfree
            {
                return c;
            }
        }
        for c in order.clone() {
            let s = self.cs[c as usize];
            if i64::from(s[2]) >= avgifree && i64::from(s[2]) > 0 {
                return c;
            }
        }
        order
            .into_iter()
            .find(|&c| self.cs[c as usize][2] > 0)
            .unwrap_or(0)
    }

    /// Allocates an inode, preferably in group `pref`. Inode blocks that
    /// UFS2 had not initialised yet are queued for writing before the group.
    pub(super) fn alloc_inode(&mut self, pref: u64, is_dir: bool) -> Result<u64> {
        let ncg = u64::from(self.sb.ncg);
        let ipg = self.sb.ipg;
        for k in 0..ncg {
            let c = (pref + k) % ncg;
            if self.cs[c as usize][2] <= 0 {
                continue;
            }
            let ufs2 = self.sb.ufs2;
            let inopb = self.sb.inopb;
            let g = self.cg(c)?;
            let start = g.irotor().min(ipg - 1);
            let found = (start..ipg)
                .chain(0..start)
                .find(|&i| !g.inode_used(i) && (c > 0 || i >= super::ROOT_INO));
            let Some(i) = found else { continue };
            let mut inits = Vec::new();
            if ufs2 {
                while i + inopb > g.initediblk() && g.initediblk() < ipg {
                    let first = g.initediblk();
                    inits.push(c * ipg + first);
                    g.set_initediblk(first + inopb);
                }
            }
            g.set_inode_used(i, true);
            g.set_irotor(i);
            if is_dir {
                g.add_ndir(1);
            }
            for first in inits {
                self.queue_inode_block_init(first);
            }
            self.touch_cg(c);
            self.sync_cs(c);
            return Ok(c * ipg + i);
        }
        Err(FsError::WriteRefused(
            "no free inodes left on the volume".into(),
        ))
    }

    /// Zeroes a block of inodes before the group says they exist, each with
    /// a fresh generation number, as FreeBSD's `ffs_nodealloccg` does.
    fn queue_inode_block_init(&mut self, first: u64) {
        let bs = self.sb.bsize as usize;
        let isz = self.sb.isize as usize;
        let mut block = vec![0u8; bs];
        for k in 0..bs / isz {
            let g = self.random_gen();
            let e = self.sb.e;
            e.p32(&mut block, k * isz + 80, g);
        }
        let at = self.sb.inode_offset(first);
        self.pending_inits.push((at, block));
    }

    pub(super) fn random_gen(&mut self) -> u32 {
        // xorshift seeded from the clock; any non-zero value will do.
        let mut x = self.rng;
        if x == 0 {
            x = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9E37_79B9)
                | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        ((x >> 16) as u32).max(1)
    }

    /// Releases an inode (after nothing on disk refers to it any more).
    pub(super) fn free_inode(&mut self, ino: u64, was_dir: bool) -> Result<()> {
        let c = ino / self.sb.ipg;
        let i = ino % self.sb.ipg;
        let g = self.cg(c)?;
        if !g.inode_used(i) {
            return Err(FsError::Corrupt(format!("freeing free inode {ino}")));
        }
        g.set_inode_used(i, false);
        if was_dir {
            g.add_ndir(-1);
        }
        self.touch_cg(c);
        self.sync_cs(c);
        Ok(())
    }

    /// Allocates `count` whole blocks, near group `pref`, as few runs as
    /// possible.
    pub(super) fn alloc_blocks(&mut self, pref: u64, mut count: u64) -> Result<Vec<Run>> {
        let frag = self.sb.frag;
        let ncg = u64::from(self.sb.ncg);
        let mut out: Vec<Run> = Vec::new();
        let mut k = 0;
        while count > 0 {
            if k >= ncg {
                return Err(FsError::WriteRefused(
                    "no free blocks left on the volume".into(),
                ));
            }
            let c = (pref + k) % ncg;
            k += 1;
            if self.cs[c as usize][1] <= 0 {
                continue;
            }
            let base = self.sb.cgbase(c);
            let g = self.cg(c)?;
            let nblk = g.ndblk / frag;
            let start = (g.rotor() / frag).min(nblk.saturating_sub(1));
            let mut last = None;
            for b in (start..nblk).chain(0..start) {
                if count == 0 {
                    break;
                }
                let f = b * frag;
                if (0..frag).all(|j| g.frag_free(f + j)) {
                    for j in 0..frag {
                        g.set_frag_free(f + j, false);
                    }
                    count -= 1;
                    last = Some(f);
                    let addr = base + f;
                    match out.last_mut() {
                        Some(r) if r.addr + r.frags == addr => r.frags += frag,
                        _ => out.push(Run { addr, frags: frag }),
                    }
                }
            }
            if let Some(f) = last {
                g.set_rotor(f);
                self.touch_cg(c);
                self.sync_cs(c);
            }
        }
        Ok(out)
    }

    /// Allocates `n` (< frag) fragments inside one block near group `pref`.
    pub(super) fn alloc_frags(&mut self, pref: u64, n: u64) -> Result<u64> {
        let frag = self.sb.frag;
        if n >= frag {
            return Ok(self.alloc_blocks(pref, 1)?[0].addr);
        }
        let ncg = u64::from(self.sb.ncg);
        // First a free run inside a block already broken up, then a whole
        // block.
        for whole in [false, true] {
            for k in 0..ncg {
                let c = (pref + k) % ncg;
                let s = self.cs[c as usize];
                if (!whole && s[3] < n as i32) || (whole && s[1] <= 0) {
                    continue;
                }
                let base = self.sb.cgbase(c);
                let g = self.cg(c)?;
                let nblk = g.ndblk.div_ceil(frag);
                let mut found = None;
                'blocks: for b in 0..nblk {
                    let f = b * frag;
                    let free: Vec<bool> = (0..frag).map(|j| g.frag_free(f + j)).collect();
                    let all = free.iter().all(|&x| x);
                    if all != whole {
                        continue;
                    }
                    let mut run = 0;
                    for (j, &x) in free.iter().enumerate() {
                        run = if x { run + 1 } else { 0 };
                        if run == n {
                            found = Some(f + j as u64 + 1 - n);
                            break 'blocks;
                        }
                    }
                }
                if let Some(f) = found {
                    for j in 0..n {
                        g.set_frag_free(f + j, false);
                    }
                    g.set_frotor(f);
                    self.touch_cg(c);
                    self.sync_cs(c);
                    return Ok(base + f);
                }
            }
        }
        Err(FsError::WriteRefused(
            "no free space left on the volume".into(),
        ))
    }

    /// Grows the fragment run at `addr` from `old` to `new` fragments in
    /// place, when the fragments after it are free and in the same block.
    pub(super) fn extend_frags(&mut self, addr: u64, old: u64, new: u64) -> Result<bool> {
        let frag = self.sb.frag;
        let c = addr / self.sb.fpg;
        let f = addr - self.sb.cgbase(c);
        if f % frag + new > frag {
            return Ok(false);
        }
        let g = self.cg(c)?;
        if !(old..new).all(|j| g.frag_free(f + j)) {
            return Ok(false);
        }
        for j in old..new {
            g.set_frag_free(f + j, false);
        }
        self.touch_cg(c);
        self.sync_cs(c);
        Ok(true)
    }

    /// Releases `frags` fragments starting at `addr` (whole blocks or one
    /// partial block).
    pub(super) fn free_run(&mut self, addr: u64, frags: u64) -> Result<()> {
        // block by block: the snapshots may want a block (or a copy of its
        // fragments) before it goes back; with a journal the groups learn of
        // the space only when the operation ends
        let frag = self.sb.frag;
        let end = addr + frags;
        let mut a = addr;
        while a < end {
            let stop = end.min((a / frag + 1) * frag);
            if !self.snap_blkfree(a, stop - a)? {
                if self.jw.on {
                    match self.jw.freed.last_mut() {
                        Some(l) if l.0 + l.1 == a => l.1 += stop - a,
                        _ => self.jw.freed.push((a, stop - a)),
                    }
                } else {
                    self.free_run_raw(a, stop - a)?;
                }
            }
            a = stop;
        }
        Ok(())
    }

    /// The groups get `frags` fragments at `addr` back.
    pub(super) fn free_run_raw(&mut self, addr: u64, frags: u64) -> Result<()> {
        let mut a = addr;
        let end = addr + frags;
        while a < end {
            let c = a / self.sb.fpg;
            let base = self.sb.cgbase(c);
            let stop = end.min(base + self.sb.fpg);
            let g = self.cg(c)?;
            for x in a..stop {
                let f = x - base;
                if f >= g.ndblk || g.frag_free(f) {
                    return Err(FsError::Corrupt(format!("freeing free fragment {x}")));
                }
                g.set_frag_free(f, true);
            }
            self.touch_cg(c);
            self.sync_cs(c);
            a = stop;
        }
        Ok(())
    }

    /// Writes the queued inode blocks, then every changed group, then
    /// flushes: what the groups now say is allocated is on disk before
    /// anything points at it (or, for frees, after nothing does).
    pub(super) fn commit_cgs(&mut self) -> Result<()> {
        let inits = std::mem::take(&mut self.pending_inits);
        for (at, block) in &inits {
            self.write_at(*at, block)?;
        }
        if !inits.is_empty() {
            self.flush()?;
        }
        let now = super::write::now().0 as u64;
        let list: Vec<u64> = self.dirty_cgs.keys().copied().collect();
        self.dirty_cgs.clear();
        for c in &list {
            let mut g = self.cgs.remove(c).unwrap();
            g.recompute(&self.sb);
            self.cs[*c as usize] = g.cs();
            let block = g.seal(&self.sb, now);
            let at = self.sb.cgtod(*c) * self.sb.fsize;
            self.cgs.insert(*c, g);
            self.write_at(at, &block)?;
        }
        if !list.is_empty() {
            self.flush()?;
        }
        Ok(())
    }
}
