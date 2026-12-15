//! fs_zfs_txg_feat — what vdev and pool features add to a transaction group
//! (a child of `txg`, so it reaches the transaction's private state):
//!
//! * dRAID writes (rows, parity, group-aligned allocation);
//! * the allocation classes: metadata and small blocks go to special vdevs,
//!   the deduplication tables to dedup vdevs (`spa_preferred_class`);
//! * blocks that are still referenced elsewhere when a dataset lets go of
//!   them: cloned blocks (`block_cloning`, the BRT) and deduplicated blocks
//!   (the DDT, legacy or `fast_dedup`) lose a reference instead of being
//!   freed;
//! * frees on removed vdevs (`device_removal`): the space goes back at the
//!   extents the data was moved to, and the vdev's obsolete space map learns
//!   about it.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use super::super::comp;
use super::super::rz;
use super::*;

/// `DMU_OT_DDT_ZAP`.
const OT_DDT_ZAP: u8 = 42;
/// Pool directory key prefix of the per-vdev BRT objects.
const BRT_PREFIX: &str = "com.fudosecurity:brt:vdev:";
const CLASS_NAMES: [&str; 3] = ["ditto", "duplicate", "unique"];
/// `zfs_special_class_metadata_reserve_pct`.
const SPECIAL_RESERVE_PCT: u64 = 25;

fn refuse(msg: &str) -> FsError {
    FsError::WriteRefused(format!("zfs: {msg}"))
}

/// What a transaction group has to settle for blocks it lets go of.
#[derive(Default)]
pub(super) struct SharedFree {
    /// (vdev, offset of the first copy) -> pointers that stay referenced.
    skip: HashMap<(u64, u64), u64>,
    brt: Vec<BrtDec>,
    ddt: Vec<DdtJob>,
    /// Dedup log objects to empty once their entries are merged.
    ddt_logs: Vec<u64>,
    /// Ranges of removed vdevs that were freed (vdev, offset, length), as
    /// seen by the last `totals`.
    obs: RefCell<Vec<(u64, u64, u64)>>,
    /// The allocation class the next block prefers.
    hint: u8,
}

impl SharedFree {
    pub(super) fn skips(&self) -> HashMap<(u64, u64), u64> {
        self.skip.clone()
    }

    pub(super) fn clear_obsolete(&self) {
        self.obs.borrow_mut().clear();
    }
}

/// One of the pointers of `bp` stays referenced: consumes a planned skip.
pub(super) fn take_skip(skip: &mut HashMap<(u64, u64), u64>, bp: &Bp) -> bool {
    if bp.embedded || bp.is_hole() {
        return false;
    }
    match skip.get_mut(&(bp.dva[0].vdev, bp.dva[0].offset)) {
        Some(n) if *n > 0 => {
            *n -= 1;
            true
        }
        _ => false,
    }
}

struct BrtDec {
    vdev: u64,
    off: u64,
    /// References dropped.
    m: u64,
    /// `bp_get_dsize_sync` of one pointer.
    dsize: u64,
}

/// One slot of a DDT entry (`ddt_phys_t` or `ddt_phys_flat_t`).
#[derive(Clone, Default)]
struct Slot {
    dva: [Dva; 3],
    refcnt: u64,
    birth: u64,
    class_start: u64,
}

#[derive(Clone)]
struct DdtT {
    ck: u8,
    dir: u64,
    flat: bool,
    objs: [u64; 3],
    stats: u64,
    /// Log objects that hold records (to be emptied once merged).
    logs: Vec<u64>,
    /// The newest state of every entry the logs hold.
    logged: BTreeMap<[u64; 5], Vec<Slot>>,
}

struct DdtJob {
    t: DdtT,
    key: [u64; 5],
    /// Class object that holds a copy of the entry (stale when it was logged).
    oc: Option<usize>,
    nc: usize,
    new: Vec<Slot>,
    /// Histogram change: the old entry leaves its bucket, the new one joins.
    stat_old: Option<(usize, [u64; 8])>,
    stat_new: Option<(usize, [u64; 8])>,
}

fn key_bytes(key: &[u64; 5]) -> Vec<u8> {
    key.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn decode_slots(bytes: &[u8], flat: bool) -> Result<Vec<Slot>> {
    let hdr = *bytes.first().ok_or_else(|| corrupt("an empty DDT entry"))?;
    if hdr & 0x80 == 0 {
        return Err(refuse("a DDT entry written in the other byte order"));
    }
    let f = hdr & 0x7f;
    let want = if flat { 72 } else { 256 };
    let raw = if f == comp::C_OFF {
        bytes
            .get(1..1 + want)
            .ok_or_else(|| corrupt("a short DDT entry"))?
            .to_vec()
    } else {
        comp::decompress(f, &bytes[1..], want)?
    };
    slots_from_raw(&raw, flat)
}

fn slots_from_raw(raw: &[u8], flat: bool) -> Result<Vec<Slot>> {
    let want = if flat { 72 } else { 256 };
    if raw.len() < want {
        return Err(corrupt("a short DDT value"));
    }
    let n = if flat { 1 } else { 4 };
    let stride = if flat { 72 } else { 64 };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let s = &raw[i * stride..(i + 1) * stride];
        let mut dva = [Dva::default(); 3];
        for (k, d) in dva.iter_mut().enumerate() {
            *d = Dva::decode(r64(s, k * 16, false), r64(s, k * 16 + 8, false));
        }
        out.push(Slot {
            dva,
            refcnt: r64(s, 48, false),
            birth: r64(s, 56, false),
            class_start: if flat { r64(s, 64, false) } else { 0 },
        });
    }
    Ok(out)
}

fn encode_slots(slots: &[Slot], flat: bool) -> Vec<u8> {
    let mut raw = Vec::with_capacity(256);
    for s in slots {
        for d in &s.dva {
            let (a, b) = d.encode();
            raw.extend_from_slice(&a.to_le_bytes());
            raw.extend_from_slice(&b.to_le_bytes());
        }
        raw.extend_from_slice(&s.refcnt.to_le_bytes());
        raw.extend_from_slice(&s.birth.to_le_bytes());
        if flat {
            raw.extend_from_slice(&s.class_start.to_le_bytes());
        }
    }
    // `ddt_zap_compress`: a version byte (byte order and function), then the
    // zle form, or the raw bytes when zle does not help.
    let mut out = Vec::with_capacity(raw.len() + 1);
    match comp::zle_compress(&raw) {
        Some(z) => {
            out.push(0x80 | comp::C_ZLE);
            out.extend_from_slice(&z);
        }
        None => {
            out.push(0x80 | comp::C_OFF);
            out.extend_from_slice(&raw);
        }
    }
    out
}

fn total_refs(slots: &[Slot], flat: bool) -> u64 {
    if flat {
        slots.first().map_or(0, |s| s.refcnt)
    } else {
        slots.iter().skip(1).map(|s| s.refcnt).sum()
    }
}

fn zap_find<'e>(e: &'e [dmu::ZapEntry], name: &[u8]) -> Option<&'e dmu::ZapEntry> {
    e.iter().find(|x| x.name == name)
}

impl Raidz {
    /// Writes one block of a dRAID vdev: its rows, with the parity of each.
    pub(super) fn write_draid(
        &self,
        pool: &Pool,
        d: &rz::DraidCfg,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let rows = d.rows(self.ashift, offset, data.len() as u64)?;
        let ctx = super::super::pool::DraidCtx {
            cfg: d,
            kids: &self.kids,
        };
        for row in &rows {
            let np = row.nparity;
            let psz = row.psz;
            let mut cols: Vec<Vec<u8>> = Vec::new();
            for c in &row.cols[np..] {
                let src = data
                    .get(c.at..c.at + c.size)
                    .ok_or_else(|| corrupt("a dRAID column outside its block"))?;
                let mut v = src.to_vec();
                v.resize(psz, 0);
                cols.push(v);
            }
            let refs: Vec<&[u8]> = cols.iter().map(|v| v.as_slice()).collect();
            let par = rz::parity(np, psz, &refs);
            // A full stripe is written (`vdev_draid_map_alloc_write`): every
            // column, parity and data, is `psz` long; a short or empty data
            // column carries zero sectors that the parity covers.
            for (i, c) in row.cols.iter().enumerate() {
                let kid = self
                    .kids
                    .get(c.dev)
                    .ok_or_else(|| corrupt("a dRAID column on a missing child"))?;
                let buf: &[u8] = if i < np { &par[i] } else { &cols[i - np] };
                pool.write_vdev(kid, Some(&ctx), c.off, buf, 0)?;
            }
        }
        Ok(())
    }
}

impl Tx<'_> {
    /// Allocation alignment of the selected vdev: a whole dRAID group.
    pub(super) fn alloc_align(&self) -> u64 {
        match self.raidz.get(&self.cur_vdev).and_then(|r| r.draid.as_ref()) {
            Some(d) => d.groupwidth << self.space.ashift,
            None => 1u64 << self.space.ashift,
        }
    }

    fn feat_active(&self, name: &str) -> bool {
        self.fs
            .features
            .iter()
            .any(|(n, refs, _)| n == name && *refs > 0)
    }

    fn feat_enabled(&self, name: &str) -> bool {
        self.fs.features.iter().any(|(n, _, _)| n == name)
    }

    fn pooldir_get(&self, name: &str) -> Result<Option<u64>> {
        let e = self.zap_entries(Os::Mos, 1)?;
        Ok(zap_find(&e, name.as_bytes()).map(|x| x.first()))
    }

    fn dva_dsize(&self, d: &Dva) -> u64 {
        match self.raidz.get(&d.vdev) {
            Some(r) => (d.asize >> 9) * r.deflate_ratio(),
            None => d.asize,
        }
    }

    // ---- allocation classes -------------------------------------------------------

    /// The class a block prefers (`spa_class_select`): 2 the dedup tables,
    /// 1 metadata, 3 a small file block, 0 the normal class.
    pub(super) fn class_hint(&self, os: Os, ty: u8, level: u8, psize: u64) -> u8 {
        if ty == OT_DDT_ZAP {
            return 2;
        }
        if level > 0 || dmu::ot_is_metadata(ty) {
            return 1;
        }
        if os == Os::Ds && (ty == ot::PLAIN_FILE_CONTENTS || ty == ot::ZVOL) {
            let mut x = self.ds_index;
            while let Some(i) = x {
                let d = &self.fs.datasets[i];
                if let Some(super::super::zpl_prop::Prop::Num(v)) =
                    d.props.get("special_small_blocks")
                {
                    return if psize <= *v { 3 } else { 0 };
                }
                x = d.parent;
            }
        }
        0
    }

    pub(super) fn set_hint(&mut self, h: u8) {
        self.shared.hint = h;
    }

    fn space_of(&self, v: u64) -> &Space {
        if v == self.cur_vdev {
            &self.space
        } else {
            &self.others[&v].space
        }
    }

    /// The data vdevs in the order the next block should try them: groups
    /// of one class each (a class that is full falls back to the next).
    pub(super) fn class_groups(&self, ids: &[u64]) -> Vec<Vec<u64>> {
        let of = |k: u8| -> Vec<u64> {
            ids.iter()
                .copied()
                .filter(|&v| self.space_of(v).class_kind == k)
                .collect()
        };
        let (normal, special, dedup) = (of(0), of(1), of(2));
        let mut out: Vec<Vec<u64>> = Vec::new();
        match self.shared.hint {
            2 => {
                out.push(dedup);
                out.push(special);
            }
            1 => out.push(special),
            3 => {
                // A reserve of the special class is kept for metadata.
                let roomy = special.iter().any(|&v| {
                    let sp = self.space_of(v);
                    let cap = sp.ms_count << sp.ms_shift;
                    let used = self.busy_used(&sp.allocated);
                    used < cap / 100 * (100 - SPECIAL_RESERVE_PCT)
                });
                if roomy {
                    out.push(special);
                }
            }
            _ => {}
        }
        out.push(normal);
        out.retain(|g| !g.is_empty());
        if out.is_empty() {
            let any: Vec<u64> = ids
                .iter()
                .copied()
                .filter(|&v| self.space_of(v).class_kind != 3)
                .collect();
            if !any.is_empty() {
                out.push(any);
            }
        }
        out
    }

    fn busy_used(&self, r: &Ranges) -> u64 {
        r.0.iter().map(|(s, e)| e - s).sum()
    }

    // ---- frees on removed vdevs ----------------------------------------------------

    /// The sector shift of a vdev (removed ones keep theirs in the config).
    pub(super) fn vdev_ashift(&self, v: u64) -> Result<u32> {
        if let Some(Some(t)) = self.pool.tops.get(v as usize) {
            return Ok(t.ashift);
        }
        self.pool
            .indirect_cfg
            .iter()
            .find(|c| c.id == v)
            .map(|c| c.ashift)
            .ok_or_else(|| corrupt("a block on a vdev the pool does not have"))
    }

    /// Adds a freed extent. On a removed vdev it is the space the extent
    /// moved to that is freed (`vdev_indirect_remap`), and the removed vdev
    /// records the extent as obsolete.
    pub(super) fn free_add(
        &self,
        f: &mut Ranges,
        vdev: u64,
        off: u64,
        len: u64,
        depth: u32,
    ) -> Result<()> {
        if depth > 16 {
            return Err(corrupt("indirect vdevs nested too deep"));
        }
        if matches!(self.pool.tops.get(vdev as usize), Some(Some(_))) {
            f.add(tag(vdev, off), tag(vdev, off + len));
            return Ok(());
        }
        let map = self
            .pool
            .indirect_map(vdev)
            .ok_or_else(|| corrupt("a block on a removed vdev without a mapping"))?;
        if self.feat_enabled("com.delphix:obsolete_counts") {
            self.shared.obs.borrow_mut().push((vdev, off, len));
        }
        let mut at = off;
        let end = off
            .checked_add(len)
            .ok_or_else(|| corrupt("a block past the end of a removed vdev"))?;
        while at < end {
            let e = map
                .find(at)
                .ok_or_else(|| corrupt("a freed block outside the mapping of its removed vdev"))?;
            let inner = at - e.src;
            let n = (end - at).min(e.len - inner);
            self.free_add(f, e.dst.vdev, e.dst.offset + inner, n, depth + 1)?;
            at += n;
        }
        Ok(())
    }

    /// Writes what the last `totals` collected into the obsolete space maps
    /// of the removed vdevs (`vdev_indirect_sync_obsolete`).
    fn apply_obsolete(&mut self) -> Result<()> {
        let obs = self.shared.obs.borrow().clone();
        if obs.is_empty() {
            return Ok(());
        }
        let mut by: BTreeMap<u64, Ranges> = BTreeMap::new();
        for (v, o, l) in obs {
            by.entry(v).or_default().add(o, o + l);
        }
        let histo = self.feat_enabled("com.delphix:spacemap_histogram");
        for (v, ranges) in by {
            let zap = space::vdev_top_zap(self.pool, &self.fs.mos, v);
            if zap == 0 {
                return Err(refuse("a removed vdev without its configuration ZAP"));
            }
            let key = b"com.delphix:indirect_obsolete_sm";
            let ents = self.zap_entries(Os::Mos, zap)?;
            let list: Vec<(u64, u64)> = ranges.0.iter().map(|(&s, &e)| (s, e)).collect();
            let id = match zap_find(&ents, key) {
                Some(e) => e.first(),
                None => {
                    let id = self.space_object(
                        (1u64 << 62) + v,
                        ot::SPACE_MAP,
                        if histo { 320 } else { 24 },
                        1 << 17,
                    )?;
                    if histo {
                        self.feature_incr("com.delphix:spacemap_histogram", 1);
                    }
                    self.feature_incr("com.delphix:obsolete_counts", 1);
                    self.zap_set_u64(Os::Mos, zap, key, id)?;
                    id
                }
            };
            let b = self.bonus(Os::Mos, id)?;
            if b.len() < 24 {
                return Err(corrupt("an obsolete space map without its header"));
            }
            let len = r64(&b, 8, false);
            let alloc = r64(&b, 16, false) as i64;
            let blksz = self.dnode(Os::Mos, id)?.datablksz;
            let words = space::encode_entries(len, blksz, &list, false, 0, false, 0, self.txg, 1);
            let mut data = Vec::with_capacity(words.len() * 8);
            for w in &words {
                data.extend_from_slice(&w.to_le_bytes());
            }
            let net: i64 = list.iter().map(|(s, e)| (e - s) as i64).sum();
            self.write_sm(id, len, &data, alloc + net)?;
        }
        Ok(())
    }

    // ---- planning: which freed blocks stay referenced ---------------------------------

    /// Looks at every block the group lets go of and decides which are still
    /// referenced by a clone or by the dedup table.
    pub(super) fn plan_shared(&mut self) -> Result<()> {
        self.shared.skip.clear();
        self.shared.brt.clear();
        self.shared.ddt.clear();
        self.shared.ddt_logs.clear();
        let brt_on = self.feat_active("com.fudosecurity:block_cloning");
        let mut kills: Vec<Bp> = self.raw_frees.clone();
        if let Some(e) = self.effects.get(&Os::Ds) {
            for bp in &e.killed {
                if self.ds_frees_now(bp) {
                    kills.push(bp.clone());
                }
            }
        }
        let mut brt_groups: BTreeMap<(u64, u64), (u64, u64)> = BTreeMap::new();
        let mut ddt_groups: BTreeMap<(u8, [u64; 4], u64), Vec<Bp>> = BTreeMap::new();
        for bp in &kills {
            if bp.embedded || bp.is_hole() {
                continue;
            }
            if bp.dedup {
                let prop = ddt_prop(bp);
                ddt_groups
                    .entry((bp.cksum, bp.sum, prop))
                    .or_default()
                    .push(bp.clone());
            } else if brt_on {
                let g = brt_groups
                    .entry((bp.dva[0].vdev, bp.dva[0].offset))
                    .or_insert((0, self.dsize(bp)));
                g.0 += 1;
            }
        }
        if !brt_groups.is_empty() {
            self.plan_brt(brt_groups)?;
        }
        if !ddt_groups.is_empty() {
            self.plan_ddt(ddt_groups)?;
        }
        Ok(())
    }

    /// The BRT of one vdev: (vdev object, entries object, range size) and the
    /// count of extra references of every entry.
    fn brt_of(&self, vdev: u64) -> Result<Option<(u64, u64, u64)>> {
        let Some(obj) = self.pooldir_get(&format!("{BRT_PREFIX}{vdev}"))? else {
            return Ok(None);
        };
        let b = self.bonus(Os::Mos, obj)?;
        if b.len() < 56 {
            return Err(corrupt("a BRT vdev object without its header"));
        }
        Ok(Some((obj, r64(&b, 0, false), r64(&b, 32, false))))
    }

    fn brt_count(e: &dmu::ZapEntry) -> Result<u64> {
        match e.int_len {
            8 => Ok(e.first()),
            1 if e.bytes.len() == 8 => Ok(u64::from_le_bytes(e.bytes[..8].try_into().unwrap())),
            _ => Err(corrupt("a BRT entry with an odd value")),
        }
    }

    fn plan_brt(&mut self, groups: BTreeMap<(u64, u64), (u64, u64)>) -> Result<()> {
        let mut tables: HashMap<u64, Option<HashMap<Vec<u8>, u64>>> = HashMap::new();
        for ((vdev, off), (k, dsize)) in groups {
            if !tables.contains_key(&vdev) {
                let t = match self.brt_of(vdev)? {
                    Some((_, ents, _)) => {
                        let mut m = HashMap::new();
                        for e in self.zap_entries(Os::Mos, ents)? {
                            let c = Self::brt_count(&e)?;
                            m.insert(e.name, c);
                        }
                        Some(m)
                    }
                    None => None,
                };
                tables.insert(vdev, t);
            }
            let Some(Some(t)) = tables.get(&vdev) else {
                continue;
            };
            let n = t.get(&off.to_le_bytes().to_vec()).copied().unwrap_or(0);
            let m = k.min(n);
            if m > 0 {
                self.shared.skip.insert((vdev, off), m);
                self.shared.brt.push(BrtDec {
                    vdev,
                    off,
                    m,
                    dsize,
                });
            }
        }
        Ok(())
    }

    fn plan_ddt(&mut self, groups: BTreeMap<(u8, [u64; 4], u64), Vec<Bp>>) -> Result<()> {
        let mut opened: BTreeMap<u8, DdtT> = BTreeMap::new();
        let mut tables: HashMap<u64, HashMap<Vec<u8>, Vec<u8>>> = HashMap::new();
        let mut done: std::collections::BTreeSet<(u8, [u64; 5])> = Default::default();
        for ((ck, sum, prop), bps) in groups {
            if !opened.contains_key(&ck) {
                let t = self.ddt_open(ck)?;
                opened.insert(ck, t);
            }
            let t = opened[&ck].clone();
            let key = [sum[0], sum[1], sum[2], sum[3], prop];
            let kb = key_bytes(&key);
            let (oc, zap_val) = self.ddt_zap_find(&t, &kb, &mut tables)?;
            let (old, from_zap) = match t.logged.get(&key) {
                Some(l) => (l.clone(), false),
                None => match zap_val {
                    Some(v) => (decode_slots(&v, t.flat)?, true),
                    None => {
                        return Err(refuse("a deduplicated block has no entry in the dedup table"));
                    }
                },
            };
            let mut new = old.clone();
            let mut per_slot: Vec<u64> = vec![0; new.len()];
            for bp in &bps {
                let i = old
                    .iter()
                    .position(|s| {
                        s.birth != 0
                            && s.dva[0] == bp.dva[0]
                            && s.birth == super::super::pool::phys_birth(bp)
                    })
                    .ok_or_else(|| refuse("a deduplicated block that its table entry does not list"))?;
                per_slot[i] += 1;
            }
            for (i, k) in per_slot.iter().enumerate() {
                if *k == 0 {
                    continue;
                }
                if new[i].refcnt < *k {
                    return Err(corrupt("a dedup entry with fewer references than its users"));
                }
                new[i].refcnt -= k;
                // One pointer frees the block when its last reference goes.
                let keep = if new[i].refcnt == 0 { k - 1 } else { *k };
                if keep > 0 {
                    let d = new[i].dva[0];
                    *self.shared.skip.entry((d.vdev, d.offset)).or_default() += keep;
                }
                if new[i].refcnt == 0 {
                    new[i] = Slot::default();
                }
            }
            let job = self.ddt_job(&t, key, oc, new, &old, from_zap);
            done.insert((ck, key));
            self.shared.ddt.push(job);
        }
        // A table whose log holds entries is merged whole: the log is
        // emptied afterwards (`ddt_sync_flush_log`).
        for (ck, t) in &opened {
            if t.logs.is_empty() {
                continue;
            }
            for (key, slots) in &t.logged {
                if done.contains(&(*ck, *key)) {
                    continue;
                }
                let (oc, _) = self.ddt_zap_find(t, &key_bytes(key), &mut tables)?;
                let job = self.ddt_job(t, *key, oc, slots.clone(), slots, false);
                self.shared.ddt.push(job);
            }
            for l in &t.logs {
                if !self.shared.ddt_logs.contains(l) {
                    self.shared.ddt_logs.push(*l);
                }
            }
        }
        Ok(())
    }

    /// Finds an entry in the table objects: (class, value bytes).
    fn ddt_zap_find(
        &self,
        t: &DdtT,
        kb: &[u8],
        tables: &mut HashMap<u64, HashMap<Vec<u8>, Vec<u8>>>,
    ) -> Result<(Option<usize>, Option<Vec<u8>>)> {
        for c in 0..3 {
            let o = t.objs[c];
            if o == 0 {
                continue;
            }
            if !tables.contains_key(&o) {
                let mut m = HashMap::new();
                for e in self.zap_entries(Os::Mos, o)? {
                    m.insert(e.name, e.bytes);
                }
                tables.insert(o, m);
            }
            if let Some(v) = tables[&o].get(kb) {
                return Ok((Some(c), Some(v.clone())));
            }
        }
        Ok((None, None))
    }

    /// The change of one entry: its new state (frees of slots without
    /// references and of the obsolete ditto slot included) and the
    /// histogram effect. `from_zap`: the old state is the table's, so its
    /// histogram share leaves with it.
    fn ddt_job(
        &mut self,
        t: &DdtT,
        key: [u64; 5],
        oc: Option<usize>,
        mut new: Vec<Slot>,
        old: &[Slot],
        from_zap: bool,
    ) -> DdtJob {
        for (i, sl) in new.iter_mut().enumerate() {
            let ditto = !t.flat && i == 0;
            if sl.birth != 0 && (ditto || sl.refcnt == 0) {
                // `ddt_sync_flush_entry`: no references (or a ditto slot):
                // the blocks go back to the pool.
                self.raw_frees.push(Bp {
                    dva: sl.dva,
                    ..Bp::default()
                });
                *sl = Slot::default();
            }
        }
        let refs = total_refs(&new, t.flat);
        let nc = if refs > 1 { 1 } else { 2 };
        let stat_old = if from_zap {
            self.ddt_stat(t, &key, old)
        } else {
            None
        };
        let stat_new = if refs > 0 {
            self.ddt_stat(t, &key, &new)
        } else {
            None
        };
        DdtJob {
            t: t.clone(),
            key,
            oc,
            nc,
            new: if refs > 0 { new } else { Vec::new() },
            stat_old,
            stat_new,
        }
    }

    /// The pool's table for one checksum: legacy objects in the pool
    /// directory, or the `fast_dedup` directory, with the entries its logs
    /// hold (the flushing log first, then the active one: the newest wins).
    fn ddt_open(&self, ck: u8) -> Result<DdtT> {
        let ckn = hash::name(ck);
        let pd = self.zap_entries(Os::Mos, 1)?;
        let stats = zap_find(&pd, b"DDT-statistics").map_or(0, |e| e.first());
        let (dir, flat) = match zap_find(&pd, format!("DDT-{ckn}").as_bytes()) {
            Some(d) => {
                let z = self.zap_entries(Os::Mos, d.first())?;
                let ver = zap_find(&z, b"version").map_or(0, |e| e.first());
                let fl = zap_find(&z, b"flags").map_or(0, |e| e.first());
                if ver != 1 || fl & !3 != 0 {
                    return Err(refuse("a dedup table of an unknown version"));
                }
                (d.first(), fl & 1 != 0)
            }
            None => (1, false),
        };
        let zd = if dir == 1 {
            pd
        } else {
            self.zap_entries(Os::Mos, dir)?
        };
        let mut objs = [0u64; 3];
        for (c, o) in objs.iter_mut().enumerate() {
            let n = format!("DDT-{ckn}-zap-{}", CLASS_NAMES[c]);
            *o = zap_find(&zd, n.as_bytes()).map_or(0, |e| e.first());
        }
        let mut logs: Vec<(bool, u64, Vec<u8>)> = Vec::new();
        for n in 0..2 {
            let name = format!("DDT-log-{ckn}-{n}");
            if let Some(l) = zap_find(&zd, name.as_bytes()) {
                let obj = l.first();
                let b = self.bonus(Os::Mos, obj)?;
                if b.len() < 64 {
                    return Err(corrupt("a dedup log without its header"));
                }
                if r64(&b, 0, false) & 0xff != 1 {
                    return Err(refuse("a dedup log of an unknown version"));
                }
                let flags = (r64(&b, 0, false) >> 8) & 0xff;
                if r64(&b, 8, false) != 0 || flags & 2 != 0 {
                    logs.push((flags & 1 != 0, obj, b));
                }
            }
        }
        // The flushing log is older than the active one.
        logs.sort_by_key(|(flushing, _, _)| !*flushing);
        let mut logged: BTreeMap<[u64; 5], Vec<Slot>> = BTreeMap::new();
        let phys = if flat { 72 } else { 256 };
        for (flushing, obj, b) in &logs {
            let flags = (r64(b, 0, false) >> 8) & 0xff;
            let length = r64(b, 8, false);
            let cp: Option<[u64; 5]> = (flags & 2 != 0).then(|| {
                let mut k = [0u64; 5];
                for (i, w) in k.iter_mut().enumerate() {
                    *w = r64(b, 24 + i * 8, false);
                }
                k
            });
            let _ = flushing;
            let data = self.read_all(Os::Mos, *obj)?;
            let bs = self.dnode(Os::Mos, *obj)?.datablksz as usize;
            if bs == 0 || length > data.len() as u64 {
                return Err(corrupt("a dedup log longer than its object"));
            }
            let mut off = 0usize;
            while (off as u64) < length {
                let blk = data
                    .get(off..(off + bs).min(data.len()))
                    .ok_or_else(|| corrupt("a dedup log block is missing"))?;
                let mut pos = 0usize;
                while pos + 8 <= blk.len() {
                    let info = r64(blk, pos, false);
                    match info & 0xff {
                        0 => break,
                        1 => {}
                        _ => return Err(refuse("a dedup log with an unknown record")),
                    }
                    let reclen = ((info >> 8) & 0xffff) as usize;
                    if reclen < 8 + 40 + phys || pos + reclen > blk.len() {
                        return Err(corrupt("a dedup log record with an impossible length"));
                    }
                    let mut key = [0u64; 5];
                    for (i, w) in key.iter_mut().enumerate() {
                        *w = r64(blk, pos + 8 + i * 8, false);
                    }
                    // `ddt_log_load_entry`: entries up to the checkpoint
                    // were flushed already.
                    if cp.is_none_or(|c| key > c) {
                        let slots = slots_from_raw(&blk[pos + 48..pos + 48 + phys], flat)?;
                        logged.insert(key, slots);
                    }
                    pos += reclen;
                }
                off += bs;
            }
        }
        Ok(DdtT {
            ck,
            dir,
            flat,
            objs,
            stats,
            logs: logs.iter().map(|(_, o, _)| *o).collect(),
            logged,
        })
    }

    /// `ddt_stat_generate` and the histogram bucket of an entry.
    fn ddt_stat(&self, _t: &DdtT, key: &[u64; 5], slots: &[Slot]) -> Option<(usize, [u64; 8])> {
        let prop = key[4];
        let lsize = ((prop & 0xffff) + 1) << 9;
        let psize = (((prop >> 16) & 0xffff) + 1) << 9;
        let crypt = (prop >> 39) & 1 != 0;
        let mut s = [0u64; 8];
        for sl in slots.iter().filter(|x| x.birth != 0) {
            let mut dsize = 0u64;
            for (i, d) in sl.dva.iter().enumerate() {
                if d.asize == 0 || (i == 2 && crypt) {
                    continue;
                }
                dsize += self.dva_dsize(d);
            }
            s[0] += 1;
            s[1] += lsize;
            s[2] += psize;
            s[3] += dsize;
            s[4] += sl.refcnt;
            s[5] += lsize * sl.refcnt;
            s[6] += psize * sl.refcnt;
            s[7] += dsize * sl.refcnt;
        }
        (s[4] > 0).then(|| (63 - s[4].leading_zeros() as usize, s))
    }

    // ---- applying (every MOS pass) ---------------------------------------------------

    /// Applies the plan to the MOS of the current pass.
    pub(super) fn apply_shared(&mut self) -> Result<()> {
        if !self.shared.brt.is_empty() {
            self.apply_brt()?;
        }
        if !self.shared.ddt.is_empty() || !self.shared.ddt_logs.is_empty() {
            self.apply_ddt()?;
        }
        self.apply_obsolete()
    }

    fn apply_brt(&mut self) -> Result<()> {
        let decs: Vec<(u64, u64, u64, u64)> = self
            .shared
            .brt
            .iter()
            .map(|d| (d.vdev, d.off, d.m, d.dsize))
            .collect();
        let endian = self.feat_active("com.truenas:block_cloning_endian");
        let mut vdevs: Vec<u64> = decs.iter().map(|d| d.0).collect();
        vdevs.sort_unstable();
        vdevs.dedup();
        for v in vdevs {
            let (obj, ents_obj, range) = self
                .brt_of(v)?
                .ok_or_else(|| corrupt("a BRT vdev object vanished"))?;
            if range == 0 {
                return Err(corrupt("a BRT with a zero range size"));
            }
            let mut bonus = self.bonus(Os::Mos, obj)?;
            let mut entries = self.zap_entries(Os::Mos, ents_obj)?;
            let mut cnt = self.read_all(Os::Mos, obj)?;
            let (mut total, mut used, mut saved) = (
                r64(&bonus, 24, false),
                r64(&bonus, 40, false),
                r64(&bonus, 48, false),
            );
            for &(_, off, m, dsize) in decs.iter().filter(|d| d.0 == v) {
                let name = off.to_le_bytes();
                let i = entries
                    .iter()
                    .position(|e| e.name == name)
                    .ok_or_else(|| corrupt("a BRT entry vanished"))?;
                let c = Self::brt_count(&entries[i])?;
                let n = c
                    .checked_sub(m)
                    .ok_or_else(|| corrupt("a BRT entry with fewer references than planned"))?;
                saved = saved.wrapping_sub(m.wrapping_mul(dsize));
                if n == 0 {
                    entries.remove(i);
                    used = used.wrapping_sub(dsize);
                    total = total.wrapping_sub(1);
                    let at = (off / range) as usize * 2;
                    let cur = cnt
                        .get(at..at + 2)
                        .map(|b| u16::from_le_bytes([b[0], b[1]]))
                        .filter(|&x| x > 0)
                        .ok_or_else(|| corrupt("a BRT range counter out of step"))?;
                    cnt[at..at + 2].copy_from_slice(&(cur - 1).to_le_bytes());
                } else if endian || entries[i].int_len == 8 {
                    entries[i] = zapw::entry_u64(&name, n);
                } else {
                    entries[i] = zapw::entry_ints(&name, 1, &n.to_le_bytes().map(u64::from));
                }
            }
            w64(&mut bonus, 24, total);
            w64(&mut bonus, 40, used);
            w64(&mut bonus, 48, saved);
            if total == 0 {
                // The last clone is gone: the vdev's tables go with it.
                self.zap_write(Os::Mos, ents_obj, entries)?;
                self.free_object(Os::Mos, ents_obj)?;
                self.free_object(Os::Mos, obj)?;
                self.zap_remove(Os::Mos, 1, format!("{BRT_PREFIX}{v}").as_bytes())?;
                self.feature_incr("com.fudosecurity:block_cloning", -1);
                if endian {
                    self.feature_incr("com.truenas:block_cloning_endian", -1);
                }
            } else {
                self.zap_write(Os::Mos, ents_obj, entries)?;
                self.rewrite_data(Os::Mos, obj, &cnt)?;
                self.set_bonus(Os::Mos, obj, bonus)?;
            }
        }
        Ok(())
    }

    /// A table object for class `c` of a DDT, created when it is missing.
    fn ddt_class_obj(&mut self, t: &DdtT, c: usize) -> Result<u64> {
        let ckn = hash::name(t.ck);
        let name = format!("DDT-{ckn}-zap-{}", CLASS_NAMES[c]);
        let dir = self.zap_entries(Os::Mos, t.dir)?;
        if let Some(e) = zap_find(&dir, name.as_bytes()) {
            return Ok(e.first());
        }
        let id = self.stable_id((3u64 << 60) | ((t.ck as u64) << 8) | c as u64)?;
        if !self.objs.get(&(Os::Mos, id)).is_some_and(|o| o.new) {
            self.new_object_at(Os::Mos, id, OT_DDT_ZAP, ot::NONE, Vec::new(), 1 << 15, 15, 0)?;
            let info = dmu::ZapInfo {
                micro: false,
                salt: new_salt(id),
                flags: dmu::ZAP_FLAG_HASH64 | dmu::ZAP_FLAG_UINT64_KEY | dmu::ZAP_FLAG_PRE_HASHED_KEY,
                block_shift: 15,
                ..dmu::ZapInfo::default()
            };
            let blocks = zapw::build_fat(&info, &[], 15).ok_or_else(|| corrupt("ZAP too large"))?;
            self.set_all_blocks(Os::Mos, id, blocks)?;
        }
        self.zap_set_u64(Os::Mos, t.dir, name.as_bytes(), id)?;
        if t.stats != 0 {
            let mut se = self.zap_entries(Os::Mos, t.stats)?;
            if zap_find(&se, name.as_bytes()).is_none() {
                se.push(zapw::entry_ints(name.as_bytes(), 8, &[0u64; 512]));
                self.zap_write(Os::Mos, t.stats, se)?;
            }
        }
        Ok(id)
    }

    /// An object number that stays the same in every pass of the MOS sync.
    fn stable_id(&mut self, tag: u64) -> Result<u64> {
        let key = (Os::Mos, u64::MAX - 16 - tag, 0u8, 0u64);
        if let Some(w) = self.memo.get(&key) {
            return Ok(w.psize);
        }
        let id = self.alloc_object_id(Os::Mos)?;
        self.memo.insert(
            key,
            Written {
                dvas: Vec::new(),
                psize: id,
            },
        );
        Ok(id)
    }

    fn apply_ddt(&mut self) -> Result<()> {
        let n = self.shared.ddt.len();
        for j in 0..n {
            let (t, key, oc, nc, new, so, sn) = {
                let d = &self.shared.ddt[j];
                (
                    d.t.clone(),
                    d.key,
                    d.oc,
                    d.nc,
                    d.new.clone(),
                    d.stat_old,
                    d.stat_new,
                )
            };
            let kb = key_bytes(&key);
            let ckn = hash::name(t.ck);
            if !new.is_empty() && oc != Some(nc) {
                self.ddt_class_obj(&t, nc)?;
            }
            // Histograms: the old entry leaves its class, the new one joins.
            if t.stats != 0 {
                let mut se = self.zap_entries(Os::Mos, t.stats)?;
                let mut touch = |class: usize, st: Option<(usize, [u64; 8])>, add: bool| {
                    let Some((b, s)) = st else { return };
                    let nm = format!("DDT-{ckn}-zap-{}", CLASS_NAMES[class]);
                    if let Some(e) = se.iter_mut().find(|e| e.name == nm.as_bytes()) {
                        let mut v = e.values.clone();
                        if v.len() == 512 {
                            for (i, x) in s.iter().enumerate() {
                                let c = &mut v[b * 8 + i];
                                *c = if add { c.wrapping_add(*x) } else { c.wrapping_sub(*x) };
                            }
                            let ne = zapw::entry_ints(nm.as_bytes(), 8, &v);
                            e.values = ne.values;
                            e.bytes = ne.bytes;
                        }
                    }
                };
                if let Some(c) = oc {
                    touch(c, so, false);
                }
                touch(nc, sn, true);
                self.zap_write(Os::Mos, t.stats, se)?;
            }
            if let Some(c) = oc {
                if new.is_empty() || nc != c {
                    let mut oe = self.zap_entries(Os::Mos, t.objs[c])?;
                    oe.retain(|e| e.name != kb);
                    self.zap_write(Os::Mos, t.objs[c], oe)?;
                }
            }
            if !new.is_empty() {
                let target = self.ddt_class_obj(&t, nc)?;
                let mut es = self.zap_entries(Os::Mos, target)?;
                let bytes = encode_slots(&new, t.flat);
                let vals: Vec<u64> = bytes.iter().map(|&b| b as u64).collect();
                let ne = zapw::entry_ints(&kb, 1, &vals);
                match es.iter_mut().find(|e| e.name == kb) {
                    Some(e) => {
                        e.values = ne.values;
                        e.bytes = ne.bytes;
                    }
                    None => es.push(ne),
                }
                self.zap_write(Os::Mos, target, es)?;
            }
        }
        // The merged logs are empty now (`ddt_log_truncate`).
        for l in self.shared.ddt_logs.clone() {
            let mut b = self.bonus(Os::Mos, l)?;
            if b.len() < 64 {
                return Err(corrupt("a dedup log without its header"));
            }
            b[1] &= !2;
            w64(&mut b, 8, 0);
            b[24..64].fill(0);
            self.set_bonus(Os::Mos, l, b)?;
            let o = self.obj(Os::Mos, l)?;
            o.blocks.clear();
            o.dn.maxblkid = 0;
            o.truncate = Some(0);
        }
        Ok(())
    }
}

/// `ddt_key_fill`'s property word.
fn ddt_prop(bp: &Bp) -> u64 {
    let l = (bp.lsize >> 9).wrapping_sub(1) & 0xffff;
    let p = (bp.psize >> 9).wrapping_sub(1) & 0xffff;
    l | (p << 16) | ((bp.comp as u64 & 0x7f) << 32) | ((bp.crypt as u64) << 39)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(refs: u64) -> Slot {
        let mut s = Slot::default();
        s.dva[0] = Dva {
            vdev: 1,
            grid: 0,
            asize: 0x2000,
            offset: 0x40_0000,
            gang: false,
        };
        s.refcnt = refs;
        s.birth = 77;
        s
    }

    #[test]
    fn ddt_entries_round_trip_in_both_forms() {
        let trad = vec![Slot::default(), slot(3), Slot::default(), Slot::default()];
        let b = encode_slots(&trad, false);
        assert_eq!(b[0] & 0x80, 0x80);
        let back = decode_slots(&b, false).unwrap();
        assert_eq!(back.len(), 4);
        assert_eq!(back[1].refcnt, 3);
        assert_eq!(back[1].dva[0].offset, 0x40_0000);
        assert_eq!(back[1].birth, 77);
        assert_eq!(total_refs(&back, false), 3);
        let mut f = slot(5);
        f.class_start = 1234;
        let b = encode_slots(&[f], true);
        let back = decode_slots(&b, true).unwrap();
        assert_eq!((back[0].refcnt, back[0].class_start), (5, 1234));
        assert_eq!(total_refs(&back, true), 5);
        // A short or foreign-endian entry is an error, not a panic.
        assert!(decode_slots(&[], true).is_err());
        assert!(decode_slots(&[comp::C_OFF, 1, 2, 3], false).is_err());
        assert!(decode_slots(&[comp::C_OFF], false).is_err());
    }

    #[test]
    fn ddt_key_property_word() {
        let bp = Bp {
            lsize: 131072,
            psize: 4096,
            comp: 15,
            ..Bp::default()
        };
        let p = ddt_prop(&bp);
        assert_eq!(p & 0xffff, 255);
        assert_eq!((p >> 16) & 0xffff, 7);
        assert_eq!((p >> 32) & 0x7f, 15);
        assert_eq!((p >> 39) & 1, 0);
    }

    #[test]
    fn skips_are_consumed_once_each() {
        let mut bp = Bp::default();
        bp.dva[0] = Dva {
            vdev: 0,
            grid: 0,
            asize: 512,
            offset: 4096,
            gang: false,
        };
        let mut skip = HashMap::new();
        skip.insert((0u64, 4096u64), 2u64);
        assert!(take_skip(&mut skip, &bp));
        assert!(take_skip(&mut skip, &bp));
        assert!(!take_skip(&mut skip, &bp));
    }
}
