//! fs_zfs_write_dsl — dataset space accounting for a transaction: the
//! dataset's referenced/unique space, its DSL directory (and the child
//! usage of every parent), the dead list of blocks still referenced by the
//! newest snapshot, and the per-user/group/project used-space objects.

use std::collections::{BTreeMap, HashMap};

use super::dmu::{self, DNODE_SIZE, Dnode, ot};
use super::pool::{BP_SIZE, Bp, corrupt, r64, w64};
use super::txg::{DslChange, Effects, GROUPUSED, Os, PROJECTUSED, Tx, USERUSED, ucsize};
use super::zpl;
use crate::fs_core::{FsError, Result};

/// bpobj_phys sizes by pool version / livelist activity.
const BPOBJ_SIZE_V2: usize = 48;
const BPOBJ_BLOCK: u64 = 128 << 10;

/// What syncing the dataset object set changes in the DSL.
pub fn compute(tx: &mut Tx, di: usize, root: Bp, eff: &Effects) -> Result<DslChange> {
    let ds = tx.fs.datasets[di].ds.clone();
    // The previous snapshot gains unique space only when this dataset is
    // its successor (not a clone of it).
    let prev_prev_txg = if ds.prev_snap_obj != 0 {
        let p = super::read_ds_obj(tx.pool, &tx.fs.mos, ds.prev_snap_obj)?;
        if p.next_snap_obj == ds.obj {
            Some(p.prev_snap_txg)
        } else {
            None
        }
    } else {
        None
    };
    // The clone's origin snapshot: what was born before it belongs to the
    // origin's directory, not to this one.
    let origin_txg = if tx.fs.datasets[di].dir.origin != 0 {
        super::read_ds_obj(tx.pool, &tx.fs.mos, tx.fs.datasets[di].dir.origin)?.creation_txg
    } else {
        0
    };
    let mut ch = DslChange {
        ds_obj: ds.obj,
        dir_obj: ds.dir,
        root,
        referenced: eff.born.0,
        compressed: eff.born.1,
        uncompressed: eff.born.2,
        unique: eff.born.0,
        dir_head: eff.born,
        to_snap: 0,
        prev_unique: 0,
        dead: Vec::new(),
        live_dl: 0,
        live_born: Vec::new(),
        live_freed: Vec::new(),
    };
    // A clone with a live list logs what it allocates and what it frees of
    // its own blocks (born after the origin); the kernel destroys the clone
    // from that list. Blocks of the origin that it frees go to the dead list.
    if tx.fs.datasets[di].dir.origin != 0 {
        let dir = tx.fs.datasets[di].dir.obj;
        ch.live_dl = dmu::Zap::open_obj(tx.pool, &tx.fs.mos, dir)
            .and_then(|z| z.lookup_u64("com.delphix:livelist"))
            .ok()
            .flatten()
            .unwrap_or(0);
        if ch.live_dl != 0 {
            // Last write of a block of this txg stays (same first copy).
            let mut seen: HashMap<(u64, u64), usize> = HashMap::new();
            for bp in &eff.born_bps {
                let key = (bp.dva[0].vdev, bp.dva[0].offset);
                match seen.get(&key) {
                    Some(&i) => ch.live_born[i] = bp.clone(),
                    None => {
                        seen.insert(key, ch.live_born.len());
                        ch.live_born.push(bp.clone());
                    }
                }
            }
            ch.live_freed = eff.killed.iter().filter(|b| b.birth > origin_txg).cloned().collect();
        }
    }
    for bp in &eff.killed {
        let used = tx.dsize(bp) as i64;
        let comp = bp.psize as i64;
        let unc = ucsize(bp) as i64;
        ch.referenced -= used;
        ch.compressed -= comp;
        ch.uncompressed -= unc;
        if bp.birth > ds.prev_snap_txg {
            // Only this dataset had it: really freed.
            ch.unique -= used;
            ch.dir_head.0 -= used;
            ch.dir_head.1 -= comp;
            ch.dir_head.2 -= unc;
        } else {
            // Still referenced by the snapshot: onto the dead list.
            ch.dead.push(bp.clone());
            // Blocks of a clone's origin were never counted in its directory.
            if bp.birth > origin_txg {
                ch.to_snap += used;
            }
            if prev_prev_txg.is_some_and(|t| bp.birth > t) {
                ch.prev_unique += used;
            }
        }
    }
    Ok(ch)
}

/// The dataset a change belongs to, as the pool knows it.
fn dataset_of<'a>(tx: &'a Tx, ch: &DslChange) -> Option<&'a super::Dataset> {
    tx.fs.datasets.iter().find(|d| d.ds.obj == ch.ds_obj)
}

/// Applies a DSL change to the MOS objects of this pass.
pub fn apply(tx: &mut Tx, ch: &DslChange) -> Result<()> {
    let mut b = tx.bonus(Os::Mos, ch.ds_obj)?;
    if b.len() < 256 {
        return Err(corrupt("DSL dataset bonus too short"));
    }
    // The unique space before this change decides how much of it the
    // directory's total takes in (a refreservation covers the first part).
    let unique_before = r64(&b, 96, false);
    let refres = dataset_of(tx, ch)
        .and_then(|d| match d.props.get("refreservation") {
            Some(super::zpl_prop::Prop::Num(v)) => Some(*v),
            _ => None,
        })
        .or_else(|| tx.new_ds.as_ref().map(|n| n.refres))
        .unwrap_or(0);
    b[128..256].copy_from_slice(&ch.root.encode());
    for (at, d) in [
        (72, ch.referenced),
        (80, ch.compressed),
        (88, ch.uncompressed),
        (96, ch.unique),
    ] {
        let v = r64(&b, at, false).wrapping_add(d as u64);
        w64(&mut b, at, v);
    }
    tx.set_bonus(Os::Mos, ch.ds_obj, b)?;
    let (u, c, n) = ch.dir_head;
    if (u, c, n) != (0, 0, 0) {
        let delta = if refres == 0 {
            u
        } else {
            let old = unique_before.max(refres);
            let new = unique_before.wrapping_add(u as u64).max(refres);
            new.wrapping_sub(old) as i64
        };
        // DD_USED_REFRSRV -> DD_USED_HEAD
        tx.dir_diduse_transfer(ch.dir_obj, delta, c, n, u, 4, 0)?;
    }
    if ch.to_snap != 0 {
        let mut db = tx.bonus(Os::Mos, ch.dir_obj)?;
        if r64(&db, 96, false) & 1 != 0 {
            let h = r64(&db, 104, false).wrapping_sub(ch.to_snap as u64);
            let s = r64(&db, 112, false).wrapping_add(ch.to_snap as u64);
            w64(&mut db, 104, h);
            w64(&mut db, 112, s);
            tx.set_bonus(Os::Mos, ch.dir_obj, db)?;
        }
    }
    if ch.prev_unique != 0 {
        let prev = dataset_of(tx, ch).map_or(0, |d| d.ds.prev_snap_obj);
        if prev == 0 {
            return Err(corrupt("dead block without a snapshot"));
        }
        let mut pb = tx.bonus(Os::Mos, prev)?;
        let v = r64(&pb, 96, false).wrapping_add(ch.prev_unique as u64);
        w64(&mut pb, 96, v);
        tx.set_bonus(Os::Mos, prev, pb)?;
    }
    if !ch.dead.is_empty() {
        let dl = match dataset_of(tx, ch) {
            Some(d) => d.ds.deadlist,
            // A dataset made in this very group.
            None => r64(&tx.bonus(Os::Mos, ch.ds_obj)?, 64, false),
        };
        deadlist_insert(tx, dl, &ch.dead, false)?;
    }
    if ch.live_dl != 0 && !(ch.live_born.is_empty() && ch.live_freed.is_empty()) {
        // `dsl_flush_pending_livelist`: the first sync of a clone starts the
        // list with a key at txg - 1; a sublist with more than
        // `zfs_livelist_max_entries` (500000) live blocks gets a new one.
        let keys = super::dsl::dl_keys(tx, ch.live_dl)?;
        match keys.iter().next_back() {
            None => super::dsl::dl_add_key(tx, ch.live_dl, tx.txg.saturating_sub(1))?,
            Some((&k, &o)) if k < tx.txg.saturating_sub(1) => {
                let b = tx.bonus(Os::Mos, o)?;
                if b.len() >= 56 && r64(&b, 0, false).wrapping_sub(r64(&b, 48, false)) > 500_000 {
                    super::dsl::dl_add_key(tx, ch.live_dl, tx.txg - 1)?;
                }
            }
            _ => {}
        }
    }
    if ch.live_dl != 0 {
        deadlist_insert(tx, ch.live_dl, &ch.live_born, false)?;
        deadlist_insert(tx, ch.live_dl, &ch.live_freed, true)?;
    }
    Ok(())
}

/// Puts `bps` on a dead list or live list; `freed` marks them as frees
/// (the live list of a clone: blocks it allocated and then gave back).
pub(super) fn deadlist_insert(tx: &mut Tx, dl: u64, bps: &[Bp], freed: bool) -> Result<()> {
    if bps.is_empty() {
        return Ok(());
    }
    let dn = tx.dnode(Os::Mos, dl)?;
    if dn.ty != ot::DEADLIST || dn.bonustype != ot::DEADLIST_HDR {
        return Err(FsError::WriteRefused("zfs: old-format dead list".into()));
    }
    let entries = tx.zap_entries(Os::Mos, dl)?;
    let mut keys: BTreeMap<u64, u64> = BTreeMap::new();
    for e in &entries {
        let s = std::str::from_utf8(&e.name).map_err(|_| corrupt("bad dead list key"))?;
        let k = u64::from_str_radix(s, 16).map_err(|_| corrupt("bad dead list key"))?;
        keys.insert(k, e.first());
    }
    if keys.is_empty() {
        return Err(corrupt("empty dead list"));
    }
    let mut groups: BTreeMap<u64, Vec<&Bp>> = BTreeMap::new();
    for bp in bps {
        let k = keys
            .range(..bp.birth)
            .next_back()
            .map(|(k, _)| *k)
            .unwrap_or(*keys.keys().next().unwrap());
        groups.entry(k).or_default().push(bp);
    }
    let empty = tx.fs.objdir_u64("empty_bpobj").unwrap_or(0);
    let livelist = tx
        .fs
        .features
        .iter()
        .any(|(n, r, _)| n == "com.delphix:livelist" && *r > 0);
    let (mut tu, mut tc, mut tn) = (0i64, 0i64, 0i64);
    for (k, list) in groups {
        let mut obj = keys[&k];
        if obj == empty && empty != 0 {
            let size = if tx.pool.version < 26 {
                return Err(FsError::WriteRefused(
                    "zfs: pool version too old for dead lists".into(),
                ));
            } else if livelist {
                56
            } else {
                BPOBJ_SIZE_V2
            };
            obj = tx.new_object(
                Os::Mos,
                ot::BPOBJ,
                ot::BPOBJ_HDR,
                vec![0u8; size],
                BPOBJ_BLOCK,
                17,
                0,
            )?;
            tx.zap_set_u64(Os::Mos, dl, format!("{k:x}").as_bytes(), obj)?;
            decr_empty(tx, empty)?;
        }
        let (u, c, n) = bpobj_enqueue(tx, obj, &list, freed)?;
        tu += u;
        tc += c;
        tn += n;
    }
    let mut b = tx.bonus(Os::Mos, dl)?;
    for (at, d) in [(0, tu), (8, tc), (16, tn)] {
        let v = r64(&b, at, false).wrapping_add(d as u64);
        w64(&mut b, at, v);
    }
    tx.set_bonus(Os::Mos, dl, b)
}

/// One user of the shared empty bpobj fewer (frees it at zero).
pub(super) fn decr_empty(tx: &mut Tx, empty: u64) -> Result<()> {
    let name = "com.delphix:empty_bpobj";
    tx.feature_incr(name, -1);
    let committed = tx
        .fs
        .features
        .iter()
        .find(|(n, _, _)| n == name)
        .map(|f| f.1)
        .unwrap_or(0) as i64;
    let now = committed + tx.features_delta.get(name).copied().unwrap_or(0);
    if now <= 0 {
        tx.zap_remove(Os::Mos, 1, b"empty_bpobj")?;
        tx.free_object(Os::Mos, empty)?;
    }
    Ok(())
}

/// Appends block pointers to a bpobj; returns the (used, comp, uncomp) added.
fn bpobj_enqueue(tx: &mut Tx, obj: u64, bps: &[&Bp], freed: bool) -> Result<(i64, i64, i64)> {
    let dn = tx.dnode(Os::Mos, obj)?;
    if dn.ty != ot::BPOBJ || dn.bonuslen < 32 {
        return Err(corrupt("not a bpobj"));
    }
    let mut b = tx.bonus(Os::Mos, obj)?;
    let mut n = r64(&b, 0, false);
    let bs = dn.datablksz;
    let (mut u, mut c, mut x) = (0i64, 0i64, 0i64);
    let mut cur: Option<(u64, Vec<u8>)> = None;
    for bp in bps {
        let mut s = (*bp).clone();
        if !s.dedup {
            s.sum = [0; 4];
        }
        // The fill of a stored pointer is 0, or 1 for a free (live list).
        s.fill = u64::from(freed);
        let off = n * BP_SIZE as u64;
        let blk = off / bs;
        if cur.as_ref().map(|c| c.0) != Some(blk) {
            if let Some((cb, data)) = cur.take() {
                tx.set_block(Os::Mos, obj, cb, super::txg::Blk::Data(data))?;
            }
            let data = tx
                .read_block(Os::Mos, obj, blk)?
                .unwrap_or_else(|| vec![0u8; bs as usize]);
            cur = Some((blk, data));
        }
        let at = (off % bs) as usize;
        cur.as_mut().unwrap().1[at..at + BP_SIZE].copy_from_slice(&s.encode());
        n += 1;
        // A free takes its space off the list's totals (zdb checks them
        // against the space the clone wrote since its origin).
        let sign = if freed { -1 } else { 1 };
        u += sign * tx.dsize(bp) as i64;
        c += sign * bp.psize as i64;
        x += sign * ucsize(bp) as i64;
    }
    if let Some((cb, data)) = cur.take() {
        tx.set_block(Os::Mos, obj, cb, super::txg::Blk::Data(data))?;
    }
    if freed {
        if b.len() < 56 {
            return Err(corrupt("a live list needs the bpobj header with the count of frees"));
        }
        let f = r64(&b, 48, false).wrapping_add(bps.len() as u64);
        w64(&mut b, 48, f);
    }
    w64(&mut b, 0, n);
    for (at, d) in [(8, u), (16, c), (24, x)] {
        let v = r64(&b, at, false).wrapping_add(d as u64);
        w64(&mut b, at, v);
    }
    tx.set_bonus(Os::Mos, obj, b)?;
    Ok((u, c, x))
}

/// The (uid, gid, projid) of an object's bonus, when it is a ZPL file.
fn file_ids(bonustype: u8, bonus: &[u8]) -> Option<(u64, u64, u64)> {
    match bonustype {
        ot::ZNODE if bonus.len() >= zpl::ZNODE_PHYS_SIZE => {
            Some((r64(bonus, 128, false), r64(bonus, 136, false), 0))
        }
        ot::SA if bonus.len() >= 8 => {
            if bonus[..4] == [0; 4] {
                return Some((0, 0, 0));
            }
            if u32::from_le_bytes(bonus[..4].try_into().unwrap()) != zpl::SA_MAGIC {
                return None;
            }
            let info = u16::from_le_bytes([bonus[4], bonus[5]]);
            let hdr = ((info >> 10) & 0x3f) as usize * 8;
            let get = |o: usize| (hdr + o + 8 <= bonus.len()).then(|| r64(bonus, hdr + o, false));
            let flags = get(48)?;
            let proj = if flags & zpl::ZFS_PROJID != 0 {
                get(128).unwrap_or(0)
            } else {
                0
            };
            Some((get(24)?, get(32)?, proj))
        }
        _ => None,
    }
}

fn used_bytes(d: &Dnode) -> u64 {
    if d.flags & dmu::DNODE_FLAG_USED_BYTES != 0 {
        d.used
    } else {
        d.used << 9
    }
}

/// User/group/project accounting for the synced dnodes `synced` (new raw
/// dnodes by object number). Marks them accounted, then updates the
/// special used-space ZAPs.
pub fn userquota(tx: &mut Tx, synced: &mut BTreeMap<u64, Vec<u8>>) -> Result<()> {
    let os = tx
        .ds_os
        .as_ref()
        .ok_or_else(|| corrupt("no dataset"))?
        .clone();
    if os.userused.is_none() || os.groupused.is_none() {
        return Ok(());
    }
    let objused = tx
        .fs
        .features
        .iter()
        .any(|(n, _, _)| n == "org.zfsonlinux:userobj_accounting");
    let project = os.projectused.is_some()
        && tx
            .fs
            .features
            .iter()
            .any(|(n, _, _)| n == "org.zfsonlinux:project_quota");
    let mut deltas: [HashMap<String, i64>; 3] = Default::default();
    let mut add = |flags: u8, used: u64, ids: (u64, u64, u64), sign: i64| {
        let idv = [ids.0, ids.1, ids.2];
        let n = if project { 3 } else { 2 };
        if flags & dmu::DNODE_FLAG_USERUSED_ACCOUNTED != 0 {
            for k in 0..n {
                *deltas[k].entry(format!("{:x}", idv[k])).or_default() +=
                    sign * (DNODE_SIZE as i64 + used as i64);
            }
        }
        if flags & dmu::DNODE_FLAG_USEROBJUSED_ACCOUNTED != 0 {
            for k in 0..n {
                *deltas[k].entry(format!("obj-{:x}", idv[k])).or_default() += sign;
            }
        }
    };
    for (id, raw) in synced.iter_mut() {
        if let Some(old) = tx.old_dnode_used(Os::Ds, *id) {
            if !old.is_free() {
                if let Some(ids) = file_ids(old.bonustype, old.bonus()) {
                    add(old.flags, used_bytes(&old), ids, -1);
                }
            }
        }
        if raw[0] == 0 {
            continue;
        }
        raw[7] |= dmu::DNODE_FLAG_USERUSED_ACCOUNTED;
        if objused {
            raw[7] |= dmu::DNODE_FLAG_USEROBJUSED_ACCOUNTED;
        }
        let d = Dnode::parse(raw, false)?;
        if let Some(ids) = file_ids(d.bonustype, d.bonus()) {
            add(d.flags, used_bytes(&d), ids, 1);
        }
    }
    super::quota::check_user(tx, &deltas)?;
    for (k, obj) in [USERUSED, GROUPUSED, PROJECTUSED].into_iter().enumerate() {
        let ds: Vec<(String, i64)> = deltas[k]
            .iter()
            .filter(|(_, v)| **v != 0)
            .map(|(a, b)| (a.clone(), *b))
            .collect();
        if ds.is_empty() {
            continue;
        }
        let mut entries = tx.zap_entries(Os::Ds, obj)?;
        for (name, d) in ds {
            match entries.iter().position(|e| e.name == name.as_bytes()) {
                Some(i) => {
                    let v = (entries[i].first() as i64).wrapping_add(d);
                    if v == 0 {
                        entries.remove(i);
                    } else {
                        entries[i] = super::zapw::entry_u64(name.as_bytes(), v as u64);
                    }
                }
                None => entries.push(super::zapw::entry_u64(name.as_bytes(), d as u64)),
            }
        }
        tx.zap_write(Os::Ds, obj, entries)?;
    }
    Ok(())
}

impl super::ZfsFs {
    /// Checks the space accounting of every DSL directory against the rules
    /// the kernel keeps (`dsl_dir_diduse_space`): the total is the sum of
    /// the five breakdown classes; the child classes are the children's used
    /// space and their unused reservations; the refreservation class is what
    /// is left of the dataset's refreservation after its unique space.
    /// Returns what does not hold (empty when all is well).
    pub fn accounting_problems(&self) -> Vec<String> {
        let mut bad = Vec::new();
        for d in &self.datasets {
            let dd = &d.dir;
            if dd.flags & 1 == 0 {
                continue;
            }
            let sum: u64 = dd.used_breakdown.iter().sum();
            if sum != dd.used {
                bad.push(format!("{}: used {} != breakdown sum {}", d.name, dd.used, sum));
            }
            let (mut child, mut rsrv) = (0u64, 0u64);
            if dd.child_zap != 0 {
                let kids = match dmu::Zap::open_obj(&self.pool, &self.mos, dd.child_zap)
                    .and_then(|z| z.entries())
                {
                    Ok(k) => k,
                    Err(e) => {
                        bad.push(format!("{}: children: {e}", d.name));
                        continue;
                    }
                };
                // every child counts, the hidden `%recv` of an interrupted
                // receive too (`dsl_dir_diduse_space` charges the parent)
                for e in kids {
                    match super::read_dir_obj(&self.pool, &self.mos, e.first()) {
                        Ok(c) => {
                            child += c.used;
                            rsrv += c.reserved.saturating_sub(c.used);
                        }
                        Err(e2) => bad.push(format!("{}: child dir: {e2}", d.name)),
                    }
                }
            }
            if dd.used_breakdown[2] != child {
                bad.push(format!(
                    "{}: child class {} != sum of children {}",
                    d.name, dd.used_breakdown[2], child
                ));
            }
            if dd.used_breakdown[3] != rsrv {
                bad.push(format!(
                    "{}: child-reservation class {} != unused child reservations {}",
                    d.name, dd.used_breakdown[3], rsrv
                ));
            }
            let rr = match d.props.get("refreservation") {
                Some(super::zpl_prop::Prop::Num(v)) => *v,
                _ => 0,
            };
            let want = rr.saturating_sub(d.ds.unique);
            if dd.used_breakdown[4] != want {
                bad.push(format!(
                    "{}: refreservation class {} != refreservation {} - unique {}",
                    d.name, dd.used_breakdown[4], rr, d.ds.unique
                ));
            }
        }
        bad
    }
}
