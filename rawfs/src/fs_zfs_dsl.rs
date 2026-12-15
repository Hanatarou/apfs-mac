//! fs_zfs_dsl — DSL object operations in the MOS, as the kernel does them in
//! sync context (`dsl_dataset.c`, `dsl_dir.c`, `dsl_deadlist.c`, `bpobj.c`,
//! `dsl_destroy.c`): block pointer objects, dead lists, dataset and
//! directory creation, snapshots, clones and destruction. Everything reads
//! the state through the transaction, so several operations compose in one
//! group.

use std::collections::BTreeMap;

use super::dmu::{self, Dnode, ot};
use super::pool::{BP_SIZE, Bp, corrupt, r64, w64};
use super::txg::{Blk, Os, Tx};
use super::zapw;
use super::{DslDataset, DslDir};
use crate::fs_core::{FsError, Result};

pub const DS_FLAG_INCONSISTENT: u64 = 1;
pub const DS_FLAG_UNIQUE_ACCURATE: u64 = 1 << 2;
pub const DS_FLAG_DEFER_DESTROY: u64 = 1 << 3;
pub const DS_FLAG_CI_DATASET: u64 = 1 << 16;
const BPOBJ_BLOCK: u64 = 128 << 10;
const FEAT_EMPTY: &str = "com.delphix:empty_bpobj";
const MAX_DEPTH: usize = 24;

pub fn refuse(m: impl Into<String>) -> FsError {
    FsError::WriteRefused(m.into())
}

// ---- small readers and writers over the transaction ---------------------------

pub fn ds_get(tx: &Tx, obj: u64) -> Result<DslDataset> {
    let b = tx.bonus(Os::Mos, obj)?;
    let dn = tx.dnode(Os::Mos, obj)?;
    if dn.bonustype != ot::DSL_DATASET {
        return Err(corrupt(format!("object {obj} is not a dataset")));
    }
    DslDataset::parse(obj, &b, false)
}

pub fn dir_get(tx: &Tx, obj: u64) -> Result<DslDir> {
    let b = tx.bonus(Os::Mos, obj)?;
    let dn = tx.dnode(Os::Mos, obj)?;
    if dn.bonustype != ot::DSL_DIR {
        return Err(corrupt(format!("object {obj} is not a directory")));
    }
    DslDir::parse(obj, &b, false)
}

/// Sets 64-bit fields of an object's bonus buffer: (offset, value).
pub fn put_fields(tx: &mut Tx, obj: u64, f: &[(usize, u64)]) -> Result<()> {
    let mut b = tx.bonus(Os::Mos, obj)?;
    for &(at, v) in f {
        if at + 8 > b.len() {
            return Err(corrupt("bonus buffer too short"));
        }
        w64(&mut b, at, v);
    }
    tx.set_bonus(Os::Mos, obj, b)
}

pub fn add_field(tx: &mut Tx, obj: u64, at: usize, d: i64) -> Result<()> {
    let b = tx.bonus(Os::Mos, obj)?;
    if at + 8 > b.len() {
        return Err(corrupt("bonus buffer too short"));
    }
    let v = r64(&b, at, false).wrapping_add(d as u64);
    put_fields(tx, obj, &[(at, v)])
}

pub fn zlookup(tx: &Tx, zap: u64, name: &str) -> Result<Option<u64>> {
    Ok(tx
        .zap_entries(Os::Mos, zap)?
        .iter()
        .find(|e| e.name == name.as_bytes())
        .map(|e| e.first()))
}

/// A numeric field in the ZAP part of an object (0 when the object has no
/// ZAP part or no such field).
pub fn zfield(tx: &Tx, obj: u64, name: &str) -> Result<u64> {
    let dn = tx.dnode(Os::Mos, obj)?;
    if !dmu::ot_is_zap(dn.ty) {
        return Ok(0);
    }
    Ok(zlookup(tx, obj, name)?.unwrap_or(0))
}

/// `zap_add_int` / `zap_add_int_key`: the name is the number in hex.
pub fn zadd_int(tx: &mut Tx, zap: u64, v: u64) -> Result<()> {
    let name = format!("{v:x}");
    let mut e = tx.zap_entries(Os::Mos, zap)?;
    if e.iter().any(|x| x.name == name.as_bytes()) {
        return Err(corrupt("ZAP entry exists already"));
    }
    e.push(zapw::entry_u64(name.as_bytes(), v));
    tx.zap_write(Os::Mos, zap, e)
}

pub fn zdel_int(tx: &mut Tx, zap: u64, v: u64) -> Result<bool> {
    tx.zap_remove(Os::Mos, zap, format!("{v:x}").as_bytes())
}

/// A pseudo-random 64-bit number that no dataset of the pool has as guid.
pub fn unique_guid(tx: &Tx, salt: u64) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut n = salt;
    loop {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(n);
        h.write_u64(tx.txg);
        h.write_u128(super::write::clock().as_nanos());
        let g = h.finish() | 1;
        let taken = tx
            .fs
            .datasets
            .iter()
            .any(|d| d.ds.guid == g || d.ds.fsid_guid == g || d.snapshots.iter().any(|s| s.ds.guid == g));
        if !taken {
            return g;
        }
        n = n.wrapping_add(1);
    }
}

// ---- features kept per dataset ------------------------------------------------

/// The features that are counted per dataset (`ZFEATURE_FLAG_PER_DATASET`):
/// their guid is a field of the dataset's ZAP part, the others that are
/// named there (`com.delphix:bookmarks`) are something else.
const PER_DATASET: &[&str] = &[
    "org.open-zfs:large_blocks",
    "org.zfsonlinux:large_dnode",
    "org.illumos:sha512",
    "org.illumos:skein",
    "org.illumos:edonr",
    "com.delphix:redacted_datasets",
    "org.zfsonlinux:userobj_accounting",
    "com.datto:encryption",
    "org.zfsonlinux:project_quota",
    "org.freebsd:zstd_compress",
    "org.openzfs:zilsaxattr",
    "org.openzfs:blake3",
    "org.zfsonlinux:longname",
    "com.klarasystems:large_microzap",
    "com.truenas:physical_rewrite",
];

/// The feature guids active on a dataset object (those of its ZAP part that
/// are pool features) with their raw ZAP entries.
fn ds_features(tx: &Tx, obj: u64) -> Result<Vec<dmu::ZapEntry>> {
    let dn = tx.dnode(Os::Mos, obj)?;
    if !dmu::ot_is_zap(dn.ty) {
        return Ok(Vec::new());
    }
    Ok(tx
        .zap_entries(Os::Mos, obj)?
        .into_iter()
        .filter(|e| PER_DATASET.iter().any(|n| n.as_bytes() == e.name))
        .filter(|e| tx.fs.features.iter().any(|(n, _, _)| n.as_bytes() == e.name))
        .collect())
}

/// Fields of a dataset's ZAP part that this code does not know. The
/// kernel carries only the per-dataset features, the remap dead list and an
/// ivset guid over to a snapshot or clone, and frees the rest with the
/// dataset object, so the fields it knows of and leaves alone are no reason
/// to refuse: the resume state of a receive (`resume_*`, which stays in part
/// on a finished dataset), the bookmark ZAP reference, the ivset guid and
/// the raw-received mark.
fn check_ds_zap(tx: &Tx, obj: u64) -> Result<()> {
    let dn = tx.dnode(Os::Mos, obj)?;
    if !dmu::ot_is_zap(dn.ty) {
        return Ok(());
    }
    for e in tx.zap_entries(Os::Mos, obj)? {
        let n = e.name_str();
        let known = tx.fs.features.iter().any(|(f, _, _)| *f == n);
        if !known
            && n != "com.delphix:remap_deadlist"
            && !n.is_empty()
            && !super::resume::is_resume_field(&n)
        {
            // Other fields (bookmarks, redaction, ivset) are not part of
            // what a snapshot or a clone copies here.
            if n.starts_with("com.delphix:") {
                return Err(refuse(format!("zfs: the dataset has the field {n}, which is not carried over")));
            }
        }
    }
    Ok(())
}

/// Copies the active features of `from` to the new dataset object `to`.
fn copy_features(tx: &mut Tx, from: u64, to: u64) -> Result<()> {
    let feats = ds_features(tx, from)?;
    if feats.is_empty() {
        return Ok(());
    }
    tx.zapify(Os::Mos, to)?;
    let mut e = tx.zap_entries(Os::Mos, to)?;
    for f in feats {
        let name = f.name_str();
        tx.feature_incr(&name, 1);
        e.push(f);
    }
    tx.zap_write(Os::Mos, to, e)
}

/// Gives back the references of the features active on a dataset.
fn drop_features(tx: &mut Tx, obj: u64) -> Result<()> {
    for f in ds_features(tx, obj)? {
        tx.feature_incr(&f.name_str(), -1);
    }
    Ok(())
}

// ---- block pointer objects ----------------------------------------------------

fn bpobj_size(tx: &Tx) -> Result<usize> {
    if tx.pool.version < 26 {
        return Err(refuse("zfs: pool version too old for dead lists"));
    }
    let live = tx
        .fs
        .features
        .iter()
        .any(|(n, _, _)| n == "com.delphix:livelist");
    Ok(if live { 56 } else { 48 })
}

/// `bpobj_alloc`.
pub fn bpobj_alloc(tx: &mut Tx) -> Result<u64> {
    let size = bpobj_size(tx)?;
    tx.new_object(Os::Mos, ot::BPOBJ, ot::BPOBJ_HDR, vec![0u8; size], BPOBJ_BLOCK, 17, 0)
}

/// `bpobj_alloc_empty`: the shared empty bpobj once the feature is enabled.
pub fn bpobj_alloc_empty(tx: &mut Tx) -> Result<u64> {
    if !tx.fs.features.iter().any(|(n, _, _)| n == FEAT_EMPTY) {
        return bpobj_alloc(tx);
    }
    let have = zlookup(tx, 1, "empty_bpobj")?;
    let obj = match have {
        Some(o) if o != 0 => o,
        _ => {
            let o = bpobj_alloc(tx)?;
            tx.zap_set_u64(Os::Mos, 1, b"empty_bpobj", o)?;
            o
        }
    };
    tx.feature_incr(FEAT_EMPTY, 1);
    Ok(obj)
}

fn empty_obj(tx: &Tx) -> Result<u64> {
    Ok(zlookup(tx, 1, "empty_bpobj")?.unwrap_or(0))
}

/// (used, comp, uncomp) of a bpobj.
pub fn bpobj_space(tx: &Tx, obj: u64) -> Result<(u64, u64, u64)> {
    let b = tx.bonus(Os::Mos, obj)?;
    if b.len() < 32 {
        return Err(refuse("zfs: old-format block pointer list"));
    }
    Ok((r64(&b, 8, false), r64(&b, 16, false), r64(&b, 24, false)))
}

fn bpobj_is_empty(tx: &Tx, obj: u64) -> Result<bool> {
    let b = tx.bonus(Os::Mos, obj)?;
    Ok(r64(&b, 0, false) == 0 && (b.len() < 48 || r64(&b, 40, false) == 0))
}

fn subobjs_of(tx: &Tx, obj: u64) -> Result<Vec<u64>> {
    let b = tx.bonus(Os::Mos, obj)?;
    if b.len() < 48 {
        return Ok(Vec::new());
    }
    let (so, n) = (r64(&b, 32, false), r64(&b, 40, false));
    if so == 0 || n == 0 {
        return Ok(Vec::new());
    }
    if n > 1 << 24 {
        return Err(corrupt("too many sub-lists in a block pointer list"));
    }
    let dn = tx.dnode(Os::Mos, so)?;
    let bs = dn.datablksz.max(8);
    let mut out = Vec::with_capacity(n as usize);
    let per = bs / 8;
    let mut blk = 0u64;
    while (out.len() as u64) < n {
        let data = tx
            .read_block(Os::Mos, so, blk)?
            .ok_or_else(|| corrupt("hole in a sub-list array"))?;
        for i in 0..per as usize {
            if out.len() as u64 >= n {
                break;
            }
            if (i + 1) * 8 > data.len() {
                return Err(corrupt("short sub-list array block"));
            }
            out.push(r64(&data, i * 8, false));
        }
        blk += 1;
    }
    Ok(out)
}

/// Releases every block a bpobj (and its sub-lists) points to.
fn bpobj_free_blocks(tx: &mut Tx, obj: u64, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(corrupt("block pointer lists nested too deep"));
    }
    let b = tx.bonus(Os::Mos, obj)?;
    if b.len() < 32 {
        return Err(refuse("zfs: old-format block pointer list"));
    }
    let n = r64(&b, 0, false);
    let dn = tx.dnode(Os::Mos, obj)?;
    let bs = dn.datablksz.max(BP_SIZE as u64);
    let per = bs / BP_SIZE as u64;
    let freed = if b.len() >= 56 { r64(&b, 48, false) } else { 0 };
    if freed != 0 {
        return Err(refuse("zfs: a list of frees (live list) cannot be released here"));
    }
    let mut left = n;
    let mut blk = 0u64;
    while left > 0 {
        let data = tx
            .read_block(Os::Mos, obj, blk)?
            .ok_or_else(|| corrupt("hole in a block pointer list"))?;
        let take = left.min(per);
        for i in 0..take as usize {
            let at = i * BP_SIZE;
            if at + BP_SIZE > data.len() {
                return Err(corrupt("short block pointer list block"));
            }
            let bp = Bp::decode(&data[at..at + BP_SIZE], false);
            tx.free_block_now(&bp)?;
        }
        left -= take;
        blk += 1;
    }
    for s in subobjs_of(tx, obj)? {
        if s == empty_obj(tx)? {
            continue;
        }
        bpobj_free_blocks(tx, s, depth + 1)?;
    }
    Ok(())
}

/// `bpobj_free`: the object, its sub-list array and the sub-lists.
pub fn bpobj_free(tx: &mut Tx, obj: u64, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(corrupt("block pointer lists nested too deep"));
    }
    let b = tx.bonus(Os::Mos, obj)?;
    if b.len() >= 48 {
        let so = r64(&b, 32, false);
        for s in subobjs_of(tx, obj)?.into_iter().rev() {
            bpobj_free(tx, s, depth + 1)?;
        }
        if so != 0 {
            tx.free_object(Os::Mos, so)?;
        }
    }
    tx.free_object(Os::Mos, obj)
}

/// `bpobj_enqueue_subobj`: `sub` becomes a sub-list of `obj` (which is not
/// the shared empty list); an empty one is released instead.
pub fn bpobj_add_sub(tx: &mut Tx, obj: u64, sub: u64) -> Result<()> {
    let empty = empty_obj(tx)?;
    if empty != 0 && sub == empty {
        return super::write_dsl::decr_empty(tx, empty);
    }
    if bpobj_is_empty(tx, sub)? {
        return bpobj_free(tx, sub, 0);
    }
    let b = tx.bonus(Os::Mos, obj)?;
    if b.len() < 48 {
        return Err(refuse("zfs: block pointer list without sub-list support"));
    }
    let (used, comp, uncomp) = bpobj_space(tx, sub)?;
    let mut so = r64(&b, 32, false);
    let n = r64(&b, 40, false);
    if so == 0 {
        so = tx.new_object(Os::Mos, ot::BPOBJ_SUBOBJ, 0, Vec::new(), BPOBJ_BLOCK, 17, 0)?;
    }
    let bs = tx.dnode(Os::Mos, so)?.datablksz;
    let blk = n * 8 / bs;
    let mut data = tx
        .read_block(Os::Mos, so, blk)?
        .unwrap_or_else(|| vec![0u8; bs as usize]);
    let at = ((n * 8) % bs) as usize;
    data[at..at + 8].copy_from_slice(&sub.to_le_bytes());
    tx.set_block(Os::Mos, so, blk, Blk::Data(data))?;
    let mut nb = tx.bonus(Os::Mos, obj)?;
    w64(&mut nb, 32, so);
    w64(&mut nb, 40, n + 1);
    for (at, d) in [(8, used), (16, comp), (24, uncomp)] {
        let v = r64(&nb, at, false).wrapping_add(d);
        w64(&mut nb, at, v);
    }
    tx.set_bonus(Os::Mos, obj, nb)
}

// ---- dead lists ---------------------------------------------------------------

/// `dsl_deadlist_alloc`.
pub fn dl_alloc(tx: &mut Tx) -> Result<u64> {
    if tx.pool.version < 26 {
        return Err(refuse("zfs: pool version too old for dead lists"));
    }
    tx.new_zap(Os::Mos, ot::DEADLIST, ot::DEADLIST_HDR, vec![0u8; 320], 0)
}

/// The entries of a dead list: key (hex) -> bpobj.
pub fn dl_keys(tx: &Tx, dl: u64) -> Result<BTreeMap<u64, u64>> {
    let dn = tx.dnode(Os::Mos, dl)?;
    if dn.ty != ot::DEADLIST || dn.bonustype != ot::DEADLIST_HDR {
        return Err(refuse("zfs: old-format dead list"));
    }
    let mut keys = BTreeMap::new();
    for e in tx.zap_entries(Os::Mos, dl)? {
        let s = std::str::from_utf8(&e.name).map_err(|_| corrupt("bad dead list key"))?;
        let k = u64::from_str_radix(s, 16).map_err(|_| corrupt("bad dead list key"))?;
        keys.insert(k, e.first());
    }
    Ok(keys)
}

/// `dsl_deadlist_clone`: the keys below `maxtxg`, each with an empty list.
pub fn dl_clone(tx: &mut Tx, dl: u64, maxtxg: u64) -> Result<u64> {
    let keys = dl_keys(tx, dl)?;
    let new = dl_alloc(tx)?;
    let mut e = Vec::new();
    for (&k, _) in keys.range(..maxtxg) {
        let o = bpobj_alloc_empty(tx)?;
        e.push(zapw::entry_u64(format!("{k:x}").as_bytes(), o));
    }
    tx.zap_write(Os::Mos, new, e)?;
    Ok(new)
}

/// `dsl_deadlist_add_key`: a new key above every other.
pub fn dl_add_key(tx: &mut Tx, dl: u64, mintxg: u64) -> Result<()> {
    let o = bpobj_alloc_empty(tx)?;
    let mut e = tx.zap_entries(Os::Mos, dl)?;
    e.push(zapw::entry_u64(format!("{mintxg:x}").as_bytes(), o));
    tx.zap_write(Os::Mos, dl, e)
}

/// `dle_enqueue_subobj`: `obj` goes under the entry `key` of the list.
fn dle_enqueue_sub(tx: &mut Tx, dl: u64, key: u64, entry_obj: u64, obj: u64) -> Result<()> {
    let empty = empty_obj(tx)?;
    if empty == 0 || entry_obj != empty {
        return bpobj_add_sub(tx, entry_obj, obj);
    }
    super::write_dsl::decr_empty(tx, empty)?;
    tx.zap_set_u64(Os::Mos, dl, format!("{key:x}").as_bytes(), obj)
}

/// `dsl_deadlist_remove_key`: the entry joins the one before it.
pub fn dl_remove_key(tx: &mut Tx, dl: u64, mintxg: u64) -> Result<()> {
    let keys = dl_keys(tx, dl)?;
    let obj = *keys
        .get(&mintxg)
        .ok_or_else(|| corrupt("dead list key not found"))?;
    let (pk, pobj) = keys
        .range(..mintxg)
        .next_back()
        .map(|(a, b)| (*a, *b))
        .ok_or_else(|| corrupt("dead list key without a previous one"))?;
    dle_enqueue_sub(tx, dl, pk, pobj, obj)?;
    tx.zap_remove(Os::Mos, dl, format!("{mintxg:x}").as_bytes())?;
    Ok(())
}

/// `dsl_deadlist_space_range`: space of the entries with `min <= key < max`.
pub fn dl_space_range(tx: &Tx, dl: u64, min: u64, max: u64) -> Result<(u64, u64, u64)> {
    let mut t = (0u64, 0u64, 0u64);
    for (_, &o) in dl_keys(tx, dl)?.range(min..) .take_while(|(k, _)| **k < max) {
        let (u, c, n) = bpobj_space(tx, o)?;
        t = (t.0.wrapping_add(u), t.1.wrapping_add(c), t.2.wrapping_add(n));
    }
    Ok(t)
}

/// The total of a dead list (its header).
pub fn dl_total(tx: &Tx, dl: u64) -> Result<(u64, u64, u64)> {
    let b = tx.bonus(Os::Mos, dl)?;
    if b.len() < 24 {
        return Err(corrupt("short dead list header"));
    }
    Ok((r64(&b, 0, false), r64(&b, 8, false), r64(&b, 16, false)))
}

fn dl_header_add(tx: &mut Tx, dl: u64, d: (i64, i64, i64)) -> Result<()> {
    for (at, v) in [(0, d.0), (8, d.1), (16, d.2)] {
        add_field(tx, dl, at, v)?;
    }
    Ok(())
}

/// `dsl_deadlist_move_bpobj`, with the blocks given back to the pool at
/// once (this engine has no asynchronous free list): the entries with
/// `key >= mintxg` are released.
pub fn dl_free_from(tx: &mut Tx, dl: u64, mintxg: u64) -> Result<()> {
    let keys = dl_keys(tx, dl)?;
    let empty = empty_obj(tx)?;
    let mut e = tx.zap_entries(Os::Mos, dl)?;
    for (&k, &o) in keys.range(mintxg..) {
        let (u, c, n) = bpobj_space(tx, o)?;
        if empty != 0 && o == empty {
            super::write_dsl::decr_empty(tx, empty)?;
        } else {
            bpobj_free_blocks(tx, o, 0)?;
            bpobj_free(tx, o, 0)?;
        }
        dl_header_add(tx, dl, (-(u as i64), -(c as i64), -(n as i64)))?;
        let name = format!("{k:x}");
        e.retain(|x| x.name != name.as_bytes());
    }
    tx.zap_write(Os::Mos, dl, e)
}

/// `dsl_deadlist_merge`: the entries of the list `from` join `dl`; `from`
/// is left empty.
pub fn dl_merge(tx: &mut Tx, dl: u64, from: u64) -> Result<()> {
    let src = dl_keys(tx, from)?;
    for (&birth, &obj) in &src {
        let (u, c, n) = bpobj_space(tx, obj)?;
        dl_header_add(tx, dl, (u as i64, c as i64, n as i64))?;
        let keys = dl_keys(tx, dl)?;
        let (k, eo) = keys
            .range(..=birth)
            .next_back()
            .map(|(a, b)| (*a, *b))
            .ok_or_else(|| corrupt("dead list entry without a place"))?;
        dle_enqueue_sub(tx, dl, k, eo, obj)?;
    }
    tx.zap_write(Os::Mos, from, Vec::new())?;
    tx.set_bonus(Os::Mos, from, vec![0u8; 320])
}

/// `dsl_deadlist_free`.
pub fn dl_free(tx: &mut Tx, dl: u64) -> Result<()> {
    let empty = empty_obj(tx)?;
    for (_, o) in dl_keys(tx, dl)? {
        if empty != 0 && o == empty {
            super::write_dsl::decr_empty(tx, empty)?;
        } else {
            bpobj_free(tx, o, 0)?;
        }
    }
    tx.free_object(Os::Mos, dl)
}

// ---- bookmarks ----------------------------------------------------------------------

const DS_BOOKMARKS: &str = "com.delphix:bookmarks";
const ZBM_HAS_FBN: u64 = 1;
const ZBM_SNAPSHOT_EXISTS: u64 = 2;

/// One bookmark of a head dataset (`zfs_bookmark_phys_t`: 3 numbers in the
/// first format, 12 in the second).
struct Bookmark {
    name: Vec<u8>,
    w: Vec<u64>,
}

impl Bookmark {
    fn txg(&self) -> u64 {
        self.w.get(1).copied().unwrap_or(0)
    }
    fn flags(&self) -> u64 {
        self.w.get(4).copied().unwrap_or(0)
    }
    fn fbn(&self) -> bool {
        self.flags() & ZBM_HAS_FBN != 0
    }
}

/// The bookmarks of a head dataset in the order of `dsl_bookmark_compare`
/// (birth txg, has-FBN, name), and the object that holds them (0: none).
fn bookmarks(tx: &Tx, head: u64) -> Result<(u64, Vec<Bookmark>)> {
    let obj = zfield(tx, head, DS_BOOKMARKS)?;
    if obj == 0 {
        return Ok((0, Vec::new()));
    }
    let mut v: Vec<Bookmark> = tx
        .zap_entries(Os::Mos, obj)?
        .into_iter()
        .map(|e| Bookmark { name: e.name, w: e.values })
        .collect();
    v.sort_by(|a, b| {
        (a.txg(), a.flags() & ZBM_HAS_FBN, &a.name).cmp(&(b.txg(), b.flags() & ZBM_HAS_FBN, &b.name))
    });
    Ok((obj, v))
}

/// `dsl_bookmark_snapshotted`: a snapshot is taken of `head`, whose new
/// dead list is `dl`: the bookmarks after the previous snapshot that count
/// their freed space need a key at their birth.
fn bookmark_snapshotted(tx: &mut Tx, head: &DslDataset, dl: u64) -> Result<()> {
    let (_, list) = bookmarks(tx, head.obj)?;
    let mut last = u64::MAX;
    for b in list.iter().rev() {
        if b.txg() <= head.prev_snap_txg {
            break;
        }
        if b.fbn() && b.txg() != last {
            dl_add_key(tx, dl, b.txg())?;
            last = b.txg();
        }
    }
    Ok(())
}

/// `dsl_bookmark_ds_destroyed`: the snapshot `ds` (whose next is `next`) is
/// destroyed: the bookmarks between it and the snapshot before add what was
/// freed up to their birth to their "freed before next snapshot", and those
/// born with it lose their snapshot. True when a bookmark that counts freed
/// space was born with the snapshot (its dead list key stays).
fn bookmark_ds_destroyed(tx: &mut Tx, ds: &DslDataset, next: &DslDataset, head: u64) -> Result<bool> {
    let (obj, list) = bookmarks(tx, head)?;
    if obj == 0 {
        return Ok(false);
    }
    let mut e = tx.zap_entries(Os::Mos, obj)?;
    let mut rv = false;
    for b in list.iter().filter(|b| b.fbn() && b.w.len() >= 12) {
        let mut w = b.w.clone();
        if b.txg() >= ds.prev_snap_txg && b.txg() < ds.creation_txg {
            let (r, c, u) = dl_space_range(tx, next.deadlist, 0, b.txg())?;
            w[8] = w[8].wrapping_add(r);
            w[9] = w[9].wrapping_add(c);
            w[10] = w[10].wrapping_add(u);
        } else if b.txg() == ds.creation_txg {
            w[4] &= !ZBM_SNAPSHOT_EXISTS;
            rv = true;
        } else {
            continue;
        }
        if let Some(x) = e.iter_mut().find(|x| x.name == b.name) {
            *x = zapw::entry_ints(&b.name, 8, &w);
        }
    }
    tx.zap_write(Os::Mos, obj, e)?;
    Ok(rv)
}

/// What destroying a head dataset does to its bookmarks: the redaction
/// lists, the counts of the features and the bookmark ZAP go.
fn bookmarks_destroyed(tx: &mut Tx, head: u64) -> Result<()> {
    let (obj, list) = bookmarks(tx, head)?;
    if obj == 0 {
        return Ok(());
    }
    for b in &list {
        let red = b.w.get(3).copied().unwrap_or(0);
        if red != 0 {
            if tx.dnode(Os::Mos, red)?.spill.is_some() {
                tx.feature_incr("com.delphix:redaction_list_spill", -1);
            }
            tx.free_object(Os::Mos, red)?;
            tx.feature_incr("com.delphix:redaction_bookmarks", -1);
        }
        if b.fbn() {
            tx.feature_incr("com.delphix:bookmark_written", -1);
        }
        // `dsl_bookmark_destroy_sync_impl` gives back the reference of the
        // larger bookmark format that a bookmark with an ivset guid, a
        // written-space count or a redaction list took when it was made;
        // destroying the head with its bookmarks gives it back the same way
        // (the kernel's head destroy leaves the count high, never low).
        if b.w.len() * 8 > 24 && tx.fs.features.iter().any(|(n, _, _)| n == "com.datto:bookmark_v2") {
            tx.feature_incr("com.datto:bookmark_v2", -1);
        }
    }
    tx.free_object(Os::Mos, obj)?;
    tx.feature_incr(DS_BOOKMARKS, -1);
    Ok(())
}

// ---- remap dead lists (removed devices) -------------------------------------------

const DS_REMAP: &str = "com.delphix:remap_deadlist";
const FEAT_OBSOLETE: &str = "com.delphix:obsolete_counts";
/// Pool directory key of the pool's list of blocks to mark obsolete.
const POOL_OBSOLETE: &str = "com.delphix:obsolete_bpobj";

fn set_ds_field(tx: &mut Tx, obj: u64, name: &str, v: u64) -> Result<()> {
    add_dir_field(tx, obj, name, v)
}

fn unset_ds_field(tx: &mut Tx, obj: u64, name: &str) -> Result<()> {
    let dn = tx.dnode(Os::Mos, obj)?;
    if !dmu::ot_is_zap(dn.ty) {
        return Ok(());
    }
    let mut e = tx.zap_entries(Os::Mos, obj)?;
    let n = e.len();
    e.retain(|x| x.name != name.as_bytes());
    if e.len() != n {
        tx.zap_write(Os::Mos, obj, e)?;
    }
    Ok(())
}

/// `dsl_dataset_create_remap_deadlist`: a list with the keys of the
/// dataset's own dead list, each with an empty list.
fn remap_create(tx: &mut Tx, ds: &DslDataset, ds_obj: u64) -> Result<u64> {
    let o = dl_clone(tx, ds.deadlist, u64::MAX)?;
    set_ds_field(tx, ds_obj, DS_REMAP, o)?;
    tx.feature_incr(FEAT_OBSOLETE, 1);
    Ok(o)
}

/// `dsl_dataset_destroy_remap_deadlist`: the list and the feature count.
fn remap_destroy(tx: &mut Tx, ds_obj: u64, dl: u64) -> Result<()> {
    dl_free(tx, dl)?;
    unset_ds_field(tx, ds_obj, DS_REMAP)?;
    tx.feature_incr(FEAT_OBSOLETE, -1);
    Ok(())
}

/// `dsl_deadlist_move_bpobj`: the entries with `key >= mintxg` become
/// sub-lists of `bpo`.
fn dl_move_to_bpobj(tx: &mut Tx, dl: u64, bpo: u64, mintxg: u64) -> Result<()> {
    let keys = dl_keys(tx, dl)?;
    for (&k, &o) in keys.range(mintxg..) {
        let (u, c, n) = bpobj_space(tx, o)?;
        bpobj_add_sub(tx, bpo, o)?;
        dl_header_add(tx, dl, (-(u as i64), -(c as i64), -(n as i64)))?;
        tx.zap_remove(Os::Mos, dl, format!("{k:x}").as_bytes())?;
    }
    Ok(())
}

/// `dsl_pool_create_obsolete_bpobj` when the pool has none yet.
fn obsolete_bpobj(tx: &mut Tx) -> Result<u64> {
    if let Some(o) = zlookup(tx, 1, POOL_OBSOLETE)? {
        if o != 0 {
            return Ok(o);
        }
    }
    let o = bpobj_alloc(tx)?;
    tx.zap_set_u64(Os::Mos, 1, POOL_OBSOLETE.as_bytes(), o)?;
    tx.feature_incr(FEAT_OBSOLETE, 1);
    Ok(o)
}

/// `dsl_destroy_snapshot_handle_remaps`.
fn handle_remaps(tx: &mut Tx, ds: &DslDataset, ds_obj: u64, next: &DslDataset, next_obj: u64) -> Result<()> {
    let nrd = zfield(tx, next_obj, DS_REMAP)?;
    if nrd != 0 {
        let bpo = obsolete_bpobj(tx)?;
        dl_move_to_bpobj(tx, nrd, bpo, ds.prev_snap_txg)?;
    }
    let ord = zfield(tx, ds_obj, DS_REMAP)?;
    if ord != 0 {
        let mut nrd = zfield(tx, next_obj, DS_REMAP)?;
        if nrd == 0 {
            nrd = remap_create(tx, next, next_obj)?;
        }
        dl_merge(tx, nrd, ord)?;
        remap_destroy(tx, ds_obj, ord)?;
    }
    Ok(())
}

// ---- encryption --------------------------------------------------------------------

const FEAT_ENCRYPTION: &str = "com.datto:encryption";
const DD_CRYPTO: &str = "com.datto:crypto_key_obj";

/// The crypto key object of a directory (0 when it is not encrypted).
pub fn dir_crypto(tx: &Tx, dir: u64) -> Result<u64> {
    zfield(tx, dir, DD_CRYPTO)
}

/// Adds a number to the ZAP part of an object (made a ZAP first).
fn add_dir_field(tx: &mut Tx, obj: u64, name: &str, v: u64) -> Result<()> {
    tx.zapify(Os::Mos, obj)?;
    let mut e = tx.zap_entries(Os::Mos, obj)?;
    e.retain(|x| x.name != name.as_bytes());
    e.push(zapw::entry_u64(name.as_bytes(), v));
    tx.zap_write(Os::Mos, obj, e)
}

/// `dsl_crypto_key_create_sync` for keys wrapped already: the key object.
pub fn crypto_key_create(tx: &mut Tx, k: &super::crypt::KeyObj) -> Result<u64> {
    let obj = tx.new_zap(Os::Mos, ot::NEWTYPE | 0x40 | 4, 0, Vec::new(), 0)?;
    let bytes = |b: &[u8]| b.iter().map(|&x| u64::from(x)).collect::<Vec<u64>>();
    let e = vec![
        zapw::entry_u64(b"DSL_CRYPTO_SUITE", k.crypt),
        zapw::entry_u64(b"DSL_CRYPTO_ROOT_DDOBJ", k.root_ddobj),
        zapw::entry_u64(b"DSL_CRYPTO_GUID", k.guid),
        zapw::entry_ints(b"DSL_CRYPTO_IV", 1, &bytes(&k.iv)),
        zapw::entry_ints(b"DSL_CRYPTO_MAC", 1, &bytes(&k.mac)),
        zapw::entry_ints(b"DSL_CRYPTO_MASTER_KEY_1", 1, &bytes(&k.master)),
        zapw::entry_ints(b"DSL_CRYPTO_HMAC_KEY_1", 1, &bytes(&k.hmac)),
        zapw::entry_u64(b"keyformat", k.keyformat),
        zapw::entry_u64(b"pbkdf2salt", k.salt),
        zapw::entry_u64(b"pbkdf2iters", k.iters),
        zapw::entry_u64(b"DSL_CRYPTO_REFCOUNT", 1),
        zapw::entry_u64(b"DSL_CRYPTO_VERSION", 1),
    ];
    tx.zap_write(Os::Mos, obj, e)?;
    Ok(obj)
}

/// `dsl_dataset_create_crypt_sync` for a dataset of its own key: the key
/// object goes on the directory and the encryption feature on the dataset.
pub fn crypto_attach(tx: &mut Tx, dir: u64, ds: u64, dck: u64) -> Result<()> {
    if !tx.fs.features.iter().any(|(n, _, _)| n == FEAT_ENCRYPTION) {
        return Err(refuse("zfs: the pool does not have the encryption feature"));
    }
    add_dir_field(tx, dir, DD_CRYPTO, dck)?;
    add_dir_field(tx, ds, FEAT_ENCRYPTION, 0)?;
    tx.feature_incr(FEAT_ENCRYPTION, 1);
    Ok(())
}

/// A user more or less of a key object (`zap_increment` of its reference
/// count); the last one takes the object away.
pub fn crypto_key_ref(tx: &mut Tx, dck: u64, delta: i64) -> Result<()> {
    let mut e = tx.zap_entries(Os::Mos, dck)?;
    let Some(r) = e.iter_mut().find(|x| x.name == b"DSL_CRYPTO_REFCOUNT") else {
        return Err(corrupt("a key object without a reference count"));
    };
    let n = r.first();
    if delta < 0 && n <= delta.unsigned_abs() {
        return tx.free_object(Os::Mos, dck);
    }
    let v = if delta < 0 { n - delta.unsigned_abs() } else { n + delta as u64 };
    *r = zapw::entry_u64(b"DSL_CRYPTO_REFCOUNT", v);
    tx.zap_write(Os::Mos, dck, e)
}

// ---- the DSL "$ORIGIN" ----------------------------------------------------------

/// The origin snapshot every filesystem starts from, if the pool has one.
pub fn origin_snapshot(tx: &Tx) -> Result<Option<u64>> {
    let Some(root) = tx.fs.objdir_u64("root_dataset") else {
        return Err(corrupt("no root dataset"));
    };
    let rd = dir_get(tx, root)?;
    let Some(od) = zlookup(tx, rd.child_zap, "$ORIGIN")? else {
        return Ok(None);
    };
    let d = dir_get(tx, od)?;
    if d.head_dataset == 0 {
        return Ok(None);
    }
    let h = ds_get(tx, d.head_dataset)?;
    Ok((h.prev_snap_obj != 0).then_some(h.prev_snap_obj))
}

/// `dsl_fs_ss_count_adjust` up the tree from `dir`.
pub fn count_adjust(tx: &mut Tx, mut dir: u64, delta: i64, prop: &str) -> Result<()> {
    if delta == 0 {
        return Ok(());
    }
    let mut guard = 0;
    while dir != 0 && guard < 64 {
        guard += 1;
        let dn = tx.dnode(Os::Mos, dir)?;
        if !dmu::ot_is_zap(dn.ty) {
            return Ok(());
        }
        let Some(c) = zlookup(tx, dir, prop)? else {
            return Ok(());
        };
        let v = (c as i64).wrapping_add(delta);
        if v < 0 {
            return Err(corrupt("negative dataset count"));
        }
        tx.zap_set_u64(Os::Mos, dir, prop.as_bytes(), v as u64)?;
        dir = dir_get(tx, dir)?.parent;
    }
    Ok(())
}

pub const FS_COUNT: &str = "com.joyent:filesystem_count";
pub const SS_COUNT: &str = "com.joyent:snapshot_count";
pub const SNAPS_CHANGED: &str = "com.ixsystems:snapshots_changed";

/// `dsl_dir_snap_cmtime_update`.
pub fn snap_cmtime_update(tx: &mut Tx, dir: u64) -> Result<()> {
    if !tx
        .fs
        .features
        .iter()
        .any(|(n, _, _)| n == "com.delphix:extensible_dataset")
    {
        return Ok(());
    }
    tx.zapify(Os::Mos, dir)?;
    let t = super::write::clock();
    let mut e = tx.zap_entries(Os::Mos, dir)?;
    e.retain(|x| x.name != SNAPS_CHANGED.as_bytes());
    e.push(zapw::entry_ints(SNAPS_CHANGED.as_bytes(), 8, &[t.as_secs(), t.subsec_nanos() as u64]));
    tx.zap_write(Os::Mos, dir, e)
}


// ---- properties ---------------------------------------------------------------

use super::props::PVal;

/// Adds properties to a DSL props ZAP (numbers as one 8-byte integer, strings
/// as a byte array with its NUL).
pub fn put_props(tx: &mut Tx, props_zap: u64, props: &[(String, PVal)]) -> Result<()> {
    let mut e = tx.zap_entries(Os::Mos, props_zap)?;
    for (n, v) in props {
        e.retain(|x| x.name != n.as_bytes());
        e.push(match v {
            PVal::Num(x) => zapw::entry_u64(n.as_bytes(), *x),
            PVal::Str(s) => {
                let mut b: Vec<u64> = s.bytes().map(u64::from).collect();
                b.push(0);
                zapw::entry_ints(n.as_bytes(), 1, &b)
            }
        });
    }
    tx.zap_write(Os::Mos, props_zap, e)
}

/// A numeric property stored locally on a directory (not inherited).
pub fn dir_prop(tx: &Tx, dir: &DslDir, name: &str) -> Result<Option<u64>> {
    if dir.props_zap == 0 {
        return Ok(None);
    }
    Ok(tx
        .zap_entries(Os::Mos, dir.props_zap)?
        .iter()
        .find(|e| e.name == name.as_bytes() && e.int_len == 8)
        .map(|e| e.first()))
}

// ---- directories and datasets -----------------------------------------------------

pub const USED_HEAD: usize = 0;
pub const USED_SNAP: usize = 1;
pub const USED_CHILD_RSRV: usize = 3;
pub const USED_REFRSRV: usize = 4;

fn now_secs() -> u64 {
    super::write::clock().as_secs()
}

/// `dsl_dir_create_sync`: a directory below `parent` named `name`.
pub fn dir_create(tx: &mut Tx, parent: u64, name: &str) -> Result<u64> {
    let pd = dir_get(tx, parent)?;
    if pd.child_zap == 0 {
        return Err(corrupt("directory without a child map"));
    }
    if zlookup(tx, pd.child_zap, name)?.is_some() {
        return Err(refuse(format!("zfs: the dataset '{name}' exists already")));
    }
    let dd = tx.new_object(Os::Mos, ot::DSL_DIR, ot::DSL_DIR, vec![0u8; 256], 512, 17, 0)?;
    let mut e = tx.zap_entries(Os::Mos, pd.child_zap)?;
    e.push(zapw::entry_u64(name.as_bytes(), dd));
    tx.zap_write(Os::Mos, pd.child_zap, e)?;
    count_adjust(tx, parent, 1, FS_COUNT)?;
    let props = tx.new_zap(Os::Mos, ot::DSL_PROPS, 0, Vec::new(), 0)?;
    let child = tx.new_zap(Os::Mos, ot::DSL_DIR_CHILD_MAP, 0, Vec::new(), 0)?;
    let flags = if tx.pool.version >= 13 { 1 } else { 0 };
    put_fields(tx, dd, &[(0, now_secs()), (16, parent), (32, child), (80, props), (96, flags)])?;
    Ok(dd)
}

/// `dsl_pool_create_origin`: the `$ORIGIN` directory below the root with
/// its dataset (no objset, no origin) and the snapshot every filesystem
/// starts from. Returns the snapshot.
pub fn create_origin(tx: &mut Tx) -> Result<u64> {
    let Some(root) = tx.fs.objdir_u64("root_dataset") else {
        return Err(corrupt("no root dataset"));
    };
    let dir = dir_create(tx, root, "$ORIGIN")?;
    let snapnames = tx.new_zap_norm(Os::Mos, ot::DSL_DS_SNAP_MAP, 0, 0, dmu::U8_TOUPPER)?;
    let ds = tx.new_object(Os::Mos, ot::DSL_DATASET, ot::DSL_DATASET, vec![0u8; 320], 512, 17, 0)?;
    let dl = dl_alloc(tx)?;
    let guid = unique_guid(tx, ds);
    let fsid = unique_guid(tx, ds ^ 0x5555);
    let mut b = vec![0u8; 320];
    let flags = if tx.pool.version >= 22 { DS_FLAG_UNIQUE_ACCURATE } else { 0 };
    for (at, v) in [
        (0, dir),
        (32, snapnames),
        (48, now_secs()),
        (56, tx.txg.max(1)),
        (64, dl),
        (104, fsid),
        (112, guid),
        (120, flags),
    ] {
        w64(&mut b, at, v);
    }
    tx.set_bonus(Os::Mos, ds, b)?;
    put_fields(tx, dir, &[(8, ds)])?;
    init_limits(tx, dir)?;
    snapshot_one(tx, ds, "$ORIGIN")
}

/// `dsl_dataset_create_sync_dd` for a head dataset of `dir`. With no origin
/// the one every filesystem starts from (`$ORIGIN`) is used.
pub fn ds_create(tx: &mut Tx, dir: u64, origin: Option<u64>, extra_flags: u64) -> Result<u64> {
    let origin = match origin {
        Some(o) => o,
        None => origin_snapshot(tx)?.ok_or_else(|| {
            corrupt("the pool has no origin snapshot ($ORIGIN) after it was made")
        })?,
    };
    let o = ds_get(tx, origin)?;
    if o.next_snap_obj == 0 {
        return Err(corrupt("the origin is not a snapshot"));
    }
    if o.flags & DS_FLAG_INCONSISTENT != 0 {
        return Err(refuse("zfs: the origin snapshot is inconsistent"));
    }
    check_ds_zap(tx, origin)?;
    let snapnames = tx.new_zap_norm(Os::Mos, ot::DSL_DS_SNAP_MAP, 0, 0, dmu::U8_TOUPPER)?;
    let ds = tx.new_object(Os::Mos, ot::DSL_DATASET, ot::DSL_DATASET, vec![0u8; 320], 512, 17, 0)?;
    let ohd = dir_get(tx, o.dir)?;
    if ohd.head_dataset == 0 {
        return Err(corrupt("origin directory without a head dataset"));
    }
    let ohds = ds_get(tx, ohd.head_dataset)?;
    let dl = dl_clone(tx, ohds.deadlist, o.creation_txg)?;
    let guid = unique_guid(tx, ds);
    let fsid = unique_guid(tx, ds ^ 0x5555);
    let flags = (o.flags & (DS_FLAG_INCONSISTENT | DS_FLAG_CI_DATASET))
        | extra_flags
        | if tx.pool.version >= 22 { DS_FLAG_UNIQUE_ACCURATE } else { 0 };
    let mut b = vec![0u8; 320];
    for (at, v) in [
        (0, dir),
        (8, origin),
        (16, o.creation_txg),
        (32, snapnames),
        (48, now_secs()),
        (56, tx.txg.max(1)),
        (64, dl),
        (72, o.referenced),
        (80, o.compressed),
        (88, o.uncompressed),
        (104, fsid),
        (112, guid),
        (120, flags),
    ] {
        w64(&mut b, at, v);
    }
    b[128..256].copy_from_slice(&o.bp.encode());
    tx.set_bonus(Os::Mos, ds, b)?;
    copy_features(tx, origin, ds)?;
    // The origin: one more child, and this dataset among its clones.
    add_field(tx, origin, 40, 1)?;
    let mut nc = o.next_clones;
    if nc == 0 {
        nc = tx.new_zap(Os::Mos, ot::NEXT_CLONES, 0, Vec::new(), 0)?;
        put_fields(tx, origin, &[(256, nc)])?;
    }
    zadd_int(tx, nc, ds)?;
    let od = dir_get(tx, o.dir)?;
    let mut clones = od.clones;
    if clones == 0 {
        clones = tx.new_zap(Os::Mos, ot::DSL_CLONES, 0, Vec::new(), 0)?;
        put_fields(tx, o.dir, &[(144, clones)])?;
    }
    zadd_int(tx, clones, ds)?;
    put_fields(tx, dir, &[(24, origin), (8, ds)])?;
    Ok(ds)
}

/// After a directory and its dataset exist: the counters of the filesystem
/// limits feature on a new leaf.
pub fn init_limits(tx: &mut Tx, dir: u64) -> Result<()> {
    let active = tx
        .fs
        .features
        .iter()
        .any(|(n, r, _)| n == "com.joyent:filesystem_limits" && *r > 0);
    if !active {
        return Ok(());
    }
    tx.zapify(Os::Mos, dir)?;
    let mut e = tx.zap_entries(Os::Mos, dir)?;
    e.push(zapw::entry_u64(FS_COUNT.as_bytes(), 0));
    e.push(zapw::entry_u64(SS_COUNT.as_bytes(), 0));
    tx.zap_write(Os::Mos, dir, e)
}

/// A refreservation of a dataset as the kernel keeps it (a property).
pub fn refreservation(tx: &Tx, dir: &DslDir) -> Result<u64> {
    Ok(dir_prop(tx, dir, "refreservation")?.unwrap_or(0))
}

// ---- snapshots ----------------------------------------------------------------------

/// The name of a snapshot in its head's snapnames ZAP.
pub fn snap_name(tx: &Tx, head: u64, snap: u64) -> Result<Option<String>> {
    let h = ds_get(tx, head)?;
    Ok(tx
        .zap_entries(Os::Mos, h.snapnames_zap)?
        .iter()
        .find(|e| e.first() == snap)
        .map(|e| e.name_str()))
}

pub fn snap_exists(tx: &Tx, head: &DslDataset, name: &str) -> Result<bool> {
    let up = name.to_ascii_uppercase();
    Ok(tx
        .zap_entries(Os::Mos, head.snapnames_zap)?
        .iter()
        .any(|e| e.name_str().to_ascii_uppercase() == up))
}

/// `dsl_dataset_snapshot_sync_impl`.
pub fn snapshot_one(tx: &mut Tx, head_obj: u64, name: &str) -> Result<u64> {
    let head = ds_get(tx, head_obj)?;
    if head.next_snap_obj != 0 {
        return Err(refuse("zfs: only a filesystem can be snapshotted"));
    }
    if head.flags & DS_FLAG_INCONSISTENT != 0 {
        // `dsl_dataset_snapshot_check_impl`: EBUSY, "we don't allow taking
        // snapshots of inconsistent datasets, such as those into which we
        // are currently receiving"
        let why = match super::resume::ResumeState::from_entries(&if dmu::ot_is_zap(tx.dnode(Os::Mos, head_obj)?.ty) {
            tx.zap_entries(Os::Mos, head_obj)?
        } else {
            Vec::new()
        }) {
            Some(r) => format!(
                "zfs: the dataset holds an interrupted receive of {} (resume state); the kernel refuses to snapshot an inconsistent dataset",
                r.to_name
            ),
            None => "zfs: the dataset is inconsistent; the kernel refuses to snapshot it".into(),
        };
        return Err(refuse(why));
    }
    if head.prev_snap_txg >= tx.txg {
        return Err(refuse("zfs: the dataset was snapshotted in this group already"));
    }
    if snap_exists(tx, &head, name)? {
        return Err(refuse(format!("zfs: the snapshot '{name}' exists already")));
    }
    check_ds_zap(tx, head_obj)?;
    let dir = dir_get(tx, head.dir)?;
    count_adjust(tx, head.dir, 1, SS_COUNT)?;
    let snap = tx.new_object(Os::Mos, ot::DSL_DATASET, ot::DSL_DATASET, vec![0u8; 320], 512, 17, 0)?;
    let mut b = vec![0u8; 320];
    let fsid = unique_guid(tx, snap);
    let guid = unique_guid(tx, snap ^ 0xaaaa);
    for (at, v) in [
        (0, head.dir),
        (8, head.prev_snap_obj),
        (16, head.prev_snap_txg),
        (24, head_obj),
        (40, 1),
        (48, now_secs()),
        (56, tx.txg),
        (64, head.deadlist),
        (72, head.referenced),
        (80, head.compressed),
        (88, head.uncompressed),
        (104, fsid),
        (112, guid),
        (120, head.flags),
    ] {
        w64(&mut b, at, v);
    }
    b[128..256].copy_from_slice(&head.bp.encode());
    tx.set_bonus(Os::Mos, snap, b)?;
    copy_features(tx, head_obj, snap)?;
    // A snapshot of an encrypted dataset gets an ivset guid (when the pool
    // has `bookmark_v2`).
    if dir_crypto(tx, head.dir)? != 0
        && tx.fs.features.iter().any(|(n, _, _)| n == "com.datto:bookmark_v2")
    {
        tx.zapify(Os::Mos, snap)?;
        let mut e = tx.zap_entries(Os::Mos, snap)?;
        e.push(zapw::entry_u64(b"com.datto:ivset_guid", unique_guid(tx, snap ^ 0x1eed)));
        tx.zap_write(Os::Mos, snap, e)?;
    }
    if head.prev_snap_obj != 0 {
        let p = ds_get(tx, head.prev_snap_obj)?;
        if p.next_snap_obj == head_obj {
            put_fields(tx, head.prev_snap_obj, &[(24, snap)])?;
        } else if p.next_clones != 0 {
            zdel_int(tx, p.next_clones, head_obj)?;
            zadd_int(tx, p.next_clones, snap)?;
        }
    }
    // A refreservation now charges the dataset's unique space too.
    let rr = refreservation(tx, &dir)?;
    if rr != 0 {
        if head.flags & DS_FLAG_UNIQUE_ACCURATE == 0 {
            return Err(refuse("zfs: the unique space of the dataset is not accurate"));
        }
        let delta = head.unique.min(rr);
        tx.dir_diduse(head.dir, USED_REFRSRV, delta as i64, 0, 0)?;
    }
    let ndl = dl_clone(tx, head.deadlist, u64::MAX)?;
    dl_add_key(tx, ndl, head.prev_snap_txg)?;
    bookmark_snapshotted(tx, &head, ndl)?;
    // The remap dead list moves to the snapshot; the head makes a new one
    // when it needs it.
    let hrd = zfield(tx, head_obj, DS_REMAP)?;
    if hrd != 0 {
        unset_ds_field(tx, head_obj, DS_REMAP)?;
        set_ds_field(tx, snap, DS_REMAP, hrd)?;
    }
    let flag = if tx.pool.version >= 22 { DS_FLAG_UNIQUE_ACCURATE } else { 0 };
    put_fields(
        tx,
        head_obj,
        &[(64, ndl), (8, snap), (16, tx.txg), (96, 0), (120, head.flags | flag)],
    )?;
    let mut e = tx.zap_entries(Os::Mos, head.snapnames_zap)?;
    e.push(zapw::entry_u64(name.as_bytes(), snap));
    tx.zap_write(Os::Mos, head.snapnames_zap, e)?;
    snap_cmtime_update(tx, head.dir)?;
    Ok(snap)
}

/// `dsl_dataset_recalc_head_uniq`.
fn recalc_head_uniq(tx: &mut Tx, head: u64) -> Result<()> {
    let h = ds_get(tx, head)?;
    let mrs = if h.prev_snap_obj != 0 {
        ds_get(tx, h.prev_snap_obj)?.referenced
    } else {
        0
    };
    let dlu = dl_total(tx, h.deadlist)?.0;
    let kept = mrs.checked_sub(dlu).ok_or_else(|| corrupt("dead list larger than the snapshot"))?;
    let uniq = h
        .referenced
        .checked_sub(kept)
        .ok_or_else(|| corrupt("referenced space below the shared space"))?;
    let flag = if tx.pool.version >= 22 { DS_FLAG_UNIQUE_ACCURATE } else { 0 };
    put_fields(tx, head, &[(96, uniq), (120, h.flags | flag)])
}

/// `dsl_dir_remove_clones_key`: the key leaves the dead lists of every clone
/// (and clone of a clone) that branched after it.
fn remove_clones_key(tx: &mut Tx, top: u64, mintxg: u64) -> Result<()> {
    let mut stack = vec![top];
    let mut guard = 0;
    while let Some(d) = stack.pop() {
        guard += 1;
        if guard > 100_000 {
            return Err(corrupt("too many clones"));
        }
        let dd = dir_get(tx, d)?;
        if dd.clones == 0 {
            continue;
        }
        for e in tx.zap_entries(Os::Mos, dd.clones)? {
            let c = ds_get(tx, e.first())?;
            let cd = dir_get(tx, c.dir)?;
            let otxg = if cd.origin != 0 { ds_get(tx, cd.origin)?.creation_txg } else { 0 };
            if otxg > mintxg {
                dl_remove_key(tx, c.deadlist, mintxg)?;
                let crd = zfield(tx, e.first(), DS_REMAP)?;
                if crd != 0 {
                    dl_remove_key(tx, crd, mintxg)?;
                }
                stack.push(c.dir);
            }
        }
    }
    Ok(())
}

/// `dsl_destroy_snapshot_sync_impl` (no deferral); the blocks that only the
/// snapshot kept are given back at once.
/// How many user holds a snapshot has (`ds_userrefs`).
pub fn hold_count(tx: &Tx, ds: &DslDataset) -> Result<u64> {
    if ds.userrefs == 0 {
        return Ok(0);
    }
    Ok(tx.zap_entries(Os::Mos, ds.userrefs)?.len() as u64)
}

/// `dsl_destroy_snapshot_check_impl` + `dsl_destroy_snapshot_sync_impl`: a
/// snapshot with holds is busy and one with clones stays, unless the
/// destroy is deferred: then it is only marked (`DS_FLAG_DEFER_DESTROY`) and
/// goes with its last hold or clone. True when it is gone now.
pub fn destroy_snapshot(tx: &mut Tx, snap: u64, defer: bool) -> Result<bool> {
    let ds = ds_get(tx, snap)?;
    if ds.next_snap_obj == 0 {
        return Err(refuse("zfs: not a snapshot"));
    }
    let held = hold_count(tx, &ds)? > 0;
    if defer {
        if tx.pool.version < 18 {
            return Err(refuse("zfs: this pool is too old for deferred destruction"));
        }
        if held || ds.num_children > 1 {
            put_fields(tx, snap, &[(120, ds.flags | DS_FLAG_DEFER_DESTROY)])?;
            return Ok(false);
        }
    } else {
        if held {
            return Err(refuse("zfs: the snapshot is held"));
        }
        if ds.num_children > 1 {
            return Err(refuse("zfs: the snapshot has clones"));
        }
    }
    destroy_snapshot_now(tx, snap)?;
    Ok(true)
}

/// `zfs hold`: a user hold named `tag` on a snapshot
/// (`dsl_dataset_user_hold_sync_one_impl`).
pub fn hold_snapshot(tx: &mut Tx, snap: u64, tag: &str) -> Result<()> {
    let ds = ds_get(tx, snap)?;
    if ds.next_snap_obj == 0 {
        return Err(refuse("zfs: only a snapshot is held"));
    }
    if tx.pool.version < 18 {
        return Err(refuse("zfs: this pool is too old for snapshot holds"));
    }
    if tag.is_empty() || tag.len() >= 256 || tag.contains('\0') {
        return Err(refuse("zfs: a hold tag has 1 to 255 characters"));
    }
    let mut z = ds.userrefs;
    if z == 0 {
        z = tx.new_zap(Os::Mos, ot::USERREFS, 0, Vec::new(), 0)?;
        put_fields(tx, snap, &[(272, z)])?;
    }
    let mut e = tx.zap_entries(Os::Mos, z)?;
    if e.iter().any(|x| x.name == tag.as_bytes()) {
        return Err(refuse(format!("zfs: the snapshot is held with the tag '{tag}' already")));
    }
    e.push(zapw::entry_u64(tag.as_bytes(), now_secs()));
    tx.zap_write(Os::Mos, z, e)
}

/// `zfs release`: takes the hold `tag` off a snapshot. With its last hold
/// gone a snapshot marked for deferred destruction (and without clones)
/// is destroyed. True when it is gone.
pub fn release_snapshot(tx: &mut Tx, snap: u64, tag: &str) -> Result<bool> {
    let ds = ds_get(tx, snap)?;
    if ds.next_snap_obj == 0 || ds.userrefs == 0 {
        return Err(FsError::NotFound(format!("the hold '{tag}'")));
    }
    if !tx.zap_remove(Os::Mos, ds.userrefs, tag.as_bytes())? {
        return Err(FsError::NotFound(format!("the hold '{tag}'")));
    }
    // A temporary hold is also on the pool's list (`dsl_pool_user_release`).
    if let Some(tmp) = tx.fs.objdir_u64("tmp_userrefs") {
        tx.zap_remove(Os::Mos, tmp, format!("{snap:x}-{tag}").as_bytes())?;
    }
    let left = hold_count(tx, &ds_get(tx, snap)?)?;
    if left == 0 && ds.flags & DS_FLAG_DEFER_DESTROY != 0 && ds.num_children == 1 {
        destroy_snapshot_now(tx, snap)?;
        return Ok(true);
    }
    Ok(false)
}

fn destroy_snapshot_now(tx: &mut Tx, snap: u64) -> Result<()> {
    let ds = ds_get(tx, snap)?;
    check_ds_zap(tx, snap)?;
    let book_exists = {
        let nx = ds_get(tx, ds.next_snap_obj)?;
        let head = dir_get(tx, ds.dir)?.head_dataset;
        bookmark_ds_destroyed(tx, &ds, &nx, head)?
    };
    let dir = ds.dir;
    let dird = dir_get(tx, dir)?;
    drop_features(tx, snap)?;
    let mut prev: Option<DslDataset> = None;
    let mut after_branch = false;
    if ds.prev_snap_obj != 0 {
        let p = ds_get(tx, ds.prev_snap_obj)?;
        after_branch = p.next_snap_obj != snap;
        if after_branch && p.next_clones != 0 {
            zdel_int(tx, p.next_clones, snap)?;
            if ds.next_snap_obj != 0 {
                zadd_int(tx, p.next_clones, ds.next_snap_obj)?;
            }
        }
        if !after_branch {
            put_fields(tx, ds.prev_snap_obj, &[(24, ds.next_snap_obj)])?;
        }
        prev = Some(ds_get(tx, ds.prev_snap_obj)?);
    }
    let nx = ds_get(tx, ds.next_snap_obj)?;
    if nx.prev_snap_obj != snap {
        return Err(corrupt("snapshot chain broken"));
    }
    let old_unique = nx.unique;
    put_fields(tx, ds.next_snap_obj, &[(8, ds.prev_snap_obj), (16, ds.prev_snap_txg)])?;
    if let (Some(p), false) = (&prev, after_branch) {
        let (used, _, _) = dl_space_range(tx, nx.deadlist, p.prev_snap_txg, ds.prev_snap_txg)?;
        add_field(tx, ds.prev_snap_obj, 96, used as i64)?;
    }
    let (u, c, n) = dl_space_range(tx, nx.deadlist, ds.prev_snap_txg, u64::MAX)?;
    tx.dir_diduse(dir, USED_SNAP, -(u as i64), -(c as i64), -(n as i64))?;
    dl_free_from(tx, nx.deadlist, ds.prev_snap_txg)?;
    dl_merge(tx, nx.deadlist, ds.deadlist)?;
    dl_free(tx, ds.deadlist)?;
    handle_remaps(tx, &ds, snap, &nx, ds.next_snap_obj)?;
    if !book_exists {
        remove_clones_key(tx, dir, ds.creation_txg)?;
    }
    let nx_is_snap = nx.next_snap_obj != 0;
    if nx_is_snap {
        let nn = ds_get(tx, nx.next_snap_obj)?;
        let (used, _, _) = dl_space_range(tx, nn.deadlist, ds.prev_snap_txg, ds.creation_txg)?;
        add_field(tx, ds.next_snap_obj, 96, used as i64)?;
        let hd = ds_get(tx, dird.head_dataset)?;
        if !book_exists {
            dl_remove_key(tx, hd.deadlist, ds.creation_txg)?;
        }
        let hrd = zfield(tx, dird.head_dataset, DS_REMAP)?;
        if hrd != 0 {
            dl_remove_key(tx, hrd, ds.creation_txg)?;
        }
    } else {
        recalc_head_uniq(tx, ds.next_snap_obj)?;
        let reserved = refreservation(tx, &dird)?;
        if old_unique < reserved {
            let new_unique = ds_get(tx, ds.next_snap_obj)?.unique;
            let d = new_unique
                .saturating_sub(old_unique)
                .min(reserved - old_unique);
            tx.dir_diduse(dir, USED_REFRSRV, -(d as i64), 0, 0)?;
        }
    }
    // Off the snapshot name list.
    let name = snap_name(tx, dird.head_dataset, snap)?
        .ok_or_else(|| corrupt("snapshot without a name"))?;
    let hd = ds_get(tx, dird.head_dataset)?;
    snap_cmtime_update(tx, dir)?;
    tx.zap_remove(Os::Mos, hd.snapnames_zap, name.as_bytes())?;
    count_adjust(tx, dir, -1, SS_COUNT)?;
    if ds.next_clones != 0 {
        tx.free_object(Os::Mos, ds.next_clones)?;
    }
    if ds.props != 0 {
        tx.free_object(Os::Mos, ds.props)?;
    }
    if ds.userrefs != 0 {
        tx.free_object(Os::Mos, ds.userrefs)?;
    }
    tx.free_object(Os::Mos, snap)
}

// ---- clones ---------------------------------------------------------------------------

/// `dmu_objset_clone_sync`: a clone of `origin` (a snapshot) named `name`
/// below `parent`; returns its directory and dataset.
pub fn clone_one(tx: &mut Tx, origin: u64, parent: u64, name: &str) -> Result<(u64, u64)> {
    let o = ds_get(tx, origin)?;
    if o.next_snap_obj == 0 {
        return Err(refuse("zfs: only a snapshot can be cloned"));
    }
    let dir = dir_create(tx, parent, name)?;
    let ds = ds_create(tx, dir, Some(origin), 0)?;
    // An encrypted clone shares the key object of its origin
    // (`dsl_crypto_key_clone_sync`).
    let dck = dir_crypto(tx, o.dir)?;
    if dck != 0 {
        crypto_key_ref(tx, dck, 1)?;
        add_dir_field(tx, dir, DD_CRYPTO, dck)?;
    }
    if tx
        .fs
        .features
        .iter()
        .any(|(n, _, _)| n == "com.delphix:livelist")
    {
        tx.zapify(Os::Mos, dir)?;
        let ll = dl_alloc(tx)?;
        let mut e = tx.zap_entries(Os::Mos, dir)?;
        e.push(zapw::entry_u64(b"com.delphix:livelist", ll));
        tx.zap_write(Os::Mos, dir, e)?;
        tx.feature_incr("com.delphix:livelist", 1);
    }
    init_limits(tx, dir)?;
    Ok((dir, ds))
}

// ---- destroying datasets -------------------------------------------------------------

/// What a walk over an object set released.
#[derive(Default, Debug)]
pub struct Freed {
    pub used: u64,
    pub comp: u64,
    pub uncomp: u64,
}

fn visit(
    tx: &mut Tx,
    bp: &Bp,
    min: u64,
    acc: &mut Freed,
    depth: usize,
    key: Option<&super::crypt::ZioKey>,
) -> Result<()> {
    if bp.is_hole() || bp.birth <= min {
        return Ok(());
    }
    if depth > 12 {
        return Err(corrupt("block tree too deep"));
    }
    acc.used = acc.used.wrapping_add(tx.dsize(bp));
    acc.comp = acc.comp.wrapping_add(bp.psize);
    acc.uncomp = acc.uncomp.wrapping_add(super::txg::ucsize(bp));
    if bp.embedded {
        return Ok(());
    }
    tx.free_block_now(bp)?;
    if bp.level > 0 {
        let b = tx.pool.read_block_k(bp, key)?;
        for c in b.chunks_exact(BP_SIZE) {
            let child = Bp::decode(c, !bp.little);
            visit(tx, &child, min, acc, depth + 1, key)?;
        }
    } else if bp.ty == ot::DNODE {
        let b = tx.pool.read_block_clear(bp, key)?;
        let mut at = 0usize;
        while at + dmu::DNODE_SIZE <= b.len() {
            let d = Dnode::parse(&b[at..], !bp.little)?;
            at += dmu::DNODE_SIZE * (1 + d.extra_slots as usize);
            if d.is_free() {
                continue;
            }
            for c in &d.blkptr {
                visit(tx, c, min, acc, depth + 1, key)?;
            }
            if let Some(s) = &d.spill {
                visit(tx, s, min, acc, depth + 1, key)?;
            }
        }
    }
    Ok(())
}

/// Releases every block of an object set born after `min` (the blocks the
/// snapshots before it do not share) and counts them.
pub fn free_objset(
    tx: &mut Tx,
    root: &Bp,
    min: u64,
    key: Option<&super::crypt::ZioKey>,
) -> Result<Freed> {
    let mut acc = Freed::default();
    if root.is_hole() || root.birth <= min {
        return Ok(acc);
    }
    let b = tx.pool.read_block(root)?;
    if b.len() < 2560 || !root.little {
        return Err(refuse("zfs: unusual object set block"));
    }
    // The log goes with the dataset (`zil_destroy_sync`): its chain blocks
    // are read as they are, which needs no key.
    let zil = Bp::decode(&b[512 + 16..512 + 144], false);
    if !zil.is_hole() {
        for l in crate::fs_zfs::write::replay::log_chain(tx.pool, &b[512..704])? {
            tx.free_unaccounted(&l);
        }
    }
    visit(tx, root, min, &mut acc, 0, key)?;
    for at in [0usize, 1024, 1536, 2048] {
        let d = Dnode::parse(&b[at..at + dmu::DNODE_SIZE], false)?;
        if d.is_free() {
            continue;
        }
        for c in &d.blkptr {
            visit(tx, c, min, &mut acc, 1, key)?;
        }
        if let Some(s) = &d.spill {
            visit(tx, s, min, &mut acc, 1, key)?;
        }
    }
    Ok(acc)
}

/// The snapshots of a head dataset (newest first).
pub fn snapshots_of(tx: &Tx, head: u64) -> Result<Vec<u64>> {
    let h = ds_get(tx, head)?;
    let mut out = Vec::new();
    let mut p = h.prev_snap_obj;
    while p != 0 {
        let s = ds_get(tx, p)?;
        if s.dir != h.dir {
            break;
        }
        out.push(p);
        p = s.prev_snap_obj;
        if out.len() > 1 << 20 {
            return Err(corrupt("snapshot chain too long"));
        }
    }
    Ok(out)
}

/// `dsl_dir_destroy_sync` for a directory whose dataset is gone.
fn dir_destroy(tx: &mut Tx, dd: u64) -> Result<()> {
    let d = dir_get(tx, dd)?;
    count_adjust(tx, d.parent, -1, FS_COUNT)?;
    if d.reserved != 0 {
        let delta = -(d.reserved as i64);
        put_fields(tx, dd, &[(72, 0)])?;
        tx.dir_diduse(d.parent, USED_CHILD_RSRV, delta, 0, 0)?;
    }
    let d = dir_get(tx, dd)?;
    if d.used != 0 || d.used_breakdown.iter().any(|&x| x != 0) {
        return Err(refuse(
            "zfs: the space accounting of the directory does not end at zero",
        ));
    }
    // `dsl_crypto_key_destroy_sync`: the key goes with its last user.
    let dck = dir_crypto(tx, dd)?;
    if dck != 0 {
        crypto_key_ref(tx, dck, -1)?;
    }
    let b = tx.bonus(Os::Mos, dd)?;
    let deleg = r64(&b, 88, false);
    let pd = dir_get(tx, d.parent)?;
    let mut e = tx.zap_entries(Os::Mos, pd.child_zap)?;
    let n = e.len();
    e.retain(|x| x.first() != dd);
    if e.len() == n {
        return Err(corrupt("directory not in its parent"));
    }
    tx.zap_write(Os::Mos, pd.child_zap, e)?;
    // `dsl_deleg_destroy`: the permission ZAP and the ZAPs it jumps to.
    if deleg != 0 {
        for e in tx.zap_entries(Os::Mos, deleg)? {
            let o = e.first();
            if o != 0 {
                tx.free_object(Os::Mos, o)?;
            }
        }
    }
    for o in [d.child_zap, d.props_zap, d.clones, deleg] {
        if o != 0 {
            tx.free_object(Os::Mos, o)?;
        }
    }
    tx.free_object(Os::Mos, dd)
}

/// `dsl_destroy_head_sync_impl` + `dsl_dir_destroy_sync`: a dataset without
/// snapshots (but its origin) and without children.
pub fn destroy_head(tx: &mut Tx, head: u64) -> Result<()> {
    let ds = ds_get(tx, head)?;
    if ds.next_snap_obj != 0 {
        return Err(refuse("zfs: not a filesystem"));
    }
    let dir = dir_get(tx, ds.dir)?;
    if ds.prev_snap_obj != 0 && ds_get(tx, ds.prev_snap_obj)?.next_snap_obj == head {
        return Err(refuse("zfs: the dataset has snapshots"));
    }
    if dir.child_zap != 0 && !tx.zap_entries(Os::Mos, dir.child_zap)?.is_empty() {
        return Err(refuse("zfs: the dataset has child datasets"));
    }
    check_ds_zap(tx, head)?;
    let rr = refreservation(tx, &dir)?;
    if rr != 0 {
        tx.dir_diduse(ds.dir, USED_REFRSRV, -(rr.saturating_sub(ds.unique) as i64), 0, 0)?;
    }
    bookmarks_destroyed(tx, head)?;
    drop_features(tx, head)?;
    let mut prev_dir = 0;
    let mut rmorigin = false;
    if ds.prev_snap_obj != 0 {
        let p = ds_get(tx, ds.prev_snap_obj)?;
        // The origin was marked for deferred destruction and this was its
        // last clone: it goes too.
        rmorigin = p.flags & DS_FLAG_DEFER_DESTROY != 0
            && p.num_children == 2
            && hold_count(tx, &p)? == 0;
        if p.next_clones != 0 {
            zdel_int(tx, p.next_clones, head)?;
        }
        if p.num_children < 2 {
            return Err(corrupt("origin without a child count"));
        }
        add_field(tx, ds.prev_snap_obj, 40, -1)?;
        prev_dir = p.dir;
    }
    dl_free(tx, ds.deadlist)?;
    let hrd = zfield(tx, head, DS_REMAP)?;
    if hrd != 0 {
        remap_destroy(tx, head, hrd)?;
    }
    // A live list is only bookkeeping: what the clone owns is released by
    // the walk below.
    let dn = tx.dnode(Os::Mos, ds.dir)?;
    if dmu::ot_is_zap(dn.ty) {
        if let Some(ll) = zlookup(tx, ds.dir, "com.delphix:livelist")? {
            if ll != 0 {
                dl_free(tx, ll)?;
            }
            tx.feature_incr("com.delphix:livelist", -1);
        }
    }
    let dir = dir_get(tx, ds.dir)?;
    // With its key the blocks of an encrypted dataset are read as usual;
    // without it only the block pointers are needed, and those lie in the
    // clear (`TRAVERSE_NO_DECRYPT`).
    let key = tx
        .fs
        .datasets
        .iter()
        .find(|d| d.ds.obj == head)
        .and_then(|d| d.key.clone());
    let got = free_objset(tx, &ds.bp, ds.prev_snap_txg, key.as_deref())?;
    if got.used != dir.used
        || (ds.flags & DS_FLAG_UNIQUE_ACCURATE != 0 && got.used != ds.unique)
    {
        return Err(refuse(format!(
            "zfs: the space of the dataset ({}) does not match its blocks ({})",
            dir.used, got.used
        )));
    }
    tx.dir_diduse(
        ds.dir,
        USED_HEAD,
        -(dir.used as i64),
        -(dir.compressed as i64),
        -(dir.uncompressed as i64),
    )?;
    if prev_dir != 0 {
        let pd = dir_get(tx, prev_dir)?;
        if pd.clones != 0 {
            zdel_int(tx, pd.clones, head)?;
        }
    }
    put_fields(tx, ds.dir, &[(8, 0)])?;
    tx.free_object(Os::Mos, ds.snapnames_zap)?;
    if ds.next_clones != 0 {
        tx.free_object(Os::Mos, ds.next_clones)?;
    }
    tx.free_object(Os::Mos, head)?;
    dir_destroy(tx, ds.dir)?;
    if rmorigin {
        destroy_snapshot_now(tx, ds.prev_snap_obj)?;
    }
    Ok(())
}

/// The directories below `dir` (every depth) and `dir` itself, deepest first.
pub fn descendants(tx: &Tx, dir: u64) -> Result<Vec<u64>> {
    let mut order = Vec::new();
    let mut stack = vec![dir];
    let mut guard = 0;
    while let Some(d) = stack.pop() {
        guard += 1;
        if guard > 1 << 20 {
            return Err(corrupt("too many datasets"));
        }
        order.push(d);
        let dd = dir_get(tx, d)?;
        if dd.child_zap != 0 {
            for e in tx.zap_entries(Os::Mos, dd.child_zap)? {
                if !e.name_str().starts_with('$') && !e.name_str().contains('%') {
                    stack.push(e.first());
                }
            }
        }
    }
    order.reverse();
    Ok(order)
}

/// The hidden `%recv` directory of an interrupted receive below `dir`.
fn hidden_recv(tx: &Tx, dir: &DslDir) -> Result<Option<u64>> {
    if dir.child_zap == 0 {
        return Ok(None);
    }
    zlookup(tx, dir.child_zap, super::resume::RECV_CLONE)
}

/// Whether `dir` has children other than the hidden `%recv`.
fn has_real_children(tx: &Tx, dir: &DslDir) -> Result<bool> {
    if dir.child_zap == 0 {
        return Ok(false);
    }
    Ok(tx
        .zap_entries(Os::Mos, dir.child_zap)?
        .iter()
        .any(|e| e.name != super::resume::RECV_CLONE.as_bytes()))
}

/// What `zfs_ioc_destroy` does with the hidden `%recv` child of a dataset
/// that is destroyed (`dsl_destroy_head` answered `EEXIST`): the clone that
/// holds an interrupted receive is destroyed first, with its resume state,
/// its feature references and the origin snapshot's clone count.
fn destroy_recv(tx: &mut Tx, rdir: u64) -> Result<()> {
    let rd = dir_get(tx, rdir)?;
    if rd.head_dataset == 0 {
        return Err(corrupt("the hidden receive directory has no dataset"));
    }
    if has_children(tx, &rd)? {
        return Err(refuse("zfs: the hidden receive dataset has child datasets"));
    }
    if !snapshots_of(tx, rd.head_dataset)?.is_empty() {
        return Err(refuse("zfs: the hidden receive dataset has snapshots"));
    }
    destroy_head(tx, rd.head_dataset)
}

fn has_children(tx: &Tx, dir: &DslDir) -> Result<bool> {
    Ok(dir.child_zap != 0 && !tx.zap_entries(Os::Mos, dir.child_zap)?.is_empty())
}

/// Destroys a dataset: its snapshots (with `recursive`), then the dataset
/// itself, and with `recursive` all datasets below it. A snapshot with
/// clones that stay is refused. The hidden `%recv` child of an interrupted
/// receive goes first, as the kernel does it.
pub fn destroy_tree(tx: &mut Tx, dir: u64, recursive: bool) -> Result<()> {
    let mut todo = if recursive { descendants(tx, dir)? } else { vec![dir] };
    let mut guard = 0;
    while !todo.is_empty() {
        guard += 1;
        if guard > todo.len() * todo.len() + 8 {
            return Err(refuse("zfs: clones of the snapshots are in the way"));
        }
        let mut progressed = false;
        let mut i = 0;
        while i < todo.len() {
            let d = dir_get(tx, todo[i])?;
            let head = d.head_dataset;
            let kids = has_real_children(tx, &d)?;
            if head == 0 || kids {
                i += 1;
                continue;
            }
            let mut snaps = snapshots_of(tx, head)?;
            if !recursive && !snaps.is_empty() {
                return Err(refuse("zfs: the dataset has snapshots (destroy them first)"));
            }
            if let Some(r) = hidden_recv(tx, &d)? {
                destroy_recv(tx, r)?;
                // the clone's origin may have gone with it (deferred destroy)
                snaps = snapshots_of(tx, head)?;
            }
            let mut blocked = false;
            for &s in &snaps {
                if ds_get(tx, s)?.num_children > 1 {
                    blocked = true;
                }
            }
            if blocked {
                i += 1;
                continue;
            }
            for s in snaps {
                destroy_snapshot(tx, s, false)?;
            }
            destroy_head(tx, head)?;
            todo.remove(i);
            progressed = true;
        }
        if !progressed {
            return Err(refuse(
                "zfs: the dataset has clones or children that are not destroyed with it",
            ));
        }
    }
    Ok(())
}
