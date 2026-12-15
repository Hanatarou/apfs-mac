//! fs_zfs_txg — one transaction group: copy-on-write of every changed
//! block up to the MOS, block allocation, space maps (or the log space map
//! of the txg), DSL space accounting, and the commit (data, metadata, then
//! the uberblock in all four labels of every device).
//!
//! The dataset object set is synced once. The MOS is synced in passes until
//! its allocations stop changing: each pass starts from the committed MOS,
//! a block that already got an address in an earlier pass keeps it (only its
//! contents and checksum change), and the space map written for the txg
//! describes exactly the allocations and frees of the final pass.

use std::collections::{BTreeMap, HashMap};

use super::dmu::{self, DNODE_SIZE, Dnode, Objset, Zap, ot};
use super::hash;
use super::pool::{BP_SIZE, Bp, Dva, LABEL_START, Pool, corrupt, r64, w16, w64};
use super::space::{self, Ranges, Space};
use super::zapw;
use super::{DslDir, ZfsFs};
use crate::fs_core::{FsError, Result};

#[path = "fs_zfs_txg_feat.rs"]
mod feat;

/// Which object set an object lives in.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Os {
    Ds,
    Mos,
}

/// Special objects of a dataset object set (user/group/project used).
pub const USERUSED: u64 = u64::MAX;
pub const GROUPUSED: u64 = u64::MAX - 1;
pub const PROJECTUSED: u64 = u64::MAX - 2;
/// The memo key of the objset's own block: a pseudo object id no real object
/// and none of the ids above (or the u64::MAX - 16 - tag space ones) uses.
const OBJSET_BLOCK_ID: u64 = u64::MAX - 3;

/// The new content of one level-0 block.
#[derive(Clone, Debug)]
pub enum Blk {
    Data(Vec<u8>),
    /// Already written to disk (file data streamed during the operation).
    Written(Bp),
}

/// A changed object.
#[derive(Clone, Debug)]
pub struct ObjTx {
    pub dn: Dnode,
    pub bonus: Vec<u8>,
    pub blocks: BTreeMap<u64, Blk>,
    /// Level-0 blocks from this id on become holes.
    pub truncate: Option<u64>,
    /// New spill block contents (Some(None) removes it).
    pub spill: Option<Option<Vec<u8>>>,
    pub freed: bool,
    pub new: bool,
    /// The dnode as committed (for accounting).
    pub old: Option<Dnode>,
}

/// The protection of one block of an encrypted dataset.
struct Prot {
    mac: [u8; 16],
    /// Salt and IV of an enciphered block.
    params: Option<([u8; 8], [u8; 12])>,
}

/// One block written by this txg: where and what.
#[derive(Clone, Debug)]
struct Written {
    dvas: Vec<Dva>,
    psize: u64,
}

/// Space and accounting effects of a sync, by object set.
#[derive(Clone, Debug, Default)]
pub struct Effects {
    pub allocs: Vec<(u64, u64)>,
    /// (dsize, psize, ucsize) born and killed.
    pub born: (i64, i64, i64),
    pub killed: Vec<Bp>,
    /// The pointers of the blocks born (for the live list of a clone).
    pub born_bps: Vec<Bp>,
}

pub struct Tx<'a> {
    pub fs: &'a ZfsFs,
    pub pool: &'a Pool,
    pub txg: u64,
    /// The space of the selected top-level vdev (`select` swaps).
    pub space: Space,
    /// Everything not allocatable now (allocated, freed this txg, reserved).
    busy: Ranges,
    cursor: u64,
    /// The other data vdevs, by vdev id, and the selected one.
    others: BTreeMap<u64, Vs>,
    cur_vdev: u64,
    /// Round robin of the next allocation.
    rr: usize,
    pub objs: BTreeMap<(Os, u64), ObjTx>,
    pending: BTreeMap<u64, Vec<u8>>,
    memo: HashMap<(Os, u64, u8, u64), Written>,
    data_buf: Option<(u64, Vec<u8>)>,
    /// The raidz top-level vdevs, by vdev id.
    raidz: BTreeMap<u64, Raidz>,
    effects: HashMap<Os, Effects>,
    /// The dataset being changed: index in fs.datasets.
    pub ds_index: Option<usize>,
    pub ds_os: Option<Objset>,
    hole_birth: bool,
    pub features_delta: HashMap<String, i64>,
    /// Encrypted dataset: its key, and what makes this txg's salts and IVs
    /// unique (the clock at the start, a counter).
    zkey: Option<super::crypt::SharedKey>,
    enc_seed: [u8; 16],
    enc_ctr: u64,
    /// The intent log of the dataset was replayed in this group: its header
    /// is cleared in the object set.
    pub clear_zil: bool,
    /// Blocks released without any accounting (the log blocks of a replay).
    raw_frees: Vec<Bp>,
    /// The dataset created in this group (fs_zfs_dsl).
    pub new_ds: Option<NewDs>,
    /// The change only frees space (a delete): quotas do not apply.
    pub netfree: bool,
    /// Frees that vdev features take over (cloned and deduplicated blocks,
    /// blocks of removed devices).
    shared: feat::SharedFree,
}

/// A dataset created by this transaction: its DSL objects (made in the MOS
/// beforehand) and the refreservation its head accounting starts with.
#[derive(Clone, Debug)]
pub struct NewDs {
    pub ds_obj: u64,
    pub dir_obj: u64,
    pub refres: u64,
    /// A clone whose object set is written anew (its origin's intent log
    /// header is zeroed, `dsl_dataset_zero_zil`): the root block it
    /// started from.
    pub clone_of: Option<Bp>,
    /// The live list of that clone (0 when it has none).
    pub live_dl: u64,
}

/// Copies an object set and a dnode count stays sane.
const MAX_LEVELS: u8 = 7;

pub fn ucsize(bp: &Bp) -> u64 {
    if bp.level > 0 || dmu::ot_is_metadata(bp.ty) {
        bp.psize
    } else {
        bp.lsize
    }
}

pub fn dsize(bp: &Bp) -> u64 {
    bp.asize()
}

/// The allocator state of one top-level vdev.
struct Vs {
    space: Space,
    busy: Ranges,
    cursor: u64,
}

const VSHIFT: u32 = 56;

/// A vdev offset tagged with its vdev id (one key space for all vdevs).
fn tag(v: u64, off: u64) -> u64 {
    off | (v << VSHIFT)
}

fn untag(x: u64) -> (u64, u64) {
    (x >> VSHIFT, x & ((1u64 << VSHIFT) - 1))
}

/// The raidz top-level vdev of the pool, as the writer needs it.
#[derive(Clone)]
struct Raidz {
    nparity: usize,
    kids: Vec<super::pool::Vdev>,
    ashift: u32,
    /// A dRAID vdev: its geometry (the stripe maps differ from RAID-Z).
    draid: Option<std::sync::Arc<super::rz::DraidCfg>>,
    /// Width the vdev was created with (its deflate ratio uses it).
    orig_width: u64,
}

/// What a rebuild of one object's block tree walks with.
#[derive(Clone, Copy)]
struct Walk<'a> {
    os: Os,
    id: u64,
    o: &'a ObjTx,
    roots: &'a [Bp],
    old_levels: u8,
    epbs: u32,
    cksum: u8,
}

impl Raidz {
    fn of(top: &super::pool::TopVdev) -> Option<Raidz> {
        match &top.tree {
            super::pool::Vdev::Raidz { nparity, children }
                if *nparity > 0 && (*nparity as usize) < children.len() =>
            {
                Some(Raidz {
                    nparity: *nparity as usize,
                    kids: children.clone(),
                    ashift: top.ashift,
                    draid: None,
                    orig_width: top
                        .expand
                        .as_ref()
                        .map_or(children.len() as u64, |e| e.original_width(children.len() as u64)),
                })
            }
            super::pool::Vdev::Draid { cfg, children } => Some(Raidz {
                nparity: cfg.nparity as usize,
                kids: children.clone(),
                ashift: top.ashift,
                draid: Some(cfg.clone()),
                orig_width: children.len() as u64,
            }),
            _ => None,
        }
    }

    /// `vdev_raidz_asize`: sectors of data and parity, rounded up to a
    /// multiple of `nparity + 1` (for dRAID: whole groups).
    fn asize(&self, psize: u64) -> u64 {
        self.asize_w(psize, self.kids.len() as u64)
    }

    fn asize_w(&self, psize: u64, cols: u64) -> u64 {
        if let Some(d) = &self.draid {
            return d.psize_to_asize(psize, self.ashift);
        }
        let np = self.nparity as u64;
        let mut a = (psize.max(1) - 1 >> self.ashift) + 1;
        a += np * a.div_ceil(cols - np);
        a.div_ceil(np + 1) * (np + 1) << self.ashift
    }

    /// The deflate ratio of the vdev (`vdev_set_deflate_ratio`): from the
    /// width it was created with, even after an expansion.
    fn deflate_ratio(&self) -> u64 {
        (1u64 << 17) / (self.asize_w(1 << 17, self.orig_width) >> 9)
    }

    /// Writes one block (`data` is a whole number of sectors) with its parity.
    fn write(&self, pool: &Pool, offset: u64, data: &[u8]) -> Result<()> {
        if let Some(d) = &self.draid {
            return self.write_draid(pool, d, offset, data);
        }
        let cols = super::pool::raidz_map(
            offset,
            data.len() as u64,
            self.ashift,
            self.kids.len() as u64,
            self.nparity as u64,
        );
        let np = self.nparity;
        let rows = cols[0].size as usize;
        let mut par = vec![vec![0u8; rows]; np];
        let mut at = 0usize;
        for c in &cols[np..] {
            let d = &data[at..at + c.size as usize];
            at += c.size as usize;
            for (k, p) in par.iter_mut().enumerate() {
                for (i, b) in p.iter_mut().enumerate() {
                    let x = d.get(i).copied().unwrap_or(0);
                    *b = match k {
                        0 => *b ^ x,
                        1 => mul2(*b) ^ x,
                        _ => mul2(mul2(*b)) ^ x,
                    };
                }
            }
        }
        let mut at = 0usize;
        for (ci, c) in cols.iter().enumerate() {
            if c.size == 0 {
                continue;
            }
            // A member that is absent is skipped (a degraded pool, as the
            // kernel writes it); the checksum and the parity still rebuild
            // the column. A replacing or spare node gets every half.
            let kid = &self.kids[c.dev as usize];
            if ci < np {
                pool.write_vdev(kid, None, c.offset, &par[ci], 0)?;
            } else {
                pool.write_vdev(kid, None, c.offset, &data[at..at + c.size as usize], 0)?;
                at += c.size as usize;
            }
        }
        Ok(())
    }
}

fn mul2(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1d } else { 0 }
}

impl<'a> Tx<'a> {
    pub fn new(fs: &'a ZfsFs, ds_index: Option<usize>) -> Result<Tx<'a>> {
        let pool = &fs.pool;
        if let Some(i) = ds_index {
            // `dsl_dataset_tryown` fails for an inconsistent dataset (an
            // interrupted receive): nothing is written into it
            if fs.datasets[i].ds.flags & super::dsl::DS_FLAG_INCONSISTENT != 0 {
                return Err(FsError::WriteRefused(
                    "zfs: the dataset is inconsistent (an interrupted receive); it cannot be owned, so it is not written".into(),
                ));
            }
            if super::feat::dataset_redacted(pool, &fs.mos, fs.datasets[i].ds.obj) {
                return Err(FsError::WriteRefused(
                    "zfs: a redacted dataset is not written (its owner is refused as in the kernel)".into(),
                ));
            }
        }
        let log_zap = fs.objdir_u64("com.delphix:log_spacemap_zap");
        let mut spaces = Space::load_all(pool, &fs.mos, log_zap)?.into_iter();
        let space = spaces.next().ok_or_else(|| corrupt("no top-level vdev"))?;
        let mk = |space: Space| {
            let mut busy = space.allocated.clone();
            // Never allocate past the last whole metaslab.
            busy.add(space.ms_count << space.ms_shift, u64::MAX / 2);
            (space, busy)
        };
        let (space, busy) = mk(space);
        let mut others = BTreeMap::new();
        for sp in spaces {
            let (space, busy) = mk(sp);
            others.insert(
                space.vdev,
                Vs {
                    space,
                    busy,
                    cursor: 0,
                },
            );
        }
        let cur_vdev = space.vdev;
        let mut raidz = BTreeMap::new();
        for t in pool.tops.iter().flatten() {
            if let super::pool::Vdev::Raidz { nparity, children } = &t.tree
                && (*nparity == 0 || *nparity as usize >= children.len())
            {
                return Err(FsError::Corrupt(
                    "zfs: raidz vdev with impossible parity".into(),
                ));
            }
            if let Some(r) = Raidz::of(t) {
                raidz.insert(t.id, r);
            }
        }
        let zkey = match ds_index {
            Some(i) if fs.datasets[i].keyobj.is_some() => {
                let k = fs.datasets[i].key.clone().ok_or_else(|| {
                    FsError::WriteRefused(
                        "zfs: the dataset is encrypted and locked (unlock it with its key first)"
                            .into(),
                    )
                })?;
                if k.version() != 1 {
                    return Err(FsError::WriteRefused(
                        "zfs: the dataset's key is of an old format (version 0); it is only read"
                            .into(),
                    ));
                }
                Some(k)
            }
            _ => None,
        };
        let ds_os = match ds_index {
            Some(i) => Some(Objset::read_k(pool, &fs.datasets[i].ds.bp, zkey.clone())?),
            None => None,
        };
        let enc_seed = {
            use std::hash::{BuildHasher, Hasher};
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u128(now);
            h.write_u64(pool.ub.txg);
            let mut seed = [0u8; 16];
            seed[..8].copy_from_slice(&h.finish().to_le_bytes());
            seed[8..].copy_from_slice(&(now as u64).to_le_bytes());
            seed
        };
        Ok(Tx {
            fs,
            pool,
            txg: pool.ub.txg + 1,
            space,
            busy,
            cursor: 0,
            others,
            cur_vdev,
            rr: 0,
            objs: BTreeMap::new(),
            pending: BTreeMap::new(),
            memo: HashMap::new(),
            data_buf: None,
            raidz,
            effects: HashMap::new(),
            ds_index,
            ds_os,
            hole_birth: fs
                .features
                .iter()
                .any(|(n, r, _)| n == "com.delphix:hole_birth" && *r > 0),
            features_delta: HashMap::new(),
            zkey,
            enc_seed,
            enc_ctr: 0,
            clear_zil: false,
            raw_frees: Vec::new(),
            new_ds: None,
            netfree: false,
            shared: feat::SharedFree::default(),
        })
    }

    /// A transaction that creates a filesystem object set: `ds_os` is a
    /// fresh, empty one (see fs_zfs_dsl) and the DSL objects are `nd`.
    pub fn new_for_new_ds(fs: &'a ZfsFs, os: Objset) -> Result<Tx<'a>> {
        let mut tx = Tx::new(fs, None)?;
        tx.ds_os = Some(os);
        tx.new_ds = Some(NewDs {
            ds_obj: 0,
            dir_obj: 0,
            refres: 0,
            clone_of: None,
            live_dl: 0,
        });
        Ok(tx)
    }

    /// The key of the dataset a transaction makes (the object set of
    /// `new_for_new_ds` is then written enciphered).
    pub fn set_key(&mut self, k: super::crypt::SharedKey) {
        self.zkey = Some(k);
    }

    /// Releases a block of a destroyed dataset: its space goes back to the
    /// pool when the group commits (the caller does the accounting).
    pub fn free_block_now(&mut self, bp: &Bp) -> Result<()> {
        if bp.is_hole() || bp.embedded {
            return Ok(());
        }
        // Through the common path, so that cloned and deduplicated blocks
        // are only released with their last reference.
        self.raw_frees.push(bp.clone());
        Ok(())
    }

    fn objset(&self, os: Os) -> &Objset {
        match os {
            Os::Mos => &self.fs.mos,
            Os::Ds => self.ds_os.as_ref().expect("dataset object set"),
        }
    }

    fn committed_dnode(&self, os: Os, id: u64) -> Result<Dnode> {
        let o = self.objset(os);
        match id {
            USERUSED | GROUPUSED | PROJECTUSED => {
                let d = match id {
                    USERUSED => &o.userused,
                    GROUPUSED => &o.groupused,
                    _ => &o.projectused,
                };
                d.clone()
                    .ok_or_else(|| corrupt("missing user/group accounting object"))
            }
            _ => o.dnode(self.pool, id),
        }
    }

    /// The object, loaded into the dirty set.
    pub fn obj(&mut self, os: Os, id: u64) -> Result<&mut ObjTx> {
        if !self.objs.contains_key(&(os, id)) {
            let dn = self.committed_dnode(os, id)?;
            if dn.is_free() {
                return Err(corrupt(format!("object {id} is free")));
            }
            let bonus = dn.bonus().to_vec();
            self.objs.insert(
                (os, id),
                ObjTx {
                    old: Some(dn.clone()),
                    dn,
                    bonus,
                    blocks: BTreeMap::new(),
                    truncate: None,
                    spill: None,
                    freed: false,
                    new: false,
                },
            );
        }
        let o = self.objs.get_mut(&(os, id)).unwrap();
        if o.freed {
            return Err(corrupt(format!("object {id} was freed")));
        }
        Ok(o)
    }

    /// The current dnode (dirty or committed) without dirtying it.
    pub fn dnode(&self, os: Os, id: u64) -> Result<Dnode> {
        match self.objs.get(&(os, id)) {
            Some(o) if !o.freed => {
                let mut d = o.dn.clone();
                d.bonuslen = o.bonus.len();
                Ok(d)
            }
            Some(_) => Err(corrupt(format!("object {id} was freed"))),
            None => self.committed_dnode(os, id),
        }
    }

    pub fn bonus(&self, os: Os, id: u64) -> Result<Vec<u8>> {
        match self.objs.get(&(os, id)) {
            Some(o) => Ok(o.bonus.clone()),
            None => Ok(self.committed_dnode(os, id)?.bonus().to_vec()),
        }
    }

    pub fn set_bonus(&mut self, os: Os, id: u64, bonus: Vec<u8>) -> Result<()> {
        self.obj(os, id)?.bonus = bonus;
        Ok(())
    }

    /// Level-0 block `blkid` of an object as it is now (None = hole).
    pub fn read_block(&self, os: Os, id: u64, blkid: u64) -> Result<Option<Vec<u8>>> {
        if let Some(o) = self.objs.get(&(os, id)) {
            if let Some(b) = o.blocks.get(&blkid) {
                return Ok(match b {
                    Blk::Data(d) => Some(d.clone()),
                    Blk::Written(bp) => Some(self.pool.read_block_k(bp, self.key_of(os))?.to_vec()),
                });
            }
            if o.truncate.is_some_and(|t| blkid >= t) || o.new || blkid > o.dn.maxblkid {
                return Ok(None);
            }
            return Ok(
                dmu::read_level0(self.pool, o.old.as_ref().unwrap_or(&o.dn), blkid)?
                    .0
                    .map(|b| b.to_vec()),
            );
        }
        let dn = self.committed_dnode(os, id)?;
        Ok(dmu::read_level0(self.pool, &dn, blkid)?
            .0
            .map(|b| b.to_vec()))
    }

    /// The whole data of a (metadata) object.
    pub fn read_all(&self, os: Os, id: u64) -> Result<Vec<u8>> {
        let dn = self.dnode(os, id)?;
        let bs = dn.datablksz as usize;
        let n = if dn.nlevels == 0 { 0 } else { dn.maxblkid + 1 };
        if n * bs as u64 > 256 << 20 {
            return Err(corrupt("object too large"));
        }
        let mut out = Vec::with_capacity(n as usize * bs);
        for b in 0..n {
            match self.read_block(os, id, b)? {
                Some(d) => out.extend_from_slice(&d[..bs.min(d.len())]),
                None => out.resize(out.len() + bs, 0),
            }
        }
        Ok(out)
    }

    pub fn set_block(&mut self, os: Os, id: u64, blkid: u64, b: Blk) -> Result<()> {
        let o = self.obj(os, id)?;
        if blkid > o.dn.maxblkid || o.dn.nlevels == 0 || o.dn.data_len() == 0 && blkid == 0 {
            o.dn.maxblkid = o.dn.maxblkid.max(blkid);
        }
        o.blocks.insert(blkid, b);
        Ok(())
    }

    /// Replaces the whole data of an object with `blocks` (all of the
    /// object's block size), freeing what lies past them.
    pub fn set_all_blocks(&mut self, os: Os, id: u64, blocks: Vec<Vec<u8>>) -> Result<()> {
        let o = self.obj(os, id)?;
        let n = blocks.len() as u64;
        o.blocks.clear();
        o.truncate = Some(n);
        for (i, b) in blocks.into_iter().enumerate() {
            o.blocks.insert(i as u64, Blk::Data(b));
        }
        o.dn.maxblkid = n.saturating_sub(1);
        Ok(())
    }

    /// Frees an object (all of its blocks and its dnode).
    pub fn free_object(&mut self, os: Os, id: u64) -> Result<()> {
        let o = self.obj(os, id)?;
        o.freed = true;
        Ok(())
    }

    /// Finds a free object number (honouring multi-slot dnodes).
    pub fn alloc_object_id(&self, os: Os) -> Result<u64> {
        let o = self.objset(os);
        let per = o.meta.datablksz / DNODE_SIZE as u64;
        let slots = o.object_slots();
        let taken = |id: u64| -> bool { self.objs.contains_key(&(os, id)) };
        let mut id = 1u64;
        for blk in 0..=o.meta.maxblkid {
            let data = dmu::read_level0(self.pool, &o.meta, blk)?;
            let mut i = 0u64;
            while i < per {
                let obj = blk * per + i;
                let (ty, extra) = match &data.0 {
                    Some(b) => (
                        b[(i as usize) * DNODE_SIZE],
                        b[(i as usize) * DNODE_SIZE + 12],
                    ),
                    None => (0, 0),
                };
                if obj >= id && ty == 0 && !taken(obj) && obj != 0 {
                    return Ok(obj);
                }
                i += 1 + if ty != 0 { extra as u64 } else { 0 };
            }
            id = (blk + 1) * per;
        }
        // Every slot is used: the next block of the meta dnode.
        let mut next = slots.max(1);
        while taken(next) {
            next += 1;
        }
        Ok(next)
    }

    /// Creates a new object and returns its number.
    #[allow(clippy::too_many_arguments)]
    pub fn new_object(
        &mut self,
        os: Os,
        ty: u8,
        bonustype: u8,
        bonus: Vec<u8>,
        blksz: u64,
        indblkshift: u8,
        flags: u8,
    ) -> Result<u64> {
        let id = self.alloc_object_id(os)?;
        self.new_object_at(os, id, ty, bonustype, bonus, blksz, indblkshift, flags)?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_object_at(
        &mut self,
        os: Os,
        id: u64,
        ty: u8,
        bonustype: u8,
        bonus: Vec<u8>,
        blksz: u64,
        indblkshift: u8,
        flags: u8,
    ) -> Result<()> {
        let mut raw = vec![0u8; DNODE_SIZE];
        raw[0] = ty;
        raw[1] = indblkshift;
        raw[2] = 1;
        raw[3] = 1;
        raw[4] = bonustype;
        raw[7] = flags | dmu::DNODE_FLAG_USED_BYTES;
        w16(&mut raw, 8, (blksz >> 9) as u16);
        let dn = Dnode::parse(&raw, false)?;
        let old = self.objs.get(&(os, id)).and_then(|o| o.old.clone());
        self.objs.insert(
            (os, id),
            ObjTx {
                dn,
                bonus,
                blocks: BTreeMap::new(),
                truncate: None,
                spill: None,
                freed: false,
                new: true,
                old,
            },
        );
        Ok(())
    }

    // ---- block allocation and writing ----------------------------------------

    fn alloc(&mut self, asize: u64) -> Result<u64> {
        let total = self.space.ms_count << self.space.ms_shift;
        let found = self
            .find_gap(self.cursor, total, asize)
            .or_else(|| self.find_gap(0, total, asize));
        match found {
            Some(at) => {
                self.busy.add(at, at + asize);
                self.cursor = at + asize;
                Ok(at)
            }
            None => Err(FsError::WriteRefused("zfs: the pool is full".into())),
        }
    }

    /// First free, aligned run of `asize` bytes in [from, to) that does not
    /// cross a metaslab boundary.
    fn find_gap(&self, from: u64, to: u64, asize: u64) -> Option<u64> {
        let ms = 1u64 << self.space.ms_shift;
        let align = self.alloc_align();
        if asize > ms {
            return None;
        }
        let up = |x: u64| x.div_ceil(align) * align;
        let mut at = up(from);
        let mut steps = 0u64;
        loop {
            steps += 1;
            if steps > 10_000_000 || at.checked_add(asize)? > to {
                return None;
            }
            let ms_end = (at / ms + 1) * ms;
            if at + asize > ms_end {
                at = ms_end;
                continue;
            }
            if let Some((_, &e)) = self.busy.0.range(..=at).next_back() {
                if e > at {
                    at = up(e);
                    continue;
                }
            }
            if let Some((_, &e)) = self.busy.0.range(at + 1..at + asize).next() {
                at = up(e);
                continue;
            }
            return Some(at);
        }
    }

    fn top_of(&self, v: u64) -> &super::pool::TopVdev {
        self.pool.tops[v as usize].as_ref().expect("top-level vdev")
    }

    fn asize_of(&self, v: u64, psize: u64) -> u64 {
        if let Some(r) = self.raidz.get(&v) {
            return r.asize(psize);
        }
        let a = 1u64 << self.top_of(v).ashift;
        psize.div_ceil(a) * a
    }

    /// Bytes a block takes in the pool's accounting (deflated on raidz).
    pub fn dsize(&self, bp: &Bp) -> u64 {
        match self.raidz.get(&bp.dva[0].vdev) {
            Some(r) if !bp.embedded => (bp.asize() >> 9) * r.deflate_ratio(),
            _ => dsize(bp),
        }
    }

    /// The bytes written for a block: the data in whole sectors; raidz
    /// leaves the parity and padding sectors to `write_phys`.
    fn block_buf(&self, data: &[u8], d: &Dva) -> Vec<u8> {
        let mut b = data.to_vec();
        if self.raidz.contains_key(&d.vdev) {
            b.resize(
                data.len().div_ceil(1 << self.top_of(d.vdev).ashift) << self.top_of(d.vdev).ashift,
                0,
            );
        } else {
            b.resize(d.asize as usize, 0);
        }
        b
    }

    /// Makes `v` the vdev whose allocator state is in `space`/`busy`.
    fn select(&mut self, v: u64) {
        if v == self.cur_vdev {
            return;
        }
        let mut next = self.others.remove(&v).expect("data vdev");
        std::mem::swap(&mut self.space, &mut next.space);
        std::mem::swap(&mut self.busy, &mut next.busy);
        std::mem::swap(&mut self.cursor, &mut next.cursor);
        self.others.insert(self.cur_vdev, next);
        self.cur_vdev = v;
    }

    fn busy_add(&mut self, v: u64, s: u64, e: u64) {
        if v == self.cur_vdev {
            self.busy.add(s, e);
        } else if let Some(o) = self.others.get_mut(&v) {
            o.busy.add(s, e);
        }
    }

    /// Allocates `psize` bytes on some data vdev (round robin, the next one
    /// when a vdev is full): (vdev, asize, offset).
    fn alloc_any(&mut self, psize: u64) -> Result<(u64, u64, u64)> {
        let mut ids: Vec<u64> = self.others.keys().copied().collect();
        ids.push(self.cur_vdev);
        ids.sort_unstable();
        // Special, dedup and log vdevs only get the classes the kernel
        // puts there; a full class falls back to the next one.
        for group in self.class_groups(&ids) {
            let n = group.len();
            let first = self.rr % n;
            self.rr += 1;
            for k in 0..n {
                let v = group[(first + k) % n];
                self.select(v);
                let asize = self.asize_of(v, psize);
                if let Ok(off) = self.alloc(asize) {
                    return Ok((v, asize, off));
                }
            }
        }
        Err(FsError::WriteRefused("zfs: the pool is full".into()))
    }

    /// Writes `data` to every leaf of the top-level vdev at `offset`
    /// (tagged with the vdev).
    fn write_phys(&self, tagged: u64, data: &[u8]) -> Result<()> {
        let (v, offset) = untag(tagged);
        if let Some(r) = self.raidz.get(&v) {
            return r.write(self.pool, offset, data);
        }
        let top = self.top_of(v);
        let mut leaves = Vec::new();
        top.tree.leaves(&mut leaves);
        for m in leaves.into_iter().flatten() {
            self.pool.members[m].write(LABEL_START + offset, data)?;
        }
        Ok(())
    }

    fn queue_data(&mut self, offset: u64, data: Vec<u8>) -> Result<()> {
        if self.raidz.contains_key(&untag(offset).0) {
            // Every block has its own parity: no merging.
            return self.write_phys(offset, &data);
        }
        match &mut self.data_buf {
            Some((at, buf)) if *at + buf.len() as u64 == offset && buf.len() < 8 << 20 => {
                buf.extend_from_slice(&data);
                return Ok(());
            }
            _ => {}
        }
        if let Some((at, buf)) = self.data_buf.take() {
            self.write_phys(at, &buf)?;
        }
        self.data_buf = Some((offset, data));
        Ok(())
    }

    /// The key of the dataset when `os` is its object set.
    fn key_of(&self, os: Os) -> Option<&super::crypt::ZioKey> {
        match os {
            Os::Ds => self.zkey.as_deref(),
            Os::Mos => None,
        }
    }

    /// What an encrypted dataset does to a block before it is written: the
    /// physical bytes, the MAC and the salt and IV of an enciphered block.
    fn protect(
        &mut self,
        os: Os,
        ty: u8,
        level: u8,
        data: &[u8],
    ) -> Result<(Vec<u8>, Option<Prot>)> {
        let k = match os {
            Os::Ds => self.zkey.clone(),
            Os::Mos => None,
        };
        let Some(k) = k else {
            return Ok((data.to_vec(), None));
        };
        if ty == ot::OBJSET {
            // Object set blocks carry their MACs inside; see `sync_objset`.
            return Ok((
                data.to_vec(),
                Some(Prot {
                    mac: [0; 16],
                    params: None,
                }),
            ));
        }
        if level > 0 {
            return Ok((
                data.to_vec(),
                Some(Prot {
                    mac: super::crypt::indirect_mac(k.version(), data),
                    params: None,
                }),
            ));
        }
        if !super::crypt::type_encrypted(ty) {
            return Ok((
                data.to_vec(),
                Some(Prot {
                    mac: k.plain_mac(data),
                    params: None,
                }),
            ));
        }
        // A salt and IV never used before under this key: derived from the
        // key's HMAC key, the clock at the start of the txg and a counter.
        self.enc_ctr += 1;
        let seed = self.enc_seed;
        let ctr = self.enc_ctr.to_le_bytes();
        let salt: [u8; 8] = k.hmac(&[b"rawfs-salt", &seed, &self.txg.to_le_bytes()])[..8]
            .try_into()
            .unwrap();
        let iv: [u8; 12] = k.hmac(&[b"rawfs-iv", &seed, &ctr])[..12]
            .try_into()
            .unwrap();
        let (phys, mac) = k.encrypt(ty, &salt, &iv, data)?;
        Ok((
            phys,
            Some(Prot {
                mac,
                params: Some((salt, iv)),
            }),
        ))
    }

    /// Builds a block pointer for `data`, allocating `ndvas` copies (or
    /// reusing what `key` got in an earlier pass). Metadata is kept until
    /// commit; file data is written now.
    fn put_block(
        &mut self,
        os: Os,
        key: (u64, u8, u64),
        data: &[u8],
        ty: u8,
        level: u8,
        fill: u64,
        cksum: u8,
        ndvas: usize,
        now: bool,
    ) -> Result<Bp> {
        // Metadata of a dataset that is not encrypted is packed with zle when
        // that saves an eighth or more (the kernel packs it with lz4; zle needs
        // no pool feature). The indirect blocks of a new object set are
        // mostly zeros: unpacked they would charge a new dataset with more
        // than a megabyte. The pool's own object set (whose sync repeats
        // until it settles) keeps its blocks as they are.
        let lsize = data.len() as u64;
        let packed = if os == Os::Ds
            && !now
            && self.zkey.is_none()
            && ty != ot::OBJSET
            && (level > 0 || dmu::ot_is_metadata(ty))
        {
            super::comp::zle_compress(data).and_then(|mut z| {
                let rounded = z.len().div_ceil(512) * 512;
                (rounded <= data.len() - (data.len() >> 3)).then(|| {
                    z.resize(rounded, 0);
                    z
                })
            })
        } else {
            None
        };
        let data: &[u8] = packed.as_deref().unwrap_or(data);
        let psize = data.len() as u64;
        let mk = (os, key.0, key.1, key.2);
        let dvas = match self.memo.get(&mk) {
            Some(w) if w.psize == psize && w.dvas.len() == ndvas => w.dvas.clone(),
            _ => {
                let mut v = Vec::new();
                self.set_hint(self.class_hint(os, ty, level, psize));
                for _ in 0..ndvas {
                    let (vdev, asize, off) = self.alloc_any(psize)?;
                    v.push(Dva {
                        vdev,
                        grid: 0,
                        asize,
                        offset: off,
                        gang: false,
                    });
                }
                self.memo.insert(
                    mk,
                    Written {
                        dvas: v.clone(),
                        psize,
                    },
                );
                v
            }
        };
        let (phys, prot) = self.protect(os, ty, level, data)?;
        let mut sum = hash::compute(cksum, &phys, false, &self.pool.salt)
            .ok_or_else(|| corrupt("checksum"))?;
        let mut bp = Bp {
            lsize,
            psize,
            comp: if packed.is_some() { super::comp::C_ZLE } else { super::comp::C_OFF },
            cksum,
            ty,
            level,
            little: true,
            birth: self.txg,
            fill,
            ..Bp::default()
        };
        if let Some(p) = &prot {
            bp.crypt = true;
            if ty != ot::OBJSET {
                // Protected blocks keep their MAC in the last two checksum
                // words; a weak checksum is folded first.
                if !matches!(
                    cksum,
                    hash::CK_SHA256
                        | hash::CK_SHA512
                        | hash::CK_SKEIN
                        | hash::CK_EDONR
                        | hash::CK_BLAKE3
                ) {
                    sum[0] ^= sum[2];
                    sum[1] ^= sum[3];
                }
                sum[2] = u64::from_le_bytes(p.mac[..8].try_into().unwrap());
                sum[3] = u64::from_le_bytes(p.mac[8..].try_into().unwrap());
            }
            if let Some((salt, iv)) = p.params {
                bp.words[4] = u64::from_le_bytes(salt);
                bp.words[5] = u64::from_le_bytes(iv[..8].try_into().unwrap());
                bp.words[11] = (u32::from_le_bytes(iv[8..].try_into().unwrap()) as u64) << 32;
            }
        }
        bp.sum = sum;
        for (i, d) in dvas.iter().enumerate() {
            bp.dva[i] = *d;
        }
        let ds_born = self.dsize(&bp) as i64;
        let eff = self.effects.entry(os).or_default();
        for d in &dvas {
            eff.allocs
                .push((tag(d.vdev, d.offset), tag(d.vdev, d.offset + d.asize)));
        }
        eff.born_bps.push(bp.clone());
        eff.born.0 += ds_born;
        eff.born.1 += bp.psize as i64;
        eff.born.2 += ucsize(&bp) as i64;
        for d in &dvas {
            let buf = self.block_buf(&phys, d);
            if now {
                self.queue_data(tag(d.vdev, d.offset), buf)?;
            } else {
                self.pending.insert(tag(d.vdev, d.offset), buf);
            }
        }
        Ok(bp)
    }

    /// Writes file data for block `blkid` now and returns its pointer.
    pub fn write_data_block(&mut self, id: u64, blkid: u64, data: &[u8], cksum: u8) -> Result<Bp> {
        let ty = self.dnode(Os::Ds, id)?.ty;
        self.put_block(Os::Ds, (id, 0, blkid), data, ty, 0, 1, cksum, 1, true)
    }

    /// Releases a block of the committed state.
    fn kill(&mut self, os: Os, bp: &Bp) {
        if bp.is_hole() || bp.embedded {
            return;
        }
        if bp.birth == self.txg {
            return;
        }
        self.effects.entry(os).or_default().killed.push(bp.clone());
    }

    fn hole_bp(&self, ty: u8, level: u8, lsize: u64) -> Bp {
        if !self.hole_birth {
            return Bp::default();
        }
        Bp {
            lsize,
            psize: 512,
            ty,
            level,
            little: true,
            birth: self.txg,
            ..Bp::default()
        }
    }

    // ---- object sync ------------------------------------------------------------

    fn ndvas(&self, os: Os, level: u8, ty: u8) -> usize {
        let md = level > 0 || dmu::ot_is_metadata(ty);
        match (os, md) {
            (Os::Mos, _) => 3,
            (Os::Ds, true) => 2,
            (Os::Ds, false) => 1,
        }
    }

    /// Kills every block below `bp` (a subtree of the committed state).
    fn kill_tree(&mut self, os: Os, bp: &Bp) -> Result<()> {
        if bp.is_hole() || bp.embedded {
            return Ok(());
        }
        if bp.level > 0 {
            let b = self.pool.read_block(bp)?;
            for i in 0..b.len() / BP_SIZE {
                let c = Bp::decode(&b[i * BP_SIZE..], !bp.little);
                self.kill_tree(os, &c)?;
            }
        }
        self.kill(os, bp);
        Ok(())
    }

    /// The committed block pointer of subtree (level, index) of an object
    /// whose tree had `old_levels` levels and roots `roots`.
    fn old_subtree(
        &self,
        roots: &[Bp],
        old_levels: u8,
        epbs: u32,
        level: u8,
        idx: u64,
    ) -> Result<Option<Bp>> {
        if old_levels == 0 {
            return Ok(None);
        }
        let top = old_levels - 1;
        if level > top {
            return Ok(None);
        }
        let shift = (top - level) as u32 * epbs;
        let root = if shift >= 64 { 0 } else { idx >> shift };
        let Some(mut bp) = roots.get(root as usize).cloned() else {
            return Ok(None);
        };
        let mut l = top;
        while l > level {
            if bp.is_hole() {
                return Ok(None);
            }
            let b = self.pool.read_block(&bp)?;
            let s = (l - 1 - level) as u32 * epbs;
            let i = ((idx >> s) & ((1 << epbs) - 1)) as usize;
            bp = Bp::decode(&b[i * BP_SIZE..], !bp.little);
            l -= 1;
        }
        Ok(Some(bp))
    }

    /// Rebuilds the subtree of `walk`'s object at (`level`, `idx`).
    fn rebuild(&mut self, w: &Walk, level: u8, idx: u64) -> Result<Bp> {
        let Walk {
            os,
            id,
            o,
            roots,
            old_levels,
            epbs,
            cksum: _,
        } = *w;
        let span_shift = level as u32 * epbs;
        let lo = idx << span_shift;
        let hi = if span_shift + 64 - idx.leading_zeros() >= 64 {
            u64::MAX
        } else {
            ((idx + 1) << span_shift) - 1
        };
        let touched = o.blocks.range(lo..=hi).next().is_some();
        let truncated = o.truncate.is_some_and(|t| t <= hi);
        let old = if o.new {
            None
        } else {
            self.old_subtree(roots, old_levels, epbs, level, idx)?
        };
        let old_here = old.as_ref().filter(|b| b.level == level);
        if !touched && !truncated {
            if let Some(b) = &old {
                if b.level == level || b.is_hole() {
                    return Ok(b.clone());
                }
            }
            if level >= old_levels || o.new {
                // A new upper level above the committed tree: children
                // below are unchanged and come from the old roots.
                if old.is_none() && (o.new || roots.iter().all(|b| b.is_hole())) {
                    return Ok(Bp::default());
                }
            }
        }
        if o.truncate.is_some_and(|t| t <= lo) && !touched {
            if let Some(b) = old_here {
                let b = b.clone();
                self.kill_tree(os, &b)?;
            }
            let ty = o.dn.ty;
            let lsize = if level == 0 {
                o.dn.datablksz
            } else {
                1 << o.dn.indblkshift
            };
            return Ok(match old {
                Some(b) if !b.is_hole() => self.hole_bp(ty, level, lsize),
                Some(b) => b,
                None => Bp::default(),
            });
        }
        if level == 0 {
            return self.rebuild_leaf(w, idx, old.clone(), old_here);
        }
        let n = 1u64 << epbs;
        let mut block = vec![0u8; (n as usize) * BP_SIZE];
        let mut fill = 0u64;
        let mut any = false;
        for k in 0..n {
            let c = idx * n + k;
            if (c << ((level - 1) as u32 * epbs)) > o.dn.maxblkid
                && o.blocks
                    .range((c << ((level - 1) as u32 * epbs))..)
                    .next()
                    .is_none()
            {
                // Past the end: the old child (if any) must still be freed
                // when truncating.
                if let Some(ob) = self.old_subtree(roots, old_levels, epbs, level - 1, c)? {
                    if !ob.is_hole() && !o.new && ob.level == level - 1 {
                        self.kill_tree(os, &ob)?;
                    }
                }
                continue;
            }
            let cb = self.rebuild(w, level - 1, c)?;
            if !cb.is_hole() {
                any = true;
                fill += cb.fill;
            }
            block[(k as usize) * BP_SIZE..(k as usize + 1) * BP_SIZE].copy_from_slice(&cb.encode());
        }
        if let Some(b) = old_here {
            let b = b.clone();
            self.kill(os, &b);
        }
        if !any {
            return Ok(if old_here.is_some() {
                self.hole_bp(o.dn.ty, level, 1 << o.dn.indblkshift)
            } else {
                Bp::default()
            });
        }
        let nd = self.ndvas(os, level, o.dn.ty);
        self.put_block(
            os,
            (id, level, idx),
            &block,
            o.dn.ty,
            level,
            fill,
            hash::CK_FLETCHER_4,
            nd,
            false,
        )
    }

    /// Rebuilds one data block, `old` being what is there now.
    fn rebuild_leaf(
        &mut self,
        w: &Walk,
        idx: u64,
        old: Option<Bp>,
        old_here: Option<&Bp>,
    ) -> Result<Bp> {
        let Walk {
            os, id, o, cksum, ..
        } = *w;
        let ty = o.dn.ty;
        let new = o.blocks.get(&idx).cloned();
        let bp = match new {
            Some(Blk::Written(bp)) => bp,
            Some(Blk::Data(d)) => {
                let fill = if ty == ot::DNODE { count_dnodes(&d) } else { 1 };
                if fill == 0 {
                    self.hole_bp(ty, 0, o.dn.datablksz)
                } else {
                    let nd = self.ndvas(os, 0, ty);
                    self.put_block(os, (id, 0, idx), &d, ty, 0, fill, cksum, nd, false)?
                }
            }
            None => {
                // Untouched block below a truncation point that lies
                // inside this range: keep it unless truncated.
                match &old {
                    Some(b) if o.truncate.is_some_and(|t| idx >= t) => {
                        let b = b.clone();
                        self.kill(os, &b);
                        return Ok(self.hole_bp(ty, 0, o.dn.datablksz));
                    }
                    Some(b) => return Ok(b.clone()),
                    None => return Ok(Bp::default()),
                }
            }
        };
        if let Some(b) = old_here {
            if *b != bp {
                let b = b.clone();
                self.kill(os, &b);
            }
        }
        Ok(bp)
    }

    /// Syncs one object: rebuilds its block tree, returns its new dnode.
    fn sync_object(&mut self, os: Os, id: u64, o: &ObjTx, cksum_data: u8) -> Result<Vec<u8>> {
        let dn = &o.dn;
        let epbs = dn.indblkshift as u32 - 7;
        let nblkptr = dn.nblkptr.max(1) as u64;
        // Levels needed for maxblkid.
        let mut levels = dn.nlevels.max(1);
        let has_data = !o.blocks.is_empty() || dn.maxblkid > 0 || !o.new;
        let need = dn.maxblkid;
        while levels < MAX_LEVELS {
            let cap_shift = (levels as u32 - 1) * epbs;
            let cap = if cap_shift >= 64 {
                u64::MAX
            } else {
                nblkptr << cap_shift
            };
            if need < cap {
                break;
            }
            levels += 1;
        }
        let old_levels = if o.new {
            0
        } else {
            o.old.as_ref().map(|d| d.nlevels).unwrap_or(0)
        };
        let roots: Vec<Bp> = if o.new {
            Vec::new()
        } else {
            o.old.as_ref().map(|d| d.blkptr.clone()).unwrap_or_default()
        };
        let ck = if dn.ty == ot::PLAIN_FILE_CONTENTS {
            cksum_data
        } else {
            hash::CK_FLETCHER_4
        };
        let mut new_roots = Vec::new();
        let top = levels - 1;
        for r in 0..nblkptr {
            if !has_data && r > 0 {
                new_roots.push(Bp::default());
                continue;
            }
            let walk = Walk {
                os,
                id,
                o,
                roots: &roots,
                old_levels,
                epbs,
                cksum: ck,
            };
            let bp = self.rebuild(&walk, top, r)?;
            new_roots.push(bp);
        }
        // Spill block.
        let mut spill = if o.new {
            None
        } else {
            o.old.as_ref().and_then(|d| d.spill.clone())
        };
        if let Some(change) = &o.spill {
            if let Some(old) = spill.take() {
                self.kill(os, &old);
            }
            if let Some(data) = change {
                let nd = self.ndvas(os, 0, ot::SA);
                spill = Some(self.put_block(
                    os,
                    (id, 0, u64::MAX),
                    data,
                    ot::SA,
                    0,
                    1,
                    hash::CK_FLETCHER_4,
                    nd,
                    false,
                )?);
            }
        }
        // dn_used: every block of the object.
        let mut used = 0u64;
        for b in new_roots.iter().chain(spill.iter()) {
            used += self.tree_dsize(b)?;
        }
        Ok(encode_dnode(
            dn,
            levels,
            &new_roots,
            &o.bonus,
            spill.as_ref(),
            used,
        ))
    }

    /// Allocated size of every block below (and including) `bp`.
    fn tree_dsize(&self, bp: &Bp) -> Result<u64> {
        if bp.is_hole() || bp.embedded {
            return Ok(0);
        }
        let mut s = self.dsize(bp);
        if bp.level > 0 {
            let b = match self.pending.get(&tag(bp.dva[0].vdev, bp.dva[0].offset)) {
                Some(p) if bp.birth == self.txg && bp.comp == super::comp::C_OFF => p.clone(),
                Some(p) if bp.birth == self.txg => {
                    let n = (bp.psize as usize).min(p.len());
                    super::comp::decompress(bp.comp, &p[..n], bp.lsize as usize)?
                }
                _ => self.pool.read_block(bp)?.to_vec(),
            };
            for i in 0..(bp.lsize as usize) / BP_SIZE {
                s += self.tree_dsize(&Bp::decode(&b[i * BP_SIZE..], false))?;
            }
        }
        Ok(s)
    }

    fn sync_one(&mut self, os: Os, id: u64, o: &ObjTx, cksum_data: u8) -> Result<Vec<u8>> {
        if o.freed {
            if let Some(old) = &o.old {
                if !o.new {
                    for b in &old.blkptr {
                        self.kill_tree(os, b)?;
                    }
                    if let Some(s) = &old.spill {
                        self.kill(os, s);
                    }
                }
            }
            return Ok(vec![0u8; DNODE_SIZE]);
        }
        self.sync_object(os, id, o, cksum_data)
    }

    /// Syncs a whole object set: every dirty object, then the dnode blocks,
    /// then the objset block. Returns the new root block pointer.
    fn sync_objset(&mut self, os: Os) -> Result<Bp> {
        let base = self.objset(os).clone();
        let cksum_data = match os {
            Os::Ds => self.data_checksum(),
            Os::Mos => hash::CK_FLETCHER_4,
        };
        let ids: Vec<u64> = self
            .objs
            .keys()
            .filter(|(o, i)| *o == os && *i < PROJECTUSED)
            .map(|(_, i)| *i)
            .collect();
        let mut dnodes: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut specials: HashMap<u64, Vec<u8>> = HashMap::new();
        for id in ids {
            let o = self.objs[&(os, id)].clone();
            let raw = self.sync_one(os, id, &o, cksum_data)?;
            dnodes.insert(id, raw);
        }
        if os == Os::Ds {
            super::write_dsl::userquota(self, &mut dnodes)?;
        }
        let ids: Vec<u64> = self
            .objs
            .keys()
            .filter(|(o, i)| *o == os && *i >= PROJECTUSED)
            .map(|(_, i)| *i)
            .collect();
        for id in ids {
            let o = self.objs[&(os, id)].clone();
            let raw = self.sync_one(os, id, &o, cksum_data)?;
            specials.insert(id, raw);
        }
        // Dnode blocks of the meta dnode.
        let per = base.meta.datablksz / DNODE_SIZE as u64;
        let mut meta = ObjTx {
            dn: base.meta.clone(),
            bonus: Vec::new(),
            blocks: BTreeMap::new(),
            truncate: None,
            spill: None,
            freed: false,
            new: false,
            old: Some(base.meta.clone()),
        };
        let mut by_block: BTreeMap<u64, Vec<(u64, Vec<u8>)>> = BTreeMap::new();
        for (id, raw) in dnodes {
            by_block.entry(id / per).or_default().push((id, raw));
        }
        for (blk, list) in by_block {
            let mut b = match dmu::read_level0(self.pool, &base.meta, blk)?.0 {
                Some(d) => d.to_vec(),
                None => vec![0u8; base.meta.datablksz as usize],
            };
            for (id, raw) in list {
                let at = ((id % per) as usize) * DNODE_SIZE;
                // A freed multi-slot dnode clears all of its slots.
                let old_extra = b[at + 12] as usize;
                let clear = DNODE_SIZE * (1 + old_extra).max(raw.len() / DNODE_SIZE);
                let end = (at + clear).min(b.len());
                b[at..end].fill(0);
                b[at..at + raw.len()].copy_from_slice(&raw);
            }
            meta.blocks.insert(blk, Blk::Data(b));
            meta.dn.maxblkid = meta.dn.maxblkid.max(blk);
        }
        let meta_raw = self.sync_object(os, 0, &meta, hash::CK_FLETCHER_4)?;
        let meta_dn = Dnode::parse(&meta_raw, false)?;
        let mut osb = base.raw.clone();
        if self.clear_zil && os == Os::Ds {
            osb[512..704].fill(0);
        }
        osb[..DNODE_SIZE].copy_from_slice(&meta_raw);
        for (id, at) in [
            (USERUSED, 1024usize),
            (GROUPUSED, 1536),
            (PROJECTUSED, 2048),
        ] {
            if let Some(raw) = specials.get(&id) {
                osb[at..at + DNODE_SIZE].copy_from_slice(raw);
            }
        }
        // The objset block is always native little-endian here.
        if base.be {
            return Err(FsError::WriteRefused("zfs: big-endian object set".into()));
        }
        let fill: u64 = meta_dn
            .blkptr
            .iter()
            .map(|b| if b.is_hole() { 0 } else { b.fill })
            .sum();
        let old_root = match os {
            Os::Mos => self.pool.ub.rootbp.clone(),
            Os::Ds => match self.ds_index {
                Some(i) => self.fs.datasets[i].ds.bp.clone(),
                None => Bp::default(),
            },
        };
        self.kill(os, &old_root);
        if let Some(k) = self.key_of(os) {
            let (p, l) = k.objset_macs(&osb);
            osb[720..752].copy_from_slice(&p);
            osb[752..784].copy_from_slice(&l);
        }
        let nd = self.ndvas(os, 0, ot::OBJSET);
        self.put_block(
            os,
            (OBJSET_BLOCK_ID, 0, 0),
            &osb,
            ot::OBJSET,
            0,
            fill,
            hash::CK_FLETCHER_4,
            nd,
            false,
        )
    }

    pub fn data_checksum_pub(&self) -> u8 {
        self.data_checksum()
    }

    fn data_checksum(&self) -> u8 {
        let Some(i) = self.ds_index else {
            return hash::CK_FLETCHER_4;
        };
        let mut d = Some(i);
        while let Some(x) = d {
            if let Some(super::zpl_prop::Prop::Num(v)) = self.fs.datasets[x].props.get("checksum") {
                return match *v as u8 {
                    hash::CK_ON | hash::CK_INHERIT => hash::CK_FLETCHER_4,
                    c @ (hash::CK_FLETCHER_2
                    | hash::CK_FLETCHER_4
                    | hash::CK_SHA256
                    | hash::CK_SHA512
                    | hash::CK_SKEIN
                    | hash::CK_EDONR
                    | hash::CK_BLAKE3) => c,
                    _ => hash::CK_FLETCHER_4,
                };
            }
            d = self.fs.datasets[x].parent;
        }
        hash::CK_FLETCHER_4
    }

    // ---- commit -------------------------------------------------------------------

    /// Syncs everything and commits the txg.
    pub fn commit(mut self) -> Result<()> {
        if let Some((at, buf)) = self.data_buf.take() {
            self.write_phys(at, &buf)?;
        }
        let mut ds_changes = None;
        if let Some(di) = self.ds_index {
            if self.clear_zil || self.objs.keys().any(|(o, _)| *o == Os::Ds) {
                let root = self.sync_objset(Os::Ds)?;
                let ch = self.dataset_accounting(di, root)?;
                super::quota::check_dsl(&self, di, &ch)?;
                ds_changes = Some(ch);
            }
        } else if let Some(nd) = self.new_ds.clone() {
            let root = self.sync_objset(Os::Ds)?;
            let eff = self.effects.get(&Os::Ds).cloned().unwrap_or_default();
            let mut ch = DslChange {
                ds_obj: nd.ds_obj,
                dir_obj: nd.dir_obj,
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
            if let Some(old) = &nd.clone_of {
                // The clone's first root replaces the origin's: that one
                // stays with the origin (a block of the dead list).
                ch.referenced -= self.dsize(old) as i64;
                ch.compressed -= old.psize as i64;
                ch.uncompressed -= ucsize(old) as i64;
                ch.dead.push(old.clone());
                ch.live_dl = nd.live_dl;
                if nd.live_dl != 0 {
                    ch.live_born = eff.born_bps.clone();
                }
            }
            ds_changes = Some(ch);
        }
        self.plan_shared()?;
        let mos_base = self.objs.clone();
        let mos_effects_base = self.effects.get(&Os::Mos).cloned().unwrap_or_default();
        let ds_pending = self.pending.clone();
        let base_features = self.features_delta.clone();
        let mut last: Option<(Vec<(u64, u64)>, Vec<(u64, u64)>)> = None;
        let mut sm_input: (Vec<(u64, u64)>, Vec<(u64, u64)>, (i64, i64, i64)) =
            (Vec::new(), Vec::new(), (0, 0, 0));
        for _ in 1..=12 {
            self.objs = mos_base.clone();
            self.pending = ds_pending.clone();
            self.features_delta = base_features.clone();
            self.effects.insert(Os::Mos, mos_effects_base.clone());
            if let Some(ch) = &ds_changes {
                self.apply_dsl(ch)?;
            }
            self.apply_shared()?;
            self.mos_accounting(sm_input.2)?;
            self.write_space_maps(&sm_input.0, &sm_input.1)?;
            self.apply_feature_deltas()?;
            let rootbp = self.sync_objset(Os::Mos)?;
            // Everything allocated and freed this txg, in both object sets.
            let (allocs, frees, mos_delta) = self.totals()?;
            let cur = (allocs.clone(), frees.clone());
            if last.as_ref() == Some(&cur)
                && sm_input.0 == allocs
                && sm_input.1 == frees
                && sm_input.2 == mos_delta
            {
                return self.finish(rootbp);
            }
            last = Some(cur);
            sm_input = (allocs, frees, mos_delta);
        }
        Err(corrupt("the MOS did not converge"))
    }

    /// All allocations and frees of the txg (merged ranges), and the net
    /// MOS space delta.
    fn totals(&mut self) -> Result<(Vec<(u64, u64)>, Vec<(u64, u64)>, (i64, i64, i64))> {
        let mut a = Ranges::default();
        let mut f = Ranges::default();
        let mut mos = (0i64, 0i64, 0i64);
        self.shared.clear_obsolete();
        let mut skip = self.shared.skips();
        for bp in self.raw_frees.clone() {
            if feat::take_skip(&mut skip, &bp) {
                continue;
            }
            self.free_ranges(&bp, &mut f, 0)?;
        }
        for (os, e) in &self.effects {
            for &(s, en) in &e.allocs {
                a.add(s, en);
            }
            for bp in &e.killed {
                if *os == Os::Ds && !self.ds_frees_now(bp) {
                    continue;
                }
                if *os == Os::Ds && feat::take_skip(&mut skip, bp) {
                    continue;
                }
                self.free_ranges(bp, &mut f, 0)?;
            }
            if *os == Os::Mos {
                mos.0 += e.born.0;
                mos.1 += e.born.1;
                mos.2 += e.born.2;
                for bp in &e.killed {
                    mos.0 -= self.dsize(bp) as i64;
                    mos.1 -= bp.psize as i64;
                    mos.2 -= ucsize(bp) as i64;
                }
            }
        }
        // Freed space is unusable for the rest of this txg.
        let fr: Vec<(u64, u64)> = f.0.iter().map(|(&s, &e)| (s, e)).collect();
        for (s, e) in fr {
            let (v, s) = untag(s);
            let e = untag(e).1;
            self.busy_add(v, s, e);
        }
        Ok((a.0.into_iter().collect(), f.0.into_iter().collect(), mos))
    }

    /// The space a freed block gives back: its copies, and for gang
    /// blocks the header and every member.
    fn free_ranges(&self, bp: &Bp, f: &mut Ranges, depth: usize) -> Result<()> {
        if depth > 8 {
            return Err(corrupt("gang blocks nested too deep"));
        }
        for d in bp.dva.iter().filter(|d| d.asize != 0) {
            if d.gang {
                let hdr = 1u64 << self.vdev_ashift(d.vdev)?;
                self.free_add(f, d.vdev, d.offset, hdr, 0)?;
                for c in self.pool.gang_children(bp, d)? {
                    self.free_ranges(&c, f, depth + 1)?;
                }
            } else {
                self.free_add(f, d.vdev, d.offset, d.asize, 0)?;
            }
        }
        Ok(())
    }

    fn ds_frees_now(&self, bp: &Bp) -> bool {
        match self.ds_index {
            Some(i) => bp.birth > self.fs.datasets[i].ds.prev_snap_txg,
            None => true,
        }
    }

    /// Writes the metadata, then the uberblock in every label.
    fn finish(self, rootbp: Bp) -> Result<()> {
        // Coalesce the pending metadata writes.
        let mut run: Option<(u64, Vec<u8>)> = None;
        for (off, data) in &self.pending {
            if self.raidz.contains_key(&untag(*off).0) {
                self.write_phys(*off, data)?;
                continue;
            }
            match &mut run {
                Some((at, buf)) if *at + buf.len() as u64 == *off && buf.len() < 8 << 20 => {
                    buf.extend_from_slice(data)
                }
                _ => {
                    if let Some((at, buf)) = run.take() {
                        self.write_phys(at, &buf)?;
                    }
                    run = Some((*off, data.clone()));
                }
            }
        }
        if let Some((at, buf)) = run.take() {
            self.write_phys(at, &buf)?;
        }
        for m in &self.pool.members {
            m.src.flush()?;
        }
        // The uberblock: the committed one with the new txg and root.
        let ub = &self.pool.ub;
        let now = super::write::clock().as_secs();
        for top in self.pool.tops.iter().flatten() {
            let ubsize = 1usize << super::pool::ub_shift(top.ashift);
            let mut raw = vec![0u8; ubsize];
            let n = ub.raw.len().min(ubsize);
            raw[..n].copy_from_slice(&ub.raw[..n]);
            w64(&mut raw, 16, self.txg);
            w64(&mut raw, 32, now.max(ub.timestamp));
            raw[40..168].copy_from_slice(&rootbp.encode());
            let slot = (self.txg % (super::pool::UB_RING / ubsize as u64)) as usize;
            let mut leaves = Vec::new();
            top.tree.leaves(&mut leaves);
            for m in leaves.into_iter().flatten() {
                let mem = &self.pool.members[m];
                for l in 0..4 {
                    let off = super::pool::label_offset(mem.psize, l)
                        + super::pool::UB_RING
                        + (slot * ubsize) as u64;
                    let mut b = raw.clone();
                    super::pool::eck_seal(&mut b, [off, 0, 0, 0]);
                    mem.write(off, &b)?;
                }
            }
        }
        for m in &self.pool.members {
            m.src.flush()?;
        }
        Ok(())
    }

    // ---- MOS objects: helpers for the DSL and space maps ----------------------

    fn set_u64_in_bonus(&mut self, id: u64, at: usize, v: u64) -> Result<()> {
        let o = self.obj(Os::Mos, id)?;
        if o.bonus.len() < at + 8 {
            return Err(corrupt("bonus too short"));
        }
        w64(&mut o.bonus, at, v);
        Ok(())
    }

    fn add_u64_in_bonus(&mut self, id: u64, at: usize, d: i64) -> Result<()> {
        let b = self.bonus(Os::Mos, id)?;
        let v = r64(&b, at, false).wrapping_add(d as u64);
        self.set_u64_in_bonus(id, at, v)
    }

    /// `dsl_dir_diduse_space`: adds to a DSL directory's used space (class
    /// `which`) and rolls the change up its ancestors as child usage, with
    /// every reservation on the way (the ancestors account the larger of a
    /// child's used space and its reservation).
    pub fn dir_diduse(
        &mut self,
        dir: u64,
        which: usize,
        used: i64,
        comp: i64,
        uncomp: i64,
    ) -> Result<()> {
        self.dir_diduse_impl(dir, used, comp, uncomp, None, which)
    }

    /// `dsl_dir_diduse_transfer_space`: like `dir_diduse` for a change of
    /// `used` bytes in the directory's total, of which `tonew` bytes move
    /// from class `old` to class `new` (the class totals still add up to
    /// the directory's used space).
    #[allow(clippy::too_many_arguments)]
    pub fn dir_diduse_transfer(
        &mut self,
        dir: u64,
        used: i64,
        comp: i64,
        uncomp: i64,
        tonew: i64,
        old: usize,
        new: usize,
    ) -> Result<()> {
        self.dir_diduse_impl(dir, used, comp, uncomp, Some((tonew, old, new)), 0)
    }

    fn dir_diduse_impl(
        &mut self,
        dir: u64,
        used: i64,
        comp: i64,
        uncomp: i64,
        transfer: Option<(i64, usize, usize)>,
        which: usize,
    ) -> Result<()> {
        let (mut d, mut used, mut transfer, mut which) = (dir, used, transfer, which);
        let mut depth = 0;
        while d != 0 && depth < 64 {
            let b = self.bonus(Os::Mos, d)?;
            let dd = DslDir::parse(d, &b, false)?;
            // What the parent gets: the change of max(used, reserved).
            let accounted = if dd.reserved == 0 {
                used
            } else {
                let old = dd.used.max(dd.reserved);
                let new = dd.used.wrapping_add(used as u64).max(dd.reserved);
                new.wrapping_sub(old) as i64
            };
            self.add_u64_in_bonus(d, 40, used)?;
            self.add_u64_in_bonus(d, 48, comp)?;
            self.add_u64_in_bonus(d, 56, uncomp)?;
            if dd.flags & 1 != 0 {
                match transfer {
                    Some((tonew, old, new)) => {
                        self.add_u64_in_bonus(d, 104 + old * 8, used.wrapping_sub(tonew))?;
                        self.add_u64_in_bonus(d, 104 + new * 8, tonew)?;
                    }
                    None => self.add_u64_in_bonus(d, 104 + which * 8, used)?,
                }
            }
            // The parent: its child class takes this level's `used`, of
            // which only `accounted` counts toward its total.
            transfer = Some((used, 3, 2)); // DD_USED_CHILD_RSRV -> DD_USED_CHILD
            used = accounted;
            which = 2;
            d = dd.parent;
            depth += 1;
        }
        Ok(())
    }

    fn mos_accounting(&mut self, delta: (i64, i64, i64)) -> Result<()> {
        if delta == (0, 0, 0) {
            return Ok(());
        }
        let root = self
            .fs
            .objdir_u64("root_dataset")
            .ok_or_else(|| corrupt("no root dataset"))?;
        let rd = super::read_dir_obj(self.pool, &self.fs.mos, root)?;
        let child = Zap::open_obj(self.pool, &self.fs.mos, rd.child_zap)?;
        let mosdir = child
            .lookup_u64("$MOS")?
            .ok_or_else(|| corrupt("no $MOS directory"))?;
        self.dir_diduse(mosdir, 0, delta.0, delta.1, delta.2)
    }

    /// Changes a feature's reference count (in the ZAP it lives in).
    pub fn feature_incr(&mut self, name: &str, d: i64) {
        *self.features_delta.entry(name.to_string()).or_default() += d;
    }

    fn apply_feature_deltas(&mut self) -> Result<()> {
        let deltas: Vec<(String, i64)> = self
            .features_delta
            .iter()
            .filter(|(_, d)| **d != 0)
            .map(|(n, d)| (n.clone(), *d))
            .collect();
        for (name, d) in deltas {
            let Some((_, _, for_read)) = self.fs.features.iter().find(|(n, _, _)| *n == name)
            else {
                return Err(FsError::WriteRefused(format!(
                    "zfs: feature {name} is not enabled"
                )));
            };
            let key = if *for_read {
                "features_for_read"
            } else {
                "features_for_write"
            };
            let zobj = self
                .fs
                .objdir_u64(key)
                .ok_or_else(|| corrupt("no feature ZAP"))?;
            let mut entries = self.zap_entries(Os::Mos, zobj)?;
            let e = entries
                .iter_mut()
                .find(|e| e.name == name.as_bytes())
                .ok_or_else(|| corrupt("feature not in its ZAP"))?;
            let v = (e.first() as i64 + d).max(0) as u64;
            e.values = vec![v];
            e.bytes = v.to_be_bytes().to_vec();
            self.zap_write(Os::Mos, zobj, entries)?;
        }
        Ok(())
    }

    // ---- ZAP access through the transaction --------------------------------------

    /// Every entry of a ZAP object as it is now in this transaction.
    pub fn zap_entries(&self, os: Os, id: u64) -> Result<Vec<dmu::ZapEntry>> {
        Ok(self.zap_view(os, id)?.1)
    }

    pub fn zap_view(&self, os: Os, id: u64) -> Result<(dmu::ZapInfo, Vec<dmu::ZapEntry>)> {
        if let Some(o) = self.objs.get(&(os, id)) {
            if !o.blocks.is_empty() || o.new {
                // Rebuild a reader over the in-memory blocks.
                let data = self.read_all(os, id)?;
                return parse_zap_bytes(&data, o.dn.datablksz as usize);
            }
        }
        let dn = self.dnode(os, id)?;
        let z = Zap::open(self.pool, &dn)?;
        Ok((z.info.clone(), z.entries()?))
    }

    /// Rewrites a ZAP object with `entries`.
    pub fn zap_write(&mut self, os: Os, id: u64, mut entries: Vec<dmu::ZapEntry>) -> Result<()> {
        let (info, _) = self.zap_view(os, id)?;
        zapw::assign_hashes(&info, &mut entries);
        let dn = self.dnode(os, id)?;
        if info.micro && zapw::fits_micro(&info, &entries) {
            let bs = zapw::micro_blksz(entries.len(), dn.datablksz);
            let block = zapw::build_micro(&info, &entries, bs);
            let o = self.obj(os, id)?;
            o.dn.datablksz = bs;
            return self.set_all_blocks(os, id, vec![block]);
        }
        let shift = if info.micro {
            zapw::FZAP_BLOCK_SHIFT
        } else {
            info.block_shift
        };
        let blocks =
            zapw::build_fat(&info, &entries, shift).ok_or_else(|| corrupt("ZAP too large"))?;
        let o = self.obj(os, id)?;
        if o.dn.datablksz != 1 << shift {
            // A microzap growing into a fat ZAP changes the block size;
            // only possible while it has a single block, which it has.
            o.dn.datablksz = 1 << shift;
        }
        self.set_all_blocks(os, id, blocks)
    }

    pub fn zap_set_u64(&mut self, os: Os, id: u64, name: &[u8], v: u64) -> Result<()> {
        let mut entries = self.zap_entries(os, id)?;
        match entries.iter_mut().find(|e| e.name == name) {
            Some(e) => {
                e.values = vec![v];
                e.int_len = 8;
                e.bytes = v.to_be_bytes().to_vec();
            }
            None => entries.push(zapw::entry_u64(name, v)),
        }
        self.zap_write(os, id, entries)
    }

    pub fn zap_remove(&mut self, os: Os, id: u64, name: &[u8]) -> Result<bool> {
        let mut entries = self.zap_entries(os, id)?;
        let before = entries.len();
        entries.retain(|e| e.name != name);
        if entries.len() == before {
            return Ok(false);
        }
        self.zap_write(os, id, entries)?;
        Ok(true)
    }

    /// Releases a block that no dataset counts (a log block): its space goes
    /// back to the pool when the group commits. Blocks born after the last
    /// committed group are not in the space maps and are left alone.
    pub fn free_unaccounted(&mut self, bp: &Bp) {
        if !bp.is_hole() && !bp.embedded && bp.birth <= self.fs.pool.ub.txg {
            self.raw_frees.push(bp.clone());
        }
    }

    /// Keeps a range of a vdev out of the allocator (blocks of an intent
    /// log that the space maps do not know).
    pub fn keep_range(&mut self, vdev: u64, off: u64, len: u64) {
        if vdev == self.cur_vdev {
            self.busy.add(off, off + len);
        } else if let Some(v) = self.others.get_mut(&vdev) {
            v.busy.add(off, off + len);
        }
    }

    /// Creates an empty microzap object at object number `id`.
    pub fn new_zap_at(
        &mut self,
        os: Os,
        id: u64,
        ty: u8,
        bonustype: u8,
        bonus: Vec<u8>,
        flags: u8,
    ) -> Result<()> {
        self.new_object_at(os, id, ty, bonustype, bonus, 512, 17, flags)?;
        self.fill_empty_microzap(os, id)
    }

    /// The one block of an empty microzap, with a salt of its own.
    fn fill_empty_microzap(&mut self, os: Os, id: u64) -> Result<()> {
        self.fill_empty_microzap_norm(os, id, 0)
    }

    fn fill_empty_microzap_norm(&mut self, os: Os, id: u64, normflags: u64) -> Result<()> {
        let info = dmu::ZapInfo {
            micro: true,
            salt: new_salt(id),
            normflags,
            ..dmu::ZapInfo::default()
        };
        let b = zapw::build_micro(&info, &[], 512);
        self.set_all_blocks(os, id, vec![b])
    }

    /// Creates an empty normalized microzap object at object number `id`.
    pub fn new_zap_norm_at(
        &mut self,
        os: Os,
        id: u64,
        ty: u8,
        bonustype: u8,
        flags: u8,
        normflags: u64,
    ) -> Result<()> {
        self.new_object_at(os, id, ty, bonustype, Vec::new(), 512, 17, flags)?;
        self.fill_empty_microzap_norm(os, id, normflags)
    }

    /// Creates an empty microzap object whose names are normalized
    /// (`zap_create_norm`: `normflags` as in `u8_textprep.h`).
    pub fn new_zap_norm(
        &mut self,
        os: Os,
        ty: u8,
        bonustype: u8,
        flags: u8,
        normflags: u64,
    ) -> Result<u64> {
        let id = self.new_object(os, ty, bonustype, Vec::new(), 512, 17, flags)?;
        let info = dmu::ZapInfo {
            micro: true,
            salt: new_salt(id),
            normflags,
            ..dmu::ZapInfo::default()
        };
        let b = zapw::build_micro(&info, &[], 512);
        self.set_all_blocks(os, id, vec![b])?;
        Ok(id)
    }

    /// `dmu_object_zapify`: an object that keeps a bonus buffer (a DSL
    /// directory or dataset) also becomes a ZAP, for named fields. Done
    /// once; a ZAP already there is left as it is.
    pub fn zapify(&mut self, os: Os, id: u64) -> Result<()> {
        let dn = self.dnode(os, id)?;
        if dn.ty == ot::NEWTYPE | 0x40 | 4 {
            return Ok(());
        }
        if dmu::ot_is_zap(dn.ty) || dn.maxblkid != 0 || dn.blkptr.iter().any(|b| !b.is_hole()) {
            return Err(corrupt("object cannot be made a ZAP"));
        }
        self.obj(os, id)?.dn.ty = ot::NEWTYPE | 0x40 | 4;
        self.fill_empty_microzap(os, id)
    }

    /// Creates an empty microzap object.
    pub fn new_zap(
        &mut self,
        os: Os,
        ty: u8,
        bonustype: u8,
        bonus: Vec<u8>,
        flags: u8,
    ) -> Result<u64> {
        let id = self.new_object(os, ty, bonustype, bonus, 512, 17, flags)?;
        self.fill_empty_microzap(os, id)?;
        Ok(id)
    }

    // ---- space maps ---------------------------------------------------------------

    fn ms_of(&self, off: u64) -> usize {
        (off >> self.space.ms_shift) as usize
    }

    /// Space maps of every vdev the txg touched (ranges are vdev-tagged);
    /// in log mode the changes of all vdevs go into one log space map.
    fn write_space_maps(&mut self, allocs: &[(u64, u64)], frees: &[(u64, u64)]) -> Result<()> {
        if allocs.is_empty() && frees.is_empty() {
            return Ok(());
        }
        let mut by: BTreeMap<u64, (Vec<(u64, u64)>, Vec<(u64, u64)>)> = BTreeMap::new();
        for &(s, e) in allocs {
            by.entry(untag(s).0)
                .or_default()
                .0
                .push((untag(s).1, untag(e).1));
        }
        for &(s, e) in frees {
            by.entry(untag(s).0)
                .or_default()
                .1
                .push((untag(s).1, untag(e).1));
        }
        let mut words = Vec::new();
        let mut alloc_net = 0i64;
        for (v, (a, f)) in &by {
            self.select(*v);
            self.write_space_maps_one(a, f, &mut words, &mut alloc_net)?;
        }
        if self.space.log_zap.is_some() {
            let zap = self.space.log_zap.unwrap();
            let histo_enabled = self
                .fs
                .features
                .iter()
                .any(|(n, _, _)| n == "com.delphix:spacemap_histogram");
            let sm_bonus_len = if histo_enabled { 320 } else { 24 };
            // One block of exactly the needed size (uncompressed blocks
            // are not padded to 128 KiB), or 128 KiB blocks when larger.
            let bytes = words.len() as u64 * 8;
            let blksz = if bytes <= 1 << 17 {
                bytes.div_ceil(512).max(1) * 512
            } else {
                1 << 17
            };
            let id = self.space_object(0, ot::SPACE_MAP, sm_bonus_len, blksz)?;
            if histo_enabled {
                self.feature_incr("com.delphix:spacemap_histogram", 1);
            }
            let mut data = Vec::with_capacity(words.len() * 8);
            for w in &words {
                data.extend_from_slice(&w.to_le_bytes());
            }
            self.write_sm(id, 0, &data, alloc_net)?;
            self.zap_set_u64(Os::Mos, zap, format!("{:x}", self.txg).as_bytes(), id)?;
        }
        Ok(())
    }

    fn write_space_maps_one(
        &mut self,
        allocs: &[(u64, u64)],
        frees: &[(u64, u64)],
        words: &mut Vec<u64>,
        alloc_net: &mut i64,
    ) -> Result<()> {
        let histo_enabled = self
            .fs
            .features
            .iter()
            .any(|(n, _, _)| n == "com.delphix:spacemap_histogram");
        let sm_bonus_len = if histo_enabled { 320 } else { 24 };
        // Per metaslab ranges.
        let mut per: BTreeMap<usize, (Vec<(u64, u64)>, Vec<(u64, u64)>)> = BTreeMap::new();
        for &(s, e) in allocs {
            per.entry(self.ms_of(s)).or_default().0.push((s, e));
        }
        for &(s, e) in frees {
            per.entry(self.ms_of(s)).or_default().1.push((s, e));
        }
        let log_mode = self.space.log_zap.is_some();
        // The free space after this txg, for histograms.
        let mut alloc_after = self.space.allocated.clone();
        for &(s, e) in allocs {
            alloc_after.add(s, e);
        }
        for &(s, e) in frees {
            alloc_after.remove(s, e);
        }
        let mut new_unflushed = self.space.unflushed.clone();
        let mut ms_array_changed = false;
        let mut ms_sm = self.space.ms_sm.clone();
        for (&ms, _) in &per {
            if ms_sm[ms] == 0 {
                // A metaslab used for the first time gets its space map.
                let id = self.space_object(
                    (self.space.vdev << 32) + ms as u64 + 1,
                    ot::SPACE_MAP,
                    sm_bonus_len,
                    if log_mode { 1 << 17 } else { 1 << 14 },
                )?;
                ms_sm[ms] = id;
                ms_array_changed = true;
                if histo_enabled {
                    self.feature_incr("com.delphix:spacemap_histogram", 1);
                }
            }
            if log_mode && new_unflushed[ms] == 0 {
                new_unflushed[ms] = self.txg;
            }
        }
        if ms_array_changed {
            let mut arr = self.read_all(Os::Mos, self.space.ms_array)?;
            for (i, v) in ms_sm.iter().enumerate() {
                if (i + 1) * 8 <= arr.len() {
                    w64(&mut arr, i * 8, *v);
                }
            }
            self.rewrite_data(Os::Mos, self.space.ms_array, &arr)?;
        }
        if log_mode && new_unflushed != self.space.unflushed {
            if self.space.unflushed_obj == 0 {
                return Err(FsError::WriteRefused(format!(
                    "zfs: no unflushed-txg object for log space maps (vdev {})",
                    self.space.vdev
                )));
            }
            let mut d = self.read_all(Os::Mos, self.space.unflushed_obj)?;
            for (i, v) in new_unflushed.iter().enumerate() {
                if (i + 1) * 8 <= d.len() {
                    w64(&mut d, i * 8, *v);
                }
            }
            self.rewrite_data(Os::Mos, self.space.unflushed_obj, &d)?;
        }
        self.write_histograms(&per, &ms_sm, &alloc_after)?;
        if log_mode {
            self.log_entries(&per, words, alloc_net);
        } else {
            self.write_direct_space_maps(&per, &ms_sm)?;
        }
        Ok(())
    }

    /// The histograms of the touched metaslabs' space maps.
    fn write_histograms(
        &mut self,
        per: &BTreeMap<usize, (Vec<(u64, u64)>, Vec<(u64, u64)>)>,
        ms_sm: &[u64],
        alloc_after: &Ranges,
    ) -> Result<()> {
        let ashift = self.space.ashift;
        for &ms in per.keys() {
            let id = ms_sm[ms];
            let (start, ms_size) = self.space.ms_bounds(ms as u64);
            let mut free = Vec::new();
            let mut at = start;
            for (s, e) in alloc_after.clip(start, start + ms_size) {
                if s > at {
                    free.push((at, s));
                }
                at = e;
            }
            if at < start + ms_size {
                free.push((at, start + ms_size));
            }
            let h = space::histogram(&free, ashift);
            let mut b = self.bonus(Os::Mos, id)?;
            if b.len() >= 320 {
                for (i, v) in h.iter().enumerate() {
                    w64(&mut b, 64 + i * 8, *v);
                }
                self.set_bonus(Os::Mos, id, b)?;
            }
        }
        Ok(())
    }

    /// This vdev's part of the txg's log space map.
    fn log_entries(
        &self,
        per: &BTreeMap<usize, (Vec<(u64, u64)>, Vec<(u64, u64)>)>,
        words: &mut Vec<u64>,
        alloc_net: &mut i64,
    ) {
        // This vdev's part of the txg's log space map.
        for (a, f) in per.values() {
            if !a.is_empty() {
                let len = words.len() as u64 * 8;
                words.extend(space::encode_entries(
                    len,
                    1 << 17,
                    a,
                    false,
                    9,
                    true,
                    self.space.vdev,
                    self.txg,
                    1,
                ));
                *alloc_net += a.iter().map(|(s, e)| (e - s) as i64).sum::<i64>();
            }
            if !f.is_empty() {
                let len = words.len() as u64 * 8;
                words.extend(space::encode_entries(
                    len,
                    1 << 17,
                    f,
                    true,
                    9,
                    true,
                    self.space.vdev,
                    self.txg,
                    1,
                ));
                *alloc_net -= f.iter().map(|(s, e)| (e - s) as i64).sum::<i64>();
            }
        }
    }

    /// Each touched metaslab's space map is written whole.
    fn write_direct_space_maps(
        &mut self,
        per: &BTreeMap<usize, (Vec<(u64, u64)>, Vec<(u64, u64)>)>,
        ms_sm: &[u64],
    ) -> Result<()> {
        let ashift = self.space.ashift;
        for (&ms, (a, f)) in per {
            let id = ms_sm[ms];
            let b = self.bonus(Os::Mos, id)?;
            let len = r64(&b, 8, false);
            let alloc = r64(&b, 16, false) as i64;
            let blksz = self.dnode(Os::Mos, id)?.datablksz;
            let start = self.space.ms_bounds(ms as u64).0;
            let rel = |v: &[(u64, u64)]| {
                v.iter()
                    .map(|(s, e)| (s - start, e - start))
                    .collect::<Vec<_>>()
            };
            let mut words = Vec::<u64>::new();
            let mut net = 0i64;
            if !a.is_empty() {
                words.extend(space::encode_entries(
                    len,
                    blksz,
                    &rel(a),
                    false,
                    ashift,
                    false,
                    0,
                    self.txg,
                    1,
                ));
                net += a.iter().map(|(s, e)| (e - s) as i64).sum::<i64>();
            }
            if !f.is_empty() {
                let l2 = len + words.len() as u64 * 8;
                words.extend(space::encode_entries(
                    l2,
                    blksz,
                    &rel(f),
                    true,
                    ashift,
                    false,
                    0,
                    self.txg,
                    1,
                ));
                net -= f.iter().map(|(s, e)| (e - s) as i64).sum::<i64>();
            }
            let mut data = Vec::new();
            for w in &words {
                data.extend_from_slice(&w.to_le_bytes());
            }
            self.write_sm(id, len, &data, alloc + net)?;
        }
        Ok(())
    }

    /// Creates (once per txg, same number every pass) a space map object.
    fn space_object(&mut self, tag: u64, ty: u8, bonus_len: usize, blksz: u64) -> Result<u64> {
        // The object number must be stable across passes.
        let key = (Os::Mos, u64::MAX - 16 - tag, 0u8, 0u64);
        let id = match self.memo.get(&key) {
            Some(w) => w.psize,
            None => {
                let id = self.alloc_object_id(Os::Mos)?;
                self.memo.insert(
                    key,
                    Written {
                        dvas: Vec::new(),
                        psize: id,
                    },
                );
                id
            }
        };
        if !self.objs.contains_key(&(Os::Mos, id)) || !self.objs[&(Os::Mos, id)].new {
            let mut bonus = vec![0u8; bonus_len];
            w64(&mut bonus, 0, id);
            self.new_object_at(Os::Mos, id, ty, ot::SPACE_MAP_HEADER, bonus, blksz, 14, 0)?;
        }
        Ok(id)
    }

    /// Appends `data` at `len` to a space map object and sets its header.
    fn write_sm(&mut self, id: u64, len: u64, data: &[u8], alloc: i64) -> Result<()> {
        let blksz = self.dnode(Os::Mos, id)?.datablksz;
        let mut pos = len;
        let mut i = 0usize;
        while i < data.len() {
            let blk = pos / blksz;
            let within = (pos % blksz) as usize;
            let n = (blksz as usize - within).min(data.len() - i);
            let mut b = self
                .read_block(Os::Mos, id, blk)?
                .unwrap_or_else(|| vec![0u8; blksz as usize]);
            b.resize(blksz as usize, 0);
            b[within..within + n].copy_from_slice(&data[i..i + n]);
            self.set_block(Os::Mos, id, blk, Blk::Data(b))?;
            pos += n as u64;
            i += n;
        }
        let mut b = self.bonus(Os::Mos, id)?;
        w64(&mut b, 0, id);
        w64(&mut b, 8, len + data.len() as u64);
        w64(&mut b, 16, alloc as u64);
        self.set_bonus(Os::Mos, id, b)
    }

    /// Replaces the data of a small object (same length, same blocks).
    pub fn rewrite_data(&mut self, os: Os, id: u64, data: &[u8]) -> Result<()> {
        let bs = self.dnode(os, id)?.datablksz as usize;
        for (i, c) in data.chunks(bs).enumerate() {
            let mut b = c.to_vec();
            b.resize(bs, 0);
            self.set_block(os, id, i as u64, Blk::Data(b))?;
        }
        Ok(())
    }
}

/// Number of allocated dnodes in a dnode block.
fn count_dnodes(b: &[u8]) -> u64 {
    let mut n = 0;
    let mut i = 0;
    while i < b.len() / DNODE_SIZE {
        let at = i * DNODE_SIZE;
        if b[at] != 0 {
            n += 1;
            i += 1 + b[at + 12] as usize;
        } else {
            i += 1;
        }
    }
    n
}

/// Encodes a dnode with new block pointers, bonus and accounting.
pub fn encode_dnode(
    dn: &Dnode,
    nlevels: u8,
    roots: &[Bp],
    bonus: &[u8],
    spill: Option<&Bp>,
    used: u64,
) -> Vec<u8> {
    let size = DNODE_SIZE * (1 + dn.extra_slots as usize);
    let mut raw = vec![0u8; size];
    raw[0] = dn.ty;
    raw[1] = dn.indblkshift;
    raw[2] = nlevels;
    raw[3] = dn.nblkptr;
    raw[4] = dn.bonustype;
    raw[5] = dn.checksum;
    raw[6] = dn.compress;
    let mut flags = dn.flags | dmu::DNODE_FLAG_USED_BYTES;
    if spill.is_some() {
        flags |= dmu::DNODE_FLAG_SPILL_BLKPTR;
    } else {
        flags &= !dmu::DNODE_FLAG_SPILL_BLKPTR;
    }
    raw[7] = flags;
    w16(&mut raw, 8, (dn.datablksz >> 9) as u16);
    w16(&mut raw, 10, bonus.len() as u16);
    raw[12] = dn.extra_slots;
    let any = roots.iter().any(|b| !b.is_hole());
    w64(&mut raw, 16, if any { dn.maxblkid } else { 0 });
    w64(&mut raw, 24, used);
    for (i, b) in roots.iter().enumerate() {
        raw[64 + i * BP_SIZE..64 + (i + 1) * BP_SIZE].copy_from_slice(&b.encode());
    }
    let bstart = 64 + dn.nblkptr as usize * BP_SIZE;
    raw[bstart..bstart + bonus.len()].copy_from_slice(bonus);
    if let Some(s) = spill {
        raw[size - BP_SIZE..].copy_from_slice(&s.encode());
    }
    raw
}

/// A salt for a new ZAP.
pub fn new_salt(id: u64) -> u64 {
    let t = super::write::clock().as_nanos() as u64;
    (t ^ (id << 1)).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1
}

/// Parses the in-memory bytes of a ZAP object.
pub fn parse_zap_bytes(data: &[u8], bs: usize) -> Result<(dmu::ZapInfo, Vec<dmu::ZapEntry>)> {
    dmu::parse_zap_blocks(data, bs)
}

impl Tx<'_> {
    /// Applies DSL changes for the dataset (computed once).
    fn apply_dsl(&mut self, ch: &DslChange) -> Result<()> {
        super::write_dsl::apply(self, ch)
    }

    fn dataset_accounting(&mut self, di: usize, root: Bp) -> Result<DslChange> {
        let eff = self.effects.get(&Os::Ds).cloned().unwrap_or_default();
        super::write_dsl::compute(self, di, root, &eff)
    }

    pub fn old_dnode_used(&self, os: Os, id: u64) -> Option<Dnode> {
        self.objs.get(&(os, id)).and_then(|o| o.old.clone())
    }

    /// Bytes still free for new blocks.
    pub fn free_bytes(&self) -> u64 {
        let one = |sp: &Space, busy: &Ranges| {
            let total = sp.ms_count << sp.ms_shift;
            let used: u64 = busy.clip(0, total).into_iter().map(|(s, e)| e - s).sum();
            total.saturating_sub(used)
        };
        one(&self.space, &self.busy)
            + self
                .others
                .values()
                .map(|o| one(&o.space, &o.busy))
                .sum::<u64>()
    }
}

/// What a dataset sync changes in the DSL.
#[derive(Clone, Debug)]
pub struct DslChange {
    pub ds_obj: u64,
    pub dir_obj: u64,
    pub root: Bp,
    pub referenced: i64,
    pub compressed: i64,
    pub uncompressed: i64,
    pub unique: i64,
    /// (used, comp, uncomp) of the head change for the directory.
    pub dir_head: (i64, i64, i64),
    /// Space moved from HEAD to SNAP in the directory.
    pub to_snap: i64,
    pub prev_unique: i64,
    pub dead: Vec<Bp>,
    /// The live list of a clone (0 when there is none) and what goes on it:
    /// the blocks born and the blocks freed that were born after the origin.
    pub live_dl: u64,
    pub live_born: Vec<Bp>,
    pub live_freed: Vec<Bp>,
}
