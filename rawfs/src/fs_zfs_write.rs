//! fs_zfs_write — file system operations on a ZFS dataset (ZPL with system
//! attributes), each one a single transaction group committed by
//! `fs_zfs_txg`.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use super::dmu::{self, ot};
use super::nvlist::{self, NvList, NvValue};
use super::pool::{corrupt, r64};
use super::txg::{Blk, Os, Tx};
use super::zpl::{self, SaTable};
use super::{Node, View, ZfsFs, Zpl};

#[path = "fs_zfs_replay.rs"]
pub mod replay;
#[path = "fs_zfs_write_ds.rs"]
pub mod newds;
use crate::fs_core::{FsError, Result, split_path};

pub enum AttrChange {
    Mode(u16),
    Owner(u32, u32),
    Marks(bool, bool),
}

fn refuse(m: impl Into<String>) -> FsError {
    FsError::WriteRefused(format!("zfs: {}", m.into()))
}

/// Pool-level conditions for writing, beyond those checked by the caller.
pub fn check_layout(fs: &ZfsFs) -> Result<()> {
    let tops: Vec<_> = fs.pool.tops.iter().flatten().collect();
    if tops.is_empty() {
        return Err(refuse("the pool has no data vdev"));
    }
    if tops.iter().all(|t| t.is_log) {
        return Err(refuse("the only device is a log device"));
    }
    for t in tops.iter().filter(|t| !t.is_log) {
        if !(9..=13).contains(&t.ashift) {
            return Err(refuse(format!("ashift {} is not written", t.ashift)));
        }
        if t.ms_array == 0 || t.ms_shift == 0 {
            return Err(refuse("a device has no metaslab array"));
        }
    }
    // The space maps must load and agree with themselves.
    let log_zap = fs.objdir_u64("com.delphix:log_spacemap_zap");
    super::space::Space::load_all(&fs.pool, &fs.mos, log_zap)?;
    if fs.objdir_u64("root_dataset").is_none() {
        return Err(corrupt("no root dataset"));
    }
    Ok(())
}

// ---- ZPL attribute registry ------------------------------------------------------

/// The ZPL attribute table: name, fixed length (0 = variable), byte-swap
/// kind; the attribute number is the index when not yet registered.
const ZPL_ATTRS: [(&str, u16, u8); 22] = [
    ("ZPL_ATIME", 16, 0),
    ("ZPL_MTIME", 16, 0),
    ("ZPL_CTIME", 16, 0),
    ("ZPL_CRTIME", 16, 0),
    ("ZPL_GEN", 8, 0),
    ("ZPL_MODE", 8, 0),
    ("ZPL_SIZE", 8, 0),
    ("ZPL_PARENT", 8, 0),
    ("ZPL_LINKS", 8, 0),
    ("ZPL_XATTR", 8, 0),
    ("ZPL_RDEV", 8, 0),
    ("ZPL_FLAGS", 8, 0),
    ("ZPL_UID", 8, 0),
    ("ZPL_GID", 8, 0),
    ("ZPL_PAD", 32, 0),
    ("ZPL_ZNODE_ACL", 88, 0),
    ("ZPL_DACL_COUNT", 8, 0),
    ("ZPL_SYMLINK", 0, 3),
    ("ZPL_SCANSTAMP", 32, 3),
    ("ZPL_DACL_ACES", 0, 4),
    ("ZPL_DXATTR", 0, 3),
    ("ZPL_PROJID", 8, 0),
];

const ZFS_ARCHIVE: u64 = 0x0000_0008_0000_0000;
const ZFS_AV_MODIFIED: u64 = 0x0000_0400_0000_0000;
const ZFS_ACL_TRIVIAL: u64 = 0x4;
const ZFS_XATTR: u64 = 0x1;

/// Mode-derived access masks of a trivial NFSv4-style ACL.
fn trivial_acl(mode: u64, isdir: bool) -> Vec<u8> {
    const READ_DATA: u32 = 0x1;
    const WRITE_DATA: u32 = 0x2;
    const APPEND_DATA: u32 = 0x4;
    const READ_NAMED: u32 = 0x8;
    const WRITE_NAMED: u32 = 0x10;
    const EXECUTE: u32 = 0x20;
    const DELETE_CHILD: u32 = 0x40;
    const READ_ATTRS: u32 = 0x80;
    const WRITE_ATTRS: u32 = 0x100;
    const READ_ACL: u32 = 0x20000;
    const WRITE_ACL: u32 = 0x40000;
    const WRITE_OWNER: u32 = 0x80000;
    const SYNC: u32 = 0x100000;
    const OWNER: u16 = 0x1000;
    const GROUP: u16 = 0x2000 | 0x40;
    const EVERYONE: u16 = 0x4000;
    let r = READ_DATA;
    let w = WRITE_DATA | APPEND_DATA | if isdir { DELETE_CHILD } else { 0 };
    let x = EXECUTE;
    let bit = |b: u64| mode & b != 0;
    let (ur, uw, ux, gr, gw, gx, or, ow, ox) = (
        bit(0o400),
        bit(0o200),
        bit(0o100),
        bit(0o40),
        bit(0o20),
        bit(0o10),
        bit(0o4),
        bit(0o2),
        bit(0o1),
    );
    let pick = |c: bool, m: u32| if c { m } else { 0 };
    let deny1 =
        pick(!ur && (gr || or), r) | pick(!uw && (gw || ow), w) | pick(!ux && (gx || ox), x);
    let deny2 = pick(!gr && or, r) | pick(!gw && ow, w) | pick(!gx && ox, x);
    let allow0 = pick(ur && !gr && or, r) | pick(uw && !gw && ow, w) | pick(ux && !gx && ox, x);
    let owner = (WRITE_ATTRS
        | WRITE_OWNER
        | WRITE_ACL
        | WRITE_NAMED
        | READ_ACL
        | READ_ATTRS
        | READ_NAMED
        | SYNC)
        | pick(ur, r)
        | pick(uw, w)
        | pick(ux, x);
    let base = READ_ACL | READ_ATTRS | READ_NAMED | SYNC;
    let group = base | pick(gr, r) | pick(gw, w) | pick(gx, x);
    let every = base | pick(or, r) | pick(ow, w) | pick(ox, x);
    let mut out = Vec::new();
    let mut ace = |ty: u16, flags: u16, mask: u32| {
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
    };
    if allow0 != 0 {
        ace(0, OWNER, allow0);
    }
    if deny1 != 0 {
        ace(1, OWNER, deny1);
    }
    if deny2 != 0 {
        ace(1, GROUP, deny2);
    }
    ace(0, OWNER, owner);
    ace(0, GROUP, group);
    ace(0, EVERYONE, every);
    out
}

/// The time stamped into what the engine writes: the system clock, or the
/// fixed second in `RAWFS_FIXED_TIME` (tests: same writes, same bytes, so a
/// verdict about an image can be reused).
pub(super) fn clock() -> std::time::Duration {
    if let Some(t) = std::env::var("RAWFS_FIXED_TIME")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return std::time::Duration::from_secs(t);
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

fn now() -> [u64; 2] {
    let d = clock();
    [d.as_secs(), d.subsec_nanos() as u64]
}

fn pair_bytes(t: [u64; 2]) -> Vec<u8> {
    let mut v = t[0].to_le_bytes().to_vec();
    v.extend_from_slice(&t[1].to_le_bytes());
    v
}

/// The attributes of a file being changed, in layout order.
type Attrs = Vec<(String, Vec<u8>)>;

fn get_u64(a: &Attrs, name: &str) -> Option<u64> {
    a.iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| (v.len() >= 8).then(|| r64(v, 0, false)))
}

fn put_attr(a: &mut Attrs, name: &str, v: Vec<u8>) {
    match a.iter_mut().find(|(n, _)| n == name) {
        Some(e) => e.1 = v,
        None => a.push((name.to_string(), v)),
    }
}

fn set_u64(a: &mut Attrs, name: &str, v: u64) {
    put_attr(a, name, v.to_le_bytes().to_vec());
}

/// One ZPL operation in progress.
struct Op<'a> {
    tx: Tx<'a>,
    zpl: Arc<Zpl>,
    sa: SaTable,
    /// Attribute number -> registry value, for attributes registered now.
    new_regs: Vec<(String, u64)>,
    new_layouts: Vec<(u64, Vec<u16>)>,
    nodes: HashMap<u64, Attrs>,
    /// Objects whose attributes changed and are not laid out in their bonus
    /// buffer yet (done once per object at the commit).
    dirty_nodes: BTreeSet<u64>,
    now: [u64; 2],
    /// Directory entries as they are now in this operation.
    dirs: HashMap<u64, Vec<dmu::ZapEntry>>,
    dirty_dirs: Vec<u64>,
    projid: bool,
    objused: bool,
    /// `z_norm`: how directory names are folded and normalized.
    norm: u64,
}

/// Where a path lies: dataset index and object.
struct Loc {
    di: usize,
    obj: u64,
    is_dir: bool,
    is_root: bool,
}

fn locate(fs: &ZfsFs, path: &str) -> Result<Loc> {
    let r = fs.resolve(path)?;
    let View::Head(di) = r.view else {
        return Err(refuse("snapshots are read-only"));
    };
    match r.node {
        Node::Obj(z) => {
            let zp = fs.zpl_of(r.view)?;
            Ok(Loc {
                di,
                obj: z.obj,
                is_dir: z.is_dir(),
                is_root: z.obj == zp.root,
            })
        }
        Node::Synthetic => Err(refuse(format!(
            "'{path}' is only a mount point of a child dataset"
        ))),
        _ => Err(refuse("the .zfs folder is read-only")),
    }
}

/// Splits a path into (parent location, last name).
fn parent_of(fs: &ZfsFs, path: &str) -> Result<(Loc, String)> {
    let comps = split_path(path)?;
    let Some((name, dir)) = comps.split_last() else {
        return Err(refuse("the root cannot be changed this way"));
    };
    check_name(name)?;
    let p = locate(fs, &format!("/{}", dir.join("/")))?;
    if !p.is_dir {
        return Err(FsError::NotADirectory(path.into()));
    }
    // A child dataset mounted at this name hides the directory entry.
    if let Ok(r) = fs.resolve(path) {
        match (r.view, &r.node) {
            (View::Head(ci), Node::Obj(_)) if ci == p.di => {}
            _ => {
                return Err(refuse(format!(
                    "'{path}' is a dataset mount point or a reserved name"
                )));
            }
        }
    }
    Ok((p, name.clone()))
}

fn check_name(n: &str) -> Result<()> {
    if n.is_empty() || n.len() > 255 || n.contains('\0') || n.contains('/') || n == "." || n == ".."
    {
        return Err(refuse(format!("invalid name '{n}'")));
    }
    Ok(())
}

/// Dataset-level conditions for writing.
fn check_dataset(fs: &ZfsFs, di: usize, replaying: bool) -> Result<Arc<Zpl>> {
    let d = &fs.datasets[di];
    let zp = d
        .zpl
        .clone()
        .map_err(|e| refuse(format!("dataset {} cannot be written: {e}", d.name)))?;
    if zp.zil_pending && !replaying {
        return Err(FsError::Dirty(format!(
            "zfs: dataset {} has intent log records not yet replayed; import the pool once with ZFS",
            d.name
        )));
    }
    if zp.version < 5 || zp.sa.is_none() {
        return Err(refuse(format!(
            "dataset {} uses ZPL version {}; only version 5 (system attributes) is written",
            d.name, zp.version
        )));
    }
    if zp.os.be {
        return Err(refuse("big-endian object set"));
    }
    // A clone with a live list logs every block it allocates and every
    // block of its own it frees there (`write_dsl`): the kernel destroys
    // the clone from that list. That is done for a clone that has no
    // snapshot of its own (what it frees was born after the origin and is
    // really freed); with snapshots the split between the live list and the
    // dead lists is not written.
    if d.dir.origin != 0 && d.ds.prev_snap_obj != d.dir.origin {
        let has_livelist = dmu::Zap::open_obj(&fs.pool, &fs.mos, d.dir.obj)
            .and_then(|z| z.lookup_u64("com.delphix:livelist"))
            .map(|v| v.is_some())
            .unwrap_or(false);
        if has_livelist {
            return Err(refuse(format!(
                "dataset {} is a clone with a live list and snapshots of its own",
                d.name
            )));
        }
    }
    // Quotas and reservations only limit what may be written, and the
    // accounting follows every reservation (see Tx::dir_diduse); a quota
    // that the write would exceed is not enforced here.
    if let Some(super::zpl_prop::Prop::Num(c)) = d.props.get("copies") {
        if *c > 1 {
            return Err(refuse(format!(
                "dataset {} keeps {c} copies of data",
                d.name
            )));
        }
    }
    let objused = fs
        .features
        .iter()
        .any(|(n, _, _)| n == "org.zfsonlinux:userobj_accounting");
    if zp.os.userused.is_some() && objused && zp.os.flags & 2 == 0 {
        return Err(refuse(format!(
            "dataset {} has not finished its object accounting upgrade",
            d.name
        )));
    }
    let proj = fs
        .features
        .iter()
        .any(|(n, _, _)| n == "org.zfsonlinux:project_quota");
    if zp.os.projectused.is_some() && proj && zp.os.flags & 4 == 0 {
        return Err(refuse(format!(
            "dataset {} has not finished its project accounting upgrade",
            d.name
        )));
    }
    Ok(zp)
}

impl<'a> Op<'a> {
    /// Takes one name off `obj` (whose attributes are `a`) after its entry was
    /// removed: the object is destroyed when it was a folder or had its last
    /// link, otherwise its link count goes down. True when destroyed.
    fn release(&mut self, obj: u64, a: Attrs, is_dir: bool) -> Result<bool> {
        let links = get_u64(&a, zpl::A_LINKS).unwrap_or(1);
        if is_dir || links <= 1 {
            self.destroy(obj, 0)?;
            return Ok(true);
        }
        let mut a = a;
        set_u64(&mut a, zpl::A_LINKS, links - 1);
        self.put_attrs(obj, a)?;
        self.touch(obj, false)?;
        Ok(false)
    }

    fn new(fs: &'a ZfsFs, di: usize) -> Result<Op<'a>> {
        Self::new_checked(fs, di, false)
    }

    /// For the replay of the intent log: the dataset has a log to replay.
    fn new_replay(fs: &'a ZfsFs, di: usize) -> Result<Op<'a>> {
        Self::new_checked(fs, di, true)
    }

    fn new_checked(fs: &'a ZfsFs, di: usize, replaying: bool) -> Result<Op<'a>> {
        let zpl = check_dataset(fs, di, replaying)?;
        let sa = zpl.sa.clone().unwrap_or_default();
        let tx = Tx::new(fs, Some(di))?;
        let projid = zpl.os.projectused.is_some()
            && fs
                .features
                .iter()
                .any(|(n, _, _)| n == "org.zfsonlinux:project_quota");
        let objused = fs
            .features
            .iter()
            .any(|(n, _, _)| n == "org.zfsonlinux:userobj_accounting");
        let norm = zpl.normalization | if zpl.casesens != 0 { dmu::U8_TOUPPER } else { 0 };
        Ok(Op {
            tx,
            zpl,
            sa,
            new_regs: Vec::new(),
            new_layouts: Vec::new(),
            nodes: HashMap::new(),
            dirty_nodes: BTreeSet::new(),
            now: now(),
            dirs: HashMap::new(),
            dirty_dirs: Vec::new(),
            projid,
            objused,
            norm,
        })
    }

    fn fs(&self) -> &'a ZfsFs {
        self.tx.fs
    }

    // ---- attributes ------------------------------------------------------------

    fn attrs(&mut self, obj: u64) -> Result<Attrs> {
        if let Some(a) = self.nodes.get(&obj) {
            return Ok(a.clone());
        }
        let dn = self.tx.dnode(Os::Ds, obj)?;
        if dn.bonustype != ot::SA {
            return Err(refuse(format!("object {obj} keeps an old-style znode")));
        }
        let z = zpl::znode_from_dnode(self.tx.pool, Some(&self.sa), obj, dn)?;
        self.nodes.insert(obj, z.sa.clone());
        Ok(z.sa)
    }

    fn attr_num(&mut self, name: &str) -> Result<u16> {
        if let Some(n) = self.sa.by_name.get(name) {
            return Ok(*n);
        }
        let i = ZPL_ATTRS
            .iter()
            .position(|(n, _, _)| *n == name)
            .ok_or_else(|| corrupt(format!("unknown attribute {name}")))?;
        let (_, len, bswap) = ZPL_ATTRS[i];
        let mut num = i as u16;
        if self.sa.attrs.contains_key(&num) {
            num = self.sa.attrs.keys().max().copied().unwrap_or(0) + 1;
        }
        self.sa.by_name.insert(name.to_string(), num);
        self.sa.attrs.insert(num, (name.to_string(), len));
        self.new_regs.push((
            name.to_string(),
            num as u64 | (bswap as u64) << 16 | (len as u64) << 24,
        ));
        Ok(num)
    }

    fn layout_for(&mut self, nums: &[u16]) -> Result<u64> {
        if let Some((k, _)) = self
            .sa
            .layouts
            .iter()
            .filter(|(k, v)| **k > 1 && v.as_slice() == nums)
            .min_by_key(|(k, _)| **k)
        {
            return Ok(*k);
        }
        let n = self.sa.layouts.keys().copied().max().unwrap_or(1).max(1) + 1;
        if n > 0x3ff {
            return Err(refuse("too many attribute layouts"));
        }
        self.sa.layouts.insert(n, nums.to_vec());
        self.new_layouts.push((n, nums.to_vec()));
        Ok(n)
    }

    /// Lays out SA attributes: (bonus, spill).
    fn build_sa(&mut self, attrs: &Attrs, dnsize: usize) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut items = Vec::new();
        for (n, v) in attrs {
            let num = self.attr_num(n)?;
            let fixed = self.sa.attrs[&num].1 as usize;
            if fixed != 0 && v.len() != fixed {
                return Err(corrupt(format!(
                    "attribute {n} has {} bytes, not {fixed}",
                    v.len()
                )));
            }
            items.push((num, fixed == 0, v.clone()));
        }
        let full = dnsize - 64 - 128;
        let enc = |op: &mut Op, part: &[(u16, bool, Vec<u8>)]| -> Result<Vec<u8>> {
            let nvar = part.iter().filter(|i| i.1).count();
            let hdr = (8 + 2 * nvar.saturating_sub(1)).div_ceil(8) * 8;
            let nums: Vec<u16> = part.iter().map(|i| i.0).collect();
            let lot = op.layout_for(&nums)?;
            let mut b = vec![0u8; hdr];
            b[..4].copy_from_slice(&zpl::SA_MAGIC.to_le_bytes());
            let info = (lot as u16 & 0x3ff) | (((hdr / 8) as u16) << 10);
            b[4..6].copy_from_slice(&info.to_le_bytes());
            let mut vi = 0;
            for (_, var, v) in part {
                if *var {
                    b[6 + vi * 2..8 + vi * 2].copy_from_slice(&(v.len() as u16).to_le_bytes());
                    vi += 1;
                }
                b.extend_from_slice(v);
                b.resize(b.len().div_ceil(8) * 8, 0);
            }
            Ok(b)
        };
        let size = |part: &[(u16, bool, Vec<u8>)]| -> usize {
            let nvar = part.iter().filter(|i| i.1).count();
            (8 + 2 * nvar.saturating_sub(1)).div_ceil(8) * 8
                + part
                    .iter()
                    .map(|i| i.2.len().div_ceil(8) * 8)
                    .sum::<usize>()
        };
        if size(&items) <= full {
            return Ok((enc(self, &items)?, None));
        }
        // Spill: as many leading attributes as fit before the spill pointer.
        let mut split = items.len();
        for k in 1..=items.len() {
            if size(&items[..k]) > full - 128 {
                split = k - 1;
                break;
            }
        }
        if split == 0 {
            return Err(refuse("attributes too large"));
        }
        let bonus = enc(self, &items[..split])?;
        let mut spill = enc(self, &items[split..])?;
        if spill.len() > 128 << 10 {
            return Err(refuse("attributes too large"));
        }
        spill.resize(spill.len().div_ceil(512) * 512, 0);
        Ok((bonus, Some(spill)))
    }

    /// Keeps the new attributes of `obj`; they reach its bonus buffer (and
    /// spill block) once, when the operation commits.
    fn put_attrs(&mut self, obj: u64, attrs: Attrs) -> Result<()> {
        self.nodes.insert(obj, attrs);
        self.dirty_nodes.insert(obj);
        Ok(())
    }

    /// Lays out the attributes of the objects that changed.
    fn flush_attrs(&mut self) -> Result<()> {
        for obj in std::mem::take(&mut self.dirty_nodes) {
            // An object destroyed meanwhile has nothing left to write.
            if let Some(attrs) = self.nodes.get(&obj).cloned() {
                self.write_attrs(obj, &attrs)?;
            }
        }
        Ok(())
    }

    fn write_attrs(&mut self, obj: u64, attrs: &Attrs) -> Result<()> {
        let dn = self.tx.dnode(Os::Ds, obj)?;
        let dnsize = dmu::DNODE_SIZE * (1 + dn.extra_slots as usize);
        let (bonus, spill) = self.build_sa(attrs, dnsize)?;
        let had_spill = dn.spill.is_some() || dn.flags & dmu::DNODE_FLAG_SPILL_BLKPTR != 0;
        let o = self.tx.obj(Os::Ds, obj)?;
        o.bonus = bonus;
        match spill {
            Some(s) => o.spill = Some(Some(s)),
            None if had_spill || o.spill.is_some() => o.spill = Some(None),
            None => {}
        }
        Ok(())
    }

    /// Stamps the change time (and the modification time) on `a`.
    fn stamp(&self, a: &mut Attrs, mtime: bool) {
        if mtime {
            put_attr(a, zpl::A_MTIME, pair_bytes(self.now));
        }
        put_attr(a, zpl::A_CTIME, pair_bytes(self.now));
    }

    fn touch(&mut self, obj: u64, mtime: bool) -> Result<()> {
        let mut a = self.attrs(obj)?;
        self.stamp(&mut a, mtime);
        self.put_attrs(obj, a)
    }

    // ---- directories -----------------------------------------------------------

    fn dir(&mut self, obj: u64) -> Result<&mut Vec<dmu::ZapEntry>> {
        if !self.dirs.contains_key(&obj) {
            let e = self.tx.zap_entries(Os::Ds, obj)?;
            self.dirs.insert(obj, e);
        }
        Ok(self.dirs.get_mut(&obj).unwrap())
    }

    /// The name as the directory compares it (`zap_normalize`): in a
    /// dataset that folds case or normalizes, only names of plain ASCII
    /// are handled (see `dmu::norm_key`).
    fn nkey(&self, name: &str) -> Result<Vec<u8>> {
        dmu::norm_key(self.norm, name.as_bytes()).ok_or_else(|| {
            refuse(format!(
                "'{name}': names with other than ASCII characters in a dataset that folds case or normalizes names need the Unicode 5.0 tables of ZFS, which are not reproduced"
            ))
        })
    }

    fn same_name(norm: u64, a: &[u8], b: &[u8]) -> bool {
        a == b || (norm != 0 && dmu::norm_key(norm, a).is_some_and(|x| Some(x) == dmu::norm_key(norm, b)))
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<Option<u64>> {
        self.nkey(name)?;
        let norm = self.norm;
        Ok(self
            .dir(dir)?
            .iter()
            .find(|e| Self::same_name(norm, &e.name, name.as_bytes()))
            .map(|e| e.first() & ((1 << 48) - 1)))
    }

    fn add_entry(&mut self, dir: u64, name: &str, obj: u64, mode: u64) -> Result<()> {
        let v = (((mode >> 12) & 0xf) << 60) | obj;
        self.nkey(name)?;
        let norm = self.norm;
        let d = self.dir(dir)?;
        if d.iter().any(|e| Self::same_name(norm, &e.name, name.as_bytes())) {
            return Err(refuse(format!("'{name}' already exists")));
        }
        d.push(super::zapw::entry_u64(name.as_bytes(), v));
        if !self.dirty_dirs.contains(&dir) {
            self.dirty_dirs.push(dir);
        }
        let mut a = self.attrs(dir)?;
        let s = get_u64(&a, zpl::A_SIZE).unwrap_or(2);
        set_u64(&mut a, zpl::A_SIZE, s + 1);
        if mode & zpl::S_IFMT == zpl::S_IFDIR {
            let l = get_u64(&a, zpl::A_LINKS).unwrap_or(2);
            set_u64(&mut a, zpl::A_LINKS, l + 1);
        }
        self.stamp(&mut a, true);
        self.put_attrs(dir, a)
    }

    fn remove_entry(&mut self, dir: u64, name: &str, child_is_dir: bool) -> Result<()> {
        self.nkey(name)?;
        let norm = self.norm;
        let d = self.dir(dir)?;
        let before = d.len();
        d.retain(|e| !Self::same_name(norm, &e.name, name.as_bytes()));
        if d.len() == before {
            return Err(FsError::NotFound(name.into()));
        }
        if !self.dirty_dirs.contains(&dir) {
            self.dirty_dirs.push(dir);
        }
        let mut a = self.attrs(dir)?;
        let s = get_u64(&a, zpl::A_SIZE).unwrap_or(3);
        set_u64(&mut a, zpl::A_SIZE, s.saturating_sub(1).max(2));
        if child_is_dir {
            let l = get_u64(&a, zpl::A_LINKS).unwrap_or(3);
            set_u64(&mut a, zpl::A_LINKS, l.saturating_sub(1).max(2));
        }
        self.stamp(&mut a, true);
        self.put_attrs(dir, a)
    }

    // ---- objects -----------------------------------------------------------------

    fn create(&mut self, parent: u64, mode: u64, uid: u64, gid: u64) -> Result<u64> {
        self.create_at(None, parent, mode, uid, gid, None)
    }

    /// Like `create`; the log replay names the object number and the
    /// generation the kernel gave.
    fn create_at(
        &mut self,
        at: Option<u64>,
        parent: u64,
        mode: u64,
        uid: u64,
        gid: u64,
        born: Option<u64>,
    ) -> Result<u64> {
        let isdir = mode & zpl::S_IFMT == zpl::S_IFDIR;
        let flags_dn = if self.zpl.os.userused.is_some() {
            dmu::DNODE_FLAG_USERUSED_ACCOUNTED
                | if self.objused {
                    dmu::DNODE_FLAG_USEROBJUSED_ACCOUNTED
                } else {
                    0
                }
        } else {
            0
        };
        let obj = if let Some(id) = at {
            if isdir {
                self.tx.new_zap_norm_at(
                    Os::Ds,
                    id,
                    ot::DIRECTORY_CONTENTS,
                    ot::SA,
                    flags_dn,
                    self.norm,
                )?;
            } else {
                self.tx.new_object_at(
                    Os::Ds,
                    id,
                    ot::PLAIN_FILE_CONTENTS,
                    ot::SA,
                    Vec::new(),
                    512,
                    17,
                    flags_dn,
                )?;
            }
            id
        } else if isdir {
            self.tx
                .new_zap_norm(Os::Ds, ot::DIRECTORY_CONTENTS, ot::SA, flags_dn, self.norm)?
        } else {
            self.tx.new_object(
                Os::Ds,
                ot::PLAIN_FILE_CONTENTS,
                ot::SA,
                Vec::new(),
                512,
                17,
                flags_dn,
            )?
        };
        let t = pair_bytes(self.now);
        let mut pflags = ZFS_ARCHIVE | ZFS_AV_MODIFIED | ZFS_ACL_TRIVIAL;
        if self.projid {
            pflags |= zpl::ZFS_PROJID;
        }
        let parent_flags = get_u64(&self.attrs(parent)?, zpl::A_FLAGS).unwrap_or(0);
        if parent_flags & ZFS_XATTR != 0 {
            pflags |= ZFS_XATTR;
        }
        let acl = trivial_acl(mode, isdir);
        let mut a: Attrs = vec![
            (zpl::A_MODE.into(), mode.to_le_bytes().to_vec()),
            (
                zpl::A_SIZE.into(),
                (if isdir { 2u64 } else { 0 }).to_le_bytes().to_vec(),
            ),
            (zpl::A_GEN.into(), born.unwrap_or(self.tx.txg).to_le_bytes().to_vec()),
            (zpl::A_UID.into(), uid.to_le_bytes().to_vec()),
            (zpl::A_GID.into(), gid.to_le_bytes().to_vec()),
            (zpl::A_PARENT.into(), parent.to_le_bytes().to_vec()),
            (zpl::A_FLAGS.into(), pflags.to_le_bytes().to_vec()),
            (zpl::A_ATIME.into(), t.clone()),
            (zpl::A_MTIME.into(), t.clone()),
            (zpl::A_CTIME.into(), t.clone()),
            (zpl::A_CRTIME.into(), t),
            (
                zpl::A_LINKS.into(),
                (if isdir { 2u64 } else { 1 }).to_le_bytes().to_vec(),
            ),
        ];
        if self.projid {
            a.push((zpl::A_PROJID.into(), 0u64.to_le_bytes().to_vec()));
        }
        a.push((
            zpl::A_DACL_COUNT.into(),
            ((acl.len() / 8) as u64).to_le_bytes().to_vec(),
        ));
        a.push((zpl::A_DACL_ACES.into(), acl));
        self.put_attrs(obj, a)?;
        Ok(obj)
    }

    /// Frees a file object and everything hanging from it.
    fn destroy(&mut self, obj: u64, depth: usize) -> Result<()> {
        if depth > 4096 {
            return Err(corrupt("directory tree too deep"));
        }
        let a = self.attrs(obj)?;
        let mode = get_u64(&a, zpl::A_MODE).unwrap_or(0);
        if mode & zpl::S_IFMT == zpl::S_IFDIR {
            let entries = self.dir(obj)?.clone();
            for e in entries {
                let child = e.first() & ((1 << 48) - 1);
                let ca = self.attrs(child)?;
                let links = get_u64(&ca, zpl::A_LINKS).unwrap_or(1);
                let cdir = get_u64(&ca, zpl::A_MODE).unwrap_or(0) & zpl::S_IFMT == zpl::S_IFDIR;
                if cdir || links <= 1 {
                    self.destroy(child, depth + 1)?;
                } else {
                    let mut ca = ca;
                    set_u64(&mut ca, zpl::A_LINKS, links - 1);
                    self.put_attrs(child, ca)?;
                    self.touch(child, false)?;
                }
            }
            self.dirs.remove(&obj);
            self.dirty_dirs.retain(|d| *d != obj);
        }
        if let Some(x) = get_u64(&a, zpl::A_XATTR).filter(|x| *x != 0) {
            self.destroy(x, depth + 1)?;
        }
        self.nodes.remove(&obj);
        self.tx.free_object(Os::Ds, obj)
    }

    /// Writes the whole content of a file from a reader.
    fn fill(&mut self, obj: u64, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        let rs = match self.fs().datasets[self.tx.ds_index.unwrap()]
            .props
            .get("recordsize")
        {
            Some(super::zpl_prop::Prop::Num(v)) => *v,
            _ => self.inherited_num("recordsize").unwrap_or(128 << 10),
        }
        .clamp(512, 128 << 10);
        let bs = if len <= rs {
            len.div_ceil(512).max(1) * 512
        } else {
            rs
        };
        let cksum = self.tx.data_checksum_pub();
        {
            let o = self.tx.obj(Os::Ds, obj)?;
            o.blocks.clear();
            o.truncate = Some(0);
            o.dn.datablksz = bs;
            o.dn.maxblkid = 0;
        }
        let nblocks = if len == 0 { 0 } else { len.div_ceil(bs) };
        let mut buf = vec![0u8; bs as usize];
        for b in 0..nblocks {
            let want = (len - b * bs).min(bs) as usize;
            buf.fill(0);
            let mut got = 0;
            while got < want {
                let n = data.read(&mut buf[got..want]).map_err(FsError::Io)?;
                if n == 0 {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the source ended before the announced length",
                    )));
                }
                got += n;
            }
            let bp = self.tx.write_data_block(obj, b, &buf, cksum)?;
            self.tx.set_block(Os::Ds, obj, b, Blk::Written(bp))?;
        }
        let o = self.tx.obj(Os::Ds, obj)?;
        o.dn.maxblkid = nblocks.saturating_sub(1);
        o.truncate = Some(nblocks);
        let mut a = self.attrs(obj)?;
        set_u64(&mut a, zpl::A_SIZE, len);
        self.put_attrs(obj, a)?;
        self.touch(obj, true)
    }

    fn inherited_num(&self, prop: &str) -> Option<u64> {
        let fs = self.fs();
        let mut x = self.tx.ds_index;
        while let Some(i) = x {
            if let Some(super::zpl_prop::Prop::Num(v)) = fs.datasets[i].props.get(prop) {
                return Some(*v);
            }
            x = fs.datasets[i].parent;
        }
        None
    }

    /// Writes everything back and commits the transaction.
    fn commit(mut self) -> Result<()> {
        self.flush_attrs()?;
        for d in std::mem::take(&mut self.dirty_dirs) {
            let e = self.dirs.get(&d).cloned().unwrap_or_default();
            self.tx.zap_write(Os::Ds, d, e)?;
        }
        if !self.new_regs.is_empty() {
            if self.sa.registry_obj == 0 {
                return Err(refuse("the dataset has no attribute registry"));
            }
            for (n, v) in std::mem::take(&mut self.new_regs) {
                self.tx
                    .zap_set_u64(Os::Ds, self.sa.registry_obj, n.as_bytes(), v)?;
            }
        }
        if !self.new_layouts.is_empty() {
            if self.sa.layouts_obj == 0 {
                return Err(refuse("the dataset has no attribute layout table"));
            }
            let mut entries = self.tx.zap_entries(Os::Ds, self.sa.layouts_obj)?;
            for (n, nums) in std::mem::take(&mut self.new_layouts) {
                let vals: Vec<u64> = nums.iter().map(|&x| x as u64).collect();
                entries.push(super::zapw::entry_ints(n.to_string().as_bytes(), 2, &vals));
            }
            self.tx.zap_write(Os::Ds, self.sa.layouts_obj, entries)?;
        }
        self.tx.commit()
    }
}

fn run<F>(fs: &mut ZfsFs, path: &str, f: F) -> Result<()>
where
    F: FnOnce(&mut Op<'_>, &ZfsFs) -> Result<()>,
{
    let di = match locate(fs, path) {
        Ok(l) => l.di,
        Err(_) => parent_of(fs, path)?.0.di,
    };
    if fs.datasets[di].zpl.as_ref().is_ok_and(|z| z.zil_pending) {
        replay::replay_dataset(fs, di)?;
    }
    let res = {
        let fsr: &ZfsFs = fs;
        let mut op = Op::new(fsr, di)?;
        f(&mut op, fsr)?;
        op.commit()
    };
    fs.pool.clear_cache();
    let reload = fs.reload();
    res.and(reload)
}

// ---- operations ------------------------------------------------------------------

pub fn write_from(
    fs: &mut ZfsFs,
    path: &str,
    len: u64,
    data: &mut dyn std::io::Read,
) -> Result<()> {
    let (p, name) = parent_of(fs, path)?;
    let existing = locate(fs, path).ok();
    if let Some(e) = &existing {
        if e.is_dir {
            return Err(FsError::NotAFile(path.into()));
        }
        if e.di != p.di {
            return Err(refuse(format!("'{path}' is a dataset mount point")));
        }
    }
    run(fs, path, |op, _| {
        let need = len + (len >> 4) + (16 << 20);
        if op.tx.free_bytes() < need {
            return Err(refuse("not enough free space in the pool"));
        }
        let obj = match &existing {
            Some(e) => {
                let a = op.attrs(e.obj)?;
                if get_u64(&a, zpl::A_MODE).unwrap_or(0) & zpl::S_IFMT != zpl::S_IFREG {
                    return Err(FsError::NotAFile(path.into()));
                }
                e.obj
            }
            None => {
                let obj = op.create(p.obj, zpl::S_IFREG | 0o644, 0, 0)?;
                op.add_entry(p.obj, &name, obj, zpl::S_IFREG)?;
                obj
            }
        };
        op.fill(obj, len, data)
    })
}

pub fn make_dir(fs: &mut ZfsFs, path: &str) -> Result<()> {
    let comps = split_path(path)?;
    if comps.is_empty() {
        return Err(refuse("cannot create the root folder"));
    }
    // Create missing parents one at a time (each its own transaction).
    for i in 1..comps.len() {
        let sub = format!("/{}", comps[..i].join("/"));
        match locate(fs, &sub) {
            Ok(l) if l.is_dir => continue,
            Ok(_) => return Err(FsError::NotADirectory(sub)),
            Err(FsError::NotFound(_)) => make_one_dir(fs, &sub)?,
            Err(e) => return Err(e),
        }
    }
    if fs.resolve(path).is_ok() {
        return Err(refuse(format!("'{path}' already exists")));
    }
    make_one_dir(fs, path)
}

fn make_one_dir(fs: &mut ZfsFs, path: &str) -> Result<()> {
    let (p, name) = parent_of(fs, path)?;
    run(fs, path, |op, _| {
        if op.lookup(p.obj, &name)?.is_some() {
            return Err(refuse(format!("'{name}' already exists")));
        }
        let obj = op.create(p.obj, zpl::S_IFDIR | 0o755, 0, 0)?;
        op.add_entry(p.obj, &name, obj, zpl::S_IFDIR)
    })
}

pub fn symlink(fs: &mut ZfsFs, path: &str, to: &str) -> Result<()> {
    if to.is_empty() || to.len() > 1023 {
        return Err(refuse("invalid link target length"));
    }
    let (p, name) = parent_of(fs, path)?;
    run(fs, path, |op, _| {
        if op.lookup(p.obj, &name)?.is_some() {
            return Err(refuse(format!("'{name}' already exists")));
        }
        let obj = op.create(p.obj, zpl::S_IFLNK | 0o777, 0, 0)?;
        let mut a = op.attrs(obj)?;
        set_u64(&mut a, zpl::A_SIZE, to.len() as u64);
        put_attr(&mut a, zpl::A_SYMLINK, to.as_bytes().to_vec());
        op.put_attrs(obj, a)?;
        op.add_entry(p.obj, &name, obj, zpl::S_IFLNK)
    })
}

pub fn delete(fs: &mut ZfsFs, path: &str, recursive: bool) -> Result<()> {
    let l = locate(fs, path)?;
    if l.is_root {
        return Err(refuse("the root of a dataset cannot be deleted here"));
    }
    let (p, name) = parent_of(fs, path)?;
    if p.di != l.di {
        return Err(refuse("the root of a dataset cannot be deleted here"));
    }
    // Child datasets mounted below a folder keep it.
    if l.is_dir {
        let prefix = path.trim_end_matches('/').to_string() + "/";
        for (i, _) in fs.datasets.iter().enumerate().skip(1) {
            if let Some(mp) = dataset_path(fs, i) {
                if mp.starts_with(&prefix) {
                    return Err(refuse(format!(
                        "dataset mounted at {mp} lies below '{path}'"
                    )));
                }
            }
        }
    }
    run(fs, path, |op, _| {
        // A delete frees space: quotas do not stop it.
        op.tx.netfree = true;
        let a = op.attrs(l.obj)?;
        if l.is_dir && !recursive && !op.dir(l.obj)?.is_empty() {
            return Err(refuse(format!("folder '{path}' is not empty")));
        }
        op.remove_entry(p.obj, &name, l.is_dir)?;
        op.release(l.obj, a, l.is_dir).map(|_| ())
    })
}

/// The absolute path a dataset's root appears at (None when not shown).
fn dataset_path(fs: &ZfsFs, i: usize) -> Option<String> {
    let mut parts = Vec::new();
    let mut x = Some(i);
    let mut guard = 0;
    while let Some(k) = x {
        if k == 0 {
            break;
        }
        let d = &fs.datasets[k];
        if d.rel.is_empty() {
            return None;
        }
        parts.insert(0, d.rel.join("/"));
        x = d.parent;
        guard += 1;
        if guard > 1000 {
            return None;
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// Refuses a change of an entry marked immutable or append-only.
fn check_marks(a: &Attrs, what: &str) -> Result<()> {
    let f = get_u64(a, zpl::A_FLAGS).unwrap_or(0);
    if f & zpl::ZFS_IMMUTABLE != 0 {
        return Err(refuse(format!("{what} is marked immutable")));
    }
    if f & zpl::ZFS_APPENDONLY != 0 {
        return Err(refuse(format!("{what} is marked append-only")));
    }
    Ok(())
}

/// Renames or moves; an existing destination is refused.
pub fn rename(fs: &mut ZfsFs, from: &str, to: &str) -> Result<()> {
    rename_mode(fs, from, to, false)
}

/// Renames or moves, replacing a file or link (or an empty folder) at the
/// destination in the same transaction group.
pub fn rename_over(fs: &mut ZfsFs, from: &str, to: &str) -> Result<()> {
    rename_mode(fs, from, to, true)
}

fn rename_mode(fs: &mut ZfsFs, from: &str, to: &str, over: bool) -> Result<()> {
    let src = locate(fs, from)?;
    if src.is_root {
        return Err(refuse("the root of a dataset cannot be renamed here"));
    }
    let (sp, sname) = parent_of(fs, from)?;
    let (dp, dname) = parent_of(fs, to)?;
    if sp.di != src.di || dp.di != src.di {
        return Err(refuse("files cannot be moved between datasets"));
    }
    let fc = split_path(from)?;
    let tc = split_path(to)?;
    if fc == tc {
        return Ok(());
    }
    if src.is_dir && tc.len() > fc.len() && tc[..fc.len()] == fc[..] {
        return Err(refuse("a folder cannot be moved into itself"));
    }
    if src.is_dir {
        let prefix = from.trim_end_matches('/').to_string() + "/";
        for i in 1..fs.datasets.len() {
            if dataset_path(fs, i).is_some_and(|mp| mp.starts_with(&prefix)) {
                return Err(refuse(format!("a dataset is mounted below '{from}'")));
            }
        }
    }
    let target = locate(fs, to).ok();
    if let Some(t) = &target {
        if t.di != src.di || t.is_root {
            return Err(refuse(format!("'{to}' is a dataset mount point")));
        }
        if !over {
            return Err(refuse(format!("'{dname}' already exists")));
        }
        if t.obj == src.obj {
            // Hard links to the same file: POSIX does nothing.
            return Ok(());
        }
        if t.is_dir != src.is_dir {
            return Err(refuse(if t.is_dir {
                "a file cannot replace a folder"
            } else {
                "a folder cannot replace a file"
            }));
        }
    }
    run(fs, from, |op, _| {
        check_marks(&op.attrs(src.obj)?, "the source")?;
        let marks_of_dir = |a: &Attrs| {
            if get_u64(a, zpl::A_FLAGS).unwrap_or(0) & zpl::ZFS_IMMUTABLE != 0 {
                return Err(refuse("the folder is marked immutable"));
            }
            Ok(())
        };
        marks_of_dir(&op.attrs(sp.obj)?)?;
        marks_of_dir(&op.attrs(dp.obj)?)?;
        if let Some(t) = &target {
            if t.is_dir && !op.dir(t.obj)?.is_empty() {
                return Err(refuse("a folder cannot replace a folder that is not empty"));
            }
            let ta = op.attrs(t.obj)?;
            check_marks(&ta, "the destination")?;
            op.remove_entry(dp.obj, &dname, t.is_dir)?;
            op.release(t.obj, ta, t.is_dir)?;
        }
        let a = op.attrs(src.obj)?;
        let mode = get_u64(&a, zpl::A_MODE).unwrap_or(0);
        op.remove_entry(sp.obj, &sname, src.is_dir)?;
        op.add_entry(dp.obj, &dname, src.obj, mode)?;
        let mut a = op.attrs(src.obj)?;
        set_u64(&mut a, zpl::A_PARENT, dp.obj);
        op.put_attrs(src.obj, a)?;
        op.touch(src.obj, false)
    })
}

pub fn hard_link(fs: &mut ZfsFs, existing: &str, new: &str) -> Result<()> {
    let src = locate(fs, existing)?;
    if src.is_dir {
        return Err(FsError::NotAFile(existing.into()));
    }
    let (p, name) = parent_of(fs, new)?;
    if p.di != src.di {
        return Err(refuse("hard links cannot cross datasets"));
    }
    run(fs, new, |op, _| {
        if op.lookup(p.obj, &name)?.is_some() {
            return Err(refuse(format!("'{name}' already exists")));
        }
        let mut a = op.attrs(src.obj)?;
        let links = get_u64(&a, zpl::A_LINKS).unwrap_or(1);
        if links >= u32::MAX as u64 {
            return Err(refuse("too many links"));
        }
        set_u64(&mut a, zpl::A_LINKS, links + 1);
        let mode = get_u64(&a, zpl::A_MODE).unwrap_or(zpl::S_IFREG);
        op.put_attrs(src.obj, a)?;
        op.touch(src.obj, false)?;
        op.add_entry(p.obj, &name, src.obj, mode)
    })
}

/// New permission bits (the type bits stay), with the mode-derived ACL
/// entries of the file following them.
fn set_mode(a: &mut Vec<(String, Vec<u8>)>, m: u64, is_dir: bool) {
    let old = get_u64(a, zpl::A_MODE).unwrap_or(0);
    let mode = (old & zpl::S_IFMT) | (m & 0o7777);
    set_u64(a, zpl::A_MODE, mode);
    if a.iter().any(|(n, _)| n == zpl::A_DACL_ACES) {
        let acl = trivial_acl(mode, is_dir);
        set_u64(a, zpl::A_DACL_COUNT, (acl.len() / 8) as u64);
        put_attr(a, zpl::A_DACL_ACES, acl);
        let f = get_u64(a, zpl::A_FLAGS).unwrap_or(0);
        set_u64(a, zpl::A_FLAGS, f | ZFS_ACL_TRIVIAL);
    }
}

pub fn set_attr(fs: &mut ZfsFs, path: &str, c: AttrChange) -> Result<()> {
    let l = locate(fs, path)?;
    run(fs, path, |op, _| {
        let mut a = op.attrs(l.obj)?;
        match c {
            AttrChange::Mode(m) => set_mode(&mut a, m as u64, l.is_dir),
            AttrChange::Owner(u, g) => {
                set_u64(&mut a, zpl::A_UID, u as u64);
                set_u64(&mut a, zpl::A_GID, g as u64);
            }
            AttrChange::Marks(imm, app) => {
                let mut f = get_u64(&a, zpl::A_FLAGS).unwrap_or(0);
                f &= !(zpl::ZFS_IMMUTABLE | zpl::ZFS_APPENDONLY);
                if imm {
                    f |= zpl::ZFS_IMMUTABLE;
                }
                if app {
                    f |= zpl::ZFS_APPENDONLY;
                }
                set_u64(&mut a, zpl::A_FLAGS, f);
            }
        }
        op.put_attrs(l.obj, a)?;
        op.touch(l.obj, false)
    })
}

/// The name an attribute is stored with on this platform family (Linux
/// keeps the namespace prefix; names shown as "user.x" may be stored "x").
fn stored_names(display: &str) -> Vec<String> {
    let mut v = vec![display.to_string()];
    if let Some(s) = display.strip_prefix("user.") {
        v.push(s.to_string());
    }
    v
}

pub fn set_xattr(fs: &mut ZfsFs, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
    let l = locate(fs, path)?;
    if name.is_empty() || name.len() > 255 || name.contains('\0') {
        return Err(refuse("invalid attribute name"));
    }
    if !name.contains('.') {
        return Err(refuse(
            "attribute names need a namespace (user., trusted., security.)",
        ));
    }
    let r = fs.resolve(path)?;
    let Node::Obj(z) = &r.node else {
        return Err(refuse("not a file"));
    };
    let zp = fs.zpl_of(r.view)?;
    let current = zpl::read_xattrs(&fs.pool, &zp.os, zp.sa.as_ref(), z)?;
    let names = stored_names(name);
    let in_dir = current.iter().any(|(_, _, n, sa)| !sa && names.contains(n));
    if in_dir {
        return Err(refuse(
            "attributes kept in an attribute folder are read-only here",
        ));
    }
    run(fs, path, |op, _| {
        let mut a = op.attrs(l.obj)?;
        let mut list = match a.iter().find(|(n, _)| n == zpl::A_DXATTR) {
            Some((_, v)) => nvlist::decode(v)?,
            None => NvList::default(),
        };
        let mut removed = false;
        for n in &names {
            removed |= list.remove(n);
        }
        // An access ACL moves the permission bits (owner, mask or group,
        // other) and is not kept when it says no more than they do.
        let mut keep = true;
        if name == "system.posix_acl_access" {
            if let Some(v) = value {
                let old = get_u64(&a, zpl::A_MODE).unwrap_or(0);
                let (bits, ext) = crate::fs_acl::equiv_mode(v, (old & 0o777) as u32)?;
                keep = ext;
                set_mode(&mut a, u64::from(bits) | (old & 0o7000), l.is_dir);
            }
        }
        match value {
            Some(_) if !keep => {}
            Some(v) => {
                if v.len() > 32 << 10 {
                    return Err(refuse(
                        "attribute values larger than 32 KiB are not written",
                    ));
                }
                // On xattr=on datasets Linux would use an attribute folder;
                // system attributes are read by every release since 0.6 and
                // are used here.
                list.set(name, NvValue::Bytes(v.to_vec()));
            }
            None if !removed => return Err(FsError::NotFound(format!("{path}: {name}"))),
            None => {}
        }
        if list.pairs.is_empty() {
            a.retain(|(n, _)| n != zpl::A_DXATTR);
        } else {
            put_attr(&mut a, zpl::A_DXATTR, nvlist::encode(&list));
        }
        op.put_attrs(l.obj, a)?;
        op.touch(l.obj, false)
    })
}
