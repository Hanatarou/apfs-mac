//! fs_zfs_write_ds — creating, snapshotting, cloning and destroying
//! datasets: the new ZPL object set of a filesystem (master node, system
//! attribute tables, delete queue, root folder, user accounting) and the
//! engine-level operations that run one transaction group each.

use super::{
    ZFS_ACL_TRIVIAL, ZFS_ARCHIVE, ZFS_AV_MODIFIED, ZPL_ATTRS, now, pair_bytes, trivial_acl,
};
use std::sync::Arc;

use crate::fs_core::{FsError, Result};
use crate::fs_engine::{DatasetInfo, DatasetKind};
use crate::fs_zfs::dmu::{self, DNODE_SIZE, Dnode, Objset, ot};
use crate::fs_zfs::crypt;
use crate::fs_zfs::pool::{corrupt, w16, w64};
use crate::fs_zfs::props::{self, PVal};
use crate::fs_zfs::txg::{NewDs, Os, Tx, USERUSED, GROUPUSED, PROJECTUSED};
use crate::fs_zfs::zapw;
use crate::fs_zfs::zpl;
use crate::fs_zfs::{View, ZfsFs, dsl, quota};

fn refuse(m: impl Into<String>) -> FsError {
    FsError::WriteRefused(m.into())
}

fn has_feature(fs: &ZfsFs, name: &str) -> bool {
    fs.features.iter().any(|(n, _, _)| n == name)
}

/// The kernel's byte-swap codes of the attribute table (`sa.h`): the table
/// of this engine keeps 0 for the ACL attributes, the kernel registers them
/// as a byte array and as an ACL.
fn registry_value(i: usize) -> u64 {
    let (_, len, bswap) = ZPL_ATTRS[i];
    let bswap = match i {
        15 => 3,
        19 => 4,
        _ => bswap,
    };
    i as u64 | (bswap as u64) << 16 | (len as u64) << 24
}

/// An empty ZPL object set, as `dmu_objset_create_impl` makes it.
pub fn fresh_objset(fs: &ZfsFs) -> Result<Objset> {
    let proj = has_feature(fs, "org.zfsonlinux:project_quota");
    let obj = has_feature(fs, "org.zfsonlinux:userobj_accounting");
    let mut meta = vec![0u8; DNODE_SIZE];
    meta[0] = ot::DNODE;
    meta[1] = 17;
    meta[2] = 6;
    meta[3] = 3;
    meta[7] = dmu::DNODE_FLAG_USED_BYTES;
    w16(&mut meta, 8, (16384u32 >> 9) as u16);
    let mut raw = vec![0u8; 4096];
    raw[..DNODE_SIZE].copy_from_slice(&meta);
    let mut flags = 1u64;
    if obj {
        flags |= 2;
    }
    if proj {
        flags |= 4;
    }
    w64(&mut raw, 704, dmu::OS_TYPE_ZFS);
    w64(&mut raw, 712, flags);
    let fake = || -> Result<Dnode> {
        let mut d = vec![0u8; DNODE_SIZE];
        d[0] = ot::USERGROUP_USED;
        d[1] = 17;
        d[2] = 1;
        d[3] = 1;
        d[7] = dmu::DNODE_FLAG_USED_BYTES;
        w16(&mut d, 8, 1);
        Dnode::parse(&d, false)
    };
    Ok(Objset {
        meta: Dnode::parse(&meta, false)?,
        os_type: dmu::OS_TYPE_ZFS,
        flags,
        userused: Some(fake()?),
        groupused: Some(fake()?),
        projectused: if proj { Some(fake()?) } else { None },
        raw,
        be: false,
        zil_header: vec![0u8; 192],
    })
}

/// `zfs_create_fs`: the objects of an empty filesystem, in the new object set.
pub fn populate(tx: &mut Tx, zp: &ZplCreate) -> Result<()> {
    let proj = has_feature(tx.fs, "org.zfsonlinux:project_quota");
    tx.new_zap_at(Os::Ds, 1, ot::MASTER_NODE, 0, Vec::new(), 0)?;
    for id in [USERUSED, GROUPUSED].into_iter().chain(proj.then_some(PROJECTUSED)) {
        tx.new_zap_at(Os::Ds, id, ot::USERGROUP_USED, 0, Vec::new(), 0)?;
    }
    // System attributes: registry of every attribute, layouts.
    let registry = tx.new_zap(Os::Ds, ot::SA_ATTR_REGISTRATION, 0, Vec::new(), 0)?;
    let reg: Vec<_> = ZPL_ATTRS
        .iter()
        .enumerate()
        .map(|(i, (n, _, _))| zapw::entry_u64(n.as_bytes(), registry_value(i)))
        .collect();
    tx.zap_write(Os::Ds, registry, reg)?;
    // The folder's attribute layout (the numbers of ZPL_ATTRS).
    let mut order: Vec<u16> = vec![5, 6, 4, 12, 13, 7, 11, 0, 1, 2, 3, 8];
    if proj {
        order.push(21);
    }
    order.extend([16, 19]);
    let layouts = tx.new_zap(Os::Ds, ot::SA_ATTR_LAYOUTS, 0, Vec::new(), 0)?;
    let vals: Vec<u64> = order.iter().map(|&x| u64::from(x)).collect();
    tx.zap_write(Os::Ds, layouts, vec![zapw::entry_ints(b"2", 2, &vals)])?;
    let sa_master = tx.new_zap(Os::Ds, ot::SA_MASTER_NODE, 0, Vec::new(), 0)?;
    tx.zap_write(
        Os::Ds,
        sa_master,
        vec![
            zapw::entry_u64(b"REGISTRY", registry),
            zapw::entry_u64(b"LAYOUTS", layouts),
        ],
    )?;
    let queue = tx.new_zap(Os::Ds, ot::UNLINKED_SET, 0, Vec::new(), 0)?;
    // The root folder.
    let root = tx.new_zap_norm(Os::Ds, ot::DIRECTORY_CONTENTS, ot::SA, 0, zp.normflags())?;
    let t = pair_bytes(now());
    let mode = zpl::S_IFDIR | 0o755;
    let mut pflags = ZFS_ARCHIVE | ZFS_AV_MODIFIED | ZFS_ACL_TRIVIAL;
    if proj {
        pflags |= zpl::ZFS_PROJID;
    }
    let acl = trivial_acl(mode, true);
    let mut attrs: Vec<Vec<u8>> = vec![
        mode.to_le_bytes().to_vec(),
        2u64.to_le_bytes().to_vec(),
        tx.txg.to_le_bytes().to_vec(),
        0u64.to_le_bytes().to_vec(),
        0u64.to_le_bytes().to_vec(),
        root.to_le_bytes().to_vec(),
        pflags.to_le_bytes().to_vec(),
        t.clone(),
        t.clone(),
        t.clone(),
        t,
        2u64.to_le_bytes().to_vec(),
    ];
    if proj {
        attrs.push(0u64.to_le_bytes().to_vec());
    }
    attrs.push(((acl.len() / 8) as u64).to_le_bytes().to_vec());
    let acl_len = acl.len();
    attrs.push(acl);
    let mut b = vec![0u8; 8];
    b[..4].copy_from_slice(&zpl::SA_MAGIC.to_le_bytes());
    let info = 2u16 | (1u16 << 10);
    b[4..6].copy_from_slice(&info.to_le_bytes());
    b[6..8].copy_from_slice(&(acl_len as u16).to_le_bytes());
    for a in &attrs {
        b.extend_from_slice(a);
        b.resize(b.len().div_ceil(8) * 8, 0);
    }
    tx.set_bonus(Os::Ds, root, b)?;
    let mut master = vec![
        zapw::entry_u64(b"VERSION", 5),
        zapw::entry_u64(b"normalization", zp.norm),
        zapw::entry_u64(b"utf8only", zp.utf8only),
        zapw::entry_u64(b"casesensitivity", zp.case),
    ];
    for (n, v) in &zp.quotas {
        master.push(zapw::entry_u64(n.as_bytes(), *v));
    }
    master.extend([
        zapw::entry_u64(b"SA_ATTRS", sa_master),
        zapw::entry_u64(b"DELETE_QUEUE", queue),
        zapw::entry_u64(b"ROOT", root),
    ]);
    tx.zap_write(Os::Ds, 1, master)
}

/// The create-time (ZPL) properties of a new filesystem, as
/// `zfs_fill_zplprops_impl` settles them: what the creator gave, else what
/// the parent has.
#[derive(Clone, Debug, Default)]
pub struct ZplCreate {
    /// `normalization`: the `u8_textprep.h` flags of the form (0 = none).
    pub norm: u64,
    pub utf8only: u64,
    /// `casesensitivity`: 0 sensitive, 1 insensitive, 2 mixed.
    pub case: u64,
    /// The `default*quota` entries of the master node.
    pub quotas: Vec<(String, u64)>,
}

impl ZplCreate {
    /// The flags of the ZAPs that hold names (`z_norm`).
    pub fn normflags(&self) -> u64 {
        self.norm | if self.case != 0 { dmu::U8_TOUPPER } else { 0 }
    }
}

const DEFAULT_QUOTAS: [&str; 6] = [
    "defaultuserquota",
    "defaultgroupquota",
    "defaultprojectquota",
    "defaultuserobjquota",
    "defaultgroupobjquota",
    "defaultprojectobjquota",
];

/// What the master node of the parent filesystem holds of the create-time
/// properties.
fn parent_zplprops(fs: &ZfsFs, pi: usize) -> Result<ZplCreate> {
    let z = fs.datasets[pi]
        .zpl
        .as_ref()
        .map_err(|e| refuse(format!("zfs: the parent cannot be used: {e}")))?;
    let mz = dmu::Zap::open_obj(&fs.pool, &z.os, 1)?;
    let get = |k: &str| mz.lookup_u64(k).map(|v| v.unwrap_or(0));
    let mut out = ZplCreate {
        norm: get("normalization")?,
        utf8only: get("utf8only")?,
        case: get("casesensitivity")?,
        quotas: Vec::new(),
    };
    for n in DEFAULT_QUOTAS {
        if let Some(v) = mz.lookup_u64(n)? {
            out.quotas.push((n.to_string(), v));
        }
    }
    Ok(out)
}

// ---- names and paths -------------------------------------------------------------

/// `zfs_component_namecheck` for a dataset name part.
fn check_component(n: &str, what: &str) -> Result<()> {
    if n.is_empty() || n.len() > 200 {
        return Err(refuse(format!("zfs: the {what} name must have 1 to 200 characters")));
    }
    if !n
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(refuse(format!(
            "zfs: the {what} name may only have letters, digits and - _ . :"
        )));
    }
    Ok(())
}

enum Target {
    Head(usize),
    Snap(usize, usize),
}

/// A dataset root folder or a snapshot folder.
fn target(fs: &ZfsFs, path: &str) -> Result<Target> {
    let r = fs.resolve(path)?;
    if !r.rel.is_empty() {
        return Err(refuse(format!("'{path}' is not the root folder of a dataset")));
    }
    // A locked encrypted dataset has no readable root folder: it stands in
    // as a synthetic node (a path that leads below a folder has `rel` set).
    if !matches!(r.node, super::Node::Obj(_) | super::Node::Synthetic) {
        return Err(refuse(format!("'{path}' is not the root folder of a dataset")));
    }
    Ok(match r.view {
        View::Head(i) => Target::Head(i),
        View::Snap(h, s) => Target::Snap(h, s),
    })
}

pub fn info(fs: &ZfsFs, path: &str) -> Option<DatasetInfo> {
    match target(fs, path).ok()? {
        Target::Head(i) => Some(DatasetInfo {
            name: fs.datasets[i].name.clone(),
            kind: DatasetKind::Filesystem,
            encrypted: fs.datasets[i].keyobj.is_some(),
            is_pool_root: i == 0,
        }),
        Target::Snap(h, s) => Some(DatasetInfo {
            name: format!("{}@{}", fs.datasets[h].name, fs.datasets[h].snapshots[s].name),
            kind: DatasetKind::Snapshot,
            encrypted: fs.datasets[h].keyobj.is_some(),
            is_pool_root: false,
        }),
    }
}

/// Whether the object set block at `bp` has no intent log (its header is
/// in the clear even for an encrypted dataset).
fn root_log_clear(fs: &ZfsFs, bp: &crate::fs_zfs::pool::Bp) -> Result<bool> {
    let b = fs.pool.read_block(bp)?;
    if b.len() < 704 {
        return Err(corrupt("object set block too small"));
    }
    Ok(b[512..704].iter().all(|&x| x == 0))
}

fn replay_pending(fs: &mut ZfsFs, name: &str) -> Result<()> {
    let Some(i) = fs.datasets.iter().position(|d| d.name == name) else {
        return Err(corrupt("dataset vanished"));
    };
    // A log still on the dataset (records to replay, or only a chain that
    // the kernel would free) is replayed and cleared first: its blocks are
    // not part of the space accounting, and a snapshot or a destroy must
    // not see them.
    let has_log = fs.datasets[i]
        .zpl
        .as_ref()
        .is_ok_and(|z| z.zil_pending || z.os.zil_header.iter().any(|&b| b != 0));
    if has_log {
        super::replay::replay_dataset(fs, i)?;
        fs.pool.clear_cache();
        fs.reload()?;
    }
    Ok(())
}

/// A pool of before the `$ORIGIN` snapshot: it is made in a group of its
/// own (what a dataset starts from must be older than the dataset).
fn ensure_origin(fs: &mut ZfsFs) -> Result<()> {
    let missing = {
        let tx = Tx::new(fs, None)?;
        dsl::origin_snapshot(&tx)?.is_none()
    };
    if !missing {
        return Ok(());
    }
    let res = {
        let fsr: &ZfsFs = fs;
        let mut tx = Tx::new(fsr, None)?;
        dsl::create_origin(&mut tx)?;
        tx.commit()
    };
    finish(fs, res)
}

fn finish(fs: &mut ZfsFs, res: Result<()>) -> Result<()> {
    fs.pool.clear_cache();
    let reload = fs.reload();
    res.and(reload)
}

/// The names of dataset `i` and (with `recursive`) of everything below it.
fn family(fs: &ZfsFs, i: usize, recursive: bool) -> Vec<String> {
    let mut out = vec![fs.datasets[i].name.clone()];
    if recursive {
        for (j, d) in fs.datasets.iter().enumerate() {
            let mut x = d.parent;
            let mut guard = 0;
            while let Some(k) = x {
                if k == i {
                    out.push(fs.datasets[j].name.clone());
                    break;
                }
                x = fs.datasets[k].parent;
                guard += 1;
                if guard > 1000 {
                    break;
                }
            }
        }
    }
    out
}

/// Splits the properties given at creation: those of the object set
/// (create-only, settled with the parent's values) and those of the DSL.
fn split_props(
    fs: &ZfsFs,
    parent: Option<&ZplCreate>,
    list: &[(String, String)],
) -> Result<(ZplCreate, bool, Vec<(String, PVal)>)> {
    let mut zp = parent.cloned().unwrap_or_default();
    let mut rest = Vec::new();
    for (n, v) in list {
        match n.as_str() {
            "utf8only" => {
                zp.utf8only = match v.as_str() {
                    "on" => 1,
                    "off" => 0,
                    _ => return Err(refuse("zfs: utf8only is on or off")),
                }
            }
            "casesensitivity" => {
                zp.case = match v.as_str() {
                    "sensitive" => 0,
                    "insensitive" => 1,
                    "mixed" => 2,
                    _ => return Err(refuse("zfs: casesensitivity is sensitive, insensitive or mixed")),
                }
            }
            "normalization" => {
                zp.norm = match v.as_str() {
                    "none" => 0,
                    "formD" => 0x10,
                    "formKD" => 0x20,
                    "formC" => 0x50,
                    "formKC" => 0x60,
                    _ => {
                        return Err(refuse(
                            "zfs: normalization is none, formC, formD, formKC or formKD",
                        ));
                    }
                }
            }
            q if DEFAULT_QUOTAS.contains(&q) => {
                let x = if v == "none" {
                    0
                } else {
                    props::parse_size(v)
                        .ok_or_else(|| refuse(format!("zfs: '{v}' is not a size for {q}")))?
                };
                zp.quotas.retain(|(m, _)| m != q);
                zp.quotas.push((q.to_string(), x));
            }
            _ => rest.push((n.clone(), v.clone())),
        }
    }
    // `zfs_fill_zplprops_impl`: normalizing names are valid UTF-8.
    if zp.norm != 0 {
        zp.utf8only = 1;
    }
    Ok((zp.clone(), zp.case == 1, props::parse_all(fs, &rest)?))
}

/// Stores the properties of a new directory and sets its quota and
/// reservations (as `dsl_dir_set_quota/reservation_sync_impl` do). Returns
/// the refreservation.
fn apply_props(tx: &mut Tx, dd: u64, parent: u64, list: &[(String, PVal)]) -> Result<u64> {
    let dir = dsl::dir_get(tx, dd)?;
    let num = |n: &str| {
        list.iter().find_map(|(m, v)| match v {
            PVal::Num(x) if m == n => Some(*x),
            _ => None,
        })
    };
    let (quota_v, resv, refres) = (
        num("quota").unwrap_or(0),
        num("reservation").unwrap_or(0),
        num("refreservation").unwrap_or(0),
    );
    // Only what is not zero is stored: none is what a new dataset has.
    let stored: Vec<(String, PVal)> = list
        .iter()
        .filter(|(n, v)| {
            !(matches!(n.as_str(), "quota" | "refquota" | "reservation" | "refreservation")
                && *v == PVal::Num(0))
        })
        .cloned()
        .collect();
    dsl::put_props(tx, dir.props_zap, &stored)?;
    quota::check_reservations(tx, parent, resv, refres)?;
    dsl::put_fields(tx, dd, &[(64, quota_v), (72, resv)])?;
    if resv != 0 {
        tx.dir_diduse(parent, dsl::USED_CHILD_RSRV, resv as i64, 0, 0)?;
    }
    if refres != 0 {
        tx.dir_diduse(dd, dsl::USED_REFRSRV, refres as i64, 0, 0)?;
    }
    Ok(refres)
}

fn parent_of(fs: &ZfsFs, parent_path: &str, name: &str, creating: bool) -> Result<usize> {
    let Target::Head(pi) = target(fs, parent_path)? else {
        return Err(refuse("zfs: a dataset is created below a filesystem, not a snapshot"));
    };
    check_component(name, "dataset")?;
    let pd = &fs.datasets[pi];
    // A dataset made below an encrypted one gets keys of its own, wrapped
    // with the wrapping key of the encryption root: that key is loaded.
    if creating && let Some(ko) = &pd.keyobj {
        if pd.key.is_none() || !fs.wkeys.contains_key(&ko.root_ddobj) {
            return Err(refuse(format!(
                "zfs: {} is encrypted and locked; unlock it with its key before a dataset is made below it",
                pd.name
            )));
        }
        if ko.version != 1 {
            return Err(refuse("zfs: the key of the parent is of an old format (version 0)"));
        }
    }
    if pd.zpl.is_err() {
        return Err(refuse(format!("zfs: the dataset {} cannot be used as a parent", pd.name)));
    }
    let child = format!("{}/{}", parent_path.trim_end_matches('/'), name);
    if fs.resolve(&child).is_ok() {
        return Err(refuse(format!("zfs: '{name}' exists already in that folder")));
    }
    Ok(pi)
}

// ---- operations ---------------------------------------------------------------------

/// What `encryption=`, `keyformat=`, `keylocation=` and `pbkdf2iters=` ask
/// for at creation: a new encryption root.
struct NewRoot {
    crypt: u64,
    keyformat: u64,
    keylocation: String,
    iters: u64,
}

/// `MIN_PBKDF2_ITERATIONS` and the default of `zfs create`.
const MIN_PBKDF2_ITERS: u64 = 100_000;
const DEFAULT_PBKDF2_ITERS: u64 = 350_000;

/// Takes the encryption properties out of the list. `None`: the dataset is
/// not made an encryption root (it inherits the parent's keys or has none).
fn split_encryption(
    fs: &ZfsFs,
    parent_encrypted: bool,
    list: &[(String, String)],
) -> Result<(Option<NewRoot>, Vec<(String, String)>)> {
    let mut crypt: Option<u64> = None;
    let (mut keyformat, mut keylocation, mut iters) = (None, None, None);
    let mut rest = Vec::new();
    for (n, v) in list {
        match n.as_str() {
            "encryption" => {
                crypt = Some(match v.as_str() {
                    "off" => 2,
                    "on" => 8,
                    "aes-128-ccm" => 3,
                    "aes-192-ccm" => 4,
                    "aes-256-ccm" => 5,
                    "aes-128-gcm" => 6,
                    "aes-192-gcm" => 7,
                    "aes-256-gcm" => 8,
                    _ => {
                        return Err(refuse(
                            "zfs: encryption is off, on, aes-128-ccm, aes-192-ccm, aes-256-ccm, aes-128-gcm, aes-192-gcm or aes-256-gcm",
                        ));
                    }
                })
            }
            "keyformat" => {
                keyformat = Some(match v.as_str() {
                    "raw" => 1,
                    "hex" => 2,
                    "passphrase" => 3,
                    _ => return Err(refuse("zfs: keyformat is raw, hex or passphrase")),
                })
            }
            "keylocation" => {
                // `zfs_prop_valid_keylocation` for a new key.
                let ok = v == "prompt"
                    || (v.len() > 8 && v.starts_with("file:///"))
                    || (v.len() > 8 && v.starts_with("https://"))
                    || (v.len() > 7 && v.starts_with("http://"));
                if !ok || v.len() > 8191 || v.contains('\0') {
                    return Err(refuse("zfs: keylocation is prompt, file:///..., https://... or http://..."));
                }
                keylocation = Some(v.clone());
            }
            "pbkdf2iters" => {
                iters = Some(
                    v.parse::<u64>()
                        .map_err(|_| refuse("zfs: pbkdf2iters is a number"))?,
                );
            }
            _ => rest.push((n.clone(), v.clone())),
        }
    }
    let has_key_props = keyformat.is_some() || keylocation.is_some() || iters.is_some();
    match crypt {
        None => {
            if has_key_props {
                return Err(refuse(
                    "zfs: keyformat, keylocation and pbkdf2iters go with encryption= (a dataset below an encrypted one inherits the keys)",
                ));
            }
            Ok((None, rest))
        }
        Some(2) => {
            if parent_encrypted {
                return Err(refuse("zfs: encryption cannot be off below an encrypted dataset"));
            }
            if has_key_props {
                return Err(refuse("zfs: an unencrypted dataset has no key properties"));
            }
            Ok((None, rest))
        }
        Some(c) => {
            if !has_feature(fs, "com.datto:encryption") {
                return Err(refuse("zfs: the pool does not have the feature com.datto:encryption enabled"));
            }
            if !has_feature(fs, "com.datto:bookmark_v2") {
                return Err(refuse(
                    "zfs: encryption needs the pool feature com.datto:bookmark_v2 (errata 4), which is not enabled",
                ));
            }
            let kf = keyformat.ok_or_else(|| refuse("zfs: encryption needs keyformat=raw, hex or passphrase"))?;
            let iters = match (kf, iters) {
                (3, None) => DEFAULT_PBKDF2_ITERS,
                (3, Some(i)) if i >= MIN_PBKDF2_ITERS => i,
                (3, Some(_)) => {
                    return Err(refuse(format!("zfs: pbkdf2iters is at least {MIN_PBKDF2_ITERS}")));
                }
                (_, None) => 0,
                (_, Some(_)) => return Err(refuse("zfs: pbkdf2iters is for a passphrase only")),
            };
            Ok((
                Some(NewRoot {
                    crypt: c,
                    keyformat: kf,
                    keylocation: keylocation.unwrap_or_else(|| "prompt".to_string()),
                    iters,
                }),
                rest,
            ))
        }
    }
}

pub fn create_dataset(
    fs: &mut ZfsFs,
    parent_path: &str,
    name: &str,
    list: &[(String, String)],
    secret: Option<&str>,
) -> Result<()> {
    let parent_encrypted = match target(fs, parent_path)? {
        Target::Head(i) => fs.datasets[i].keyobj.is_some(),
        Target::Snap(..) => false,
    };
    let (root, list) = split_encryption(fs, parent_encrypted, list)?;
    let list = &list[..];
    let secret = match (&root, secret) {
        (Some(_), None) => {
            return Err(refuse(
                "zfs: an encrypted dataset needs its passphrase or key (the key window asks for it)",
            ));
        }
        (None, Some(_)) => {
            return Err(refuse("zfs: a key was given for a dataset that is not an encryption root"));
        }
        (_, s) => s,
    };
    let pi = parent_of(fs, parent_path, name, root.is_none())?;
    let pname = fs.datasets[pi].name.clone();
    ensure_origin(fs)?;
    let pi = fs
        .datasets
        .iter()
        .position(|d| d.name == pname)
        .ok_or_else(|| corrupt("dataset vanished"))?;
    let inherited = parent_zplprops(fs, pi)?;
    let (zp, ci, mut pv) = split_props(fs, Some(&inherited), list)?;
    if let Some(r) = &root {
        pv.push(("keylocation".to_string(), PVal::Str(r.keylocation.clone())));
    }
    // The keys of a new encryption root are made first (a passphrase takes
    // a while to stretch).
    let fresh = match (&root, secret) {
        (Some(r), Some(sec)) => Some(crypt::ZioKey::new_root(r.crypt, r.keyformat, sec, r.iters)?),
        _ => None,
    };
    let mut made: Option<(u64, crate::crypto::Secret)> = None;
    let res = {
        let fsr: &ZfsFs = fs;
        let os = fresh_objset(fsr)?;
        let mut tx = Tx::new_for_new_ds(fsr, os)?;
        let pdir = fsr.datasets[pi].dir.obj;
        quota::check_limit(&tx, pdir, 1, "filesystem_limit", dsl::FS_COUNT)?;
        let dd = dsl::dir_create(&mut tx, pdir, name)?;
        let ds = dsl::ds_create(&mut tx, dd, None, if ci { dsl::DS_FLAG_CI_DATASET } else { 0 })?;
        // Below an encrypted dataset: keys of its own, wrapped with the
        // wrapping key of the encryption root (`dsl_dataset_create_crypt_sync`).
        let parent = &fsr.datasets[pi];
        if let Some((nk, wk)) = fresh {
            // A new encryption root: its own key object, which names it as
            // the root (`dsl_dataset_create_crypt_sync`).
            let mut wrapped = nk.wrapped;
            wrapped.root_ddobj = dd;
            let dck = dsl::crypto_key_create(&mut tx, &wrapped)?;
            dsl::crypto_attach(&mut tx, dd, ds, dck)?;
            tx.set_key(Arc::new(nk.key));
            made = Some((dd, wk));
        } else if let (Some(ko), Some(pk)) = (&parent.keyobj, &parent.key) {
            let wk = fsr
                .wkeys
                .get(&ko.root_ddobj)
                .ok_or_else(|| refuse("zfs: the wrapping key of the encryption root is not loaded"))?;
            let mut ctx = name.as_bytes().to_vec();
            ctx.extend_from_slice(&dd.to_le_bytes());
            ctx.extend_from_slice(&tx.txg.to_le_bytes());
            let nk = pk.new_child(ko, wk, &ctx)?;
            let dck = dsl::crypto_key_create(&mut tx, &nk.wrapped)?;
            dsl::crypto_attach(&mut tx, dd, ds, dck)?;
            tx.set_key(Arc::new(nk.key));
        }
        populate(&mut tx, &zp)?;
        let refres = apply_props(&mut tx, dd, pdir, &pv)?;
        dsl::init_limits(&mut tx, dd)?;
        tx.new_ds = Some(NewDs { ds_obj: ds, dir_obj: dd, refres, clone_of: None, live_dl: 0 });
        tx.commit()
    };
    // The wrapping key of the new root stays loaded, as after an unlock.
    if let (Ok(()), Some((dd, wk))) = (&res, made) {
        fs.wkeys.insert(dd, Arc::new(wk));
    }
    finish(fs, res)
}

pub fn snapshot_dataset(fs: &mut ZfsFs, path: &str, name: &str, recursive: bool) -> Result<()> {
    let Target::Head(i) = target(fs, path)? else {
        return Err(refuse("zfs: a snapshot is taken of a filesystem, not of a snapshot"));
    };
    check_component(name, "snapshot")?;
    let names = family(fs, i, recursive);
    for n in &names {
        let d = fs.datasets.iter().find(|d| d.name == *n).ok_or_else(|| corrupt("dataset vanished"))?;
        // EBUSY in the kernel: an inconsistent dataset (an interrupted
        // receive) is not snapshotted; its resume state says what it is
        if d.ds.flags & dsl::DS_FLAG_INCONSISTENT != 0 {
            let what = match crate::fs_zfs::resume::read_state(&fs.pool, &fs.mos, d.ds.obj)? {
                Some(r) => format!("an interrupted receive of {}", r.to_name),
                None => "an unfinished operation".to_string(),
            };
            return Err(refuse(format!(
                "zfs: {n} is inconsistent ({what}); the kernel does not snapshot such a dataset"
            )));
        }
        // A locked encrypted dataset is snapshotted too (nothing of the
        // snapshot is read through the key), as long as it has no log.
        let locked = d.keyobj.is_some() && d.key.is_none();
        if let Err(e) = &d.zpl {
            if !locked {
                return Err(refuse(format!("zfs: {n} cannot be snapshotted: {e}")));
            }
        }
    }
    for n in &names {
        replay_pending(fs, n)?;
    }
    let res = {
        let fsr: &ZfsFs = fs;
        let mut tx = Tx::new(fsr, None)?;
        for n in &names {
            let d = fsr.datasets.iter().find(|d| d.name == *n).ok_or_else(|| corrupt("dataset vanished"))?;
            if !root_log_clear(fsr, &d.ds.bp)? {
                return Err(refuse(format!("zfs: {n} still has an intent log; it is not snapshotted")));
            }
            quota::check_limit(&tx, d.dir.obj, 1, "snapshot_limit", dsl::SS_COUNT)?;
            dsl::snapshot_one(&mut tx, d.ds.obj, name)?;
        }
        tx.commit()
    };
    finish(fs, res)
}

pub fn clone_snapshot(
    fs: &mut ZfsFs,
    snap_path: &str,
    parent_path: &str,
    name: &str,
    list: &[(String, String)],
) -> Result<()> {
    let Target::Snap(h, s) = target(fs, snap_path)? else {
        return Err(refuse("zfs: only a snapshot is cloned"));
    };
    let pi = parent_of(fs, parent_path, name, false)?;
    let (_, _, pv) = split_props(fs, None, list)?;
    if list.iter().any(|(n, _)| {
        matches!(n.as_str(), "utf8only" | "casesensitivity" | "normalization")
            || n.starts_with("default")
    }) {
        return Err(refuse(
            "zfs: utf8only, casesensitivity and normalization are fixed when the filesystem is created, not for a clone",
        ));
    }
    let snap = fs.datasets[h].snapshots[s].ds.clone();
    let os = Objset::read(&fs.pool, &snap.bp)?;
    // The snapshot may carry the header of a log of its dataset: the clone
    // starts without it (`dsl_dataset_zero_zil`), which takes a root block
    // of its own.
    let stale = os.zil_header.iter().any(|&b| b != 0);
    let res = {
        let fsr: &ZfsFs = fs;
        let mut tx = if stale { Tx::new_for_new_ds(fsr, os)? } else { Tx::new(fsr, None)? };
        if stale && fsr.datasets[h].keyobj.is_some() {
            // The object set is written anew: with the key it shares.
            let k = fsr.datasets[h].key.clone().ok_or_else(|| {
                refuse("zfs: the snapshot is encrypted and locked and carries an intent log header; unlock it before it is cloned")
            })?;
            tx.set_key(k);
        }
        let pdir = fsr.datasets[pi].dir.obj;
        quota::check_limit(&tx, pdir, 1, "filesystem_limit", dsl::FS_COUNT)?;
        let (dd, ds) = dsl::clone_one(&mut tx, snap.obj, pdir, name)?;
        let refres = apply_props(&mut tx, dd, pdir, &pv)?;
        if stale {
            tx.clear_zil = true;
            let live_dl = dsl::zfield(&tx, dd, "com.delphix:livelist")?;
            tx.new_ds = Some(NewDs {
                ds_obj: ds,
                dir_obj: dd,
                refres,
                clone_of: Some(snap.bp.clone()),
                live_dl,
            });
        }
        tx.commit()
    };
    finish(fs, res)
}

pub fn destroy_dataset(fs: &mut ZfsFs, path: &str, recursive: bool) -> Result<()> {
    match target(fs, path)? {
        Target::Head(i) => {
            if i == 0 {
                return Err(refuse("zfs: the root dataset of the pool is not destroyed"));
            }
            let names = family(fs, i, recursive);
            for n in &names {
                replay_pending(fs, n)?;
            }
            let dir = fs
                .datasets
                .iter()
                .find(|d| d.name == names[0])
                .ok_or_else(|| corrupt("dataset vanished"))?
                .dir
                .obj;
            let res = {
                let fsr: &ZfsFs = fs;
                let mut tx = Tx::new(fsr, None)?;
                dsl::destroy_tree(&mut tx, dir, recursive)?;
                tx.commit()
            };
            finish(fs, res)
        }
        Target::Snap(h, s) => {
            let sname = fs.datasets[h].snapshots[s].name.clone();
            let names = family(fs, h, recursive);
            let mut objs = Vec::new();
            for n in &names {
                let d = fs.datasets.iter().find(|d| d.name == *n).ok_or_else(|| corrupt("dataset vanished"))?;
                if let Some(sn) = d.snapshots.iter().find(|x| x.name == sname) {
                    objs.push(sn.ds.obj);
                } else if *n == names[0] {
                    return Err(corrupt("snapshot vanished"));
                }
            }
            let res = {
                let fsr: &ZfsFs = fs;
                let mut tx = Tx::new(fsr, None)?;
                for o in objs {
                    dsl::destroy_snapshot(&mut tx, o, false)?;
                }
                tx.commit()
            };
            finish(fs, res)
        }
    }
}

/// The snapshot at `path` as (head index, snapshot object).
fn snapshot_target(fs: &ZfsFs, path: &str) -> Result<u64> {
    match target(fs, path)? {
        Target::Snap(h, s) => Ok(fs.datasets[h].snapshots[s].ds.obj),
        Target::Head(_) => Err(refuse("zfs: that is a filesystem, not a snapshot")),
    }
}

/// `zfs destroy -d` of one snapshot. True when it is gone.
pub fn destroy_snapshot_deferred(fs: &mut ZfsFs, path: &str) -> Result<bool> {
    let obj = snapshot_target(fs, path)?;
    let (res, gone) = {
        let fsr: &ZfsFs = fs;
        let mut tx = Tx::new(fsr, None)?;
        let gone = dsl::destroy_snapshot(&mut tx, obj, true)?;
        (tx.commit(), gone)
    };
    finish(fs, res)?;
    Ok(gone)
}

/// `zfs hold`.
pub fn hold_snapshot(fs: &mut ZfsFs, path: &str, tag: &str) -> Result<()> {
    let obj = snapshot_target(fs, path)?;
    let res = {
        let fsr: &ZfsFs = fs;
        let mut tx = Tx::new(fsr, None)?;
        dsl::hold_snapshot(&mut tx, obj, tag)?;
        tx.commit()
    };
    finish(fs, res)
}

/// `zfs release`. True when the snapshot was destroyed with its last hold.
pub fn release_snapshot(fs: &mut ZfsFs, path: &str, tag: &str) -> Result<bool> {
    let obj = snapshot_target(fs, path)?;
    let (res, gone) = {
        let fsr: &ZfsFs = fs;
        let mut tx = Tx::new(fsr, None)?;
        let gone = dsl::release_snapshot(&mut tx, obj, tag)?;
        (tx.commit(), gone)
    };
    finish(fs, res)?;
    Ok(gone)
}
