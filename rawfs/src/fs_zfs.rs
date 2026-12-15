//! fs_zfs — ZFS engine (reader and writer).
//!
//! Layers, bottom up:
//! - [`pool`]: vdev labels, the uberblock ring, mirror/raidz layouts, block
//!   pointers and verified, decompressed block reads (gang and embedded
//!   blocks included);
//! - [`dmu`]: object sets, dnodes, indirect blocks and the ZAP;
//! - [`zpl`]: the POSIX layer (system attributes, legacy znodes,
//!   directories, symlinks, extended attributes);
//! - this file: the DSL (datasets, child datasets mounted under their
//!   parent, snapshots under `.zfs/snapshot`), feature checks and the
//!   `Engine` implementation;
//! - `fs_zfs_write`: the transaction writer (one txg per operation).
//!
//! The pool can span several devices: [`open_members`] takes them all;
//! [`open`] takes the one the application found and reads what it can.

// Parsed on-disk fields that no code path uses yet, and loop styles that
// mirror the on-disk algorithms, are kept deliberately.
#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::large_enum_variant,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::for_kv_map,
    clippy::collapsible_if,
    clippy::too_many_arguments,
    clippy::manual_is_multiple_of
)]

#[path = "fs_zfs_comp.rs"]
pub mod comp;
#[path = "fs_zfs_crypt.rs"]
pub mod crypt;
#[path = "fs_zfs_dmu.rs"]
pub mod dmu;
#[path = "fs_zfs_dsl.rs"]
mod dsl;
#[path = "fs_zfs_props.rs"]
pub mod props;
#[path = "fs_zfs_quota.rs"]
mod quota;
#[path = "fs_zfs_hash.rs"]
pub mod hash;
#[path = "fs_zfs_nvlist.rs"]
pub mod nvlist;
#[path = "fs_zfs_pool.rs"]
pub mod pool;
#[path = "fs_zfs_feat.rs"]
mod feat;
#[path = "fs_zfs_resume.rs"]
pub mod resume;
#[path = "fs_zfs_rz.rs"]
pub mod rz;
#[path = "fs_zfs_space.rs"]
mod space;
#[path = "fs_zfs_txg.rs"]
mod txg;
#[path = "fs_zfs_write.rs"]
mod write;
#[path = "fs_zfs_write_dsl.rs"]
mod write_dsl;
#[path = "fs_zfs_zapw.rs"]
mod zapw;
#[path = "fs_zfs_zpl.rs"]
pub mod zpl;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, WriteBlock};
use dmu::{Objset, Zap};
use pool::{Pool, corrupt, r64, unsupported};
use zpl::{SaTable, Znode};

/// Features a reader must understand (`features_for_read`) that this
/// engine reads correctly.
const READ_FEATURES: &[&str] = &[
    "org.illumos:lz4_compress",
    "com.joyent:multi_vdev_crash_dump",
    "com.delphix:hole_birth",
    "com.delphix:extensible_dataset",
    "com.delphix:embedded_data",
    "org.open-zfs:large_blocks",
    "org.zfsonlinux:large_dnode",
    "org.illumos:sha512",
    "org.illumos:skein",
    "org.illumos:edonr",
    "org.openzfs:blake3",
    "com.delphix:redaction_bookmarks",
    "com.delphix:redacted_datasets",
    "com.delphix:bookmark_written",
    "com.delphix:obsolete_counts",
    "com.datto:bookmark_v2",
    "com.datto:encryption",
    "org.freebsd:zstd_compress",
    "com.delphix:log_spacemap",
    "com.delphix:head_errlog",
    "com.klarasystems:vdev_zaps_v2",
    "com.delphix:redaction_list_spill",
    "org.zfsonlinux:longname",
    "com.klarasystems:dynamic_gang_header",
];

/// Read-incompatible features this engine knows and cannot read when they
/// are in use (their data needs a mapping it does not implement).
const READ_REFUSED: &[(&str, &str)] = &[("com.klarasystems:anyraid", "anyraid vdevs")];

/// Active features whose on-disk state the writer keeps consistent.
const WRITE_FEATURES: &[&str] = &[
    "com.delphix:async_destroy",
    "com.delphix:empty_bpobj",
    "org.illumos:lz4_compress",
    "com.joyent:multi_vdev_crash_dump",
    "com.delphix:spacemap_histogram",
    "com.delphix:enabled_txg",
    "com.delphix:hole_birth",
    "com.delphix:extensible_dataset",
    "com.delphix:embedded_data",
    "com.delphix:bookmarks",
    "com.joyent:filesystem_limits",
    "org.open-zfs:large_blocks",
    "org.zfsonlinux:large_dnode",
    "org.illumos:sha512",
    "org.illumos:skein",
    "org.illumos:edonr",
    "org.openzfs:blake3",
    "com.delphix:spacemap_v2",
    "org.zfsonlinux:userobj_accounting",
    "org.zfsonlinux:project_quota",
    "com.delphix:log_spacemap",
    "com.delphix:head_errlog",
    "com.klarasystems:vdev_zaps_v2",
    "org.freebsd:zstd_compress",
    "com.datto:bookmark_v2",
    "com.delphix:bookmark_written",
    "com.delphix:redaction_bookmarks",
    "com.delphix:redacted_datasets",
    "com.delphix:redaction_list_spill",
    "org.openzfs:zilsaxattr",
    "com.delphix:livelist",
    "com.datto:encryption",
    "org.zfsonlinux:longname",
    "com.klarasystems:dynamic_gang_header",
    "org.zfsonlinux:allocation_classes",
    // Read side of the vdev and block features handled by `fs_zfs_feat`.
    "com.delphix:device_removal",
    "org.openzfs:draid",
    "org.openzfs:raidz_expansion",
    "com.seagate:draid_failure_domains",
    // Block references and vdev jobs the writer settles (`fs_zfs_txg_feat`).
    "com.fudosecurity:block_cloning",
    "com.truenas:block_cloning_endian",
    "com.klarasystems:fast_dedup",
    "org.openzfs:device_rebuild",
    "com.delphix:obsolete_counts",
];

/// The parsed bonus of a DSL directory.
#[derive(Clone, Debug, Default)]
pub struct DslDir {
    pub obj: u64,
    pub head_dataset: u64,
    pub parent: u64,
    pub origin: u64,
    pub child_zap: u64,
    pub used: u64,
    pub compressed: u64,
    pub uncompressed: u64,
    pub quota: u64,
    pub reserved: u64,
    pub props_zap: u64,
    pub flags: u64,
    pub used_breakdown: [u64; 5],
    pub clones: u64,
}

impl DslDir {
    pub fn parse(obj: u64, b: &[u8], be: bool) -> Result<DslDir> {
        if b.len() < 152 {
            return Err(corrupt("DSL directory bonus too short"));
        }
        let mut d = DslDir {
            obj,
            head_dataset: r64(b, 8, be),
            parent: r64(b, 16, be),
            origin: r64(b, 24, be),
            child_zap: r64(b, 32, be),
            used: r64(b, 40, be),
            compressed: r64(b, 48, be),
            uncompressed: r64(b, 56, be),
            quota: r64(b, 64, be),
            reserved: r64(b, 72, be),
            props_zap: r64(b, 80, be),
            flags: r64(b, 96, be),
            clones: r64(b, 144, be),
            ..DslDir::default()
        };
        for i in 0..5 {
            d.used_breakdown[i] = r64(b, 104 + i * 8, be);
        }
        Ok(d)
    }
}

/// The parsed bonus of a DSL dataset.
#[derive(Clone, Debug, Default)]
pub struct DslDataset {
    pub obj: u64,
    pub dir: u64,
    pub prev_snap_obj: u64,
    pub prev_snap_txg: u64,
    pub next_snap_obj: u64,
    pub snapnames_zap: u64,
    pub num_children: u64,
    pub creation_time: u64,
    pub creation_txg: u64,
    pub deadlist: u64,
    pub referenced: u64,
    pub compressed: u64,
    pub uncompressed: u64,
    pub unique: u64,
    pub fsid_guid: u64,
    pub guid: u64,
    pub flags: u64,
    pub bp: pool::Bp,
    pub next_clones: u64,
    pub props: u64,
    pub userrefs: u64,
}

impl DslDataset {
    pub fn parse(obj: u64, b: &[u8], be: bool) -> Result<DslDataset> {
        if b.len() < 280 {
            return Err(corrupt("DSL dataset bonus too short"));
        }
        Ok(DslDataset {
            obj,
            dir: r64(b, 0, be),
            prev_snap_obj: r64(b, 8, be),
            prev_snap_txg: r64(b, 16, be),
            next_snap_obj: r64(b, 24, be),
            snapnames_zap: r64(b, 32, be),
            num_children: r64(b, 40, be),
            creation_time: r64(b, 48, be),
            creation_txg: r64(b, 56, be),
            deadlist: r64(b, 64, be),
            referenced: r64(b, 72, be),
            compressed: r64(b, 80, be),
            uncompressed: r64(b, 88, be),
            unique: r64(b, 96, be),
            fsid_guid: r64(b, 104, be),
            guid: r64(b, 112, be),
            flags: r64(b, 120, be),
            bp: pool::Bp::decode(&b[128..256], be),
            next_clones: r64(b, 256, be),
            props: r64(b, 264, be),
            userrefs: r64(b, 272, be),
        })
    }
}

/// An opened ZPL object set.
pub struct Zpl {
    pub os: Objset,
    pub root: u64,
    pub sa: Option<SaTable>,
    pub master: u64,
    pub version: u64,
    pub unlinked: u64,
    pub normalization: u64,
    pub casesens: u64,
    /// A ZIL with log records not yet replayed (the dataset was not
    /// unmounted cleanly).
    pub zil_pending: bool,
}

impl Zpl {
    fn load(pool: &Pool, bp: &pool::Bp) -> Result<Zpl> {
        Zpl::load_k(pool, bp, None)
    }

    /// Like `load`, for a dataset whose encryption key is known.
    fn load_k(pool: &Pool, bp: &pool::Bp, key: Option<crypt::SharedKey>) -> Result<Zpl> {
        let zkey = key.clone();
        let os = Objset::read_k(pool, bp, key)?;
        match os.os_type {
            dmu::OS_TYPE_ZFS => {}
            dmu::OS_TYPE_ZVOL => {
                return Err(unsupported(
                    "this dataset is a volume (zvol), not a filesystem",
                ));
            }
            t => {
                return Err(unsupported(format!(
                    "object set of type {t} is not a filesystem"
                )));
            }
        }
        let mz = Zap::open_obj(pool, &os, 1)?;
        let get = |k: &str| mz.lookup_u64(k);
        let root = get("ROOT")?.ok_or_else(|| corrupt("ZPL master node without ROOT"))?;
        let sa = match get("SA_ATTRS")? {
            Some(o) => Some(SaTable::load(pool, &os, o)?),
            None => None,
        };
        let zil_log = pool::Bp::decode(&os.zil_header[16..144], os.be);
        Ok(Zpl {
            root,
            sa,
            master: 1,
            version: get("VERSION")?.unwrap_or(0),
            unlinked: get("DELETE_QUEUE")?.unwrap_or(0),
            normalization: get("normalization")?.unwrap_or(0),
            casesens: get("casesensitivity")?.unwrap_or(0),
            // A log is pending when its chain holds records that were never
            // part of a committed group and not yet replayed.
            zil_pending: !zil_log.is_hole()
                && (os.be
                    || write::replay::read_log(pool, &os.zil_header, pool.ub.txg + 1, zkey.as_deref())
                        .map_or(true, |l| !l.recs.is_empty())),
            os,
        })
    }

    pub fn znode(&self, pool: &Pool, obj: u64) -> Result<Znode> {
        zpl::read_znode(pool, &self.os, self.sa.as_ref(), obj)
    }
}

/// A snapshot of a filesystem, opened on first use.
pub struct Snapshot {
    pub name: String,
    pub ds: DslDataset,
    zpl: OnceLock<std::result::Result<Arc<Zpl>, String>>,
}

/// A filesystem dataset (head) of the pool.
pub struct Dataset {
    /// Full name ("pool/a/b").
    pub name: String,
    pub dir: DslDir,
    pub ds: DslDataset,
    pub parent: Option<usize>,
    /// Where it appears, relative to its parent's root folder.
    pub rel: Vec<String>,
    pub props: HashMap<String, zpl_prop::Prop>,
    pub zpl: std::result::Result<Arc<Zpl>, String>,
    pub snapshots: Vec<Snapshot>,
    /// The crypto key object, for an encrypted dataset.
    pub keyobj: Option<crypt::KeyObj>,
    /// Its master key, once the encryption root was unlocked.
    pub key: Option<crypt::SharedKey>,
    /// Effective mountpoint ("none"/"legacy" or a path).
    pub mountpoint: String,
}

pub mod zpl_prop {
    /// A dataset property value as stored in the props ZAP.
    #[derive(Clone, Debug, PartialEq)]
    pub enum Prop {
        Num(u64),
        Str(String),
    }
}

/// Where a path leads.
#[derive(Clone)]
enum Node {
    Obj(Znode),
    /// `.zfs` of a dataset root.
    ZfsDir,
    /// `.zfs/snapshot`.
    SnapDir,
    /// A folder that exists only because a child dataset is mounted below it.
    Synthetic,
}

/// Which object set a path is in: a head dataset or one of its snapshots.
#[derive(Clone, Copy, PartialEq, Debug)]
enum View {
    Head(usize),
    Snap(usize, usize),
}

struct Resolved {
    view: View,
    rel: Vec<String>,
    node: Node,
    name: String,
}

/// The ZFS engine.
pub struct ZfsFs {
    pub(crate) pool: Pool,
    pub(crate) mos: Objset,
    pub(crate) objdir: HashMap<String, Vec<u64>>,
    pub(crate) datasets: Vec<Dataset>,
    pub(crate) features: Vec<(String, u64, bool)>,
    info: FsInfo,
    /// None when writes are allowed; otherwise why not.
    write_refusal: Option<FsError>,
    force_active: bool,
    writable: bool,
    /// The wrapping keys of the unlocked encryption roots (by the object
    /// number of the root's directory): what wraps the key of a dataset made
    /// below one of them.
    pub(crate) wkeys: HashMap<u64, Arc<crate::crypto::Secret>>,
}

/// What a device's label says about the pool it belongs to.
#[derive(Clone, Debug)]
pub struct ZfsMember {
    pub pool_name: String,
    pub pool_guid: u64,
    pub guid: u64,
    /// Guids of every leaf of this device's top-level vdev.
    pub siblings: Vec<u64>,
    /// Number of top-level vdevs in the pool.
    pub top_count: u64,
}

/// Identifies a pool member (for finding the other devices of the pool).
pub fn identify(src: &dyn DiskSource, base: u64) -> Option<ZfsMember> {
    let li = pool::read_label(src, base).ok()?;
    let c = &li.config;
    let mut siblings = Vec::new();
    fn leaves(n: &nvlist::NvList, out: &mut Vec<u64>) {
        match n.lists("children") {
            Some(k) => k.iter().for_each(|c| leaves(c, out)),
            None => out.extend(n.u64("guid")),
        }
    }
    if let Some(t) = c.list("vdev_tree") {
        leaves(t, &mut siblings);
    }
    Some(ZfsMember {
        pool_name: c.str("name")?.to_string(),
        pool_guid: c.u64("pool_guid")?,
        guid: c.u64("guid")?,
        siblings,
        top_count: c.u64("vdev_children").unwrap_or(1),
    })
}

/// Opens the ZFS pool whose device was found at `base`. Only this device is
/// used: single-device pools and mirrors read completely; other layouts
/// need [`open_members`].
pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(ZfsFs::open_members(vec![(src, base)], writable)?))
}

/// Opens a pool from all of its devices.
pub fn open_members(
    sources: Vec<(Box<dyn DiskSource>, u64)>,
    writable: bool,
) -> Result<Box<dyn Engine>> {
    Ok(Box::new(ZfsFs::open_members(sources, writable)?))
}

fn dsl_bonus(pool: &Pool, mos: &Objset, obj: u64, want: u8) -> Result<(Vec<u8>, bool)> {
    let dn = mos.dnode(pool, obj)?;
    if dn.bonustype != want {
        return Err(corrupt(format!("MOS object {obj} is not of type {want}")));
    }
    Ok((dn.bonus().to_vec(), dn.be))
}

pub(crate) fn read_dir_obj(pool: &Pool, mos: &Objset, obj: u64) -> Result<DslDir> {
    let (b, be) = dsl_bonus(pool, mos, obj, dmu::ot::DSL_DIR)?;
    DslDir::parse(obj, &b, be)
}

pub(crate) fn read_ds_obj(pool: &Pool, mos: &Objset, obj: u64) -> Result<DslDataset> {
    let (b, be) = dsl_bonus(pool, mos, obj, dmu::ot::DSL_DATASET)?;
    DslDataset::parse(obj, &b, be)
}

fn read_props(pool: &Pool, mos: &Objset, obj: u64) -> Result<HashMap<String, zpl_prop::Prop>> {
    let mut out = HashMap::new();
    if obj == 0 {
        return Ok(out);
    }
    for e in Zap::open_obj(pool, mos, obj)?.entries()? {
        let v = if e.int_len == 1 {
            let s = e.bytes.split(|&c| c == 0).next().unwrap_or(&[]);
            zpl_prop::Prop::Str(String::from_utf8_lossy(s).into_owned())
        } else {
            zpl_prop::Prop::Num(e.first())
        };
        out.insert(e.name_str(), v);
    }
    Ok(out)
}

impl ZfsFs {
    pub fn open_members(sources: Vec<(Box<dyn DiskSource>, u64)>, writable: bool) -> Result<ZfsFs> {
        Self::open_members_force(sources, writable, false)
    }

    /// Like `open_members`; `force` is the `import -f` of the caller, who
    /// vouches that no system uses the pool (it was not exported, e.g. after
    /// a crash), so a pool in the active state is written all the same.
    pub fn open_members_force(
        sources: Vec<(Box<dyn DiskSource>, u64)>,
        writable: bool,
        force: bool,
    ) -> Result<ZfsFs> {
        let pool = Pool::assemble(sources)?;
        let mut fs = ZfsFs::load(pool)?;
        fs.writable = writable;
        fs.force_active = force;
        if writable {
            fs.write_refusal = fs.why_not_writable();
            if let Some(e) = &fs.write_refusal {
                fs.info.warnings.push(format!("read-only: {e}"));
            }
        }
        Ok(fs)
    }

    /// Reads the pool state from the current uberblock.
    pub(crate) fn load(mut pool: Pool) -> Result<ZfsFs> {
        // Features needed to read the MOS itself are listed in the label.
        let mut unknown = Vec::new();
        if let Some(fr) = pool.members[0].label.list("features_for_read") {
            for (name, _) in &fr.pairs {
                check_read_feature(name, 1, &mut unknown)?;
            }
        }
        let rootbp = pool.ub.rootbp.clone();
        let mos = Objset::read(&pool, &rootbp)?;
        let mut objdir = HashMap::new();
        for e in Zap::open_obj(&pool, &mos, 1)?.entries()? {
            objdir.insert(
                e.name_str(),
                if e.int_len == 8 {
                    e.values.clone()
                } else {
                    vec![]
                },
            );
            if e.name_str() == "org.illumos:checksum_salt" && e.bytes.len() == 32 {
                pool.salt.copy_from_slice(&e.bytes);
            }
        }
        let mut features = Vec::new();
        for (key, for_read) in [("features_for_read", true), ("features_for_write", false)] {
            if let Some(obj) = objdir.get(key).and_then(|v| v.first()) {
                for e in Zap::open_obj(&pool, &mos, *obj)?.entries()? {
                    let name = e.name_str();
                    let refs = e.first();
                    if for_read {
                        check_read_feature(&name, refs, &mut unknown)?;
                    }
                    features.push((name, refs, for_read));
                }
            }
        }
        if !unknown.is_empty() {
            return Err(unsupported(format!(
                "the pool uses features this program does not know: {}",
                unknown.join(", ")
            )));
        }
        feat::indirect_from_config(&mut pool, &mos, &objdir);
        feat::load_indirect(&pool, &mos)?;
        let root_dir = objdir
            .get("root_dataset")
            .and_then(|v| v.first().copied())
            .ok_or_else(|| corrupt("MOS without a root dataset"))?;
        let mut datasets = Vec::new();
        load_datasets(
            &pool,
            &mos,
            root_dir,
            None,
            &pool.name.clone(),
            &mut datasets,
            0,
        )?;
        place_datasets(&mut datasets);
        let info = build_info(&pool, &datasets, &features)?;
        Ok(ZfsFs {
            pool,
            mos,
            objdir,
            datasets,
            features,
            info,
            write_refusal: Some(FsError::WriteRefused("zfs: opened read-only".into())),
            force_active: false,
            wkeys: HashMap::new(),
            writable: false,
        })
    }

    pub(crate) fn objdir_u64(&self, key: &str) -> Option<u64> {
        self.objdir.get(key).and_then(|v| v.first().copied())
    }

    fn zpl_of(&self, view: View) -> Result<Arc<Zpl>> {
        match view {
            View::Head(i) => self.datasets[i].zpl.clone().map_err(FsError::Unsupported),
            View::Snap(h, s) => {
                let snap = &self.datasets[h].snapshots[s];
                snap.zpl
                    .get_or_init(|| {
                        Zpl::load_k(&self.pool, &snap.ds.bp, self.datasets[h].key.clone())
                            .map(Arc::new)
                            .map_err(|e| e.to_string())
                    })
                    .clone()
                    .map_err(FsError::Unsupported)
            }
        }
    }

    fn children_of(&self, h: usize) -> impl Iterator<Item = (usize, &Dataset)> {
        self.datasets
            .iter()
            .enumerate()
            .filter(move |(_, d)| d.parent == Some(h))
    }

    fn resolve(&self, path: &str) -> Result<Resolved> {
        let comps = split_path(path)?;
        let mut view = View::Head(0);
        let mut rel: Vec<String> = Vec::new();
        let mut node = self.root_node(view)?;
        let mut name = String::from("/");
        for c in comps {
            node = match &node {
                Node::ZfsDir if c == "snapshot" => Node::SnapDir,
                Node::ZfsDir => return Err(FsError::NotFound(path.into())),
                Node::SnapDir => self.step_snap(&mut view, &mut rel, &c, path)?,
                Node::Obj(z) if !z.is_dir() => return Err(FsError::NotADirectory(path.into())),
                Node::Obj(_) | Node::Synthetic => {
                    self.step_dir(&mut view, &mut rel, &node, &c, path)?
                }
            };
            name = c;
        }
        Ok(Resolved {
            view,
            rel,
            node,
            name,
        })
    }

    /// The root folder of a view.
    fn root_node(&self, view: View) -> Result<Node> {
        let z = self.zpl_of(view)?;
        Ok(Node::Obj(z.znode(&self.pool, z.root)?))
    }

    /// From the `.zfs/snapshot` folder into the snapshot `c` of the dataset.
    fn step_snap(&self, view: &mut View, rel: &mut Vec<String>, c: &str, path: &str) -> Result<Node> {
        let View::Head(h) = *view else {
            return Err(FsError::NotFound(path.into()));
        };
        let s = self.datasets[h]
            .snapshots
            .iter()
            .position(|s| s.name == c)
            .ok_or_else(|| FsError::NotFound(path.into()))?;
        *view = View::Snap(h, s);
        rel.clear();
        match self.root_node(*view) {
            Ok(n) => Ok(n),
            // The snapshot of a dataset whose key is not loaded: its folder
            // cannot be read, but it can still be snapshotted or destroyed.
            Err(_) if self.datasets[h].keyobj.is_some() && self.datasets[h].key.is_none() => {
                Ok(Node::Synthetic)
            }
            Err(e) => Err(e),
        }
    }

    /// One step down from a folder (or a stand-in for one): the `.zfs`
    /// folder, a child dataset mounted there, an entry of the folder, or a
    /// stand-in for a path that only leads to child datasets.
    fn step_dir(
        &self,
        view: &mut View,
        rel: &mut Vec<String>,
        node: &Node,
        c: &str,
        path: &str,
    ) -> Result<Node> {
        let mut next_rel = rel.clone();
        next_rel.push(c.to_string());
        if let View::Head(h) = *view {
            if rel.is_empty() && c == ".zfs" && !self.datasets[h].snapshots.is_empty() {
                return Ok(Node::ZfsDir);
            }
            if let Some((ci, _)) = self.children_of(h).find(|(_, d)| d.rel == next_rel) {
                *view = View::Head(ci);
                rel.clear();
                return Ok(match self.zpl_of(*view) {
                    Ok(z) => Node::Obj(z.znode(&self.pool, z.root)?),
                    Err(_) => Node::Synthetic,
                });
            }
        }
        let found = match node {
            Node::Obj(z) => {
                let zp = self.zpl_of(*view)?;
                let dn = z
                    .dnode
                    .as_ref()
                    .ok_or_else(|| corrupt("directory without dnode"))?;
                match zpl::dir_lookup(&self.pool, dn, c)? {
                    Some(o) => Some(zp.znode(&self.pool, o)?),
                    None => None,
                }
            }
            _ => None,
        };
        *rel = next_rel;
        if let Some(z) = found {
            return Ok(Node::Obj(z));
        }
        let below = match *view {
            View::Head(h) => self
                .children_of(h)
                .any(|(_, d)| d.rel.len() > rel.len() && d.rel.starts_with(rel)),
            View::Snap(..) => false,
        };
        if below {
            Ok(Node::Synthetic)
        } else {
            Err(FsError::NotFound(path.into()))
        }
    }

    fn entry_of(name: &str, z: &Znode) -> Entry {
        let marks = (z.flags & zpl::ZFS_IMMUTABLE != 0) as u8
            | (((z.flags & zpl::ZFS_APPENDONLY != 0) as u8) << 1);
        Entry {
            name: name.to_string(),
            inode: z.obj as u32,
            is_dir: z.is_dir(),
            is_symlink: z.is_symlink(),
            size: if z.is_dir() { 0 } else { z.size },
            mode: z.mode as u32,
            marks,
        }
    }

    fn dir_entry(name: &str) -> Entry {
        Entry {
            name: name.to_string(),
            inode: 0,
            is_dir: true,
            is_symlink: false,
            size: 0,
            mode: 0o40555,
            marks: 0,
        }
    }

    /// The entry a child dataset shows as.
    fn dataset_entry(&self, i: usize, name: &str) -> Entry {
        match self
            .zpl_of(View::Head(i))
            .and_then(|z| z.znode(&self.pool, z.root))
        {
            Ok(z) => Self::entry_of(name, &z),
            Err(_) => Self::dir_entry(name),
        }
    }

    fn list_resolved(&self, r: &Resolved) -> Result<Vec<Entry>> {
        let mut out: Vec<Entry> = Vec::new();
        match &r.node {
            Node::ZfsDir => return Ok(vec![Self::dir_entry("snapshot")]),
            Node::SnapDir => {
                let View::Head(h) = r.view else {
                    return Ok(out);
                };
                for (i, s) in self.datasets[h].snapshots.iter().enumerate() {
                    let e = self
                        .zpl_of(View::Snap(h, i))
                        .and_then(|z| z.znode(&self.pool, z.root))
                        .map(|z| Self::entry_of(&s.name, &z))
                        .unwrap_or_else(|_| Self::dir_entry(&s.name));
                    out.push(e);
                }
                return Ok(out);
            }
            Node::Obj(z) => {
                if !z.is_dir() {
                    return Err(FsError::NotADirectory(r.name.clone()));
                }
                let zp = self.zpl_of(r.view)?;
                let dn = z
                    .dnode
                    .as_ref()
                    .ok_or_else(|| corrupt("directory without dnode"))?;
                for d in zpl::read_dir(&self.pool, dn)? {
                    let c = zp.znode(&self.pool, d.obj)?;
                    out.push(Self::entry_of(&d.name, &c));
                }
            }
            Node::Synthetic => {}
        }
        if let View::Head(h) = r.view {
            if r.rel.is_empty()
                && !self.datasets[h].snapshots.is_empty()
                && !out.iter().any(|e| e.name == ".zfs")
            {
                out.push(Self::dir_entry(".zfs"));
            }
            for (ci, d) in self.children_of(h) {
                if d.rel.len() == r.rel.len() + 1 && d.rel.starts_with(&r.rel) {
                    let name = d.rel.last().unwrap();
                    let e = self.dataset_entry(ci, name);
                    if let Some(x) = out.iter_mut().find(|e| e.name == *name) {
                        *x = e;
                    } else {
                        out.push(e);
                    }
                } else if d.rel.len() > r.rel.len() + 1 && d.rel.starts_with(&r.rel) {
                    let name = &d.rel[r.rel.len()];
                    if !out.iter().any(|e| e.name == *name) {
                        out.push(Self::dir_entry(name));
                    }
                }
            }
        }
        Ok(out)
    }

    fn file_of(&self, path: &str) -> Result<(Arc<Zpl>, Znode)> {
        let r = self.resolve(path)?;
        match r.node {
            Node::Obj(z) if z.is_reg() => Ok((self.zpl_of(r.view)?, z)),
            _ => Err(FsError::NotAFile(path.into())),
        }
    }

    /// Target of a symbolic link.
    pub fn read_link(&self, path: &str) -> Result<String> {
        let r = self.resolve(path)?;
        match r.node {
            Node::Obj(z) if z.is_symlink() => {
                Ok(String::from_utf8_lossy(&zpl::read_symlink(&self.pool, &z)?).into_owned())
            }
            _ => Err(FsError::NotAFile(path.into())),
        }
    }

    /// Numeric (mode, uid, gid, links, size) of a path.
    pub fn stat(&self, path: &str) -> Result<(u64, u64, u64, u64, u64)> {
        let r = self.resolve(path)?;
        match r.node {
            Node::Obj(z) => Ok((z.mode, z.uid, z.gid, z.links, z.size)),
            _ => Ok((0o40555, 0, 0, 2, 0)),
        }
    }

    /// Why writing is refused (None when it is allowed).
    pub fn write_refusal(&self) -> Option<String> {
        self.write_refusal.as_ref().map(|e| e.to_string())
    }

    /// Checks whether every active feature and the pool layout are ones
    /// the writer keeps consistent.
    fn why_not_writable(&self) -> Option<FsError> {
        self.write_blocks().first().map(WriteBlock::error)
    }

    /// Every reason the pool is not written (all of them, not the first).
    fn write_blocks(&self) -> Vec<WriteBlock> {
        let mut out: Vec<WriteBlock> = Vec::new();
        let mut refuse = |m: String| out.push(WriteBlock::general(format!("zfs: {m}")));
        if self.pool.ub.be {
            refuse("big-endian pools are only read".into());
        }
        let state = self.pool.members[0].label.u64("state").unwrap_or(0);
        let not_exported = state != 1 && !self.force_active;
        // A device that is absent is tolerated only where the vdev can
        // do without it and the reader can rebuild what it held: one member
        // of a mirror (another one is present) or one member of a raidz.
        for t in self.pool.tops.iter().flatten() {
            fn absent(v: &pool::Vdev) -> bool {
                match v {
                    pool::Vdev::Disk { member, .. } => member.is_none(),
                    pool::Vdev::Mirror(k) => k.iter().all(absent),
                    _ => false,
                }
            }
            let ok = match &t.tree {
                pool::Vdev::Disk { member, .. } => member.is_some(),
                pool::Vdev::Mirror(k) => k.iter().any(|v| !absent(v)),
                pool::Vdev::Raidz { children, .. } => {
                    children.iter().filter(|v| absent(v)).count() <= 1
                }
                pool::Vdev::Draid { cfg, children } => {
                    children.iter().filter(|v| absent(v)).count() as u64 <= cfg.nparity
                }
                pool::Vdev::DraidSpare { .. } => false,
            };
            if !ok {
                refuse("a device of the pool is missing".into());
                break;
            }
        }
        let tops: Vec<&pool::TopVdev> = self.pool.tops.iter().flatten().collect();
        if !feat::holes_writable(&self.pool) {
            refuse("a vdev was removed from the pool and its mapping is not available".into());
        }
        for t in &tops {
            match &t.tree {
                pool::Vdev::Disk { .. } => {}
                pool::Vdev::Mirror(k)
                    if k.iter().all(|v| matches!(v, pool::Vdev::Disk { .. })) => {}
                pool::Vdev::Raidz { children, .. } | pool::Vdev::Draid { children, .. }
                    if children.iter().all(|v| feat::column_writable(v)) => {}
                _ => {
                    refuse("this vdev layout is only read".into());
                    break;
                }
            }
        }
        if !self.pool.all_tops_known() {
            refuse("the vdev guid sum does not match the uberblock (unknown devices)".into());
        }
        if self.pool.version < 28 || (self.pool.version > 28 && self.pool.version != 5000) {
            refuse(format!("pool version {} is not written", self.pool.version));
        }
        for (name, refs, _) in &self.features {
            if *refs > 0 && !WRITE_FEATURES.contains(&name.as_str()) {
                out.push(WriteBlock::feature(
                    name.split(':').next_back().unwrap_or(name),
                    format!(
                        "zfs: the active feature {name} is not maintained by this program"
                    ),
                ));
            }
        }
        let mut refuse = |m: &str| out.push(WriteBlock::general(format!("zfs: {m}")));
        if self.pool.ub.checkpoint_txg != 0
            || self.objdir.contains_key("com.delphix:zpool_checkpoint")
        {
            refuse("the pool has a checkpoint");
        }
        let jobs = feat::vdev_jobs(&self.pool, &self.mos);
        if jobs.rebuilding {
            refuse("a device rebuild is not finished");
        }
        if jobs.expanding {
            refuse("a RAID-Z expansion is not finished");
        }
        // `com.delphix:removing` (spa_removing_phys_t) stays in the object
        // directory after a removal; only its state decides: sr_state 1 is
        // DSS_SCANNING, a removal that has not finished.
        let removing = self
            .objdir
            .get("com.delphix:removing")
            .is_some_and(|v| v.first() == Some(&1));
        if removing || self.objdir.contains_key("scan") && self.scan_running()
        {
            refuse("a scrub, resilver or device removal is in progress");
        }
        let mmp = r64(&self.pool.ub.raw, 176, false);
        if mmp == 0xa11cea11
            && self.pool.members[0].label.u64("hostid").is_some()
            && self.multihost()
        {
            refuse("multihost protection is on");
        }
        if let Some(e) = write::check_layout(self).err() {
            out.push(WriteBlock::general(match e {
                FsError::WriteRefused(m) => format!("zfs: {m}"),
                other => other.to_string(),
            }));
        }
        if not_exported {
            // First, as it was: an active pool is the reason that matters most.
            out.insert(
                0,
                WriteBlock::dirty(
                    "zfs: the pool was not exported (it may be in use by a system); import and export it first",
                ),
            );
        }
        out
    }

    fn scan_running(&self) -> bool {
        // scan_phys: func, state (1 = scanning).
        self.objdir
            .get("scan")
            .is_some_and(|v| v.len() > 1 && v[1] == 1)
    }

    /// Whether another host may be writing the pool: the uberblock's
    /// ub_mmp_delay is nonzero only while multihost protection is running
    /// (a pool exported cleanly writes it as 0).
    fn multihost(&self) -> bool {
        r64(&self.pool.ub.raw, 184, false) != 0
    }

    fn reload(&mut self) -> Result<()> {
        let writable = self.writable;
        // Unlocked datasets stay unlocked.
        let keys: Vec<(String, crypt::SharedKey)> = self
            .datasets
            .iter()
            .filter_map(|d| d.key.clone().map(|k| (d.name.clone(), k)))
            .collect();
        let members = std::mem::take(&mut self.pool.members);
        let sources: Vec<(Box<dyn DiskSource>, u64)> =
            members.into_iter().map(|m| (m.src, m.base)).collect();
        let pool = Pool::assemble(sources)?;
        let mut fs = ZfsFs::load(pool)?;
        for (name, key) in keys {
            let Some(i) = fs
                .datasets
                .iter()
                .position(|d| d.name == name && d.keyobj.is_some())
            else {
                continue;
            };
            let bp = fs.datasets[i].ds.bp.clone();
            let z = Zpl::load_k(&fs.pool, &bp, Some(key.clone()))
                .map(Arc::new)
                .map_err(|e| match e {
                    FsError::Unsupported(m) | FsError::Corrupt(m) => m,
                    other => other.to_string(),
                });
            let d = &mut fs.datasets[i];
            d.key = Some(key);
            d.zpl = z;
        }
        fs.wkeys = std::mem::take(&mut self.wkeys);
        // A dataset that appeared below an unlocked encryption root (one
        // made here) opens with that root's wrapping key.
        let fresh: Vec<usize> = fs
            .datasets
            .iter()
            .enumerate()
            .filter(|(_, d)| d.key.is_none())
            .filter(|(_, d)| d.keyobj.as_ref().is_some_and(|k| fs.wkeys.contains_key(&k.root_ddobj)))
            .map(|(i, _)| i)
            .collect();
        for i in fresh {
            let Some(ko) = fs.datasets[i].keyobj.clone() else {
                continue;
            };
            let Some(wk) = fs.wkeys.get(&ko.root_ddobj).cloned() else {
                continue;
            };
            let Ok(k) = crypt::unwrap_key(&wk, &ko) else {
                continue;
            };
            let key = Arc::new(k);
            let bp = fs.datasets[i].ds.bp.clone();
            let z = Zpl::load_k(&fs.pool, &bp, Some(key.clone()))
                .map(Arc::new)
                .map_err(|e| match e {
                    FsError::Unsupported(m) | FsError::Corrupt(m) => m,
                    other => other.to_string(),
                });
            let d = &mut fs.datasets[i];
            d.key = Some(key);
            d.zpl = z;
        }
        fs.writable = writable;
        fs.force_active = self.force_active;
        if writable {
            fs.write_refusal = fs.why_not_writable();
        }
        *self = fs;
        Ok(())
    }

    fn can_write(&self, path: &str) -> Result<()> {
        if !self.writable {
            return Err(crate::fs_engine::refused("zfs", path));
        }
        if let Some(e) = &self.write_refusal {
            return Err(match e {
                FsError::Dirty(m) => FsError::Dirty(m.clone()),
                other => FsError::WriteRefused(other.to_string()),
            });
        }
        Ok(())
    }
}

fn check_read_feature(name: &str, refs: u64, unknown: &mut Vec<String>) -> Result<()> {
    if refs == 0 {
        return Ok(());
    }
    if let Some((_, why)) = READ_REFUSED.iter().find(|(n, _)| *n == name) {
        return Err(unsupported(format!(
            "the pool uses {why} ({name}), which this program cannot read"
        )));
    }
    if !READ_FEATURES.contains(&name) && !WRITE_FEATURES.contains(&name) {
        unknown.push(name.to_string());
    }
    Ok(())
}

/// Checks a list of (feature, refcount) of `features_for_read` the way
/// opening a pool does (for tests and diagnostics).
pub fn check_read_features(list: &[(&str, u64)]) -> Result<()> {
    let mut unknown = Vec::new();
    for (n, r) in list {
        check_read_feature(n, *r, &mut unknown)?;
    }
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(unsupported(format!(
            "the pool uses features this program does not know: {}",
            unknown.join(", ")
        )))
    }
}

const MAX_DATASETS: usize = 100_000;

fn load_datasets(
    pool: &Pool,
    mos: &Objset,
    dir_obj: u64,
    parent: Option<usize>,
    name: &str,
    out: &mut Vec<Dataset>,
    depth: usize,
) -> Result<()> {
    if depth > 64 || out.len() > MAX_DATASETS {
        return Err(corrupt("dataset tree too deep or too large"));
    }
    let dir = read_dir_obj(pool, mos, dir_obj)?;
    let props = read_props(pool, mos, dir.props_zap)?;
    let child_zap = dir.child_zap;
    let me = if dir.head_dataset != 0 {
        let ds = read_ds_obj(pool, mos, dir.head_dataset)?;
        let zpl = Zpl::load(pool, &ds.bp).map(Arc::new).map_err(|e| match e {
            FsError::Unsupported(m) | FsError::Corrupt(m) => m,
            other => other.to_string(),
        });
        let mut snapshots = Vec::new();
        if ds.snapnames_zap != 0 {
            for e in Zap::open_obj(pool, mos, ds.snapnames_zap)?.entries()? {
                let sds = read_ds_obj(pool, mos, e.first())?;
                snapshots.push(Snapshot {
                    name: e.name_str(),
                    ds: sds,
                    zpl: OnceLock::new(),
                });
            }
            snapshots.sort_by_key(|s| s.ds.creation_txg);
        }
        out.push(Dataset {
            name: name.to_string(),
            dir,
            ds,
            parent,
            rel: Vec::new(),
            props,
            zpl,
            snapshots,
            keyobj: crypt::read_key_obj(pool, mos, dir_obj)?,
            key: None,
            mountpoint: String::new(),
        });
        Some(out.len() - 1)
    } else {
        None
    };
    if child_zap != 0 {
        let mut kids = Zap::open_obj(pool, mos, child_zap)?.entries()?;
        kids.sort_by(|a, b| a.name.cmp(&b.name));
        for e in kids {
            let n = e.name_str();
            if n.starts_with('$') || n.contains('%') {
                continue;
            }
            load_datasets(
                pool,
                mos,
                e.first(),
                me.or(parent),
                &format!("{name}/{n}"),
                out,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

/// Computes each dataset's effective mountpoint and where it appears below
/// its parent.
fn place_datasets(ds: &mut [Dataset]) {
    for i in 0..ds.len() {
        let own = match ds[i].props.get("mountpoint") {
            Some(zpl_prop::Prop::Str(s)) => Some(s.clone()),
            _ => None,
        };
        let mp = match (own, ds[i].parent) {
            (Some(s), _) => s,
            (None, Some(p)) => {
                let pm = &ds[p].mountpoint;
                if pm.starts_with('/') {
                    format!(
                        "{}/{}",
                        pm.trim_end_matches('/'),
                        &ds[i].name[ds[p].name.len() + 1..]
                    )
                } else {
                    pm.clone()
                }
            }
            (None, None) => format!("/{}", ds[i].name),
        };
        ds[i].mountpoint = mp.clone();
        if let Some(p) = ds[i].parent {
            let pm = ds[p].mountpoint.trim_end_matches('/').to_string();
            let rel: Vec<String> = if pm.starts_with('/') && mp.starts_with(&(pm.clone() + "/")) {
                mp[pm.len() + 1..]
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            } else if pm.is_empty() && mp.starts_with('/') && mp.len() > 1 {
                mp[1..]
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            } else {
                Vec::new()
            };
            ds[i].rel = if rel.is_empty() {
                ds[i].name[ds[p].name.len() + 1..]
                    .split('/')
                    .map(String::from)
                    .collect()
            } else {
                rel
            };
        }
    }
}

fn build_info(
    pool: &Pool,
    ds: &[Dataset],
    features: &[(String, u64, bool)],
) -> Result<FsInfo> {
    let tops: Vec<&pool::TopVdev> = pool.tops.iter().flatten().collect();
    let ashift = tops.iter().map(|t| t.ashift).min().unwrap_or(9);
    let bs = 1u64 << ashift;
    let mut total = 0u64;
    let mut layout = Vec::new();
    for t in &tops {
        let data = match &t.tree {
            pool::Vdev::Raidz { nparity, children } => {
                layout.push(format!("raidz{nparity}"));
                t.asize / children.len() as u64 * (children.len() as u64 - nparity)
            }
            pool::Vdev::Mirror(k) => {
                layout.push(format!("mirror{}", k.len()));
                t.asize
            }
            pool::Vdev::Disk { .. } | pool::Vdev::DraidSpare { .. } => t.asize,
            pool::Vdev::Draid { cfg, .. } => {
                layout.push(format!("draid{}", cfg.nparity));
                t.asize / cfg.groupwidth * cfg.ndata
            }
        };
        if !t.is_log {
            total += data;
        }
    }
    let root_used = ds.first().map(|d| {
        let dir = &d.dir;
        dir.used
    });
    let used = root_used.unwrap_or(0);
    let mut warnings = Vec::new();
    if !pool.missing.is_empty() {
        warnings.push(format!(
            "{} device(s) of the pool are missing",
            pool.missing.len()
        ));
    }
    for d in ds {
        if let Err(m) = &d.zpl {
            warnings.push(format!("dataset {}: {m}", d.name));
        } else if let Ok(z) = &d.zpl {
            if z.zil_pending {
                warnings.push(format!(
                    "dataset {}: the intent log holds changes not yet replayed (import the pool once to apply them)",
                    d.name
                ));
            }
        }
    }
    let mut feats: Vec<String> = layout;
    feats.push(format!("version {}", pool.version));
    feats.extend(
        features
            .iter()
            .filter(|(_, r, _)| *r > 0)
            .map(|(n, _, _)| n.split(':').next_back().unwrap_or(n).to_string()),
    );
    Ok(FsInfo {
        kind: "zfs".into(),
        label: pool.name.clone(),
        uuid: format!("{:016x}", pool.pool_guid),
        block_size: bs,
        block_count: total / bs,
        free_blocks: total.saturating_sub(used) / bs,
        free_inodes: u64::MAX >> 16,
        features: feats,
        unknown_features: Vec::new(),
        needs_journal_recovery: ds
            .iter()
            .any(|d| d.zpl.as_ref().is_ok_and(|z| z.zil_pending)),
        warnings,
    })
}

impl FileSystem for ZfsFs {
    fn locked(&self) -> Vec<crate::fs_core::LockedPart> {
        self.zfs_locked()
    }

    fn unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        self.zfs_unlock(part, secret)
    }

    fn info(&self) -> FsInfo {
        self.info.clone()
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let r = self.resolve(path)?;
        Ok(match &r.node {
            Node::Obj(z) => Self::entry_of(&r.name, z),
            _ => Self::dir_entry(&r.name),
        })
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let r = self.resolve(path)?;
        self.list_resolved(&r)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (_, z) = self.file_of(path)?;
        if offset >= z.size {
            return Ok(0);
        }
        let n = ((z.size - offset).min(buf.len() as u64)) as usize;
        let dn = z
            .dnode
            .as_ref()
            .ok_or_else(|| corrupt("file without dnode"))?;
        dmu::read_data(&self.pool, dn, offset, &mut buf[..n])?;
        Ok(n)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let (_, z) = self.file_of(path)?;
        if z.size > limit {
            return Err(FsError::Unsupported(format!(
                "file larger than the {limit}-byte limit"
            )));
        }
        let mut buf = vec![0u8; z.size as usize];
        let dn = z
            .dnode
            .as_ref()
            .ok_or_else(|| corrupt("file without dnode"))?;
        dmu::read_data(&self.pool, dn, 0, &mut buf)?;
        Ok(buf)
    }
}

impl ZfsFs {
    /// The encryption roots whose key was not given yet.
    fn zfs_locked(&self) -> Vec<crate::fs_core::LockedPart> {
        use crate::fs_core::{LockedPart, SecretKind};
        self.datasets
            .iter()
            .filter_map(|d| {
                let ko = d.keyobj.as_ref()?;
                if ko.root_ddobj != d.dir.obj || d.key.is_some() {
                    return None;
                }
                let (_, _, suite) = crypt::suite_info(ko.crypt)?;
                let (accepts, how) = match ko.keyformat {
                    3 => (SecretKind::Passphrase, "passphrase"),
                    2 => (SecretKind::RawKey, "hex key"),
                    _ => (SecretKind::RawKey, "raw key"),
                };
                Some(LockedPart {
                    id: format!("zfs:{}", d.name),
                    label: format!("{} ({suite}, {how})", d.name),
                    accepts,
                })
            })
            .collect()
    }

    /// Unlocks an encryption root and every dataset that uses its key.
    fn zfs_unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        let name = part
            .strip_prefix("zfs:")
            .ok_or_else(|| FsError::NotFound(format!("no locked part '{part}'")))?;
        let ri = self
            .datasets
            .iter()
            .position(|d| d.name == name && d.key.is_none())
            .ok_or_else(|| FsError::NotFound(format!("no locked part '{part}'")))?;
        let root_obj = self.datasets[ri].dir.obj;
        let rko = self.datasets[ri]
            .keyobj
            .clone()
            .filter(|k| k.root_ddobj == root_obj)
            .ok_or_else(|| FsError::NotFound(format!("'{name}' is not an encryption root")))?;
        let wkey = crypt::wrapping_key(&rko, secret)?;
        let wrong =
            || FsError::WriteRefused("the key does not match this encrypted dataset".into());
        // The root must open first: that is what tells a wrong key.
        let rkey = Arc::new(crypt::unwrap_key(&wkey, &rko).map_err(|_| wrong())?);
        self.wkeys
            .insert(root_obj, Arc::new(crate::crypto::Secret::from_slice(wkey.as_bytes())));
        let mut loaded: Vec<(
            usize,
            crypt::SharedKey,
            std::result::Result<Arc<Zpl>, String>,
        )> = Vec::new();
        for (i, d) in self.datasets.iter().enumerate() {
            let Some(ko) = d.keyobj.as_ref().filter(|k| k.root_ddobj == root_obj) else {
                continue;
            };
            let key = if i == ri {
                rkey.clone()
            } else {
                match crypt::unwrap_key(&wkey, ko) {
                    Ok(k) => Arc::new(k),
                    Err(_) => continue,
                }
            };
            let z = Zpl::load_k(&self.pool, &d.ds.bp, Some(key.clone()))
                .map(Arc::new)
                .map_err(|e| match e {
                    FsError::Unsupported(m) | FsError::Corrupt(m) => m,
                    other => other.to_string(),
                });
            if i == ri && z.is_err() {
                // A key that opens the wrapper but not the data: refuse.
                return Err(wrong());
            }
            loaded.push((i, key, z));
        }
        for (i, key, z) in loaded {
            let d = &mut self.datasets[i];
            d.key = Some(key);
            d.zpl = z;
            for s in &mut d.snapshots {
                s.zpl = OnceLock::new();
            }
        }
        Ok(())
    }
}

impl Engine for ZfsFs {
    fn kind_name(&self) -> &'static str {
        "zfs"
    }

    fn writable(&self) -> bool {
        self.writable && self.write_refusal.is_none()
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        self.write_blocks()
    }

    fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        self.can_write(path)?;
        write::write_from(self, path, len, data)
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        self.can_write(path)?;
        write::make_dir(self, path)
    }

    fn dataset_info(&self, path: &str) -> Option<crate::fs_engine::DatasetInfo> {
        write::newds::info(self, path)
    }

    fn create_dataset(&mut self, parent_path: &str, name: &str, props: &[(String, String)]) -> Result<()> {
        self.can_write(parent_path)?;
        write::newds::create_dataset(self, parent_path, name, props, None)
    }

    fn create_encrypted_dataset(
        &mut self,
        parent_path: &str,
        name: &str,
        props: &[(String, String)],
        secret: &str,
    ) -> Result<()> {
        self.can_write(parent_path)?;
        write::newds::create_dataset(self, parent_path, name, props, Some(secret))
    }

    fn snapshot_dataset(&mut self, path: &str, name: &str, recursive: bool) -> Result<()> {
        self.can_write(path)?;
        write::newds::snapshot_dataset(self, path, name, recursive)
    }

    fn clone_snapshot(
        &mut self,
        snap_path: &str,
        parent_path: &str,
        name: &str,
        props: &[(String, String)],
    ) -> Result<()> {
        self.can_write(snap_path)?;
        write::newds::clone_snapshot(self, snap_path, parent_path, name, props)
    }

    fn destroy_dataset(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.can_write(path)?;
        write::newds::destroy_dataset(self, path, recursive)
    }

    fn destroy_snapshot_deferred(&mut self, path: &str) -> Result<bool> {
        self.can_write(path)?;
        write::newds::destroy_snapshot_deferred(self, path)
    }

    fn hold_snapshot(&mut self, path: &str, tag: &str) -> Result<()> {
        self.can_write(path)?;
        write::newds::hold_snapshot(self, path, tag)
    }

    fn release_snapshot(&mut self, path: &str, tag: &str) -> Result<bool> {
        self.can_write(path)?;
        write::newds::release_snapshot(self, path, tag)
    }

    fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.can_write(path)?;
        write::delete(self, path, recursive)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.can_write(from)?;
        write::rename(self, from, to)
    }

    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.can_write(from)?;
        write::rename_over(self, from, to)
    }

    fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.can_write(new)?;
        write::hard_link(self, existing, new)
    }

    fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.can_write(path)?;
        write::symlink(self, path, to)
    }

    fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.can_write(path)?;
        write::set_attr(self, path, write::AttrChange::Mode(mode))
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.can_write(path)?;
        write::set_attr(self, path, write::AttrChange::Owner(uid, gid))
    }

    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let (mode, uid, gid, _, _) = self.stat(path)?;
        Ok((mode as u16, uid as u32, gid as u32))
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let e = self.lookup(path)?;
        Ok((e.marks & 1 != 0, e.marks & 2 != 0))
    }

    fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.can_write(path)?;
        write::set_attr(self, path, write::AttrChange::Marks(immutable, append))
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let r = self.resolve(path)?;
        match &r.node {
            Node::Obj(z) => {
                let zp = self.zpl_of(r.view)?;
                let mut v: Vec<(String, Vec<u8>)> =
                    zpl::read_xattrs(&self.pool, &zp.os, zp.sa.as_ref(), z)?
                        .into_iter()
                        .map(|(n, v, _, _)| (n, v))
                        .collect();
                v.sort();
                Ok(v)
            }
            _ => Ok(Vec::new()),
        }
    }

    fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        self.can_write(path)?;
        write::set_xattr(self, path, name, value)
    }
}

/// Test support: rewrites the pool state recorded in every label of an
/// image file (0 = active, 1 = exported), resealing each label.
#[doc(hidden)]
pub fn test_set_label_state(path: &std::path::Path, state: u64) -> Result<()> {
    let mut img = std::fs::read(path)?;
    let psize = (img.len() as u64) & !(pool::LABEL_SIZE - 1);
    for l in 0..4 {
        let off = (pool::label_offset(psize, l) + (16 << 10)) as usize;
        let region = &mut img[off..off + (112 << 10)];
        let Ok(mut nv) = nvlist::decode(region) else {
            continue;
        };
        nv.set("state", nvlist::NvValue::U64(state));
        let enc = nvlist::encode(&nv);
        if enc.len() > region.len() - 40 {
            return Err(corrupt("label nvlist too large"));
        }
        region.fill(0);
        region[..enc.len()].copy_from_slice(&enc);
        pool::eck_seal(region, [off as u64, 0, 0, 0]);
    }
    std::fs::write(path, img)?;
    Ok(())
}
