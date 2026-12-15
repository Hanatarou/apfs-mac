//! fs_zfs_feat — pool features that sit beside the block layer: the mapping
//! objects of removed devices (`device_removal`), the state of an unfinished
//! device rebuild or RAID-Z expansion, redacted datasets, and the block
//! reference table (`block_cloning`) and deduplication tables (`dedup`,
//! `fast_dedup`) that decide whether a freed block is really released.

use super::dmu::{self, Objset, Zap};
use super::pool::{IndirectMap, Pool, corrupt};
use crate::fs_core::{FsError, Result};

/// Largest mapping object read (bytes): 24 bytes an extent.
const MAX_MAPPING: u64 = 1 << 30;

/// A removed vdev whose disk was left out: the label that named it went with
/// the disk, but the pool keeps its configuration in the MOS (`config`), and
/// that names the mapping. Adds the removed vdevs the labels did not show.
pub fn indirect_from_config(
    pool: &mut Pool,
    mos: &Objset,
    objdir: &std::collections::HashMap<String, Vec<u64>>,
) {
    let known = |p: &Pool, id: usize| {
        p.tops.get(id).is_some_and(|t| t.is_some()) || p.indirect_cfg.iter().any(|c| c.id == id as u64)
    };
    if (0..pool.tops.len()).all(|i| known(pool, i)) {
        return;
    }
    let Some(&obj) = objdir.get("config").and_then(|v| v.first()) else {
        return;
    };
    let Ok(dn) = mos.dnode(pool, obj) else {
        return;
    };
    let Ok(mut data) = dmu::read_all(pool, &dn, 16 << 20) else {
        return;
    };
    // The size of the packed list is in the bonus buffer.
    if let Some(b) = dn.bonus().get(..8) {
        let n = u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
        if (n as usize) < data.len() {
            data.truncate(n as usize);
        }
    }
    let Ok(cfg) = super::nvlist::decode(&data) else {
        return;
    };
    let Some(kids) = cfg.list("vdev_tree").and_then(|t| t.lists("children")) else {
        return;
    };
    for c in kids {
        if c.str("type") != Some("indirect") {
            continue;
        }
        let id = c.u64("id").unwrap_or(u64::MAX);
        if id >= 1 << 16 || known(pool, id as usize) {
            continue;
        }
        pool.indirect_cfg.push(super::pool::IndirectCfg {
            id,
            guid: c.u64("guid").unwrap_or(0),
            ashift: c.u64("ashift").unwrap_or(9) as u32,
            asize: c.u64("asize").unwrap_or(0),
            object: c.u64("com.delphix:indirect_object").unwrap_or(0),
            births: c.u64("com.delphix:indirect_births").unwrap_or(0),
            prev: c.u64("com.delphix:prev_indirect_vdev"),
        });
    }
}

/// Reads the mapping of every removed top-level vdev from the MOS and
/// installs it in the pool, so that blocks that still point to the removed
/// vdevs read from where their extents went. A mapping can itself sit on
/// a removed vdev (a vdev removed twice): the others are retried.
pub fn load_indirect(pool: &Pool, mos: &Objset) -> Result<()> {
    let mut todo: Vec<(u64, u64)> = pool
        .indirect_cfg
        .iter()
        .filter(|c| c.object != 0)
        .map(|c| (c.id, c.object))
        .collect();
    while !todo.is_empty() {
        let before = todo.len();
        let mut left = Vec::new();
        let mut last: Option<FsError> = None;
        for (id, obj) in todo {
            match read_mapping(pool, mos, obj) {
                Ok(m) => pool.set_indirect(id, m),
                Err(e) => {
                    last = Some(e);
                    left.push((id, obj));
                }
            }
        }
        if left.len() == before {
            return Err(last.unwrap_or_else(|| corrupt("indirect mapping")));
        }
        todo = left;
    }
    Ok(())
}

fn read_mapping(pool: &Pool, mos: &Objset, obj: u64) -> Result<IndirectMap> {
    let dn = mos.dnode(pool, obj)?;
    if dn.is_free() {
        return Err(corrupt("a removed vdev's mapping object is free"));
    }
    let data = dmu::read_all(pool, &dn, MAX_MAPPING)?;
    IndirectMap::parse(&data, dn.bonus(), dn.be)
}

/// Where a removal, rebuild or expansion stands, from the pool's own
/// records (the object directory and the vdev top-level ZAPs).
#[derive(Clone, Debug, Default)]
pub struct VdevJobs {
    /// Some vdev has a sequential rebuild that is not finished.
    pub rebuilding: bool,
    /// A RAID-Z expansion is reflowing data.
    pub expanding: bool,
}

/// `vdev_rebuild_phys_t.vrp_rebuild_state` values.
const REBUILD_ACTIVE: u64 = 1;

/// Finds unfinished vdev jobs. Rebuild state is a uint64 array in the
/// top-level vdev's ZAP; expansion shows in the vdev config.
pub fn vdev_jobs(pool: &Pool, mos: &Objset) -> VdevJobs {
    let mut jobs = VdevJobs::default();
    for t in pool.tops.iter().flatten() {
        if t.expand.as_ref().is_some_and(|e| e.expanding) {
            jobs.expanding = true;
        }
        let zap = super::space::vdev_top_zap(pool, mos, t.id);
        if zap == 0 {
            continue;
        }
        if let Ok(z) = Zap::open_obj(pool, mos, zap) {
            if let Ok(Some(e)) = z.lookup(b"org.openzfs:vdev_rebuild") {
                if e.values.first() == Some(&REBUILD_ACTIVE) {
                    jobs.rebuilding = true;
                }
            }
        }
    }
    jobs
}

/// Whether the pool's removed vdevs can be written around: every removed
/// vdev that still has data has its mapping loaded (a hole left no data).
pub fn holes_writable(pool: &Pool) -> bool {
    pool.tops.iter().flatten().next().is_some()
        && pool
            .indirect_cfg
            .iter()
            .all(|c| c.object == 0 || pool.indirect_map(c.id).is_some())
}

/// `com.delphix:redacted_datasets` is active on a dataset (a received
/// redacted snapshot): the kernel does not let such a dataset be owned, and
/// neither does this program write it.
pub fn dataset_redacted(pool: &Pool, mos: &Objset, ds_obj: u64) -> bool {
    Zap::open_obj(pool, mos, ds_obj)
        .ok()
        .and_then(|z| z.lookup(b"com.delphix:redacted_datasets").ok().flatten())
        .is_some()
}

/// A stripe column the writer can fill: a disk, or a replacing or spare
/// node whose halves are disks and distributed spares (every half is
/// written, as the kernel does).
pub fn column_writable(v: &super::pool::Vdev) -> bool {
    use super::pool::Vdev;
    match v {
        Vdev::Disk { .. } => true,
        Vdev::Mirror(k) => k
            .iter()
            .all(|h| matches!(h, Vdev::Disk { .. } | Vdev::DraidSpare { .. })),
        _ => false,
    }
}
