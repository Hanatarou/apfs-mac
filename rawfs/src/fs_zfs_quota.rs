//! fs_zfs_quota — hard quotas for the writer: what `dsl_dir_tempreserve_space`
//! and `dsl_dataset_check_quota` (dataset `quota`, `refquota`, with the
//! reservations of the tree) and `zfs_id_overquota` (`userquota@`,
//! `groupquota@`, `projectquota@` and their object counts) refuse with
//! EDQUOT. A change that frees space is always let through (the kernel's
//! "netfree"); one that grows what a limit counts beyond the limit is refused.

use std::collections::HashMap;

use super::dsl::{dir_get, dir_prop, refuse};
use super::txg::{DslChange, Os, Tx};
use super::zpl_prop::Prop;
use super::ZfsFs;
use crate::fs_core::{FsError, Result};

fn name_of_dir(fs: &ZfsFs, dir: u64) -> String {
    fs.datasets
        .iter()
        .find(|d| d.dir.obj == dir)
        .map_or_else(|| format!("#{dir}"), |d| d.name.clone())
}

/// A change to the used space of a directory `growth` bytes, rolled up the
/// tree: the quota of every level that has one must hold.
fn check_chain(tx: &Tx, mut dir: u64, mut growth: i64) -> Result<()> {
    let mut guard = 0;
    while dir != 0 && guard < 64 {
        guard += 1;
        if growth <= 0 {
            return Ok(());
        }
        let dd = dir_get(tx, dir)?;
        let g = growth as u64;
        if dd.quota != 0 && dd.used.saturating_add(g) > dd.quota {
            return Err(refuse(format!(
                "zfs: quota of the dataset {} exceeded (the limit is {} bytes)",
                name_of_dir(tx.fs, dir),
                dd.quota
            )));
        }
        // What the parent has to account: the change of max(used, reserved).
        growth = if dd.reserved == 0 {
            growth
        } else {
            let old = dd.used.max(dd.reserved);
            let new = dd.used.saturating_add(g).max(dd.reserved);
            new.wrapping_sub(old) as i64
        };
        dir = dd.parent;
    }
    Ok(())
}

/// The quotas of a dataset's directory and of the tree above it, and its
/// refquota, against what this change adds.
pub fn check_dsl(tx: &Tx, di: usize, ch: &DslChange) -> Result<()> {
    if tx.netfree {
        return Ok(());
    }
    let d = &tx.fs.datasets[di];
    let dir = dir_get(tx, d.dir.obj)?;
    if ch.referenced > 0 {
        if let Some(rq) = dir_prop(tx, &dir, "refquota")? {
            if rq != 0 && d.ds.referenced.saturating_add(ch.referenced as u64) > rq {
                return Err(refuse(format!(
                    "zfs: refquota of the dataset {} exceeded (the limit is {rq} bytes)",
                    d.name
                )));
            }
        }
    }
    let (u, _, _) = ch.dir_head;
    let refres = dir_prop(tx, &dir, "refreservation")?.unwrap_or(0);
    let growth = if refres == 0 {
        u
    } else {
        let old = d.ds.unique.max(refres);
        let new = d.ds.unique.wrapping_add(u as u64).max(refres);
        new.wrapping_sub(old) as i64
    };
    check_chain(tx, d.dir.obj, growth)
}

/// A new reservation: it must fit under the quotas above and the free space
/// of the pool (less its slop).
pub fn check_reservations(tx: &Tx, parent: u64, resv: u64, refres: u64) -> Result<()> {
    let grow = resv.saturating_add(refres);
    if grow == 0 {
        return Ok(());
    }
    check_chain(tx, parent, grow.min(i64::MAX as u64) as i64).map_err(|e| match e {
        FsError::WriteRefused(_) => refuse(format!(
            "zfs: not enough space for the reservation of {grow} bytes"
        )),
        other => other,
    })?;
    let total = tx.space.ms_count << tx.space.ms_shift;
    let slop = (total >> 5).max((total >> 1).min(128 << 20));
    if grow > tx.free_bytes().saturating_sub(slop) {
        return Err(refuse(format!(
            "zfs: not enough space for the reservation of {grow} bytes"
        )));
    }
    Ok(())
}

/// `dsl_fs_ss_limit_check`: the counts of filesystems or snapshots below
/// `dir` and above it must stay within the limits that are set.
pub fn check_limit(tx: &Tx, dir: u64, delta: u64, limit_prop: &str, count_prop: &str) -> Result<()> {
    let mut d = dir;
    let mut guard = 0;
    while d != 0 && guard < 64 {
        guard += 1;
        let dd = dir_get(tx, d)?;
        let dn = tx.dnode(Os::Mos, d)?;
        if !super::dmu::ot_is_zap(dn.ty) {
            break;
        }
        let Some(count) = super::dsl::zlookup(tx, d, count_prop)? else {
            break;
        };
        if let Some(limit) = dir_prop(tx, &dd, limit_prop)? {
            if limit != u64::MAX && count.saturating_add(delta) > limit {
                return Err(refuse(format!(
                    "zfs: the limit of {limit} {} of the dataset {} is reached",
                    if count_prop == super::dsl::FS_COUNT { "datasets" } else { "snapshots" },
                    name_of_dir(tx.fs, d)
                )));
            }
        }
        d = dd.parent;
    }
    Ok(())
}

/// A property of the dataset, from the dataset or the nearest ancestor that
/// has it.
fn inherited(fs: &ZfsFs, di: usize, prop: &str) -> Option<u64> {
    let mut x = Some(di);
    let mut guard = 0;
    while let Some(i) = x {
        if let Some(Prop::Num(v)) = fs.datasets[i].props.get(prop) {
            return Some(*v);
        }
        x = fs.datasets[i].parent;
        guard += 1;
        if guard > 1000 {
            break;
        }
    }
    None
}

/// `zfs_id_overquota` for the changes of one sync: `deltas` are the changes
/// of the user, group and project used-space ZAPs (id in hex, or `obj-` and
/// the id for counts).
pub fn check_user(tx: &Tx, deltas: &[HashMap<String, i64>; 3]) -> Result<()> {
    let Some(di) = tx.ds_index else {
        return Ok(());
    };
    if tx.netfree {
        return Ok(());
    }
    let master = tx.zap_entries(Os::Ds, 1)?;
    let lookup = |name: &str| -> Option<u64> {
        master
            .iter()
            .find(|e| e.name == name.as_bytes())
            .map(|e| e.first())
            .filter(|&o| o != 0)
    };
    let kinds = [("user", USERUSED_OBJ), ("group", GROUPUSED_OBJ), ("project", PROJECTUSED_OBJ)];
    for (k, (kind, used_obj)) in kinds.into_iter().enumerate() {
        for (obj_counts, qname, default) in [
            (false, format!("{kind}quota@"), format!("default{kind}quota")),
            (true, format!("{kind}objquota@"), format!("default{kind}objquota")),
        ] {
            let qobj = lookup(&qname);
            let dflt = inherited(tx.fs, di, &default).filter(|&v| v != 0);
            if qobj.is_none() && dflt.is_none() {
                continue;
            }
            let quotas = match qobj {
                Some(o) => tx.zap_entries(Os::Ds, o)?,
                None => Vec::new(),
            };
            for (key, &delta) in &deltas[k] {
                if delta <= 0 {
                    continue;
                }
                let (is_obj, id) = match key.strip_prefix("obj-") {
                    Some(r) => (true, r),
                    None => (false, key.as_str()),
                };
                if is_obj != obj_counts {
                    continue;
                }
                let limit = quotas
                    .iter()
                    .find(|e| e.name == id.as_bytes())
                    .map(|e| e.first())
                    .or(dflt)
                    .filter(|&q| q != 0);
                let Some(limit) = limit else { continue };
                let used = tx
                    .zap_entries(Os::Ds, used_obj)?
                    .iter()
                    .find(|e| e.name == key.as_bytes())
                    .map_or(0, |e| e.first());
                if used.saturating_add(delta as u64) > limit {
                    return Err(refuse(if is_obj {
                        format!("zfs: object quota exceeded for {kind} id {id} (the limit is {limit} objects)")
                    } else {
                        format!("zfs: quota exceeded for {kind} id {id} (the limit is {limit} bytes)")
                    }));
                }
            }
        }
    }
    Ok(())
}

const USERUSED_OBJ: u64 = super::txg::USERUSED;
const GROUPUSED_OBJ: u64 = super::txg::GROUPUSED;
const PROJECTUSED_OBJ: u64 = super::txg::PROJECTUSED;
