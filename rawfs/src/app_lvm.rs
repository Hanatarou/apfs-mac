//! LVM2 in the application: the logical volumes of a volume group are
//! volumes of the start page, and each opens like any other volume with its
//! filesystem inside (read, and written through the data of the volume).
//!
//! A logical volume is named by a virtual path,
//! `lvm2:<vg>/<lv>@<path of the device the scan starts from>`, that
//! `open_volume_source` turns into the logical volume's block device. The
//! engines, the second handles of the preview and extraction, LUKS inside a
//! logical volume, all work on it as on any other path. The physical volumes
//! are looked for the way the companions of other volumes are: the device
//! itself first, then the disks and the files beside it.

use super::*;
use crate::disk::DiskSource;
use crate::vdev_lvm::{PvIn, Vg, assemble, pvs_on, share};
use std::collections::HashMap;

const PREFIX: &str = "lvm2:";

/// Whether `path` names a logical volume (not a file or disk).
pub(super) fn is_lv_path(path: &str) -> bool {
    path.starts_with(PREFIX)
}

fn lv_path(vg: &str, lv: &str, anchor: &str) -> String {
    format!("{PREFIX}{vg}/{lv}@{anchor}")
}

/// (volume group, logical volume, device the scan starts from).
fn split(path: &str) -> Option<(String, String, String)> {
    let rest = path.strip_prefix(PREFIX)?;
    let (names, anchor) = rest.split_once('@')?;
    let (vg, lv) = names.split_once('/')?;
    (!vg.is_empty() && !lv.is_empty() && !anchor.is_empty()).then(|| (vg.to_string(), lv.to_string(), anchor.to_string()))
}

/// The LUKS key that opens the device the physical volumes are on, when
/// they are inside a LUKS container (the key of a logical volume's own
/// encryption is not it).
fn pv_luks(anchor: &str, luks: &Option<LuksKey>) -> Option<LuksKey> {
    luks.clone().filter(|k| k.for_path(anchor).is_some())
}

fn io_of(e: FsError) -> std::io::Error {
    match e {
        FsError::Io(e) => e,
        FsError::WriteRefused(m) => std::io::Error::new(std::io::ErrorKind::Unsupported, m),
        other => std::io::Error::other(other.to_string()),
    }
}

/// The text of an open that the volume group refused (not a missing
/// Administrator right).
pub(super) fn refusal(e: &std::io::Error) -> Option<String> {
    let t = e.to_string();
    (e.kind() == std::io::ErrorKind::Unsupported && t.starts_with("LVM2:")).then_some(t)
}

/// Every physical volume on the devices of `cands`.
fn scan(cands: &[String], luks: &Option<LuksKey>) -> Vec<PvIn> {
    let mut found = Vec::new();
    for c in cands {
        let Ok(src) = open_volume_source(c, false, luks) else { continue };
        found.extend(pvs_on(&share(src), c));
    }
    found
}

/// The physical volumes around `anchor`: with `wide`, on the disks and files
/// beside it too.
fn find_pvs(anchor: &str, luks: &Option<LuksKey>, wide: bool) -> Vec<PvIn> {
    let lk = pv_luks(anchor, luks);
    let cands = if wide { volume_candidates(anchor, &lk) } else { vec![anchor.to_string()] };
    scan(&cands, &lk)
}

/// The volume group `name`, found from `anchor`; opened for writing (its
/// physical volumes, only those of the group) when `rw`.
fn find_vg(anchor: &str, name: &str, rw: bool, luks: &Option<LuksKey>) -> std::io::Result<Vg> {
    let pick = |pvs: Vec<PvIn>| assemble(pvs).into_iter().find(|v| v.name() == name);
    let mut vg = pick(find_pvs(anchor, luks, false));
    // A group the first device does not hold whole: the others are looked for.
    if vg.as_ref().is_none_or(|v| !v.missing_pvs().is_empty())
        && let Some(w) = pick(find_pvs(anchor, luks, true))
    {
        vg = Some(w);
    }
    let mut vg = vg.ok_or_else(|| std::io::Error::other(format!("LVM2: volume group '{name}' was not found")))?;
    if rw {
        if let Some(e) = vg.write_blocker() {
            return Err(io_of(e));
        }
        let lk = pv_luks(anchor, luks);
        vg.reopen(|pv| {
            let s = open_volume_source(&pv.name, true, &lk)?;
            Ok(PvIn { dev: share(s), base: pv.base, name: pv.name.clone() })
        })?;
    }
    Ok(vg)
}

/// The block device of the logical volume `path` names, when it names one.
pub(super) fn open_source(
    path: &str,
    rw: bool,
    luks: &Option<LuksKey>,
) -> Option<std::io::Result<Box<dyn DiskSource>>> {
    let (vg, lv, anchor) = split(path)?;
    Some(find_vg(&anchor, &vg, rw, luks).and_then(|g| {
        let src = g.open_lv(&lv, rw).map_err(io_of)?;
        Ok(Box::new(src) as Box<dyn DiskSource>)
    }))
}

/// The selector rows of the logical volumes of `vg`.
fn lv_rows(vg: &Vg, anchor: &str) -> Vec<Volume> {
    vg.lvs()
        .into_iter()
        .map(|l| {
            let fs = match l.unsupported {
                Some(_) => None,
                None => vg
                    .open_lv(&l.name, false)
                    .ok()
                    .and_then(|s| probe::probe_fs_at(&s, 0))
                    .filter(|k| k != "lvm2" && is_linux_fs(k)),
            };
            Volume {
                path: lv_path(vg.name(), &l.name, anchor),
                partition: 0,
                disk: format!("LVM2 {}", vg.name()),
                name: l.name,
                fs,
                size: Some(l.size),
                removable: false,
                readable: true,
                model: String::new(),
                windows: false,
                win_fs: String::new(),
            }
        })
        .collect()
}

/// Replaces the physical volumes among the selector rows by the logical
/// volumes of their groups (the group at the place of its first volume).
pub(super) fn expand(rows: &mut Vec<Volume>) {
    let pv_rows: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, v)| !v.windows && v.fs.as_deref() == Some("lvm2"))
        .map(|(i, _)| i)
        .collect();
    if pv_rows.is_empty() {
        return;
    }
    // (row, device, offset of the physical volume on it)
    let mut found: Vec<(usize, PvIn)> = Vec::new();
    for &i in &pv_rows {
        let v = &rows[i];
        let Ok(src) = FileSource::open(&v.path) else { continue };
        let base = if v.partition == 0 {
            0
        } else {
            match crate::disk::gpt::scan_partitions(&src).into_iter().find(|p| p.index == v.partition) {
                Some(p) => p.start_offset,
                None => continue,
            }
        };
        found.push((i, PvIn { dev: share(Box::new(src)), base, name: v.path.clone() }));
    }
    let vgs = assemble(found.iter().map(|(_, p)| p.clone()).collect());
    let mut replace: HashMap<usize, Vec<Volume>> = HashMap::new();
    let mut drop_rows: HashSet<usize> = HashSet::new();
    for vg in &vgs {
        let mine: Vec<usize> = found
            .iter()
            .filter(|(_, f)| {
                vg.pvs
                    .iter()
                    .flatten()
                    .any(|p| std::sync::Arc::ptr_eq(&p.dev, &f.dev) && p.base == f.base)
            })
            .map(|(i, _)| *i)
            .collect();
        let Some(&first) = mine.iter().min() else { continue };
        let anchor = rows[first].path.clone();
        let lvs = lv_rows(vg, &anchor);
        if lvs.is_empty() {
            continue;
        }
        replace.insert(first, lvs);
        drop_rows.extend(mine.into_iter().filter(|i| *i != first));
    }
    let old = std::mem::take(rows);
    for (i, v) in old.into_iter().enumerate() {
        if drop_rows.contains(&i) {
            continue;
        }
        match replace.remove(&i) {
            Some(lvs) => rows.extend(lvs),
            None => rows.push(v),
        }
    }
}

impl App {
    /// A physical volume was opened (an image, a partition, the plaintext of
    /// a LUKS container): its volume group's logical volumes join the
    /// selector and the first one with a filesystem opens.
    pub(super) fn open_lvm_pv(&mut self, path: &str, base: u64) {
        if is_lv_path(path) {
            self.status = self.lang.tr("lvm.nested");
            self.push_log(LogKind::Err, self.lang.tr("lvm.nested"));
            return;
        }
        let vgs = assemble(find_pvs(path, &self.luks_key, true));
        let found = vgs
            .into_iter()
            .find(|v| v.pvs.iter().flatten().any(|p| p.name == path && p.base == base));
        let Some(vg) = found else {
            self.status = self.lang.tr("lvm.no_group");
            self.push_log(LogKind::Err, self.lang.tr("lvm.no_group"));
            return;
        };
        let rows = lv_rows(&vg, path);
        let disk = format!("LVM2 {}", vg.name());
        self.volumes.retain(|v| v.disk != disk);
        self.volumes.extend(rows.iter().cloned());
        self.push_log(LogKind::Info, self.say("lvm.found", &[&vg.name(), &rows.len()]));
        let missing = vg.missing_pvs();
        if !missing.is_empty() {
            self.push_log(LogKind::Err, self.say("lvm.partial", &[&missing.join(", ")]));
            if vg.has_redundant_raid() {
                self.push_log(LogKind::Info, self.lang.tr("lvmr.degraded"));
            }
        }
        let Some(pick) = rows.iter().find(|r| r.fs.is_some()).or(rows.first()) else {
            self.status = self.say("lvm.no_lv", &[&vg.name()]);
            self.push_log(LogKind::Err, self.status.clone());
            return;
        };
        self.source_path = pick.path.clone();
        self.partition = 0;
        self.open_source_inner();
    }

    /// A logical volume named by its virtual path (see the module text).
    pub(super) fn open_lv_volume(&mut self, path: &str) {
        let Some((_, _, anchor)) = split(path) else {
            self.status = self.lang.tr("status.no_fs");
            return;
        };
        self.luks_key = self.luks_unlocked.clone().filter(|k| k.for_path(&anchor).is_some());
        let mut kind = match open_volume_source(path, false, &self.luks_key) {
            Ok(s) => probe::probe_fs_at(&*s, 0),
            Err(e) => return self.report_source_error(path, false, &e),
        };
        if kind.as_deref() == Some("luks") {
            // The logical volume is itself encrypted.
            if self.luks_unlocked.as_ref().is_some_and(|k| k.path != path) {
                self.luks_unlocked = None;
            }
            self.luks_key = None;
            match self.luks_enter(path, 0) {
                Some(inner) => kind = inner,
                None => return,
            }
        }
        if kind.is_none() {
            self.status = self.lang.tr("status.no_fs");
            self.push_log(LogKind::Err, self.say("ui.log_no_table", &[&path]));
            return;
        }
        let writable = self.write_mode;
        self.write_reasons.clear();
        self.dispatch_open(path, 0, writable, &kind);
        self.settle_write_open(path, 0, writable, &kind);
    }
}
