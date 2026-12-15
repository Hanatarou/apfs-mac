//! Linux software RAID (md) in the application: finding the members of an
//! array, putting them together as one source (`vdev_md::MdArray`) that the
//! rest of the program opens like any other device (a file system, a LUKS
//! container or a partition table inside), and showing the array in the
//! volume list and the volume information.
//!
//! An assembled array has a name of its own, `mdraid:<uuid>`, that stands in
//! for a path wherever the program opens a source (`open_volume_source`):
//! the members that make it are kept in a registry, so a second handle
//! (preview, extraction, a task) assembles the same array again from them.

use super::*;
use crate::disk::DiskSource;
use crate::vdev_md::array::{ArrayInfo, MemberState};
use crate::vdev_md::{self, MdArray, MdSuper, MemberInput};
use std::sync::{Mutex, MutexGuard};

/// What a path that names an assembled array starts with.
pub(super) const PREFIX: &str = "mdraid:";
/// Arrays inside arrays: how many levels are followed.
const MAX_NEST: usize = 4;

/// One device that is part of an array: a part of a source, or (for an array
/// built on other arrays) an assembled array.
#[derive(Clone, Debug)]
struct Spec {
    path: String,
    offset: u64,
    size: u64,
}

struct Entry {
    key: String,
    specs: Vec<Spec>,
    info: Option<ArrayInfo>,
}

static REGISTRY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

fn registry() -> MutexGuard<'static, Vec<Entry>> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether `path` names an assembled array.
pub(super) fn is_array_path(path: &str) -> bool {
    path.starts_with(PREFIX)
}

/// Opens `path`: a file or device, or an assembled array (read-write when
/// `rw`; an array that cannot be written is an error then).
pub(super) fn open_raw(path: &str, rw: bool) -> std::io::Result<Box<dyn DiskSource>> {
    if !is_array_path(path) {
        return Ok(if rw {
            Box::new(FileSource::open_rw(path)?)
        } else {
            Box::new(FileSource::open(path)?)
        });
    }
    let specs = registry()
        .iter()
        .find(|e| e.key == path)
        .map(|e| e.specs.clone())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "the array is not assembled"))?;
    let arr = assemble(&specs, rw).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(Box::new(arr))
}

/// Puts the devices of `specs` together. A device that cannot be opened for
/// reading is a missing member; for writing it is an error.
fn assemble(specs: &[Spec], rw: bool) -> FsResult<MdArray> {
    let mut inputs = Vec::new();
    for s in specs {
        let src = match open_raw(&s.path, rw) {
            Ok(src) => src,
            Err(e) if rw => return Err(FsError::Io(e)),
            Err(_) => continue,
        };
        let Some(sb) = vdev_md::find_super(&*src, s.offset, s.size) else { continue };
        inputs.push(MemberInput {
            src,
            offset: s.offset,
            size: s.size,
            sb,
            label: s.path.clone(),
        });
    }
    MdArray::assemble(inputs, rw)
}

/// An array found on the devices: its members.
struct Group {
    sb: MdSuper,
    specs: Vec<Spec>,
}

/// Where a member is: the whole of the source or one of its partitions.
fn extent(src: &dyn DiskSource, base: u64, parts: &[Partition]) -> Option<u64> {
    if let Some(p) = parts.iter().find(|p| p.start_offset == base) {
        return Some(p.size_bytes);
    }
    src.size().ok().and_then(|n| n.checked_sub(base)).filter(|&n| n > 0)
}

/// Every md array found on `path` and the devices and files around it,
/// grouped by the array's UUID.
fn scan_groups(path: &str, base: u64) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut add = |cand: &str, offset: u64, size: u64, sb: MdSuper| {
        let spec = Spec { path: cand.to_string(), offset, size };
        match groups.iter_mut().find(|g| g.sb.uuid == sb.uuid) {
            Some(g) => {
                if !g.specs.iter().any(|s| s.path == spec.path && s.offset == spec.offset) {
                    g.specs.push(spec);
                }
            }
            None => groups.push(Group { sb, specs: vec![spec] }),
        }
    };
    // The one the user chose comes first.
    if let Ok(src) = FileSource::open(path) {
        let parts = crate::disk::gpt::scan_partitions(&src);
        if let Some(size) = extent(&src, base, &parts) {
            if let Some(sb) = vdev_md::find_super(&src, base, size) {
                add(path, base, size, sb);
            }
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for cand in member_candidates(path) {
        if seen.contains(&cand) {
            continue;
        }
        seen.push(cand.clone());
        let Ok(src) = FileSource::open(&cand) else { continue };
        let mut found = false;
        for p in crate::disk::gpt::scan_partitions(&src) {
            if let Some(sb) = vdev_md::find_super(&src, p.start_offset, p.size_bytes) {
                add(&cand, p.start_offset, p.size_bytes, sb);
                found = true;
            }
        }
        if !found {
            if let Some(sb) = src.size().ok().and_then(|n| vdev_md::find_super(&src, 0, n)) {
                let n = src.size().unwrap_or(0);
                add(&cand, 0, n, sb);
            }
        }
    }
    groups
}

/// Records the array made of `specs` and assembles it for reading.
fn register(uuid: &[u8; 16], specs: &[Spec]) -> (String, FsResult<MdArray>) {
    let key = format!("{PREFIX}{}", hex(uuid));
    let arr = assemble(specs, false);
    let info = arr.as_ref().ok().map(|a| a.info().clone());
    let mut reg = registry();
    reg.retain(|e| e.key != key);
    reg.push(Entry { key: key.clone(), specs: specs.to_vec(), info });
    (key, arr)
}

/// Why the array `key` is not written (`None`: it can be). An array built on
/// arrays can be written only when they all can.
fn write_block_of(key: &str, depth: usize) -> Option<String> {
    let (own, specs) = {
        let reg = registry();
        let e = reg.iter().find(|e| e.key == key)?;
        (e.info.as_ref().and_then(|i| i.write_block.clone()), e.specs.clone())
    };
    if own.is_some() || depth > MAX_NEST {
        return own;
    }
    specs
        .iter()
        .filter(|s| is_array_path(&s.path))
        .find_map(|s| write_block_of(&s.path, depth + 1))
}

/// The kind of what an assembled array holds, and where it starts: a file
/// system (or a LUKS container) at the start, or the one Linux partition of
/// a partition table inside.
fn inner_kind(arr: &dyn DiskSource) -> (Option<String>, u64) {
    if let Some(k) = probe::probe_fs_at(arr, 0) {
        return (Some(k), 0);
    }
    let linux: Vec<_> = crate::disk::gpt::scan_partitions(arr)
        .into_iter()
        .filter(|p| p.fs_guess.as_deref().is_some_and(|k| k != "mdraid" && is_linux_fs(k)))
        .collect();
    match linux.as_slice() {
        [p] => (p.fs_guess.clone(), p.start_offset),
        _ => (None, 0),
    }
}

/// Used by the probe of a volume: a partition (or the start of the source)
/// that is a member of an md array is `mdraid` whatever else it looks like
/// (a 0.90 or 1.0 member starts with the data of the array).
pub(super) fn probe_override(
    src: &FileSource,
    base: u64,
    parts: &[Partition],
    kind: &mut Option<String>,
) {
    if let Some(size) = extent(src, base, parts) {
        if vdev_md::is_member(src, base, Some(size)) {
            *kind = Some("mdraid".to_string());
        }
    }
}

impl App {
    /// An md array member at `base` of `path`: finds the other members,
    /// assembles the array and returns the name that stands for it, where
    /// the volume inside starts and its kind. `None`: the status says why not.
    pub(super) fn md_enter(&mut self, path: &str, base: u64) -> Option<(String, u64, Option<String>)> {
        let groups = scan_groups(path, base);
        let Some(first) = groups
            .iter()
            .position(|g| g.specs.iter().any(|s| s.path == path && s.offset == base))
        else {
            self.status = self.lang.tr("raid.not_member");
            self.push_log(LogKind::Err, self.say("ui.log_no_table", &[&path]));
            return None;
        };
        let mut specs = groups[first].specs.clone();
        let mut uuid = groups[first].sb.uuid;
        let mut expected = groups[first].sb.raid_disks as usize;
        let mut arrays_seen = vec![uuid];
        for level in 0..=MAX_NEST {
            let (key, arr) = register(&uuid, &specs);
            let arr = match arr {
                Ok(a) => a,
                Err(e) => {
                    if specs.len() < expected {
                        MISSING.with(|m| m.set(true));
                    }
                    self.report_open_error("open md array", "md", &e);
                    return None;
                }
            };
            let info = arr.info().clone();
            let found = info.members.iter().filter(|m| m.state == MemberState::Active).count();
            crate::applog::info(&format!(
                "md array assembled: {} {}, {} of {} device(s)",
                info.level.name(),
                info.format.name(),
                found,
                info.raid_disks
            ));
            self.push_log(
                LogKind::Ok,
                self.say(
                    "raid.log_array",
                    &[&info.level.name(), &info.short_name(), &found, &info.raid_disks],
                ),
            );
            let size = info.size;
            // An array inside another array (RAID10 as a RAID0 of RAID1s):
            // this one is a member of the next.
            match vdev_md::find_super(&arr, 0, size) {
                Some(next) if level < MAX_NEST && !arrays_seen.contains(&next.uuid) => {
                    arrays_seen.push(next.uuid);
                    let mut members: Vec<Spec> = groups
                        .iter()
                        .find(|g| g.sb.uuid == next.uuid)
                        .map(|g| g.specs.clone())
                        .unwrap_or_default();
                    members.push(Spec { path: key.clone(), offset: 0, size });
                    // The other arrays that are members of the same one.
                    for g in groups.iter().filter(|g| g.sb.uuid != uuid && g.sb.uuid != next.uuid) {
                        let (k2, a2) = register(&g.sb.uuid, &g.specs);
                        let Ok(a2) = a2 else { continue };
                        let n2 = a2.info().size;
                        if vdev_md::find_super(&a2, 0, n2).is_some_and(|s| s.uuid == next.uuid) {
                            members.push(Spec { path: k2, offset: 0, size: n2 });
                        }
                    }
                    expected = next.raid_disks as usize;
                    uuid = next.uuid;
                    specs = members;
                    continue;
                }
                _ => {}
            }
            let (kind, start) = inner_kind(&arr);
            let Some(kind) = kind else {
                self.status = self.lang.tr("status.no_fs");
                self.push_log(LogKind::Err, self.say("ui.log_no_table", &[&path]));
                return None;
            };
            if kind == "mdraid" {
                self.status = self.lang.tr("raid.nested");
                self.push_log(LogKind::Err, self.lang.tr("raid.nested"));
                return None;
            }
            return Some((key, start, Some(kind)));
        }
        None
    }

    /// Whether the array behind `path` (if it is one) accepts writes. When it
    /// does not, the volume stays read-only and the reason is kept.
    pub(super) fn md_can_write(&mut self, path: &str) -> bool {
        if !is_array_path(path) {
            return true;
        }
        let Some(why) = write_block_of(path, 0) else { return true };
        self.write_mode = false;
        self.write_reasons = vec![why];
        self.write_refused = Some(self.write_reasons.join("\n"));
        self.ro_reason = self.write_refused.clone();
        false
    }
}

/// The names of the devices an assembled array is made of, for the
/// "Devices" line of the volume information.
pub(super) fn device_names(path: &str) -> Option<Vec<String>> {
    let reg = registry();
    let info = reg.iter().find(|e| e.key == path)?.info.as_ref()?;
    let leaf = |p: &str| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string();
    let mut names: Vec<(usize, String)> = info
        .members
        .iter()
        .filter(|m| m.state == MemberState::Active)
        .map(|m| (m.slot.unwrap_or(usize::MAX), leaf(&m.label)))
        .collect();
    names.sort();
    Some(names.into_iter().map(|(_, n)| n).collect())
}

/// The rows the volume information adds for an assembled array.
pub(super) fn info_rows(lang: &Lang, path: &str) -> Vec<(String, String)> {
    let reg = registry();
    let Some(info) = reg.iter().find(|e| e.key == path).and_then(|e| e.info.as_ref()) else {
        return Vec::new();
    };
    let leaf = |p: &str| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string();
    let mut level = info.level.name().to_string();
    if !info.layout.is_empty() {
        level = format!("{level} {}", info.layout);
    }
    let line = if info.chunk_kib > 0 {
        fill(lang, "raid.array_line", &[&level, &info.chunk_kib, &info.format.name()])
    } else {
        fill(lang, "raid.array_line_nochunk", &[&level, &info.format.name()])
    };
    let mut members: Vec<String> = info
        .members
        .iter()
        .map(|m| {
            let name = leaf(&m.label);
            match (m.state, m.slot) {
                (MemberState::Active, Some(s)) => fill(lang, "raid.member_active", &[&name, &s]),
                (MemberState::Stale, _) => fill(lang, "raid.member_stale", &[&name]),
                (MemberState::Rebuilding, _) => fill(lang, "raid.member_rebuilding", &[&name]),
                (MemberState::Faulty, _) => fill(lang, "raid.member_faulty", &[&name]),
                _ => fill(lang, "raid.member_spare", &[&name]),
            }
        })
        .collect();
    members.sort();
    let state = match write_block_of_info(info) {
        None => lang.tr("raid.state_ok"),
        Some(why) => fill(lang, "raid.state_blocked", &[&lang.shown(&why)]),
    };
    vec![
        (lang.tr("raid.row_array"), line),
        (
            lang.tr("raid.row_members"),
            fill(lang, "raid.members_line", &[&info.present, &info.raid_disks, &members.join(", ")]),
        ),
        (lang.tr("raid.row_uuid"), info.uuid_text.clone()),
        (lang.tr("raid.row_state"), state),
    ]
}

fn write_block_of_info(info: &ArrayInfo) -> Option<String> {
    info.write_block.clone()
}

/// The size an array of one of the levels with a size in its superblock has.
fn array_size(sb: &MdSuper) -> Option<u64> {
    use crate::vdev_md::Level;
    let n = sb.raid_disks as u64;
    Some(match sb.level? {
        Level::Raid1 => sb.dev_sectors.checked_mul(512)?,
        Level::Raid4 | Level::Raid5 | Level::Raid6 => {
            let l = sb.level?;
            if n <= l.parity() as u64 || !sb.chunk_sectors.is_power_of_two() {
                return None;
            }
            vdev_md::geom::raid5_size(l, sb.dev_sectors, sb.chunk_sectors, n)
        }
        Level::Raid10 => vdev_md::geom::R10Geo::new(sb.layout, n, sb.chunk_sectors, sb.dev_sectors)?.size(),
        _ => return None,
    })
}

/// The volume list shows an array once, whatever the number of its members
/// found on the disks: the first member stands for it, with the array's
/// name, level and how many of its devices were found.
pub(super) fn decorate_volumes(vols: &mut Vec<Volume>) {
    let mut seen: Vec<([u8; 16], usize, usize)> = Vec::new();
    let mut drop_rows: Vec<usize> = Vec::new();
    let mut heads: Vec<(usize, MdSuper)> = Vec::new();
    for (i, v) in vols.iter().enumerate() {
        if v.fs.as_deref() != Some("mdraid") {
            continue;
        }
        let Ok(src) = FileSource::open(&v.path) else { continue };
        let parts = crate::disk::gpt::scan_partitions(&src);
        let base = if v.partition > 0 {
            match parts.iter().find(|p| p.index == v.partition) {
                Some(p) => p.start_offset,
                None => continue,
            }
        } else {
            0
        };
        let Some(size) = extent(&src, base, &parts) else { continue };
        let Some(sb) = vdev_md::find_super(&src, base, size) else { continue };
        match seen.iter_mut().find(|s| s.0 == sb.uuid) {
            Some(s) => {
                s.2 += 1;
                drop_rows.push(i);
            }
            None => {
                seen.push((sb.uuid, heads.len(), 1));
                heads.push((i, sb));
            }
        }
    }
    for (_, h, found) in &seen {
        let (row, sb) = &heads[*h];
        let level = sb.level.map(|l| l.name()).unwrap_or("md");
        let name = sb.name.rsplit_once(':').map(|(_, n)| n).unwrap_or(&sb.name);
        let name = if name.is_empty() { "md" } else { name };
        let v = &mut vols[*row];
        v.name = format!("{name} · {level} · {found}/{}", sb.raid_disks);
        if let Some(n) = array_size(sb) {
            v.size = Some(n);
        }
    }
    let mut i = 0;
    vols.retain(|_| {
        let keep = !drop_rows.contains(&i);
        i += 1;
        keep
    });
}
