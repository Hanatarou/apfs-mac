//! LVM2 as stacked virtual block devices.
//!
//! - this file: the physical volume label (`LABELONE` in the first four
//!   sectors, `pv_header`, data and metadata area descriptors), the circular
//!   text metadata area (mda header, raw locations, CRC with LVM's initial
//!   value `0xf597a6cf`) and the assembly of volume groups from any set of
//!   [`DiskSource`]s (partitions, images, LUKS plaintext, md arrays...);
//! - [`text`]: the text format parser and the model of the volume group;
//! - [`map`]: a logical volume as a [`DiskSource`] (linear, striped, mirror,
//!   raid1, thin, and the layered types below);
//! - [`raid`]: raid0, raid4, raid5, raid6 and raid10 volumes (dm-raid);
//! - [`thin`]: the dm-thin metadata (read only);
//! - [`snap`], [`cache`], [`wcache`] and [`integ`]: old-style snapshots and
//!   their origins (dm-snapshot), `cache` (dm-cache), `writecache`
//!   (dm-writecache) and `integrity` (dm-integrity).
//! - [`vdo`]: dm-vdo volumes (`vdo` / `vdo-pool` segments).
//!
//! The metadata of LVM is never modified: only the data inside the logical
//! volumes is written (see `map` for what a write may do on a thin volume).

use crate::disk::{DiskSource, le32, le64, read_exact_at, write_all_at};
use crate::fs_core::FsError;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex, MutexGuard};

#[path = "vdev_lvm_cache.rs"]
pub mod cache;
#[path = "vdev_lvm_integ.rs"]
pub mod integ;
#[path = "vdev_lvm_map.rs"]
pub mod map;
#[path = "vdev_lvm_raid.rs"]
pub mod raid;
#[path = "vdev_lvm_snap.rs"]
pub mod snap;
#[path = "vdev_lvm_text.rs"]
pub mod text;
#[path = "vdev_lvm_thin.rs"]
pub mod thin;
#[path = "vdev_lvm_wcache.rs"]
pub mod wcache;
#[path = "vdev_lvm_vdo.rs"]
pub mod vdo;

pub use map::LvSource;
use text::VgMeta;

/// A device shared by the logical volumes built over it.
pub type Dev = Arc<Mutex<Box<dyn DiskSource>>>;

/// Makes `src` shareable.
pub fn share(src: Box<dyn DiskSource>) -> Dev {
    Arc::new(Mutex::new(src))
}

fn lock(d: &Dev) -> MutexGuard<'_, Box<dyn DiskSource>> {
    d.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn dev_read(d: &Dev, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
    read_exact_at(&**lock(d), off, buf)
}

pub(crate) fn dev_write(d: &Dev, off: u64, buf: &[u8]) -> std::io::Result<()> {
    write_all_at(&**lock(d), off, buf)
}

pub(crate) fn dev_flush(d: &Dev) -> std::io::Result<()> {
    lock(d).flush()
}

/// LVM's initial CRC value.
pub const INITIAL_CRC: u32 = 0xf597_a6cf;
const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
const MDA_HEADER: usize = 512;
const LABEL_SECTORS: usize = 4;
/// Largest metadata text read (a real one is a few KiB to a few MiB).
const MAX_TEXT: u64 = 16 << 20;
/// Most area descriptors read from one list.
const MAX_AREAS: usize = 8;

/// LVM's `calc_crc`: the reflected CRC-32 polynomial, no final inversion,
/// started from `init`.
pub fn crc(init: u32, data: &[u8]) -> u32 {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    data.iter().fold(init, |c, &b| (c >> 8) ^ t[((c ^ b as u32) & 0xFF) as usize])
}

/// What the label of a physical volume says.
#[derive(Debug, Clone)]
pub struct PvLabel {
    /// UUID without dashes (32 characters).
    pub uuid: String,
    /// Size of the device when the PV was made, in bytes.
    pub size: u64,
    /// (offset, size) of the data areas, from the start of the PV.
    pub data_areas: Vec<(u64, u64)>,
    /// (offset, size) of the metadata areas, from the start of the PV.
    pub meta_areas: Vec<(u64, u64)>,
}

fn areas(sec: &[u8], at: &mut usize) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    while *at + 16 <= sec.len() {
        let (o, s) = (le64(sec, *at), le64(sec, *at + 8));
        *at += 16;
        if o == 0 && s == 0 {
            break;
        }
        if out.len() < MAX_AREAS {
            out.push((o, s));
        }
    }
    out
}

/// Reads the label of the physical volume that starts at `base` of `src`.
/// `None` when there is none (or its CRC is wrong).
pub fn read_label(src: &dyn DiskSource, base: u64) -> Option<PvLabel> {
    let mut buf = [0u8; LABEL_SECTORS * 512];
    read_exact_at(src, base, &mut buf).ok()?;
    for s in 0..LABEL_SECTORS {
        let sec = &buf[s * 512..(s + 1) * 512];
        if &sec[0..8] != b"LABELONE" || le64(sec, 8) != s as u64 || &sec[24..32] != b"LVM2 001" {
            continue;
        }
        if le32(sec, 16) != crc(INITIAL_CRC, &sec[20..]) {
            continue;
        }
        let off = le32(sec, 20) as usize;
        if !(32..=512 - 40).contains(&off) {
            continue;
        }
        let uuid = String::from_utf8_lossy(&sec[off..off + 32]).into_owned();
        let mut at = off + 40;
        let data_areas = areas(sec, &mut at);
        let meta_areas = areas(sec, &mut at);
        return Some(PvLabel { uuid, size: le64(sec, off + 32), data_areas, meta_areas });
    }
    None
}

/// Whether a physical volume starts at `base`.
pub fn is_pv(src: &dyn DiskSource, base: u64) -> bool {
    read_label(src, base).is_some()
}

/// The metadata of the volume group in one metadata area: the committed copy
/// (first raw location) when its CRC is right, else the precommitted one.
fn read_mda(src: &dyn DiskSource, base: u64, area: (u64, u64)) -> Option<VgMeta> {
    let (off, size) = area;
    let start = base.checked_add(off)?;
    let mut h = [0u8; MDA_HEADER];
    read_exact_at(src, start, &mut h).ok()?;
    if le32(&h, 0) != crc(INITIAL_CRC, &h[4..]) || &h[4..20] != MDA_MAGIC || le32(&h, 20) != 1 {
        return None;
    }
    let msize = le64(&h, 32);
    if le64(&h, 24) != off || msize <= MDA_HEADER as u64 || (size != 0 && msize > size) {
        return None;
    }
    for i in 0..2usize {
        let at = 40 + i * 24;
        let (ro, rs, rc, rf) = (le64(&h, at), le64(&h, at + 8), le32(&h, at + 16), le32(&h, at + 20));
        if ro == 0 && rs == 0 {
            break;
        }
        // RAW_LOCN_IGNORED: `pvchange --metadataignore`.
        if rf & 1 != 0 {
            return None;
        }
        if let Some(m) = read_text(src, start, msize, (ro, rs, rc)) {
            return Some(m);
        }
    }
    None
}

/// The text at raw location (`offset`, `size`, `crc`) of the circular
/// buffer that fills the mda after its header.
fn read_text(src: &dyn DiskSource, start: u64, msize: u64, loc: (u64, u64, u32)) -> Option<VgMeta> {
    let (ro, rs, rc) = loc;
    if rs == 0 || rs > MAX_TEXT || rs > msize - MDA_HEADER as u64 || ro < MDA_HEADER as u64 || ro >= msize {
        return None;
    }
    let mut text = vec![0u8; rs as usize];
    // The text wraps to the start of the ring when it runs past the end.
    let first = (msize - ro).min(rs) as usize;
    read_exact_at(src, start.checked_add(ro)?, &mut text[..first]).ok()?;
    if first < text.len() {
        read_exact_at(src, start.checked_add(MDA_HEADER as u64)?, &mut text[first..]).ok()?;
    }
    if crc(INITIAL_CRC, &text) != rc {
        return None;
    }
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    VgMeta::parse(&text[..end]).ok()
}

/// A physical volume found: the source it is on and where it starts.
#[derive(Clone)]
pub struct PvIn {
    /// The device holding it (a partition, an image, a LUKS plaintext...).
    pub dev: Dev,
    /// Offset of the PV inside `dev`.
    pub base: u64,
    /// What to call the device in messages (usually its path).
    pub name: String,
}

/// The physical volumes on `dev`: at its start and at the start of each
/// partition (`name` is what the device is called in messages).
pub fn pvs_on(dev: &Dev, name: &str) -> Vec<PvIn> {
    let offsets: Vec<u64> = {
        let g = lock(dev);
        std::iter::once(0)
            .chain(crate::disk::gpt::scan_partitions(&**g).into_iter().map(|p| p.start_offset))
            .filter(|&o| is_pv(&**g, o))
            .collect()
    };
    offsets
        .into_iter()
        .map(|base| PvIn { dev: dev.clone(), base, name: name.to_string() })
        .collect()
}

/// A volume group assembled from the physical volumes found.
pub struct Vg {
    /// The newest valid copy of the metadata.
    pub meta: VgMeta,
    /// The device of each physical volume of `meta` (none: not found).
    pub pvs: Vec<Option<PvIn>>,
    /// Physical volumes found whose own copy of the metadata is older than
    /// the newest (their writes were missed): the group is not written.
    pub stale: Vec<String>,
    pub(crate) pools: Mutex<Vec<(String, bool, Arc<thin::ThinPool>)>>,
    /// Logical volumes a single open may still build (a damaged text can
    /// make volumes refer to each other without end).
    pub(crate) budget: AtomicU32,
}

/// A logical volume as the user lists it.
#[derive(Debug, Clone)]
pub struct LvInfo {
    /// Name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// "linear", "striped", "mirror", "raid1", "thin" or the type of a raid
    /// volume ("raid5_ls", "raid10"...).
    pub kind: String,
    /// Why this version cannot map it, if it cannot.
    pub unsupported: Option<String>,
}

/// Finds the volume groups among the physical volumes `found`.
pub fn assemble(found: Vec<PvIn>) -> Vec<Vg> {
    struct Cand {
        pv: PvIn,
        uuid: String,
        metas: Vec<VgMeta>,
    }
    let mut cands: Vec<Cand> = Vec::new();
    for pv in found {
        let (label, metas) = {
            let g = lock(&pv.dev);
            let Some(label) = read_label(&**g, pv.base) else { continue };
            let metas: Vec<VgMeta> = label
                .meta_areas
                .iter()
                .filter_map(|a| read_mda(&**g, pv.base, *a))
                .collect();
            (label, metas)
        };
        // The same PV seen twice (a disk and a partition's alias): once.
        if cands.iter().any(|c| c.uuid == label.uuid) {
            continue;
        }
        cands.push(Cand { pv, uuid: label.uuid, metas });
    }
    // The newest copy of each group (by id, or by name when there is none).
    let mut groups: Vec<VgMeta> = Vec::new();
    for m in cands.iter().flat_map(|c| c.metas.iter()) {
        match groups.iter_mut().find(|g| g.id == m.id && g.name == m.name) {
            Some(g) => {
                if m.seqno > g.seqno {
                    *g = m.clone();
                }
            }
            None => groups.push(m.clone()),
        }
    }
    groups
        .into_iter()
        .map(|meta| {
            let mut pvs = Vec::new();
            let mut stale = Vec::new();
            for d in &meta.pvs {
                match cands.iter().find(|c| c.uuid == d.uuid) {
                    Some(c) => {
                        let newest = c
                            .metas
                            .iter()
                            .filter(|m| m.id == meta.id && m.name == meta.name)
                            .map(|m| m.seqno)
                            .max();
                        if newest.is_some_and(|n| n < meta.seqno) {
                            stale.push(d.name.clone());
                        }
                        pvs.push(Some(c.pv.clone()));
                    }
                    None => pvs.push(None),
                }
            }
            Vg { meta, pvs, stale, pools: Mutex::new(Vec::new()), budget: AtomicU32::new(0) }
        })
        .collect()
}

impl Vg {
    /// Replaces the device of every physical volume found by what `f` opens
    /// in its place (the same volumes opened for writing, say). The thin
    /// pools built so far are forgotten.
    pub fn reopen(&mut self, mut f: impl FnMut(&PvIn) -> std::io::Result<PvIn>) -> std::io::Result<()> {
        for p in self.pvs.iter_mut().flatten() {
            *p = f(p)?;
        }
        self.pools.get_mut().unwrap_or_else(|e| e.into_inner()).clear();
        Ok(())
    }

    /// Name of the volume group.
    pub fn name(&self) -> &str {
        &self.meta.name
    }

    /// Names (in the metadata) of the physical volumes not found.
    pub fn missing_pvs(&self) -> Vec<String> {
        self.meta
            .pvs
            .iter()
            .zip(&self.pvs)
            .filter(|(_, d)| d.is_none())
            .map(|(p, _)| p.name.clone())
            .collect()
    }

    /// Whether the group has a raid4, raid5, raid6 or raid10 volume (the
    /// ones read from what remains when a device is missing).
    pub fn has_redundant_raid(&self) -> bool {
        use raid::Flavor;
        self.meta.lvs.iter().flat_map(|l| &l.segments).any(|s| {
            matches!(&s.kind, text::SegKind::RaidN(r) if !matches!(r.flavor, Flavor::Raid0))
        })
    }

    /// The logical volumes the user sees: the visible ones that are data
    /// (not thin pools).
    pub fn lvs(&self) -> Vec<LvInfo> {
        let ext = self.meta.extent_size.saturating_mul(512);
        self.meta
            .lvs
            .iter()
            .filter(|l| {
                l.visible()
                    && !l.segments.iter().any(|s| matches!(s.kind, text::SegKind::ThinPool { .. }) || snap::is_pool(&s.kind)
                            || matches!(s.kind, text::SegKind::VdoPool { .. }))
            })
            .map(|l| LvInfo {
                name: l.name.clone(),
                size: l.extents().saturating_mul(ext),
                kind: map::kind_name(l),
                unsupported: self.unsupported(&l.name, 0, &mut 2048),
            })
            .collect()
    }

    /// Whether `name` is mapped by this version; the type that is not, if not.
    fn unsupported(&self, name: &str, depth: usize, budget: &mut u32) -> Option<String> {
        use text::SegKind as K;
        if depth > map::MAX_NEST || *budget == 0 {
            return Some("nesting".into());
        }
        *budget -= 1;
        let lv = self.meta.lv(name)?;
        for s in &lv.segments {
            let sub: Vec<&String> = match &s.kind {
                K::Striped { areas, .. } => areas.iter().map(|a| &a.0).filter(|n| self.meta.pv(n).is_none()).collect(),
                K::Mirror { legs, .. } => legs.iter().map(|a| &a.0).collect(),
                K::Raid1 { images, .. } => images.iter().collect(),
                K::RaidN(r) => r.images.iter().chain(&r.metas).collect(),
                K::Thin { pool, external_origin, .. } => {
                    let Some(p) = self.meta.lv(pool) else { return Some("thin pool".into()) };
                    let mut v: Vec<&String> = external_origin.iter().collect();
                    for ps in &p.segments {
                        if let K::ThinPool { metadata, data, .. } = &ps.kind {
                            v.push(metadata);
                            v.push(data);
                        } else {
                            return Some("thin pool".into());
                        }
                    }
                    v
                }
                K::Vdo { pool, .. } => match self.vdo_subvolumes(pool) {
                    Some(v) => v,
                    None => return Some("vdo pool".into()),
                },
                K::VdoPool { .. } => return Some("vdo-pool".into()),
                K::Zero | K::Error => Vec::new(),
                K::ThinPool { .. } => return Some("thin-pool".into()),
                K::Snapshot { origin, cow, .. } => vec![origin, cow],
                K::Ext { ty, sec } => {
                    if let Some(u) = self.ext_unsupported(ty, sec, depth, budget) {
                        return Some(u);
                    }
                    Vec::new()
                }
                K::Other(t) => return Some(t.clone()),
            };
            for n in sub {
                if self.meta.lv(n).is_none() {
                    return Some("missing sub-volume".into());
                }
                if let Some(u) = self.unsupported(n, depth + 1, budget) {
                    return Some(u);
                }
            }
        }
        None
    }

    /// The error of a write to a volume group that cannot be written.
    pub(crate) fn write_blocker(&self) -> Option<FsError> {
        let miss = self.missing_pvs();
        if !miss.is_empty() {
            return Some(FsError::WriteRefused(format!(
                "LVM2: the volume group is partial (physical volume {} is missing), so it is not written",
                miss.join(", ")
            )));
        }
        if !self.stale.is_empty() {
            return Some(FsError::WriteRefused(format!(
                "LVM2: physical volume {} holds older metadata than the rest of the group, so it is not written",
                self.stale.join(", ")
            )));
        }
        if self.meta.flags.iter().any(|f| f == "EXPORTED") {
            return Some(FsError::WriteRefused("LVM2: the volume group is exported, so it is not written".into()));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_is_the_reflected_crc32_without_final_inversion() {
        // CRC-32("123456789") = 0xCBF43926 with the usual init and final XOR.
        assert_eq!(crc(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF, 0xCBF4_3926);
        assert_eq!(crc(INITIAL_CRC, b""), INITIAL_CRC);
    }
}
