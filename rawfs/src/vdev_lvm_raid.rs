//! LVM2 `raid0`, `raid4`, `raid5`, `raid6` and `raid10` logical volumes
//! (the dm-raid target): the segment types, the dm-raid superblock of the
//! `_rmeta_` volumes and the logical volume as one block device.
//!
//! The placement of the data is the one of the kernel's `raid0.c`,
//! `raid5.c` and `raid10.c`, shared with the md engine
//! ([`crate::vdev_md::geom`]); what dm-raid adds is where the facts live:
//!
//! - the segment type names the layout (`raid5_ls`, `raid6_nr`,
//!   `raid10_offset`...), the `stripe_size` the chunk, `data_copies` the
//!   copies of raid10, `data_offset` the reshape space of the images;
//! - the dm-raid superblock (`DmRd`) at the start of each `_rmeta_` volume
//!   is what the kernel trusts for the level, the layout and the chunk (a
//!   `raid4` is level 4 with the parity last on kernels 4.8 to 4.x and level
//!   5 `PARITY_0` on the others; only the superblock says which), for the
//!   devices that failed, are out of date or are being rebuilt, and for the
//!   synchronisation state; the write-intent bitmap is at byte 4096.
//!
//! Reads work with devices missing or failed as far as the redundancy goes
//! (one device for raid4/5, two for raid6, a copy for raid10) and rebuild
//! the data from the other devices and P or Q. Writes are accepted only by
//! a volume that is whole, in sync and clean, and never touch a superblock,
//! the bitmap or any LVM metadata:
//!
//! - raid0 and raid10: the data goes to the chunk (every copy of it);
//! - raid4/5/6: for each stripe the columns the write touches are read, the
//!   new data laid over them, P (and Q) computed again over the same
//!   columns, then the data chunks and after them the parity written. The
//!   window of a power cut between the data and the parity is the one of
//!   Linux md without a journal; the kernel closes it with the write-intent
//!   bitmap, which this program leaves alone, as it does with the raid1
//!   bitmap.

use super::map::Area;
use super::text::{Section, bad};
use super::{LvSource, Vg, share};
use crate::disk::{DiskSource, le32, le64};
use crate::fs_core::{FsError, Result};
use crate::vdev_md::Level;
use crate::vdev_md::geom::{self, R10Geo, Raid5Pos, Zone, alg};
use std::io;
use std::sync::Mutex;

/// dm-raid superblock magic ("DmRd").
const RAID_MAGIC: u32 = 0x6452_6D44;
/// `FEATURE_FLAG_SUPPORTS_V190`: the extended superblock.
const FEATURE_V190: u32 = 1;
/// `SB_FLAG_RESHAPE_ACTIVE`.
const SB_RESHAPE_ACTIVE: u32 = 1;
/// How much of the superblock is read (it ends at byte 148).
const SB_READ: usize = 160;
/// Where the write-intent bitmap starts inside an `_rmeta_` volume.
const BITMAP_AT: u64 = 4096;
/// The bitmap's own superblock and where its bits start after it.
const BITMAP_SB: usize = 256;
const BITMAP_MAGIC: u32 = 0x6d74_6962;
/// Largest chunk accepted, in sectors (1 GiB).
const MAX_CHUNK_SECTORS: u64 = 1 << 21;
/// Most bytes of bitmap bits examined.
const BITMAP_SCAN_CAP: u64 = 64 << 20;
/// Bytes of a chunk handled at a time by a rebuild or a parity update.
const WIN: u64 = 256 * 1024;
/// `RAID10_OFFSET` and `RAID10_USE_FAR_SETS` of dm-raid.c.
const R10_OFFSET: u32 = 1 << 16;
const R10_FAR_SETS: u32 = 1 << 18;
/// Devices of a dm-raid set (`MAX_RAID_DEVICES`).
const MAX_DEVICES: usize = 253;

/// The copies of a raid10 volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `raid10`, `raid10_near`.
    Near,
    /// `raid10_far`.
    Far,
    /// `raid10_offset`.
    Offset,
}

/// What a raid segment type means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// `raid0`, `raid0_meta`.
    Raid0,
    /// `raid4`: one dedicated parity device.
    Raid4,
    /// `raid5*`: the `ALGORITHM_*` of raid5.h.
    Raid5(u32),
    /// `raid6*`: the `ALGORITHM_*` of raid5.h.
    Raid6(u32),
    /// `raid10*`.
    Raid10(Format),
}

/// The flavor of the segment type `ty`; `None` for any other type.
pub fn classify(ty: &str) -> Option<Flavor> {
    Some(match ty {
        "raid0" | "raid0_meta" => Flavor::Raid0,
        "raid4" => Flavor::Raid4,
        "raid5" | "raid5_ls" => Flavor::Raid5(alg::LEFT_SYMMETRIC),
        "raid5_la" => Flavor::Raid5(alg::LEFT_ASYMMETRIC),
        "raid5_rs" => Flavor::Raid5(alg::RIGHT_SYMMETRIC),
        "raid5_ra" => Flavor::Raid5(alg::RIGHT_ASYMMETRIC),
        "raid5_n" => Flavor::Raid5(alg::PARITY_N),
        "raid5_0" => Flavor::Raid5(alg::PARITY_0),
        "raid6" | "raid6_zr" => Flavor::Raid6(alg::ROTATING_ZERO_RESTART),
        "raid6_nr" => Flavor::Raid6(alg::ROTATING_N_RESTART),
        "raid6_nc" => Flavor::Raid6(alg::ROTATING_N_CONTINUE),
        "raid6_ls_6" => Flavor::Raid6(alg::LEFT_SYMMETRIC_6),
        "raid6_rs_6" => Flavor::Raid6(alg::RIGHT_SYMMETRIC_6),
        "raid6_la_6" => Flavor::Raid6(alg::LEFT_ASYMMETRIC_6),
        "raid6_ra_6" => Flavor::Raid6(alg::RIGHT_ASYMMETRIC_6),
        "raid6_n_6" => Flavor::Raid6(alg::PARITY_N),
        "raid6_0_6" => Flavor::Raid6(alg::PARITY_0_6),
        "raid10" | "raid10_near" => Flavor::Raid10(Format::Near),
        "raid10_far" => Flavor::Raid10(Format::Far),
        "raid10_offset" => Flavor::Raid10(Format::Offset),
        _ => return None,
    })
}

/// A raid segment as the metadata text lists it.
#[derive(Debug, Clone)]
pub struct RaidSeg {
    /// The segment type as written (`raid5_ls`).
    pub ty: String,
    /// What it means.
    pub flavor: Flavor,
    /// `stripe_size`: the chunk, in sectors.
    pub chunk_sectors: u64,
    /// Copies of each chunk (raid10).
    pub copies: u64,
    /// `data_offset` when the text has it (0 is "the kernel is told 0"):
    /// sectors before the data in each image.
    pub data_offset: Option<u64>,
    /// The `_rimage_` volumes, by device.
    pub images: Vec<String>,
    /// The `_rmeta_` volumes, by device (none for plain raid0).
    pub metas: Vec<String>,
}

impl RaidSeg {
    /// Fewest devices dm-raid accepts for the flavor.
    fn min_devices(flavor: Flavor) -> usize {
        match flavor {
            Flavor::Raid6(_) => 4,
            _ => 2,
        }
    }

    /// Reads the segment `s` of type `ty`.
    pub(crate) fn parse(s: &Section, ty: &str, flavor: Flavor) -> Result<RaidSeg> {
        let mut images = Vec::new();
        let mut metas = Vec::new();
        // A plain raid0 lists its images as `raid0_lvs`, the others `raids`.
        let mut names = s.strs("raids");
        if names.is_empty() {
            names = s.strs("raid0_lvs");
        }
        for n in names {
            if n.contains("_rmeta_") {
                metas.push(n);
            } else {
                images.push(n);
            }
        }
        if images.len() < Self::min_devices(flavor) || images.len() > MAX_DEVICES {
            return Err(bad(format!("{ty} segment with {} images", images.len())));
        }
        if ["device_count", "stripe_count"].iter().any(|k| s.int(k).is_some_and(|c| c != images.len() as u64)) {
            return Err(bad("device_count does not match the images"));
        }
        if !metas.is_empty() && metas.len() != images.len() {
            return Err(bad("the metadata volumes do not match the images"));
        }
        let chunk_sectors = s.int("stripe_size").unwrap_or(0);
        if chunk_sectors == 0 || chunk_sectors > MAX_CHUNK_SECTORS {
            return Err(bad(format!("{ty} segment without a usable stripe_size")));
        }
        let copies = match flavor {
            Flavor::Raid10(_) => {
                let c = s.int("data_copies").unwrap_or(2);
                if c < 2 || c > images.len() as u64 {
                    return Err(bad("raid10 data_copies out of range"));
                }
                c
            }
            _ => 1,
        };
        let data_offset = s.int("data_offset");
        if data_offset.is_some_and(|d| d > 1 << 40) {
            return Err(bad("data_offset out of range"));
        }
        Ok(RaidSeg { ty: ty.to_string(), flavor, chunk_sectors, copies, data_offset, images, metas })
    }
}

/// What the dm-raid superblock of a device says.
struct Sb {
    v190: bool,
    num_devices: u32,
    position: u32,
    events: u64,
    failed: [u64; 4],
    /// `disk_recovery_offset`: `u64::MAX` when the device is in sync.
    recovery: u64,
    /// `array_resync_offset`: `u64::MAX` when the array is in sync.
    resync: u64,
    level: u32,
    layout: u32,
    chunk_sectors: u32,
    reshaping: bool,
    data_offset: u64,
}

impl Sb {
    fn parse(b: &[u8]) -> Option<Sb> {
        if b.len() < SB_READ || le32(b, 0) != RAID_MAGIC {
            return None;
        }
        let compat = le32(b, 4);
        let v190 = compat & FEATURE_V190 != 0;
        let mut failed = [le64(b, 24), 0, 0, 0];
        if v190 {
            for (k, f) in failed.iter_mut().enumerate().skip(1) {
                *f = le64(b, 120 + (k - 1) * 8);
            }
        }
        Some(Sb {
            v190,
            num_devices: le32(b, 8),
            position: le32(b, 12),
            events: le64(b, 16),
            failed,
            recovery: le64(b, 32),
            resync: le64(b, 40),
            level: le32(b, 48),
            layout: le32(b, 52),
            chunk_sectors: le32(b, 56),
            reshaping: v190 && (le32(b, 60) & SB_RESHAPE_ACTIVE != 0 || le64(b, 64) != u64::MAX),
            data_offset: if v190 { le64(b, 96) } else { 0 },
        })
    }

    fn marks_failed(&self, i: usize) -> bool {
        let p = if (self.position as usize) < 256 { self.position as usize } else { i };
        (self.failed[p / 64] >> (p % 64)) & 1 == 1
    }
}

/// The placement of the data.
enum Geo {
    Raid0(Vec<Zone>),
    Parity { level: Level, layout: u32 },
    Raid10(R10Geo),
}

/// A raid volume as one device (one segment of a logical volume).
pub(super) struct RaidMap {
    name: String,
    geo: Geo,
    imgs: Vec<Area>,
    /// Devices not to be read: failed, out of date or being rebuilt.
    failed: Vec<bool>,
    /// Bytes of a chunk.
    chunk: u64,
    /// Why the volume is not written (the whole error text), if it is not.
    write_block: Option<String>,
    lock: Mutex<()>,
}

fn refusal(e: String) -> FsError {
    FsError::WriteRefused(e)
}

fn corrupt(e: String) -> FsError {
    FsError::Corrupt(e)
}

fn pending(name: &str) -> FsError {
    FsError::Unsupported(format!(
        "LVM2: raid volume '{name}' has a conversion or reshape in progress (its raid superblock records it), which is not supported"
    ))
}

fn invalid(name: &str) -> FsError {
    corrupt(format!("LVM2: raid volume '{name}' has a stripe size or layout that is not valid"))
}

/// The layout word of the kernel for a raid10 volume.
fn raid10_layout(format: Format, copies: u64) -> u32 {
    let c = copies as u32;
    match format {
        Format::Near => (1 << 8) | c,
        Format::Offset => (c << 8) | 1 | R10_OFFSET | R10_FAR_SETS,
        Format::Far => (c << 8) | 1 | R10_FAR_SETS,
    }
}

/// The md level of a superblock's level number.
fn md_level(n: u32) -> Option<Level> {
    match n {
        0 => Some(Level::Raid0),
        4 => Some(Level::Raid4),
        5 => Some(Level::Raid5),
        6 => Some(Level::Raid6),
        10 => Some(Level::Raid10),
        _ => None,
    }
}

/// Whether the write-intent bitmap of an `_rmeta_` volume says that
/// something is out of sync (dirty bits, an out of date bitmap) or cannot be
/// read. A volume without a bitmap is clean.
fn bitmap_unsafe(meta: &LvSource, events: u64) -> bool {
    let size = meta.size().unwrap_or(0);
    if size < BITMAP_AT + BITMAP_SB as u64 {
        return false;
    }
    let mut head = [0u8; BITMAP_SB];
    if crate::disk::read_exact_at(meta, BITMAP_AT, &mut head).is_err() {
        return true;
    }
    if le32(&head, 0) != BITMAP_MAGIC {
        return false;
    }
    let version = le32(&head, 4);
    if !(3..=4).contains(&version) {
        // A cluster or lockless bitmap: not understood, so not written.
        return true;
    }
    if le32(&head, 48) & 7 != 0 || le64(&head, 24) < events {
        return true;
    }
    let chunk_bytes = le32(&head, 52) as u64;
    if chunk_bytes < 512 || !chunk_bytes.is_multiple_of(512) {
        return true;
    }
    let chunks = le64(&head, 40).div_ceil(chunk_bytes / 512);
    let bytes = chunks.div_ceil(8);
    let room = size - BITMAP_AT - BITMAP_SB as u64;
    if bytes > room || bytes > BITMAP_SCAN_CAP {
        return true;
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    while done < bytes {
        let n = (bytes - done).min(buf.len() as u64) as usize;
        if crate::disk::read_exact_at(meta, BITMAP_AT + BITMAP_SB as u64 + done, &mut buf[..n]).is_err() {
            return true;
        }
        let last = done + n as u64 == bytes && !chunks.is_multiple_of(8);
        for (i, b) in buf[..n].iter().enumerate() {
            let mut v = *b;
            if last && i == n - 1 {
                v &= (1u8 << (chunks % 8)) - 1;
            }
            if v != 0 {
                return true;
            }
        }
        done += n as u64;
    }
    false
}

impl Vg {
    /// The raid segment `r` of the logical volume `name` (`len` bytes at
    /// extent `start`) as one device. With `writable` the volume must be
    /// whole, in sync and clean, or `FsError::WriteRefused` says why.
    pub(super) fn build_raid(&self, name: &str, start: u64, len: u64, r: &RaidSeg, writable: bool, depth: usize) -> Result<RaidMap> {
        if start != 0 {
            return Err(corrupt(format!("LVM2: the raid segment of '{name}' does not start at the first extent")));
        }
        let n = r.images.len();
        // The superblocks of the _rmeta_ volumes.
        let mut metas: Vec<Option<LvSource>> = Vec::new();
        let mut sbs: Vec<Option<Sb>> = Vec::new();
        for i in 0..n {
            let src = r.metas.get(i).and_then(|m| self.build(m, false, depth + 1).ok());
            let sb = src.as_ref().and_then(|s| {
                let mut b = [0u8; SB_READ];
                crate::disk::read_exact_at(s, 0, &mut b).ok()?;
                Sb::parse(&b)
            });
            metas.push(src);
            sbs.push(sb);
        }
        let newest = sbs.iter().flatten().map(|s| s.events).max();
        let reference = sbs.iter().flatten().find(|s| Some(s.events) == newest);
        if let Some(sb) = reference
            && (sb.reshaping || sb.num_devices as usize != n)
        {
            return Err(pending(name));
        }
        // The level, layout and chunk: the superblock's when there is one.
        let mut mismatch = false;
        let (level, layout) = match r.flavor {
            Flavor::Raid0 => (Level::Raid0, 0),
            Flavor::Raid4 => (Level::Raid5, alg::PARITY_0),
            Flavor::Raid5(a) => (Level::Raid5, a),
            Flavor::Raid6(a) => (Level::Raid6, a),
            Flavor::Raid10(f) => (Level::Raid10, raid10_layout(f, r.copies)),
        };
        let (mut level, mut layout, mut chunk_sectors) = (level, layout, r.chunk_sectors);
        // Where the data starts on each image: dm-raid keeps what its
        // superblock says unless the table tells it 0 (`data_offset = 0`
        // in the text, after the reshape space was removed); without a
        // superblock the device is new and the data starts at 0.
        let mut data_offset = 0;
        if let Some(sb) = reference {
            let family_ok = matches!(
                (r.flavor, md_level(sb.level)),
                (Flavor::Raid0, Some(Level::Raid0))
                    | (Flavor::Raid4 | Flavor::Raid5(_), Some(Level::Raid4 | Level::Raid5))
                    | (Flavor::Raid6(_), Some(Level::Raid6))
                    | (Flavor::Raid10(_), Some(Level::Raid10))
            );
            let Some(sl) = md_level(sb.level).filter(|_| family_ok) else {
                return Err(pending(name));
            };
            let same = match (sl, level) {
                (Level::Raid4, Level::Raid5) => r.flavor == Flavor::Raid4,
                (Level::Raid10, Level::Raid10) => (sb.layout ^ layout) & 0x1_FFFF == 0,
                (Level::Raid0, Level::Raid0) => true,
                (a, b) => a == b && sb.layout == layout,
            };
            mismatch |= !same;
            level = sl;
            layout = if sl == Level::Raid4 { alg::PARITY_N } else { sb.layout };
            if sb.chunk_sectors != 0 {
                mismatch |= u64::from(sb.chunk_sectors) != chunk_sectors;
                chunk_sectors = u64::from(sb.chunk_sectors);
            }
            if sb.v190 && r.data_offset != Some(0) {
                data_offset = sb.data_offset;
            }
        }
        if chunk_sectors == 0 || chunk_sectors > MAX_CHUNK_SECTORS || data_offset > 1 << 40 {
            return Err(invalid(name));
        }
        let chunk = chunk_sectors * 512;
        // Which devices are trustworthy.
        let any_sb = newest.is_some();
        let mut mask = [0u64; 4];
        for s in sbs.iter().flatten().filter(|s| Some(s.events) == newest) {
            for (m, f) in mask.iter_mut().zip(&s.failed) {
                *m |= *f;
            }
        }
        let failed: Vec<bool> = sbs
            .iter()
            .enumerate()
            .map(|(i, sb)| match sb {
                Some(s) => {
                    let p = if (s.position as usize) < 256 { s.position as usize } else { i };
                    Some(s.events) != newest || (mask[p / 64] >> (p % 64)) & 1 == 1 || s.marks_failed(i) || s.recovery != u64::MAX
                }
                // A device without a superblock beside devices that have
                // one is a new device that waits to be rebuilt.
                None => any_sb,
            })
            .collect();
        // The images.
        let data_off_bytes = data_offset * 512;
        let mut imgs = Vec::with_capacity(n);
        let mut sizes = Vec::with_capacity(n);
        for img in &r.images {
            let sub = self.build(img, writable, depth + 1)?;
            sizes.push(sub.size().map_err(FsError::Io)?);
            imgs.push(Area::of(share(Box::new(sub)), data_off_bytes));
        }
        // The geometry and the space it needs on each image.
        let parity = level.parity();
        let (geo, need) = match level {
            Level::Raid0 => {
                let dev = len / n as u64;
                if !len.is_multiple_of(n as u64) {
                    return Err(corrupt(format!("LVM2: the size of raid volume '{name}' is not divisible by its data devices")));
                }
                let zones = geom::raid0_zones(&vec![dev; n], chunk).map_err(|_| invalid(name))?;
                if zones.last().is_none_or(|z| z.end < len) {
                    return Err(corrupt(format!("LVM2: the image volumes of raid volume '{name}' are too small for its size")));
                }
                (Geo::Raid0(zones), dev)
            }
            Level::Raid4 | Level::Raid5 | Level::Raid6 => {
                if !chunk_sectors.is_power_of_two() || chunk_sectors < 8 || !geom::parity_layout_valid(level, layout) || n <= parity {
                    return Err(invalid(name));
                }
                let ndata = (n - parity) as u64;
                if !len.is_multiple_of(ndata) {
                    return Err(corrupt(format!("LVM2: the size of raid volume '{name}' is not divisible by its data devices")));
                }
                let dev = len / ndata;
                if geom::raid5_size(level, dev / 512, chunk_sectors, n as u64) < len {
                    return Err(corrupt(format!("LVM2: the image volumes of raid volume '{name}' are too small for its size")));
                }
                (Geo::Parity { level, layout }, dev)
            }
            Level::Raid10 => {
                let total = u128::from(len) * u128::from(r.copies);
                if total % n as u128 != 0 {
                    return Err(corrupt(format!("LVM2: the size of raid volume '{name}' is not divisible by its data devices")));
                }
                let dev_sectors = u64::try_from(total / n as u128 / 512).map_err(|_| invalid(name))?;
                let g = R10Geo::new(layout, n as u64, chunk_sectors, dev_sectors).ok_or_else(|| invalid(name))?;
                if g.size() < len {
                    return Err(corrupt(format!("LVM2: the image volumes of raid volume '{name}' are too small for its size")));
                }
                let need = g.dev_bytes;
                (Geo::Raid10(g), need)
            }
            Level::Linear | Level::Raid1 => return Err(invalid(name)),
        };
        for (i, a) in imgs.iter().enumerate() {
            // A device that cannot be seen at all is not checked.
            if a.dev.is_some() && sizes[i].checked_sub(data_off_bytes).is_none_or(|s| s < need) {
                return Err(corrupt(format!("LVM2: the image volumes of raid volume '{name}' are too small for its size")));
            }
        }
        // Why the volume would not be written.
        let mut why: Option<String> = None;
        let mut block = |m: String| {
            why.get_or_insert(m);
        };
        if !matches!(r.flavor, Flavor::Raid0) {
            if failed.iter().any(|&f| f) {
                block(format!("LVM2: raid volume '{name}' has a device that failed, is out of date or is being rebuilt, so it is not written"));
            }
            match reference {
                None => block(format!("LVM2: raid volume '{name}' has no raid superblock, so its parity is not known to be in sync and it is not written")),
                Some(sb) => {
                    if sb.resync != u64::MAX {
                        block(format!("LVM2: raid volume '{name}' has an unfinished synchronisation, so it is not written"));
                    }
                    let events = sb.events;
                    if metas.iter().flatten().any(|m| bitmap_unsafe(m, events)) {
                        block(format!("LVM2: raid volume '{name}' has dirty regions in its write-intent bitmap (a power cut or an unclean stop), so it is not written"));
                    }
                }
            }
            if mismatch {
                block(format!("LVM2: raid volume '{name}' differs from its raid superblock (a conversion is pending), so it is not written"));
            }
        }
        if writable && let Some(m) = &why {
            return Err(refusal(m.clone()));
        }
        Ok(RaidMap { name: name.to_string(), geo, imgs, failed, chunk, write_block: why, lock: Mutex::new(()) })
    }
}

impl RaidMap {
    /// The images, for flushing.
    pub(super) fn areas(&self) -> &[Area] {
        &self.imgs
    }

    fn lost(&self) -> io::Error {
        io::Error::other(format!("LVM2: not enough devices to read this part of raid volume '{}'", self.name))
    }

    /// Reads `buf.len()` bytes at `rel` of the volume.
    pub(super) fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let off = rel + done as u64;
            let take = ((self.chunk - off % self.chunk) as usize).min(buf.len() - done);
            self.read_piece(off, &mut buf[done..done + take])?;
            done += take;
        }
        Ok(())
    }

    fn read_piece(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.geo {
            Geo::Raid0(zones) => {
                let (i, at) = geom::raid0_locate(zones, self.chunk, true, off)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "LVM2: past the end of the raid volume"))?;
                self.imgs.get(i).ok_or_else(|| self.lost())?.read(at, buf)
            }
            Geo::Raid10(g) => {
                let mut copies = Vec::new();
                g.locate(off, &mut copies);
                let mut last = self.lost();
                for (d, at) in copies {
                    let Some(img) = self.imgs.get(d).filter(|_| !self.failed[d]) else { continue };
                    match img.read(at, buf) {
                        Ok(()) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
            Geo::Parity { level, layout } => {
                let pos = geom::raid5_locate(*level, *layout, self.imgs.len(), off / self.chunk)
                    .ok_or_else(|| io::Error::other("LVM2: no such chunk in the raid volume"))?;
                let at = pos.stripe * self.chunk + off % self.chunk;
                if !self.failed[pos.data] && self.imgs[pos.data].read(at, buf).is_ok() {
                    return Ok(());
                }
                let mut done = 0usize;
                while done < buf.len() {
                    let take = (WIN as usize).min(buf.len() - done);
                    self.reconstruct(*level, &pos, at + done as u64, &mut buf[done..done + take])?;
                    done += take;
                }
                Ok(())
            }
        }
    }

    /// The data chunk of `pos` at `at` rebuilt from the other devices.
    fn reconstruct(&self, level: Level, pos: &Raid5Pos, at: u64, buf: &mut [u8]) -> io::Result<()> {
        let n = self.imgs.len();
        let len = buf.len();
        let fetch = |i: usize| -> Option<Vec<u8>> {
            if self.failed[i] {
                return None;
            }
            let mut v = vec![0u8; len];
            self.imgs[i].read(at, &mut v).ok().map(|_| v)
        };
        if level.parity() == 1 {
            buf.fill(0);
            for i in (0..n).filter(|&i| i != pos.data) {
                let v = fetch(i).ok_or_else(|| self.lost())?;
                geom::xor_into(buf, &v);
            }
            return Ok(());
        }
        let q = pos.q.ok_or_else(|| io::Error::other("LVM2: RAID6 layout without Q"))?;
        let order = geom::syndrome_order(n, pos.p, q, pos.ddf);
        let exps: Vec<u32> = order.iter().map(|&(_, e)| e).collect();
        let mut want = None;
        let mut data: Vec<Option<Vec<u8>>> = Vec::with_capacity(order.len());
        for (k, &(dv, _)) in order.iter().enumerate() {
            if dv == pos.data {
                want = Some(k);
                data.push(None);
            } else {
                data.push(fetch(dv));
            }
        }
        let want = want.ok_or_else(|| io::Error::other("LVM2: RAID6 layout without the chunk"))?;
        let p = fetch(pos.p);
        let qv = fetch(q);
        if !geom::raid6_recover(&exps, &mut data, p.as_deref(), qv.as_deref(), len) {
            return Err(self.lost());
        }
        let v = data[want].take().ok_or_else(|| self.lost())?;
        buf.copy_from_slice(&v);
        Ok(())
    }

    /// Checks that a write could be accepted.
    pub(super) fn check_write(&self) -> Result<()> {
        if let Some(m) = &self.write_block {
            return Err(refusal(m.clone()));
        }
        for (i, a) in self.imgs.iter().enumerate() {
            if a.dev.is_none() || self.failed[i] {
                return Err(refusal(format!("LVM2: raid volume '{}' lacks a device, so it is not written", self.name)));
            }
        }
        Ok(())
    }

    /// Writes `buf` at `rel` of the volume.
    pub(super) fn write(&self, rel: u64, buf: &[u8]) -> Result<()> {
        self.check_write()?;
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Geo::Parity { level, layout } = &self.geo {
            return self.write_parity(*level, *layout, rel, buf);
        }
        let mut done = 0usize;
        while done < buf.len() {
            let off = rel + done as u64;
            let take = ((self.chunk - off % self.chunk) as usize).min(buf.len() - done);
            let part = &buf[done..done + take];
            match &self.geo {
                Geo::Raid0(zones) => {
                    let (i, at) = geom::raid0_locate(zones, self.chunk, true, off)
                        .ok_or_else(|| FsError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "LVM2: past the end of the raid volume")))?;
                    self.imgs.get(i).ok_or_else(|| FsError::Io(self.lost()))?.write(at, part).map_err(FsError::Io)?;
                }
                Geo::Raid10(g) => {
                    let mut copies = Vec::new();
                    g.locate(off, &mut copies);
                    for (d, at) in copies {
                        let img = self.imgs.get(d).ok_or_else(|| FsError::Io(self.lost()))?;
                        img.write(at, part).map_err(FsError::Io)?;
                    }
                }
                Geo::Parity { .. } => {}
            }
            done += take;
        }
        Ok(())
    }

    /// Writes `data` at `off` of a raid4/5/6 volume, stripe by stripe.
    fn write_parity(&self, level: Level, layout: u32, off: u64, data: &[u8]) -> Result<()> {
        let ndata = (self.imgs.len() - level.parity()) as u64;
        let stripe_bytes = self.chunk * ndata;
        let mut done = 0usize;
        while done < data.len() {
            let at = off + done as u64;
            let stripe = at / stripe_bytes;
            let in_stripe = at - stripe * stripe_bytes;
            let take = ((stripe_bytes - in_stripe) as usize).min(data.len() - done);
            self.write_stripe(level, layout, stripe, in_stripe, &data[done..done + take]).map_err(FsError::Io)?;
            done += take;
        }
        Ok(())
    }

    fn write_stripe(&self, level: Level, layout: u32, stripe: u64, in_stripe: u64, data: &[u8]) -> io::Result<()> {
        let n = self.imgs.len();
        let ndata = n - level.parity();
        let chunk = self.chunk;
        // The part of the write that falls in each data chunk: (start in the
        // chunk, end in the chunk, start in `data`).
        let mut spans: Vec<Option<(u64, u64, usize)>> = vec![None; ndata];
        let mut p = in_stripe;
        let end = in_stripe + data.len() as u64;
        while p < end {
            let j = (p / chunk) as usize;
            let start = p % chunk;
            let take = (chunk - start).min(end - p);
            spans[j] = Some((start, start + take, (p - in_stripe) as usize));
            p += take;
        }
        let lo = spans.iter().flatten().map(|s| s.0).min().unwrap_or(0);
        let hi = spans.iter().flatten().map(|s| s.1).max().unwrap_or(0);
        let mut poss = Vec::with_capacity(ndata);
        for j in 0..ndata {
            let pos = geom::raid5_locate(level, layout, n, stripe * ndata as u64 + j as u64)
                .ok_or_else(|| io::Error::other("LVM2: no such chunk in the raid volume"))?;
            poss.push(pos);
        }
        // A window of the chunks at a time keeps the buffers small.
        let mut ws = lo;
        while ws < hi {
            let we = (ws + WIN).min(hi);
            self.write_window(&poss, stripe, &spans, data, ws, we)?;
            ws = we;
        }
        Ok(())
    }

    /// The window `ws..we` of the chunks of one stripe: the columns are
    /// read (old data where the write does not cover them), the new data
    /// laid over them, P (and Q) computed again over the window, then the
    /// data written and, last, the parity.
    #[allow(clippy::too_many_arguments)]
    fn write_window(
        &self,
        poss: &[Raid5Pos],
        stripe: u64,
        spans: &[Option<(u64, u64, usize)>],
        data: &[u8],
        ws: u64,
        we: u64,
    ) -> io::Result<()> {
        let n = self.imgs.len();
        let ndata = poss.len();
        let chunk = self.chunk;
        let len = (we - ws) as usize;
        let (pp, qq, ddf) = (poss[0].p, poss[0].q, poss[0].ddf);
        // The part of each span inside the window: (from, to) in the window
        // and where it starts in `data`.
        let part: Vec<Option<(usize, usize, usize)>> = spans
            .iter()
            .map(|s| {
                let (s, e, from) = (*s)?;
                let (a, b) = (s.max(ws), e.min(we));
                (a < b).then(|| ((a - ws) as usize, (b - ws) as usize, from + (a - s) as usize))
            })
            .collect();
        let mut cols: Vec<Vec<u8>> = Vec::with_capacity(ndata);
        for j in 0..ndata {
            let mut col = vec![0u8; len];
            let covered = matches!(part[j], Some((a, b, _)) if a == 0 && b == len);
            if !covered {
                self.imgs[poss[j].data].read(stripe * chunk + ws, &mut col)?;
            }
            if let Some((a, b, from)) = part[j] {
                col[a..b].copy_from_slice(&data[from..from + (b - a)]);
            }
            cols.push(col);
        }
        let mut pbuf = vec![0u8; len];
        let mut qbuf = vec![0u8; if qq.is_some() { len } else { 0 }];
        if let Some(q) = qq {
            let order = geom::syndrome_order(n, pp, q, ddf);
            let mut refs: Vec<&[u8]> = Vec::with_capacity(ndata);
            let mut exps: Vec<u32> = Vec::with_capacity(ndata);
            for &(dv, e) in &order {
                let j = poss
                    .iter()
                    .position(|x| x.data == dv)
                    .ok_or_else(|| io::Error::other("LVM2: RAID6 layout without the chunk"))?;
                refs.push(&cols[j]);
                exps.push(e);
            }
            geom::raid6_syndrome(&exps, &refs, &mut pbuf, &mut qbuf);
        } else {
            for c in &cols {
                geom::xor_into(&mut pbuf, c);
            }
        }
        // Data first, then the parity.
        for j in 0..ndata {
            if let Some((a, b, _)) = part[j] {
                self.imgs[poss[j].data].write(stripe * chunk + ws + a as u64, &cols[j][a..b])?;
            }
        }
        self.imgs[pp].write(stripe * chunk + ws, &pbuf)?;
        if let Some(q) = qq {
            self.imgs[q].write(stripe * chunk + ws, &qbuf)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_type_names_follow_lvm_and_dm_raid() {
        assert_eq!(classify("raid5"), classify("raid5_ls"));
        assert_eq!(classify("raid6"), classify("raid6_zr"));
        assert_eq!(classify("raid10"), classify("raid10_near"));
        assert_eq!(classify("raid5_la"), Some(Flavor::Raid5(0)));
        assert_eq!(classify("raid5_ra"), Some(Flavor::Raid5(1)));
        assert_eq!(classify("raid5_ls"), Some(Flavor::Raid5(2)));
        assert_eq!(classify("raid5_rs"), Some(Flavor::Raid5(3)));
        assert_eq!(classify("raid5_n"), Some(Flavor::Raid5(5)));
        assert_eq!(classify("raid6_zr"), Some(Flavor::Raid6(8)));
        assert_eq!(classify("raid6_nr"), Some(Flavor::Raid6(9)));
        assert_eq!(classify("raid6_nc"), Some(Flavor::Raid6(10)));
        assert_eq!(classify("raid6_la_6"), Some(Flavor::Raid6(16)));
        assert_eq!(classify("raid6_ra_6"), Some(Flavor::Raid6(17)));
        assert_eq!(classify("raid6_ls_6"), Some(Flavor::Raid6(18)));
        assert_eq!(classify("raid6_rs_6"), Some(Flavor::Raid6(19)));
        assert_eq!(classify("raid6_n_6"), Some(Flavor::Raid6(5)));
        assert_eq!(classify("raid1"), None);
        assert_eq!(classify("thin"), None);
    }

    #[test]
    fn raid10_layout_words_follow_dm_raid() {
        // near, 2 copies: n = 2, f = 1.
        assert_eq!(raid10_layout(Format::Near, 2), 0x102);
        // far and offset: f = copies, n = 1, with the far sets of the kernel.
        assert_eq!(raid10_layout(Format::Far, 2), 0x4_0201);
        assert_eq!(raid10_layout(Format::Offset, 2), 0x5_0201);
        for f in [Format::Near, Format::Far, Format::Offset] {
            assert!(R10Geo::new(raid10_layout(f, 2), 4, 1024, 8192).is_some());
        }
    }

    #[test]
    fn a_dm_raid_superblock_is_read() {
        let mut b = vec![0u8; 4096];
        b[0..4].copy_from_slice(&RAID_MAGIC.to_le_bytes());
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[8..12].copy_from_slice(&4u32.to_le_bytes());
        b[12..16].copy_from_slice(&2u32.to_le_bytes());
        b[16..24].copy_from_slice(&77u64.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        b[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        b[48..52].copy_from_slice(&5u32.to_le_bytes());
        b[52..56].copy_from_slice(&2u32.to_le_bytes());
        b[56..60].copy_from_slice(&128u32.to_le_bytes());
        b[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
        b[120..128].copy_from_slice(&1u64.to_le_bytes());
        let s = Sb::parse(&b).unwrap();
        assert!(s.v190 && !s.reshaping);
        assert_eq!((s.num_devices, s.position, s.events), (4, 2, 77));
        assert_eq!((s.level, s.layout, s.chunk_sectors), (5, 2, 128));
        assert!(s.marks_failed(2));
        // The extended bit field counts devices 64 and up.
        assert_eq!(s.failed[1], 1);
        b[0] ^= 1;
        assert!(Sb::parse(&b).is_none());
        assert!(Sb::parse(&b[..100]).is_none());
    }
}
