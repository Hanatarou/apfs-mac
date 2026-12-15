//! The assembled array: the members put together by the rules of
//! `md.c` (which members count, which are stale, which role they have) and
//! then read and written as one device.

use std::io;
use std::sync::Mutex;

use super::geom::{self, R10Geo, Raid5Pos, Zone};
use super::{BitmapState, Level, MdSuper, Role, SbFormat};
use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

/// Most devices an array may have (a v1 superblock holds 1920 roles).
const MAX_DISKS: u32 = 1920;
/// Largest chunk accepted (a corrupted superblock must not ask for more).
const MAX_CHUNK: u64 = 1 << 30;

/// One member offered to the assembly.
pub struct MemberInput {
    /// The source that holds the member.
    pub src: Box<dyn DiskSource>,
    /// Where the member starts in the source.
    pub offset: u64,
    /// The size of the member in bytes.
    pub size: u64,
    /// Its superblock.
    pub sb: MdSuper,
    /// How the member is called (its path).
    pub label: String,
}

/// What became of a member in the assembly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemberState {
    /// In the array and in sync.
    Active,
    /// Too far behind the others (or a role out of range): left out.
    Stale,
    /// Being rebuilt: not trusted yet, left out.
    Rebuilding,
    /// A spare.
    Spare,
    /// Marked failed.
    Faulty,
}

/// One member as the volume information shows it.
#[derive(Clone, Debug)]
pub struct MemberInfo {
    /// The path of the member.
    pub label: String,
    /// Its place in the array.
    pub slot: Option<usize>,
    /// What became of it.
    pub state: MemberState,
}

/// What the volume information and the volume list show of the array.
#[derive(Clone, Debug)]
pub struct ArrayInfo {
    /// The array's UUID (raw bytes).
    pub uuid: [u8; 16],
    /// The array's UUID the way mdadm prints it.
    pub uuid_text: String,
    /// The array's name (`host:name` of a 1.x superblock, else empty).
    pub name: String,
    /// The superblock format.
    pub format: SbFormat,
    /// The level.
    pub level: Level,
    /// The layout in words (empty for the levels without one).
    pub layout: String,
    /// The chunk size in KiB (0 when the level has none).
    pub chunk_kib: u64,
    /// The devices of a complete array.
    pub raid_disks: usize,
    /// The devices found and in use.
    pub present: usize,
    /// Every member offered, with what became of it.
    pub members: Vec<MemberInfo>,
    /// The size of the array in bytes.
    pub size: u64,
    /// The update counter of the freshest member.
    pub events: u64,
    /// Why the array is not written (`None`: it can be).
    pub write_block: Option<String>,
}

impl ArrayInfo {
    /// The short name of the array for lists: the part of the name after the
    /// host (`md0` of `host:md0`).
    pub fn short_name(&self) -> String {
        match self.name.rsplit_once(':') {
            Some((_, n)) if !n.is_empty() => n.to_string(),
            _ => self.name.clone(),
        }
    }
}

struct Dev {
    src: Box<dyn DiskSource>,
    /// Where the data starts in the source.
    base: u64,
    /// Bytes of data.
    len: u64,
    /// Sector ranges in bytes (start, length) that are bad blocks.
    bad: Vec<(u64, u64)>,
}

impl Dev {
    fn check(&self, off: u64, n: usize) -> io::Result<()> {
        let end = off.checked_add(n as u64).filter(|&e| e <= self.len);
        if end.is_none() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "past the end of the member"));
        }
        Ok(())
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.check(off, buf.len())?;
        let end = off + buf.len() as u64;
        if self.bad.iter().any(|&(s, l)| s < end && off < s + l) {
            return Err(io::Error::other("bad block of the member"));
        }
        crate::disk::read_exact_at(&*self.src, self.base + off, buf)
    }

    fn write(&self, off: u64, buf: &[u8]) -> io::Result<()> {
        self.check(off, buf.len())?;
        crate::disk::write_all_at(&*self.src, self.base + off, buf)
    }
}

enum Geometry {
    Linear { starts: Vec<u64> },
    Raid0 { zones: Vec<Zone>, orig: bool },
    Raid1,
    Parity { level: Level, layout: u32 },
    Raid10(R10Geo),
}

/// An assembled md array.
pub struct MdArray {
    devs: Vec<Option<Dev>>,
    geo: Geometry,
    chunk: u64,
    size: u64,
    writable: bool,
    info: ArrayInfo,
    lock: Mutex<()>,
}

fn unsupported(m: impl Into<String>) -> FsError {
    FsError::Unsupported(m.into())
}

fn bad(m: impl Into<String>) -> FsError {
    FsError::BadImage(m.into())
}

fn uuid_text(sb: &MdSuper) -> String {
    let b = &sb.uuid;
    let word = |i: usize| {
        let a = [b[i], b[i + 1], b[i + 2], b[i + 3]];
        // A 0.90 superblock keeps host-order words; a 1.x one is a byte string.
        if sb.format == SbFormat::V090 {
            if sb.big_endian { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
        } else {
            u32::from_be_bytes(a)
        }
    };
    format!("{:08x}:{:08x}:{:08x}:{:08x}", word(0), word(4), word(8), word(12))
}

fn same_array(a: &MdSuper, b: &MdSuper) -> bool {
    a.uuid == b.uuid
        && a.level_number == b.level_number
        && a.layout == b.layout
        && a.chunk_sectors == b.chunk_sectors
        && a.raid_disks == b.raid_disks
}

impl MdArray {
    /// Puts the members together. With `writable` the array is only returned
    /// when it can be written (`FsError::WriteRefused` says why not).
    pub fn assemble(inputs: Vec<MemberInput>, writable: bool) -> Result<MdArray> {
        let first = inputs.first().ok_or_else(|| bad("no member of the array was found"))?;
        let head = first.sb.clone();
        for m in &inputs {
            if !same_array(&head, &m.sb) {
                return Err(bad("a member has another superblock than the rest of the array"));
            }
        }
        // What this version cannot handle, from any member.
        let mut why: Vec<String> = Vec::new();
        for m in &inputs {
            for u in &m.sb.unsupported {
                if !why.contains(u) {
                    why.push(u.clone());
                }
            }
        }
        if let Some(first) = why.first() {
            return Err(unsupported(first.clone()));
        }
        let level = head.level.ok_or_else(|| unsupported(format!("unknown RAID level {}", head.level_number)))?;
        let n = head.raid_disks as usize;
        if head.raid_disks == 0 || head.raid_disks > MAX_DISKS {
            return Err(bad("the number of devices of the array is out of range"));
        }
        let chunk = head.chunk_sectors * 512;
        if chunk > MAX_CHUNK {
            return Err(bad("the chunk size of the array is out of range"));
        }

        // The freshest member and, with it, the role table the others are
        // judged by.
        let active = |s: &MdSuper| matches!(s.role, Role::Active(_) | Role::Rebuilding(_));
        let fresh = inputs
            .iter()
            .filter(|m| active(&m.sb))
            .max_by_key(|m| m.sb.events)
            .ok_or_else(|| bad("no member of the array holds data"))?;
        let events = fresh.sb.events;
        let fresh_table = fresh.sb.table.clone();

        // What each member is.
        let mut states: Vec<(MemberState, Option<usize>)> = Vec::new();
        let mut owner: Vec<Option<usize>> = vec![None; n];
        for (i, m) in inputs.iter().enumerate() {
            let own_active = active(&m.sb);
            let mut role = m.sb.role;
            if own_active && m.sb.events < events {
                // Behind: its own table is not to be trusted (md.c).
                if m.sb.events + 1 < events {
                    states.push((MemberState::Stale, None));
                    continue;
                }
                role = fresh_table.get(m.sb.dev_number as usize).copied().unwrap_or(Role::Spare);
            }
            let (st, slot) = match role {
                Role::Spare | Role::Journal => (MemberState::Spare, None),
                Role::Faulty => (MemberState::Faulty, None),
                Role::Rebuilding(_) => (MemberState::Rebuilding, None),
                Role::Active(r) if (r as usize) < n => {
                    let replaced = match owner[r as usize] {
                        None => true,
                        Some(j) => {
                            let o = &inputs[j].sb;
                            // A real member wins over a replacement; the
                            // fresher one over the other.
                            (o.replacement && !m.sb.replacement) || (o.replacement == m.sb.replacement && m.sb.events > o.events)
                        }
                    };
                    if replaced {
                        if let Some(j) = owner[r as usize] {
                            states[j] = (MemberState::Stale, None);
                        }
                        owner[r as usize] = Some(i);
                        (MemberState::Active, Some(r as usize))
                    } else {
                        (MemberState::Stale, None)
                    }
                }
                Role::Active(_) => (MemberState::Stale, None),
            };
            states.push((st, slot));
        }

        // The devices by role.
        let mut devs: Vec<Option<Dev>> = (0..n).map(|_| None).collect();
        let mut write_block: Vec<String> = Vec::new();
        let mut all_clean = true;
        let mut infos: Vec<MemberInfo> = Vec::new();
        let mut inputs = inputs;
        for (i, m) in inputs.drain(..).enumerate() {
            let (st, slot) = states[i];
            infos.push(MemberInfo { label: m.label.clone(), slot, state: st });
            if st == MemberState::Rebuilding {
                write_block.push("a device of the array is being rebuilt".into());
            }
            if st != MemberState::Active {
                continue;
            }
            let Some(slot) = slot else { continue };
            let sb = &m.sb;
            if sb.events != events {
                write_block.push("the superblocks of the members are not all at the same update".into());
            }
            if sb.replacement {
                write_block.push("a device replacement is in progress".into());
            }
            if sb.errors {
                write_block.push("the array records errors".into());
            }
            let counts = !matches!(level, Level::Linear | Level::Raid0);
            if counts && !sb.clean {
                all_clean = false;
                write_block.push("the array was not shut down cleanly (a resync is pending)".into());
            }
            match super::read_bitmap(&*m.src, m.offset, m.size, sb) {
                BitmapState::Clean => {}
                BitmapState::Dirty(w) | BitmapState::Unusable(w) => write_block.push(w),
            }
            let bad_list = super::read_bad_blocks(&*m.src, m.offset, m.size, sb)?;
            if !bad_list.is_empty() {
                write_block.push("a member lists bad blocks".into());
            }
            let data_off = sb
                .data_offset
                .checked_mul(512)
                .ok_or_else(|| bad("the data offset of a member is out of range"))?;
            let len = sb
                .data_size
                .checked_mul(512)
                .ok_or_else(|| bad("the data size of a member is out of range"))?;
            if data_off.checked_add(len).is_none_or(|e| e > m.size) && sb.format != SbFormat::V090 && sb.format != SbFormat::V10 {
                return Err(bad("the data of a member lies outside the device"));
            }
            devs[slot] = Some(Dev {
                src: m.src,
                base: m.offset + data_off,
                len,
                bad: bad_list.into_iter().map(|(s, l)| (s * 512, l * 512)).collect(),
            });
        }
        let present = devs.iter().flatten().count();
        let missing = n - present;
        if missing > 0 {
            write_block.push("a device of the array is missing".into());
        }
        let dev_bytes = |d: &Option<Dev>| d.as_ref().map(|d| d.len);

        // Level by level: what is needed to run, how big the array is.
        let dev_sectors = head.dev_sectors;
        let (geo, size) = match level {
            Level::Linear => {
                if missing > 0 {
                    return Err(bad("a device of a linear array is missing"));
                }
                let mut starts = Vec::with_capacity(n + 1);
                let mut acc = 0u64;
                for d in &devs {
                    starts.push(acc);
                    let mut l = dev_bytes(d).unwrap_or(0);
                    if chunk > 0 {
                        l = l / chunk * chunk;
                    }
                    acc = acc.checked_add(l).ok_or_else(|| bad("the array is too large"))?;
                }
                starts.push(acc);
                (Geometry::Linear { starts }, acc)
            }
            Level::Raid0 => {
                if missing > 0 {
                    return Err(bad("a device of a RAID0 array is missing"));
                }
                if chunk == 0 {
                    return Err(bad("the RAID0 array has no chunk size"));
                }
                let sizes: Vec<u64> = devs.iter().map(|d| dev_bytes(d).unwrap_or(0)).collect();
                let zones = geom::raid0_zones(&sizes, chunk).map_err(bad)?;
                let orig = if zones.len() == 1 || zones[1].devs.len() == 1 {
                    true
                } else if head.raid0_layout && (head.layout == 1 || head.layout == 2) {
                    head.layout == 1
                } else {
                    return Err(unsupported("a RAID0 array of devices of different sizes has no layout recorded"));
                };
                let size = zones.last().map(|z| z.end).unwrap_or(0);
                (Geometry::Raid0 { zones, orig }, size)
            }
            Level::Raid1 => {
                if present == 0 {
                    return Err(bad("no device of the mirror is present"));
                }
                let size = dev_sectors.checked_mul(512).ok_or_else(|| bad("the array is too large"))?;
                (Geometry::Raid1, size)
            }
            Level::Raid4 | Level::Raid5 | Level::Raid6 => {
                if !chunk.is_power_of_two() || chunk < 4096 {
                    return Err(bad("the chunk size of the array is not valid"));
                }
                if !geom::parity_layout_valid(level, head.layout) {
                    return Err(unsupported(format!("unknown RAID layout {}", head.layout)));
                }
                if n <= level.parity() || (level == Level::Raid6 && n < 4) {
                    return Err(bad("too few devices for the level"));
                }
                if level == Level::Raid6 && n > 255 {
                    return Err(bad("too many devices for RAID6"));
                }
                if missing > level.parity() {
                    return Err(bad("too many devices of the array are missing"));
                }
                if missing > 0 && !all_clean {
                    return Err(bad("the array is degraded and was not shut down cleanly: it cannot be started safely"));
                }
                let size = geom::raid5_size(level, dev_sectors, head.chunk_sectors, n as u64);
                (Geometry::Parity { level, layout: head.layout }, size)
            }
            Level::Raid10 => {
                let g = R10Geo::new(head.layout, n as u64, head.chunk_sectors, dev_sectors)
                    .ok_or_else(|| unsupported(format!("unknown RAID layout {}", head.layout)))?;
                // Every chunk needs a copy.
                let mut v = Vec::new();
                for c in 0..(n as u64 * 2) {
                    g.locate(c * g.chunk, &mut v);
                    if !v.iter().any(|&(d, _)| devs[d].is_some()) {
                        return Err(bad("too many devices of the array are missing"));
                    }
                }
                let size = g.size();
                (Geometry::Raid10(g), size)
            }
        };
        // Each member must hold what the array puts on it.
        let need = match &geo {
            Geometry::Raid1 | Geometry::Parity { .. } => dev_sectors * 512,
            Geometry::Raid10(g) => g.dev_bytes,
            _ => 0,
        };
        if devs.iter().flatten().any(|d| d.len < need) {
            return Err(bad("a member is smaller than the size the array uses of each device"));
        }
        write_block.sort();
        write_block.dedup();
        let info = ArrayInfo {
            uuid: head.uuid,
            uuid_text: uuid_text(&head),
            name: head.name.clone(),
            format: head.format,
            level,
            layout: super::layout_name(level, head.layout),
            chunk_kib: chunk / 1024,
            raid_disks: n,
            present,
            members: infos,
            size,
            events,
            write_block: write_block.first().cloned(),
        };
        if writable {
            if let Some(w) = &info.write_block {
                return Err(FsError::WriteRefused(w.clone()));
            }
        }
        Ok(MdArray {
            devs,
            geo,
            chunk,
            size,
            writable,
            info,
            lock: Mutex::new(()),
        })
    }

    /// What the volume information shows.
    pub fn info(&self) -> &ArrayInfo {
        &self.info
    }

    /// Whether the array was opened for writing.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    fn dev(&self, i: usize) -> Option<&Dev> {
        self.devs.get(i).and_then(|d| d.as_ref())
    }

    fn lost(what: &str) -> io::Error {
        io::Error::other(format!("{what}: not enough devices to read it"))
    }

    /// The bytes that can be handled in one piece from `off`, at most `rem`.
    fn piece(&self, off: u64, rem: u64) -> u64 {
        match &self.geo {
            Geometry::Linear { starts } => {
                let i = starts.partition_point(|&s| s <= off).saturating_sub(1);
                let end = starts.get(i + 1).copied().unwrap_or(self.size);
                rem.min(end.saturating_sub(off)).max(1)
            }
            Geometry::Raid1 => rem,
            _ => rem.min(self.chunk - off % self.chunk),
        }
    }

    fn read_piece(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.geo {
            Geometry::Linear { starts } => {
                let i = starts.partition_point(|&s| s <= off).saturating_sub(1);
                let d = self.dev(i).ok_or_else(|| Self::lost("a linear member"))?;
                d.read(off - starts[i], buf)
            }
            Geometry::Raid0 { zones, orig } => {
                let (i, at) = geom::raid0_locate(zones, self.chunk, *orig, off)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "past the end of the array"))?;
                let d = self.dev(i).ok_or_else(|| Self::lost("a RAID0 member"))?;
                d.read(at, buf)
            }
            Geometry::Raid1 => {
                let mut last = Self::lost("the mirror");
                for d in self.devs.iter().flatten() {
                    match d.read(off, buf) {
                        Ok(()) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
            Geometry::Raid10(g) => {
                let mut copies = Vec::new();
                g.locate(off, &mut copies);
                let mut last = Self::lost("a RAID10 chunk");
                for (di, at) in copies {
                    if let Some(d) = self.dev(di) {
                        match d.read(at, buf) {
                            Ok(()) => return Ok(()),
                            Err(e) => last = e,
                        }
                    }
                }
                Err(last)
            }
            Geometry::Parity { level, layout } => {
                let n = self.devs.len();
                let pos = geom::raid5_locate(*level, *layout, n, off / self.chunk)
                    .ok_or_else(|| io::Error::other("no such chunk"))?;
                let at = pos.stripe * self.chunk + off % self.chunk;
                if let Some(d) = self.dev(pos.data) {
                    if d.read(at, buf).is_ok() {
                        return Ok(());
                    }
                }
                self.reconstruct(*level, &pos, at, buf)
            }
        }
    }

    /// The data chunk of `pos` at `at` rebuilt from the other devices.
    fn reconstruct(&self, level: Level, pos: &Raid5Pos, at: u64, buf: &mut [u8]) -> io::Result<()> {
        let n = self.devs.len();
        let len = buf.len();
        let fetch = |i: usize| -> Option<Vec<u8>> {
            let d = self.dev(i)?;
            let mut v = vec![0u8; len];
            d.read(at, &mut v).ok().map(|_| v)
        };
        if level.parity() == 1 {
            buf.fill(0);
            for i in (0..n).filter(|&i| i != pos.data) {
                let v = fetch(i).ok_or_else(|| Self::lost("a stripe"))?;
                geom::xor_into(buf, &v);
            }
            return Ok(());
        }
        let q = pos.q.ok_or_else(|| io::Error::other("RAID6 without Q"))?;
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
        let want = want.ok_or_else(|| io::Error::other("RAID6 layout without the chunk"))?;
        let p = fetch(pos.p);
        let qv = fetch(q);
        if !geom::raid6_recover(&exps, &mut data, p.as_deref(), qv.as_deref(), len) {
            return Err(Self::lost("a RAID6 stripe"));
        }
        let v = data[want].take().ok_or_else(|| Self::lost("a RAID6 stripe"))?;
        buf.copy_from_slice(&v);
        Ok(())
    }

    fn write_piece(&self, off: u64, buf: &[u8]) -> io::Result<()> {
        match &self.geo {
            Geometry::Linear { starts } => {
                let i = starts.partition_point(|&s| s <= off).saturating_sub(1);
                let d = self.dev(i).ok_or_else(|| Self::lost("a linear member"))?;
                d.write(off - starts[i], buf)
            }
            Geometry::Raid0 { zones, orig } => {
                let (i, at) = geom::raid0_locate(zones, self.chunk, *orig, off)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "past the end of the array"))?;
                let d = self.dev(i).ok_or_else(|| Self::lost("a RAID0 member"))?;
                d.write(at, buf)
            }
            Geometry::Raid1 => {
                for d in &self.devs {
                    let d = d.as_ref().ok_or_else(|| Self::lost("the mirror"))?;
                    d.write(off, buf)?;
                }
                Ok(())
            }
            Geometry::Raid10(g) => {
                let mut copies = Vec::new();
                g.locate(off, &mut copies);
                for (di, at) in copies {
                    let d = self.dev(di).ok_or_else(|| Self::lost("a RAID10 chunk"))?;
                    d.write(at, buf)?;
                }
                Ok(())
            }
            Geometry::Parity { .. } => unreachable_parity(),
        }
    }

    /// Writes `data` at `off` of a RAID4/5/6 array, stripe by stripe: the
    /// columns of the stripe the write touches are read, the new data
    /// laid over them, P (and Q) computed again over the same columns and
    /// the changed parts of the data chunks and the parity written.
    fn write_parity(&self, level: Level, layout: u32, off: u64, data: &[u8]) -> io::Result<()> {
        let n = self.devs.len();
        let ndata = n - level.parity();
        let chunk = self.chunk;
        let stripe_bytes = chunk * ndata as u64;
        let mut done = 0usize;
        while done < data.len() {
            let at = off + done as u64;
            let stripe = at / stripe_bytes;
            let in_stripe = at - stripe * stripe_bytes;
            let take = ((stripe_bytes - in_stripe) as usize).min(data.len() - done);
            self.write_stripe(level, layout, stripe, in_stripe, &data[done..done + take])?;
            done += take;
        }
        Ok(())
    }

    fn write_stripe(&self, level: Level, layout: u32, stripe: u64, in_stripe: u64, data: &[u8]) -> io::Result<()> {
        let n = self.devs.len();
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
        let cols_len = (hi - lo) as usize;
        let mut poss = Vec::with_capacity(ndata);
        for j in 0..ndata {
            let pos = geom::raid5_locate(level, layout, n, stripe * ndata as u64 + j as u64)
                .ok_or_else(|| io::Error::other("no such chunk"))?;
            poss.push(pos);
        }
        let (pp, qq, ddf) = (poss[0].p, poss[0].q, poss[0].ddf);
        // The columns, old data where the write does not cover them.
        let mut cols: Vec<Vec<u8>> = Vec::with_capacity(ndata);
        for j in 0..ndata {
            let mut col = vec![0u8; cols_len];
            let covered = matches!(spans[j], Some((s, e, _)) if s == lo && e == hi);
            if !covered {
                let d = self.dev(poss[j].data).ok_or_else(|| Self::lost("a stripe"))?;
                d.read(stripe * chunk + lo, &mut col)?;
            }
            if let Some((s, e, from)) = spans[j] {
                let (a, b) = ((s - lo) as usize, (e - lo) as usize);
                col[a..b].copy_from_slice(&data[from..from + (b - a)]);
            }
            cols.push(col);
        }
        // Parity over the same columns.
        let mut pbuf = vec![0u8; cols_len];
        let mut qbuf = vec![0u8; if qq.is_some() { cols_len } else { 0 }];
        if let Some(q) = qq {
            let order = geom::syndrome_order(n, pp, q, ddf);
            let mut refs: Vec<&[u8]> = Vec::with_capacity(ndata);
            let mut exps: Vec<u32> = Vec::with_capacity(ndata);
            for &(dv, e) in &order {
                let j = poss.iter().position(|x| x.data == dv).ok_or_else(|| io::Error::other("RAID6 layout without the chunk"))?;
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
            if let Some((s, e, _)) = spans[j] {
                let d = self.dev(poss[j].data).ok_or_else(|| Self::lost("a stripe"))?;
                let (a, b) = ((s - lo) as usize, (e - lo) as usize);
                d.write(stripe * chunk + s, &cols[j][a..b])?;
            }
        }
        let dp = self.dev(pp).ok_or_else(|| Self::lost("a stripe"))?;
        dp.write(stripe * chunk + lo, &pbuf)?;
        if let Some(q) = qq {
            let dq = self.dev(q).ok_or_else(|| Self::lost("a stripe"))?;
            dq.write(stripe * chunk + lo, &qbuf)?;
        }
        Ok(())
    }
}

#[cold]
fn unreachable_parity() -> io::Result<()> {
    Err(io::Error::other("parity arrays are written by stripe"))
}

impl DiskSource for MdArray {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let total = (buf.len() as u64).min(self.size - offset) as usize;
        let mut done = 0usize;
        while done < total {
            let off = offset + done as u64;
            let take = self.piece(off, (total - done) as u64) as usize;
            self.read_piece(off, &mut buf[done..done + take])?;
            done += take;
        }
        Ok(total)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        if !self.writable {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "source opened read-only"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if offset.checked_add(buf.len() as u64).is_none_or(|e| e > self.size) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write past the end of the device"));
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Geometry::Parity { level, layout } = &self.geo {
            self.write_parity(*level, *layout, offset, buf)?;
            return Ok(buf.len());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let off = offset + done as u64;
            let take = self.piece(off, (buf.len() - done) as u64) as usize;
            self.write_piece(off, &buf[done..done + take])?;
            done += take;
        }
        Ok(buf.len())
    }

    fn flush(&self) -> io::Result<()> {
        for d in self.devs.iter().flatten() {
            d.src.flush()?;
        }
        Ok(())
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}
