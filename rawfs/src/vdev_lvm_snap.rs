//! Old-style (non-thin) snapshots of LVM2: the `snapshot` segment of the
//! snapshot volume, and the `snapshot-origin` behaviour of the volume they
//! are snapshots of (dm-snapshot, `drivers/md/dm-snap*.c`).
//!
//! The exception store is the persistent one (`dm-snap-persistent.c`):
//!
//! - chunk 0 is the header (`SnAp` magic, valid flag, version 1, chunk size
//!   in sectors, all little-endian);
//! - then areas of one metadata chunk followed by `chunk / 16` data chunks;
//!   the metadata chunk holds `(old_chunk, new_chunk)` pairs of 16 bytes and
//!   the first pair with `new_chunk == 0` ends the list; an area that is full
//!   is followed by the next one.
//!
//! What is mapped:
//!
//! - the snapshot volume reads a chunk from the store when it has an
//!   exception for it and from the origin otherwise; a write to it makes the
//!   exception first (copy of the origin chunk, then the metadata), then goes
//!   to the store;
//! - the origin volume reads and writes the origin; a write first makes the
//!   exception of every chunk it touches in every valid snapshot (the kernel
//!   `__origin_write`), then goes to the origin. The kernel invalidates a
//!   snapshot whose store is full; here a write that would need more room
//!   than the store has is refused before anything is written;
//! - a snapshot being merged (`merging_store`) makes the origin read and
//!   write through the store where it has exceptions (`snapshot-merge`).
//!
//! The same file holds what the other layered types share: the
//! [`Layer`] a segment may be mapped by, the state shared by the handles of
//! one volume and the dispatch of `cache`, `writecache` and `integrity`.

use super::map::LvSource;
use super::text::{LvDef, SegKind, Section};
use super::{Dev, Vg, dev_flush, dev_read, dev_write, share};
use crate::disk::{DiskSource, le32, le64};
use crate::fs_core::{FsError, Result};
use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// A segment of a logical volume mapped by more than a table of areas.
pub(crate) trait Layer: Send + Sync {
    /// Reads `buf.len()` bytes at `rel`, an offset inside the segment.
    fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()>;
    /// Whether the write would be accepted; nothing is written.
    fn check_write(&self, rel: u64, len: usize) -> Result<()>;
    /// Writes `buf` at `rel` (after `check_write` said yes).
    fn write(&self, rel: u64, buf: &[u8]) -> Result<()>;
    /// Pushes what was written to the media (and finishes what a clean
    /// close does).
    fn flush(&self) -> io::Result<()>;
}

/// The errors of damaged structures: a fixed text with the detail inside.
pub(crate) fn corrupt_snap(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: the snapshot exception store is damaged ({detail})"))
}

pub(crate) fn corrupt_cache(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: the dm-cache metadata is damaged ({detail})"))
}

pub(crate) fn corrupt_wcache(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: the dm-writecache metadata is damaged ({detail})"))
}

pub(crate) fn corrupt_integ(detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: the dm-integrity metadata is damaged ({detail})"))
}

pub(crate) fn corrupt_lv(name: &str, detail: impl std::fmt::Display) -> FsError {
    FsError::Corrupt(format!("LVM2: logical volume '{name}' is damaged ({detail})"))
}

pub(crate) fn unsupported_version(what: &str, version: impl std::fmt::Display) -> FsError {
    FsError::Unsupported(format!("LVM2: {what} version {version} is not supported"))
}

pub(crate) fn to_io(e: FsError) -> io::Error {
    match e {
        FsError::Io(e) => e,
        FsError::WriteRefused(m) => io::Error::new(io::ErrorKind::Unsupported, m),
        other => io::Error::other(other.to_string()),
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- slices

/// A range of a device: a logical volume, or a part of one.
#[derive(Clone)]
pub(crate) struct Slice {
    pub dev: Dev,
    pub off: u64,
    pub len: u64,
}

impl Slice {
    /// The whole of a logical volume.
    pub fn of(src: LvSource) -> io::Result<Slice> {
        let len = src.size()?;
        Ok(Slice { dev: share(Box::new(src)), off: 0, len })
    }

    /// `len` bytes from `off` of this slice (clamped to what it has).
    pub fn sub(&self, off: u64, len: u64) -> Slice {
        let off = off.min(self.len);
        Slice { dev: self.dev.clone(), off: self.off + off, len: len.min(self.len - off) }
    }

    fn at(&self, at: u64, n: usize) -> io::Result<u64> {
        match at.checked_add(n as u64) {
            Some(e) if e <= self.len => Ok(self.off + at),
            _ => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "LVM2: access past the end of a sub-volume")),
        }
    }

    pub fn read(&self, at: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        dev_read(&self.dev, self.at(at, buf.len())?, buf)
    }

    pub fn write(&self, at: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        dev_write(&self.dev, self.at(at, buf.len())?, buf)
    }

    /// Writes `buf` through whole 512-byte sectors (the sectors it touches
    /// are read, patched and written back): the unit a medium writes whole.
    pub fn put(&self, at: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.at(at, buf.len())?;
        let first = at / 512 * 512;
        let end = (at + buf.len() as u64).div_ceil(512) * 512;
        let end = end.min(self.len.div_ceil(512) * 512);
        let mut v = vec![0u8; (end - first) as usize];
        let have = (self.len - first).min(v.len() as u64) as usize;
        self.read(first, &mut v[..have])?;
        let o = (at - first) as usize;
        v[o..o + buf.len()].copy_from_slice(buf);
        self.write(first, &v[..have])
    }

    pub fn flush(&self) -> io::Result<()> {
        dev_flush(&self.dev)
    }
}

// ----------------------------------------------------------- shared state

type Slot = (String, Weak<dyn Any + Send + Sync>);

static REGISTRY: Mutex<Vec<Slot>> = Mutex::new(Vec::new());

/// The state kept for `key` while any handle holds it: the handles of one
/// logical volume (the one that writes, the ones that preview) see the same
/// exception table, entry index or journal. Loaded by `make` for the first.
pub(crate) fn shared<T: Send + 'static>(key: &str, make: impl FnOnce() -> Result<T>) -> Result<Arc<Mutex<T>>> {
    let find = || -> Option<Arc<Mutex<T>>> {
        let mut g = lock(&REGISTRY);
        g.retain(|(_, w)| w.strong_count() > 0);
        let (_, w) = g.iter().find(|(k, _)| k == key)?;
        w.upgrade()?.downcast::<Mutex<T>>().ok()
    };
    if let Some(a) = find() {
        return Ok(a);
    }
    let made = Arc::new(Mutex::new(make()?));
    if let Some(a) = find() {
        return Ok(a);
    }
    let any: Arc<dyn Any + Send + Sync> = made.clone();
    let mut g = lock(&REGISTRY);
    g.retain(|(k, _)| k != key);
    g.push((key.to_string(), Arc::downgrade(&any)));
    Ok(made)
}

/// A lazily loaded shared state.
pub(crate) struct Lazy<T> {
    key: String,
    cell: Mutex<Option<Arc<Mutex<T>>>>,
}

impl<T: Send + 'static> Lazy<T> {
    pub fn new(key: String) -> Lazy<T> {
        Lazy { key, cell: Mutex::new(None) }
    }

    pub fn get(&self, make: impl FnOnce() -> Result<T>) -> Result<Arc<Mutex<T>>> {
        let mut g = lock(&self.cell);
        if let Some(a) = &*g {
            return Ok(a.clone());
        }
        let a = shared(&self.key, make)?;
        *g = Some(a.clone());
        Ok(a)
    }
}

thread_local! {
    /// The volume whose build must not be wrapped by its snapshots (the
    /// "real" origin, what the snapshot target reads).
    static PLAIN: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn is_plain(name: &str) -> bool {
    PLAIN.with(|p| p.borrow().as_deref() == Some(name))
}

impl Vg {
    /// The logical volume `name` as the device below its snapshots.
    pub(crate) fn build_plain(&self, name: &str, writable: bool, depth: usize) -> Result<LvSource> {
        let prev = PLAIN.with(|p| p.borrow_mut().replace(name.to_string()));
        let r = self.build(name, writable, depth);
        PLAIN.with(|p| *p.borrow_mut() = prev);
        r
    }

    /// The key of the state of `what` of this volume group.
    pub(crate) fn state_key(&self, what: &str, lv: &str) -> String {
        format!("{what}:{}:{}:{lv}", self.meta.id, self.meta.name)
    }

    /// The layer a `cache`, `cache-pool`, `writecache` or `integrity`
    /// segment of `name` maps (`seg_len` bytes).
    pub(crate) fn build_ext(
        &self,
        name: &str,
        ty: &str,
        sec: &Section,
        seg_len: u64,
        writable: bool,
        depth: usize,
    ) -> Result<Box<dyn Layer>> {
        match ty {
            "cache" => super::cache::build(self, name, sec, seg_len, writable, depth),
            "writecache" => super::wcache::build(self, name, sec, seg_len, writable, depth),
            "integrity" => super::integ::build(self, name, sec, seg_len, writable, depth),
            _ => Err(FsError::Unsupported("LVM2: a cache pool holds no filesystem".into())),
        }
    }

    /// Why a segment of these types cannot be mapped (the first sub-volume
    /// that cannot, or is missing).
    pub(crate) fn ext_unsupported(&self, ty: &str, sec: &Section, depth: usize, budget: &mut u32) -> Option<String> {
        let mut subs: Vec<String> = Vec::new();
        let one = |k: &str| sec.str(k).map(str::to_string);
        match ty {
            "cache" => {
                subs.extend(one("origin"));
                match one("cache_pool") {
                    Some(p) => {
                        match self.meta.lv(&p).and_then(|l| l.segments.first()).map(|s| &s.kind) {
                            Some(SegKind::Ext { ty, sec }) if ty == "cache-pool" => {
                                subs.extend(sec.str("data").map(str::to_string));
                                subs.extend(sec.str("metadata").map(str::to_string));
                            }
                            _ => subs.push(p),
                        }
                    }
                    None => return Some("cache".into()),
                }
            }
            "cache-pool" => {
                subs.extend(one("data"));
                subs.extend(one("metadata"));
            }
            "writecache" => {
                subs.extend(one("origin"));
                subs.extend(one("writecache"));
            }
            _ => {
                subs.extend(one("origin"));
                subs.extend(one("meta_dev"));
            }
        }
        if subs.is_empty() {
            return Some(ty.to_string());
        }
        for n in subs {
            if self.meta.lv(&n).is_none() {
                return Some("missing sub-volume".into());
            }
            if let Some(u) = self.unsupported(&n, depth + 1, budget) {
                return Some(u);
            }
        }
        None
    }
}

/// Whether the segment is one of a pool that holds no filesystem.
pub(crate) fn is_pool(k: &SegKind) -> bool {
    matches!(k, SegKind::Ext { ty, .. } if ty == "cache-pool")
}

// ------------------------------------------------------- exception store

const SNAP_MAGIC: u32 = 0x7041_6e53;
const DISK_VERSION: u32 = 1;
/// Largest chunk accepted (LVM makes them 4 KiB to 512 KiB).
const MAX_CHUNK_BYTES: u64 = 64 << 20;
/// Most exceptions one store may hold in memory.
const MAX_EXCEPTIONS: usize = 1 << 26;
const EXCEPTION_BYTES: u64 = 16;

/// The persistent exception store of one snapshot, as `pstore` has it.
struct Cow {
    /// Chunk size in bytes.
    chunk: u64,
    /// Exceptions per metadata area.
    epa: u64,
    /// The header says the snapshot is valid.
    valid: bool,
    /// The header was never written (the snapshot was never activated).
    fresh: bool,
    /// Exceptions: chunk of the snapshot -> chunk of the store.
    map: HashMap<u64, u64>,
    next_free: u64,
    /// Index of the metadata area that is being filled.
    area: u64,
    /// Exceptions in it.
    committed: u64,
}

impl Cow {
    fn stride(&self) -> u64 {
        self.epa + 1
    }

    /// Chunk of the store where metadata area `a` is.
    fn area_loc(&self, a: u64) -> u64 {
        1 + self.stride() * a
    }

    /// `prepare_exception`: the chunk the next exception will use.
    fn alloc(&mut self) -> u64 {
        let n = self.next_free;
        self.next_free += 1;
        if self.next_free % self.stride() == 1 {
            self.next_free += 1;
        }
        n
    }

    /// Whether `missing` more exceptions fit a store of `size` bytes, the
    /// zeroing of the next area included.
    fn fits(&self, missing: u64, size: u64) -> bool {
        let (mut nf, mut committed, mut area) = (self.next_free, self.committed, self.area);
        for _ in 0..missing {
            if nf.saturating_add(1).saturating_mul(self.chunk) > size {
                return false;
            }
            nf += 1;
            if nf % self.stride() == 1 {
                nf += 1;
            }
            committed += 1;
            if committed == self.epa {
                if self.area_loc(area + 1).saturating_add(1).saturating_mul(self.chunk) > size {
                    return false;
                }
                committed = 0;
                area += 1;
            }
        }
        true
    }

    fn load(cow: &Slice, table_chunk: u64) -> Result<Cow> {
        let mut h = [0u8; 16];
        cow.read(0, &mut h).map_err(|e| crate::fs_core::eof_or(e, || corrupt_snap("the store is smaller than its header")))?;
        let fresh = le32(&h, 0) == 0;
        let (valid, chunk_sectors) = if fresh {
            (true, table_chunk)
        } else {
            if le32(&h, 0) != SNAP_MAGIC {
                return Err(corrupt_snap("the store has no valid header"));
            }
            if le32(&h, 8) != DISK_VERSION {
                return Err(unsupported_version("snapshot exception store", le32(&h, 8)));
            }
            (le32(&h, 4) != 0, u64::from(le32(&h, 12)))
        };
        if chunk_sectors == 0 || !chunk_sectors.is_power_of_two() || chunk_sectors * 512 > MAX_CHUNK_BYTES {
            return Err(corrupt_snap(format!("chunk size {chunk_sectors} sectors is not valid")));
        }
        let chunk = chunk_sectors * 512;
        let epa = chunk / EXCEPTION_BYTES;
        let mut c = Cow {
            chunk,
            epa,
            valid,
            fresh,
            map: HashMap::new(),
            next_free: 2,
            area: 0,
            committed: 0,
        };
        if fresh || !valid {
            return Ok(c);
        }
        let mut buf = vec![0u8; chunk as usize];
        loop {
            let loc = c.area_loc(c.area);
            if loc.saturating_add(1).saturating_mul(chunk) > cow.len {
                return Err(corrupt_snap("a metadata area is past the end of the store"));
            }
            cow.read(loc * chunk, &mut buf)?;
            let mut full = true;
            for i in 0..epa as usize {
                let (old, new) = (le64(&buf, i * 16), le64(&buf, i * 16 + 8));
                if new == 0 {
                    c.committed = i as u64;
                    full = false;
                    break;
                }
                if new.saturating_add(1).saturating_mul(chunk) > cow.len {
                    return Err(corrupt_snap("an exception points past the end of the store"));
                }
                if c.next_free <= new {
                    c.next_free = new + 1;
                }
                c.map.entry(old).or_insert(new);
                if c.map.len() > MAX_EXCEPTIONS {
                    return Err(corrupt_snap("too many exceptions"));
                }
            }
            if !full {
                break;
            }
            c.area += 1;
        }
        if c.next_free % c.stride() == 1 {
            c.next_free += 1;
        }
        Ok(c)
    }

    /// `commit_exception`: records `old -> new` (its data is already in the
    /// store). Never leaves a state in which a crash shows a half exception:
    /// the next area is wiped before the one that fills, the entry is one
    /// sector, and a store that was never activated gets its area 0 wiped
    /// before the header that makes it one.
    fn commit(&mut self, cow: &Slice, old: u64, new: u64) -> io::Result<()> {
        if self.fresh {
            cow.write(self.area_loc(0) * self.chunk, &vec![0u8; self.chunk as usize])?;
            cow.flush()?;
            let mut h = vec![0u8; self.chunk as usize];
            h[0..4].copy_from_slice(&SNAP_MAGIC.to_le_bytes());
            h[4..8].copy_from_slice(&1u32.to_le_bytes());
            h[8..12].copy_from_slice(&DISK_VERSION.to_le_bytes());
            h[12..16].copy_from_slice(&((self.chunk / 512) as u32).to_le_bytes());
            cow.write(0, &h)?;
            cow.flush()?;
            self.fresh = false;
        }
        if self.committed + 1 == self.epa {
            cow.write(self.area_loc(self.area + 1) * self.chunk, &vec![0u8; self.chunk as usize])?;
            cow.flush()?;
        }
        let mut e = [0u8; 16];
        e[0..8].copy_from_slice(&old.to_le_bytes());
        e[8..16].copy_from_slice(&new.to_le_bytes());
        cow.put(self.area_loc(self.area) * self.chunk + self.committed * EXCEPTION_BYTES, &e)?;
        cow.flush()?;
        self.map.insert(old, new);
        self.committed += 1;
        if self.committed == self.epa {
            self.committed = 0;
            self.area += 1;
        }
        Ok(())
    }

    /// Makes the exception of chunk `c`: its data copied from `real` into a
    /// new chunk of the store, then the metadata. Returns the new chunk.
    fn make(&mut self, cow: &Slice, real: &Slice, c: u64) -> io::Result<u64> {
        let new = self.alloc();
        let start = c.saturating_mul(self.chunk);
        let n = real.len.saturating_sub(start).min(self.chunk) as usize;
        let mut buf = vec![0u8; self.chunk as usize];
        real.read(start, &mut buf[..n])?;
        cow.write(new * self.chunk, &buf)?;
        cow.flush()?;
        self.commit(cow, c, new)?;
        Ok(new)
    }
}

/// One snapshot: its store and its size.
struct Snap {
    name: String,
    cow: Slice,
    /// Size of the snapshot volume in bytes (what it can be written up to).
    size: u64,
    chunk_sectors: u64,
    st: Lazy<Cow>,
}

impl Snap {
    fn open(vg: &Vg, lv: &LvDef, cow_name: &str, chunk_sectors: u64, writable: bool, depth: usize) -> Result<Snap> {
        let src = vg.build(cow_name, writable, depth + 1)?;
        let cow = Slice::of(src).map_err(FsError::Io)?;
        let size = lv
            .extents()
            .checked_mul(vg.meta.extent_size.saturating_mul(512))
            .ok_or_else(|| FsError::Corrupt("LVM2: logical volume too large".into()))?;
        Ok(Snap {
            name: lv.name.clone(),
            cow,
            size,
            chunk_sectors,
            st: Lazy::new(vg.state_key("snap", &lv.name)),
        })
    }

    fn state(&self) -> Result<Arc<Mutex<Cow>>> {
        self.st.get(|| Cow::load(&self.cow, self.chunk_sectors))
    }

    /// The chunks of `[from, to)` (bytes of the snapshot) that have no
    /// exception yet.
    fn missing(&self, c: &Cow, from: u64, to: u64) -> Vec<u64> {
        let to = to.min(self.size);
        if from >= to {
            return Vec::new();
        }
        (from / c.chunk..=(to - 1) / c.chunk).filter(|k| !c.map.contains_key(k)).collect()
    }

    fn refuse_full(&self) -> FsError {
        FsError::WriteRefused(format!(
            "LVM2: the exception store of snapshot '{}' has no room for the change; the kernel would invalidate the snapshot, so it is not written",
            self.name
        ))
    }
}

/// `data` of a chunked store read as the snapshot sees it: the exception, or
/// the real origin.
fn snapshot_read(c: &Cow, cow: &Slice, real: &Slice, va: u64, buf: &mut [u8]) -> io::Result<()> {
    let (mut va, mut done) = (va, 0usize);
    while done < buf.len() {
        let (k, within) = (va / c.chunk, va % c.chunk);
        let take = ((c.chunk - within) as usize).min(buf.len() - done);
        let out = &mut buf[done..done + take];
        match c.map.get(&k) {
            Some(new) => cow.read(new * c.chunk + within, out)?,
            None => read_real(real, va, out)?,
        }
        done += take;
        va += take as u64;
    }
    Ok(())
}

fn read_real(real: &Slice, va: u64, out: &mut [u8]) -> io::Result<()> {
    if va >= real.len {
        out.fill(0);
        return Ok(());
    }
    let n = ((real.len - va) as usize).min(out.len());
    real.read(va, &mut out[..n])?;
    out[n..].fill(0);
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::other("LVM2: the snapshot is invalid (its exception store overflowed), so it cannot be read")
}

// ---------------------------------------------------------- the snapshot

/// A snapshot volume: the view the exception store makes of the origin.
struct SnapView {
    snap: Snap,
    real: Slice,
    /// Address of the first byte of the segment in the volume.
    seg_start: u64,
    merging: bool,
}

impl Layer for SnapView {
    fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        let st = self.snap.state().map_err(to_io)?;
        let c = lock(&st);
        if !c.valid {
            return Err(invalid());
        }
        snapshot_read(&c, &self.snap.cow, &self.real, self.seg_start + rel, buf)
    }

    fn check_write(&self, rel: u64, len: usize) -> Result<()> {
        if self.merging {
            return Err(FsError::WriteRefused(format!(
                "LVM2: snapshot '{}' is being merged into its origin, so it is not written",
                self.snap.name
            )));
        }
        let st = self.snap.state()?;
        let c = lock(&st);
        if !c.valid {
            return Err(FsError::WriteRefused(format!(
                "LVM2: snapshot '{}' is invalid (its exception store overflowed), so it is not written",
                self.snap.name
            )));
        }
        let va = self.seg_start + rel;
        let missing = self.snap.missing(&c, va, va + len as u64).len() as u64;
        if !c.fits(missing, self.snap.cow.len) {
            return Err(self.snap.refuse_full());
        }
        Ok(())
    }

    fn write(&self, rel: u64, buf: &[u8]) -> Result<()> {
        let st = self.snap.state()?;
        let mut c = lock(&st);
        let (mut va, mut done) = (self.seg_start + rel, 0usize);
        while done < buf.len() {
            let (k, within) = (va / c.chunk, va % c.chunk);
            let take = ((c.chunk - within) as usize).min(buf.len() - done);
            let new = match c.map.get(&k) {
                Some(n) => *n,
                None => c.make(&self.snap.cow, &self.real, k)?,
            };
            self.snap.cow.write(new * c.chunk + within, &buf[done..done + take])?;
            done += take;
            va += take as u64;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.snap.cow.flush()
    }
}

/// The segment of a snapshot volume.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_snapshot(
    vg: &Vg,
    name: &str,
    origin: &str,
    cow: &str,
    chunk_sectors: u64,
    merging: bool,
    seg_start: u64,
    writable: bool,
    depth: usize,
) -> Result<Box<dyn Layer>> {
    let lv = vg.meta.lv(name).ok_or_else(|| FsError::NotFound(format!("LVM2: the logical volume '{name}' does not exist")))?;
    if vg.meta.lv(origin).is_none() || vg.meta.lv(cow).is_none() {
        return Err(corrupt_lv(name, "it refers to a volume that does not exist"));
    }
    let real = Slice::of(vg.build_plain(origin, false, depth + 1)?).map_err(FsError::Io)?;
    let snap = Snap::open(vg, lv, cow, chunk_sectors, writable, depth)?;
    Ok(Box::new(SnapView { snap, real, seg_start, merging }))
}

// ------------------------------------------------------------ the origin

/// An origin volume: what it reads and writes is the real device; its
/// snapshots get their exceptions first.
struct OriginLayer {
    real: Slice,
    /// Snapshots that are valid targets of copy-out.
    snaps: Vec<Snap>,
    /// The snapshot being merged, if any: the origin reads through it.
    merging: Option<Snap>,
}

impl OriginLayer {
    /// The pieces `[from, to)` of a write split at the chunks of the merging
    /// snapshot: (from, to, goes to the store at this chunk).
    fn merge_pieces(&self, c: &Cow, from: u64, to: u64) -> Vec<(u64, u64, Option<u64>)> {
        let mut out = Vec::new();
        let mut at = from;
        while at < to {
            let (k, within) = (at / c.chunk, at % c.chunk);
            let end = (at + (c.chunk - within)).min(to);
            out.push((at, end, c.map.get(&k).map(|n| n * c.chunk + within)));
            at = end;
        }
        out
    }

    /// The exceptions every copy-out snapshot needs for the bytes `[from, to)`.
    fn check_snaps(&self, from: u64, to: u64) -> Result<()> {
        for s in &self.snaps {
            let st = s.state()?;
            let c = lock(&st);
            if !c.valid {
                continue;
            }
            let missing = s.missing(&c, from, to).len() as u64;
            if !c.fits(missing, s.cow.len) {
                return Err(s.refuse_full());
            }
        }
        Ok(())
    }

    fn copy_out(&self, from: u64, to: u64) -> Result<()> {
        for s in &self.snaps {
            let st = s.state()?;
            let mut c = lock(&st);
            if !c.valid {
                continue;
            }
            for k in s.missing(&c, from, to) {
                c.make(&s.cow, &self.real, k)?;
            }
        }
        Ok(())
    }
}

impl Layer for OriginLayer {
    fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.merging {
            None => self.real.read(rel, buf),
            Some(m) => {
                let st = m.state().map_err(to_io)?;
                let c = lock(&st);
                if !c.valid {
                    return self.real.read(rel, buf);
                }
                snapshot_read(&c, &m.cow, &self.real, rel, buf)
            }
        }
    }

    fn check_write(&self, rel: u64, len: usize) -> Result<()> {
        let end = rel + len as u64;
        match &self.merging {
            None => self.check_snaps(rel, end),
            Some(m) => {
                let st = m.state()?;
                let c = lock(&st);
                if !c.valid {
                    return self.check_snaps(rel, end);
                }
                for (a, b, via) in self.merge_pieces(&c, rel, end) {
                    if via.is_none() {
                        self.check_snaps(a, b)?;
                    }
                }
                Ok(())
            }
        }
    }

    fn write(&self, rel: u64, buf: &[u8]) -> Result<()> {
        let end = rel + buf.len() as u64;
        match &self.merging {
            None => {
                self.copy_out(rel, end)?;
                self.real.write(rel, buf)?;
            }
            Some(m) => {
                let st = m.state()?;
                let c = lock(&st);
                if !c.valid {
                    drop(c);
                    self.copy_out(rel, end)?;
                    self.real.write(rel, buf)?;
                    return Ok(());
                }
                for (a, b, via) in self.merge_pieces(&c, rel, end) {
                    let part = &buf[(a - rel) as usize..(b - rel) as usize];
                    match via {
                        Some(at) => m.cow.write(at, part)?,
                        None => {
                            self.copy_out(a, b)?;
                            self.real.write(a, part)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.real.flush()?;
        for s in self.snaps.iter().chain(self.merging.iter()) {
            s.cow.flush()?;
        }
        Ok(())
    }
}

/// Puts the snapshots of `name` (if it has any) under it: `plain` is the
/// volume as the table of its areas reads and writes it.
pub(crate) fn wrap_origin(vg: &Vg, name: &str, plain: LvSource, writable: bool, depth: usize) -> Result<LvSource> {
    if is_plain(name) {
        return Ok(plain);
    }
    let mut snaps = Vec::new();
    let mut merging = None;
    for lv in &vg.meta.lvs {
        for s in &lv.segments {
            let SegKind::Snapshot { origin, cow, chunk_size, merging: m } = &s.kind else { continue };
            if origin != name {
                continue;
            }
            let snap = Snap::open(vg, lv, cow, *chunk_size, writable, depth)?;
            if *m {
                merging = Some(snap);
            } else {
                snaps.push(snap);
            }
        }
    }
    if snaps.is_empty() && merging.is_none() {
        return Ok(plain);
    }
    let size = plain.size().map_err(FsError::Io)?;
    let real = Slice::of(plain).map_err(FsError::Io)?;
    Ok(LvSource::from_layer(name.to_string(), size, writable, Box::new(OriginLayer { real, snaps, merging })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cow(epa: u64, next_free: u64, committed: u64, area: u64) -> Cow {
        Cow { chunk: epa * 16, epa, valid: true, fresh: false, map: HashMap::new(), next_free, area, committed }
    }

    #[test]
    fn metadata_chunks_are_skipped() {
        // 4 exceptions per area: metadata chunks are 1, 6, 11, ...
        let mut c = cow(4, 2, 0, 0);
        let got: Vec<u64> = (0..9).map(|_| c.alloc()).collect();
        assert_eq!(got, vec![2, 3, 4, 5, 7, 8, 9, 10, 12]);
        assert_eq!(c.area_loc(0), 1);
        assert_eq!(c.area_loc(1), 6);
        assert_eq!(c.area_loc(2), 11);
    }

    #[test]
    fn room_for_exceptions_counts_the_next_area() {
        // chunk = 64 bytes (epa 4); a store of 8 chunks holds data chunks 2..5 and 7.
        let c = cow(4, 2, 0, 0);
        assert!(c.fits(4, 8 * 64));
        assert!(c.fits(5, 8 * 64), "the fifth exception uses chunk 7, the last one");
        assert!(!c.fits(6, 8 * 64));
        // Filling the area needs the next metadata chunk (6) to exist.
        assert!(!c.fits(4, 6 * 64));
        assert!(c.fits(3, 6 * 64));
    }

    #[test]
    fn slices_refuse_what_is_past_their_end() {
        struct Z;
        impl DiskSource for Z {
            fn read_at(&self, _: u64, b: &mut [u8]) -> io::Result<usize> {
                b.fill(0);
                Ok(b.len())
            }
            fn size(&self) -> io::Result<u64> {
                Ok(1 << 20)
            }
        }
        let s = Slice { dev: share(Box::new(Z)), off: 512, len: 1024 };
        let mut b = [0u8; 16];
        assert!(s.read(1008, &mut b).is_ok());
        assert!(s.read(1009, &mut b).is_err());
        assert!(s.sub(1000, 100).len == 24);
    }
}
