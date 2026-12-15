//! Zoned devices. A host-managed zoned device takes writes only at the write
//! pointer of a zone, one after the other. The F2FS log already appends
//! inside a section (a section is a zone), but the engine writes its blocks
//! in whatever order a change produces them, and a block it took may never
//! be written (it is freed in the same change). So the writes to a zoned
//! device wait here: a block is *reserved* (zeros) the moment the log takes
//! it, the real content replaces the zeros, and `flush` writes everything in
//! block order, one run after the other. Reads see what is waiting.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use crate::disk::DiskSource;

const BS: usize = 4096;

/// Blocks waiting for the device, by block number on the device.
#[derive(Default)]
pub struct Pending {
    map: Mutex<BTreeMap<u64, Vec<u8>>>,
}

impl Pending {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Vec<u8>>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn reserve(&self, block: u64) {
        self.lock().entry(block).or_insert_with(|| vec![0u8; BS]);
    }
    pub fn clear(&self) {
        self.lock().clear();
    }
}

/// Where a zoned device sits in the volume's block numbers.
pub struct Handle {
    pub pending: Arc<Pending>,
    pub start_blk: u32,
    pub end_blk: u32,
    /// Byte offset of the device's first block on the device.
    pub base: u64,
}

impl Handle {
    pub fn covers(&self, blk: u32) -> bool {
        (self.start_blk..self.end_blk).contains(&blk)
    }
    /// Reserves volume block `blk` (must be covered).
    pub fn reserve(&self, blk: u32) {
        self.pending
            .reserve(self.base / BS as u64 + u64::from(blk - self.start_blk));
    }
}

pub struct ZonedDev {
    inner: Box<dyn DiskSource>,
    pending: Arc<Pending>,
    /// Blocks in a zone, and the device block where the first zone starts.
    zone_blocks: u64,
    origin: u64,
}

impl ZonedDev {
    pub fn new(
        inner: Box<dyn DiskSource>,
        zone_blocks: u64,
        origin: u64,
    ) -> (ZonedDev, Arc<Pending>) {
        let pending = Arc::new(Pending::default());
        (
            ZonedDev {
                inner,
                pending: pending.clone(),
                zone_blocks,
                origin,
            },
            pending,
        )
    }
}

impl DiskSource for ZonedDev {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        let map = self.pending.lock();
        if map.is_empty() || n == 0 {
            return Ok(n);
        }
        let first = offset / BS as u64;
        let last = (offset + n as u64 - 1) / BS as u64;
        for (&b, data) in map.range(first..=last) {
            let bstart = b * BS as u64;
            let from = bstart.max(offset);
            let to = (bstart + BS as u64).min(offset + n as u64);
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&data[(from - bstart) as usize..(to - bstart) as usize]);
        }
        Ok(n)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return self.inner.write_at(offset, buf);
        }
        if !offset.is_multiple_of(BS as u64) || !buf.len().is_multiple_of(BS) {
            return Err(io::Error::other("a zoned device takes whole blocks only"));
        }
        let mut map = self.pending.lock();
        for (i, chunk) in buf.chunks(BS).enumerate() {
            map.insert(offset / BS as u64 + i as u64, chunk.to_vec());
        }
        Ok(buf.len())
    }

    /// Writes the waiting blocks in block order, each run in one write.
    fn flush(&self) -> io::Result<()> {
        let taken = std::mem::take(&mut *self.pending.lock());
        let mut run: Vec<u8> = Vec::new();
        let mut run_at = 0u64;
        let mut next = 0u64;
        for (b, data) in taken {
            // A write never crosses the end of a zone.
            if !run.is_empty() && (b != next || (b - self.origin) % self.zone_blocks == 0) {
                crate::disk::write_all_at(&*self.inner, run_at, &run)?;
                run.clear();
            }
            if run.is_empty() {
                run_at = b * BS as u64;
            }
            run.extend_from_slice(&data);
            next = b + 1;
        }
        if !run.is_empty() {
            crate::disk::write_all_at(&*self.inner, run_at, &run)?;
        }
        self.inner.flush()
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

