//! Multi-mount protection (the `mmp` feature): a block that says who has the
//! volume, so two systems never write it at once.
//!
//! The protocol is the kernel's and e2fsprogs': the volume is taken only
//! when its block says "clean", or when its sequence number does not move
//! for twice the check interval; the program then writes a sequence number
//! of its own, waits and reads again, keeps the number changing while the
//! volume is in use, and writes "clean" when the volume is closed. A volume
//! being checked by e2fsck is never taken.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::Ext4Fs;
use super::util;
use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

const MAGIC: u32 = 0x004D_4D50;
/// Nobody has the volume.
const SEQ_CLEAN: u32 = 0xFF4D_4D50;
/// e2fsck is checking the volume.
const SEQ_FSCK: u32 = 0xE24D_4D50;
/// Highest sequence number of a mounted volume.
const SEQ_MAX: u32 = 0xE24D_4D4F;
const NODE_AT: usize = 16;
const NODE_LEN: usize = 64;
const BDEV_AT: usize = 80;
const BDEV_LEN: usize = 32;
const INTERVAL_AT: usize = 112;
const CSUM_AT: usize = 1020;

/// Replaces the waits of the protocol (tests only): milliseconds, or
/// `u64::MAX` for the real ones.
static WAIT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

/// Shortens the waits of the protocol; `None` restores them. For tests.
#[doc(hidden)]
pub fn set_wait(wait: Option<Duration>) {
    let ms = wait.map_or(u64::MAX, |d| d.as_millis() as u64);
    WAIT_MS.store(ms, Ordering::Relaxed);
}

fn pause(real_secs: u64) {
    let ms = WAIT_MS.load(Ordering::Relaxed);
    let wait = if ms == u64::MAX {
        Duration::from_secs(real_secs)
    } else {
        Duration::from_millis(ms)
    };
    std::thread::sleep(wait);
}

/// What the program holds while it has a volume with `mmp`.
pub(crate) struct Mmp {
    /// Block of the MMP structure.
    block: u64,
    /// The sequence number last written.
    seq: u32,
    /// Seconds between the updates, as the block says.
    interval: u64,
    last: Instant,
}

/// A sequence number that is neither "clean" nor "fsck" nor zero.
fn new_seq(previous: u32) -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.subsec_nanos() ^ (d.as_secs() as u32));
    let mut s = nanos.wrapping_mul(2_654_435_761).wrapping_add(previous) % SEQ_MAX;
    if s == 0 || s == previous {
        s = s % (SEQ_MAX - 1) + 1;
        if s == previous {
            s += 1;
        }
    }
    s
}

fn put_text(buf: &mut [u8], at: usize, len: usize, text: &str) {
    buf[at..at + len].fill(0);
    let n = text.len().min(len - 1);
    buf[at..at + n].copy_from_slice(&text.as_bytes()[..n]);
}

impl Ext4Fs {
    fn mmp_read(&self, block: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 1024];
        let n = self
            .src
            .read_at(self.base + block * self.block_size, &mut buf)?;
        if n < 1024 {
            return Err(FsError::Corrupt("mmp: block beyond the volume".into()));
        }
        if util::le32(&buf, 0) != MAGIC {
            return Err(FsError::Corrupt("mmp: bad magic number".into()));
        }
        if self.meta_csum() {
            let c = util::crc32c_raw(self.checksum_seed(), &buf[..CSUM_AT]);
            if c != util::le32(&buf, CSUM_AT) {
                return Err(FsError::Corrupt("mmp: bad checksum".into()));
            }
        }
        Ok(buf)
    }

    fn mmp_write(&self, block: u64, buf: &mut [u8]) -> Result<()> {
        if self.meta_csum() {
            let c = util::crc32c_raw(self.checksum_seed(), &buf[..CSUM_AT]);
            util::put32(buf, CSUM_AT, c);
        }
        self.src
            .write_at(self.base + block * self.block_size, buf)
            .map_err(FsError::Io)?;
        self.src.flush().map_err(FsError::Io)
    }

    /// Takes the volume (the protocol above). Called when a volume with
    /// `mmp` is opened for writing, before anything is written.
    pub(crate) fn mmp_claim(&self) -> Result<()> {
        let block = util::le64(&self.sb.raw, 0x168);
        if block == 0 || block >= self.sb.blocks_count {
            return Err(FsError::Corrupt("mmp: block number out of range".into()));
        }
        let mut buf = self.mmp_read(block)?;
        let seq = util::le32(&buf, 4);
        if seq == SEQ_FSCK {
            return Err(FsError::WriteRefused(
                "mmp: the volume is being checked by e2fsck".into(),
            ));
        }
        let interval = u64::from(util::le16(&buf, INTERVAL_AT)).max(1);
        let wait = (interval * 2 + 1).min(interval + 60);
        if seq != SEQ_CLEAN {
            // Marked in use: it is taken only when nobody keeps it moving.
            pause(wait);
            let again = self.mmp_read(block)?;
            if util::le32(&again, 4) != seq {
                return Err(FsError::WriteRefused(
                    "mmp: the volume is in use by another system".into(),
                ));
            }
        }
        let mine = new_seq(seq);
        util::put32(&mut buf, 4, mine);
        buf[8..16].copy_from_slice(&u64::from(super::write::now_secs()).to_le_bytes());
        put_text(&mut buf, NODE_AT, NODE_LEN, "RawFSManager");
        put_text(&mut buf, BDEV_AT, BDEV_LEN, "windows");
        self.mmp_write(block, &mut buf)?;
        // Another system may have written at the same moment: look again
        // after the others had time to see the new number.
        pause(wait);
        let again = self.mmp_read(block)?;
        if util::le32(&again, 4) != mine {
            return Err(FsError::WriteRefused(
                "mmp: the volume was taken by another system at the same time".into(),
            ));
        }
        *self.mmp.lock().unwrap_or_else(|e| e.into_inner()) = Some(Mmp {
            block,
            seq: mine,
            interval,
            last: Instant::now(),
        });
        Ok(())
    }

    /// While the volume is held: checks nobody else took it and, when it is
    /// time, changes the sequence number so the others see it is in use.
    pub(crate) fn mmp_tick(&self) -> Result<()> {
        let mut guard = self.mmp.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = guard.as_mut() else {
            return Ok(());
        };
        let mut buf = self.mmp_read(m.block)?;
        if util::le32(&buf, 4) != m.seq {
            return Err(FsError::WriteRefused(
                "mmp: another system took the volume while it was open".into(),
            ));
        }
        if m.last.elapsed() < Duration::from_millis(m.interval * 500) {
            return Ok(());
        }
        let mut next = m.seq.wrapping_add(1);
        if next == 0 || next > SEQ_MAX {
            next = 1;
        }
        util::put32(&mut buf, 4, next);
        buf[8..16].copy_from_slice(&u64::from(super::write::now_secs()).to_le_bytes());
        self.mmp_write(m.block, &mut buf)?;
        m.seq = next;
        m.last = Instant::now();
        Ok(())
    }

    /// Keeps the hold on a volume with `mmp` while nothing is written: the
    /// sequence number must keep changing or another system may take it.
    /// An error means the volume is no longer ours.
    pub fn keep_alive(&self) -> Result<()> {
        self.mmp_tick()
    }

    /// Whether this volume is held through `mmp`.
    pub fn holds_mmp(&self) -> bool {
        self.mmp.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Gives the volume back ("clean"), when it is still ours.
    pub(crate) fn mmp_release(&self) {
        let mut guard = self.mmp.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = guard.take() else {
            return;
        };
        if let Ok(mut buf) = self.mmp_read(m.block) {
            if util::le32(&buf, 4) == m.seq {
                util::put32(&mut buf, 4, SEQ_CLEAN);
                let _ = self.mmp_write(m.block, &mut buf);
            }
        }
    }
}

/// The protocol holds a mutex; the type lives here so `Ext4Fs` can name it.
pub(crate) type MmpState = Mutex<Option<Mmp>>;
