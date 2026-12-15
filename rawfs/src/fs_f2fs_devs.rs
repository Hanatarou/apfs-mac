//! A volume over several devices: the block addresses of F2FS run on from
//! one device to the next, so the devices, put end to end, are one device.

use crate::disk::DiskSource;
use crate::fs_core::{FsError, Result};

use super::layout::{DEVS_AT, Geo};

/// Longest device list the superblock holds.
const MAX_DEVICES: usize = 8;
const ENTRY: usize = 68;

/// How many devices the superblock lists and the bytes each covers (the
/// first one also holds the superblock segment).
pub fn device_lengths(g: &Geo) -> Vec<u64> {
    let seg_bytes = u64::from(g.bps) * g.bs as u64;
    let mut out = Vec::new();
    for i in 0..MAX_DEVICES {
        let at = DEVS_AT + i * ENTRY;
        if at + ENTRY > g.raw.len() || g.raw[at] == 0 {
            break;
        }
        let segs = u64::from(u32::from_le_bytes(
            g.raw[at + 64..at + 68].try_into().expect("4 bytes"),
        ));
        // The first device also holds everything in front of the main
        // area's segments: segment 0 starts at `cp_blkaddr` (one segment
        // normally, a whole zone on a zoned volume).
        let head = if i == 0 { u64::from(g.cp_blkaddr) * g.bs as u64 } else { 0 };
        out.push(segs * seg_bytes + head);
    }
    out
}

/// Names the superblock gives the devices (as given to mkfs).
pub fn device_names(g: &Geo) -> Vec<String> {
    (0..MAX_DEVICES)
        .map(|i| DEVS_AT + i * ENTRY)
        .take_while(|&at| at + ENTRY <= g.raw.len() && g.raw[at] != 0)
        .map(|at| {
            let name = &g.raw[at..at + 64];
            let end = name.iter().position(|&b| b == 0).unwrap_or(64);
            String::from_utf8_lossy(&name[..end]).into_owned()
        })
        .collect()
}

/// Devices end to end.
pub struct Concat {
    parts: Vec<(Box<dyn DiskSource>, u64, u64)>,
}

impl Concat {
    /// `parts`: (device, offset of the volume on it, bytes it holds).
    pub fn new(parts: Vec<(Box<dyn DiskSource>, u64, u64)>) -> Concat {
        Concat { parts }
    }

    fn locate(&self, mut offset: u64) -> Option<(usize, u64, u64)> {
        for (i, (_, base, len)) in self.parts.iter().enumerate() {
            if offset < *len {
                return Some((i, base + offset, len - offset));
            }
            offset -= len;
        }
        None
    }
}

impl DiskSource for Concat {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some((i, at, room)) = self.locate(offset) else {
            return Ok(0);
        };
        let n = buf.len().min(room as usize);
        self.parts[i].0.read_at(at, &mut buf[..n])
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return match self.parts.first() {
                Some(p) => p.0.write_at(p.1, buf),
                None => Ok(0),
            };
        }
        let Some((i, at, room)) = self.locate(offset) else {
            return Err(std::io::Error::other("write past the end of the devices"));
        };
        let n = buf.len().min(room as usize);
        self.parts[i].0.write_at(at, &buf[..n])
    }
    fn flush(&self) -> std::io::Result<()> {
        for p in &self.parts {
            p.0.flush()?;
        }
        Ok(())
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.parts.iter().map(|p| p.2).sum())
    }
}

/// Puts the devices of a multi-device volume together: `sources[0]` holds
/// the superblock, the others follow in the order the superblock lists.
pub fn join(
    sources: Vec<(Box<dyn DiskSource>, u64)>,
) -> Result<(Box<dyn DiskSource>, Vec<String>, Vec<super::zone::Handle>)> {
    let first = sources
        .first()
        .ok_or_else(|| FsError::BadImage("no device given".into()))?;
    let (g, _) = super::layout::read_super(first.0.as_ref(), first.1)?;
    let lens = device_lengths(&g);
    if lens.len() < 2 {
        // one device: nothing to join
        let (s, b) = sources.into_iter().next().expect("one");
        return Ok((Box::new(Concat::new(vec![(s, b, u64::MAX / 4)])), Vec::new(), Vec::new()));
    }
    if sources.len() != lens.len() {
        return Err(FsError::WriteRefused(format!(
            "the volume spans {} devices and {} were given",
            lens.len(),
            sources.len()
        )));
    }
    for ((src, base), len) in sources.iter().zip(&lens) {
        if src.size()? < base + len {
            return Err(FsError::BadImage(
                "a device of the volume is smaller than the superblock says".into(),
            ));
        }
    }
    let names = device_names(&g);
    // A zoned volume: every device after the first (the one that holds the
    // metadata) takes its writes in block order through a zone buffer.
    let zoned = g.features & super::layout::F_BLKZONED != 0;
    let bs = g.bs as u64;
    let mut handles = Vec::new();
    let mut at = 0u64;
    let mut parts = Vec::new();
    for (i, ((s, b), l)) in sources.into_iter().zip(lens).enumerate() {
        let start = at;
        at += l;
        if zoned && i > 0 {
            let zone_blocks = u64::from(g.segs_per_sec) * u64::from(g.bps);
            let (z, pending) = super::zone::ZonedDev::new(s, zone_blocks, b / bs);
            handles.push(super::zone::Handle {
                pending,
                start_blk: (start / bs) as u32,
                end_blk: (at / bs) as u32,
                base: b,
            });
            parts.push((Box::new(z) as Box<dyn DiskSource>, b, l));
        } else {
            parts.push((s, b, l));
        }
    }
    Ok((Box::new(Concat::new(parts)), names, handles))
}
