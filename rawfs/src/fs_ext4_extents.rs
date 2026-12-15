//! Extent tree (EXT4_EXTENTS_FL): lookup, collection and building.

use crate::fs_core::{FsError, Result};

use crate::fs_ext4::util::{le16, le32, put16, put32};

pub const EH_MAGIC: u16 = 0xF30A;
pub const MAX_DEPTH: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Hit {
    Data(u64),
    Hole,
    Uninit,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtentRun {
    /// Starting logical block within the file.
    pub eb: u64,
    /// Physical block in the filesystem.
    pub phys: u64,
    pub len: u32,
    /// true = uninitialized extent (reads as zeros).
    pub uninit: bool,
}

fn header(b: &[u8]) -> Result<(u16, u16, u16)> {
    if b.len() < 12 {
        return Err(FsError::Corrupt("truncated extent block".into()));
    }
    let magic = le16(b, 0);
    if magic != EH_MAGIC {
        return Err(FsError::Corrupt(format!(
            "invalid extent tree magic (0x{:04X})",
            magic
        )));
    }
    Ok((le16(b, 2), le16(b, 4), le16(b, 6)))
}

pub type BlockReader<'a> = &'a mut dyn FnMut(u64, &mut [u8]) -> Result<()>;

/// Resolves a logical block of the file.
pub fn lookup(root: &[u8], logical: u64, bs: u64, rb: BlockReader<'_>) -> Result<Hit> {
    walk(root, logical, bs, rb, MAX_DEPTH)
}

fn walk(b: &[u8], logical: u64, bs: u64, rb: BlockReader<'_>, guard: u32) -> Result<Hit> {
    if guard == 0 {
        return Err(FsError::Corrupt("extent tree too deep".into()));
    }
    let (entries, _max, depth) = header(b)?;
    if depth == 0 {
        for i in 0..entries as usize {
            let o = 12 + i * 12;
            if o + 12 > b.len() {
                return Err(FsError::Corrupt("extent out of the block bounds".into()));
            }
            let eb = le32(b, o) as u64;
            let el = le16(b, o + 4) as u64;
            let (len, uninit) = if el > 32768 {
                (el - 32768, true)
            } else {
                (el, false)
            };
            if len == 0 {
                continue;
            }
            if logical >= eb && logical < eb + len {
                let start = ((le16(b, o + 6) as u64) << 32) | le32(b, o + 8) as u64;
                return Ok(if uninit {
                    Hit::Uninit
                } else {
                    Hit::Data(start + logical - eb)
                });
            }
        }
        Ok(Hit::Hole)
    } else {
        let mut leaf = None;
        for i in 0..entries as usize {
            let o = 12 + i * 12;
            if o + 12 > b.len() {
                return Err(FsError::Corrupt("index out of the block bounds".into()));
            }
            let ei = le32(b, o) as u64;
            if logical >= ei {
                leaf = Some(((le16(b, o + 8) as u64) << 32) | le32(b, o + 4) as u64);
            } else {
                break;
            }
        }
        match leaf {
            None => Ok(Hit::Hole),
            Some(p) => {
                let mut nb = vec![0u8; bs as usize];
                rb(p, &mut nb)?;
                walk(&nb, logical, bs, rb, guard - 1)
            }
        }
    }
}

/// The blocks that hold the tree itself (index and leaf nodes below the
/// root). They belong to the file and are freed with it.
pub fn index_blocks(root: &[u8], bs: u64, rb: BlockReader<'_>) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    walk_index(root, bs, rb, MAX_DEPTH, &mut out)?;
    Ok(out)
}

fn walk_index(
    b: &[u8],
    bs: u64,
    rb: BlockReader<'_>,
    guard: u32,
    out: &mut Vec<u64>,
) -> Result<()> {
    if guard == 0 {
        return Err(FsError::Corrupt("extent tree too deep".into()));
    }
    let (entries, _max, depth) = header(b)?;
    if depth == 0 {
        return Ok(());
    }
    for i in 0..entries as usize {
        let o = 12 + i * 12;
        if o + 12 > b.len() {
            return Err(FsError::Corrupt("index out of the block bounds".into()));
        }
        let p = ((le16(b, o + 8) as u64) << 32) | le32(b, o + 4) as u64;
        out.push(p);
        let mut nb = vec![0u8; bs as usize];
        rb(p, &mut nb)?;
        walk_index(&nb, bs, rb, guard - 1, out)?;
    }
    Ok(())
}

/// Collects all extents (in logical order), including uninitialized ones.
pub fn collect(root: &[u8], bs: u64, rb: BlockReader<'_>) -> Result<Vec<ExtentRun>> {
    let mut out = Vec::new();
    walk_collect(root, bs, rb, MAX_DEPTH, &mut out)?;
    Ok(out)
}

fn walk_collect(
    b: &[u8],
    bs: u64,
    rb: BlockReader<'_>,
    guard: u32,
    out: &mut Vec<ExtentRun>,
) -> Result<()> {
    if guard == 0 {
        return Err(FsError::Corrupt("extent tree too deep".into()));
    }
    let (entries, _max, depth) = header(b)?;
    if depth == 0 {
        for i in 0..entries as usize {
            let o = 12 + i * 12;
            if o + 12 > b.len() {
                return Err(FsError::Corrupt("extent out of the block bounds".into()));
            }
            let eb = le32(b, o) as u64;
            let el = le16(b, o + 4) as u64;
            let (len, uninit) = if el > 32768 {
                (el - 32768, true)
            } else {
                (el, false)
            };
            if len == 0 {
                continue;
            }
            let start = ((le16(b, o + 6) as u64) << 32) | le32(b, o + 8) as u64;
            out.push(ExtentRun {
                eb,
                phys: start,
                len: len as u32,
                uninit,
            });
        }
        Ok(())
    } else {
        for i in 0..entries as usize {
            let o = 12 + i * 12;
            if o + 12 > b.len() {
                return Err(FsError::Corrupt("index out of the block bounds".into()));
            }
            let p = ((le16(b, o + 8) as u64) << 32) | le32(b, o + 4) as u64;
            let mut nb = vec![0u8; bs as usize];
            rb(p, &mut nb)?;
            walk_collect(&nb, bs, rb, guard - 1, out)?;
        }
        Ok(())
    }
}

/// Longest initialized extent.
pub const MAX_LEN: u32 = 32768;

/// Entries one tree block holds.
fn per_block(bs: u64, tail: bool) -> usize {
    (bs as usize - 12 - if tail { 12 } else { 0 }) / 12
}

/// Tree blocks needed below the 4-entry root for `runs` extents.
pub fn nodes_needed(runs: usize, bs: u64, tail: bool) -> usize {
    let per = per_block(bs, tail);
    let (mut count, mut total) = (runs, 0);
    while count > 4 {
        count = count.div_ceil(per);
        total += count;
    }
    total
}

/// Joins neighbouring runs that continue each other.
pub fn merge(runs: &[ExtentRun]) -> Vec<ExtentRun> {
    let mut out: Vec<ExtentRun> = Vec::with_capacity(runs.len());
    for r in runs {
        if let Some(last) = out.last_mut() {
            if !last.uninit
                && !r.uninit
                && last.eb + u64::from(last.len) == r.eb
                && last.phys + u64::from(last.len) == r.phys
                && last.len + r.len <= MAX_LEN
            {
                last.len += r.len;
                continue;
            }
        }
        out.push(*r);
    }
    out
}

/// A tree block to be written: where and what.
pub type Node = (u64, Vec<u8>);

fn fill(block: &mut [u8], depth: u16, max: usize, entries: &[(u64, [u8; 12])]) {
    put16(block, 0, EH_MAGIC);
    put16(block, 2, entries.len() as u16);
    put16(block, 4, max as u16);
    put16(block, 6, depth);
    for (i, (_, e)) in entries.iter().enumerate() {
        block[12 + i * 12..24 + i * 12].copy_from_slice(e);
    }
}

/// Builds the tree root (60-byte i_block) and the blocks below it from runs
/// in logical order. `blocks` must hold `nodes_needed` block numbers;
/// `csum = Some(seed, inum, generation)` when the volume uses metadata_csum.
pub fn build(
    runs: &[ExtentRun],
    blocks: &[u64],
    bs: u64,
    csum: Option<(u32, u32, u32)>,
) -> Result<([u8; 60], Vec<Node>)> {
    let per = per_block(bs, csum.is_some());
    // The entries of the level being grouped, with their first logical block.
    let mut level: Vec<(u64, [u8; 12])> = runs
        .iter()
        .map(|r| {
            let mut e = [0u8; 12];
            put32(&mut e, 0, r.eb as u32);
            let len = if r.uninit { r.len + MAX_LEN } else { r.len };
            put16(&mut e, 4, len as u16);
            put16(&mut e, 6, (r.phys >> 32) as u16);
            put32(&mut e, 8, r.phys as u32);
            (r.eb, e)
        })
        .collect();
    let mut free = blocks.iter().copied();
    let mut nodes = Vec::new();
    let mut depth = 0u16;
    while level.len() > 4 {
        let mut above = Vec::new();
        for group in level.chunks(per) {
            let at = free.next().ok_or_else(|| {
                FsError::WriteRefused(
                    "fragmentation requires an extent node and no block was reserved".into(),
                )
            })?;
            let mut block = vec![0u8; bs as usize];
            fill(&mut block, depth, per, group);
            if let Some((seed, inum, generation)) = csum {
                let tail = 12 + per * 12;
                let c = crate::fs_ext4::util::crc32c_raw(
                    crate::fs_ext4::util::crc32c_raw(
                        crate::fs_ext4::util::crc32c_raw(seed, &inum.to_le_bytes()),
                        &generation.to_le_bytes(),
                    ),
                    &block[..tail],
                );
                block[tail..tail + 4].copy_from_slice(&c.to_le_bytes());
            }
            nodes.push((at, block));
            // An index entry: first logical block, then the child.
            let first = group[0].0;
            let mut e = [0u8; 12];
            put32(&mut e, 0, first as u32);
            put32(&mut e, 4, at as u32);
            put16(&mut e, 8, (at >> 32) as u16);
            above.push((first, e));
        }
        level = above;
        depth += 1;
    }
    let mut root = [0u8; 60];
    fill(&mut root, depth, 4, &level);
    Ok((root, nodes))
}
