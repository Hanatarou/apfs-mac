//! The block map of ext2/ext3: direct pointers and one to three levels of
//! pointer blocks.

use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::extents::ExtentRun;
use crate::fs_ext4::inode::Inode;
use crate::fs_ext4::util::{le32, put32};

/// Pointer blocks needed to map `count` blocks without holes.
pub(crate) fn pointer_blocks(count: u64, block: u64) -> Result<u64> {
    let per = block / 4;
    let mut left = count.saturating_sub(12);
    let mut total = 0u64;
    let mut reach = per;
    for _level in 1..=3 {
        if left == 0 {
            return Ok(total);
        }
        let here = left.min(reach);
        let mut n = here;
        let mut span = reach;
        while span > 1 {
            n = n.div_ceil(per);
            total += n;
            span /= per;
        }
        left -= here;
        reach *= per;
    }
    if left > 0 {
        return Err(FsError::WriteRefused(
            "the file is too large for the old block map".into(),
        ));
    }
    Ok(total)
}

/// The i_block and pointer blocks that map `data`, in order. `spare` holds
/// exactly [`pointer_blocks`] free blocks.
pub(crate) fn build(
    data: &[u64],
    spare: &[u64],
    block: u64,
) -> Result<([u8; 60], Vec<(u64, Vec<u8>)>)> {
    if data.iter().chain(spare).any(|&p| p > u64::from(u32::MAX)) {
        return Err(FsError::WriteRefused(
            "the file is too large for the old block map".into(),
        ));
    }
    let mut iblock = [0u8; 60];
    let mut out = Vec::new();
    for (i, &p) in data.iter().take(12).enumerate() {
        put32(&mut iblock, i * 4, p as u32);
    }
    let per = (block / 4) as usize;
    let mut start = 12usize.min(data.len());
    let mut spare = spare.iter().copied();
    let mut reach = per;
    for level in 1..=3u32 {
        if start >= data.len() {
            break;
        }
        let end = data.len().min(start.saturating_add(reach));
        let mut plain = data[start..end].iter().copied();
        let top = walk(&mut plain, &mut spare, level, block as usize, &mut out)?;
        put32(&mut iblock, (11 + level as usize) * 4, top as u32);
        start = end;
        reach = reach.saturating_mul(per);
    }
    Ok((iblock, out))
}

/// One pointer block of `level` and everything below it.
fn walk(
    data: &mut std::iter::Copied<std::slice::Iter<'_, u64>>,
    spare: &mut dyn Iterator<Item = u64>,
    level: u32,
    block: usize,
    out: &mut Vec<(u64, Vec<u8>)>,
) -> Result<u64> {
    let at = spare
        .next()
        .ok_or_else(|| FsError::Corrupt("empty allocation".into()))?;
    let mut content = vec![0u8; block];
    for slot in 0..block / 4 {
        if data.len() == 0 {
            break;
        }
        let value = if level == 1 {
            data.next().unwrap_or(0)
        } else {
            walk(data, spare, level - 1, block, out)?
        };
        put32(&mut content, slot * 4, value as u32);
    }
    out.push((at, content));
    Ok(at)
}

/// Everything a block map holds: data blocks in order and pointer blocks.
#[derive(Default)]
pub(crate) struct Mapped {
    pub data: Vec<u64>,
    pub pointers: Vec<u64>,
}

impl Ext4Fs {
    pub(crate) fn block_map_of(&self, inode: &Inode) -> Result<Mapped> {
        let mut found = Mapped::default();
        for i in 0..12 {
            let p = u64::from(le32(&inode.iblock, i * 4));
            if p != 0 {
                found.data.push(p);
            }
        }
        for level in 1..=3u32 {
            let p = u64::from(le32(&inode.iblock, (11 + level as usize) * 4));
            if p != 0 {
                self.walk_pointers(p, level, &mut found)?;
            }
        }
        Ok(found)
    }

    fn walk_pointers(&self, at: u64, level: u32, found: &mut Mapped) -> Result<()> {
        // A loop in a damaged map must not run forever.
        if found.pointers.len() as u64 + found.data.len() as u64 > self.sb.blocks_count {
            return Err(FsError::Corrupt("block map loops".into()));
        }
        let mut block = vec![0u8; self.block_size as usize];
        self.read_phys_block(at, &mut block)?;
        found.pointers.push(at);
        for word in block.chunks(4) {
            let p = u64::from(le32(word, 0));
            if p == 0 {
                continue;
            }
            if level == 1 {
                found.data.push(p);
            } else {
                self.walk_pointers(p, level - 1, found)?;
            }
        }
        Ok(())
    }

    /// Writes the pointer blocks of a new map into `spare`.
    pub(crate) fn rebuild_map(&self, data: &[u64], spare: &[u64]) -> Result<[u8; 60]> {
        let (iblock, blocks) = build(data, spare, self.block_size)?;
        for (at, content) in &blocks {
            self.write_phys(*at, content)?;
        }
        Ok(iblock)
    }
}

/// The blocks of allocation runs, one by one.
pub(crate) fn blocks_of(runs: &[ExtentRun]) -> Vec<u64> {
    runs.iter()
        .flat_map(|r| r.phys..r.phys + u64::from(r.len))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_uses_exactly_the_counted_pointer_blocks() {
        for count in [0u64, 1, 12, 13, 268, 269, 524, 525, 65804, 65805, 70000] {
            let need = pointer_blocks(count, 1024).unwrap();
            let data: Vec<u64> = (1000..1000 + count).collect();
            let spare: Vec<u64> = (500_000..500_000 + need).collect();
            let (_, blocks) = build(&data, &spare, 1024).unwrap();
            assert_eq!(blocks.len() as u64, need, "{count}");
        }
    }
}
