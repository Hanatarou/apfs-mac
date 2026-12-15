//! File content reading (extents and legacy block map), symbolic links
//! and physical block reads.

use crate::fs_core::{FsError, Result};

use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::extents::{self, Hit};
use crate::fs_ext4::inode::{FLAG_ENCRYPT, FLAG_EXTENTS, FLAG_INLINE, Inode};
use crate::fs_ext4::util::le32;

impl Ext4Fs {
    /// Resolves a logical block of the inode to a Hit (Data/Hole/Uninit).
    pub(crate) fn resolve_logical(&self, ino: &Inode, logical: u64) -> Result<Hit> {
        if ino.flags & FLAG_EXTENTS != 0 {
            extents::lookup(&ino.iblock, logical, self.block_size, &mut |p, b| {
                self.read_phys_block(p, b)
            })
        } else {
            self.legacy_lookup(&ino.iblock, logical)
        }
    }

    /// Reads up to `buf.len()` bytes of the inode contents starting at `offset`.
    pub fn read_inode_range(&self, ino: &Inode, off: u64, buf: &mut [u8]) -> Result<usize> {
        if off >= ino.size || buf.is_empty() {
            return Ok(0);
        }
        if !ino.is_dir() && !ino.is_reg() && !ino.is_symlink() {
            return Err(FsError::NotAFile(format!("inode {}", ino.number)));
        }
        let want = ((buf.len() as u64).min(ino.size - off)) as usize;
        if ino.is_reg() && ino.flags & FLAG_ENCRYPT != 0 {
            if self.is_encrypted(ino) {
                return self.read_encrypted_range(ino, off, buf);
            }
            return Err(FsError::Unsupported("the file is encrypted".into()));
        }
        if ino.flags & FLAG_INLINE != 0 {
            let all = self.inline_content(ino)?;
            let from = off as usize;
            for (i, b) in buf[..want].iter_mut().enumerate() {
                *b = all.get(from + i).copied().unwrap_or(0);
            }
            return Ok(want);
        }
        self.read_blocks(ino, off, &mut buf[..want], |_, _| Ok(()))?;
        Ok(want)
    }

    /// Fills `buf` with the bytes of `ino` from `off` (already cut to the
    /// file size): each block read is handed to `per_block` (logical block
    /// number, its bytes) before it is copied, so a caller can decrypt it;
    /// holes and uninitialized extents are zeros.
    pub(crate) fn read_blocks(
        &self,
        ino: &Inode,
        off: u64,
        buf: &mut [u8],
        mut per_block: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        let want = buf.len();
        let bs = self.block_size as usize;
        let mut scratch = vec![0u8; bs];
        let mut done = 0usize;
        while done < want {
            let abs = off + done as u64;
            let logical = abs / self.block_size;
            let in_off = (abs % self.block_size) as usize;
            let take = (want - done).min(bs - in_off);
            match self.resolve_logical(ino, logical)? {
                Hit::Data(p) => {
                    self.read_phys_block(p, &mut scratch)?;
                    per_block(logical, &mut scratch)?;
                    buf[done..done + take].copy_from_slice(&scratch[in_off..in_off + take]);
                }
                _ => buf[done..done + take].fill(0),
            }
            done += take;
        }
        Ok(())
    }

    /// Content kept in the inode: i_block, then the "system.data" attribute.
    pub(crate) fn inline_content(&self, ino: &Inode) -> Result<Vec<u8>> {
        let mut all = ino.iblock.to_vec();
        let attrs = self.attributes_of(ino)?.0;
        if let Some(rest) = attrs.get(&(7, 4, b"data".to_vec())) {
            all.extend_from_slice(rest);
        }
        Ok(all)
    }

    /// Legacy block map (ext2/ext3): direct + indirections.
    fn legacy_lookup(&self, ib: &[u8; 60], logical: u64) -> Result<Hit> {
        let bps = self.block_size / 4;
        let ptr = |i: usize| le32(ib, i * 4) as u64;
        let to_hit = |p: u64| {
            if p == 0 { Hit::Hole } else { Hit::Data(p) }
        };
        if logical < 12 {
            return Ok(to_hit(ptr(logical as usize)));
        }
        let l1 = logical - 12;
        if l1 < bps {
            let ind = self.read_ptr_block(ptr(12))?;
            return Ok(to_hit(ind.get(l1 as usize).copied().unwrap_or(0)));
        }
        let l2 = l1 - bps;
        if l2 < bps * bps {
            let d = self.read_ptr_block(ptr(13))?;
            let p1 = d.get((l2 / bps) as usize).copied().unwrap_or(0);
            if p1 == 0 {
                return Ok(Hit::Hole);
            }
            let ind = self.read_ptr_block(p1)?;
            return Ok(to_hit(ind.get((l2 % bps) as usize).copied().unwrap_or(0)));
        }
        let l3 = l2 - bps * bps;
        if l3 < bps * bps * bps {
            let t = self.read_ptr_block(ptr(14))?;
            let p1 = t.get((l3 / (bps * bps)) as usize).copied().unwrap_or(0);
            if p1 == 0 {
                return Ok(Hit::Hole);
            }
            let d = self.read_ptr_block(p1)?;
            let p2 = d
                .get((l3 % (bps * bps) / bps) as usize)
                .copied()
                .unwrap_or(0);
            if p2 == 0 {
                return Ok(Hit::Hole);
            }
            let ind = self.read_ptr_block(p2)?;
            return Ok(to_hit(ind.get((l3 % bps) as usize).copied().unwrap_or(0)));
        }
        Err(FsError::Corrupt(
            "offset beyond the reach of the legacy block map".into(),
        ))
    }

    fn read_ptr_block(&self, phys: u64) -> Result<Vec<u64>> {
        if phys == 0 {
            return Ok(Vec::new());
        }
        let mut b = vec![0u8; self.block_size as usize];
        self.read_phys_block(phys, &mut b)?;
        Ok((0..self.block_size as usize / 4)
            .map(|i| le32(&b, i * 4) as u64)
            .collect())
    }

    /// true if the link target is embedded in i_block ("fast" symlink).
    pub fn is_fast_symlink(&self, ino: &Inode) -> bool {
        if !ino.is_symlink() {
            return false;
        }
        // the xattr block (file_acl) also counts in i_blocks
        let acl_blocks = if ino.file_acl > 0 {
            self.block_size / 512
        } else {
            0
        };
        ino.size < 60 && ino.blocks_512.saturating_sub(acl_blocks) == 0
    }

    /// Reads the target of a symbolic link.
    pub fn read_symlink(&self, path: &str) -> Result<String> {
        let (ino_num, _) = self.lookup_inode(path)?;
        let ino = self.read_inode(ino_num)?;
        if !ino.is_symlink() {
            return Err(FsError::NotAFile(format!(
                "{} is not a symbolic link",
                path
            )));
        }
        if ino.flags & FLAG_ENCRYPT != 0 {
            if self.is_encrypted(&ino) {
                return self.read_encrypted_symlink(&ino);
            }
            return Err(FsError::Unsupported("the file is encrypted".into()));
        }
        if self.is_fast_symlink(&ino) && ino.flags & FLAG_INLINE == 0 {
            let n = ino.size.min(60) as usize;
            Ok(String::from_utf8_lossy(&ino.iblock[..n]).into_owned())
        } else {
            let mut out = vec![0u8; ino.size as usize];
            let n = self.read_inode_range(&ino, 0, &mut out)?;
            out.truncate(n);
            Ok(String::from_utf8_lossy(&out).into_owned())
        }
    }
}
