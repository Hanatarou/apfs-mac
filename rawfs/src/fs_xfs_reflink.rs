//! Reflink copies inside one volume: the new file shares the data blocks of
//! the source. Every shared run gets one more reference in the refcount
//! btree of its AG (a run that was not shared yet starts at 2), the new
//! file owns the run in the reverse map too, and both inodes carry the
//! reflink flag (`XFS_DIFLAG2_REFLINK`), so a later overwrite or delete
//! knows the blocks may be shared. All of it happens in one transaction.
//!
//! Needs a volume made with the reflink feature: turning it on later means
//! creating a refcount btree root in every AG, which only `xfs_repair -c
//! reflink=1` does with the full AG accounting, so it is refused here.

use super::alloc::{Owner, RMAP_OFF_UNWRITTEN};
use super::btree::Tree;
use super::dir::ftype_of;
use super::dirw::DirOp;
use super::inode::*;
use super::util::*;
use super::write::{check_can_add, check_can_change, check_name, inherit};
use super::{Vol, XfsFs};
use crate::fs_core::{FsError, Result};

/// A record that is shared "forever" (the count cannot grow any more).
const REFC_MAX: u32 = u32::MAX;
/// Start bit of the copy-on-write staging records (not shared data).
const REFC_COW: u32 = 0x8000_0000;

fn refc_key(b: u32) -> Vec<u8> {
    let mut r = vec![0u8; 12];
    put32(&mut r, 0, b);
    r
}

fn refc_rec(s: u32, l: u32, c: u32) -> Vec<u8> {
    let mut r = vec![0u8; 12];
    put32(&mut r, 0, s);
    put32(&mut r, 4, l);
    put32(&mut r, 8, c);
    r
}

impl Vol {
    /// Adds one reference to every block of [bno, bno+len) in the refcount
    /// btree of `agno`, then merges neighbours with equal counts (xfs_repair
    /// wants the records merged).
    pub fn refcount_inc(&mut self, agno: u32, bno: u32, len: u32) -> Result<()> {
        let end = bno
            .checked_add(len)
            .ok_or_else(|| FsError::Corrupt("extent past the end of the AG".into()))?;
        let mut at = bno;
        while at < end {
            let cover = self.bt_le(agno, Tree::Refc, &refc_key(at))?.filter(|r| {
                let (s, l) = (be32(r, 0), be32(r, 4));
                s & REFC_COW == 0 && s <= at && u64::from(s) + u64::from(l) > u64::from(at)
            });
            let Some(r) = cover else {
                // A run nobody shares yet: it starts at two owners.
                let next = self
                    .bt_ge(agno, Tree::Refc, &refc_key(at))?
                    .map(|r| be32(&r, 0))
                    .filter(|&s| s & REFC_COW == 0)
                    .unwrap_or(u32::MAX);
                let stop = next.min(end);
                if stop <= at {
                    return Err(FsError::Corrupt("refcount record of length 0".into()));
                }
                self.bt_insert(agno, Tree::Refc, &refc_rec(at, stop - at, 2))?;
                at = stop;
                continue;
            };
            let (s, l, c) = (be32(&r, 0), be32(&r, 4), be32(&r, 8));
            if l == 0 {
                return Err(FsError::Corrupt("refcount record of length 0".into()));
            }
            let rec_end = u64::from(s) + u64::from(l);
            let stop = rec_end.min(u64::from(end)) as u32;
            self.bt_delete(agno, Tree::Refc, &refc_key(s))?;
            if s < at {
                self.bt_insert(agno, Tree::Refc, &refc_rec(s, at - s, c))?;
            }
            let nc = if c == REFC_MAX { c } else { c + 1 };
            self.bt_insert(agno, Tree::Refc, &refc_rec(at, stop - at, nc))?;
            if rec_end > u64::from(stop) {
                let rest = (rec_end - u64::from(stop)) as u32;
                self.bt_insert(agno, Tree::Refc, &refc_rec(stop, rest, c))?;
            }
            at = stop;
        }
        self.refcount_normalize(agno, bno, end)
    }

    /// Merges contiguous records with the same count, from the record
    /// before `from` up to the one that starts at or after `to`.
    fn refcount_normalize(&mut self, agno: u32, from: u32, to: u32) -> Result<()> {
        let first = match self.bt_le(agno, Tree::Refc, &refc_key(from))? {
            Some(r) => match self.bt_prev(agno, Tree::Refc, &r)? {
                Some(p) if p.len() >= 12 && be32(&p, 0) & REFC_COW == 0 => p,
                _ => r,
            },
            None => match self.bt_ge(agno, Tree::Refc, &refc_key(from))? {
                Some(r) => r,
                None => return Ok(()),
            },
        };
        let mut cur = first;
        for _ in 0..1_000_000 {
            if be32(&cur, 0) & REFC_COW != 0 {
                break;
            }
            let Some(n) = self.bt_next(agno, Tree::Refc, &cur)? else {
                break;
            };
            if be32(&n, 0) & REFC_COW != 0 {
                break;
            }
            let cur_end = u64::from(be32(&cur, 0)) + u64::from(be32(&cur, 4));
            if cur_end == u64::from(be32(&n, 0)) && be32(&cur, 8) == be32(&n, 8) {
                let total = u64::from(be32(&cur, 4)) + u64::from(be32(&n, 4));
                let total = u32::try_from(total)
                    .map_err(|_| FsError::Corrupt("refcount record too long".into()))?;
                self.bt_delete(agno, Tree::Refc, &refc_key(be32(&n, 0)))?;
                let mut m = cur.clone();
                put32(&mut m, 4, total);
                self.bt_update(agno, Tree::Refc, &m)?;
                cur = m;
                continue;
            }
            if be32(&n, 0) >= to {
                break;
            }
            cur = n;
        }
        Ok(())
    }
}

impl XfsFs {
    /// Whether `reflink_copy` can work on this volume.
    pub(crate) fn can_reflink(&self) -> bool {
        self.vol.sb.has_reflink()
    }

    /// Creates `to` as a reflink copy of the regular file `from`.
    pub(crate) fn reflink_copy(&mut self, from: &str, to: &str) -> Result<()> {
        if !self.vol.sb.has_reflink() {
            return Err(FsError::WriteRefused(
                "this volume was made without the reflink feature, and turning it on needs a \
                 refcount btree in every allocation group (xfs_repair -c reflink=1)"
                    .into(),
            ));
        }
        let mut src = self.resolve(from)?;
        if !src.is_reg() {
            return Err(FsError::WriteRefused(
                "only regular files can be copied with reflink".into(),
            ));
        }
        if src.flags() & DIFLAG_REALTIME != 0 {
            return Err(FsError::WriteRefused(
                "files on the realtime device cannot share blocks (there is no refcount btree for it)"
                    .into(),
            ));
        }
        let (dir, name) = self.parent(to)?;
        check_name(&name)?;
        if self.child(&dir, &name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{name}' already exists")));
        }
        check_can_add(&dir)?;
        // Marking the source changes it: not for an immutable one.
        check_can_change(&src, from)?;
        let map = self.vol.fork_map(&src, false)?;
        let attrs = self.vol.attrs(&src)?;
        let agno = self.vol.sb.ino_agno(dir.ino);
        let mut new = self.vol.ialloc(agno, S_IFREG | (src.mode() & 0o7777))?;
        new.set_owner(src.uid(), src.gid());
        inherit(&mut new, &dir, false);
        new.set_nlink(1);
        if !attrs.is_empty() {
            self.vol.attr_store(&mut new, attrs)?;
        }
        self.vol
            .pptr_change(&mut new, None, Some((dir.ino, name.as_bytes())))?;
        let mut blocks = 0u64;
        for e in &map {
            let ag = self.vol.sb.fsb_agno(e.block);
            let bno = self.vol.sb.fsb_agbno(e.block);
            let n = u32::try_from(e.len)
                .map_err(|_| FsError::Corrupt("extent too long".into()))?;
            self.vol.fix_agfl(ag)?;
            self.vol.refcount_inc(ag, bno, n)?;
            let mut o = Owner::data(new.ino, e.off);
            if e.unwritten {
                o.offset |= RMAP_OFF_UNWRITTEN;
            }
            self.vol.fix_agfl(ag)?;
            self.vol.rmap_add(ag, bno, n, o)?;
            blocks += e.len;
        }
        new.set_nblocks(new.nblocks() + blocks);
        let f2 = new.flags2() | DIFLAG2_REFLINK;
        put64(&mut new.raw, DI_FLAGS2, f2);
        self.vol.store_map(&mut new, &map, false)?;
        new.set_size(src.size());
        new.touch_modified();
        self.vol.iput(&new)?;
        let f2 = src.flags2() | DIFLAG2_REFLINK;
        if f2 != src.flags2() {
            put64(&mut src.raw, DI_FLAGS2, f2);
            src.touch_changed();
            self.vol.iput(&src)?;
        }
        self.dir_change(
            dir.ino,
            DirOp::Add(name.as_bytes(), new.ino, ftype_of(new.mode())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_layout() {
        let r = refc_rec(7, 9, 2);
        assert_eq!(be32(&r, 0), 7);
        assert_eq!(be32(&r, 4), 9);
        assert_eq!(be32(&r, 8), 2);
        assert_eq!(refc_key(5).len(), 12);
        assert_eq!(REFC_COW, 1 << 31);
    }
}
