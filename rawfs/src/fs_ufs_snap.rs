//! UFS snapshots: keeping them valid while the volume is written.
//!
//! A snapshot (FreeBSD `ffs_snapshot`, NetBSD `ffs_snapshot.c`) is a regular
//! file with `SF_SNAPSHOT` whose inode number is listed in
//! `fs_snapinum[]`. Its block map is indexed by the *fragment address of the
//! volume's blocks*: logical block `lbn` of the snapshot describes volume
//! block `lbn` (fragment `lbn * frag`), for `numblks = ceil(fs_size / frag)`
//! blocks. An entry says:
//!
//! * `0`: the block was in use when the snapshot was taken and has not been
//!   copied yet; the snapshot reads the volume's own block, so it must be
//!   copied before the volume changes it;
//! * `BLK_NOCOPY` (1): the block was free then, nothing to keep;
//! * `BLK_SNAP` (2): held by another snapshot, not needed here;
//! * anything else: the address of the block holding the old contents (a
//!   copy placed in the snapshot's own pointer blocks), or, when it equals
//!   `lbn * frag`, the volume block itself, claimed by the snapshot when
//!   its file was deleted.
//!
//! This writer keeps the snapshots valid the way the kernel does:
//!
//! * before any block of the volume is overwritten, every snapshot whose
//!   entry for it is 0 gets a copy of the old contents (`ffs_copyonwrite`);
//! * space that is freed is offered to the snapshots first
//!   (`ffs_snapblkfree`): a whole block nobody has copied is claimed by the
//!   first snapshot that wants it and is not freed; a fragment is copied
//!   into every snapshot that wants it and then freed; `BLK_SNAP` entries
//!   become `BLK_NOCOPY`;
//! * deleting a snapshot file first takes it out of the list and clears its
//!   markers (`ffs_snapremove`), after which its blocks go through the
//!   normal path above for the snapshots that remain.
//!
//! The list at the end of the snapshot file (`snapblklist`) is only a hint
//! the kernel rebuilds; it is never needed to find the entries.

use std::collections::BTreeSet;

use super::inode::{Dinode, IFMT, IFREG, NDADDR, SF_SNAPINVAL, SF_SNAPSHOT};
use super::{UfsFs, sb};
use crate::fs_core::{FsError, Result};

/// Entry of a block that was free when the snapshot was taken.
pub const BLK_NOCOPY: u64 = 1;
/// Entry of a block that another snapshot holds.
pub const BLK_SNAP: u64 = 2;
/// Blocks whose copy may be in progress at once (nested copies of the
/// blocks the copy itself has to write).
const MAX_ACTIVE: usize = 16;

/// The snapshots of an open volume.
#[derive(Default)]
pub struct SnapState {
    /// Snapshot inodes, in `fs_snapinum` order (the kernel's order).
    pub inos: Vec<u64>,
    /// Blocks a snapshot map describes.
    pub numblks: u64,
    /// Why the snapshots cannot be kept valid, when they cannot.
    pub problem: Option<String>,
    /// Blocks being copied right now.
    active: BTreeSet<u64>,
}

/// Where the map entry of a block is stored.
enum Slot {
    Direct(usize),
    /// Pointer block (fragment address) and index inside it.
    Ind(u64, u64),
    Missing,
}

fn refuse(m: &str) -> FsError {
    FsError::WriteRefused(m.to_string())
}

impl UfsFs {
    /// Reads and checks the snapshot list of the superblock.
    pub(super) fn load_snapshots(&mut self) {
        let mut st = SnapState::default();
        let list = self.sb.snapshots();
        if !list.is_empty() {
            st.numblks = self.sb.size.div_ceil(self.sb.frag);
            for &n in &list {
                let ino = u64::from(n);
                if st.inos.contains(&ino) {
                    st.problem = Some(format!("snapshot inode {ino} is listed twice"));
                    break;
                }
                match self.check_snapshot(ino, st.numblks) {
                    Ok(()) => st.inos.push(ino),
                    Err(m) => {
                        st.problem = Some(m);
                        break;
                    }
                }
            }
        }
        self.snap = st;
    }

    /// A listed snapshot must be a regular file marked `SF_SNAPSHOT` (and
    /// not still being made), as long as its map, with every pointer block
    /// of the map in place so that an entry can always be set.
    fn check_snapshot(&self, ino: u64, numblks: u64) -> std::result::Result<(), String> {
        let d = self
            .read_inode(ino)
            .map_err(|e| format!("snapshot inode {ino}: {e}"))?;
        if d.mode() & IFMT != IFREG || d.flags() & SF_SNAPSHOT == 0 {
            return Err(format!("inode {ino}, listed as a snapshot, is not one"));
        }
        if d.flags() & SF_SNAPINVAL != 0 || d.nlink() == 0 {
            return Err(format!(
                "snapshot inode {ino} is marked invalid or has no name left"
            ));
        }
        let short = format!(
            "snapshot inode {ino} is shorter than its block map or lacks a pointer block of it"
        );
        if d.size() < numblks.saturating_mul(self.sb.bsize) {
            return Err(short);
        }
        let mut lbn = NDADDR as u64;
        while lbn < numblks {
            match self.slot_of(&d, lbn) {
                Ok(Slot::Missing) => return Err(short),
                Ok(_) => {}
                Err(e) => return Err(format!("snapshot inode {ino}: {e}")),
            }
            lbn += self.sb.nindir;
        }
        Ok(())
    }

    /// Where the map entry of block `lbn` of snapshot inode `d` lives.
    fn slot_of(&self, d: &Dinode, lbn: u64) -> Result<Slot> {
        if lbn < NDADDR as u64 {
            return Ok(Slot::Direct(lbn as usize));
        }
        let n = self.sb.nindir;
        let mut rest = lbn - NDADDR as u64;
        let mut span = n;
        for level in 0..3 {
            if rest < span {
                let mut addr = d.ib(level);
                let mut unit = span / n;
                for step in 0..=level {
                    if addr == 0 {
                        return Ok(Slot::Missing);
                    }
                    if step == level {
                        return Ok(Slot::Ind(addr, rest / unit));
                    }
                    let blk = self.indirect(addr)?;
                    addr = self.ptr_at(&blk, rest / unit);
                    rest %= unit;
                    unit = (unit / n).max(1);
                }
            }
            rest -= span;
            span = span.saturating_mul(n);
        }
        Err(FsError::Corrupt(
            "snapshot block past the triple indirect range".into(),
        ))
    }

    /// The entry of block `lbn` in the map of snapshot inode `d`.
    fn snap_entry(&self, d: &Dinode, lbn: u64) -> Result<u64> {
        self.bmap(d, lbn)
    }

    /// Sets the entry of block `lbn` of snapshot `k`; `blocks` is the
    /// space (in 512-byte units) the snapshot gains by it.
    fn snap_set(&mut self, k: usize, lbn: u64, v: u64, blocks: u64) -> Result<()> {
        let ino = self.snap.inos[k];
        let mut d = self.read_inode(ino)?;
        let mut inode_changed = blocks != 0;
        match self.slot_of(&d, lbn)? {
            Slot::Direct(i) => {
                d.set_db(i, v);
                inode_changed = true;
            }
            Slot::Ind(addr, idx) => {
                let psz = if self.sb.ufs2 { 8 } else { 4 };
                let mut b = vec![0u8; psz];
                if self.sb.ufs2 {
                    self.sb.e.p64(&mut b, 0, v);
                } else {
                    self.sb.e.p32(&mut b, 0, v as u32);
                }
                self.write_meta_nocow(addr * self.sb.fsize + idx * psz as u64, &b)?;
            }
            Slot::Missing => {
                return Err(refuse("a snapshot lacks the pointer block for this entry"));
            }
        }
        if inode_changed {
            d.set_blocks(d.blocks().saturating_add(blocks));
            self.write_inode(&mut d)?;
        }
        Ok(())
    }

    /// Reads the (old) contents of volume block `lbn`; the part past the
    /// end of the volume reads as zeros.
    fn read_volume_block(&self, lbn: u64) -> Result<Vec<u8>> {
        let bs = self.sb.bsize as usize;
        let mut old = vec![0u8; bs];
        let at = lbn * self.sb.bsize;
        let avail = (self.sb.size * self.sb.fsize)
            .saturating_sub(at)
            .min(bs as u64) as usize;
        self.read_at(at, &mut old[..avail])?;
        Ok(old)
    }

    /// Allocates `n` whole blocks for copies (as the kernel does, past the
    /// free-space reserve) and returns their fragment addresses.
    fn alloc_copy_blocks(&mut self, near: u64, n: usize) -> Result<Vec<u64>> {
        let frag = self.sb.frag;
        let pref = (near * frag / self.sb.fpg).min(u64::from(self.sb.ncg) - 1);
        let runs = self.alloc_blocks(pref, n as u64)?;
        let mut out = Vec::with_capacity(n);
        for r in runs {
            for k in 0..r.frags / frag {
                out.push(r.addr + k * frag);
            }
        }
        Ok(out)
    }

    /// Puts `old` into new blocks for the snapshots `need` (their entries
    /// for `lbn` get the copies): allocate, make the allocation durable,
    /// write the copy, then point.
    fn copy_into(&mut self, lbn: u64, need: &[usize], old: &[u8]) -> Result<()> {
        let addrs = self.alloc_copy_blocks(lbn, need.len())?;
        self.commit_cgs()?;
        for a in &addrs {
            self.put_direct(a * self.sb.fsize, old)?;
        }
        self.flush()?;
        let units = self.sb.bsize / 512;
        for (k, a) in need.iter().zip(&addrs) {
            self.snap_set(*k, lbn, *a, units)?;
        }
        self.flush()
    }

    /// Before the bytes `off..off + len` of the volume change: every
    /// snapshot gets the old contents of the blocks it still needs.
    pub(super) fn cow_range(&mut self, off: u64, len: usize) -> Result<()> {
        if self.snap.inos.is_empty() || len == 0 {
            return Ok(());
        }
        let bs = self.sb.bsize;
        let first = off / bs;
        let last = (off + len as u64 - 1) / bs;
        for lbn in first..=last {
            if lbn >= self.snap.numblks {
                break;
            }
            self.cow_block(lbn)?;
        }
        Ok(())
    }

    fn cow_block(&mut self, lbn: u64) -> Result<()> {
        if self.snap.active.contains(&lbn) {
            return Ok(());
        }
        let mut need = Vec::new();
        for k in 0..self.snap.inos.len() {
            let d = self.read_inode(self.snap.inos[k])?;
            if self.snap_entry(&d, lbn)? == 0 {
                need.push(k);
            }
        }
        if need.is_empty() {
            return Ok(());
        }
        if self.snap.active.len() >= MAX_ACTIVE {
            return Err(refuse("copy-on-write for the snapshots nests too deeply"));
        }
        self.snap.active.insert(lbn);
        let r = self
            .read_volume_block(lbn)
            .and_then(|old| self.copy_into(lbn, &need, &old));
        self.snap.active.remove(&lbn);
        r
    }

    /// `ffs_snapblkfree`: `nfrags` fragments at `bno` are being freed.
    /// True when a snapshot kept the block, which must then not be freed.
    pub(super) fn snap_blkfree(&mut self, bno: u64, nfrags: u64) -> Result<bool> {
        let frag = self.sb.frag;
        let lbn = bno / frag;
        if self.snap.inos.is_empty() || lbn >= self.snap.numblks {
            return Ok(false);
        }
        let full = nfrags == frag && bno % frag == 0;
        let units = self.sb.bsize / 512;
        let mut claimed = false;
        let mut saved: Option<Vec<u8>> = None;
        let mut k = 0;
        while k < self.snap.inos.len() {
            let d = self.read_inode(self.snap.inos[k])?;
            let e = self.snap_entry(&d, lbn)?;
            if e == 0 {
                claimed = true;
            } else if e == BLK_SNAP {
                if claimed {
                    return Err(FsError::Corrupt(
                        "snapshot block marked as held by a snapshot but wanted by another".into(),
                    ));
                }
                self.snap_set(k, lbn, BLK_NOCOPY, 0)?;
                k += 1;
                continue;
            } else {
                k += 1;
                continue;
            }
            if full {
                // the first snapshot that wants the block takes it
                self.snap_set(k, lbn, bno, units)?;
                return Ok(true);
            }
            let old = match saved.take() {
                Some(v) => v,
                None => self.read_volume_block(lbn)?,
            };
            self.copy_into(lbn, &[k], &old)?;
            saved = Some(old);
            k += 1;
        }
        Ok(false)
    }

    /// What a plain read of a snapshot file shows for block `lbn`: the
    /// volume's own block when the map has no copy of it.
    pub(super) fn snap_view(&self, d: &Dinode, lbn: u64, phys: u64) -> u64 {
        if d.flags() & SF_SNAPSHOT == 0
            || phys > BLK_SNAP
            || lbn >= self.sb.size.div_ceil(self.sb.frag)
        {
            return phys;
        }
        let a = lbn * self.sb.frag;
        if a + self.sb.frag <= self.sb.size { a } else { 0 }
    }

    /// `bmap` for reading file contents: markers of a snapshot map read the
    /// volume's block.
    pub(super) fn bmap_view(&self, d: &Dinode, lbn: u64) -> Result<u64> {
        let p = self.bmap(d, lbn)?;
        Ok(self.snap_view(d, lbn, p))
    }

    /// `ffs_snapremove` and `ffs_snapgone` for the snapshot inode `d`,
    /// whose last name is going: out of the superblock list (kept dense),
    /// markers cleared, flag dropped. What is left in its map is ordinary
    /// space of a file.
    pub(super) fn snap_unhook(&mut self, d: &mut Dinode) -> Result<()> {
        // the list first, so that no snapshot copies into this one any more
        let list: Vec<u32> = self
            .sb
            .snapshots()
            .into_iter()
            .filter(|&n| u64::from(n) != d.ino)
            .collect();
        for i in 0..20 {
            let v = list.get(i).copied().unwrap_or(0);
            self.sb.p32(sb::SNAPINUM + 4 * i, v);
        }
        self.snap.inos.retain(|&i| i != d.ino);
        self.put_super_now()?;
        let numblks = d.size().div_ceil(self.sb.bsize);
        for i in 1..NDADDR {
            let v = d.db(i);
            if v == BLK_NOCOPY || v == BLK_SNAP {
                d.set_db(i, 0);
            }
        }
        let n = self.sb.nindir;
        let psz = if self.sb.ufs2 { 8usize } else { 4 };
        let mut lbn = NDADDR as u64;
        while lbn < numblks {
            if let Slot::Ind(addr, _) = self.slot_of(d, lbn)? {
                let mut blk = (*self.indirect(addr)?).clone();
                let mut changed = false;
                for i in 0..n as usize {
                    let v = self.ptr_at(&blk, i as u64);
                    if v == BLK_NOCOPY || v == BLK_SNAP {
                        blk[i * psz..(i + 1) * psz].fill(0);
                        changed = true;
                    }
                }
                if changed {
                    self.write_meta_nocow(addr * self.sb.fsize, &blk)?;
                }
            }
            lbn += n;
        }
        self.flush()?;
        d.set_flags(d.flags() & !(SF_SNAPSHOT | SF_SNAPINVAL));
        self.write_inode(d)?;
        self.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_are_not_block_addresses() {
        // an entry of 1 or 2 can never be a data block (the superblock
        // area sits there), so the markers are unambiguous
        assert_eq!((BLK_NOCOPY, BLK_SNAP), (1, 2));
    }

    #[test]
    fn map_size_is_whole_blocks_of_the_volume() {
        // 1000 fragments of 8 per block: 125 blocks; 1001 fragments: 126
        assert_eq!(1000u64.div_ceil(8), 125);
        assert_eq!(1001u64.div_ceil(8), 126);
    }
}
