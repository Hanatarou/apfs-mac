//! Inode allocation: the AGI, the inode and free-inode B-trees, new inode
//! chunks, and writing inodes back through their cluster buffers.

use super::Vol;
use super::alloc::{AGI_COUNT, AGI_FREECOUNT, AGI_NEWINO, OWN_INODES, Owner};
use super::btree::Tree;
use super::inode::*;
use super::log::Blft;
use super::sb::{SB_ICOUNT, SB_IFREE, Sb};
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const NULLAGINO: u32 = 0xFFFF_FFFF;

/// A decoded inode B-tree record.
#[derive(Debug, Clone, Copy)]
struct IRec {
    start: u32,
    holemask: u16,
    count: u8,
    freecount: u8,
    free: u64,
}

impl Vol {
    /// Bytes and filesystem blocks of an inode cluster buffer.
    pub fn cluster_blocks(&self) -> u32 {
        let mut raw: u32 = 8192;
        if self.sb.crc() {
            let new = raw * u32::from(self.sb.inodesize) / 256;
            if self.sb.inoalignmt >= new >> self.sb.blocklog {
                raw = new;
            }
        }
        (raw >> self.sb.blocklog).max(1)
    }

    /// Blocks of one 64-inode chunk.
    pub fn chunk_blocks(&self) -> u32 {
        (64 * u32::from(self.sb.inodesize) / self.sb.blocksize).max(1)
    }

    /// (byte offset, length) of the cluster buffer holding `ino`, and the
    /// inode's offset inside it.
    fn cluster_of(&self, ino: u64) -> (u64, usize, usize) {
        let agno = self.sb.ino_agno(ino);
        let agino = self.sb.ino_agino(ino);
        let agbno = agino >> self.sb.inopblog;
        let cb = self.cluster_blocks();
        let start = agbno - agbno % cb;
        let off = self.sb.agb_byte(agno, start);
        let len = (cb as usize) << self.sb.blocklog;
        (off, len, (self.sb.ino_byte(ino) - off) as usize)
    }

    /// Writes an inode into the transaction.
    pub fn iput(&mut self, i: &Inode) -> Result<()> {
        if i.raw[DI_VERSION] == 2 {
            // A version 2 inode on a volume made with version 1 inodes.
            self.sb_note_v2_inode()?;
        }
        let (off, len, at) = self.cluster_of(i.ino);
        let n = i.raw.len();
        let b = self.tget(off, len, Blft::Dino)?;
        b[at..at + n].copy_from_slice(&i.raw);
        Ok(())
    }

    fn irec(&self, r: &[u8]) -> IRec {
        if self.sb.has_sparse() {
            IRec {
                start: be32(r, 0),
                holemask: be16(r, 4),
                count: r[6],
                freecount: r[7],
                free: be64(r, 8),
            }
        } else {
            IRec {
                start: be32(r, 0),
                holemask: 0,
                count: 64,
                freecount: be32(r, 4) as u8,
                free: be64(r, 8),
            }
        }
    }

    fn irec_bytes(&self, r: &IRec) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        put32(&mut b, 0, r.start);
        if self.sb.has_sparse() {
            put16(&mut b, 4, r.holemask);
            b[6] = r.count;
            b[7] = r.freecount;
        } else {
            put32(&mut b, 4, u32::from(r.freecount));
        }
        put64(&mut b, 8, r.free);
        b
    }

    fn key4(v: u32) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }

    /// The lowest free inode of a record (not in a hole).
    fn first_free(r: &IRec) -> Option<u32> {
        (0..64u32).find(|&i| r.free & (1u64 << i) != 0 && r.holemask & (1 << (i / 4)) == 0)
    }

    /// A record of `agno` with a free inode.
    fn find_free_rec(&mut self, agno: u32) -> Result<Option<IRec>> {
        let free = be32(self.agi(agno)?, AGI_FREECOUNT);
        if free == 0 {
            return Ok(None);
        }
        let tree = if self.sb.has_finobt() {
            Tree::Fino
        } else {
            Tree::Ino
        };
        let mut cur = self.bt_ge(agno, tree, &Self::key4(0))?;
        let mut guard = 0u64;
        while let Some(r) = cur {
            let rec = self.irec(&r);
            if rec.freecount > 0 && Self::first_free(&rec).is_some() {
                // The inode btree has the authoritative copy.
                let main = self
                    .bt_le(agno, Tree::Ino, &Self::key4(rec.start))?
                    .ok_or_else(|| {
                        FsError::Corrupt("free inode record missing from the inode btree".into())
                    })?;
                return Ok(Some(self.irec(&main)));
            }
            guard += 1;
            if guard > 1 << 24 {
                break;
            }
            cur = self.bt_next(agno, tree, &r)?;
        }
        Err(FsError::Corrupt(format!(
            "AG {agno}: free inode count without free inodes"
        )))
    }

    /// Allocates an inode, preferring AG `near`. The inode is returned
    /// zeroed (with its identity fields), ready to be filled.
    pub fn ialloc(&mut self, near: u32, mode: u16) -> Result<Inode> {
        let n = self.sb.agcount;
        let mut found = None;
        for i in 0..n {
            let agno = (near + i) % n;
            if let Some(r) = self.find_free_rec(agno)? {
                found = Some((agno, r));
                break;
            }
        }
        if found.is_none() {
            for i in 0..n {
                let agno = (near + i) % n;
                if let Some(r) = self.new_chunk(agno)? {
                    found = Some((agno, r));
                    break;
                }
            }
        }
        let (agno, mut r) =
            found.ok_or_else(|| FsError::WriteRefused("no space left for a new inode".into()))?;
        let bit = Self::first_free(&r)
            .ok_or_else(|| FsError::Corrupt("inode record without free inode".into()))?;
        r.free &= !(1u64 << bit);
        r.freecount -= 1;
        self.bt_update(agno, Tree::Ino, &self.irec_bytes(&r))?;
        if self.sb.has_finobt() {
            if r.freecount == 0 {
                self.bt_delete(agno, Tree::Fino, &Self::key4(r.start))?;
            } else {
                self.bt_update(agno, Tree::Fino, &self.irec_bytes(&r))?;
            }
        }
        self.agi_add(agno, AGI_FREECOUNT, -1)?;
        self.sb_add(SB_IFREE, -1)?;
        let ino = self.sb.agino_to_ino(agno, r.start + bit);
        let old = self.read_inode_raw(ino)?;
        let mut i = Inode {
            ino,
            raw: old,
            core: if self.sb.crc() { 176 } else { 100 },
        };
        if be16(&i.raw, 0) != DINODE_MAGIC {
            return Err(FsError::Corrupt(format!(
                "free inode {ino} is not initialised"
            )));
        }
        if be16(&i.raw, DI_MODE) != 0 {
            return Err(FsError::Corrupt(format!("free inode {ino} is in use")));
        }
        self.init_inode(&mut i, mode);
        Ok(i)
    }

    fn read_inode_raw(&self, ino: u64) -> Result<Vec<u8>> {
        self.read_vec(self.sb.ino_byte(ino), usize::from(self.sb.inodesize))
    }

    /// Fills a freshly allocated inode.
    fn init_inode(&self, i: &mut Inode, mode: u16) {
        let generation = be32(&i.raw, DI_GEN);
        let isz = i.raw.len();
        i.raw = vec![0u8; isz];
        put16(&mut i.raw, 0, DINODE_MAGIC);
        put16(&mut i.raw, DI_MODE, mode);
        let v3 = self.sb.crc();
        i.raw[DI_VERSION] = if v3 { 3 } else { 2 };
        i.core = Sb::core_size(i.raw[DI_VERSION]);
        i.raw[DI_FORMAT] =
            if mode & S_IFMT == S_IFREG || mode & S_IFMT == S_IFDIR || mode & S_IFMT == S_IFLNK {
                FMT_EXTENTS
            } else {
                FMT_DEV
            };
        i.raw[DI_AFORMAT] = FMT_EXTENTS;
        put32(&mut i.raw, DI_GEN, generation);
        put32(&mut i.raw, DI_NEXT_UNLINKED, NULLAGINO);
        let (s, ns) = now();
        if v3 {
            put64(&mut i.raw, DI_INO, i.ino);
            i.raw[DI_UUID..DI_UUID + 16].copy_from_slice(&self.sb.meta_uuid);
            let mut f2 = 0u64;
            if self.sb.has_bigtime() {
                f2 |= DIFLAG2_BIGTIME;
            }
            if self.sb.has_nrext64() {
                f2 |= DIFLAG2_NREXT64;
            }
            put64(&mut i.raw, DI_FLAGS2, f2);
            for at in [DI_ATIME, DI_MTIME, DI_CTIME, DI_CRTIME] {
                i.set_time(at, s, ns);
            }
        } else {
            for at in [DI_ATIME, DI_MTIME, DI_CTIME] {
                i.set_time(at, s, ns);
            }
        }
    }

    /// Allocates and initialises a new inode chunk in `agno`.
    fn new_chunk(&mut self, agno: u32) -> Result<Option<IRec>> {
        let len = self.chunk_blocks();
        let align = self.sb.inoalignmt.max(self.cluster_blocks());
        let Ok(fsb) = self.alloc_run_one(agno, len, align, Owner::special(OWN_INODES)) else {
            return Ok(None);
        };
        let agbno = self.sb.fsb_agbno(fsb);
        let start = agbno << self.sb.inopblog;
        let cb = self.cluster_blocks();
        let isz = usize::from(self.sb.inodesize);
        let mut seed = now().1 as u64 ^ (u64::from(agbno) << 20) ^ 0x9E37_79B9_7F4A_7C15;
        let crc = self.sb.crc();
        let sb = self.sb.clone();
        let mut b = 0;
        while b < len {
            let off = self.sb.agb_byte(agno, agbno + b);
            let blen = (cb as usize) << self.sb.blocklog;
            let first_ino = self.sb.agino_to_ino(agno, (agbno + b) << self.sb.inopblog);
            let buf = self.tnew(off, blen, Blft::Dino)?;
            for (k, raw) in buf.chunks_mut(isz).enumerate() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                blank_inode(&sb, raw, first_ino + k as u64, seed as u32);
                if crc {
                    set_crc(raw, DI_CRC);
                }
            }
            b += cb;
        }
        let rec = IRec {
            start,
            holemask: 0,
            count: 64,
            freecount: 64,
            free: u64::MAX,
        };
        self.bt_insert(agno, Tree::Ino, &self.irec_bytes(&rec))?;
        if self.sb.has_finobt() {
            self.bt_insert(agno, Tree::Fino, &self.irec_bytes(&rec))?;
        }
        self.agi_add(agno, AGI_COUNT, 64)?;
        self.agi_add(agno, AGI_FREECOUNT, 64)?;
        put32(self.agi(agno)?, AGI_NEWINO, start);
        self.sb_add(SB_ICOUNT, 64)?;
        self.sb_add(SB_IFREE, 64)?;
        Ok(Some(rec))
    }

    /// Frees inode `ino` (its forks must already be empty).
    pub fn ifree(&mut self, i: &mut Inode) -> Result<()> {
        let agno = self.sb.ino_agno(i.ino);
        let agino = self.sb.ino_agino(i.ino);
        let r = self
            .bt_le(agno, Tree::Ino, &Self::key4(agino))?
            .ok_or_else(|| {
                FsError::Corrupt(format!("inode {} has no inode btree record", i.ino))
            })?;
        let mut rec = self.irec(&r);
        if agino < rec.start || agino >= rec.start + 64 {
            return Err(FsError::Corrupt(format!(
                "inode {} has no inode btree record",
                i.ino
            )));
        }
        let bit = agino - rec.start;
        if rec.free & (1u64 << bit) != 0 {
            return Err(FsError::Corrupt(format!("inode {} is already free", i.ino)));
        }
        let was = rec.freecount;
        rec.free |= 1u64 << bit;
        rec.freecount += 1;
        self.bt_update(agno, Tree::Ino, &self.irec_bytes(&rec))?;
        if self.sb.has_finobt() {
            if was == 0 {
                self.bt_insert(agno, Tree::Fino, &self.irec_bytes(&rec))?;
            } else {
                self.bt_update(agno, Tree::Fino, &self.irec_bytes(&rec))?;
            }
        }
        self.agi_add(agno, AGI_FREECOUNT, 1)?;
        self.sb_add(SB_IFREE, 1)?;
        // The inode core goes back to the free state.
        let generation = i.generation().wrapping_add(1);
        let isz = i.raw.len();
        let mut raw = vec![0u8; isz];
        blank_inode(&self.sb, &mut raw, i.ino, generation);
        if self.sb.crc() {
            raw[DI_CHANGECOUNT..DI_CHANGECOUNT + 8]
                .copy_from_slice(&i.raw[DI_CHANGECOUNT..DI_CHANGECOUNT + 8]);
            let f2 = i.flags2() & (DIFLAG2_BIGTIME | DIFLAG2_NREXT64);
            put64(&mut raw, DI_FLAGS2, f2);
        }
        i.core = Sb::core_size(raw[DI_VERSION]);
        i.raw = raw;
        self.iput(i)
    }
}
