//! Quota accounting (user, group, project). A volume whose superblock says
//! "quota accounting on, checked" keeps, for every id of each kind, the
//! number of inodes and blocks it owns in that kind's dquot file. The writer keeps those counts the
//! way the kernel does: whatever an operation changes in the inodes (new,
//! freed, resized, another owner) is turned into per-id differences, and
//! the dquot blocks change in the very same transaction, so a cut leaves
//! either both or neither.
//!
//! The differences are read off the inode buffers of the transaction
//! (before and after), so every path that touches an inode is covered
//! without being instrumented one by one. Limits (soft or hard) are not
//! enforced: nothing here runs a quota check on a user's behalf.

use std::collections::BTreeMap;

use super::Vol;
use super::alloc::Owner;
use super::inode::*;
use super::log::Blft;
use super::util::*;
use crate::fs_core::{FsError, Result};

/// `sizeof(xfs_dqblk)`: the dquot (104 bytes), a pad, the CRC, the LSN and
/// the uuid.
pub const DQBLK: usize = 136;
const DQ_MAGIC: u16 = 0x4451;
const DQ_BCOUNT: usize = 40;
const DQ_ICOUNT: usize = 48;
const DQ_CRC: usize = 108;
const DQ_LSN: usize = 112;
const DQ_UUID: usize = 120;
/// Superblock `sb_qflags`: user accounting on, and checked.
pub const UQUOTA_ACCT: u16 = 0x0001;
const UQUOTA_CHKD: u16 = 0x0004;
const PQUOTA_ACCT: u16 = 0x0008;
const PQUOTA_CHKD: u16 = 0x0400;
const GQUOTA_ACCT: u16 = 0x0040;
const GQUOTA_CHKD: u16 = 0x0100;
const DI_PROJID_LO: usize = 20;
const DI_PROJID_HI: usize = 22;

/// The three kinds of quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QKind {
    User,
    Group,
    Project,
}

impl QKind {
    pub const ALL: [QKind; 3] = [QKind::User, QKind::Group, QKind::Project];

    /// The accounting flag and the "checked" flag of the superblock.
    pub fn flags(self) -> (u16, u16) {
        match self {
            QKind::User => (UQUOTA_ACCT, UQUOTA_CHKD),
            QKind::Group => (GQUOTA_ACCT, GQUOTA_CHKD),
            QKind::Project => (PQUOTA_ACCT, PQUOTA_CHKD),
        }
    }
    /// `XFS_DQTYPE_*` stored in the dquot.
    fn dqtype(self) -> u8 {
        match self {
            QKind::User => 1,
            QKind::Project => 2,
            QKind::Group => 4,
        }
    }
    pub fn blft(self) -> Blft {
        match self {
            QKind::User => Blft::UDquot,
            QKind::Project => Blft::PDquot,
            QKind::Group => Blft::GDquot,
        }
    }
    /// `XFS_BLF_*DQUOT_BUF` in the buffer log item.
    pub fn blf_bit(self) -> u16 {
        match self {
            QKind::User => 0x4,
            QKind::Project => 0x8,
            QKind::Group => 0x10,
        }
    }
    pub fn of_blft(b: Blft) -> Option<QKind> {
        match b {
            Blft::UDquot => Some(QKind::User),
            Blft::GDquot => Some(QKind::Group),
            Blft::PDquot => Some(QKind::Project),
            _ => None,
        }
    }
}

/// What an inode charges: (inode number, [user, group, project], blocks);
/// `None` when the slot holds no live inode.
fn charge(raw: &[u8], ino: u64) -> Option<(u64, [u32; 3], u64)> {
    // V5 inodes (version 3) carry their number; V4 ones (version 1 or 2)
    // are known by their place in the buffer.
    if raw.len() < DI_UUID + 16 || be16(raw, 0) != DINODE_MAGIC || !(1..=3).contains(&raw[DI_VERSION])
    {
        return None;
    }
    if be16(raw, DI_MODE) == 0 {
        return None;
    }
    let proj = u32::from(be16(raw, DI_PROJID_LO)) | (u32::from(be16(raw, DI_PROJID_HI)) << 16);
    Some((
        if raw[DI_VERSION] == 3 { be64(raw, DI_INO) } else { ino },
        [be32(raw, DI_UID), be32(raw, DI_GID), proj],
        be64(raw, DI_NBLOCKS),
    ))
}

/// The project id of an inode.
pub fn projid(raw: &[u8]) -> u32 {
    u32::from(be16(raw, DI_PROJID_LO)) | (u32::from(be16(raw, DI_PROJID_HI)) << 16)
}

/// Sets the project id of an inode.
pub fn set_projid(raw: &mut [u8], id: u32) {
    put16(raw, DI_PROJID_LO, id as u16);
    put16(raw, DI_PROJID_HI, (id >> 16) as u16);
}

impl Vol {
    /// Quota inode of a kind.
    fn quota_ino(&self, k: QKind) -> u64 {
        match k {
            QKind::User => self.sb.uquotino,
            QKind::Group => self.sb.gquotino,
            // A V4 superblock has one field for group and project quota.
            QKind::Project if !self.sb.crc() => self.sb.gquotino,
            QKind::Project => self.sb.pquotino,
        }
    }

    /// Whether the volume keeps counts for a kind.
    pub fn quota_kind_on(&self, k: QKind) -> bool {
        self.sb.qflags & k.flags().0 != 0
    }

    /// Whether the volume keeps any quota counts.
    pub fn quota_on(&self) -> bool {
        QKind::ALL.iter().any(|&k| self.quota_kind_on(k))
    }

    /// Applies the inode changes of the open transaction to the dquots.
    pub fn quota_update(&mut self) -> Result<()> {
        if !self.quota_on() {
            return Ok(());
        }
        let isz = usize::from(self.sb.inodesize);
        let skip: Vec<u64> = QKind::ALL.iter().map(|&k| self.quota_ino(k)).collect();
        let on: Vec<QKind> = QKind::ALL
            .iter()
            .copied()
            .filter(|&k| self.quota_kind_on(k))
            .collect();
        let mut delta: BTreeMap<(QKind, u32), (i64, i64)> = BTreeMap::new();
        if let Some(tx) = self.tx.as_ref() {
            for (&boff, b) in tx.bufs.iter().filter(|(_, b)| b.kind == Blft::Dino) {
                let agbytes = u64::from(self.sb.agblocks) << self.sb.blocklog;
                let (agno, within) = (boff / agbytes, boff % agbytes);
                let agbno = within >> self.sb.blocklog;
                for (i, (new, old)) in b.data.chunks(isz).zip(b.old.chunks(isz)).enumerate() {
                    if new == old {
                        continue;
                    }
                    let ino = self
                        .sb
                        .agino_to_ino(agno as u32, ((agbno << self.sb.inopblog) + i as u64) as u32);
                    let (o, n) = (charge(old, ino), charge(new, ino));
                    for (sign, c) in [(-1i64, o), (1i64, n)] {
                        if let Some((ino, ids, blocks)) = c {
                            if skip.contains(&ino) {
                                continue;
                            }
                            for &k in &on {
                                let e = delta.entry((k, ids[k as usize])).or_default();
                                e.0 += sign * blocks as i64;
                                e.1 += sign;
                            }
                        }
                    }
                }
            }
        }
        for ((k, id), (db, di)) in delta {
            if db != 0 || di != 0 {
                self.dquot_add(k, id, db, di)?;
            }
        }
        Ok(())
    }

    /// Adds `db` blocks and `di` inodes to the dquot of `id` of kind `k`,
    /// making the dquot block first when the file has a hole there.
    fn dquot_add(&mut self, k: QKind, id: u32, db: i64, di: i64) -> Result<()> {
        let bs = self.sb.bs();
        let per = (bs / DQBLK) as u64;
        let qino = self.quota_ino(k);
        let fblk = u64::from(id) / per;
        let mut qi = self.read_inode(qino)?;
        let mut map = self.fork_map(&qi, false)?;
        let at = map
            .iter()
            .find(|e| e.off <= fblk && fblk < e.off + e.len)
            .map(|e| e.block + (fblk - e.off));
        let fsb = match at {
            Some(b) => b,
            None => {
                let agno = self.sb.ino_agno(qino);
                let fsb = self.alloc_run(agno, 1, 1, Owner::data(qino, fblk), false)?;
                map.push(Extent {
                    off: fblk,
                    block: fsb,
                    len: 1,
                    unwritten: false,
                });
                map.sort_by_key(|e| e.off);
                self.store_map(&mut qi, &map, false)?;
                qi.set_nblocks(qi.nblocks() + 1);
                self.iput(&qi)?;
                let off = self.sb.fsb_to_byte(fsb);
                let base = fblk * per;
                let uuid = self.sb.meta_uuid;
                let bigtime = self.sb.has_bigtime();
                let crc = self.sb.crc();
                let b = self.tnew(off, bs, k.blft())?;
                for j in 0..per as usize {
                    let d = &mut b[j * DQBLK..(j + 1) * DQBLK];
                    put16(d, 0, DQ_MAGIC);
                    d[2] = 1; // version
                    d[3] = k.dqtype() | if bigtime { 0x80 } else { 0 };
                    put32(d, 4, (base + j as u64) as u32);
                    if crc {
                        d[DQ_UUID..DQ_UUID + 16].copy_from_slice(&uuid);
                    }
                }
                fsb
            }
        };
        let off = self.sb.fsb_to_byte(fsb);
        let slot = (u64::from(id) % per) as usize * DQBLK;
        let b = self.tget(off, bs, k.blft())?;
        let d = &mut b[slot..slot + DQBLK];
        if be16(d, 0) != DQ_MAGIC || be32(d, 4) != id || d[3] & 0x7f != k.dqtype() {
            return Err(FsError::Corrupt(format!(
                "the dquot of {k:?} id {id} is not where the quota file keeps it"
            )));
        }
        let bc = be64(d, DQ_BCOUNT) as i64 + db;
        let ic = be64(d, DQ_ICOUNT) as i64 + di;
        if bc < 0 || ic < 0 {
            return Err(FsError::Corrupt(format!(
                "the quota counts of {k:?} id {id} would go negative; run xfs_repair"
            )));
        }
        put64(d, DQ_BCOUNT, bc as u64);
        put64(d, DQ_ICOUNT, ic as u64);
        Ok(())
    }
}

/// Stamps the changed dquots of a block: LSN and CRC.
pub fn restamp_dquots(data: &mut [u8], old: &[u8], lsn: u64) {
    for (d, o) in data.chunks_mut(DQBLK).zip(old.chunks(DQBLK)) {
        if d.len() == DQBLK && d != o && be16(d, 0) == DQ_MAGIC {
            put64(d, DQ_LSN, lsn);
            set_crc(d, DQ_CRC);
        }
    }
}
