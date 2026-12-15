//! Superblock feature bits of V4 (and V5) volumes that the kernel adds on
//! first use, and the writer adds in the very transaction that needs them:
//!
//! - the attribute bit (`XFS_SB_VERSION_ATTRBIT`) when the first attribute
//!   fork appears, and (V4 only) the `attr2` bit with it, because the
//!   writer moves the fork boundary of an inode as the forks grow, which is
//!   what `attr2` volumes allow (`xfs_bmap_add_attrfork` does the same);
//! - the NLINK bit (`XFS_SB_VERSION_NLINKBIT`) when a version 2 inode is
//!   written on a volume that still had version 1 inodes
//!   (`xfs_sb_version_addnlink`).
//!
//! A V4 superblock repeats `sb_features2` in `sb_bad_features2` (the kernel
//! wrote the second copy at the wrong place for years and keeps both equal),
//! so both are changed together.

use super::Vol;
use super::log::Blft;
use super::sb::{
    F2_ATTR2, VERSION_ATTRBIT, VERSION_MOREBITSBIT, VERSION_NLINKBIT,
};
use super::util::*;
use crate::fs_core::Result;

const SB_VERSIONNUM: usize = 100;
const SB_FEATURES2: usize = 200;
const SB_BAD_FEATURES2: usize = 204;

impl Vol {
    /// Adds feature bits to the superblock of the open transaction:
    /// `ver` bits of `sb_versionnum`, `f2` bits of `sb_features2` (V4 only;
    /// the more-bits flag and the duplicate field follow).
    pub fn sb_add_bits(&mut self, ver: u16, f2: u32) -> Result<()> {
        let have_ver = self.sb.versionnum & ver == ver;
        let have_f2 = f2 == 0 || self.sb.crc() || self.sb.features2 & f2 == f2;
        if have_ver && have_f2 {
            return Ok(());
        }
        let len = usize::from(self.sb.sectsize);
        let crc = self.sb.crc();
        let b = self.tget(0, len, Blft::Sb)?;
        let mut v = be16(b, SB_VERSIONNUM) | ver;
        if f2 != 0 && !crc {
            v |= VERSION_MOREBITSBIT;
            let f = be32(b, SB_FEATURES2) | f2;
            put32(b, SB_FEATURES2, f);
            put32(b, SB_BAD_FEATURES2, f);
        }
        put16(b, SB_VERSIONNUM, v);
        Ok(())
    }

    /// The first attribute fork of a volume: the attribute bit, and for V4
    /// the `attr2` bit.
    pub fn sb_note_attr_fork(&mut self) -> Result<()> {
        self.sb_add_bits(VERSION_ATTRBIT, F2_ATTR2)
    }

    /// A version 2 inode is written: the NLINK bit.
    pub fn sb_note_v2_inode(&mut self) -> Result<()> {
        if self.sb.crc() {
            return Ok(());
        }
        self.sb_add_bits(VERSION_NLINKBIT, 0)
    }
}
