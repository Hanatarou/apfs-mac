//! The rotational layout of old UFS1 volumes.
//!
//! Before FreeBSD 5 (and in NetBSD while `FS_FLAGS_UPDATED` is clear in the
//! superblock) every cylinder group kept, besides its free-fragment map, a
//! count of the free blocks of each cylinder (`cg_btot`) and of each
//! rotational position of each cylinder (`cg_b`). The superblock described
//! the disk geometry those tables are indexed by (`fs_old_nsect`,
//! `fs_old_spc`, `fs_old_nrpos`, `fs_old_npsect`, `fs_old_interleave`,
//! `fs_old_trackskew`) and carried two static tables, `fs_postbl` and
//! `fs_rotbl`, that the 4.4BSD allocator used to find a block at a good
//! rotational distance.
//!
//! This writer never uses the static tables to place data (the placement
//! policy is the extent-style one of the rest of the engine), but it keeps
//! the counters exactly as `ffs_alloc.c` and `fsck_ffs` pass 5 define them:
//! for every block of the group that is entirely free, `cg_btot[cyl]` and
//! `cg_b[cyl][rpos]` are one higher. The static tables are left as they
//! are (they never change after `newfs`) and checked for sanity.
//!
//! Field offsets are those of `struct fs` (the same in 4.4BSD, FreeBSD and
//! NetBSD).

use super::sb::Endian;

/// `fs_old_postblformat` of a 4.2BSD superblock: the geometry fields are
/// not trusted and read as 8 positions, no skew.
pub const FS_42POSTBLFMT: i32 = -1;
/// `fs_old_postblformat` with tables located by `fs_old_postbloff` and
/// `fs_old_rotbloff`.
pub const FS_DYNAMICPOSTBLFMT: i32 = 1;

pub const FSBTODB: usize = 100;
pub const OLD_NPSECT: usize = 132;
pub const OLD_INTERLEAVE: usize = 136;
pub const OLD_TRACKSKEW: usize = 140;
pub const OLD_NSECT: usize = 168;
pub const OLD_SPC: usize = 172;
pub const OLD_CPG: usize = 180;
pub const OLD_CPC: usize = 856;
pub const OLD_POSTBLFORMAT: usize = 1356;
pub const OLD_NRPOS: usize = 1360;
pub const OLD_POSTBLOFF: usize = 1364;
pub const OLD_ROTBLOFF: usize = 1368;
/// Where a 4.2BSD superblock keeps `fs_opostbl` (the field `fs_maxbsize`
/// overlays in newer ones).
pub const OPOSTBL: usize = 860;
/// Most cylinders in a cycle a 4.2BSD `fs_opostbl` holds.
pub const OPOSTBL_CYLS: usize = 16;

/// The disk geometry the rotational counters are indexed by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rot {
    pub format: i32,
    /// Rotational positions per cylinder.
    pub nrpos: u64,
    pub npsect: u64,
    pub interleave: u64,
    pub trackskew: u64,
    pub nsect: u64,
    /// Sectors (512 bytes) per cylinder.
    pub spc: u64,
    /// Cylinders per group.
    pub cpg: u64,
    /// Cylinders per rotational cycle.
    pub cpc: u64,
    /// Shift from fragments to sectors.
    pub fsbtodb: u32,
    pub postbloff: usize,
    pub rotbloff: usize,
}

impl Rot {
    /// Reads the geometry from a superblock the way NetBSD's
    /// `ffs_oldfscompat_read` does. `Err` says why the counters cannot be
    /// kept (the volume then stays read-only).
    pub fn parse(raw: &[u8], e: Endian) -> Result<Rot, String> {
        if raw.len() < 1376 {
            return Err("the rotational geometry of the superblock is not usable".into());
        }
        let g = |o: usize| u64::from(e.g32(raw, o));
        let gi = |o: usize| e.gi32(raw, o);
        let format = gi(OLD_POSTBLFORMAT);
        let nsect = g(OLD_NSECT);
        let (nrpos, npsect, interleave, trackskew) = match format {
            FS_42POSTBLFMT => (8, nsect, 1, 0),
            FS_DYNAMICPOSTBLFMT => {
                for o in [OLD_NRPOS, OLD_INTERLEAVE, OLD_TRACKSKEW, OLD_NPSECT] {
                    if gi(o) < 0 {
                        return Err("the rotational geometry of the superblock is not usable".into());
                    }
                }
                (g(OLD_NRPOS), g(OLD_NPSECT), g(OLD_INTERLEAVE), g(OLD_TRACKSKEW))
            }
            f => return Err(format!("unknown rotational table format {f}")),
        };
        let r = Rot {
            format,
            nrpos,
            npsect,
            interleave,
            trackskew,
            nsect,
            spc: g(OLD_SPC),
            cpg: g(OLD_CPG),
            cpc: g(OLD_CPC),
            fsbtodb: e.g32(raw, FSBTODB),
            postbloff: g(OLD_POSTBLOFF) as usize,
            rotbloff: g(OLD_ROTBLOFF) as usize,
        };
        if r.spc == 0 || r.cpg == 0 || r.fsbtodb > 8 || r.nrpos == 0 {
            return Err("the rotational geometry of the superblock is not usable".into());
        }
        if r.nrpos > 1 && (r.nsect == 0 || r.npsect < r.nsect) {
            return Err("the rotational geometry of the superblock is not usable".into());
        }
        if r.nrpos > 64 || r.cpg > 1 << 20 || r.spc > 1 << 24 || r.nsect > 1 << 24 || r.npsect > 1 << 24 || r.interleave > 1 << 24 || r.trackskew > 1 << 24 {
            return Err("the rotational geometry of the superblock is not usable".into());
        }
        Ok(r)
    }

    /// `old_cbtocylno`: the cylinder of the block at group-relative
    /// fragment `bno`.
    pub fn cylno(&self, bno: u64) -> u64 {
        (bno << self.fsbtodb) / self.spc
    }

    /// `old_cbtorpos`: the rotational position of that block.
    pub fn rpos(&self, bno: u64) -> u64 {
        if self.nrpos <= 1 {
            return 0;
        }
        let db = bno << self.fsbtodb;
        let in_cyl = db % self.spc;
        ((in_cyl / self.nsect * self.trackskew + in_cyl % self.nsect * self.interleave) % self.nsect * self.nrpos)
            / self.npsect
    }

    /// Whether every block start below `ndblk` falls into a cylinder the
    /// per-group arrays have room for, and every position into `nrpos`.
    pub fn fits(&self, ndblk: u64, frag: u64) -> bool {
        if ndblk == 0 {
            return true;
        }
        let last = (ndblk - 1) / frag * frag;
        // (positions are below nrpos: the formula takes a remainder modulo
        // nsect, at most npsect, before it scales by nrpos / npsect)
        self.cylno(last) < self.cpg
    }

    /// Decodes `fs_postbl` as (cylinder, position) -> block (-1: none).
    fn postbl(&self, raw: &[u8], e: Endian, cyl: u64, rpos: u64) -> Option<i16> {
        let base = if self.format == FS_42POSTBLFMT || self.postbloff == OPOSTBL {
            OPOSTBL
        } else {
            self.postbloff
        };
        let at = base.checked_add(((cyl * self.nrpos + rpos) * 2) as usize)?;
        if at + 2 > raw.len() {
            return None;
        }
        Some(e.g16(raw, at) as i16)
    }

    /// Decodes `fs_rotbl[blk]`.
    fn rotbl(&self, raw: &[u8], blk: u64) -> Option<u8> {
        let base = if self.format == FS_42POSTBLFMT { 1376 } else { self.rotbloff };
        raw.get(base.checked_add(blk as usize)?).copied()
    }

    /// Checks the static tables: every chain that starts in `fs_postbl`
    /// must follow `fs_rotbl` through blocks of one cylinder and position.
    /// Only a sanity check; nothing here is ever written.
    pub fn verify_tables(&self, raw: &[u8], e: Endian, frag: u64) -> Result<(), String> {
        const DAMAGED: &str =
            "the static rotational tables (fs_postbl, fs_rotbl) are damaged; they are not used";
        if self.cpc == 0 {
            return Ok(()); // tables disabled (what modern fsck leaves)
        }
        if self.format == FS_42POSTBLFMT && self.cpc as usize > OPOSTBL_CYLS {
            return Err(DAMAGED.into());
        }
        let nspb = frag << self.fsbtodb;
        let blocks_per_cycle = self.cpc * self.spc / nspb.max(1);
        if blocks_per_cycle > 1 << 20 {
            return Err(DAMAGED.into());
        }
        for cyl in 0..self.cpc {
            for rp in 0..self.nrpos {
                let Some(first) = self.postbl(raw, e, cyl, rp) else {
                    return Err(DAMAGED.into());
                };
                if first == -1 {
                    continue;
                }
                let mut blk = i64::from(first);
                let mut hops = 0u64;
                loop {
                    if blk < 0 || blk as u64 >= blocks_per_cycle {
                        return Err(DAMAGED.into());
                    }
                    let bno = blk as u64 * frag;
                    if self.cylno(bno) % self.cpc != cyl || self.rpos(bno) != rp {
                        return Err(DAMAGED.into());
                    }
                    let Some(next) = self.rotbl(raw, blk as u64) else {
                        return Err(DAMAGED.into());
                    };
                    if next == 0 {
                        break;
                    }
                    blk += i64::from(next);
                    hops += 1;
                    if hops > blocks_per_cycle {
                        return Err(DAMAGED.into());
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rot(nrpos: u64, nsect: u64, spc: u64, npsect: u64, il: u64, skew: u64) -> Rot {
        Rot {
            format: FS_DYNAMICPOSTBLFMT,
            nrpos,
            npsect,
            interleave: il,
            trackskew: skew,
            nsect,
            spc,
            cpg: 16,
            cpc: 0,
            fsbtodb: 1,
            postbloff: 0,
            rotbloff: 0,
        }
    }

    /// Hand-evaluated `old_cbtocylno` / `old_cbtorpos`: 1 KiB fragments
    /// (fsbtodb = 1), 32 sectors per track, 4 tracks (spc 128), 8
    /// positions, interleave 1, no skew.
    #[test]
    fn cylinder_and_position_formulas() {
        let r = rot(8, 32, 128, 32, 1, 0);
        // fragment 0: sector 0 -> cylinder 0, position 0
        assert_eq!((r.cylno(0), r.rpos(0)), (0, 0));
        // fragment 8: sector 16 -> 16 % 32 * 1 = 16; 16 * 8 / 32 = 4
        assert_eq!((r.cylno(8), r.rpos(8)), (0, 4));
        // fragment 64: sector 128 -> cylinder 1, position 0
        assert_eq!((r.cylno(64), r.rpos(64)), (1, 0));
        // fragment 72: sector 144 -> in cylinder 16 -> 16 -> position 4
        assert_eq!((r.cylno(72), r.rpos(72)), (1, 4));
    }

    #[test]
    fn track_skew_and_interleave_move_the_position() {
        // second track of the cylinder: sector 32.. -> track 1, skew 3
        let r = rot(8, 32, 128, 32, 1, 3);
        // fragment 16 = sector 32: in_cyl 32 -> 32/32*3 + 0 = 3 -> 3 * 8 / 32 = 0
        assert_eq!(r.rpos(16), 0);
        // fragment 24 = sector 48: 1*3 + 16 = 19 -> 19 * 8 / 32 = 4
        assert_eq!(r.rpos(24), 4);
        let r = rot(8, 32, 128, 32, 2, 0);
        // fragment 4 = sector 8: 8 * 2 = 16 -> position 4
        assert_eq!(r.rpos(4), 4);
    }

    #[test]
    fn one_position_is_always_zero() {
        let r = rot(1, 32, 128, 32, 1, 0);
        for b in [0, 8, 100, 4000] {
            assert_eq!(r.rpos(b), 0);
        }
    }

    #[test]
    fn geometry_of_a_42_superblock_is_fixed() {
        let mut raw = vec![0u8; 1376];
        let e = Endian { big: false };
        e.p32(&mut raw, OLD_POSTBLFORMAT, (-1i32) as u32);
        e.p32(&mut raw, OLD_NSECT, 32);
        e.p32(&mut raw, OLD_SPC, 64);
        e.p32(&mut raw, OLD_CPG, 4);
        e.p32(&mut raw, FSBTODB, 1);
        // values the 4.2 superblock holds for the new fields are ignored
        e.p32(&mut raw, OLD_NRPOS, 3);
        e.p32(&mut raw, OLD_INTERLEAVE, 9);
        let r = Rot::parse(&raw, e).unwrap();
        assert_eq!((r.nrpos, r.npsect, r.interleave, r.trackskew), (8, 32, 1, 0));
        assert!(r.fits(4 * 32, 8));
    }

    #[test]
    fn unusable_geometry_is_reported() {
        let mut raw = vec![0u8; 1376];
        let e = Endian { big: false };
        e.p32(&mut raw, OLD_POSTBLFORMAT, 1);
        e.p32(&mut raw, OLD_NRPOS, 1);
        e.p32(&mut raw, OLD_CPG, 1);
        assert!(Rot::parse(&raw, e).is_err()); // spc = 0
        e.p32(&mut raw, OLD_SPC, 16);
        assert!(Rot::parse(&raw, e).is_ok());
        e.p32(&mut raw, OLD_POSTBLFORMAT, 7);
        assert!(Rot::parse(&raw, e).is_err());
    }

    #[test]
    fn cylinders_must_fit_the_group_arrays() {
        let mut r = rot(1, 32, 128, 32, 1, 0);
        r.cpg = 2;
        assert!(r.fits(64, 8)); // cylinder 0 only
        assert!(r.fits(128, 8)); // up to cylinder 1
        assert!(!r.fits(256, 8)); // cylinder 3 is out
    }
}
