//! The write operations. Each runs inside one transaction (see
//! `XfsFs::op`): file content goes straight into blocks that are free on
//! disk, every metadata change goes through the transaction, and the
//! blocks given up are freed only once the operation is complete.
//!
//! Writes are refused on volumes with features whose metadata this writer
//! does not keep (see `Sb::write_blocker`).

use std::io::Read;

use super::alloc::{Owner, RMAP_OFF_UNWRITTEN};
use super::attr::{self, Attr};
use super::attrw::MAX_VALUE;
use super::bmap::{BMAP_CRC_MAGIC, BMAP_MAGIC, bmbt_maxrecs, bmdr_maxrecs, lblock_hdr};
use super::dir::{FT_DIR, ftype_of};
use super::dirw::DirOp;
use super::inode::*;
use super::log::Blft;
use super::util::*;
use super::{Vol, XfsFs};
use crate::fs_core::{FsError, Result};

/// Longest symlink target.
pub(crate) const MAX_LINK: usize = 1024;
/// XSLM: remote symlink block.
const SYMLINK_MAGIC: u32 = 0x5853_4C4D;
/// Most links one inode may have.
const MAX_LINKS: u32 = u32::MAX - 1;

impl Vol {
    /// Frees the BMBT blocks of a fork (deferred) and takes them off the
    /// inode's block count. The fork itself is left for the caller.
    pub fn free_bmbt(&mut self, i: &mut Inode, attr: bool) -> Result<()> {
        let blocks = self.bmbt_blocks(i, attr)?;
        for &b in &blocks {
            self.defer_free(b, 1, Owner::bmbt(i.ino, attr), false);
        }
        i.set_nblocks(i.nblocks().saturating_sub(blocks.len() as u64));
        Ok(())
    }

    /// Writes the levels of a BMBT below the root: leaves of extents, then
    /// node levels until at most `root_max` items are left. Returns those
    /// items, the level of the root and the blocks used.
    fn write_bmbt_levels(
        &mut self,
        i: &Inode,
        map: &[Extent],
        attr: bool,
        root_max: usize,
    ) -> Result<(Vec<(u64, Option<Extent>, u64)>, u16, u64)> {
        let crc = self.sb.crc();
        let bs = self.sb.bs();
        let h = lblock_hdr(crc);
        let per = bmbt_maxrecs(bs, crc);
        let agno = self.sb.ino_agno(i.ino);
        let owner = Owner::bmbt(i.ino, attr);
        // Level 0 items: the extents; above: (first offset, block).
        let mut items: Vec<(u64, Option<Extent>, u64)> =
            map.iter().map(|e| (e.off, Some(*e), 0)).collect();
        let mut level = 0u16;
        let mut nblocks = 0u64;
        while items.len() > root_max {
            let k = items.len().div_ceil(per);
            let base = items.len() / k;
            let extra = items.len() % k;
            let mut fsbs = Vec::with_capacity(k);
            for _ in 0..k {
                fsbs.push(self.alloc_run(agno, 1, 1, owner, false)?);
            }
            nblocks += k as u64;
            let mut up = Vec::with_capacity(k);
            let mut at = 0;
            for (n, &fsb) in fsbs.iter().enumerate() {
                let cnt = base + usize::from(n < extra);
                let group = &items[at..at + cnt];
                at += cnt;
                let mut b = vec![0u8; bs];
                put32(&mut b, 0, if crc { BMAP_CRC_MAGIC } else { BMAP_MAGIC });
                put16(&mut b, 4, level);
                put16(&mut b, 6, cnt as u16);
                put64(&mut b, 8, if n > 0 { fsbs[n - 1] } else { u64::MAX });
                put64(&mut b, 16, if n + 1 < k { fsbs[n + 1] } else { u64::MAX });
                let off = self.sb.fsb_to_byte(fsb);
                if crc {
                    put64(&mut b, 24, off >> 9);
                    b[40..56].copy_from_slice(&self.sb.meta_uuid);
                    put64(&mut b, 56, i.ino);
                }
                for (r, it) in group.iter().enumerate() {
                    if level == 0 {
                        encode_extent(
                            it.1.as_ref().expect("extent"),
                            &mut b[h + r * 16..h + r * 16 + 16],
                        );
                    } else {
                        put64(&mut b, h + r * 8, it.0);
                        put64(&mut b, h + per * 8 + r * 8, it.2);
                    }
                }
                *self.tnew(off, bs, Blft::Btree)? = b;
                up.push((group[0].0, None, fsb));
            }
            items = up;
            level += 1;
            if level > 8 {
                return Err(FsError::WriteRefused("block map too deep".into()));
            }
        }
        Ok((items, level, nblocks))
    }

    /// Writes `map` as the block map of a fork: in the inode when it fits,
    /// otherwise as a new BMBT (the old one is freed).
    pub fn store_map(&mut self, i: &mut Inode, map: &[Extent], attr: bool) -> Result<()> {
        let fmt = if attr { i.aformat() } else { i.format() };
        if fmt == FMT_BTREE {
            self.free_bmbt(i, attr)?;
        }
        let max = if attr {
            i.max_anextents()
        } else {
            i.max_nextents()
        };
        if map.len() as u64 > max {
            return Err(FsError::WriteRefused(
                "too many extents for one file".into(),
            ));
        }
        let size = if attr {
            i.afork().len()
        } else {
            i.dfork_size()
        };
        {
            let f = if attr { i.afork_mut() } else { i.dfork_mut() };
            f.fill(0);
        }
        if map.len() * 16 <= size {
            let f = if attr { i.afork_mut() } else { i.dfork_mut() };
            for (k, e) in map.iter().enumerate() {
                encode_extent(e, &mut f[k * 16..k * 16 + 16]);
            }
            set_fork_shape(i, attr, FMT_EXTENTS, map.len() as u64);
            return Ok(());
        }
        // A BMBT: full-ish leaves, then node levels until the root fits.
        let root_max = bmdr_maxrecs(size);
        if root_max == 0 {
            return Err(FsError::WriteRefused(
                "the inode fork is too small for a block map tree".into(),
            ));
        }
        let (items, level, nblocks) = self.write_bmbt_levels(i, map, attr, root_max)?;
        let f = if attr { i.afork_mut() } else { i.dfork_mut() };
        put16(f, 0, level);
        put16(f, 2, items.len() as u16);
        for (r, it) in items.iter().enumerate() {
            put64(f, 4 + r * 8, it.0);
            put64(f, 4 + root_max * 8 + r * 8, it.2);
        }
        set_fork_shape(i, attr, FMT_BTREE, map.len() as u64);
        i.set_nblocks(i.nblocks() + nblocks);
        Ok(())
    }

    /// Frees every block of an inode (both forks and their trees).
    fn free_inode_blocks(&mut self, i: &mut Inode) -> Result<()> {
        if matches!(i.format(), FMT_EXTENTS | FMT_BTREE) {
            if i.flags() & DIFLAG_REALTIME != 0 {
                // Realtime data is not in the allocation groups: its space
                // goes back to the realtime bitmap.
                let map = self.fork_map(i, false)?;
                self.rt_release(i.ino, &map)?;
            } else {
                let shared = i.flags2() & DIFLAG2_REFLINK != 0;
                for e in self.fork_map(i, false)? {
                    let mut o = Owner::data(i.ino, e.off);
                    if e.unwritten {
                        o.offset |= RMAP_OFF_UNWRITTEN;
                    }
                    self.defer_free(e.block, e.len, o, shared);
                }
            }
            self.free_bmbt(i, false)?;
        }
        if i.has_attr_fork() && matches!(i.aformat(), FMT_EXTENTS | FMT_BTREE) {
            for e in self.fork_map(i, true)? {
                self.defer_free(e.block, e.len, Owner::attr(i.ino, e.off), false);
            }
            self.free_bmbt(i, true)?;
        }
        Ok(())
    }
}

/// Sets the format and the extent count of the data or the attribute fork.
fn set_fork_shape(i: &mut Inode, attr: bool, format: u8, extents: u64) {
    if attr {
        i.set_aformat(format);
        i.set_anextents(extents);
    } else {
        i.set_format(format);
        i.set_nextents(extents);
    }
}

/// Checks a new name.
pub(super) fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 255 || name.contains('\0') || name == "." || name == ".." {
        return Err(FsError::WriteRefused(format!(
            "'{name}' is not a valid name"
        )));
    }
    Ok(())
}

pub(super) fn immutable(i: &Inode) -> bool {
    i.flags() & DIFLAG_IMMUTABLE != 0
}

fn append_only(i: &Inode) -> bool {
    i.flags() & DIFLAG_APPEND != 0
}

/// Refuses changes to an immutable or append-only inode.
pub(super) fn check_can_change(i: &Inode, what: &str) -> Result<()> {
    if immutable(i) || append_only(i) {
        return Err(FsError::WriteRefused(format!(
            "'{what}' is immutable or append-only"
        )));
    }
    Ok(())
}

/// What a new inode takes from its folder, as the kernel does it: the
/// group of a set-group-id folder (a new folder keeps the bit too) and the
/// project of a folder that hands its project down.
pub(super) fn inherit(new: &mut Inode, dir: &Inode, has_rt: bool) {
    // A folder marked "realtime inherit" hands the flag on to new folders;
    // new regular files are born realtime.
    if dir.flags() & DIFLAG_RTINHERIT != 0 && has_rt {
        let f = new.flags();
        if new.is_dir() {
            new.set_flags(f | DIFLAG_RTINHERIT);
        } else if new.mode() & 0o170000 == S_IFREG {
            new.set_flags(f | DIFLAG_REALTIME);
        }
    }
    if dir.mode() & 0o2000 != 0 {
        let u = new.uid();
        new.set_owner(u, dir.gid());
        if new.is_dir() {
            let m = new.mode();
            new.set_mode(m | 0o2000);
        }
    }
    if dir.flags() & DIFLAG_PROJINHERIT != 0 {
        let p = super::quota::projid(&dir.raw);
        super::quota::set_projid(&mut new.raw, p);
        if new.is_dir() {
            let f = new.flags();
            new.set_flags(f | DIFLAG_PROJINHERIT);
        }
    }
}

/// A folder that hands its project down only takes in things of that
/// project (the kernel's EXDEV).
pub(super) fn check_same_project(dir: &Inode, thing: &Inode) -> Result<()> {
    if dir.flags() & DIFLAG_PROJINHERIT != 0
        && super::quota::projid(&dir.raw) != super::quota::projid(&thing.raw)
    {
        return Err(FsError::WriteRefused(
            "the folder belongs to another project (project quota): copy the data instead".into(),
        ));
    }
    Ok(())
}

pub(super) fn check_can_add(dir: &Inode) -> Result<()> {
    if immutable(dir) {
        return Err(FsError::WriteRefused("the folder is immutable".into()));
    }
    Ok(())
}

impl XfsFs {
    /// The parent folder of `path` and the last name.
    pub(super) fn parent(&self, path: &str) -> Result<(Inode, String)> {
        let mut comps = crate::fs_core::split_path(path)?;
        let name = comps
            .pop()
            .ok_or_else(|| FsError::WriteRefused("the root folder cannot be changed".into()))?;
        let mut cur = self.vol.read_inode(self.vol.sb.rootino)?;
        for c in comps {
            if !cur.is_dir() {
                return Err(FsError::NotADirectory(path.to_string()));
            }
            let e = self
                .vol
                .dir_lookup(&cur, c.as_bytes())?
                .ok_or_else(|| FsError::NotFound(path.to_string()))?;
            cur = self.vol.read_inode(e.ino)?;
        }
        if !cur.is_dir() {
            return Err(FsError::NotADirectory(path.to_string()));
        }
        Ok((cur, name))
    }

    /// The inode a name of `dir` points to.
    pub(super) fn child(&self, dir: &Inode, name: &str) -> Result<Option<Inode>> {
        match self.vol.dir_lookup(dir, name.as_bytes())? {
            Some(e) => Ok(Some(self.vol.read_inode(e.ino)?)),
            None => Ok(None),
        }
    }

    /// Applies a directory change and writes the directory back.
    pub(super) fn dir_change(&mut self, dir_ino: u64, op: DirOp) -> Result<()> {
        let mut d = self.vol.read_inode(dir_ino)?;
        self.vol.dir_apply(&mut d, op)?;
        d.touch_modified();
        self.vol.iput(&d)
    }

    fn add_links(&mut self, ino: u64, delta: i64) -> Result<()> {
        let mut i = self.vol.read_inode(ino)?;
        let n = i64::from(i.nlink()) + delta;
        if n < 0 || n > i64::from(MAX_LINKS) {
            return Err(FsError::WriteRefused("link count out of range".into()));
        }
        i.set_nlink(n as u32);
        i.touch_changed();
        self.vol.iput(&i)
    }

    /// Drops one name of inode `ino` (already removed from its folder);
    /// frees the inode when no name is left.
    fn unlink_inode(&mut self, ino: u64) -> Result<()> {
        let mut i = self.vol.read_inode(ino)?;
        let left = if i.is_dir() {
            0
        } else {
            i.nlink().saturating_sub(1)
        };
        if left > 0 {
            i.set_nlink(left);
            i.touch_changed();
            return self.vol.iput(&i);
        }
        self.vol.free_inode_blocks(&mut i)?;
        self.vol.ifree(&mut i)
    }

    /// Creates or replaces a regular file.
    pub(crate) fn write_file(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        let (dir, name) = self.parent(path)?;
        check_name(&name)?;
        let existing = self.child(&dir, &name)?;
        let mut target = match existing {
            Some(t) => {
                if t.is_dir() {
                    return Err(FsError::WriteRefused(
                        "a directory already exists with this name".into(),
                    ));
                }
                if !t.is_reg() {
                    return Err(FsError::WriteRefused(
                        "something other than a file exists with this name; delete it first".into(),
                    ));
                }
                check_can_change(&t, path)?;
                t
            }
            None => {
                check_can_add(&dir)?;
                let agno = self.vol.sb.ino_agno(dir.ino);
                let mut f = self.vol.ialloc(agno, S_IFREG | 0o644)?;
                inherit(&mut f, &dir, self.vol.rt_geo().is_some());
                f
            }
        };
        let new = target.nlink() == 0;
        if new {
            target.set_nlink(1);
            // The parent pointer first: it fixes the size of the data fork.
            self.vol
                .pptr_change(&mut target, None, Some((dir.ino, name.as_bytes())))?;
        }
        // Old content (freed at the end of the operation).
        let old = self.vol.fork_map(&target, false)?;
        let shared = target.flags2() & DIFLAG2_REFLINK != 0;
        let realtime = target.flags() & DIFLAG_REALTIME != 0;
        let mut old_blocks = 0;
        for e in &old {
            if !realtime {
                let mut o = Owner::data(target.ino, e.off);
                if e.unwritten {
                    o.offset |= RMAP_OFF_UNWRITTEN;
                }
                self.vol.defer_free(e.block, e.len, o, shared);
            }
            old_blocks += e.len;
        }
        target.set_nblocks(target.nblocks().saturating_sub(old_blocks));
        // New content, written into blocks that are free on disk.
        let bs = self.vol.sb.bs() as u64;
        let total = len.div_ceil(bs);
        let agno = self.vol.sb.ino_agno(target.ino);
        let runs = if total == 0 {
            Vec::new()
        } else if realtime {
            // Taken before the old space is given back: the old content
            // stays intact until the transaction commits.
            self.vol.rt_alloc(total)?
        } else {
            self.vol.alloc_data(agno, total, target.ino, 0, false)?
        };
        if realtime {
            self.vol.rt_release(target.ino, &old)?;
        }
        // Realtime space comes rounded up to whole extents: that is the size.
        let allocated = runs.iter().map(|r| r.1).sum::<u64>();
        let total = if realtime { allocated } else { allocated.max(total) };
        let mut map = Vec::with_capacity(runs.len());
        let mut off = 0u64;
        let mut left = len;
        let mut buf = vec![0u8; 1 << 20];
        for (fsb, n) in runs {
            map.push(Extent {
                off,
                block: fsb,
                len: n,
                unwritten: false,
            });
            off += n;
            let mut pos = if realtime {
                fsb * bs
            } else {
                self.vol.sb.fsb_to_byte(fsb)
            };
            let mut run_left = n * bs;
            while run_left > 0 {
                let chunk = run_left.min(buf.len() as u64) as usize;
                let want = (left.min(chunk as u64)) as usize;
                read_full(data, &mut buf[..want])?;
                buf[want..chunk].fill(0);
                if realtime {
                    self.vol.write_rt(pos, &buf[..chunk])?;
                } else {
                    self.vol.write_raw(pos, &buf[..chunk])?;
                }
                left -= want as u64;
                pos += chunk as u64;
                run_left -= chunk as u64;
            }
        }
        target.set_nblocks(target.nblocks() + total);
        if realtime {
            self.vol.rt_map_add(target.ino, &map)?;
        }
        self.vol.store_map(&mut target, &map, false)?;
        target.set_size(len);
        target.touch_modified();
        self.vol.iput(&target)?;
        if new {
            self.dir_change(
                dir.ino,
                DirOp::Add(name.as_bytes(), target.ino, ftype_of(target.mode())),
            )?;
        }
        Ok(())
    }

    /// Creates an empty folder.
    pub(crate) fn make_dir(&mut self, path: &str) -> Result<()> {
        let (dir, name) = self.parent(path)?;
        check_name(&name)?;
        if self.child(&dir, &name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{name}' already exists")));
        }
        check_can_add(&dir)?;
        let agno = self.vol.sb.ino_agno(dir.ino);
        let mut d = self.vol.ialloc(agno, S_IFDIR | 0o755)?;
        inherit(&mut d, &dir, self.vol.rt_geo().is_some());
        d.set_format(FMT_LOCAL);
        d.set_nlink(2);
        let wide = dir.ino > u64::from(u32::MAX);
        let f = d.dfork_mut();
        f.fill(0);
        f[1] = u8::from(wide);
        if wide {
            put64(f, 2, dir.ino);
        } else {
            put32(f, 2, dir.ino as u32);
        }
        d.set_size(if wide { 10 } else { 6 });
        self.vol
            .pptr_change(&mut d, None, Some((dir.ino, name.as_bytes())))?;
        self.vol.iput(&d)?;
        self.dir_change(dir.ino, DirOp::Add(name.as_bytes(), d.ino, FT_DIR))?;
        self.add_links(dir.ino, 1)
    }

    /// Deletes `path` (a folder only when empty, or with `recursive` each
    /// thing inside first, each in its own transaction).
    pub(crate) fn delete_path(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.delete_path_in(path, recursive, &mut Vec::new())
    }

    /// `open` holds the folders being emptied above this one (see the btrfs
    /// delete): a folder that lists one of them is a loop in a damaged volume.
    fn delete_path_in(&mut self, path: &str, recursive: bool, open: &mut Vec<u64>) -> Result<()> {
        self.require_writable()?;
        let i = self.resolve(path)?;
        if i.ino == self.vol.sb.rootino {
            return Err(FsError::WriteRefused(
                "the root folder cannot be deleted".into(),
            ));
        }
        if i.is_dir() {
            let names: Vec<String> = self
                .vol
                .dir_entries(&i)?
                .into_iter()
                .filter(|e| e.name != b"." && e.name != b"..")
                .map(|e| String::from_utf8_lossy(&e.name).into_owned())
                .collect();
            if !names.is_empty() {
                if !recursive {
                    return Err(FsError::WriteRefused(format!(
                        "the folder '{path}' is not empty"
                    )));
                }
                if open.contains(&i.ino) {
                    return Err(FsError::Corrupt("a folder holds itself".into()));
                }
                open.push(i.ino);
                let base = path.trim_end_matches('/');
                for n in names {
                    self.delete_path_in(&format!("{base}/{n}"), true, open)?;
                }
                open.pop();
            }
        }
        self.op(|t| t.delete_one(path))
    }

    fn delete_one(&mut self, path: &str) -> Result<()> {
        let (dir, name) = self.parent(path)?;
        let i = self
            .child(&dir, &name)?
            .ok_or_else(|| FsError::NotFound(path.to_string()))?;
        if immutable(&dir) || append_only(&dir) {
            return Err(FsError::WriteRefused(
                "the folder is immutable or append-only".into(),
            ));
        }
        check_can_change(&i, path)?;
        if i.is_dir()
            && self
                .vol
                .dir_entries(&i)?
                .iter()
                .any(|e| e.name != b"." && e.name != b"..")
        {
            return Err(FsError::WriteRefused(format!(
                "the folder '{path}' is not empty"
            )));
        }
        self.dir_change(dir.ino, DirOp::Remove(name.as_bytes()))?;
        if i.is_dir() {
            self.add_links(dir.ino, -1)?;
        } else if i.nlink() > 1 {
            // Other names stay: only this name's parent pointer goes.
            self.pptr_update(i.ino, Some((dir.ino, name.as_bytes())), None)?;
        }
        self.unlink_inode(i.ino)
    }

    /// Renames or moves; an existing destination is refused.
    pub(crate) fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.rename_mode(from, to, false)
    }

    /// Renames or moves, replacing a file or link (or an empty folder) at
    /// the destination in the same transaction (POSIX rename).
    pub(crate) fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.rename_mode(from, to, true)
    }

    fn rename_mode(&mut self, from: &str, to: &str, over: bool) -> Result<()> {
        let (sdir, sname) = self.parent(from)?;
        let src = self
            .child(&sdir, &sname)?
            .ok_or_else(|| FsError::NotFound(from.to_string()))?;
        let (ddir, dname) = self.parent(to)?;
        check_name(&dname)?;
        if sdir.ino == ddir.ino && sname == dname {
            return Ok(());
        }
        for d in [&sdir, &ddir] {
            if immutable(d) || append_only(d) {
                return Err(FsError::WriteRefused(
                    "the folder is immutable or append-only".into(),
                ));
            }
        }
        check_can_change(&src, from)?;
        if sdir.ino != ddir.ino {
            check_same_project(&ddir, &src)?;
        }
        // A folder cannot go inside itself.
        if src.is_dir() {
            let mut at = ddir.ino;
            for _ in 0..4096 {
                if at == src.ino {
                    return Err(FsError::WriteRefused(
                        "a folder cannot be moved into itself".into(),
                    ));
                }
                if at == self.vol.sb.rootino {
                    break;
                }
                at = self.vol.dir_parent(&self.vol.read_inode(at)?)?;
            }
        }
        let ft = ftype_of(src.mode());
        let old = self.child(&ddir, &dname)?;
        if old.is_some() && !over {
            return Err(FsError::WriteRefused(format!("'{dname}' already exists")));
        }
        if let Some(o) = &old {
            if o.ino == src.ino {
                // Two names of the same file: nothing to do.
                return Ok(());
            }
            check_can_change(o, to)?;
            if src.is_dir() != o.is_dir() {
                return Err(FsError::WriteRefused(if o.is_dir() {
                    "a file cannot replace a folder".into()
                } else {
                    "a folder cannot replace a file".into()
                }));
            }
            if o.is_dir()
                && self
                    .vol
                    .dir_entries(o)?
                    .iter()
                    .any(|e| e.name != b"." && e.name != b"..")
            {
                return Err(FsError::WriteRefused(
                    "a folder cannot replace a folder that is not empty".into(),
                ));
            }
            self.dir_change(ddir.ino, DirOp::Replace(dname.as_bytes(), src.ino, ft))?;
            if o.is_dir() {
                self.add_links(ddir.ino, -1)?;
            } else if o.nlink() > 1 {
                self.pptr_update(o.ino, Some((ddir.ino, dname.as_bytes())), None)?;
            }
            self.unlink_inode(o.ino)?;
        } else {
            self.dir_change(ddir.ino, DirOp::Add(dname.as_bytes(), src.ino, ft))?;
        }
        self.dir_change(sdir.ino, DirOp::Remove(sname.as_bytes()))?;
        self.pptr_update(
            src.ino,
            Some((sdir.ino, sname.as_bytes())),
            Some((ddir.ino, dname.as_bytes())),
        )?;
        if src.is_dir() && sdir.ino != ddir.ino {
            let mut s = self.vol.read_inode(src.ino)?;
            self.vol.dir_apply(&mut s, DirOp::Parent(ddir.ino))?;
            s.touch_changed();
            self.vol.iput(&s)?;
            self.add_links(sdir.ino, -1)?;
            self.add_links(ddir.ino, 1)?;
        } else {
            self.add_links(src.ino, 0)?;
        }
        Ok(())
    }

    /// Adds the name `new` to the file `existing`.
    pub(crate) fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        let i = self.resolve(existing)?;
        if i.is_dir() {
            return Err(FsError::WriteRefused(
                "folders cannot have hard links".into(),
            ));
        }
        check_can_change(&i, existing)?;
        let (dir, name) = self.parent(new)?;
        check_name(&name)?;
        if self.child(&dir, &name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{name}' already exists")));
        }
        check_can_add(&dir)?;
        check_same_project(&dir, &i)?;
        self.dir_change(
            dir.ino,
            DirOp::Add(name.as_bytes(), i.ino, ftype_of(i.mode())),
        )?;
        self.pptr_update(i.ino, None, Some((dir.ino, name.as_bytes())))?;
        self.add_links(i.ino, 1)
    }

    /// Creates a symbolic link.
    pub(crate) fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        let target = to.as_bytes();
        if target.is_empty() || target.len() > MAX_LINK || target.contains(&0) {
            return Err(FsError::WriteRefused(
                format!("the link target must be 1 to {MAX_LINK} bytes"),
            ));
        }
        let (dir, name) = self.parent(path)?;
        check_name(&name)?;
        if self.child(&dir, &name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{name}' already exists")));
        }
        check_can_add(&dir)?;
        let agno = self.vol.sb.ino_agno(dir.ino);
        let mut l = self.vol.ialloc(agno, S_IFLNK | 0o777)?;
        inherit(&mut l, &dir, false);
        l.set_nlink(1);
        l.set_size(target.len() as u64);
        if self.vol.local_link_fits(&l, target.len(), name.len()) {
            l.set_format(FMT_LOCAL);
            l.dfork_mut()[..target.len()].copy_from_slice(target);
        } else {
            let crc = self.vol.sb.crc();
            let bs = self.vol.sb.bs();
            // One extent with one header (as the kernel writes it).
            let nblk = (target.len() + if crc { 56 } else { 0 }).div_ceil(bs) as u64;
            let fsb = self
                .vol
                .alloc_run(agno, nblk as u32, 1, Owner::data(l.ino, 0), true)?;
            let off = self.vol.sb.fsb_to_byte(fsb);
            let mut b = vec![0u8; nblk as usize * bs];
            if crc {
                put32(&mut b, 0, SYMLINK_MAGIC);
                put32(&mut b, 4, 0);
                put32(&mut b, 8, target.len() as u32);
                b[16..32].copy_from_slice(&self.vol.sb.meta_uuid);
                put64(&mut b, 32, l.ino);
                put64(&mut b, 40, off >> 9);
                b[56..56 + target.len()].copy_from_slice(target);
            } else {
                b[..target.len()].copy_from_slice(target);
            }
            let n = nblk as usize * bs;
            *self.vol.tnew(off, n, Blft::Symlink)? = b;
            let map = vec![Extent {
                off: 0,
                block: fsb,
                len: nblk,
                unwritten: false,
            }];
            l.set_nblocks(nblk);
            self.vol.store_map(&mut l, &map, false)?;
        }
        self.vol
            .pptr_change(&mut l, None, Some((dir.ino, name.as_bytes())))?;
        self.vol.iput(&l)?;
        self.dir_change(
            dir.ino,
            DirOp::Add(name.as_bytes(), l.ino, ftype_of(l.mode())),
        )
    }

    /// Changes an inode through `f` (permissions, owner).
    pub(crate) fn change_inode(
        &mut self,
        path: &str,
        f: impl FnOnce(&mut Inode) -> Result<()>,
    ) -> Result<()> {
        let mut i = self.resolve(path)?;
        if immutable(&i) {
            return Err(FsError::WriteRefused(format!("'{path}' is immutable")));
        }
        f(&mut i)?;
        i.touch_changed();
        self.vol.iput(&i)
    }

    /// Sets or clears the immutable and append-only marks.
    pub(crate) fn set_protection(&mut self, path: &str, imm: bool, app: bool) -> Result<()> {
        let mut i = self.resolve(path)?;
        let mut fl = i.flags() & !(DIFLAG_IMMUTABLE | DIFLAG_APPEND);
        if imm {
            fl |= DIFLAG_IMMUTABLE;
        }
        if app {
            fl |= DIFLAG_APPEND;
        }
        i.set_flags(fl);
        i.touch_changed();
        self.vol.iput(&i)
    }

    /// Sets or removes one extended attribute.
    pub(crate) fn set_attribute(
        &mut self,
        path: &str,
        name: &str,
        value: Option<&[u8]>,
    ) -> Result<()> {
        let (ns, bare) = attr::split_name(name)?;
        let acl;
        let value = if name.starts_with("system.posix_acl_") {
            acl = value.map(attr::acl_to_disk).transpose()?;
            acl.as_deref()
        } else {
            value
        };
        let mut i = self.resolve(path)?;
        check_can_change(&i, path)?;
        // The whole list: the parent pointers stay where they are.
        let mut all = self.vol.attrs_all(&i)?;
        let had = all.len();
        all.retain(|a| !(a.ns == ns && a.name == bare));
        match value {
            Some(v) => {
                if v.len() > MAX_VALUE {
                    return Err(FsError::WriteRefused(
                        "attribute values are limited to 64 KiB".into(),
                    ));
                }
                all.push(Attr {
                    ns,
                    name: bare,
                    value: v.to_vec(),
                });
            }
            None => {
                if all.len() == had {
                    return Err(FsError::NotFound(format!("attribute '{name}'")));
                }
            }
        }
        self.vol.attr_store(&mut i, all)?;
        i.touch_changed();
        self.vol.iput(&i)
    }
}

/// Reads exactly `buf.len()` bytes.
fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    let mut at = 0;
    while at < buf.len() {
        match r.read(&mut buf[at..]) {
            Ok(0) => {
                return Err(FsError::WriteRefused(
                    "the source ended before the announced size".into(),
                ));
            }
            Ok(n) => at += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FsError::Io(e)),
        }
    }
    Ok(())
}
