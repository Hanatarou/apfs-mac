//! fs_ufs — UFS1/UFS2 engine (reader and writer).
//!
//! Reads the Berkeley Fast File System as FreeBSD, NetBSD, OpenBSD and the
//! older 4.4BSD systems write it: UFS1 and UFS2, either byte order, every
//! block/fragment size, direct, single, double and triple indirect blocks,
//! fragment tails, holes, inline ("fast") and block ("slow") symlinks, hard
//! links, the UFS2 extattr area and the chflags marks.
//!
//! Writes FreeBSD's little-endian UFS1/UFS2 with soft-updates style ordered
//! writes (see `fs_ufs_write.rs`): every change is allocated before it is
//! used, initialised before anything points at it, and old space is freed
//! only after nothing points at it any more. After a power cut the worst
//! case is leaked space that `fsck_ffs -p` reclaims without asking.

#[path = "fs_ufs_alloc.rs"]
mod alloc;
#[path = "fs_ufs_dir.rs"]
mod dir;
#[path = "fs_ufs_inode.rs"]
mod inode;
#[path = "fs_ufs_rot.rs"]
mod rot;
#[path = "fs_ufs_snap.rs"]
mod snap;
#[path = "fs_ufs_wapbl.rs"]
mod wapbl;
#[path = "fs_ufs_super.rs"]
mod sb;
#[path = "fs_ufs_write.rs"]
mod write;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, WriteBlock};

use dir::Dirent;
use inode::{Dinode, NDADDR};
use sb::Super;

/// Indirect blocks kept in memory.
const IND_CACHE_CAP: usize = 16;
/// Longest symbolic link target read (64 KiB).
const MAX_LINK_BYTES: u64 = 4096 * 16;

pub const ROOT_INO: u64 = 2;

/// Why writes are refused on this volume.
#[derive(Clone, Debug)]
enum Refusal {
    ReadOnly,
    Dirty(String),
    Refused(String),
}

/// An open UFS volume.
pub struct UfsFs {
    src: Box<dyn DiskSource>,
    base: u64,
    sb: Super,
    /// Per-group summaries from the summary area: ndir, nbfree, nifree, nffree.
    cs: Vec<[i32; 4]>,
    refusal: Option<Refusal>,
    warnings: Vec<String>,
    /// Recently used indirect blocks (fragment address -> contents).
    ind_cache: RefCell<Vec<(u64, std::sync::Arc<Vec<u8>>)>>,
    /// Cylinder groups read or changed by the writer.
    cgs: HashMap<u64, alloc::Cg>,
    /// Groups changed and not yet written, in order.
    dirty_cgs: BTreeMap<u64, ()>,
    /// Whether the volume is marked "in use" on disk right now.
    marked: bool,
    /// Inode blocks to initialise before the groups that count them.
    pending_inits: Vec<(u64, Vec<u8>)>,
    /// State of the generation-number generator.
    rng: u64,
    /// The snapshots of the volume (kept valid by copy-on-write).
    snap: snap::SnapState,
    /// The NetBSD WAPBL journal.
    jw: wapbl::WState,
}

/// Opens the UFS1/UFS2 volume at `base`.
pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(UfsFs::open(src, base, writable)?))
}

impl UfsFs {
    /// Opens the volume; with `writable`, writes are accepted when every
    /// feature in use is one the writer keeps consistent.
    pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<UfsFs> {
        let sb = Self::find_super(src.as_ref(), base)?;
        let mut fs = UfsFs {
            src,
            base,
            sb,
            cs: Vec::new(),
            refusal: None,
            warnings: Vec::new(),
            ind_cache: RefCell::new(Vec::new()),
            cgs: HashMap::new(),
            dirty_cgs: BTreeMap::new(),
            marked: false,
            pending_inits: Vec::new(),
            rng: 0,
            snap: snap::SnapState::default(),
            jw: wapbl::WState::default(),
        };
        fs.cs = fs.read_summary()?;
        fs.open_journal();
        if !fs.jw.shown.is_empty() {
            // a log that was not replayed: the volume as the replay would
            // leave it (the superblock may be one of its blocks)
            fs.sb = fs.find_super_view()?;
            fs.cs = fs.read_summary()?;
        }
        let root = fs.read_inode(ROOT_INO)?;
        if !root.is_dir() {
            return Err(FsError::BadImage(
                "UFS root inode is not a directory".into(),
            ));
        }
        fs.load_snapshots();
        if let Err(m) = fs.check_log_inode() {
            fs.jw.problem.get_or_insert(m);
        }
        fs.refusal = fs.why_refused(writable);
        if writable && fs.only_journal_pending() {
            // the log is all that stands in the way: replay it, then finish
            // what it says (inodes that were unlinked while open)
            fs.replay_apply()?;
            fs.warnings.push("the NetBSD journal was replayed".into());
            fs.load_snapshots();
            fs.refusal = fs.why_refused(true);
            if fs.refusal.is_none() {
                fs.jw.on = fs.sb.wapbl && fs.jw.geo.is_some();
                if let Err(e) = fs.replay_finish() {
                    // the list stays in the log; the next open does it again
                    fs.refusal = Some(Refusal::Dirty(format!(
                        "the NetBSD journal's unlinked inodes could not be cleaned: {e}"
                    )));
                }
            }
        }
        if let Some(Ok(r)) = &fs.sb.rot {
            if let Err(m) = r.verify_tables(&fs.sb.raw, fs.sb.e, fs.sb.frag) {
                fs.warnings.push(m);
            }
        }
        if let Some(r) = &fs.refusal {
            match r {
                Refusal::ReadOnly => {}
                Refusal::Dirty(m) | Refusal::Refused(m) => {
                    fs.warnings.push(format!("read-only: {m}"))
                }
            }
        }
        // every change of a volume with a NetBSD journal goes through it
        fs.jw.on = fs.refusal.is_none() && fs.sb.wapbl && fs.jw.geo.is_some();
        Ok(fs)
    }

    fn find_super(src: &dyn DiskSource, base: u64) -> Result<Super> {
        let mut last = None;
        for loc in sb::SEARCH {
            let mut buf = vec![0u8; sb::SBLOCKSIZE];
            if read_exact(src, base + loc, &mut buf).is_err() {
                continue;
            }
            match Super::parse(&buf, loc) {
                None => {}
                Some(Ok(s)) => {
                    // A UFS2 superblock records where it belongs; a copy found
                    // elsewhere is a backup, not the primary.
                    let recorded = s.g64(sb::SBLOCKLOC);
                    if s.ufs2
                        && u32::from(s.raw[sb::OLD_FLAGS]) & sb::FS_FLAGS_UPDATED != 0
                        && recorded != loc
                    {
                        continue;
                    }
                    return Ok(s);
                }
                Some(Err(e)) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| FsError::BadImage("no UFS superblock found".into())))
    }

    /// The superblock as reads see the volume (a log not replayed yet
    /// included).
    pub(super) fn find_super_view(&self) -> Result<Super> {
        let mut last = None;
        for loc in sb::SEARCH {
            let mut buf = vec![0u8; sb::SBLOCKSIZE];
            if self.read_at(loc, &mut buf).is_err() {
                continue;
            }
            match Super::parse(&buf, loc) {
                None => {}
                Some(Ok(s)) => {
                    let recorded = s.g64(sb::SBLOCKLOC);
                    if s.ufs2
                        && u32::from(s.raw[sb::OLD_FLAGS]) & sb::FS_FLAGS_UPDATED != 0
                        && recorded != loc
                    {
                        continue;
                    }
                    return Ok(s);
                }
                Some(Err(e)) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| FsError::BadImage("no UFS superblock found".into())))
    }

    /// Whether a journal that was not replayed is the only reason the
    /// volume is not written.
    fn only_journal_pending(&self) -> bool {
        let b = self.blocks();
        (!self.jw.shown.is_empty() || !self.jw.orphans.is_empty())
            && !b.is_empty()
            && b.iter().all(|x| x.dirty && x.why.starts_with("the NetBSD journal"))
    }

    fn read_summary(&self) -> Result<Vec<[i32; 4]>> {
        let n = self.sb.ncg as usize;
        let mut buf = vec![0u8; n * 16];
        self.read_at(self.sb.csaddr * self.sb.fsize, &mut buf)?;
        let e = self.sb.e;
        Ok((0..n)
            .map(|c| {
                let mut v = [0i32; 4];
                for (i, x) in v.iter_mut().enumerate() {
                    *x = e.gi32(&buf, c * 16 + i * 4);
                }
                v
            })
            .collect())
    }

    /// Whether the gjournal provider this volume sits on has an empty
    /// journal: its metadata sector (the provider's last sector, magic
    /// `GEOM::JOURNAL`, little-endian fields) carries the CLEAN flag. The
    /// provider must end where the source ends (a volume in a partition that
    /// is not last cannot be checked: refused).
    fn gjournal_clean(&self) -> std::result::Result<bool, String> {
        const GJ_MAGIC: &[u8] = b"GEOM::JOURNAL";
        let no = |m: &str| Err(format!("the volume is journaled by gjournal ({m})"));
        let Ok(size) = self.src.size() else {
            return no("the provider size is unknown");
        };
        if size < self.base + 1024 {
            return no("the provider is too small");
        }
        let mut b = [0u8; 512];
        if self.src.read_at(size - 512, &mut b).ok() != Some(512) {
            return no("its metadata sector cannot be read");
        }
        if &b[..GJ_MAGIC.len()] != GJ_MAGIC || b[13] != 0 {
            return no("no gjournal metadata at the end of the provider");
        }
        let le32 = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let le64 = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        if le32(16) != 0 {
            return no("an unknown metadata version");
        }
        if b[24] != 3 {
            return no("the provider does not hold both data and journal");
        }
        let (jstart, jend, flags, provsize) = (le64(25), le64(33), le64(53), le64(77));
        if provsize != size - self.base || jstart >= jend || jend > provsize {
            return no("the metadata does not describe this provider");
        }
        // The file system must end before the journal.
        if self.sb.size.saturating_mul(self.sb.fsize) > jstart {
            return no("the file system reaches into the journal space");
        }
        Ok(flags & 1 != 0)
    }

    /// Every reason the volume is not written (all of them, not the first).
    fn blocks(&self) -> Vec<WriteBlock> {
        use sb::*;
        let s = &self.sb;
        let mut out: Vec<WriteBlock> = Vec::new();
        fn refuse(out: &mut Vec<WriteBlock>, m: &str) {
            out.push(WriteBlock::general(m));
        }
        if !s.hash_ok() {
            refuse(&mut out, "the superblock check-hash is wrong; run fsck_ffs");
        }
        if !s.clean() {
            out.push(WriteBlock::dirty("the volume was not cleanly unmounted (fs_clean = 0); run fsck_ffs"));
        }
        if s.flags & (FS_UNCLEAN | FS_NEEDSFSCK) != 0 {
            out.push(WriteBlock::dirty("the volume is marked as needing fsck_ffs"));
        }
        // (an old UFS1 superblock keeps `fs_opostbl` where these fields sit)
        if !s.wapbl && !s.old_fields && (s.g64(PENDINGBLOCKS) != 0 || s.g32(PENDINGINODES) != 0 || s.g64(UNREFS) != 0) {
            out.push(WriteBlock::dirty("the volume records pending frees; run fsck_ffs"));
        }
        // UFS1 volumes older than FreeBSD 5 (`FS_FLAGS_UPDATED` clear in
        // `fs_old_flags`, 4.2BSD inode format or not) keep the 32-bit
        // superblock fields and, in every group, the rotational counters
        // `cg_btot` / `cg_b`; both are maintained as the `ffs_alloc.c` of
        // that era does (`fs_ufs_rot.rs`). Only a geometry the counters
        // cannot be indexed by is refused.
        if let Some(Err(m)) = &s.rot {
            out.push(WriteBlock::general(format!(
                "this UFS1 volume predates FreeBSD 5 and its rotational geometry cannot be kept consistent: {m}"
            )));
        }
        if s.flags & FS_GJOURNAL != 0 {
            match self.gjournal_clean() {
                Ok(true) => {}
                Ok(false) => {
                    out.push(WriteBlock::dirty("the gjournal journal holds records not yet applied; mount the volume once in FreeBSD"));
                }
                Err(m) => refuse(&mut out, &m),
            }
        }
        if s.nfs4acls() && !s.ufs2 {
            refuse(&mut out, "NFSv4 ACLs (or a NetBSD WAPBL log) are enabled on a UFS1 volume");
        }
        // 0x100 is NFSv4 ACLs on FreeBSD and a WAPBL journal on NetBSD. Only a
        // volume that keeps FreeBSD's check-hashes (which the superblock hash
        // above has verified) is taken for the former.
        if s.nfs4acls() && s.flags & FS_METACKHASH == 0 {
            refuse(&mut out, "the volume has NFSv4 ACLs (FreeBSD) or a WAPBL log (NetBSD); it cannot be told which");
        }
        if s.nfs4acls() && s.e.big {
            refuse(&mut out, "NFSv4 ACLs on a big-endian volume are not handled");
        }
        if s.flags & !FS_KNOWN != 0 {
            refuse(&mut out, "the volume uses flags this version does not know");
        }
        if s.g32(METACKHASH) & !CK_SUPPORTED != 0 && s.flags & FS_METACKHASH != 0 {
            refuse(&mut out, "the volume keeps check-hashes this version does not know");
        }
        if s.flags & FS_METACKHASH == 0 && s.g32(METACKHASH) != 0 {
            refuse(&mut out, "stale check-hash settings; mount the volume in FreeBSD first");
        }
        if let Some(p) = &self.snap.problem {
            out.push(WriteBlock::general(format!("the volume has snapshots that cannot be kept valid: {p}")));
        }
        for (dirty, m) in self.journal_blockers() {
            out.push(if dirty { WriteBlock::dirty(m) } else { WriteBlock::general(m) });
        }
        if !s.wapbl && s.g32(SUJFREE) != 0 {
            refuse(&mut out, "the volume has a soft updates journal free list");
        }
        out
    }

    fn why_refused(&self, writable: bool) -> Option<Refusal> {
        if let Some(b) = self.blocks().first() {
            return Some(if b.dirty {
                Refusal::Dirty(b.why.clone())
            } else {
                Refusal::Refused(b.why.clone())
            });
        }
        if !writable {
            return Some(Refusal::ReadOnly);
        }
        // A source that refuses writes is found now, with a write of the
        // bytes already there, rather than half-way through a change.
        let probe = self.sb.raw.clone();
        if self.src.write_at(self.base + self.sb.loc, &probe).is_err() {
            return Some(Refusal::Refused("the source is open read-only".to_string()));
        }
        None
    }


    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        read_exact(self.src.as_ref(), self.base + off, buf)?;
        if !buf.is_empty() && (!self.jw.shown.is_empty() || !self.jw.stage.is_empty()) {
            self.overlay(off, buf)?;
        }
        Ok(())
    }

    /// An inode slot as it is on disk: no range check, no check-hash (free
    /// slots have none).
    pub(crate) fn read_inode_unchecked(&self, ino: u64) -> Result<Dinode> {
        let mut raw = vec![0u8; self.sb.isize as usize];
        self.read_at(self.sb.inode_offset(ino), &mut raw)?;
        Ok(Dinode::new(&self.sb, ino, raw))
    }

    pub(crate) fn read_inode(&self, ino: u64) -> Result<Dinode> {
        if ino < 1 || ino >= self.sb.max_inode() {
            return Err(FsError::Corrupt(format!("inode number {ino} out of range")));
        }
        let d = self.read_inode_unchecked(ino)?;
        if !d.hash_ok(self.sb.metackhash()) {
            return Err(FsError::Corrupt(format!(
                "inode {ino}: check-hash mismatch"
            )));
        }
        Ok(d)
    }

    fn check_addr(&self, a: u64) -> Result<u64> {
        if a >= self.sb.size {
            return Err(FsError::Corrupt(format!(
                "block address {a} past the volume end"
            )));
        }
        Ok(a)
    }

    /// The pointer block at fragment address `addr`, cached.
    fn indirect(&self, addr: u64) -> Result<std::sync::Arc<Vec<u8>>> {
        {
            let c = self.ind_cache.borrow();
            if let Some((_, b)) = c.iter().find(|(a, _)| *a == addr) {
                return Ok(b.clone());
            }
        }
        self.check_addr(addr)?;
        let mut b = vec![0u8; self.sb.bsize as usize];
        self.read_at(addr * self.sb.fsize, &mut b)?;
        let b = std::sync::Arc::new(b);
        let mut c = self.ind_cache.borrow_mut();
        if c.len() >= IND_CACHE_CAP {
            c.remove(0);
        }
        c.push((addr, b.clone()));
        Ok(b)
    }

    fn ptr_at(&self, block: &[u8], i: u64) -> u64 {
        if self.sb.ufs2 {
            self.sb.e.g64(block, (i * 8) as usize)
        } else {
            u64::from(self.sb.e.g32(block, (i * 4) as usize))
        }
    }

    /// Fragment address of logical block `lbn` (0 for a hole).
    pub(crate) fn bmap(&self, ino: &Dinode, lbn: u64) -> Result<u64> {
        if lbn < NDADDR as u64 {
            return Ok(ino.db(lbn as usize));
        }
        let n = self.sb.nindir;
        let mut rest = lbn - NDADDR as u64;
        let mut span = n;
        for level in 0..3 {
            if rest < span {
                let mut addr = ino.ib(level);
                let mut unit = span / n;
                for _ in 0..=level {
                    if addr == 0 {
                        return Ok(0);
                    }
                    let blk = self.indirect(addr)?;
                    addr = self.ptr_at(&blk, rest / unit);
                    rest %= unit;
                    unit /= n;
                    unit = unit.max(1);
                }
                if addr != 0 {
                    self.check_addr(addr)?;
                }
                return Ok(addr);
            }
            rest -= span;
            span = span.saturating_mul(n);
        }
        Err(FsError::Corrupt(
            "logical block past the triple indirect range".into(),
        ))
    }

    /// Reads file bytes at `offset`.
    fn read_range(&self, ino: &Dinode, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let size = ino.size();
        if offset >= size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        let bs = self.sb.bsize;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let lbn = pos / bs;
            let boff = pos % bs;
            let phys = self.bmap_view(ino, lbn)?;
            // Coalesce the blocks that follow on disk into one read.
            let mut n = ((bs - boff) as usize).min(want - done);
            if phys != 0 {
                let mut next = lbn + 1;
                while done + n < want && next < lbn + 256 {
                    if self.bmap_view(ino, next)? != phys + (next - lbn) * self.sb.frag {
                        break;
                    }
                    n = (n + bs as usize).min(want - done);
                    next += 1;
                }
                let at = self.check_addr(phys)? * self.sb.fsize + boff;
                if at + n as u64 > self.sb.size * self.sb.fsize {
                    return Err(FsError::Corrupt("file data past the volume end".into()));
                }
                self.read_at(at, &mut buf[done..done + n])?;
            } else {
                buf[done..done + n].fill(0);
            }
            done += n;
        }
        Ok(done)
    }

    pub(crate) fn old_dirs(&self) -> bool {
        !self.sb.ufs2 && self.sb.old_inodefmt < sb::FS_44INODEFMT
    }

    /// Every record of a directory, chunk by chunk (inode-0 ones included).
    pub(crate) fn dir_records(&self, d: &Dinode) -> Result<Vec<Dirent>> {
        let size = d.size();
        // FreeBSD keeps directories at whole chunks; a partial tail is not read.
        if size > 1 << 31 {
            return Err(FsError::Corrupt("directory larger than 2 GiB".into()));
        }
        let mut out = Vec::new();
        let bs = self.sb.bsize;
        let mut off = 0u64;
        let mut block = vec![0u8; bs as usize];
        while off + dir::DIRBLKSIZ as u64 <= size {
            let n = (bs.min(size - off) / dir::DIRBLKSIZ as u64) as usize * dir::DIRBLKSIZ;
            let got = self.read_range(d, off, &mut block[..n])?;
            if got < n {
                break;
            }
            for (i, chunk) in block[..n].chunks(dir::DIRBLKSIZ).enumerate() {
                let at = off + (i * dir::DIRBLKSIZ) as u64;
                out.extend(dir::parse_chunk(chunk, at, self.sb.e, self.old_dirs())?);
            }
            off += n as u64;
        }
        Ok(out)
    }

    /// Live entries (name, inode) of a directory, "." and ".." included.
    pub(crate) fn dir_entries(&self, d: &Dinode) -> Result<Vec<Dirent>> {
        Ok(self
            .dir_records(d)?
            .into_iter()
            .filter(|r| r.ino != 0)
            .collect())
    }

    pub(crate) fn find_in_dir(&self, d: &Dinode, name: &str) -> Result<Option<Dirent>> {
        if !d.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", d.ino)));
        }
        Ok(self
            .dir_entries(d)?
            .into_iter()
            .find(|r| r.name == name.as_bytes()))
    }

    /// Resolves a path to its inode, without following symlinks.
    pub(crate) fn resolve(&self, path: &str) -> Result<Dinode> {
        let parts = split_path(path)?;
        let mut cur = self.read_inode(ROOT_INO)?;
        for p in &parts {
            if !cur.is_dir() {
                return Err(FsError::NotADirectory(p.clone()));
            }
            let e = self
                .find_in_dir(&cur, p)?
                .ok_or_else(|| FsError::NotFound(path.to_string()))?;
            cur = self.read_inode(u64::from(e.ino))?;
        }
        Ok(cur)
    }

    fn entry(&self, name: String, d: &Dinode) -> Entry {
        Entry {
            name,
            inode: d.ino as u32,
            is_dir: d.is_dir(),
            is_symlink: d.is_symlink(),
            size: d.size(),
            mode: u32::from(d.mode()),
            marks: d.marks(),
        }
    }

    /// Whether a symlink keeps its target inside the inode.
    fn is_short_link(&self, d: &Dinode) -> bool {
        let size = d.size();
        let max = self.sb.maxsymlinklen;
        size < max || (max == 0 && d.blocks() == 0 && size <= d.shortlink().len() as u64)
    }

    fn link_bytes(&self, d: &Dinode) -> Result<Vec<u8>> {
        let size = d.size();
        if size > MAX_LINK_BYTES {
            return Err(FsError::Corrupt("symbolic link too long".into()));
        }
        if self.is_short_link(d) {
            return Ok(d.shortlink()[..size as usize].to_vec());
        }
        let mut v = vec![0u8; size as usize];
        let n = self.read_range(d, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }

    /// The extattr area of a UFS2 inode.
    fn ext_area(&self, d: &Dinode) -> Result<Vec<u8>> {
        let size = d.extsize();
        if size == 0 || !self.sb.ufs2 {
            return Ok(Vec::new());
        }
        if size > inode::NXADDR as u64 * self.sb.bsize {
            return Err(FsError::Corrupt("extattr area too large".into()));
        }
        let mut out = vec![0u8; size as usize];
        let bs = self.sb.bsize;
        let mut off = 0u64;
        for i in 0..inode::NXADDR {
            if off >= size {
                break;
            }
            let n = bs.min(size - off) as usize;
            let a = d.extb(i);
            if a != 0 {
                self.check_addr(a)?;
                self.read_at(a * self.sb.fsize, &mut out[off as usize..off as usize + n])?;
            }
            off += n as u64;
        }
        Ok(out)
    }

    fn attrs_of(&self, d: &Dinode) -> Result<Vec<(String, Vec<u8>)>> {
        inode::parse_ext(&self.ext_area(d)?, self.sb.e)
    }
}

pub(crate) fn read_exact(src: &dyn DiskSource, off: u64, buf: &mut [u8]) -> Result<()> {
    crate::disk::read_exact_at(src, off, buf).map_err(|e| {
        crate::fs_core::eof_or(e, || {
            FsError::BadImage(format!("read past the end of the source at {off}"))
        })
    })
}

impl FileSystem for UfsFs {
    fn info(&self) -> FsInfo {
        let s = &self.sb;
        let t = s.cstotal();
        let id = format!("{:08x}{:08x}", s.g32(sb::ID), s.g32(sb::ID + 4));
        let mut warnings = self.warnings.clone();
        if s.flags & sb::FS_SUJ != 0 && !s.clean() {
            warnings.push("the soft updates journal has not been replayed".into());
        }
        FsInfo {
            kind: self.kind_name().into(),
            label: s.label(),
            uuid: id,
            block_size: s.fsize,
            block_count: s.size,
            free_blocks: (t[1].max(0) as u64) * s.frag + t[3].max(0) as u64,
            free_inodes: t[2].max(0) as u64,
            features: s.feature_names(),
            unknown_features: s.unknown_flags(),
            needs_journal_recovery: (s.flags & sb::FS_SUJ != 0 && !s.clean())
                || !self.jw.shown.is_empty()
                || !self.jw.orphans.is_empty()
                || !self.jw.cleanup.is_empty(),
            warnings,
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let d = self.resolve(path)?;
        let name = split_path(path)?.pop().unwrap_or_else(|| "/".into());
        Ok(self.entry(name, &d))
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let d = self.resolve(path)?;
        if !d.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for r in self.dir_entries(&d)? {
            if r.name == b"." || r.name == b".." {
                continue;
            }
            if let Ok(c) = self.read_inode(u64::from(r.ino)) {
                out.push(self.entry(String::from_utf8_lossy(&r.name).into_owned(), &c));
            }
        }
        Ok(out)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let d = self.resolve(path)?;
        if d.is_dir() {
            return Err(FsError::NotAFile(format!("{path} is a directory")));
        }
        if d.is_symlink() {
            return Err(FsError::NotAFile(
                "path is a symbolic link; read the target directly".into(),
            ));
        }
        if !d.is_reg() {
            return Ok(0);
        }
        self.read_range(&d, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let d = self.resolve(path)?;
        if d.is_dir() {
            return Err(FsError::NotAFile(format!("{path} is a directory")));
        }
        if d.is_symlink() {
            return self.link_bytes(&d);
        }
        if d.size() > limit {
            return Err(FsError::Unsupported(format!(
                "file is larger than the {limit} byte limit"
            )));
        }
        if !d.is_reg() {
            return Ok(Vec::new());
        }
        let mut v = vec![0u8; d.size() as usize];
        let n = self.read_range(&d, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }
}

impl Engine for UfsFs {
    fn kind_name(&self) -> &'static str {
        if self.sb.ufs2 { "ufs2" } else { "ufs1" }
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        self.blocks()
    }

    fn writable(&self) -> bool {
        self.refusal.is_none()
    }

    fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        self.op(path, |fs| fs.write_file_in(path, len, data))
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        self.op(path, |fs| fs.make_dir_in(path))
    }

    fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.delete_path(path, recursive)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.op(from, |fs| fs.rename_in(from, to, false))
    }

    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.op(from, |fs| fs.rename_in(from, to, true))
    }

    fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.op(existing, |fs| fs.hard_link_in(existing, new))
    }

    fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.op(path, |fs| fs.symlink_in(path, to))
    }

    fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        // With NFSv4 ACLs the kernel rewrites the ACL to follow the mode
        // (acl_nfs4_sync_acl_from_mode); an object that has one is left alone.
        if let Ok(d) = self.resolve(path) {
            if self.sb.nfs4acls() && self.attrs_of(&d)?.iter().any(|(n, _)| n == "system.nfs4.acl") {
                return Err(FsError::WriteRefused(
                    "the object has an NFSv4 ACL, which the permission change would have to rewrite".into(),
                ));
            }
        }
        self.op(path, |fs| {
            fs.change_inode(path, true, |d| {
                d.set_mode((d.mode() & inode::IFMT) | (mode & 0o7777));
                Ok(())
            })
        })
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.op(path, |fs| {
            fs.change_inode(path, true, |d| {
                d.set_owner(uid, gid);
                Ok(())
            })
        })
    }

    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let d = self.resolve(path)?;
        Ok((d.mode() & 0o7777, d.uid(), d.gid()))
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let m = self.resolve(path)?.marks();
        Ok((m & 1 != 0, m & 2 != 0))
    }

    fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        use inode::{SF_APPEND, SF_IMMUTABLE, UF_APPEND, UF_IMMUTABLE};
        self.op(path, |fs| {
            fs.change_inode(path, false, |d| {
                let mut f = d.flags();
                if immutable {
                    if f & (UF_IMMUTABLE | SF_IMMUTABLE) == 0 {
                        f |= SF_IMMUTABLE;
                    }
                } else {
                    f &= !(UF_IMMUTABLE | SF_IMMUTABLE);
                }
                if append {
                    if f & (UF_APPEND | SF_APPEND) == 0 {
                        f |= SF_APPEND;
                    }
                } else {
                    f &= !(UF_APPEND | SF_APPEND);
                }
                d.set_flags(f);
                Ok(())
            })
        })
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let d = self.resolve(path)?;
        // The POSIX.1e ACLs are shown as Linux shows them.
        Ok(self
            .attrs_of(&d)?
            .into_iter()
            .map(|(name, v)| {
                let linux = match name.as_str() {
                    "system.posix1e.acl_access" => Some("system.posix_acl_access"),
                    "system.posix1e.acl_default" => Some("system.posix_acl_default"),
                    _ => None,
                };
                match linux.and_then(|l| inode::oldacl_to_linux(&v, self.sb.e).map(|x| (l, x))) {
                    Some((l, x)) => (l.to_string(), x),
                    None => (name, v),
                }
            })
            .collect())
    }

    fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let kind = match name {
            "system.posix_acl_access" => Some(inode::ACL_ATTR_ACCESS),
            "system.posix_acl_default" => Some(inode::ACL_ATTR_DEFAULT),
            _ => None,
        };
        let Some(raw) = kind else {
            return self.op(path, |fs| fs.set_attribute_in(path, name, value));
        };
        // A POSIX ACL: stored as FreeBSD stores it; an access ACL also
        // sets the permission bits, and one that only repeats them is not
        // kept (as `posix_acl_update_mode` / acl_posix1e do).
        let mode = u32::from(self.ownership(path)?.0);
        let step = crate::fs_acl::access_step(name, value, mode)?;
        let blob = match value {
            Some(v) if step.store => Some(inode::linux_to_oldacl(v, self.sb.e)?),
            Some(v) => {
                crate::fs_acl::from_xattr(v)?;
                None
            }
            None => None,
        };
        if let Some(m) = step.mode {
            self.set_permissions(path, m as u16)?;
        }
        let full = format!("system.{raw}");
        match self.op(path, |fs| fs.set_attribute_in(path, &full, blob.as_deref())) {
            Err(FsError::NotFound(_)) if blob.is_none() => Ok(()),
            r => r,
        }
    }
}
