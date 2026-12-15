//! Replay of the ZFS intent log (ZIL). A dataset whose log was not replayed
//! (the pool was cut off, or last used without an import that mounted it) is
//! brought up to date before its first change: the records are read from the
//! log chain, applied to the dataset in one transaction group with the very
//! object numbers they name, and the log header is cleared in that group.
//!
//! The records are the ones the kernel writes for the ordinary operations:
//! create, mkdir, symlink, remove, rmdir, link, rename, write (inline and
//! indirect), truncate and setattr. Any other record (ACLs, extended
//! attributes, clone ranges, exchange and whiteout renames, the *_ATTR and
//! *_ACL variants) stops the replay with a message and nothing is changed.
//! The setattr mask uses the bit values of Linux (ATTR_MODE = 1, ATTR_UID =
//! 2, ...), as the log of OpenZFS on Linux does.

use std::collections::{BTreeSet, HashMap};

use super::super::hash;
use super::super::pool::{Bp, ECK_MAGIC, Pool, r64};
use super::*;

const TX_CREATE: u64 = 1;
const TX_MKDIR: u64 = 2;
const TX_SYMLINK: u64 = 4;
const TX_REMOVE: u64 = 5;
const TX_RMDIR: u64 = 6;
const TX_LINK: u64 = 7;
const TX_RENAME: u64 = 8;
const TX_WRITE: u64 = 9;
const TX_TRUNCATE: u64 = 10;
const TX_SETATTR: u64 = 11;
/// Flag in the record type: names compared without case.
const TX_CI: u64 = 1 << 63;

const ATTR_MODE: u64 = 1;
const ATTR_UID: u64 = 2;
const ATTR_GID: u64 = 4;
const ATTR_SIZE: u64 = 8;
const ATTR_ATIME: u64 = 16;
const ATTR_MTIME: u64 = 32;
const ATTR_CTIME: u64 = 64;

/// Largest file the replay keeps in memory.
const MAX_FILE: u64 = 1 << 30;
/// Largest log it reads.
const MAX_LOG: u64 = 1 << 30;

pub struct Rec {
    pub ty: u64,
    pub seq: u64,
    pub b: Vec<u8>,
}

/// The log blocks and the blocks that indirect writes point to (the space
/// maps do not know them: they were allocated in a group that never synced).
pub struct Log {
    pub recs: Vec<Rec>,
    pub blocks: Vec<(u64, u64, u64)>,
    /// The pointers of the log chain blocks, to release after the replay.
    pub chain: Vec<Bp>,
}

/// Whether a log block is good: its embedded fletcher4 (checksum `zilog2`)
/// was made with the checksum words of its block pointer.
fn zil_block_ok(b: &[u8], verifier: [u64; 4], salt: &[u8; 32], crypt: bool) -> bool {
    if b.len() < 184 {
        return false;
    }
    let nused = r64(b, 136, false) as usize;
    if nused < 184 || nused > b.len() || r64(b, 144, false) != ECK_MAGIC {
        return false;
    }
    let size = nused.div_ceil(4096) * 4096;
    let mut copy = b[..size.min(b.len())].to_vec();
    for (i, v) in verifier.iter().enumerate() {
        copy[152 + i * 8..160 + i * 8].copy_from_slice(&v.to_le_bytes());
    }
    let stored = [r64(b, 152, false), r64(b, 160, false), r64(b, 168, false), r64(b, 176, false)];
    let Some(c) = hash::compute(hash::CK_ZILOG2, &copy, false, salt) else {
        return false;
    };
    if crypt {
        // The upper half of the stored checksum is the MAC (checked when
        // the block is decrypted); the lower half is folded with it
        // (`zio_checksum_handle_crypt`).
        c[0] ^ c[2] == stored[0] && c[1] ^ c[3] == stored[1]
    } else {
        c == stored
    }
}

/// Reads the records of the log of a dataset: those a replay applies (not
/// already in the pool, not already replayed).
pub fn read_log(
    pool: &Pool,
    hdr: &[u8],
    first_txg: u64,
    key: Option<&super::super::crypt::ZioKey>,
) -> Result<Log> {
    read_log_k(pool, hdr, first_txg, key, false)
}

/// The blocks of the log chain of a dataset, read without its key (only
/// the chain header of a log block is in the clear): what a destroy needs
/// to give them back (`zil_destroy_sync`).
pub fn log_chain(pool: &Pool, hdr: &[u8]) -> Result<Vec<Bp>> {
    Ok(read_log_k(pool, hdr, 0, None, true)?.chain)
}

fn read_log_k(
    pool: &Pool,
    hdr: &[u8],
    first_txg: u64,
    key: Option<&super::super::crypt::ZioKey>,
    chain_only: bool,
) -> Result<Log> {
    let claimed = r64(hdr, 0, false) != 0;
    let replay_seq = r64(hdr, 8, false);
    let (claim_blk_seq, claim_lr_seq) = if claimed {
        (r64(hdr, 144, false), r64(hdr, 160, false))
    } else {
        (u64::MAX, u64::MAX)
    };
    let mut bp = Bp::decode(&hdr[16..144], false);
    let mut recs = Vec::new();
    let mut blocks = Vec::new();
    let mut chain = Vec::new();
    let mut total = 0u64;
    'chain: while !bp.is_hole() {
        if bp.cksum != hash::CK_ZILOG2 {
            return Err(refuse("the intent log uses the old block format (checksum zilog)"));
        }
        if bp.sum[3] > claim_blk_seq {
            break;
        }
        let d = bp.dva[0];
        let verifier = bp.sum;
        let salt = pool.salt;
        let crypt = bp.crypt;
        let Ok(mut b) = pool.read_dva_b(&d, bp.psize, crate::fs_zfs::pool::phys_birth(&bp), &|b: &[u8]| zil_block_ok(b, verifier, &salt, crypt)) else {
            break;
        };
        if crypt && !chain_only {
            let Some(k) = key else {
                return Err(refuse("the intent log of this dataset is encrypted and the dataset is locked"));
            };
            k.decrypt_zil(&bp, &mut b)?;
        }
        if chain.len() >= MAX_LOG_BLOCKS {
            // A chain that never ends (a block that points back at itself).
            return Err(refuse("the intent log is too large to replay here"));
        }
        blocks.push((d.vdev, d.offset, d.asize));
        chain.push(bp.clone());
        if chain_only {
            bp = Bp::decode(&b[8..136], false);
            continue;
        }
        let nused = r64(&b, 136, false) as usize;
        let mut at = 184usize;
        while at + 32 <= nused {
            let ty = r64(&b, at, false);
            let len = r64(&b, at + 8, false) as usize;
            if len < 32 || len % 8 != 0 || at + len > nused {
                break;
            }
            let seq = r64(&b, at + 24, false);
            if seq > claim_lr_seq {
                break 'chain;
            }
            total += len as u64;
            if total > MAX_LOG {
                return Err(refuse("the intent log is too large to replay here"));
            }
            let txg = r64(&b, at + 16, false);
            if txg >= first_txg && seq > replay_seq {
                recs.push(Rec {
                    ty: ty & !TX_CI,
                    seq,
                    b: b[at..at + len].to_vec(),
                });
            }
            at += len;
        }
        bp = Bp::decode(&b[8..136], false);
    }
    Ok(Log { recs, blocks, chain })
}

/// Most blocks one intent-log chain may have before it is refused.
const MAX_LOG_BLOCKS: usize = 1 << 16;

fn cstr(b: &[u8], at: usize) -> Result<(String, usize)> {
    let rest = b.get(at..).ok_or_else(|| corrupt("short intent log record"))?;
    let n = rest
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| corrupt("unterminated name in an intent log record"))?;
    let s = std::str::from_utf8(&rest[..n])
        .map_err(|_| refuse("a name in the intent log is not UTF-8"))?
        .to_string();
    Ok((s, at + n + 1))
}

/// File contents being changed by the replay.
struct File {
    data: Vec<u8>,
    dirty: bool,
}

struct Replay<'o, 'a> {
    op: &'o mut Op<'a>,
    files: HashMap<u64, File>,
    /// Objects the replay created (they have no content on disk yet).
    created: BTreeSet<u64>,
    /// Objects the replay freed.
    gone: BTreeSet<u64>,
}

impl Replay<'_, '_> {
    fn exists(&mut self, obj: u64) -> bool {
        if self.gone.contains(&obj) {
            return false;
        }
        self.created.contains(&obj)
            || self.op.tx.dnode(Os::Ds, obj).is_ok_and(|d| !d.is_free())
    }

    fn file(&mut self, obj: u64) -> Result<&mut File> {
        if !self.files.contains_key(&obj) {
            let data = if self.created.contains(&obj) {
                Vec::new()
            } else {
                let size = get_u64(&self.op.attrs(obj)?, zpl::A_SIZE).unwrap_or(0);
                if size > MAX_FILE {
                    return Err(refuse("a file the log changes is too large to replay"));
                }
                let dn = self.op.tx.dnode(Os::Ds, obj)?;
                let mut buf = vec![0u8; size as usize];
                dmu::read_data(self.op.tx.pool, &dn, 0, &mut buf)?;
                buf
            };
            self.files.insert(obj, File { data, dirty: false });
        }
        Ok(self.files.get_mut(&obj).unwrap())
    }

    fn create(&mut self, r: &Rec) -> Result<()> {
        let b = &r.b;
        if b.len() < 105 {
            return Err(corrupt("short create record"));
        }
        let (doid, foid, mode, uid, gid, born) = (
            r64(b, 32, false),
            r64(b, 40, false),
            r64(b, 48, false),
            r64(b, 56, false),
            r64(b, 64, false),
            r64(b, 72, false),
        );
        let crtime = [r64(b, 80, false), r64(b, 88, false)];
        let (name, next) = cstr(b, 104)?;
        let kind = mode & zpl::S_IFMT;
        if !matches!(kind, zpl::S_IFREG | zpl::S_IFDIR | zpl::S_IFLNK) {
            return Err(refuse("the intent log creates a device, pipe or socket"));
        }
        if self.exists(foid) {
            return Err(corrupt(format!("the log creates object {foid}, which exists")));
        }
        if self.op.lookup(doid, &name)?.is_some() {
            return Err(corrupt(format!("the log creates '{name}', which exists")));
        }
        let save = self.op.now;
        self.op.now = crtime;
        let obj = self.op.create_at(Some(foid), doid, mode, uid, gid, Some(born))?;
        self.op.now = save;
        debug_assert_eq!(obj, foid);
        self.created.insert(foid);
        self.gone.remove(&foid);
        if kind == zpl::S_IFLNK {
            let (target, _) = cstr(b, next)?;
            let mut a = self.op.attrs(foid)?;
            set_u64(&mut a, zpl::A_SIZE, target.len() as u64);
            put_attr(&mut a, zpl::A_SYMLINK, target.into_bytes());
            self.op.put_attrs(foid, a)?;
        }
        self.op.add_entry(doid, &name, foid, kind)
    }

    /// Takes one link away from a name; the object goes with the last one.
    fn unlink(&mut self, doid: u64, name: &str, want_dir: bool) -> Result<()> {
        let Some(obj) = self.op.lookup(doid, name)? else {
            return Err(corrupt(format!("the log removes '{name}', which is not there")));
        };
        let a = self.op.attrs(obj)?;
        let is_dir = get_u64(&a, zpl::A_MODE).unwrap_or(0) & zpl::S_IFMT == zpl::S_IFDIR;
        if is_dir != want_dir {
            return Err(corrupt(format!("the log removes '{name}' with the wrong call")));
        }
        if is_dir && !self.op.dir(obj)?.is_empty() {
            return Err(corrupt(format!("the log removes folder '{name}', which is not empty")));
        }
        self.op.remove_entry(doid, name, is_dir)?;
        if self.op.release(obj, a, is_dir)? {
            self.gone.insert(obj);
            self.files.remove(&obj);
            self.created.remove(&obj);
        }
        Ok(())
    }

    fn link(&mut self, r: &Rec) -> Result<()> {
        let b = &r.b;
        if b.len() < 49 {
            return Err(corrupt("short link record"));
        }
        let (doid, obj) = (r64(b, 32, false), r64(b, 40, false));
        let (name, _) = cstr(b, 48)?;
        let mut a = self.op.attrs(obj)?;
        let mode = get_u64(&a, zpl::A_MODE).unwrap_or(0);
        let links = get_u64(&a, zpl::A_LINKS).unwrap_or(1);
        set_u64(&mut a, zpl::A_LINKS, links + 1);
        self.op.put_attrs(obj, a)?;
        self.op.touch(obj, false)?;
        self.op.add_entry(doid, &name, obj, mode & zpl::S_IFMT)
    }

    fn rename(&mut self, r: &Rec) -> Result<()> {
        let b = &r.b;
        if b.len() < 50 {
            return Err(corrupt("short rename record"));
        }
        let (sdoid, tdoid) = (r64(b, 32, false), r64(b, 40, false));
        let (sname, next) = cstr(b, 48)?;
        let (tname, _) = cstr(b, next)?;
        let Some(obj) = self.op.lookup(sdoid, &sname)? else {
            return Err(corrupt(format!("the log renames '{sname}', which is not there")));
        };
        let a = self.op.attrs(obj)?;
        let mode = get_u64(&a, zpl::A_MODE).unwrap_or(0);
        let is_dir = mode & zpl::S_IFMT == zpl::S_IFDIR;
        if let Some(t) = self.op.lookup(tdoid, &tname)? {
            if t == obj {
                return Ok(());
            }
            self.unlink(tdoid, &tname, is_dir)?;
        }
        self.op.remove_entry(sdoid, &sname, is_dir)?;
        self.op.add_entry(tdoid, &tname, obj, mode & zpl::S_IFMT)?;
        let mut a = self.op.attrs(obj)?;
        set_u64(&mut a, zpl::A_PARENT, tdoid);
        self.op.put_attrs(obj, a)?;
        self.op.touch(obj, false)
    }

    /// The bytes of a write record: inline, or read from the block it names.
    fn write_data(&self, b: &[u8], len: u64) -> Result<Vec<u8>> {
        let bp = Bp::decode(&b[64..192], false);
        if !bp.is_hole() {
            let blkoff = r64(b, 56, false) as usize;
            let block = self.op.tx.pool.read_block(&bp)?;
            return block
                .get(blkoff..blkoff + len as usize)
                .map(|s| s.to_vec())
                .ok_or_else(|| corrupt("an indirect log write is shorter than its record"));
        }
        b.get(192..192 + len as usize)
            .map(|s| s.to_vec())
            .ok_or_else(|| corrupt("a log write is shorter than its record"))
    }

    fn write(&mut self, r: &Rec) -> Result<()> {
        let b = &r.b;
        if b.len() < 192 {
            return Err(corrupt("short write record"));
        }
        let (foid, off, len) = (r64(b, 32, false), r64(b, 40, false), r64(b, 48, false));
        if !self.exists(foid) {
            return Ok(());
        }
        if off.checked_add(len).is_none_or(|e| e > MAX_FILE) {
            return Err(refuse("a log write reaches past what the replay handles"));
        }
        let data = self.write_data(b, len)?;
        let f = self.file(foid)?;
        let end = (off + len) as usize;
        if f.data.len() < end {
            f.data.resize(end, 0);
        }
        f.data[off as usize..end].copy_from_slice(&data);
        f.dirty = true;
        Ok(())
    }

    fn truncate(&mut self, r: &Rec) -> Result<()> {
        let b = &r.b;
        if b.len() < 56 {
            return Err(corrupt("short truncate record"));
        }
        let (foid, off, len) = (r64(b, 32, false), r64(b, 40, false), r64(b, 48, false));
        if !self.exists(foid) {
            return Ok(());
        }
        let f = self.file(foid)?;
        let size = f.data.len() as u64;
        if len == 0 || off.saturating_add(len) >= size {
            if off < size {
                f.data.truncate(off as usize);
            } else if off > MAX_FILE {
                return Err(refuse("a log truncate reaches past what the replay handles"));
            } else {
                f.data.resize(off as usize, 0);
            }
        } else {
            f.data[off as usize..(off + len) as usize].fill(0);
        }
        f.dirty = true;
        Ok(())
    }

    fn setattr(&mut self, r: &Rec) -> Result<()> {
        let b = &r.b;
        if b.len() < 112 {
            return Err(corrupt("short setattr record"));
        }
        let foid = r64(b, 32, false);
        let mask = r64(b, 40, false);
        if mask & !(ATTR_MODE | ATTR_UID | ATTR_GID | ATTR_SIZE | ATTR_ATIME | ATTR_MTIME | ATTR_CTIME) != 0 {
            return Err(refuse(format!(
                "the intent log has a setattr record with attribute mask 0x{mask:x}"
            )));
        }
        if !self.exists(foid) {
            return Ok(());
        }
        let (mode, uid, gid, size) = (r64(b, 48, false), r64(b, 56, false), r64(b, 64, false), r64(b, 72, false));
        let atime = [r64(b, 80, false), r64(b, 88, false)];
        let mtime = [r64(b, 96, false), r64(b, 104, false)];
        if mask & ATTR_SIZE != 0 {
            if size > MAX_FILE {
                return Err(refuse("a log truncate reaches past what the replay handles"));
            }
            let f = self.file(foid)?;
            f.data.resize(size as usize, 0);
            f.dirty = true;
        }
        let is_dir = {
            let a = self.op.attrs(foid)?;
            get_u64(&a, zpl::A_MODE).unwrap_or(0) & zpl::S_IFMT == zpl::S_IFDIR
        };
        let mut a = self.op.attrs(foid)?;
        if mask & ATTR_MODE != 0 {
            set_mode(&mut a, mode, is_dir);
        }
        if mask & ATTR_UID != 0 {
            set_u64(&mut a, zpl::A_UID, uid);
        }
        if mask & ATTR_GID != 0 {
            set_u64(&mut a, zpl::A_GID, gid);
        }
        if mask & ATTR_ATIME != 0 {
            put_attr(&mut a, zpl::A_ATIME, pair_bytes(atime));
        }
        if mask & ATTR_MTIME != 0 {
            put_attr(&mut a, zpl::A_MTIME, pair_bytes(mtime));
        }
        self.op.put_attrs(foid, a)?;
        self.op.touch(foid, false)
    }

    fn apply(&mut self, r: &Rec) -> Result<()> {
        match r.ty {
            TX_CREATE | TX_MKDIR | TX_SYMLINK => self.create(r),
            TX_REMOVE | TX_RMDIR => {
                if r.b.len() < 34 {
                    return Err(corrupt("short remove record"));
                }
                let (name, _) = cstr(&r.b, 40)?;
                self.unlink(r64(&r.b, 32, false), &name, r.ty == TX_RMDIR)
            }
            TX_LINK => self.link(r),
            TX_RENAME => self.rename(r),
            TX_WRITE => self.write(r),
            TX_TRUNCATE => self.truncate(r),
            TX_SETATTR => self.setattr(r),
            t => Err(refuse(format!(
                "the intent log holds a record of type {t}, which is not replayed here"
            ))),
        }
    }

    /// Gives every changed file its new content.
    fn flush_files(&mut self) -> Result<()> {
        let files: Vec<u64> = self.files.iter().filter(|(_, f)| f.dirty).map(|(o, _)| *o).collect();
        for obj in files {
            if self.gone.contains(&obj) {
                continue;
            }
            let data = std::mem::take(&mut self.files.get_mut(&obj).unwrap().data);
            self.op.fill(obj, data.len() as u64, &mut &data[..])?;
        }
        Ok(())
    }
}

/// Replays the log of dataset `di`, one transaction group.
pub fn replay_dataset(fs: &mut ZfsFs, di: usize) -> Result<()> {
    let res = {
        let fsr: &ZfsFs = fs;
        let zp = fsr.datasets[di]
            .zpl
            .clone()
            .map_err(|e| refuse(format!("dataset {} cannot be written: {e}", fsr.datasets[di].name)))?;
        if zp.os.be || zp.version < 5 || zp.sa.is_none() {
            return Err(refuse("the intent log of this dataset cannot be replayed (old or foreign layout)"));
        }
        let log = read_log(&fsr.pool, &zp.os.zil_header, fsr.pool.ub.txg + 1, fsr.datasets[di].key.as_deref())?;
        let mut op = Op::new_replay(fsr, di)?;
        // What was acknowledged before the crash is replayed whatever the quotas say.
        op.tx.netfree = true;
        for &(vdev, off, asize) in &log.blocks {
            op.tx.keep_range(vdev, off, asize);
        }
        for r in &log.recs {
            if r.ty == TX_WRITE {
                let bp = Bp::decode(&r.b[64..192.min(r.b.len())], false);
                if !bp.is_hole() {
                    let d = bp.dva[0];
                    op.tx.keep_range(d.vdev, d.offset, d.asize);
                }
            }
        }
        {
            let mut rp = Replay {
                op: &mut op,
                files: HashMap::new(),
                created: BTreeSet::new(),
                gone: BTreeSet::new(),
            };
            for r in &log.recs {
                rp.apply(r).map_err(|e| match e {
                    FsError::Corrupt(m) => FsError::Corrupt(format!("replay of the intent log (record {}): {m}", r.seq)),
                    other => other,
                })?;
            }
            rp.flush_files()?;
        }
        for bp in &log.chain {
            op.tx.free_unaccounted(bp);
        }
        op.tx.clear_zil = true;
        op.commit()
    };
    fs.pool.clear_cache();
    let reload = fs.reload();
    res.and(reload)
}
