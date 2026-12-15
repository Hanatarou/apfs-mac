//! fs_reiserfs — ReiserFS 3.5 and 3.6 engine, read-only.
//!
//! Reads what the Linux driver (`fs/reiserfs`, removed from the kernel in
//! 6.13) and `reiserfsprogs` write:
//!
//! * the super block at 64 KiB (or 8 KiB for the oldest 3.5 volumes) with
//!   the magic `ReIsErFs` (3.5), `ReIsEr2Fs` (3.6) or `ReIsEr3Fs` (3.5 or 3.6
//!   with a relocated or separate journal);
//! * the balanced tree: internal nodes and leaves, item heads of both key
//!   formats (v1 with a 32-bit offset and a "uniqueness", v2 with a 60-bit
//!   offset and a 4-bit type; a 3.6 volume keeps v1 items for folders and
//!   symbolic links), stat data v1 (32 bytes) and v2 (44 bytes), directory
//!   items (hash-ordered entries, hidden entries skipped) with the r5, TEA
//!   and Rupasov name hashes used to jump to an entry, indirect items (block
//!   pointers into unformatted nodes, holes as zero pointers) and direct
//!   items (the packed tails of files);
//! * hard links (several entries with the same object key), symbolic links,
//!   device nodes, sockets and FIFOs, files above 4 GiB (64-bit sizes),
//!   the persistent attributes (immutable and append-only) and the extended
//!   attributes kept under `.reiserfs_priv` (POSIX ACLs shown as Linux shows
//!   them);
//! * the journal: transactions that were committed but not yet written to
//!   their place are applied in memory (the overlay of `fs_reiserfs_journal`),
//!   exactly as the kernel replays them at mount, so a volume that was not
//!   cleanly closed reads as the kernel would show it after mounting. A
//!   journal on a separate device cannot be read from one volume: such a
//!   volume that was not cleanly unmounted is refused as dirty.
//!
//! The engine never writes: the volume is opened read-only everywhere.

#[path = "fs_reiserfs_hash.rs"]
pub mod hash;
#[path = "fs_reiserfs_journal.rs"]
mod journal;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, PropCaps, WriteBlock};

/// Where the super block is (`REISERFS_DISK_OFFSET_IN_BYTES`).
const SB_OFFSET: u64 = 64 * 1024;
/// Where it was in the oldest 3.5 volumes (`REISERFS_OLD_DISK_OFFSET_IN_BYTES`).
const SB_OFFSET_OLD: u64 = 8 * 1024;
/// The super block takes 204 bytes.
const SB_SIZE: usize = 204;
/// Offset of the magic inside the super block.
const MAGIC_AT: usize = 52;
const MAGIC_35: &[u8] = b"ReIsErFs";
const MAGIC_36: &[u8] = b"ReIsEr2Fs";
const MAGIC_JR: &[u8] = b"ReIsEr3Fs";

/// Header of a leaf or internal node (`struct block_head`).
const BLKH: usize = 24;
/// An item head (`struct item_head`).
const IH: usize = 24;
/// A key (`struct reiserfs_key`).
const KEY: usize = 16;
/// A directory entry head (`struct reiserfs_de_head`).
const DEH: usize = 16;
/// Deepest tree followed (the kernel's `MAX_HEIGHT` is 7).
const MAX_HEIGHT: u16 = 16;
/// Nodes kept in memory.
const CACHE_CAP: usize = 512;
/// Longest symbolic link target read.
const MAX_LINK_BYTES: u64 = 64 * 1024;
/// Largest extended attribute value read.
const MAX_XATTR: u64 = 1 << 20;
/// The magic in the header of an extended attribute file ("RFXA").
const XATTR_MAGIC: u32 = 0x5246_5841;
/// `s_umount_state`: the volume was cleanly unmounted.
const VALID_FS: u16 = 1;
/// The name of the directory that holds the extended attributes.
const PRIVROOT: &[u8] = b".reiserfs_priv";

/// `REISERFS_ROOT_PARENT_OBJECTID` and `REISERFS_ROOT_OBJECTID`.
const ROOT: (u32, u32) = (1, 2);

const T_SD: u8 = 0;
const T_INDIRECT: u8 = 1;
const T_DIRECT: u8 = 2;
const T_DIRENTRY: u8 = 3;
const T_ANY: u8 = 15;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;

/// Opens the ReiserFS volume at `base`.
pub fn open(src: Box<dyn DiskSource>, base: u64, _writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(ReiserFs::open(src, base)?))
}

/// Whether a ReiserFS 3 super block is at `base` (the probe): the magic at
/// 64 KiB or 8 KiB.
pub fn is_reiserfs(src: &dyn DiskSource, base: u64) -> bool {
    [SB_OFFSET, SB_OFFSET_OLD].iter().any(|off| {
        let mut m = [0u8; 10];
        crate::disk::read_exact_at(src, base + off + MAGIC_AT as u64, &mut m).is_ok() && magic_kind(&m).is_some()
    })
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Magic {
    /// `ReIsErFs`: format 3.5, standard journal.
    V35,
    /// `ReIsEr2Fs`: format 3.6, standard journal.
    V36,
    /// `ReIsEr3Fs`: non-standard journal; `s_version` tells the format.
    Jr,
}

fn magic_kind(m: &[u8]) -> Option<Magic> {
    if m.starts_with(MAGIC_36) {
        Some(Magic::V36)
    } else if m.starts_with(MAGIC_JR) {
        Some(Magic::Jr)
    } else if m.starts_with(MAGIC_35) {
        Some(Magic::V35)
    } else {
        None
    }
}

/// The super block fields this engine uses.
#[derive(Clone, Debug)]
struct Sb {
    block_count: u64,
    free_blocks: u64,
    root_block: u64,
    jp: journal::Params,
    blocksize: u64,
    umount_state: u16,
    magic: Magic,
    fs_state: u16,
    hash_code: u32,
    tree_height: u16,
    version: u16,
    uuid: [u8; 16],
    label: Vec<u8>,
}

impl Sb {
    fn parse(b: &[u8]) -> Result<Sb> {
        let magic = magic_kind(&b[MAGIC_AT..MAGIC_AT + 10])
            .ok_or_else(|| FsError::BadImage("reiserfs: no ReIsErFs signature".into()))?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[84..100]);
        let label = b[100..116].iter().copied().take_while(|&c| c != 0).collect();
        Ok(Sb {
            block_count: u64::from(le32(b, 0)),
            free_blocks: u64::from(le32(b, 4)),
            root_block: u64::from(le32(b, 8)),
            jp: journal::Params {
                first: le32(b, 12),
                dev: le32(b, 16),
                size: le32(b, 20),
                trans_max: le32(b, 24),
            },
            blocksize: u64::from(le16(b, 44)),
            umount_state: le16(b, 50),
            magic,
            fs_state: le16(b, 62),
            hash_code: le32(b, 64),
            tree_height: le16(b, 68),
            version: le16(b, 72),
            uuid,
            label,
        })
    }

    /// Format 3.5 (old key and stat data layouts for new files)?
    fn is_35(&self) -> bool {
        match self.magic {
            Magic::V35 => true,
            Magic::V36 => false,
            Magic::Jr => self.version == 0,
        }
    }
}

/// A key as the tree orders it: the object, then the byte offset, then the
/// item type.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct K {
    dir: u32,
    obj: u32,
    off: u64,
    ty: u8,
}

/// A key in the old format (`k_offset` and `k_uniqueness`, 8 bytes).
fn key_v1(b: &[u8]) -> K {
    let ty = match le32(b, 12) {
        0 => T_SD,
        0xffff_fffe => T_INDIRECT,
        0xffff_ffff => T_DIRECT,
        500 => T_DIRENTRY,
        _ => T_ANY,
    };
    K { dir: le32(b, 0), obj: le32(b, 4), off: u64::from(le32(b, 8)), ty }
}

/// A key in the new format (4-bit type over a 60-bit offset).
fn key_v2(b: &[u8]) -> K {
    let v = le64(b, 8);
    let ty = (v >> 60) as u8;
    K {
        dir: le32(b, 0),
        obj: le32(b, 4),
        off: v & (u64::MAX >> 4),
        ty: if ty <= T_DIRENTRY { ty } else { T_ANY },
    }
}

/// The key of an item head, whose `ih_version` tells the format.
fn key_ih(b: &[u8], version: u16) -> K {
    if version & 0x7fff == 0 { key_v1(b) } else { key_v2(b) }
}

/// A key of an internal node, whose format is guessed from the type bits
/// (`le_key_version`).
fn key_guess(b: &[u8]) -> K {
    let nibble = (le64(b, 8) >> 60) as u8;
    if (T_INDIRECT..=T_DIRENTRY).contains(&nibble) { key_v2(b) } else { key_v1(b) }
}

/// An item head, decoded.
#[derive(Clone, Copy, Debug)]
struct Ih {
    key: K,
    version: u16,
    /// `ih_entry_count` of a directory item.
    count: u16,
    len: usize,
    loc: usize,
}

/// A formatted node (leaf or internal), validated.
#[derive(Clone)]
struct Node {
    d: Arc<Vec<u8>>,
    level: u16,
    nr: usize,
}

impl Node {
    fn parse(d: Arc<Vec<u8>>, expect: Option<u16>) -> Result<Node> {
        let bad = |why: &str| FsError::Corrupt(format!("reiserfs: a tree node is damaged ({why})"));
        if d.len() < BLKH {
            return Err(bad("too short"));
        }
        let level = le16(&d, 0);
        let nr = le16(&d, 2) as usize;
        if !(1..=MAX_HEIGHT).contains(&level) {
            return Err(bad("level"));
        }
        if expect.is_some_and(|e| e != level) {
            return Err(bad("level does not follow the parent"));
        }
        let need = if level == 1 { BLKH + IH * nr } else { BLKH + (KEY + 8) * nr + 8 };
        if need > d.len() {
            return Err(bad("item count"));
        }
        Ok(Node { d, level, nr })
    }

    /// The key `i` of an internal node.
    fn key(&self, i: usize) -> K {
        let at = BLKH + KEY * i;
        key_guess(&self.d[at..at + KEY])
    }

    /// The block number of child `i` of an internal node.
    fn child(&self, i: usize) -> u64 {
        u64::from(le32(&self.d, BLKH + KEY * self.nr + 8 * i))
    }

    /// The key of item `i` of a leaf.
    fn item_key(&self, i: usize) -> K {
        let at = BLKH + IH * i;
        key_ih(&self.d[at..at + KEY], le16(&self.d, at + 22))
    }

    fn ih(&self, i: usize) -> Result<Ih> {
        if i >= self.nr {
            return Err(FsError::Corrupt("reiserfs: an item number is out of range".into()));
        }
        let at = BLKH + IH * i;
        let h = &self.d[at..at + IH];
        let version = le16(h, 22);
        let (len, loc) = (le16(h, 18) as usize, le16(h, 20) as usize);
        if loc < BLKH + IH * self.nr || loc + len > self.d.len() {
            return Err(FsError::Corrupt("reiserfs: an item lies outside its block".into()));
        }
        Ok(Ih { key: key_ih(&h[..KEY], version), version, count: le16(h, 16), len, loc })
    }

    fn body(&self, ih: &Ih) -> &[u8] {
        &self.d[ih.loc..ih.loc + ih.len]
    }
}

/// One step of a path from the root: the node and the chosen child (or item).
struct Frame {
    node: Node,
    idx: usize,
}

type Path = Vec<Frame>;

fn item(p: &Path) -> Result<(Ih, &[u8])> {
    let f = p.last().ok_or_else(|| FsError::Corrupt("reiserfs: empty tree path".into()))?;
    let ih = f.node.ih(f.idx)?;
    Ok((ih, f.node.body(&ih)))
}

/// The decoded stat data of an object.
#[derive(Clone, Debug)]
struct Sd {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    atime: u32,
    mtime: u32,
    ctime: u32,
    rdev: u32,
    attrs: u16,
    generation: u32,
    v2: bool,
}

impl Sd {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    /// 1 = immutable, 2 = append-only (the `chattr` flags of `sd_attrs`).
    fn marks(&self) -> u8 {
        u8::from(self.attrs & 0x10 != 0) | (u8::from(self.attrs & 0x20 != 0) << 1)
    }
}

/// A directory entry.
#[derive(Clone, Debug)]
struct DirEnt {
    dir: u32,
    obj: u32,
    name: Vec<u8>,
    visible: bool,
}

/// The entries of a directory item of `count` entries.
fn parse_dir_item(body: &[u8], count: usize) -> Result<Vec<DirEnt>> {
    let bad = || FsError::Corrupt("reiserfs: a directory item is damaged".into());
    if count.checked_mul(DEH).is_none_or(|n| n > body.len()) {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let h = &body[DEH * i..DEH * i + DEH];
        let loc = le16(h, 12) as usize;
        let end = if i == 0 { body.len() } else { le16(&body[DEH * (i - 1)..], 12) as usize };
        if loc < DEH * count || loc > end || end > body.len() {
            return Err(bad());
        }
        let raw = &body[loc..end];
        let n = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
        out.push(DirEnt {
            dir: le32(h, 4),
            obj: le32(h, 8),
            name: raw[..n].to_vec(),
            // DEH_Visible is bit 2 of deh_state
            visible: le16(h, 14) & 4 != 0,
        });
    }
    Ok(out)
}

/// Where a part of a file's bytes is.
enum Seg {
    /// A gap of zeros up to this byte offset (exclusive).
    Hole(u64),
    /// A direct item (a packed tail) starting at this file offset.
    Direct { start: u64, data: Vec<u8> },
    /// An indirect item (block pointers) starting at this file offset.
    Indirect { start: u64, ptrs: Vec<u32> },
}

/// Block access: the volume plus the journal overlay and a node cache.
struct Io {
    src: Box<dyn DiskSource>,
    base: u64,
    bs: u64,
    nblocks: u64,
    overlay: HashMap<u64, u64>,
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
}

impl Io {
    fn raw_at(&self, block: u64, skip: usize, out: &mut [u8]) -> Result<()> {
        let at = block
            .checked_mul(self.bs)
            .and_then(|b| b.checked_add(skip as u64))
            .and_then(|b| b.checked_add(self.base))
            .ok_or_else(|| FsError::Corrupt("reiserfs: block number overflow".into()))?;
        crate::disk::read_exact_at(&*self.src, at, out)
            .map_err(|e| crate::fs_core::eof_or(e, || FsError::BadImage("reiserfs: the volume ends early".into())))
    }

    /// Block `n` as the journal leaves it (the overlay first).
    fn read(&self, n: u64, skip: usize, out: &mut [u8]) -> Result<()> {
        if n >= self.nblocks {
            return Err(FsError::Corrupt(format!("reiserfs: block {n} is past the end of the volume")));
        }
        self.raw_at(self.overlay.get(&n).copied().unwrap_or(n), skip, out)
    }

    /// A formatted block, cached.
    fn block(&self, n: u64) -> Result<Arc<Vec<u8>>> {
        if let Ok(c) = self.cache.lock() {
            if let Some(b) = c.get(&n) {
                return Ok(b.clone());
            }
        }
        let mut b = vec![0u8; self.bs as usize];
        self.read(n, 0, &mut b)?;
        let b = Arc::new(b);
        if let Ok(mut c) = self.cache.lock() {
            if c.len() >= CACHE_CAP {
                c.clear();
            }
            c.insert(n, b.clone());
        }
        Ok(b)
    }

    /// `out.len()` bytes from `skip` bytes into block `first`, over as many
    /// blocks as that takes.
    fn read_run(&self, first: u64, skip: usize, out: &mut [u8]) -> Result<()> {
        if self.overlay.is_empty() {
            let last = first.saturating_add(((skip + out.len()) as u64).div_ceil(self.bs));
            if last > self.nblocks {
                return Err(FsError::Corrupt("reiserfs: file data is past the end of the volume".into()));
            }
            return self.raw_at(first, skip, out);
        }
        let mut done = 0usize;
        let mut blk = first;
        let mut skip = skip;
        while done < out.len() {
            let take = ((self.bs as usize) - skip).min(out.len() - done);
            self.read(blk, skip, &mut out[done..done + take])?;
            done += take;
            blk += 1;
            skip = 0;
        }
        Ok(())
    }
}

impl journal::RawBlocks for Io {
    fn raw(&self, n: u64) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.bs as usize];
        if n >= self.nblocks {
            return Err(FsError::Corrupt("reiserfs: a journal block is past the end of the volume".into()));
        }
        self.raw_at(n, 0, &mut b)?;
        Ok(b)
    }
}

/// An open ReiserFS volume.
pub struct ReiserFs {
    io: Io,
    sb: Sb,
    /// Transactions of the journal that were applied in memory.
    replayed: usize,
    /// Where the super block was found (64 KiB or 8 KiB).
    sb_offset: u64,
    warnings: Vec<String>,
}

impl ReiserFs {
    /// Opens the volume at `base`.
    pub fn open(src: Box<dyn DiskSource>, base: u64) -> Result<ReiserFs> {
        let mut raw = [0u8; SB_SIZE];
        let mut found = None;
        for off in [SB_OFFSET, SB_OFFSET_OLD] {
            if crate::disk::read_exact_at(&*src, base + off, &mut raw).is_ok()
                && magic_kind(&raw[MAGIC_AT..MAGIC_AT + 10]).is_some()
            {
                found = Some(off);
                break;
            }
        }
        let Some(sb_offset) = found else {
            return Err(FsError::BadImage("reiserfs: no ReIsErFs signature".into()));
        };
        let sb = Sb::parse(&raw)?;
        let bs = sb.blocksize;
        if !(512..=32768).contains(&bs) || !bs.is_power_of_two() || sb_offset % bs != 0 {
            return Err(FsError::BadImage(format!("reiserfs: unusable block size {bs}")));
        }
        if sb.block_count == 0 {
            return Err(FsError::BadImage("reiserfs: the volume has no blocks".into()));
        }
        if sb.root_block == u64::from(u32::MAX) {
            return Err(FsError::Unsupported(
                "reiserfs: an unfinished reiserfsck --rebuild-tree run is recorded in the super block".into(),
            ));
        }
        if sb.magic == Magic::Jr && sb.version != 0 && sb.version != 2 {
            return Err(FsError::Unsupported(format!(
                "reiserfs: unknown format version {} with a non-standard journal",
                sb.version
            )));
        }
        let mut io = Io {
            src,
            base,
            bs,
            nblocks: sb.block_count,
            overlay: HashMap::new(),
            cache: Mutex::new(HashMap::new()),
        };
        let mut warnings = Vec::new();
        let size_bytes = io.src.size().ok().map(|s| s.saturating_sub(base));
        if size_bytes.is_some_and(|s| sb.block_count.saturating_mul(bs) > s) {
            warnings.push("reiserfs: the volume is smaller than the file system it holds".to_string());
        }

        // The journal: apply in memory what was committed and not flushed.
        let mut replayed = 0usize;
        let mut sb = sb;
        if sb.jp.dev == 0 || sb.jp.dev == u32::MAX {
            let r = journal::replay(&io, sb.jp, bs as usize, sb.block_count)?;
            if !r.overlay.is_empty() {
                replayed = r.transactions;
                io.overlay = r.overlay;
                // The transactions may have logged the super block itself.
                let mut again = vec![0u8; SB_SIZE];
                io.read(sb_offset / bs, (sb_offset % bs) as usize, &mut again)?;
                let fresh = Sb::parse(&again)?;
                if fresh.blocksize != bs || fresh.block_count != sb.block_count {
                    return Err(FsError::Corrupt("reiserfs: the journal changes the geometry of the volume".into()));
                }
                sb = Sb { jp: sb.jp, ..fresh };
            }
        } else if sb.umount_state != VALID_FS {
            return Err(FsError::Dirty(format!(
                "reiserfs: the volume was not cleanly unmounted and its journal is on another device ({})",
                sb.jp.dev
            )));
        } else {
            warnings.push("reiserfs: the journal is on another device (not read; the volume was cleanly unmounted)".to_string());
        }
        if replayed > 0 || sb.umount_state != VALID_FS {
            warnings.push(format!(
                "reiserfs: the volume was not cleanly unmounted; {replayed} journal transaction(s) were applied in memory"
            ));
        }
        if sb.fs_state != 0 {
            warnings.push(format!("reiserfs: reiserfsck left state {} in the super block", sb.fs_state));
        }
        if sb.root_block == 0 || sb.root_block >= sb.block_count {
            return Err(FsError::Corrupt("reiserfs: the root block is outside the volume".into()));
        }
        if !(1..=MAX_HEIGHT).contains(&sb.tree_height) {
            return Err(FsError::Corrupt(format!("reiserfs: tree height {} is not usable", sb.tree_height)));
        }
        let fs = ReiserFs { io, sb, replayed, sb_offset, warnings };
        let root = fs.read_sd(ROOT.0, ROOT.1)?;
        if !root.is_dir() {
            return Err(FsError::Corrupt("reiserfs: the root object is not a folder".into()));
        }
        Ok(fs)
    }

    fn node(&self, n: u64, expect: Option<u16>) -> Result<Node> {
        Node::parse(self.io.block(n)?, expect)
    }

    // ---- tree walking ---------------------------------------------------

    /// Moves `p` (positioned on an item of a leaf) to the next or previous
    /// item of the tree; false when there is none.
    fn step(&self, p: &mut Path, forward: bool) -> Result<bool> {
        loop {
            if let Some(f) = p.last_mut() {
                if forward {
                    if f.node.nr > 0 && f.idx + 1 < f.node.nr {
                        f.idx += 1;
                        return Ok(true);
                    }
                } else if f.node.nr > 0 && f.idx > 0 {
                    f.idx -= 1;
                    return Ok(true);
                }
            }
            p.pop();
            // Up to an internal node that has a sibling to move to.
            loop {
                let Some(f) = p.last_mut() else { return Ok(false) };
                if forward && f.idx < f.node.nr {
                    f.idx += 1;
                    break;
                }
                if !forward && f.idx > 0 {
                    f.idx -= 1;
                    break;
                }
                p.pop();
            }
            // Down the edge of that subtree to a leaf.
            loop {
                let (child, level) = {
                    let f = p.last().ok_or_else(|| FsError::Corrupt("reiserfs: empty tree path".into()))?;
                    (f.node.child(f.idx), f.node.level)
                };
                let node = self.node(child, Some(level - 1))?;
                if node.level == 1 {
                    let idx = if forward { 0 } else { node.nr.saturating_sub(1) };
                    p.push(Frame { node, idx });
                    break;
                }
                let idx = if forward { 0 } else { node.nr };
                p.push(Frame { node, idx });
            }
            if p.last().is_some_and(|f| f.node.nr > 0) {
                return Ok(true);
            }
        }
    }

    /// The path to the first item of the tree.
    fn first_path(&self) -> Result<Option<Path>> {
        let mut p: Path = Vec::new();
        let mut blk = self.sb.root_block;
        let mut expect = None;
        loop {
            let node = self.node(blk, expect)?;
            if p.len() >= MAX_HEIGHT as usize {
                return Err(FsError::Corrupt("reiserfs: the tree is too deep".into()));
            }
            if node.level == 1 {
                p.push(Frame { node, idx: 0 });
                break;
            }
            expect = Some(node.level - 1);
            blk = node.child(0);
            p.push(Frame { node, idx: 0 });
        }
        if p.last().is_some_and(|f| f.node.nr == 0) && !self.step(&mut p, true)? {
            return Ok(None);
        }
        Ok(Some(p))
    }

    /// The path to the last item whose key is not greater than `t`.
    fn find_le(&self, t: &K) -> Result<Option<Path>> {
        let mut p: Path = Vec::new();
        let mut blk = self.sb.root_block;
        let mut expect = None;
        loop {
            if p.len() >= MAX_HEIGHT as usize {
                return Err(FsError::Corrupt("reiserfs: the tree is too deep".into()));
            }
            let node = self.node(blk, expect)?;
            if node.level == 1 {
                // The number of items whose key is <= t.
                let (mut lo, mut hi) = (0usize, node.nr);
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    if node.item_key(mid) <= *t {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                let empty = node.nr == 0;
                p.push(Frame { idx: lo.saturating_sub(1), node });
                if empty {
                    return Ok(if self.step(&mut p, false)? { Some(p) } else { None });
                }
                if lo == 0 {
                    // Everything here is greater: the answer is before this leaf.
                    return Ok(if self.step(&mut p, false)? { Some(p) } else { None });
                }
                return Ok(Some(p));
            }
            // The number of keys <= t is the child that can hold t.
            let (mut lo, mut hi) = (0usize, node.nr);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if node.key(mid) <= *t {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            expect = Some(node.level - 1);
            blk = node.child(lo);
            p.push(Frame { node, idx: lo });
        }
    }

    /// The path to the first item whose key is not less than `k`.
    fn seek_ge(&self, k: &K) -> Result<Option<Path>> {
        match self.find_le(k)? {
            Some(mut p) => {
                let (ih, _) = item(&p)?;
                if ih.key < *k && !self.step(&mut p, true)? {
                    return Ok(None);
                }
                Ok(Some(p))
            }
            None => self.first_path(),
        }
    }

    // ---- objects --------------------------------------------------------

    fn read_sd(&self, dir: u32, obj: u32) -> Result<Sd> {
        let want = K { dir, obj, off: 0, ty: T_SD };
        let p = self
            .find_le(&want)?
            .ok_or_else(|| FsError::NotFound(format!("object {dir}/{obj}")))?;
        let (ih, b) = item(&p)?;
        if ih.key != want {
            return Err(FsError::NotFound(format!("object {dir}/{obj}")));
        }
        let short = || FsError::Corrupt(format!("reiserfs: the stat data of object {obj} is too short"));
        if ih.version & 0x7fff == 0 {
            // stat data v1, 32 bytes
            if b.len() < 32 {
                return Err(short());
            }
            Ok(Sd {
                mode: u32::from(le16(b, 0)),
                uid: u32::from(le16(b, 4)),
                gid: u32::from(le16(b, 6)),
                size: u64::from(le32(b, 8)),
                atime: le32(b, 12),
                mtime: le32(b, 16),
                ctime: le32(b, 20),
                rdev: le32(b, 24),
                attrs: 0,
                generation: dir,
                v2: false,
            })
        } else {
            // stat data v2, 44 bytes
            if b.len() < 44 {
                return Err(short());
            }
            let mode = u32::from(le16(b, 0));
            let special = matches!(mode & S_IFMT, 0o020000 | 0o060000);
            Ok(Sd {
                mode,
                uid: le32(b, 16),
                gid: le32(b, 20),
                size: le64(b, 8),
                atime: le32(b, 24),
                mtime: le32(b, 28),
                ctime: le32(b, 32),
                rdev: if special { le32(b, 40) } else { 0 },
                attrs: le16(b, 2),
                generation: if special { dir } else { le32(b, 40) },
                v2: true,
            })
        }
    }

    /// Every directory entry of the folder `(dir, obj)` (hidden ones and
    /// "." / ".." included).
    fn dir_items(&self, dir: u32, obj: u32) -> Result<Vec<DirEnt>> {
        let mut out = Vec::new();
        let Some(mut p) = self.seek_ge(&K { dir, obj, off: 0, ty: T_SD })? else {
            return Ok(out);
        };
        loop {
            let (ih, body) = item(&p)?;
            if (ih.key.dir, ih.key.obj) != (dir, obj) {
                break;
            }
            if ih.key.ty == T_DIRENTRY {
                out.extend(parse_dir_item(body, ih.count as usize)?);
            }
            if !self.step(&mut p, true)? {
                break;
            }
        }
        Ok(out)
    }

    /// The object a name of folder `(dir, obj)` leads to.
    fn find_name(&self, dir: u32, obj: u32, name: &[u8]) -> Result<Option<(u32, u32)>> {
        // By hash: the entries with the hash of the name sit in the item that
        // starts at or before offset hash + 127, or in the one before it.
        if let Some(h) = hash::entry_offset(self.sb.hash_code, name) {
            let t = K { dir, obj, off: u64::from(h + hash::MAX_GENERATION), ty: T_DIRENTRY };
            if let Some(mut p) = self.find_le(&t)? {
                for _ in 0..2 {
                    let (ih, body) = item(&p)?;
                    if (ih.key.dir, ih.key.obj, ih.key.ty) != (dir, obj, T_DIRENTRY) {
                        break;
                    }
                    for e in parse_dir_item(body, ih.count as usize)? {
                        if e.visible && e.name == name {
                            return Ok(Some((e.dir, e.obj)));
                        }
                    }
                    // Only an item that begins above the hash can have its
                    // predecessor holding the same hash.
                    if ih.key.off <= u64::from(h) || !self.step(&mut p, false)? {
                        break;
                    }
                }
            }
        }
        // The hash was not trusted or did not find it: read the folder.
        Ok(self
            .dir_items(dir, obj)?
            .into_iter()
            .find(|e| e.visible && e.name == name)
            .map(|e| (e.dir, e.obj)))
    }

    /// The object at `path` and its stat data.
    fn resolve(&self, path: &str) -> Result<((u32, u32), Sd)> {
        let comps = split_path(path)?;
        let mut cur = ROOT;
        let mut sd = self.read_sd(cur.0, cur.1)?;
        for (i, c) in comps.iter().enumerate() {
            if !sd.is_dir() {
                return Err(FsError::NotADirectory(comps[..i].join("/")));
            }
            // The attribute store is not shown, as the kernel does not show it.
            if cur == ROOT && c.as_bytes() == PRIVROOT {
                return Err(FsError::NotFound(path.into()));
            }
            let next = self.find_name(cur.0, cur.1, c.as_bytes())?.ok_or_else(|| FsError::NotFound(path.into()))?;
            cur = next;
            sd = self.read_sd(cur.0, cur.1)?;
        }
        Ok((cur, sd))
    }

    fn entry(&self, name: String, key: (u32, u32), sd: &Sd) -> Entry {
        Entry {
            name,
            inode: key.1,
            is_dir: sd.is_dir(),
            is_symlink: sd.is_symlink(),
            size: if sd.is_dir() { 0 } else { sd.size },
            mode: sd.mode,
            marks: sd.marks(),
        }
    }

    // ---- file bodies ----------------------------------------------------

    /// The part of the body of object `(dir, obj)` that holds byte `pos`.
    fn segment_at(&self, dir: u32, obj: u32, pos: u64) -> Result<Seg> {
        let t = K { dir, obj, off: pos.saturating_add(1), ty: T_ANY };
        let bs = self.io.bs;
        let mut p = match self.find_le(&t)? {
            Some(p) => p,
            None => match self.first_path()? {
                Some(p) => p,
                None => return Ok(Seg::Hole(u64::MAX)),
            },
        };
        loop {
            let (ih, body) = item(&p)?;
            let mine = ih.key.dir == dir && ih.key.obj == obj;
            if mine && (ih.key.ty == T_INDIRECT || ih.key.ty == T_DIRECT) {
                if ih.key.off == 0 {
                    return Err(FsError::Corrupt("reiserfs: a file item starts at offset 0".into()));
                }
                let start = ih.key.off - 1;
                if start > pos {
                    return Ok(Seg::Hole(start));
                }
                if ih.key.ty == T_INDIRECT {
                    let n = body.len() / 4;
                    if pos < start.saturating_add(n as u64 * bs) {
                        let ptrs = (0..n).map(|i| le32(body, 4 * i)).collect();
                        return Ok(Seg::Indirect { start, ptrs });
                    }
                } else if pos < start.saturating_add(body.len() as u64) {
                    return Ok(Seg::Direct { start, data: body.to_vec() });
                }
            } else if (ih.key.dir, ih.key.obj) > (dir, obj) {
                return Ok(Seg::Hole(u64::MAX));
            }
            if !self.step(&mut p, true)? {
                return Ok(Seg::Hole(u64::MAX));
            }
        }
    }

    /// Reads the body of the object into `buf` from `offset`; `size` is the
    /// size in the stat data.
    fn read_body(&self, dir: u32, obj: u32, size: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        let bs = self.io.bs;
        let mut done = 0usize;
        let mut guard = 0u64;
        while done < want {
            guard += 1;
            if guard > want as u64 + 8 {
                return Err(FsError::Corrupt("reiserfs: a file body does not advance".into()));
            }
            let pos = offset + done as u64;
            match self.segment_at(dir, obj, pos)? {
                Seg::Hole(until) => {
                    let take = until.saturating_sub(pos).min((want - done) as u64) as usize;
                    buf[done..done + take].fill(0);
                    done += take;
                }
                Seg::Direct { start, data } => {
                    let from = (pos - start) as usize;
                    let take = (data.len() - from).min(want - done);
                    buf[done..done + take].copy_from_slice(&data[from..from + take]);
                    done += take;
                }
                Seg::Indirect { start, ptrs } => {
                    let mut idx = ((pos - start) / bs) as usize;
                    let mut skip = ((pos - start) % bs) as usize;
                    while done < want && idx < ptrs.len() {
                        let p0 = u64::from(ptrs[idx]);
                        if p0 == 0 {
                            let take = (bs as usize - skip).min(want - done);
                            buf[done..done + take].fill(0);
                            done += take;
                            idx += 1;
                            skip = 0;
                            continue;
                        }
                        // Blocks that follow each other on the volume are one read.
                        let mut run = 1usize;
                        while idx + run < ptrs.len()
                            && u64::from(ptrs[idx + run]) == p0 + run as u64
                            && ((run as u64) * bs) < (want - done + skip) as u64
                        {
                            run += 1;
                        }
                        let take = (run * bs as usize - skip).min(want - done);
                        self.io.read_run(p0, skip, &mut buf[done..done + take])?;
                        done += take;
                        idx += run;
                        skip = 0;
                    }
                }
            }
        }
        Ok(done)
    }

    fn file_sd(&self, path: &str) -> Result<((u32, u32), Sd)> {
        let (key, sd) = self.resolve(path)?;
        if sd.is_dir() {
            return Err(FsError::NotAFile(format!("{path} is a directory")));
        }
        Ok((key, sd))
    }

    // ---- extended attributes ---------------------------------------------

    /// The extended attributes of the object `(dir, obj)`: the files of
    /// `.reiserfs_priv/xattrs/<objectid>.<generation>` (both in capital
    /// hexadecimal), each with an 8-byte header (`RFXA` and a hash).
    fn xattrs_of(&self, key: (u32, u32), sd: &Sd) -> Result<Vec<(String, Vec<u8>)>> {
        let Some(privroot) = self.find_name(ROOT.0, ROOT.1, PRIVROOT)? else { return Ok(Vec::new()) };
        let Some(xaroot) = self.find_name(privroot.0, privroot.1, b"xattrs")? else { return Ok(Vec::new()) };
        let dirname = format!("{:X}.{:X}", key.1, sd.generation);
        let Some(xadir) = self.find_name(xaroot.0, xaroot.1, dirname.as_bytes())? else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        for e in self.dir_items(xadir.0, xadir.1)? {
            if !e.visible || e.name == b"." || e.name == b".." {
                continue;
            }
            let fsd = self.read_sd(e.dir, e.obj)?;
            if !fsd.is_reg() || fsd.size < 8 || fsd.size > MAX_XATTR + 8 {
                continue;
            }
            let mut data = vec![0u8; fsd.size as usize];
            let n = self.read_body(e.dir, e.obj, fsd.size, 0, &mut data)?;
            data.truncate(n);
            if data.len() < 8 || le32(&data, 0) != XATTR_MAGIC {
                continue;
            }
            let name = String::from_utf8_lossy(&e.name).into_owned();
            let mut value = data.split_off(8);
            if name.starts_with("system.posix_acl_") {
                value = crate::fs_acl::to_xattr(&value).unwrap_or(value);
            }
            out.push((name, value));
        }
        Ok(out)
    }

    fn uuid_text(&self) -> String {
        let u = &self.sb.uuid;
        if u.iter().all(|&b| b == 0) {
            return String::new();
        }
        let h = crate::fs_core::hex(u);
        format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
    }
}

impl FileSystem for ReiserFs {
    fn info(&self) -> FsInfo {
        let sb = &self.sb;
        let mut features = vec![
            format!("format {}", if sb.is_35() { "3.5" } else { "3.6" }),
            format!("hash {}", hash::name(sb.hash_code)),
        ];
        features.push(
            if sb.jp.dev != 0 && sb.jp.dev != u32::MAX {
                "journal on a separate device"
            } else if sb.magic == Magic::Jr {
                "relocated journal"
            } else {
                "standard journal"
            }
            .to_string(),
        );
        if self.sb_offset == SB_OFFSET_OLD {
            features.push("super block at 8 KiB".to_string());
        }
        FsInfo {
            kind: "reiserfs".into(),
            label: String::from_utf8_lossy(&sb.label).into_owned(),
            uuid: self.uuid_text(),
            block_size: sb.blocksize,
            block_count: sb.block_count,
            free_blocks: sb.free_blocks,
            free_inodes: 0,
            features,
            unknown_features: Vec::new(),
            needs_journal_recovery: self.replayed > 0,
            warnings: self.warnings.clone(),
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let (key, sd) = self.resolve(path)?;
        let name = split_path(path)?.pop().unwrap_or_default();
        Ok(self.entry(name, key, &sd))
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let (key, sd) = self.resolve(path)?;
        if !sd.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for e in self.dir_items(key.0, key.1)? {
            if !e.visible || e.name == b"." || e.name == b".." {
                continue;
            }
            if key == ROOT && e.name == PRIVROOT {
                continue;
            }
            if let Ok(child) = self.read_sd(e.dir, e.obj) {
                out.push(self.entry(String::from_utf8_lossy(&e.name).into_owned(), (e.dir, e.obj), &child));
            }
        }
        Ok(out)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (key, sd) = self.file_sd(path)?;
        if sd.is_symlink() {
            return Err(FsError::NotAFile("path is a symbolic link; read the target directly".into()));
        }
        if !sd.is_reg() {
            return Ok(0);
        }
        self.read_body(key.0, key.1, sd.size, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let (key, sd) = self.file_sd(path)?;
        if sd.is_symlink() {
            if sd.size > MAX_LINK_BYTES {
                return Err(FsError::Corrupt("reiserfs: symbolic link too long".into()));
            }
        } else if !sd.is_reg() {
            return Ok(Vec::new());
        } else if sd.size > limit {
            return Err(FsError::Unsupported(format!("file is larger than the {limit} byte limit")));
        }
        let mut v = vec![0u8; sd.size as usize];
        let n = self.read_body(key.0, key.1, sd.size, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }
}

impl Engine for ReiserFs {
    fn kind_name(&self) -> &'static str {
        "reiserfs"
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        let mut v = vec![WriteBlock::general("reiserfs: this program reads ReiserFS volumes and never writes them")];
        if self.replayed > 0 || self.sb.umount_state != VALID_FS {
            v.push(WriteBlock::dirty(
                "reiserfs: the volume was not cleanly unmounted (its journal was read in memory)",
            ));
        }
        v
    }

    fn property_caps(&self) -> PropCaps {
        PropCaps { modes: true, owner: true, immutable: true, append: true, xattrs: true }
    }

    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let (_, sd) = self.resolve(path)?;
        Ok(((sd.mode & 0o7777) as u16, sd.uid, sd.gid))
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let (_, sd) = self.resolve(path)?;
        let m = sd.marks();
        Ok((m & 1 != 0, m & 2 != 0))
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let (key, sd) = self.resolve(path)?;
        self.xattrs_of(key, &sd)
    }
}

impl ReiserFs {
    /// The times (access, modification, change) of the object at `path`, in
    /// seconds since 1970, as the stat data keeps them.
    pub fn times(&self, path: &str) -> Result<(u32, u32, u32)> {
        let (_, sd) = self.resolve(path)?;
        Ok((sd.atime, sd.mtime, sd.ctime))
    }

    /// The (major, minor) of a block or character device, `None` for any
    /// other kind of object; old volumes keep the number in 32 bits as
    /// `major << 8 | minor`, new ones as the kernel's `new_encode_dev`.
    pub fn device_numbers(&self, path: &str) -> Result<Option<(u32, u32)>> {
        let (_, sd) = self.resolve(path)?;
        Ok(match sd.mode & S_IFMT {
            0o020000 | 0o060000 => {
                let r = sd.rdev;
                if r & 0xffff_0000 == 0 && !sd.v2 {
                    Some(((r >> 8) & 0xff, r & 0xff))
                } else {
                    // new_decode_dev
                    Some(((r & 0xfff00) >> 8, (r & 0xff) | ((r >> 12) & 0xfff00)))
                }
            }
            _ => None,
        })
    }

    /// Whether the hash function recorded in the super block is one of the
    /// three this engine knows (`r5`, `tea`, `rupasov`).
    pub fn hash_known(&self) -> bool {
        hash::hash(self.sb.hash_code, b"x").is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_of_both_formats_decode() {
        // v1 direct item, offset 5
        let mut k = [0u8; 16];
        k[0..4].copy_from_slice(&7u32.to_le_bytes());
        k[4..8].copy_from_slice(&9u32.to_le_bytes());
        k[8..12].copy_from_slice(&5u32.to_le_bytes());
        k[12..16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(key_v1(&k), K { dir: 7, obj: 9, off: 5, ty: T_DIRECT });
        assert_eq!(key_guess(&k), key_v1(&k));
        // v2 indirect item, offset 1 << 40
        let v = (1u64 << 60) | (1u64 << 40);
        k[8..16].copy_from_slice(&v.to_le_bytes());
        assert_eq!(key_v2(&k), K { dir: 7, obj: 9, off: 1 << 40, ty: T_INDIRECT });
        assert_eq!(key_guess(&k), key_v2(&k));
        // a v1 directory key (uniqueness 500) is not mistaken for v2
        k[8..12].copy_from_slice(&1000u32.to_le_bytes());
        k[12..16].copy_from_slice(&500u32.to_le_bytes());
        assert_eq!(key_guess(&k), K { dir: 7, obj: 9, off: 1000, ty: T_DIRENTRY });
    }

    #[test]
    fn keys_order_by_object_then_offset_then_type() {
        let a = K { dir: 1, obj: 2, off: 0, ty: T_SD };
        let b = K { dir: 1, obj: 2, off: 1, ty: T_DIRECT };
        let c = K { dir: 1, obj: 2, off: 1, ty: T_INDIRECT };
        assert!(a < c && c < b);
        assert!(b < K { dir: 1, obj: 3, off: 0, ty: T_SD });
    }

    #[test]
    fn a_directory_item_is_split_into_names() {
        // two entries, names "a" and "bc" stored from the end, NUL padded
        let mut body = vec![0u8; DEH * 2 + 8 + 8];
        let (n0, n1) = (DEH * 2 + 8, DEH * 2);
        // entry 0 ("a") sits last: [n0, len); entry 1 ("bc") before it: [n1, n0)
        body[n0] = b'a';
        body[n1] = b'b';
        body[n1 + 1] = b'c';
        let put = |b: &mut Vec<u8>, i: usize, off: u32, dir: u32, obj: u32, loc: u16, state: u16| {
            b[DEH * i..DEH * i + 4].copy_from_slice(&off.to_le_bytes());
            b[DEH * i + 4..DEH * i + 8].copy_from_slice(&dir.to_le_bytes());
            b[DEH * i + 8..DEH * i + 12].copy_from_slice(&obj.to_le_bytes());
            b[DEH * i + 12..DEH * i + 14].copy_from_slice(&loc.to_le_bytes());
            b[DEH * i + 14..DEH * i + 16].copy_from_slice(&state.to_le_bytes());
        };
        put(&mut body, 0, 100, 1, 4, n0 as u16, 4);
        put(&mut body, 1, 200, 1, 5, n1 as u16, 0);
        let e = parse_dir_item(&body, 2).unwrap();
        assert_eq!(e[0].name, b"a");
        assert_eq!((e[0].dir, e[0].obj, e[0].visible), (1, 4, true));
        assert_eq!(e[1].name, b"bc");
        assert!(!e[1].visible);
        // a name that points outside the item is refused
        put(&mut body, 0, 100, 1, 4, 9999, 4);
        assert!(parse_dir_item(&body, 2).is_err());
    }

    #[test]
    fn magic_strings_tell_the_formats() {
        assert_eq!(magic_kind(b"ReIsErFs\0\0"), Some(Magic::V35));
        assert_eq!(magic_kind(b"ReIsEr2Fs\0"), Some(Magic::V36));
        assert_eq!(magic_kind(b"ReIsEr3Fs\0"), Some(Magic::Jr));
        assert_eq!(magic_kind(b"ReIsEr4\0\0\0"), None);
    }
}
