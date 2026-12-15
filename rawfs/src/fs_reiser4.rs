//! fs_reiser4 — Reiser4 (format40) engine, read-only.
//!
//! Reads what the Reiser4 kernel module and `reiser4progs` write:
//!
//! * the master super block at 64 KiB (`ReIsEr4`) and the `format40` super
//!   block one block after it, with small (3-element) or large (4-element)
//!   keys;
//! * formatted nodes `node40` and `node41` (the latter with its CRC-32C
//!   checked), the item headers at the end of the node, internal items
//!   (node pointers), the twig level that mixes node pointers with extents;
//! * items: static stat data with every extension of the format
//!   (light-weight, unix, large times, symlink, plugin set, flags, heir),
//!   simple (`sde`) and compound (`cde40`) directory entries with the names
//!   packed in the keys or stored after the object id for long names, `tail40`
//!   (file bytes inside the tree) and `extent40` (runs of blocks, holes);
//! * hard links, symbolic links (kept in the stat data), device nodes,
//!   sockets and FIFOs;
//! * the journal (wandering logs): committed transactions that were not yet
//!   written back are applied in memory, as the kernel does at mount, from
//!   the journal header and footer blocks, and the status block is shown.
//!
//! Refused with the name of the plugin: cryptcompress files (compressed or
//! encrypted), ctail items, the crypto and capabilities stat-data extensions
//! (the kernel itself returns an I/O error for the second), black-box items,
//! unknown file or directory plugins and unknown node or disk-format
//! plugins.
//!
//! Reiser4 has no extended attributes and no ACLs in its format (the
//! `KEY_ATTR_*` key types were reserved and never used by the kernel), so
//! none is shown. The volume is never written.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, PropCaps, WriteBlock};

/// `REISER4_MASTER_OFFSET`: the master super block.
const MASTER_OFFSET: u64 = 65536;
const MASTER_MAGIC: &[u8] = b"ReIsEr4";
const FORMAT40_MAGIC: &[u8] = b"ReIsEr40FoRmAt";
const STATUS_MAGIC: &[u8] = b"ReiSeR4StATusBl";
const TX_MAGIC: &[u8] = b"TxMagic4";
const WANDER_MAGIC: &[u8] = b"LogMagc4";
/// `REISER4_NODE40_MAGIC` and `REISER4_NODE41_MAGIC`.
const NODE40_MAGIC: u32 = 0x5234_4653;
const NODE41_MAGIC: u32 = 0x1905_1966;
/// `node40_header` and `node41_header`.
const NODE40_HDR: usize = 28;
const NODE41_HDR: usize = 32;
/// Item header: the key, then offset, flags and plugin id (3 x u16).
const IH_TAIL: usize = 6;
const MAX_LEVEL: u8 = 16;
const CACHE_CAP: usize = 512;
const DIR_CACHE_CAP: usize = 64;
/// Most transactions followed in a journal chain.
const MAX_TX: usize = 1 << 16;
/// The wander record header and one (original, wandered) entry.
const WANDER_HDR: usize = 32;
const WANDER_ENTRY: usize = 16;

const FORMAT40_LARGE_KEYS: u64 = 1;

// Item plugin ids (`item_id`).
const IT_STAT: u16 = 0;
const IT_SDE: u16 = 1;
const IT_CDE: u16 = 2;
const IT_NODE_PTR: u16 = 3;
const IT_EXTENT: u16 = 5;
const IT_TAIL: u16 = 6;
const IT_CTAIL: u16 = 7;
const IT_BLACKBOX: u16 = 8;

// Key types (the low nibble of element 0).
const KT_NAME: u64 = 0;
const KT_SD: u64 = 1;
const KT_BODY: u64 = 4;

/// The fibration and "long name" bits of a name key.
const FIBRE_MASK: u64 = 0xff00_0000_0000_0000;
const LONG_NAME: u64 = 0x0100_0000_0000_0000;
const OID_MASK: u64 = 0x0fff_ffff_ffff_ffff;

// Stat-data extensions (`sd_ext_bits`).
const SDX_LIGHT: usize = 0;
const SDX_UNIX: usize = 1;
const SDX_LARGE_TIMES: usize = 2;
const SDX_SYMLINK: usize = 3;
const SDX_PLUGIN: usize = 4;
const SDX_FLAGS: usize = 5;
const SDX_CAPS: usize = 6;
const SDX_CRYPTO: usize = 7;
const SDX_HEIR: usize = 8;
const SDX_LAST: usize = 9;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
/// A regular file whose body is partly tails and partly extents.
const S_IFREG_MIXED: u32 = 0o110000;

/// `i_flags` bits kept in the flags extension.
const IF_APPEND: u32 = 4;
const IF_IMMUTABLE: u32 = 8;

/// Longest symbolic link read.
const MAX_LINK_BYTES: u64 = 64 * 1024;

/// Opens the Reiser4 volume at `base`.
pub fn open(src: Box<dyn DiskSource>, base: u64, _writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(Reiser4::open(src, base)?))
}

/// Whether a Reiser4 master super block is at `base` (the probe).
pub fn is_reiser4(src: &dyn DiskSource, base: u64) -> bool {
    let mut m = [0u8; 16];
    crate::disk::read_exact_at(src, base + MASTER_OFFSET, &mut m).is_ok() && m.starts_with(MASTER_MAGIC)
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

/// Raw CRC-32C state update (no inversion at either end), as the kernel's
/// `crc32c` shash is driven by node41.
fn crc32c_raw(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
        }
    }
    c
}

/// A key as the tree orders it: four 64-bit elements compared one after the
/// other. A small key (three elements: locality and type, object id, offset)
/// is held with a zero ordering element, which keeps its order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Key([u64; 4]);

/// The geometry the keys and nodes depend on.
#[derive(Clone, Copy, Debug)]
struct Fmt {
    bs: usize,
    large: bool,
    node41: bool,
}

impl Fmt {
    /// The bytes a key takes on disk.
    fn ksz(&self) -> usize {
        if self.large { 32 } else { 24 }
    }
    /// The bytes of an object id (`obj_key_id`) and of a directory entry id
    /// (`de_id`) alike.
    fn idsz(&self) -> usize {
        if self.large { 24 } else { 16 }
    }
    fn ihsz(&self) -> usize {
        self.ksz() + IH_TAIL
    }
    fn hdr(&self) -> usize {
        if self.node41 { NODE41_HDR } else { NODE40_HDR }
    }
    fn key(&self, b: &[u8]) -> Key {
        if self.large {
            Key([le64(b, 0), le64(b, 8), le64(b, 16), le64(b, 24)])
        } else {
            Key([le64(b, 0), 0, le64(b, 8), le64(b, 16)])
        }
    }
    /// An object id (`obj_key_id`): the stat-data key without its offset.
    fn obj_id(&self, b: &[u8]) -> Key {
        let k = if self.large {
            Key([le64(b, 0), le64(b, 8), le64(b, 16), 0])
        } else {
            Key([le64(b, 0), 0, le64(b, 8), 0])
        };
        sd_key(&k)
    }
    /// The unit key of a directory entry from its `de_id` and the locality
    /// word of the item.
    fn entry_key(&self, el0: u64, id: &[u8]) -> Key {
        if self.large {
            Key([el0, le64(id, 0), le64(id, 8), le64(id, 16)])
        } else {
            Key([el0, 0, le64(id, 0), le64(id, 8)])
        }
    }
    /// The word that carries the "long name" bit.
    fn high(&self, k: &Key) -> u64 {
        if self.large { k.0[1] } else { k.0[2] }
    }
}

/// The stat-data key of the object `k` names (offset 0, type "stat data").
fn sd_key(k: &Key) -> Key {
    Key([(k.0[0] & !0xf) | KT_SD, k.0[1], k.0[2], 0])
}

/// The key of the byte at `off` of the object `k` names.
fn body_key(k: &Key, off: u64) -> Key {
    Key([(k.0[0] & !0xf) | KT_BODY, k.0[1], k.0[2], off])
}

/// The locality word of the entries of the folder `k` names.
fn entry_el0(k: &Key) -> u64 {
    ((k.0[2] & OID_MASK) << 4) | KT_NAME
}

/// `reiser4_unpack_string`: the characters packed in a 64-bit element, high
/// byte first, zeros skipped.
fn unpack(v: u64, out: &mut Vec<u8>) {
    for i in 0..8 {
        let c = (v >> (56 - 8 * i)) as u8;
        if c != 0 {
            out.push(c);
        }
    }
}

/// The name a short name key carries (`extract_name_from_key`).
fn name_from_key(f: &Fmt, k: &Key) -> Vec<u8> {
    if k.0[1] == 0 && (k.0[2] & OID_MASK) == 0 && k.0[3] == 0 {
        return b".".to_vec();
    }
    let mut out = Vec::new();
    if f.large {
        unpack(k.0[1] & !FIBRE_MASK, &mut out);
        unpack(k.0[2], &mut out);
    } else {
        unpack(k.0[2] & !FIBRE_MASK, &mut out);
    }
    unpack(k.0[3], &mut out);
    out
}

/// A formatted node, validated.
#[derive(Clone)]
struct Node {
    d: Arc<Vec<u8>>,
    f: Fmt,
    level: u8,
    nr: usize,
    /// `free_space_start`.
    fsp: usize,
}

/// An item of a node.
#[derive(Clone, Copy, Debug)]
struct Item {
    key: Key,
    plugin: u16,
    off: usize,
    len: usize,
}

impl Node {
    fn parse(d: Arc<Vec<u8>>, f: Fmt, expect: Option<u8>) -> Result<Node> {
        let bad = |why: &str| FsError::Corrupt(format!("reiser4: a tree node is damaged ({why})"));
        if d.len() < f.bs || f.bs < NODE41_HDR {
            return Err(bad("too short"));
        }
        let want_id = u16::from(f.node41);
        let id = le16(&d, 0);
        if id != want_id {
            return Err(FsError::Unsupported(format!("reiser4: node plugin {id} is not supported (node40 and node41 are)")));
        }
        let magic = if f.node41 { NODE41_MAGIC } else { NODE40_MAGIC };
        if le32(&d, 8) != magic {
            return Err(bad("magic"));
        }
        if f.node41 {
            let mut c = crc32c_raw(!0, &d[..NODE40_HDR]);
            c = crc32c_raw(c, &d[NODE41_HDR..f.bs]);
            if c != le32(&d, 28) {
                return Err(bad("checksum"));
            }
        }
        let level = d[26];
        if !(1..=MAX_LEVEL).contains(&level) {
            return Err(bad("level"));
        }
        if expect.is_some_and(|e| e != level) {
            return Err(bad("level does not follow the parent"));
        }
        let nr = le16(&d, 2) as usize;
        let fsp = le16(&d, 6) as usize;
        let tail = nr.checked_mul(f.ihsz()).ok_or_else(|| bad("item count"))?;
        if tail > f.bs - f.hdr() || fsp < f.hdr() || fsp > f.bs - tail {
            return Err(bad("item area"));
        }
        Ok(Node { d, f, level, nr, fsp })
    }

    fn ih_at(&self, i: usize) -> usize {
        self.f.bs - (i + 1) * self.f.ihsz()
    }

    fn key(&self, i: usize) -> Key {
        let at = self.ih_at(i);
        self.f.key(&self.d[at..at + self.f.ksz()])
    }

    fn item(&self, i: usize) -> Result<Item> {
        if i >= self.nr {
            return Err(FsError::Corrupt("reiser4: an item number is out of range".into()));
        }
        let at = self.ih_at(i);
        let k = self.f.ksz();
        let off = le16(&self.d, at + k) as usize;
        let plugin = le16(&self.d, at + k + 4);
        let end = if i + 1 < self.nr { le16(&self.d, self.ih_at(i + 1) + k) as usize } else { self.fsp };
        if off < self.f.hdr() || end < off || end > self.f.bs - self.nr * self.f.ihsz() {
            return Err(FsError::Corrupt("reiser4: an item lies outside its node".into()));
        }
        Ok(Item { key: self.key(i), plugin, off, len: end - off })
    }

    fn body(&self, it: &Item) -> &[u8] {
        &self.d[it.off..it.off + it.len]
    }

    /// The child block of a node pointer item.
    fn child(&self, i: usize) -> Result<Option<u64>> {
        if self.level < 2 {
            return Ok(None);
        }
        let it = self.item(i)?;
        if it.plugin != IT_NODE_PTR {
            return Ok(None);
        }
        if it.len < 8 {
            return Err(FsError::Corrupt("reiser4: a node pointer is too short".into()));
        }
        Ok(Some(le64(&self.d, it.off)))
    }
}

struct Frame {
    node: Node,
    idx: i64,
}

type Path = Vec<Frame>;

/// A directory entry.
#[derive(Clone, Debug)]
struct DirEnt {
    name: Vec<u8>,
    /// Stat-data key of the object.
    id: Key,
}

/// The decoded stat data of an object.
#[derive(Clone, Debug, Default)]
struct Sd {
    mode: u32,
    nlink: u32,
    size: u64,
    uid: u32,
    gid: u32,
    atime: u32,
    mtime: u32,
    ctime: u32,
    /// Kernel `dev_t` of a device node.
    rdev: u64,
    flags: u32,
    symlink: Vec<u8>,
    /// Why the body of this object cannot be read, when it cannot.
    refuse: Option<String>,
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
    fn marks(&self) -> u8 {
        u8::from(self.flags & IF_IMMUTABLE != 0) | (u8::from(self.flags & IF_APPEND != 0) << 1)
    }
}

/// The name of a file plugin id.
fn file_plugin_name(id: u16) -> Option<&'static str> {
    match id {
        0 => Some("unix_file"),
        1 => Some("directory"),
        2 => Some("symlink"),
        3 => Some("special"),
        4 => Some("cryptcompress"),
        _ => None,
    }
}

/// Decodes a stat-data item (`load_static_sd`).
fn parse_sd(b: &[u8]) -> Result<Sd> {
    let short = || FsError::Corrupt("reiser4: a stat data item is too short".into());
    if b.len() < 2 {
        return Err(short());
    }
    let mut sd = Sd::default();
    let mut mask = le16(b, 0);
    let mut pos = 2usize;
    let mut bit = 0usize;
    let mut chunk = 0u32;
    let mut have_mode = false;
    let mut file_plugin: Option<u16> = None;
    let mut dir_plugin: Option<u16> = None;
    while mask != 0 {
        if (bit + 1) % 16 != 0 {
            if mask & 1 != 0 {
                if bit >= SDX_LAST {
                    return Err(FsError::Unsupported(format!(
                        "reiser4: the stat data extension {bit} is not known to this program"
                    )));
                }
                let need = |at: usize, n: usize| if at.checked_add(n).is_some_and(|e| e <= b.len()) { Ok(()) } else { Err(short()) };
                match bit {
                    SDX_LIGHT => {
                        need(pos, 14)?;
                        sd.mode = u32::from(le16(b, pos));
                        sd.nlink = le32(b, pos + 2);
                        sd.size = le64(b, pos + 6);
                        have_mode = true;
                        pos += 14;
                    }
                    SDX_UNIX => {
                        need(pos, 28)?;
                        sd.uid = le32(b, pos);
                        sd.gid = le32(b, pos + 4);
                        sd.atime = le32(b, pos + 8);
                        sd.mtime = le32(b, pos + 12);
                        sd.ctime = le32(b, pos + 16);
                        sd.rdev = le64(b, pos + 20);
                        pos += 28;
                    }
                    SDX_LARGE_TIMES => {
                        need(pos, 12)?;
                        pos += 12;
                    }
                    SDX_SYMLINK => {
                        // The target is as long as the size says, plus a NUL.
                        let n = usize::try_from(sd.size).map_err(|_| short())?;
                        let end = pos.checked_add(n).ok_or_else(short)?;
                        if end >= b.len() || b[end] != 0 {
                            return Err(FsError::Corrupt("reiser4: a symbolic link is not terminated".into()));
                        }
                        sd.symlink = b[pos..end].to_vec();
                        pos = end + 1;
                    }
                    SDX_PLUGIN | SDX_HEIR => {
                        need(pos, 2)?;
                        let n = le16(b, pos) as usize;
                        pos += 2;
                        need(pos, n.saturating_mul(4))?;
                        for i in 0..n {
                            let (member, id) = (le16(b, pos + 4 * i), le16(b, pos + 4 * i + 2));
                            if bit == SDX_PLUGIN {
                                match member {
                                    0 => file_plugin = Some(id),
                                    1 => dir_plugin = Some(id),
                                    _ => {}
                                }
                            }
                        }
                        pos += n * 4;
                    }
                    SDX_FLAGS => {
                        need(pos, 4)?;
                        sd.flags = le32(b, pos);
                        pos += 4;
                    }
                    SDX_CAPS => {
                        sd.refuse = Some(
                            "reiser4: the capabilities stat data extension is refused (the Linux driver itself returns an I/O error for it)"
                                .into(),
                        );
                        break;
                    }
                    SDX_CRYPTO => {
                        sd.refuse = Some("reiser4: the file is encrypted (crypto stat data extension, cryptcompress)".into());
                        break;
                    }
                    _ => {}
                }
            }
        } else if mask & 1 != 0 {
            if pos + 2 > b.len() {
                return Err(short());
            }
            mask = le16(b, pos);
            pos += 2;
            chunk += 1;
            if chunk == 3 {
                if mask & 0x8000 == 0 {
                    mask &= !0x8000;
                } else {
                    return Err(FsError::Corrupt("reiser4: a stat data item has too many extensions".into()));
                }
            }
        } else {
            break;
        }
        bit += 1;
        mask >>= 1;
    }
    if !have_mode {
        return Err(FsError::Corrupt("reiser4: a stat data item has no mode".into()));
    }
    if sd.mode & S_IFMT == S_IFREG_MIXED {
        sd.mode = (sd.mode & !S_IFMT) | S_IFREG;
    }
    if sd.refuse.is_none() {
        if let Some(id) = file_plugin {
            if id == 4 {
                sd.refuse = Some("reiser4: the file uses the cryptcompress plugin (compressed or encrypted)".into());
            } else if file_plugin_name(id).is_none() {
                sd.refuse = Some(format!("reiser4: the file uses the unknown file plugin {id}"));
            }
        }
        if let Some(id) = dir_plugin {
            if id > 1 && sd.is_dir() {
                sd.refuse = Some(format!("reiser4: the folder uses the unknown directory plugin {id}"));
            }
        }
    }
    Ok(sd)
}

/// The entries of a directory item.
fn parse_dir_item(f: &Fmt, it: &Item, body: &[u8]) -> Result<Vec<DirEnt>> {
    let bad = || FsError::Corrupt("reiser4: a directory item is damaged".into());
    let idsz = f.idsz();
    let long_name = |key: &Key, at: usize| -> Result<Vec<u8>> {
        if f.high(key) & LONG_NAME != 0 {
            let raw = body.get(at + idsz..).ok_or_else(bad)?;
            let n = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
            Ok(raw[..n].to_vec())
        } else {
            Ok(name_from_key(f, key))
        }
    };
    let mut out = Vec::new();
    match it.plugin {
        IT_SDE => {
            if body.len() < idsz {
                return Err(bad());
            }
            out.push(DirEnt { name: long_name(&it.key, 0)?, id: f.obj_id(body) });
        }
        IT_CDE => {
            if body.len() < 2 {
                return Err(bad());
            }
            let num = le16(body, 0) as usize;
            let hsz = idsz + 2;
            let table = num.checked_mul(hsz).and_then(|n| n.checked_add(2)).ok_or_else(bad)?;
            if table > body.len() {
                return Err(bad());
            }
            for i in 0..num {
                let h = 2 + i * hsz;
                let key = f.entry_key(it.key.0[0], &body[h..h + idsz]);
                let at = le16(body, h + idsz) as usize;
                if at < table || at + idsz > body.len() {
                    return Err(bad());
                }
                out.push(DirEnt { name: long_name(&key, at)?, id: f.obj_id(&body[at..at + idsz]) });
            }
        }
        _ => return Err(bad()),
    }
    Ok(out)
}

/// Where a part of a file's bytes is.
enum Seg {
    /// Zeros up to this byte offset (exclusive).
    Hole(u64),
    /// A tail item starting at this file offset.
    Tail { start: u64, data: Vec<u8> },
    /// An extent item starting at this file offset: (start block, width).
    Extent { start: u64, units: Vec<(u64, u64)> },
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
            .ok_or_else(|| FsError::Corrupt("reiser4: block number overflow".into()))?;
        crate::disk::read_exact_at(&*self.src, at, out)
            .map_err(|e| crate::fs_core::eof_or(e, || FsError::BadImage("reiser4: the volume ends early".into())))
    }

    fn read(&self, n: u64, skip: usize, out: &mut [u8]) -> Result<()> {
        if n >= self.nblocks {
            return Err(FsError::Corrupt(format!("reiser4: block {n} is past the end of the volume")));
        }
        self.raw_at(self.overlay.get(&n).copied().unwrap_or(n), skip, out)
    }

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
                return Err(FsError::Corrupt("reiser4: file data is past the end of the volume".into()));
            }
            return self.raw_at(first, skip, out);
        }
        let (mut done, mut blk, mut skip) = (0usize, first, skip);
        while done < out.len() {
            let take = (self.bs as usize - skip).min(out.len() - done);
            self.read(blk, skip, &mut out[done..done + take])?;
            done += take;
            blk += 1;
            skip = 0;
        }
        Ok(())
    }
}

/// What the journal replay found.
struct Replay {
    overlay: HashMap<u64, u64>,
    transactions: usize,
    free_blocks: Option<u64>,
}

/// Reads the wandering log the way `reiser4_journal_replay` does, but in
/// memory: the transactions between the footer's last flushed one and the
/// header's last committed one, oldest first; each wander record lists
/// (original, wandered) block pairs.
fn replay(io: &Io, master_blk: u64) -> Result<Replay> {
    let bs = io.bs as usize;
    let mut none = Replay { overlay: HashMap::new(), transactions: 0, free_blocks: None };
    let raw = |n: u64| -> Result<Vec<u8>> {
        if n == 0 || n >= io.nblocks {
            return Err(FsError::Corrupt(format!("reiser4: journal block {n} is outside the volume")));
        }
        let mut b = vec![0u8; bs];
        io.raw_at(n, 0, &mut b)?;
        Ok(b)
    };
    let (hdr_blk, ftr_blk) = (master_blk + 3, master_blk + 4);
    if ftr_blk >= io.nblocks {
        return Ok(none);
    }
    let committed = le64(&raw(hdr_blk)?, 0);
    let flushed = le64(&raw(ftr_blk)?, 0);
    if committed == flushed {
        return Ok(none);
    }
    // The chain from the newest back to the first one not yet flushed.
    let mut chain: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cur = committed;
    while cur != flushed {
        if chain.len() >= MAX_TX || chain.iter().any(|(b, _)| *b == cur) {
            return Err(FsError::Corrupt("reiser4: the journal chain does not end".into()));
        }
        let h = raw(cur)?;
        if !h.starts_with(TX_MAGIC) {
            return Err(FsError::Corrupt("reiser4: a journal transaction head has no signature".into()));
        }
        let prev = le64(&h, 24);
        chain.push((cur, h));
        if prev == 0 && flushed != 0 {
            return Err(FsError::Corrupt("reiser4: the journal chain ends before the last flushed transaction".into()));
        }
        cur = prev;
    }
    let cap = (bs - WANDER_HDR) / WANDER_ENTRY;
    for (head_blk, head) in chain.iter().rev() {
        let total = le32(head, 16) as usize;
        let mut remaining = total.saturating_sub(1);
        let mut next = le64(head, 32);
        let mut seen = 0usize;
        while next != *head_blk {
            if remaining == 0 {
                return Err(FsError::Corrupt("reiser4: a journal transaction has more records than it declares".into()));
            }
            let rec = raw(next)?;
            if !rec.starts_with(WANDER_MAGIC) {
                return Err(FsError::Corrupt("reiser4: a journal record has no signature".into()));
            }
            next = le64(&rec, 24);
            for i in 0..cap {
                let at = WANDER_HDR + i * WANDER_ENTRY;
                let (orig, wand) = (le64(&rec, at), le64(&rec, at + 8));
                if wand == 0 {
                    break;
                }
                if orig == 0 || orig >= io.nblocks || wand >= io.nblocks {
                    return Err(FsError::Corrupt("reiser4: a journal record points outside the volume".into()));
                }
                none.overlay.insert(orig, wand);
            }
            remaining -= 1;
            seen += 1;
            if seen > MAX_TX {
                return Err(FsError::Corrupt("reiser4: a journal record chain does not end".into()));
            }
        }
        if remaining != 0 {
            return Err(FsError::Corrupt("reiser4: a journal transaction has fewer records than it declares".into()));
        }
        none.transactions += 1;
        none.free_blocks = Some(le64(head, 40));
    }
    Ok(none)
}

/// The format40 super block fields this engine uses.
struct Sb40 {
    block_count: u64,
    free_blocks: u64,
    root_block: u64,
    tree_height: u16,
    policy: u16,
    flags: u64,
    version: u32,
    node_pid: u32,
}

fn parse_sb40(b: &[u8]) -> Result<Sb40> {
    if b.len() < 88 || !b[52..].starts_with(FORMAT40_MAGIC) {
        return Err(FsError::BadImage("reiser4: no format40 super block".into()));
    }
    Ok(Sb40 {
        block_count: le64(b, 0),
        free_blocks: le64(b, 8),
        root_block: le64(b, 16),
        tree_height: le16(b, 68),
        policy: le16(b, 70),
        flags: le64(b, 72),
        version: le32(b, 80) & 0x7fff_ffff,
        node_pid: le32(b, 84),
    })
}

/// An open Reiser4 volume.
pub struct Reiser4 {
    io: Io,
    f: Fmt,
    sb: Sb40,
    label: Vec<u8>,
    uuid: [u8; 16],
    replayed: usize,
    warnings: Vec<String>,
    dirs: Mutex<HashMap<Key, Arc<Vec<DirEnt>>>>,
}

impl Reiser4 {
    /// Opens the volume at `base`.
    pub fn open(src: Box<dyn DiskSource>, base: u64) -> Result<Reiser4> {
        let mut m = [0u8; 60];
        crate::disk::read_exact_at(&*src, base + MASTER_OFFSET, &mut m)
            .map_err(|_| FsError::BadImage("reiser4: no ReIsEr4 signature".into()))?;
        if !m.starts_with(MASTER_MAGIC) {
            return Err(FsError::BadImage("reiser4: no ReIsEr4 signature".into()));
        }
        let disk_plugin = le16(&m, 16);
        if disk_plugin != 0 {
            return Err(FsError::Unsupported(format!(
                "reiser4: disk format plugin {disk_plugin} is not supported (only format40 is)"
            )));
        }
        let bs = u64::from(le16(&m, 18));
        if !(512..=65536).contains(&bs) || !bs.is_power_of_two() {
            return Err(FsError::BadImage(format!("reiser4: unusable block size {bs}")));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&m[20..36]);
        let label: Vec<u8> = m[36..52].iter().copied().take_while(|&c| c != 0).collect();
        let diskmap = le64(&m, 52);
        let master_blk = MASTER_OFFSET / bs;

        let mut io = Io {
            src,
            base,
            bs,
            // Until the super block says, no block past the format40 one.
            nblocks: master_blk + 2,
            overlay: HashMap::new(),
            cache: Mutex::new(HashMap::new()),
        };
        let mut sbraw = vec![0u8; 512];
        io.raw_at(master_blk + 1, 0, &mut sbraw)?;
        let sb = parse_sb40(&sbraw)?;
        if sb.block_count <= master_blk + 5 {
            return Err(FsError::BadImage("reiser4: the volume is too small".into()));
        }
        io.nblocks = sb.block_count;
        let mut warnings = Vec::new();
        if io.src.size().ok().is_some_and(|s| sb.block_count.saturating_mul(bs) > s.saturating_sub(base)) {
            warnings.push("reiser4: the volume is smaller than the file system it holds".to_string());
        }
        if diskmap != 0 {
            warnings.push("reiser4: a disk map is recorded (it is used only by the bad-blocks build of the driver and is ignored)".to_string());
        }
        // The journal: apply in memory what was committed and not flushed.
        let r = replay(&io, master_blk)?;
        let mut sb = sb;
        let mut replayed = 0usize;
        if r.transactions > 0 {
            replayed = r.transactions;
            io.overlay = r.overlay;
            // The log may hold a newer super block.
            io.read(master_blk + 1, 0, &mut sbraw)?;
            let fresh = parse_sb40(&sbraw)?;
            if fresh.block_count != sb.block_count {
                return Err(FsError::Corrupt("reiser4: the journal changes the size of the volume".into()));
            }
            sb = fresh;
            if let Some(fb) = r.free_blocks {
                sb.free_blocks = fb;
            }
            warnings.push(format!(
                "reiser4: the volume was not cleanly unmounted; {replayed} journal transaction(s) were applied in memory"
            ));
        }
        if sb.node_pid > 1 {
            return Err(FsError::Unsupported(format!(
                "reiser4: node plugin {} is not supported (node40 and node41 are)",
                sb.node_pid
            )));
        }
        if sb.root_block == 0 || sb.root_block >= sb.block_count {
            return Err(FsError::Corrupt("reiser4: the root block is outside the volume".into()));
        }
        if !(1..=u16::from(MAX_LEVEL)).contains(&sb.tree_height) {
            return Err(FsError::Corrupt(format!("reiser4: tree height {} is not usable", sb.tree_height)));
        }
        if sb.version > 2 {
            warnings.push(format!("reiser4: format version 4.0.{} is newer than this program knows", sb.version));
        }
        // The status block records errors the driver found.
        if master_blk + 5 < sb.block_count {
            let mut st = vec![0u8; 112.min(bs as usize)];
            if io.raw_at(master_blk + 5, 0, &mut st).is_ok() && st.starts_with(STATUS_MAGIC) && st.len() >= 32 {
                let status = le64(&st, 16);
                if status != 0 {
                    warnings.push(format!("reiser4: the status block records a problem (state {status})"));
                }
            }
        }
        let f = Fmt { bs: bs as usize, large: sb.flags & FORMAT40_LARGE_KEYS != 0, node41: sb.node_pid == 1 };
        let fs = Reiser4 { io, f, sb, label, uuid, replayed, warnings, dirs: Mutex::new(HashMap::new()) };
        let root = fs.read_sd(&root_id())?;
        if !root.is_dir() {
            return Err(FsError::Corrupt("reiser4: the root object is not a folder".into()));
        }
        Ok(fs)
    }

    fn node(&self, n: u64, expect: Option<u8>) -> Result<Node> {
        if n == 0 || n >= self.io.nblocks {
            return Err(FsError::Corrupt(format!("reiser4: a node pointer ({n}) is outside the volume")));
        }
        Node::parse(self.io.block(n)?, self.f, expect)
    }

    // ---- tree walking ---------------------------------------------------

    /// Moves forward until the top frame is on a real item (not a node
    /// pointer), descending into node pointers and climbing out of used-up
    /// nodes; false when the tree is used up.
    fn settle_fwd(&self, p: &mut Path) -> Result<bool> {
        loop {
            let Some(f) = p.last() else { return Ok(false) };
            if f.idx < 0 {
                if let Some(f) = p.last_mut() {
                    f.idx = 0;
                }
                continue;
            }
            if f.idx as usize >= f.node.nr {
                p.pop();
                if let Some(pf) = p.last_mut() {
                    pf.idx += 1;
                }
                continue;
            }
            match f.node.child(f.idx as usize)? {
                Some(b) => {
                    if p.len() >= MAX_LEVEL as usize {
                        return Err(FsError::Corrupt("reiser4: the tree is too deep".into()));
                    }
                    let level = f.node.level;
                    let node = self.node(b, Some(level - 1))?;
                    p.push(Frame { node, idx: 0 });
                }
                None => return Ok(true),
            }
        }
    }

    /// Like `settle_fwd`, towards smaller keys.
    fn settle_back(&self, p: &mut Path) -> Result<bool> {
        loop {
            let Some(f) = p.last() else { return Ok(false) };
            if f.idx as usize >= f.node.nr && f.idx >= 0 {
                if let Some(f) = p.last_mut() {
                    f.idx = f.node.nr as i64 - 1;
                }
                continue;
            }
            if f.idx < 0 {
                p.pop();
                if let Some(pf) = p.last_mut() {
                    pf.idx -= 1;
                }
                continue;
            }
            match f.node.child(f.idx as usize)? {
                Some(b) => {
                    if p.len() >= MAX_LEVEL as usize {
                        return Err(FsError::Corrupt("reiser4: the tree is too deep".into()));
                    }
                    let level = f.node.level;
                    let node = self.node(b, Some(level - 1))?;
                    let idx = node.nr as i64 - 1;
                    p.push(Frame { node, idx });
                }
                None => return Ok(true),
            }
        }
    }

    fn step(&self, p: &mut Path, forward: bool) -> Result<bool> {
        if let Some(f) = p.last_mut() {
            f.idx += if forward { 1 } else { -1 };
        }
        if forward { self.settle_fwd(p) } else { self.settle_back(p) }
    }

    fn first_path(&self) -> Result<Option<Path>> {
        let root = self.node(self.sb.root_block, None)?;
        let mut p: Path = vec![Frame { node: root, idx: 0 }];
        Ok(if self.settle_fwd(&mut p)? { Some(p) } else { None })
    }

    /// The path to the last item whose key is not greater than `t`.
    fn find_le(&self, t: &Key) -> Result<Option<Path>> {
        let mut p: Path = Vec::new();
        let mut blk = self.sb.root_block;
        let mut expect = None;
        loop {
            if p.len() >= MAX_LEVEL as usize {
                return Err(FsError::Corrupt("reiser4: the tree is too deep".into()));
            }
            let node = self.node(blk, expect)?;
            let (mut lo, mut hi) = (0usize, node.nr);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if node.key(mid) <= *t {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let idx = lo as i64 - 1;
            let level = node.level;
            let next = if idx >= 0 { node.child(idx as usize)? } else { None };
            p.push(Frame { node, idx });
            match next {
                Some(b) if level > 1 => {
                    expect = Some(level - 1);
                    blk = b;
                }
                _ => break,
            }
        }
        Ok(if self.settle_back(&mut p)? { Some(p) } else { None })
    }

    /// The path to the first item whose key is not less than `k`.
    fn seek_ge(&self, k: &Key) -> Result<Option<Path>> {
        match self.find_le(k)? {
            Some(mut p) => {
                let (it, _) = cur(&p)?;
                if it.key < *k && !self.step(&mut p, true)? {
                    return Ok(None);
                }
                Ok(Some(p))
            }
            None => self.first_path(),
        }
    }

    // ---- objects --------------------------------------------------------

    fn read_sd(&self, id: &Key) -> Result<Sd> {
        let want = sd_key(id);
        let p = self.find_le(&want)?.ok_or_else(|| FsError::NotFound("object".into()))?;
        let (it, body) = cur(&p)?;
        if it.key != want {
            return Err(FsError::NotFound(format!("object {}", id.0[2] & OID_MASK)));
        }
        if it.plugin != IT_STAT {
            return Err(FsError::Corrupt("reiser4: the item at a stat data key is not stat data".into()));
        }
        parse_sd(body)
    }

    /// The entries of the folder `id`, from the tree or the cache.
    fn dir_entries(&self, id: &Key) -> Result<Arc<Vec<DirEnt>>> {
        if let Ok(c) = self.dirs.lock() {
            if let Some(v) = c.get(id) {
                return Ok(v.clone());
            }
        }
        let el0 = entry_el0(id);
        let mut out = Vec::new();
        if let Some(mut p) = self.seek_ge(&Key([el0, 0, 0, 0]))? {
            loop {
                let (it, body) = cur(&p)?;
                if it.key.0[0] != el0 {
                    break;
                }
                out.extend(parse_dir_item(&self.f, &it, body)?);
                if !self.step(&mut p, true)? {
                    break;
                }
            }
        }
        let v = Arc::new(out);
        if let Ok(mut c) = self.dirs.lock() {
            if c.len() >= DIR_CACHE_CAP {
                c.clear();
            }
            c.insert(*id, v.clone());
        }
        Ok(v)
    }

    fn resolve(&self, path: &str) -> Result<(Key, Sd)> {
        let comps = split_path(path)?;
        let mut cur = root_id();
        let mut sd = self.read_sd(&cur)?;
        for (i, c) in comps.iter().enumerate() {
            if !sd.is_dir() {
                return Err(FsError::NotADirectory(comps[..i].join("/")));
            }
            if let Some(why) = &sd.refuse {
                return Err(FsError::Unsupported(why.clone()));
            }
            let list = self.dir_entries(&cur)?;
            let e = list
                .iter()
                .find(|e| e.name == c.as_bytes())
                .ok_or_else(|| FsError::NotFound(path.into()))?;
            cur = e.id;
            sd = self.read_sd(&cur)?;
        }
        Ok((cur, sd))
    }

    fn entry(&self, name: String, id: &Key, sd: &Sd) -> Entry {
        Entry {
            name,
            inode: (id.0[2] & OID_MASK) as u32,
            is_dir: sd.is_dir(),
            is_symlink: sd.is_symlink(),
            size: if sd.is_dir() { 0 } else { sd.size },
            mode: sd.mode,
            marks: sd.marks(),
        }
    }

    // ---- file bodies ----------------------------------------------------

    /// The part of the body of object `id` that holds byte `pos`.
    fn segment_at(&self, id: &Key, pos: u64) -> Result<Seg> {
        let b = body_key(id, 0);
        let t = body_key(id, pos);
        let mut p = match self.find_le(&t)? {
            Some(p) => p,
            None => match self.first_path()? {
                Some(p) => p,
                None => return Ok(Seg::Hole(u64::MAX)),
            },
        };
        loop {
            let (it, body) = cur(&p)?;
            if it.key.0[..3] == b.0[..3] {
                let start = it.key.0[3];
                match it.plugin {
                    IT_TAIL => {
                        if start > pos {
                            return Ok(Seg::Hole(start));
                        }
                        if pos - start < body.len() as u64 {
                            return Ok(Seg::Tail { start, data: body.to_vec() });
                        }
                    }
                    IT_EXTENT => {
                        if body.len() % 16 != 0 {
                            return Err(FsError::Corrupt("reiser4: an extent item has a partial unit".into()));
                        }
                        if start > pos {
                            return Ok(Seg::Hole(start));
                        }
                        let units: Vec<(u64, u64)> =
                            (0..body.len() / 16).map(|i| (le64(body, 16 * i), le64(body, 16 * i + 8))).collect();
                        let total = units
                            .iter()
                            .try_fold(0u64, |a, u| u.1.checked_mul(self.io.bs).and_then(|n| a.checked_add(n)))
                            .ok_or_else(|| FsError::Corrupt("reiser4: an extent item is too long".into()))?;
                        if pos - start < total {
                            return Ok(Seg::Extent { start, units });
                        }
                    }
                    IT_CTAIL => {
                        return Err(FsError::Unsupported(
                            "reiser4: the file body uses ctail items (cryptcompress, compressed or encrypted)".into(),
                        ));
                    }
                    IT_BLACKBOX => {
                        return Err(FsError::Unsupported("reiser4: the file body uses a black box item".into()));
                    }
                    other => {
                        return Err(FsError::Unsupported(format!("reiser4: the file body uses item plugin {other}")));
                    }
                }
            } else if it.key.0[..3] > b.0[..3] {
                return Ok(Seg::Hole(u64::MAX));
            }
            if !self.step(&mut p, true)? {
                return Ok(Seg::Hole(u64::MAX));
            }
        }
    }

    fn read_body(&self, id: &Key, size: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        let bs = self.io.bs;
        let mut done = 0usize;
        while done < want {
            let before = done;
            let pos = offset + done as u64;
            match self.segment_at(id, pos)? {
                Seg::Hole(until) => {
                    let take = until.saturating_sub(pos).min((want - done) as u64) as usize;
                    buf[done..done + take].fill(0);
                    done += take;
                }
                Seg::Tail { start, data } => {
                    let from = (pos - start) as usize;
                    let take = (data.len() - from).min(want - done);
                    buf[done..done + take].copy_from_slice(&data[from..from + take]);
                    done += take;
                }
                Seg::Extent { start, units } => {
                    let mut at = start;
                    for (s, w) in units {
                        let len = w.checked_mul(bs).ok_or_else(|| FsError::Corrupt("reiser4: an extent is too long".into()))?;
                        let end = at.saturating_add(len);
                        if pos < end {
                            let into = pos - at;
                            let take = (len - into).min((want - done) as u64) as usize;
                            if s < 2 {
                                // a hole, or blocks not yet allocated
                                buf[done..done + take].fill(0);
                            } else {
                                let first = s
                                    .checked_add(into / bs)
                                    .ok_or_else(|| FsError::Corrupt("reiser4: an extent is past the volume".into()))?;
                                self.io.read_run(first, (into % bs) as usize, &mut buf[done..done + take])?;
                            }
                            done += take;
                            break;
                        }
                        at = end;
                    }
                }
            }
            if done == before {
                return Err(FsError::Corrupt("reiser4: a file body does not advance".into()));
            }
        }
        Ok(done)
    }

    fn file_sd(&self, path: &str) -> Result<(Key, Sd)> {
        let (id, sd) = self.resolve(path)?;
        if sd.is_dir() {
            return Err(FsError::NotAFile(format!("{path} is a directory")));
        }
        if let Some(why) = &sd.refuse {
            return Err(FsError::Unsupported(why.clone()));
        }
        Ok((id, sd))
    }

    fn uuid_text(&self) -> String {
        if self.uuid.iter().all(|&b| b == 0) {
            return String::new();
        }
        let h = crate::fs_core::hex(&self.uuid);
        format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
    }

    /// The times (access, modification, change) of the object at `path`, in
    /// seconds since 1970.
    pub fn times(&self, path: &str) -> Result<(u32, u32, u32)> {
        let (_, sd) = self.resolve(path)?;
        Ok((sd.atime, sd.mtime, sd.ctime))
    }

    /// The (major, minor) of a block or character device, `None` for any
    /// other kind of object (the kernel keeps `dev_t` as `major << 20 | minor`).
    pub fn device_numbers(&self, path: &str) -> Result<Option<(u32, u32)>> {
        let (_, sd) = self.resolve(path)?;
        Ok(match sd.mode & S_IFMT {
            0o020000 | 0o060000 => Some(((sd.rdev >> 20) as u32 & 0xfff, (sd.rdev & 0xf_ffff) as u32)),
            _ => None,
        })
    }
}

/// The stat-data key of the root folder (locality 41, object 42).
fn root_id() -> Key {
    Key([(41 << 4) | KT_SD, 0, 42, 0])
}

/// The item the path points at, with its bytes.
fn cur(p: &Path) -> Result<(Item, &[u8])> {
    let f = p.last().ok_or_else(|| FsError::Corrupt("reiser4: empty tree path".into()))?;
    let it = f.node.item(f.idx.max(0) as usize)?;
    Ok((it, f.node.body(&it)))
}

impl FileSystem for Reiser4 {
    fn info(&self) -> FsInfo {
        let sb = &self.sb;
        let mut features = vec![
            "format40".to_string(),
            if self.f.node41 { "node41".to_string() } else { "node40".to_string() },
            if self.f.large { "large keys".to_string() } else { "small keys".to_string() },
        ];
        features.push(
            match sb.policy {
                0 => "tails: never",
                1 => "tails: always",
                2 => "tails: small files",
                _ => "tails: other policy",
            }
            .to_string(),
        );
        FsInfo {
            kind: "reiser4".into(),
            label: String::from_utf8_lossy(&self.label).into_owned(),
            uuid: self.uuid_text(),
            block_size: self.io.bs,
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
        let (id, sd) = self.resolve(path)?;
        let name = split_path(path)?.pop().unwrap_or_default();
        Ok(self.entry(name, &id, &sd))
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let (id, sd) = self.resolve(path)?;
        if !sd.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        if let Some(why) = &sd.refuse {
            return Err(FsError::Unsupported(why.clone()));
        }
        let mut out = Vec::new();
        for e in self.dir_entries(&id)?.iter() {
            if e.name == b"." || e.name == b".." {
                continue;
            }
            if let Ok(child) = self.read_sd(&e.id) {
                out.push(self.entry(String::from_utf8_lossy(&e.name).into_owned(), &e.id, &child));
            }
        }
        Ok(out)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (id, sd) = self.file_sd(path)?;
        if sd.is_symlink() {
            return Err(FsError::NotAFile("path is a symbolic link; read the target directly".into()));
        }
        if !sd.is_reg() {
            return Ok(0);
        }
        self.read_body(&id, sd.size, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let (id, sd) = self.file_sd(path)?;
        if sd.is_symlink() {
            if sd.size > MAX_LINK_BYTES {
                return Err(FsError::Corrupt("reiser4: symbolic link too long".into()));
            }
            return Ok(sd.symlink);
        }
        if !sd.is_reg() {
            return Ok(Vec::new());
        }
        if sd.size > limit {
            return Err(FsError::Unsupported(format!("file is larger than the {limit} byte limit")));
        }
        let mut v = vec![0u8; sd.size as usize];
        let n = self.read_body(&id, sd.size, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }
}

impl Engine for Reiser4 {
    fn kind_name(&self) -> &'static str {
        "reiser4"
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        let mut v = vec![WriteBlock::general("reiser4: this program reads Reiser4 volumes and never writes them")];
        if self.replayed > 0 {
            v.push(WriteBlock::dirty("reiser4: the volume was not cleanly unmounted (its journal was read in memory)"));
        }
        v
    }

    fn property_caps(&self) -> PropCaps {
        PropCaps { modes: true, owner: true, immutable: true, append: true, xattrs: false }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct Mem(Vec<u8>);

    impl DiskSource for Mem {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let at = (offset as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - at);
            buf[..n].copy_from_slice(&self.0[at..at + n]);
            Ok(n)
        }
        fn size(&self) -> io::Result<u64> {
            Ok(self.0.len() as u64)
        }
    }

    /// `pack_string` of the kernel: the characters of `name`, from the
    /// `start`-th highest byte.
    fn pack(name: &[u8], start: usize) -> u64 {
        let mut v = 0u64;
        let mut n = 0usize;
        for &c in name.iter().take(8 - start) {
            v = (v << 8) | u64::from(c);
            n += 1;
        }
        v << ((8 - n - start) * 8)
    }

    fn put_key(out: &mut Vec<u8>, large: bool, k: &Key) {
        let els: &[u64] = if large { &k.0 } else { &[k.0[0], k.0[2], k.0[3]] };
        for e in els {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }

    /// A node40 leaf holding `items` (key, plugin, body), already sorted.
    fn leaf(bs: usize, large: bool, items: &[(Key, u16, Vec<u8>)]) -> Vec<u8> {
        let ihsz = if large { 38 } else { 30 };
        let mut n = vec![0u8; bs];
        let mut at = NODE40_HDR;
        for (i, (k, plugin, body)) in items.iter().enumerate() {
            n[at..at + body.len()].copy_from_slice(body);
            let mut ih = Vec::new();
            put_key(&mut ih, large, k);
            ih.extend_from_slice(&(at as u16).to_le_bytes());
            ih.extend_from_slice(&0u16.to_le_bytes());
            ih.extend_from_slice(&plugin.to_le_bytes());
            let pos = bs - (i + 1) * ihsz;
            n[pos..pos + ihsz].copy_from_slice(&ih);
            at += body.len();
        }
        n[2..4].copy_from_slice(&(items.len() as u16).to_le_bytes());
        n[6..8].copy_from_slice(&(at as u16).to_le_bytes());
        n[8..12].copy_from_slice(&NODE40_MAGIC.to_le_bytes());
        n[26] = 1;
        n
    }

    fn sd_body(mode: u16, size: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&0b11u16.to_le_bytes());
        b.extend_from_slice(&mode.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        for v in [1000u32, 100, 5, 6, 7] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&0u64.to_le_bytes());
        b
    }

    fn image(large: bool) -> Vec<u8> {
        let bs = 1024usize;
        let mut img = vec![0u8; 80 * bs];
        // master super block at block 64
        img[65536..65536 + 7].copy_from_slice(b"ReIsEr4");
        img[65536 + 18..65536 + 20].copy_from_slice(&(bs as u16).to_le_bytes());
        img[65536 + 36..65536 + 41].copy_from_slice(b"Label");
        // format40 super block at block 65
        let s = 65 * bs;
        img[s..s + 8].copy_from_slice(&80u64.to_le_bytes());
        img[s + 8..s + 16].copy_from_slice(&7u64.to_le_bytes());
        img[s + 16..s + 24].copy_from_slice(&70u64.to_le_bytes());
        img[s + 52..s + 66].copy_from_slice(b"ReIsEr40FoRmAt");
        img[s + 68..s + 70].copy_from_slice(&1u16.to_le_bytes());
        img[s + 72..s + 80].copy_from_slice(&u64::from(large).to_le_bytes());
        // the tree: one leaf at block 70
        let name = b"hello.txt";
        let name_key = Key([(42 << 4) | KT_NAME, if large { pack(&name[..7], 1) } else { 0 }, if large { pack(&name[7..], 0) } else { pack(&name[..7], 1) }, if large { 0 } else { pack(&name[7..], 0) }]);
        let file = Key([(42 << 4) | KT_SD, 0, 100, 0]);
        let mut cde = Vec::new();
        cde.extend_from_slice(&1u16.to_le_bytes());
        let idsz = if large { 24 } else { 16 };
        let de: Vec<u64> = if large { vec![name_key.0[1], name_key.0[2], name_key.0[3]] } else { vec![name_key.0[2], name_key.0[3]] };
        for e in de {
            cde.extend_from_slice(&e.to_le_bytes());
        }
        cde.extend_from_slice(&((2 + idsz + 2) as u16).to_le_bytes());
        let oid: Vec<u64> = if large { vec![file.0[0], 0, 100] } else { vec![file.0[0], 100] };
        for e in oid {
            cde.extend_from_slice(&e.to_le_bytes());
        }
        let items = vec![
            (root_id(), IT_STAT, sd_body(0o040755, 0)),
            (name_key, IT_CDE, cde),
            (file, IT_STAT, sd_body(0o100644, 5)),
            (Key([(42 << 4) | KT_BODY, 0, 100, 0]), IT_TAIL, b"hello".to_vec()),
        ];
        let n = leaf(bs, large, &items);
        img[70 * bs..71 * bs].copy_from_slice(&n);
        img
    }

    #[test]
    fn names_pack_and_unpack() {
        let f = Fmt { bs: 1024, large: true, node41: false };
        let k = Key([0, pack(b"hello.t", 1) | 0x0200_0000_0000_0000, pack(b"xt", 0), 0]);
        assert_eq!(name_from_key(&f, &k), b"hello.txt");
        let g = Fmt { bs: 1024, large: false, node41: false };
        let k = Key([0, 0, pack(b"abcdefg", 1), pack(b"hijklmno", 0)]);
        assert_eq!(name_from_key(&g, &k), b"abcdefghijklmno");
        assert_eq!(name_from_key(&g, &Key([0, 0, 0, 0])), b".");
    }

    #[test]
    fn keys_order_by_element() {
        let a = Key([(42 << 4) | KT_SD, 0, 100, 0]);
        let b = Key([(42 << 4) | KT_BODY, 0, 100, 0]);
        assert!(a < b);
        assert_eq!(sd_key(&b), a);
        assert_eq!(body_key(&a, 9).0[3], 9);
    }

    #[test]
    fn stat_data_extensions_decode() {
        let sd = parse_sd(&sd_body(0o100600, 12)).unwrap();
        assert_eq!((sd.mode, sd.size, sd.uid, sd.gid, sd.mtime), (0o100600, 12, 1000, 100, 6));
        // a symbolic link carries its target after the size
        let mut b = Vec::new();
        b.extend_from_slice(&0b1001u16.to_le_bytes());
        b.extend_from_slice(&0o120777u16.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&3u64.to_le_bytes());
        b.extend_from_slice(b"abc\0");
        let sd = parse_sd(&b).unwrap();
        assert!(sd.is_symlink());
        assert_eq!(sd.symlink, b"abc");
        // the capabilities extension is refused, not guessed
        let mut c = sd_body(0o100644, 1);
        c[0] = 0b0100_0011;
        assert!(parse_sd(&c).unwrap().refuse.is_some());
        // an extension past the last known one is unsupported
        let mut d = sd_body(0o100644, 1);
        d[0] = 0b11;
        d[1] = 0b0000_0010;
        assert!(parse_sd(&d).is_err());
    }

    #[test]
    fn a_small_key_image_reads() {
        let fs = Reiser4::open(Box::new(Mem(image(false))), 0).unwrap();
        assert_eq!(fs.info().kind, "reiser4");
        assert_eq!(fs.info().label, "Label");
        let l = fs.list("/").unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].name.as_str(), l[0].size), ("hello.txt", 5));
        assert_eq!(fs.read_file_all("/hello.txt", 1 << 20).unwrap(), b"hello");
        assert!(fs.lookup("/missing").is_err());
        assert!(fs.write_blockers().iter().all(|w| !w.dirty));
    }

    #[test]
    fn a_large_key_image_reads() {
        let fs = Reiser4::open(Box::new(Mem(image(true))), 0).unwrap();
        assert!(fs.info().features.iter().any(|f| f == "large keys"));
        assert_eq!(fs.read_file_all("/hello.txt", 1 << 20).unwrap(), b"hello");
        let mut buf = [0u8; 3];
        assert_eq!(fs.read_file("/hello.txt", 1, &mut buf).unwrap(), 3);
        assert_eq!(&buf, b"ell");
    }

    #[test]
    fn a_node41_checksum_is_checked() {
        let f = Fmt { bs: 1024, large: false, node41: true };
        let mut n = vec![0u8; 1024];
        n[0] = 1;
        n[8..12].copy_from_slice(&NODE41_MAGIC.to_le_bytes());
        n[26] = 1;
        n[6..8].copy_from_slice(&(NODE41_HDR as u16).to_le_bytes());
        let mut c = crc32c_raw(!0, &n[..NODE40_HDR]);
        c = crc32c_raw(c, &n[NODE41_HDR..]);
        n[28..32].copy_from_slice(&c.to_le_bytes());
        assert!(Node::parse(Arc::new(n.clone()), f, None).is_ok());
        n[100] ^= 1;
        assert!(Node::parse(Arc::new(n), f, None).is_err());
    }
}
