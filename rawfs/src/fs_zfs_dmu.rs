//! fs_zfs_dmu — objects: object sets, dnodes, reading an object's data
//! through its indirect blocks, and the ZAP (micro and fat) key/value store.

use std::sync::Arc;

use super::pool::{BP_SIZE, Bp, Pool, corrupt, r16, r32, r64, unsupported};
use crate::fs_core::Result;

pub const DNODE_SIZE: usize = 512;
pub const DNODE_SHIFT: u32 = 9;

/// Object types used by the engine (`dmu_object_type_t`).
pub mod ot {
    pub const NONE: u8 = 0;
    pub const OBJECT_DIRECTORY: u8 = 1;
    pub const OBJECT_ARRAY: u8 = 2;
    pub const PACKED_NVLIST: u8 = 3;
    pub const PACKED_NVLIST_SIZE: u8 = 4;
    pub const BPOBJ: u8 = 5;
    pub const BPOBJ_HDR: u8 = 6;
    pub const SPACE_MAP_HEADER: u8 = 7;
    pub const SPACE_MAP: u8 = 8;
    pub const DNODE: u8 = 10;
    pub const OBJSET: u8 = 11;
    pub const DSL_DIR: u8 = 12;
    pub const DSL_DIR_CHILD_MAP: u8 = 13;
    pub const DSL_DS_SNAP_MAP: u8 = 14;
    pub const DSL_PROPS: u8 = 15;
    pub const DSL_DATASET: u8 = 16;
    pub const ZNODE: u8 = 17;
    pub const PLAIN_FILE_CONTENTS: u8 = 19;
    pub const DIRECTORY_CONTENTS: u8 = 20;
    pub const MASTER_NODE: u8 = 21;
    pub const UNLINKED_SET: u8 = 22;
    pub const POOL_PROPS: u8 = 31;
    pub const DSL_PERMS: u8 = 32;
    pub const ZVOL: u8 = 23;
    pub const NEXT_CLONES: u8 = 37;
    pub const USERGROUP_USED: u8 = 39;
    pub const USERREFS: u8 = 41;
    pub const DSL_CLONES: u8 = 52;
    pub const BPOBJ_SUBOBJ: u8 = 53;
    pub const SA: u8 = 44;
    pub const SA_MASTER_NODE: u8 = 45;
    pub const SA_ATTR_REGISTRATION: u8 = 46;
    pub const SA_ATTR_LAYOUTS: u8 = 47;
    pub const DEADLIST: u8 = 50;
    pub const DEADLIST_HDR: u8 = 51;
    /// New-style types: (0x80 | byteswap index | 0x40 metadata | 0x20 encrypted).
    pub const NEWTYPE: u8 = 0x80;
}

/// Whether a dnode type holds metadata (ZFS counts these as metadata blocks).
pub fn ot_is_metadata(t: u8) -> bool {
    if t & ot::NEWTYPE != 0 {
        return t & 0x40 != 0;
    }
    !matches!(t, 19 | 23 | 25 | 26 | 49)
}

/// Whether the dnode type is a ZAP (old types by number, new types by the
/// byteswap index of the ZAP, 4).
pub fn ot_is_zap(t: u8) -> bool {
    if t & ot::NEWTYPE != 0 {
        return t & 0x1f == 4;
    }
    matches!(
        t,
        1 | 13..=15 | 20..=22 | 24 | 27 | 28 | 31 | 32 | 37..=43 | 45..=48 | 50 | 52
    )
}

/// A dnode (object descriptor), parsed. `raw` keeps the bytes (all slots)
/// for the writer and for the bonus buffer.
#[derive(Clone, Debug)]
pub struct Dnode {
    pub ty: u8,
    pub indblkshift: u8,
    pub nlevels: u8,
    pub nblkptr: u8,
    pub bonustype: u8,
    pub checksum: u8,
    pub compress: u8,
    pub flags: u8,
    pub datablksz: u64,
    pub bonuslen: usize,
    pub extra_slots: u8,
    pub maxblkid: u64,
    pub used: u64,
    pub blkptr: Vec<Bp>,
    pub spill: Option<Bp>,
    pub raw: Vec<u8>,
    pub be: bool,
    /// Key of the encrypted dataset the dnode belongs to.
    pub key: Option<super::crypt::SharedKey>,
}

pub const DNODE_FLAG_USED_BYTES: u8 = 1;
pub const DNODE_FLAG_USERUSED_ACCOUNTED: u8 = 2;
pub const DNODE_FLAG_SPILL_BLKPTR: u8 = 4;
pub const DNODE_FLAG_USEROBJUSED_ACCOUNTED: u8 = 8;

impl Dnode {
    /// Parses the dnode at the start of `b` (whole slots), byte order `be`.
    pub fn parse(b: &[u8], be: bool) -> Result<Dnode> {
        if b.len() < DNODE_SIZE {
            return Err(corrupt("short dnode"));
        }
        let extra = b[12];
        let size = DNODE_SIZE * (1 + extra as usize);
        if size > b.len() {
            return Err(corrupt("dnode larger than its block"));
        }
        let raw = b[..size].to_vec();
        let nblkptr = raw[3];
        let flags = raw[7];
        let has_spill = flags & DNODE_FLAG_SPILL_BLKPTR != 0;
        let bp_end = 64 + nblkptr as usize * BP_SIZE;
        if nblkptr == 0 && raw[0] != 0 || bp_end > size - if has_spill { BP_SIZE } else { 0 } {
            return Err(corrupt("dnode with an impossible number of block pointers"));
        }
        let blkptr = (0..nblkptr as usize)
            .map(|i| Bp::decode(&raw[64 + i * BP_SIZE..], be))
            .collect();
        let spill = has_spill.then(|| Bp::decode(&raw[size - BP_SIZE..], be));
        let bonuslen = r16(&raw, 10, be) as usize;
        Ok(Dnode {
            ty: raw[0],
            indblkshift: raw[1],
            nlevels: raw[2],
            nblkptr,
            bonustype: raw[4],
            checksum: raw[5],
            compress: raw[6],
            flags,
            datablksz: (r16(&raw, 8, be) as u64) << 9,
            bonuslen,
            extra_slots: extra,
            maxblkid: r64(&raw, 16, be),
            used: r64(&raw, 24, be),
            blkptr,
            spill,
            raw,
            be,
            key: None,
        })
    }

    /// The bonus buffer.
    pub fn bonus(&self) -> &[u8] {
        let start = 64 + self.nblkptr as usize * BP_SIZE;
        let max = self.raw.len() - start - if self.spill.is_some() { BP_SIZE } else { 0 };
        &self.raw[start..start + self.bonuslen.min(max)]
    }

    pub fn is_free(&self) -> bool {
        self.ty == ot::NONE
    }

    /// Logical size of the data (blocks × block size).
    pub fn data_len(&self) -> u64 {
        if self.maxblkid == 0 && self.blkptr.first().is_none_or(|b| b.is_zero()) {
            return 0;
        }
        (self.maxblkid + 1) * self.datablksz
    }
}

/// An object set (the MOS, a filesystem, a snapshot, a volume).
#[derive(Clone)]
pub struct Objset {
    pub meta: Dnode,
    pub os_type: u64,
    pub flags: u64,
    pub userused: Option<Dnode>,
    pub groupused: Option<Dnode>,
    pub projectused: Option<Dnode>,
    /// The raw objset_phys block (for the writer).
    pub raw: Vec<u8>,
    pub be: bool,
    pub zil_header: Vec<u8>,
}

pub const OS_TYPE_META: u64 = 1;
pub const OS_TYPE_ZFS: u64 = 2;
pub const OS_TYPE_ZVOL: u64 = 3;

impl Objset {
    pub fn read(pool: &Pool, bp: &Bp) -> Result<Objset> {
        Objset::read_k(pool, bp, None)
    }

    /// Like `read`, for an encrypted dataset whose key is known. The objset
    /// block itself is only authenticated; the key matters for what it
    /// points to.
    pub fn read_k(pool: &Pool, bp: &Bp, key: Option<super::crypt::SharedKey>) -> Result<Objset> {
        if bp.is_hole() {
            return Err(corrupt("object set without a root block"));
        }
        if bp.crypt && key.is_none() {
            // The dnodes of an encrypted dataset cannot be read without it:
            // report it now, as a locked dataset.
            return Err(unsupported(
                "this dataset is encrypted and locked (unlock it with its key)",
            ));
        }
        let b = pool.read_block(bp)?;
        let be = !bp.little;
        if b.len() < 1024 {
            return Err(corrupt("object set block too small"));
        }
        if let (true, Some(k)) = (bp.crypt && !be, key.as_deref()) {
            k.check_objset(&b)?;
        }
        let mut meta = Dnode::parse(&b[..DNODE_SIZE], be)?;
        meta.key = key.clone();
        let extra = |at: usize| -> Result<Option<Dnode>> {
            if b.len() < at + DNODE_SIZE {
                return Ok(None);
            }
            let mut d = Dnode::parse(&b[at..at + DNODE_SIZE], be)?;
            d.key = key.clone();
            Ok((!d.is_free()).then_some(d))
        };
        Ok(Objset {
            meta,
            os_type: r64(&b, 704, be),
            flags: r64(&b, 712, be),
            userused: extra(1024)?,
            groupused: extra(1536)?,
            projectused: extra(2048)?,
            zil_header: b[512..704].to_vec(),
            raw: b.to_vec(),
            be,
        })
    }

    /// The dnode of object `id`.
    pub fn dnode(&self, pool: &Pool, id: u64) -> Result<Dnode> {
        let per = self.meta.datablksz / DNODE_SIZE as u64;
        if per == 0 {
            return Err(corrupt("meta dnode with no block size"));
        }
        let blk = id / per;
        if blk > self.meta.maxblkid {
            return Err(corrupt(format!(
                "object {id} is past the end of its object set"
            )));
        }
        let (data, be) = read_level0(pool, &self.meta, blk)?;
        let at = ((id % per) as usize) * DNODE_SIZE;
        match data {
            None => Ok(Dnode::parse(&[0u8; DNODE_SIZE], false)?),
            Some(b) => {
                let tail = b.get(at..).ok_or_else(|| corrupt("dnode block shorter than expected"))?;
                let mut d = Dnode::parse(tail, be)?;
                d.key = self.meta.key.clone();
                Ok(d)
            }
        }
    }

    /// Number of object slots in the meta dnode.
    pub fn object_slots(&self) -> u64 {
        (self.meta.maxblkid + 1) * (self.meta.datablksz / DNODE_SIZE as u64)
    }
}

/// Finds the level-0 block pointer `blkid` of a dnode (None for a hole).
pub fn find_bp(pool: &Pool, dn: &Dnode, blkid: u64) -> Result<Option<Bp>> {
    if dn.nlevels == 0 || dn.nblkptr == 0 {
        return Ok(None);
    }
    if blkid > dn.maxblkid {
        return Ok(None);
    }
    if dn.nlevels > 1 && !(10..=17).contains(&dn.indblkshift) {
        return Err(corrupt("dnode with an invalid indirect block size"));
    }
    let epbs = u32::from(dn.indblkshift)
        .checked_sub(7)
        .ok_or_else(|| corrupt("dnode with an invalid indirect block size"))?;
    let levels = dn.nlevels as u32;
    if levels > 1 && (levels - 1) * epbs > 64 + epbs {
        return Err(corrupt("dnode with too many levels"));
    }
    let top_shift = (levels - 1) * epbs;
    let top_idx = if top_shift >= 64 {
        0
    } else {
        blkid >> top_shift
    };
    if top_idx >= dn.nblkptr as u64 {
        return Ok(None);
    }
    let mut bp = dn.blkptr[top_idx as usize].clone();
    for level in (0..levels - 1).rev() {
        if bp.is_hole() {
            return Ok(None);
        }
        let block = pool.read_block_k(&bp, dn.key.as_deref())?;
        let idx = ((blkid >> (level * epbs)) & ((1 << epbs) - 1)) as usize;
        if (idx + 1) * BP_SIZE > block.len() {
            return Err(corrupt("indirect block too small"));
        }
        bp = Bp::decode(&block[idx * BP_SIZE..], !bp.little);
    }
    Ok((!bp.is_hole()).then_some(bp))
}

/// Reads level-0 block `blkid` of a dnode: None for a hole. Also returns
/// whether the block is big-endian.
pub fn read_level0(pool: &Pool, dn: &Dnode, blkid: u64) -> Result<(Option<Arc<Vec<u8>>>, bool)> {
    match find_bp(pool, dn, blkid)? {
        None => Ok((None, false)),
        Some(bp) => {
            let b = pool.read_block_k(&bp, dn.key.as_deref())?;
            if (b.len() as u64) < dn.datablksz.min(bp.lsize) {
                return Err(corrupt("data block shorter than expected"));
            }
            Ok((Some(b), !bp.little))
        }
    }
}

/// Reads `buf.len()` bytes of an object's data at `offset` (holes read as
/// zeros). The caller limits the range to the object's size.
pub fn read_data(pool: &Pool, dn: &Dnode, offset: u64, buf: &mut [u8]) -> Result<()> {
    let bs = dn.datablksz;
    if bs == 0 {
        buf.fill(0);
        return Ok(());
    }
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset + done as u64;
        let blk = pos / bs;
        let within = (pos % bs) as usize;
        let n = ((bs as usize) - within).min(buf.len() - done);
        match read_level0(pool, dn, blk)?.0 {
            None => buf[done..done + n].fill(0),
            Some(b) => {
                let end = (within + n).min(b.len());
                let avail = end.saturating_sub(within);
                buf[done..done + avail].copy_from_slice(&b[within..end]);
                buf[done + avail..done + n].fill(0);
            }
        }
        done += n;
    }
    Ok(())
}

/// Reads the whole data of a (metadata) object, up to `limit` bytes.
pub fn read_all(pool: &Pool, dn: &Dnode, limit: u64) -> Result<Vec<u8>> {
    let len = dn.data_len();
    if len > limit {
        return Err(corrupt("object larger than expected"));
    }
    let mut buf = vec![0u8; len as usize];
    read_data(pool, dn, 0, &mut buf)?;
    Ok(buf)
}

// ---- ZAP ----------------------------------------------------------------------

pub const ZBT_LEAF: u64 = 1 << 63;
pub const ZBT_HEADER: u64 = (1 << 63) + 1;
pub const ZBT_MICRO: u64 = (1 << 63) + 3;
pub const ZAP_MAGIC: u64 = 0x2F52AB2AB;
pub const ZAP_LEAF_MAGIC: u32 = 0x2AB1EAF;
pub const MZAP_ENT_LEN: usize = 64;
pub const MZAP_NAME_LEN: usize = 50;
pub const ZAP_FLAG_HASH64: u64 = 1;
pub const ZAP_FLAG_UINT64_KEY: u64 = 2;
pub const ZAP_FLAG_PRE_HASHED_KEY: u64 = 4;

/// One ZAP entry: the key (a string without its NUL, or u64 words for
/// UINT64_KEY ZAPs) and the value as integers of `int_len` bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct ZapEntry {
    pub name: Vec<u8>,
    pub int_len: u8,
    pub values: Vec<u64>,
    /// The raw value bytes (big-endian integers), for byte-array values.
    pub bytes: Vec<u8>,
    pub cd: u32,
    pub hash: u64,
}

impl ZapEntry {
    pub fn name_str(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
    pub fn first(&self) -> u64 {
        self.values.first().copied().unwrap_or(0)
    }
}

/// The header facts of a ZAP that the writer and hash lookups need.
#[derive(Clone, Debug, Default)]
pub struct ZapInfo {
    pub micro: bool,
    pub salt: u64,
    pub normflags: u64,
    pub flags: u64,
    pub block_shift: u32,
    pub ptrtbl_blk: u64,
    pub ptrtbl_numblks: u64,
    pub ptrtbl_shift: u32,
    pub freeblk: u64,
    pub num_leafs: u64,
    pub num_entries: u64,
}

static CRC64: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();

fn crc64_table() -> &'static [u64; 256] {
    CRC64.get_or_init(|| {
        let mut t = [0u64; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u64;
            for _ in 0..8 {
                c = (c >> 1) ^ ((c & 1).wrapping_neg() & 0xC96C_5795_D787_0F42);
            }
            *e = c;
        }
        t
    })
}

/// `U8_TEXTPREP_TOUPPER`: the ZAP folds case (`normflags` bit of
/// `u8_textprep.h`).
pub const U8_TOUPPER: u64 = 0x02;

/// The key as the ZAP hashes and compares it when it is normalized
/// (`zap_normalize`). Only names of plain ASCII bytes are folded here: for
/// them every Unicode normalization form (NFC, NFD, NFKC, NFKD) leaves the
/// bytes unchanged, and case folding is the ASCII upper-casing. A name with
/// any other byte needs the Unicode 5.0 tables of the kernel, which are not
/// reproduced: `None`.
pub fn norm_key(normflags: u64, key: &[u8]) -> Option<Vec<u8>> {
    if normflags == 0 {
        return Some(key.to_vec());
    }
    if !key.is_ascii() {
        return None;
    }
    Some(if normflags & U8_TOUPPER != 0 {
        key.to_ascii_uppercase()
    } else {
        key.to_vec()
    })
}

/// The ZAP hash of a key (string keys without their NUL). In a normalized
/// ZAP the hash is taken over the normalized key (see `norm_key`; a key
/// that cannot be normalized hashes as it is and must be refused by the
/// caller).
pub fn zap_hash(info: &ZapInfo, key: &[u8]) -> u64 {
    let t = crc64_table();
    let mut h = info.salt;
    let folded;
    let key = if info.normflags != 0 && info.flags & ZAP_FLAG_UINT64_KEY == 0 {
        folded = norm_key(info.normflags, key);
        folded.as_deref().unwrap_or(key)
    } else {
        key
    };
    if info.flags & ZAP_FLAG_PRE_HASHED_KEY != 0 && key.len() >= 8 {
        h = u64::from_le_bytes(key[..8].try_into().unwrap());
    } else {
        // UINT64 keys hash their words byte by byte, low byte first, which
        // is the order they are kept in `name` here.
        for &c in key {
            h = (h >> 8) ^ t[((h ^ c as u64) & 0xff) as usize];
        }
    }
    let bits = if info.flags & ZAP_FLAG_HASH64 != 0 {
        48
    } else {
        28
    };
    h & !((1u64 << (64 - bits)) - 1)
}

/// A ZAP object opened for reading.
pub struct Zap<'a> {
    pool: Option<&'a Pool>,
    /// In-memory object data (a ZAP being rewritten by a transaction).
    mem: Option<(Arc<Vec<u8>>, usize)>,
    dn: Dnode,
    pub info: ZapInfo,
    block0: Arc<Vec<u8>>,
    be: bool,
}

const MAX_ZAP_ENTRIES: usize = 50_000_000;

impl<'a> Zap<'a> {
    pub fn open(pool: &'a Pool, dn: &Dnode) -> Result<Zap<'a>> {
        if dn.is_free() {
            return Err(corrupt("ZAP object is free"));
        }
        let (b0, be) = read_level0(pool, dn, 0)?;
        let b0 = b0.ok_or_else(|| corrupt("ZAP without a first block"))?;
        Self::with_block0(Some(pool), None, dn.clone(), b0, be)
    }

    /// Opens a ZAP from its whole data held in memory (blocks of `bs`).
    pub fn from_bytes(data: Vec<u8>, bs: usize) -> Result<Zap<'static>> {
        if bs < 512 || data.len() < bs {
            return Err(corrupt("ZAP data too small"));
        }
        let b0 = Arc::new(data[..bs].to_vec());
        let mut raw = vec![0u8; DNODE_SIZE];
        raw[0] = ot::OBJECT_DIRECTORY;
        raw[2] = 1;
        raw[3] = 1;
        raw[8..10].copy_from_slice(&((bs >> 9) as u16).to_le_bytes());
        let dn = Dnode::parse(&raw, false)?;
        Zap::with_block0(None, Some((Arc::new(data), bs)), dn, b0, false)
    }

    fn block(&self, blk: u64) -> Result<(Option<Arc<Vec<u8>>>, bool)> {
        match (&self.mem, self.pool) {
            (Some((d, bs)), _) => {
                let at = (blk as usize).saturating_mul(*bs);
                if at.saturating_add(*bs) > d.len() {
                    return Ok((None, false));
                }
                Ok((Some(Arc::new(d[at..at + bs].to_vec())), false))
            }
            (None, Some(p)) => read_level0(p, &self.dn, blk),
            _ => Err(corrupt("ZAP without data")),
        }
    }

    fn with_block0(
        pool: Option<&'a Pool>,
        mem: Option<(Arc<Vec<u8>>, usize)>,
        dn: Dnode,
        b0: Arc<Vec<u8>>,
        be: bool,
    ) -> Result<Zap<'a>> {
        if b0.len() < 128 {
            return Err(corrupt("ZAP block too small"));
        }
        let kind = r64(&b0, 0, be);
        let bs = b0.len() as u64;
        let mut info = ZapInfo {
            block_shift: bs.trailing_zeros(),
            ..ZapInfo::default()
        };
        match kind {
            ZBT_MICRO => {
                info.micro = true;
                info.salt = r64(&b0, 8, be);
                info.normflags = r64(&b0, 16, be);
                info.num_entries = b0
                    .chunks_exact(MZAP_ENT_LEN)
                    .skip(1)
                    .filter(|e| e[14] != 0)
                    .count() as u64;
            }
            ZBT_HEADER => {
                if r64(&b0, 8, be) != ZAP_MAGIC {
                    return Err(corrupt("bad fat ZAP magic"));
                }
                info.ptrtbl_blk = r64(&b0, 16, be);
                info.ptrtbl_numblks = r64(&b0, 24, be);
                info.ptrtbl_shift = r64(&b0, 32, be) as u32;
                info.freeblk = r64(&b0, 56, be);
                info.num_leafs = r64(&b0, 64, be);
                info.num_entries = r64(&b0, 72, be);
                info.salt = r64(&b0, 80, be);
                info.normflags = r64(&b0, 88, be);
                info.flags = r64(&b0, 96, be);
                if info.ptrtbl_shift > 40 {
                    return Err(corrupt("fat ZAP pointer table too large"));
                }
            }
            _ => return Err(corrupt(format!("not a ZAP block (type {kind:#x})"))),
        }
        Ok(Zap {
            pool,
            mem,
            dn,
            info,
            block0: b0,
            be,
        })
    }

    pub fn open_obj(pool: &'a Pool, os: &Objset, obj: u64) -> Result<Zap<'a>> {
        let dn = os.dnode(pool, obj)?;
        Zap::open(pool, &dn)
    }

    fn micro_entries(&self) -> Vec<ZapEntry> {
        let be = self.be;
        self.block0
            .chunks_exact(MZAP_ENT_LEN)
            .skip(1)
            .filter(|e| e[14] != 0)
            .map(|e| {
                let name = &e[14..14 + MZAP_NAME_LEN];
                let n = name.iter().position(|&c| c == 0).unwrap_or(MZAP_NAME_LEN);
                let v = r64(e, 0, be);
                ZapEntry {
                    name: name[..n].to_vec(),
                    int_len: 8,
                    values: vec![v],
                    bytes: v.to_be_bytes().to_vec(),
                    cd: r32(e, 8, be),
                    hash: 0,
                }
            })
            .collect()
    }

    /// The leaf block numbers, from the pointer table (deduplicated).
    fn leaf_blocks(&self) -> Result<Vec<u64>> {
        let mut n = 1u64 << self.info.ptrtbl_shift;
        if self.info.ptrtbl_numblks > 0 {
            // The table cannot have more entries than its blocks hold (a
            // damaged shift would otherwise read one block per entry).
            let per = (1u64 << self.info.block_shift) / 8;
            if n > self.info.ptrtbl_numblks.saturating_mul(per) {
                return Err(corrupt("fat ZAP pointer table larger than its blocks"));
            }
            n = n.min(self.info.ptrtbl_numblks.saturating_mul(per));
        }
        let mut out = Vec::new();
        let mut last = u64::MAX;
        for i in 0..n {
            let b = self.ptrtbl(i)?;
            if b != last {
                out.push(b);
                last = b;
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    fn ptrtbl(&self, idx: u64) -> Result<u64> {
        let bs = 1u64 << self.info.block_shift;
        if self.info.ptrtbl_numblks == 0 {
            let at = (bs / 2 + idx * 8) as usize;
            if at + 8 > self.block0.len() {
                return Err(corrupt("ZAP pointer table index out of range"));
            }
            return Ok(r64(&self.block0, at, self.be));
        }
        let per = bs / 8;
        let blk = self.info.ptrtbl_blk + idx / per;
        let (b, be) = self.block(blk)?;
        let b = b.ok_or_else(|| corrupt("ZAP pointer table block missing"))?;
        Ok(r64(&b, ((idx % per) * 8) as usize, be))
    }

    fn leaf(&self, blk: u64) -> Result<(Arc<Vec<u8>>, bool)> {
        let (b, be) = self.block(blk)?;
        let b = b.ok_or_else(|| corrupt("ZAP leaf block missing"))?;
        if r64(&b, 0, be) != ZBT_LEAF || r32(&b, 24, be) != ZAP_LEAF_MAGIC {
            return Err(corrupt("bad ZAP leaf"));
        }
        Ok((b, be))
    }

    /// Every entry of a leaf block.
    fn leaf_entries(&self, b: &[u8], be: bool, out: &mut Vec<ZapEntry>) -> Result<()> {
        let bs = b.len();
        let hash_entries = bs / 32;
        let chunks_at = 48 + 2 * hash_entries;
        let nchunks = (bs - 2 * hash_entries) / 24 - 2;
        let chunk = |i: usize| -> Result<&[u8]> {
            if i >= nchunks {
                return Err(corrupt("ZAP chunk index out of range"));
            }
            Ok(&b[chunks_at + i * 24..chunks_at + i * 24 + 24])
        };
        let array = |first: u16, len: usize| -> Result<Vec<u8>> {
            let mut v = Vec::with_capacity(len.min(1 << 20));
            let mut c = first as usize;
            let mut steps = 0;
            while v.len() < len {
                let ch = chunk(c)?;
                if ch[0] != 251 {
                    return Err(corrupt("ZAP array chunk expected"));
                }
                let take = (len - v.len()).min(21);
                v.extend_from_slice(&ch[1..1 + take]);
                c = r16(ch, 22, be) as usize;
                steps += 1;
                if steps > nchunks {
                    return Err(corrupt("ZAP array chain loops"));
                }
            }
            Ok(v)
        };
        for i in 0..nchunks {
            let ch = chunk(i)?;
            if ch[0] != 252 {
                continue;
            }
            let int_len = ch[1];
            let name_chunk = r16(ch, 4, be);
            let name_n = r16(ch, 6, be) as usize;
            let value_chunk = r16(ch, 8, be);
            let value_n = r16(ch, 10, be) as usize;
            let cd = r32(ch, 12, be);
            let hash = r64(ch, 16, be);
            let name_len = if self.info.flags & ZAP_FLAG_UINT64_KEY != 0 {
                name_n * 8
            } else {
                name_n
            };
            let mut name = array(name_chunk, name_len)?;
            if self.info.flags & ZAP_FLAG_UINT64_KEY != 0 {
                // Keep u64 keys low byte first (the hash order).
                for w in name.chunks_exact_mut(8) {
                    w.reverse();
                }
            } else if name.last() == Some(&0) {
                name.pop();
            }
            if !matches!(int_len, 1 | 2 | 4 | 8) {
                return Err(corrupt("ZAP value with a bad integer size"));
            }
            let bytes = array(value_chunk, value_n * int_len as usize)?;
            let values = bytes
                .chunks_exact(int_len as usize)
                .map(|c| c.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
                .collect();
            out.push(ZapEntry {
                name,
                int_len,
                values,
                bytes,
                cd,
                hash,
            });
            if out.len() > MAX_ZAP_ENTRIES {
                return Err(corrupt("ZAP with too many entries"));
            }
        }
        Ok(())
    }

    /// Every entry of the ZAP.
    pub fn entries(&self) -> Result<Vec<ZapEntry>> {
        if self.info.micro {
            return Ok(self.micro_entries());
        }
        let mut out = Vec::new();
        for blk in self.leaf_blocks()? {
            let (b, be) = self.leaf(blk)?;
            self.leaf_entries(&b, be, &mut out)?;
        }
        Ok(out)
    }

    /// Looks a key up (string keys without NUL).
    pub fn lookup(&self, key: &[u8]) -> Result<Option<ZapEntry>> {
        if self.info.micro || self.info.normflags != 0 {
            let want = norm_key(self.info.normflags, key);
            return Ok(self.entries()?.into_iter().find(|e| {
                e.name == key
                    || want
                        .as_ref()
                        .is_some_and(|w| norm_key(self.info.normflags, &e.name).as_ref() == Some(w))
            }));
        }
        let h = zap_hash(&self.info, key);
        let idx = if self.info.ptrtbl_shift == 0 {
            0
        } else {
            h >> (64 - self.info.ptrtbl_shift)
        };
        let blk = self.ptrtbl(idx)?;
        let (b, be) = self.leaf(blk)?;
        let mut found = Vec::new();
        self.leaf_entries(&b, be, &mut found)?;
        Ok(found.into_iter().find(|e| e.name == key))
    }

    pub fn lookup_u64(&self, key: &str) -> Result<Option<u64>> {
        Ok(self.lookup(key.as_bytes())?.map(|e| e.first()))
    }
}

/// Parses a ZAP object's data held in memory.
pub fn parse_zap_blocks(data: &[u8], bs: usize) -> Result<(ZapInfo, Vec<ZapEntry>)> {
    let z = Zap::from_bytes(data.to_vec(), bs)?;
    Ok((z.info.clone(), z.entries()?))
}
