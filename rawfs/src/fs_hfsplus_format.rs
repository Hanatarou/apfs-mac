//! HFS+ on-disk structures (TN1150): the volume header, fork data, catalog
//! and attribute records and the keys of the three B-trees. Everything is
//! big-endian.

use crate::fs_core::{FsError, Result};

pub const SIG_HFSPLUS: u16 = 0x482B; // "H+"
pub const SIG_HFSX: u16 = 0x4858; // "HX"
pub const SIG_HFS: u16 = 0x4244; // "BD", the HFS wrapper

// Volume attributes.
pub const VOL_UNMOUNTED: u32 = 1 << 8;
pub const VOL_SPARED_BLOCKS: u32 = 1 << 9;
pub const VOL_BOOT_INCONSISTENT: u32 = 1 << 11;
pub const VOL_CNIDS_REUSED: u32 = 1 << 12;
pub const VOL_JOURNALED: u32 = 1 << 13;
pub const VOL_INCONSISTENT: u32 = 1 << 14;
pub const VOL_SOFTWARE_LOCK: u32 = 1 << 15;
pub const VOL_HARDWARE_LOCK: u32 = 1 << 7;
pub const VOL_NO_CACHE: u32 = 1 << 10;
pub const VOL_EXPANDED_TIMES: u32 = 1 << 29;
pub const VOL_CONTENT_PROTECTION: u32 = 1 << 30;
pub const VOL_UNUSED_NODE_FIX: u32 = 1 << 31;
/// The attribute bits this engine knows and keeps.
pub const VOL_KNOWN: u32 = VOL_HARDWARE_LOCK
    | VOL_UNMOUNTED
    | VOL_SPARED_BLOCKS
    | VOL_NO_CACHE
    | VOL_BOOT_INCONSISTENT
    | VOL_CNIDS_REUSED
    | VOL_JOURNALED
    | VOL_INCONSISTENT
    | VOL_SOFTWARE_LOCK
    | VOL_UNUSED_NODE_FIX;

pub const MOUNT_HFSJ: u32 = 0x4846_534A; // "HFSJ"
pub const MOUNT_FSK: u32 = 0x4653_4B21; // "FSK!", failed journal replay

// Reserved catalog node ids.
pub const CNID_ROOT_PARENT: u32 = 1;
pub const CNID_ROOT: u32 = 2;
pub const CNID_EXTENTS: u32 = 3;
pub const CNID_CATALOG: u32 = 4;
pub const CNID_ALLOCATION: u32 = 6;
pub const CNID_ATTRIBUTES: u32 = 8;
pub const CNID_FIRST_USER: u32 = 16;

// Catalog record types.
pub const REC_FOLDER: u16 = 1;
pub const REC_FILE: u16 = 2;
pub const REC_FOLDER_THREAD: u16 = 3;
pub const REC_FILE_THREAD: u16 = 4;

// Catalog record flags.
pub const FL_LOCKED: u16 = 0x0001;
pub const FL_THREAD_EXISTS: u16 = 0x0002;
pub const FL_HAS_ATTRIBUTES: u16 = 0x0004;
pub const FL_HAS_SECURITY: u16 = 0x0008;
pub const FL_HAS_FOLDER_COUNT: u16 = 0x0010;
pub const FL_HAS_LINK_CHAIN: u16 = 0x0020;
pub const FL_HAS_CHILD_LINK: u16 = 0x0040;

// Finder types.
pub const TYPE_HARDLINK: u32 = 0x686C_6E6B; // "hlnk"
pub const CREATOR_HFSPLUS: u32 = 0x6866_732B; // "hfs+"
pub const TYPE_SYMLINK: u32 = 0x736C_6E6B; // "slnk"
pub const CREATOR_SYMLINK: u32 = 0x7268_6170; // "rhap"
pub const TYPE_ALIAS: u32 = 0x6664_7270; // "fdrp"
pub const CREATOR_ALIAS: u32 = 0x4D41_4353; // "MACS"

// BSD flags.
pub const UF_IMMUTABLE: u8 = 0x02;
pub const UF_APPEND: u8 = 0x04;
pub const UF_COMPRESSED: u8 = 0x20;
pub const SF_IMMUTABLE: u8 = 0x02;
pub const SF_APPEND: u8 = 0x04;

// File modes.
pub const S_IFMT: u16 = 0o170000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;

// Attribute record types.
pub const ATTR_INLINE: u32 = 0x10;
pub const ATTR_FORK: u32 = 0x20;
pub const ATTR_EXTENTS: u32 = 0x30;

pub const FORK_DATA: u8 = 0x00;
pub const FORK_RSRC: u8 = 0xFF;

/// The hidden folder of file hard links ("\u{2400}" x4 + "HFS+ Private Data").
pub fn private_dir_name() -> Vec<u16> {
    let mut v = vec![0u16; 4];
    v.extend("HFS+ Private Data".encode_utf16());
    v
}

/// The hidden folder of directory hard links.
pub fn dir_private_dir_name() -> Vec<u16> {
    ".HFS+ Private Directory Data\r".encode_utf16().collect()
}

// Reads past the end give 0: callers check lengths, this only keeps a
// damaged record from panicking.
pub fn be16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2)
        .map_or(0, |x| u16::from_be_bytes([x[0], x[1]]))
}

pub fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4)
        .map_or(0, |x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}

pub fn be64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |x| {
        let mut a = [0u8; 8];
        a.copy_from_slice(x);
        u64::from_be_bytes(a)
    })
}

pub fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_be_bytes());
}

pub fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}

pub fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_be_bytes());
}

/// A run of allocation blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent {
    pub start: u32,
    pub count: u32,
}

/// Eight extents, as they are stored.
pub type ExtentRec = [Extent; 8];

pub fn parse_extents(b: &[u8]) -> ExtentRec {
    let mut r = [Extent::default(); 8];
    for (i, e) in r.iter_mut().enumerate() {
        e.start = be32(b, i * 8);
        e.count = be32(b, i * 8 + 4);
    }
    r
}

pub fn put_extents(b: &mut [u8], r: &ExtentRec) {
    for (i, e) in r.iter().enumerate() {
        put32(b, i * 8, e.start);
        put32(b, i * 8 + 4, e.count);
    }
}

/// HFSPlusForkData (80 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForkData {
    pub logical_size: u64,
    pub clump_size: u32,
    pub total_blocks: u32,
    pub extents: ExtentRec,
}

impl ForkData {
    pub fn parse(b: &[u8]) -> ForkData {
        ForkData {
            logical_size: be64(b, 0),
            clump_size: be32(b, 8),
            total_blocks: be32(b, 12),
            extents: parse_extents(&b[16..80]),
        }
    }

    pub fn store(&self, b: &mut [u8]) {
        put64(b, 0, self.logical_size);
        put32(b, 8, self.clump_size);
        put32(b, 12, self.total_blocks);
        put_extents(&mut b[16..80], &self.extents);
    }

    /// Blocks named by the eight extents of the record.
    pub fn record_blocks(&self) -> u64 {
        self.extents.iter().map(|e| e.count as u64).sum()
    }
}

/// HFSPlusVolumeHeader: the fields used, the rest kept as raw bytes.
#[derive(Debug, Clone)]
pub struct VolumeHeader {
    pub raw: Vec<u8>,
    pub signature: u16,
    pub version: u16,
    pub attributes: u32,
    pub last_mounted: u32,
    pub journal_info_block: u32,
    pub create_date: u32,
    pub modify_date: u32,
    pub file_count: u32,
    pub folder_count: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub next_allocation: u32,
    pub rsrc_clump: u32,
    pub data_clump: u32,
    pub next_cnid: u32,
    pub write_count: u32,
    pub encodings: u64,
    pub allocation: ForkData,
    pub extents: ForkData,
    pub catalog: ForkData,
    pub attributes_file: ForkData,
    pub startup: ForkData,
}

impl VolumeHeader {
    pub fn parse(b: &[u8]) -> Result<VolumeHeader> {
        if b.len() < 512 {
            return Err(FsError::BadImage("short volume header".into()));
        }
        let vh = VolumeHeader {
            raw: b[..512].to_vec(),
            signature: be16(b, 0),
            version: be16(b, 2),
            attributes: be32(b, 4),
            last_mounted: be32(b, 8),
            journal_info_block: be32(b, 12),
            create_date: be32(b, 16),
            modify_date: be32(b, 20),
            file_count: be32(b, 32),
            folder_count: be32(b, 36),
            block_size: be32(b, 40),
            total_blocks: be32(b, 44),
            free_blocks: be32(b, 48),
            next_allocation: be32(b, 52),
            rsrc_clump: be32(b, 56),
            data_clump: be32(b, 60),
            next_cnid: be32(b, 64),
            write_count: be32(b, 68),
            encodings: be64(b, 72),
            allocation: ForkData::parse(&b[112..192]),
            extents: ForkData::parse(&b[192..272]),
            catalog: ForkData::parse(&b[272..352]),
            attributes_file: ForkData::parse(&b[352..432]),
            startup: ForkData::parse(&b[432..512]),
        };
        if vh.signature != SIG_HFSPLUS && vh.signature != SIG_HFSX {
            return Err(FsError::BadImage("no HFS+ volume header signature".into()));
        }
        let bs = vh.block_size;
        if !(512..=(1 << 28)).contains(&bs) || !bs.is_power_of_two() {
            return Err(FsError::Corrupt(format!("bad allocation block size {bs}")));
        }
        if vh.total_blocks == 0 || vh.free_blocks > vh.total_blocks {
            return Err(FsError::Corrupt("bad block counts".into()));
        }
        Ok(vh)
    }

    /// The 512 bytes with every parsed field written back.
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = self.raw.clone();
        put16(&mut b, 0, self.signature);
        put16(&mut b, 2, self.version);
        put32(&mut b, 4, self.attributes);
        put32(&mut b, 8, self.last_mounted);
        put32(&mut b, 12, self.journal_info_block);
        put32(&mut b, 16, self.create_date);
        put32(&mut b, 20, self.modify_date);
        put32(&mut b, 32, self.file_count);
        put32(&mut b, 36, self.folder_count);
        put32(&mut b, 40, self.block_size);
        put32(&mut b, 44, self.total_blocks);
        put32(&mut b, 48, self.free_blocks);
        put32(&mut b, 52, self.next_allocation);
        put32(&mut b, 56, self.rsrc_clump);
        put32(&mut b, 60, self.data_clump);
        put32(&mut b, 64, self.next_cnid);
        put32(&mut b, 68, self.write_count);
        put64(&mut b, 72, self.encodings);
        self.allocation.store(&mut b[112..192]);
        self.extents.store(&mut b[192..272]);
        self.catalog.store(&mut b[272..352]);
        self.attributes_file.store(&mut b[352..432]);
        self.startup.store(&mut b[432..512]);
        b
    }

    /// Finder info word `i` (0..8).
    pub fn finder_info(&self, i: usize) -> u32 {
        be32(&self.raw, 80 + i * 4)
    }

    pub fn set_finder_info(&mut self, i: usize, v: u32) {
        put32(&mut self.raw, 80 + i * 4, v);
    }

    pub fn is_hfsx(&self) -> bool {
        self.signature == SIG_HFSX
    }
}

/// HFSPlusBSDInfo (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BsdInfo {
    pub owner: u32,
    pub group: u32,
    pub admin_flags: u8,
    pub owner_flags: u8,
    pub mode: u16,
    /// iNodeNum (hard link), linkCount (indirect node) or rawDevice.
    pub special: u32,
}

impl BsdInfo {
    pub fn parse(b: &[u8]) -> BsdInfo {
        BsdInfo {
            owner: be32(b, 0),
            group: be32(b, 4),
            admin_flags: b[8],
            owner_flags: b[9],
            mode: be16(b, 10),
            special: be32(b, 12),
        }
    }

    pub fn store(&self, b: &mut [u8]) {
        put32(b, 0, self.owner);
        put32(b, 4, self.group);
        b[8] = self.admin_flags;
        b[9] = self.owner_flags;
        put16(b, 10, self.mode);
        put32(b, 12, self.special);
    }
}

pub const FOLDER_REC_LEN: usize = 88;
pub const FILE_REC_LEN: usize = 248;

/// A catalog folder or file record. Fields that are not named stay in `raw`.
#[derive(Debug, Clone)]
pub struct CatRecord {
    pub raw: Vec<u8>,
    pub kind: u16,
    pub flags: u16,
    /// Folder: valence. File: hl_firstLinkID (reserved1).
    pub valence: u32,
    pub id: u32,
    pub create: u32,
    pub modify: u32,
    pub attr_mod: u32,
    pub access: u32,
    pub backup: u32,
    pub bsd: BsdInfo,
    /// Files: fdType and fdCreator of the Finder info.
    pub file_type: u32,
    pub creator: u32,
    pub text_encoding: u32,
    /// Folders with `FL_HAS_FOLDER_COUNT`: the number of sub-folders.
    pub folder_count: u32,
    pub data: ForkData,
    pub rsrc: ForkData,
}

impl CatRecord {
    pub fn parse(b: &[u8]) -> Result<CatRecord> {
        if b.len() < 2 {
            return Err(FsError::Corrupt("empty catalog record".into()));
        }
        let kind = be16(b, 0);
        let need = match kind {
            REC_FOLDER => FOLDER_REC_LEN,
            REC_FILE => FILE_REC_LEN,
            _ => return Err(FsError::Corrupt(format!("catalog record type {kind}"))),
        };
        if b.len() < need {
            return Err(FsError::Corrupt("short catalog record".into()));
        }
        let mut r = CatRecord {
            raw: b[..need].to_vec(),
            kind,
            flags: be16(b, 2),
            valence: be32(b, 4),
            id: be32(b, 8),
            create: be32(b, 12),
            modify: be32(b, 16),
            attr_mod: be32(b, 20),
            access: be32(b, 24),
            backup: be32(b, 28),
            bsd: BsdInfo::parse(&b[32..48]),
            file_type: 0,
            creator: 0,
            text_encoding: 0,
            folder_count: 0,
            data: ForkData::default(),
            rsrc: ForkData::default(),
        };
        if kind == REC_FOLDER {
            r.text_encoding = be32(b, 80);
            r.folder_count = be32(b, 84);
        } else {
            r.file_type = be32(b, 48);
            r.creator = be32(b, 52);
            r.text_encoding = be32(b, 80);
            r.data = ForkData::parse(&b[88..168]);
            r.rsrc = ForkData::parse(&b[168..248]);
        }
        Ok(r)
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = self.raw.clone();
        put16(&mut b, 0, self.kind);
        put16(&mut b, 2, self.flags);
        put32(&mut b, 4, self.valence);
        put32(&mut b, 8, self.id);
        put32(&mut b, 12, self.create);
        put32(&mut b, 16, self.modify);
        put32(&mut b, 20, self.attr_mod);
        put32(&mut b, 24, self.access);
        put32(&mut b, 28, self.backup);
        self.bsd.store(&mut b[32..48]);
        if self.kind == REC_FOLDER {
            put32(&mut b, 80, self.text_encoding);
            put32(&mut b, 84, self.folder_count);
        } else {
            put32(&mut b, 48, self.file_type);
            put32(&mut b, 52, self.creator);
            put32(&mut b, 80, self.text_encoding);
            self.data.store(&mut b[88..168]);
            self.rsrc.store(&mut b[168..248]);
        }
        b
    }

    pub fn is_dir(&self) -> bool {
        self.kind == REC_FOLDER
    }

    /// The 32 bytes of Finder information (user info + extended info).
    pub fn finder_info(&self) -> [u8; 32] {
        let mut f = [0u8; 32];
        f.copy_from_slice(&self.raw[48..80]);
        if self.kind == REC_FILE {
            f[0..4].copy_from_slice(&self.file_type.to_be_bytes());
            f[4..8].copy_from_slice(&self.creator.to_be_bytes());
        }
        f
    }

    pub fn set_finder_info(&mut self, f: &[u8; 32]) {
        self.raw[48..80].copy_from_slice(f);
        if self.kind == REC_FILE {
            self.file_type = be32(f, 0);
            self.creator = be32(f, 4);
        }
    }

    /// A new folder record.
    pub fn new_folder(id: u32, now: u32) -> CatRecord {
        let mut raw = vec![0u8; FOLDER_REC_LEN];
        put16(&mut raw, 0, REC_FOLDER);
        let mut r = CatRecord::parse(&raw).expect("folder record");
        r.id = id;
        r.create = now;
        r.modify = now;
        r.attr_mod = now;
        r.access = now;
        r
    }

    /// A new file record.
    pub fn new_file(id: u32, now: u32) -> CatRecord {
        let mut raw = vec![0u8; FILE_REC_LEN];
        put16(&mut raw, 0, REC_FILE);
        let mut r = CatRecord::parse(&raw).expect("file record");
        r.id = id;
        r.flags = FL_THREAD_EXISTS;
        r.create = now;
        r.modify = now;
        r.attr_mod = now;
        r.access = now;
        r
    }
}

/// A catalog key: parent folder id and node name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatKey {
    pub parent: u32,
    pub name: Vec<u16>,
}

impl CatKey {
    /// Parses the key at the start of a record; returns it and its stored
    /// length (with the length field).
    pub fn parse(b: &[u8]) -> Result<(CatKey, usize)> {
        if b.len() < 8 {
            return Err(FsError::Corrupt("short catalog key".into()));
        }
        let klen = be16(b, 0) as usize;
        if !(6..=516).contains(&klen) || klen + 2 > b.len() {
            return Err(FsError::Corrupt(format!("catalog key length {klen}")));
        }
        let parent = be32(b, 2);
        let n = be16(b, 6) as usize;
        if n > 255 || 6 + 2 * n > klen {
            return Err(FsError::Corrupt("catalog key name length".into()));
        }
        let name = (0..n).map(|i| be16(b, 8 + 2 * i)).collect();
        Ok((CatKey { parent, name }, klen + 2))
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; 8 + 2 * self.name.len()];
        put16(&mut b, 0, (6 + 2 * self.name.len()) as u16);
        put32(&mut b, 2, self.parent);
        put16(&mut b, 6, self.name.len() as u16);
        for (i, c) in self.name.iter().enumerate() {
            put16(&mut b, 8 + 2 * i, *c);
        }
        b
    }
}

/// A thread record (folder or file): where the item with this id lives.
pub fn thread_bytes(kind: u16, parent: u32, name: &[u16]) -> Vec<u8> {
    let mut b = vec![0u8; 10 + 2 * name.len()];
    put16(&mut b, 0, kind);
    put32(&mut b, 4, parent);
    put16(&mut b, 8, name.len() as u16);
    for (i, c) in name.iter().enumerate() {
        put16(&mut b, 10 + 2 * i, *c);
    }
    b
}

/// Parses a thread record: (parent, name).
pub fn parse_thread(b: &[u8]) -> Result<(u32, Vec<u16>)> {
    if b.len() < 10 {
        return Err(FsError::Corrupt("short thread record".into()));
    }
    let n = be16(b, 8) as usize;
    if n > 255 || b.len() < 10 + 2 * n {
        return Err(FsError::Corrupt("thread record name".into()));
    }
    Ok((be32(b, 4), (0..n).map(|i| be16(b, 10 + 2 * i)).collect()))
}

/// An extents overflow key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtKey {
    pub fork: u8,
    pub file: u32,
    pub start: u32,
}

impl ExtKey {
    pub fn parse(b: &[u8]) -> Result<ExtKey> {
        if b.len() < 12 || be16(b, 0) < 10 {
            return Err(FsError::Corrupt("extents key".into()));
        }
        Ok(ExtKey {
            fork: b[2],
            file: be32(b, 4),
            start: be32(b, 8),
        })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; 12];
        put16(&mut b, 0, 10);
        b[2] = self.fork;
        put32(&mut b, 4, self.file);
        put32(&mut b, 8, self.start);
        b
    }
}

/// An attributes key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrKey {
    pub file: u32,
    pub start: u32,
    pub name: Vec<u16>,
}

impl AttrKey {
    pub fn parse(b: &[u8]) -> Result<(AttrKey, usize)> {
        if b.len() < 14 {
            return Err(FsError::Corrupt("short attribute key".into()));
        }
        let klen = be16(b, 0) as usize;
        let n = be16(b, 12) as usize;
        if klen < 12 || klen + 2 > b.len() || n > 127 || 12 + 2 * n > klen {
            return Err(FsError::Corrupt("attribute key length".into()));
        }
        let name = (0..n).map(|i| be16(b, 14 + 2 * i)).collect();
        Ok((
            AttrKey {
                file: be32(b, 4),
                start: be32(b, 8),
                name,
            },
            klen + 2,
        ))
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; 14 + 2 * self.name.len()];
        put16(&mut b, 0, (12 + 2 * self.name.len()) as u16);
        put32(&mut b, 4, self.file);
        put32(&mut b, 8, self.start);
        put16(&mut b, 12, self.name.len() as u16);
        for (i, c) in self.name.iter().enumerate() {
            put16(&mut b, 14 + 2 * i, *c);
        }
        b
    }
}

/// Seconds between 1904-01-01 and 1970-01-01.
pub const MAC_EPOCH_DELTA: u64 = 2_082_844_800;

/// The current time as HFS+ stores it (seconds since 1904, GMT).
pub fn now() -> u32 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (unix + MAC_EPOCH_DELTA).min(u32::MAX as u64) as u32
}
