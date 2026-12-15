//! ext2/3/4 inodes — decoding and write patches.

use crate::fs_ext4::util::{le16, le32, put16, put32};

pub const ROOT_INO: u32 = 2;

pub const FLAG_EXTENTS: u32 = 0x00080000;
/// EXT4_ENCRYPT_FL: the content and the names inside are ciphered.
pub const FLAG_ENCRYPT: u32 = 0x00000800;
/// EXT4_INLINE_DATA_FL: the content lives in the inode.
pub const FLAG_INLINE: u32 = 0x10000000;
pub const FLAG_INDEX: u32 = 0x00001000; // EXT4_INDEX_FL (directory with htree)
/// EXT4_IMMUTABLE_FL (`chattr +i`).
pub const FLAG_IMMUTABLE: u32 = 0x00000010;
/// EXT4_APPEND_FL (`chattr +a`).
pub const FLAG_APPEND: u32 = 0x00000020;
/// EXT4_VERITY_FL: the content is sealed by a hash tree.
pub const FLAG_VERITY: u32 = 0x00100000;
/// EXT4_EA_INODE_FL: the inode holds the value of an extended attribute.
pub const FLAG_EA_INODE: u32 = 0x0020_0000;
/// EXT4_CASEFOLD_FL: a directory whose names ignore case.
pub const FLAG_CASEFOLD: u32 = 0x40000000;

pub const S_IFMT: u16 = 0xF000;
pub const S_IFDIR: u16 = 0x4000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFLNK: u16 = 0xA000;

#[derive(Debug, Clone)]
pub struct Inode {
    pub number: u32,
    /// Complete raw bytes (inode_size) — the base for write patches.
    pub raw: Vec<u8>,
    pub mode: u16,
    pub size: u64,
    pub links: u16,
    pub blocks_512: u64,
    pub flags: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    pub dtime: u32,
    /// Raw i_block contents (60 bytes): extents, block map, or symlink target.
    pub iblock: [u8; 60],
    pub file_acl: u64,
}

impl Inode {
    pub fn parse(raw: Vec<u8>, number: u32) -> Inode {
        let mode = le16(&raw, 0x00);
        let size_lo = le32(&raw, 0x04) as u64;
        let size_hi = le32(&raw, 0x6C) as u64;
        let size = if mode & S_IFMT == S_IFDIR {
            size_lo
        } else {
            size_lo | (size_hi << 32)
        };
        let mut iblock = [0u8; 60];
        iblock.copy_from_slice(&raw[0x28..0x64]);
        Inode {
            number,
            mode,
            size,
            links: le16(&raw, 0x1A),
            blocks_512: le32(&raw, 0x1C) as u64 | ((le16(&raw, 0x74) as u64) << 32),
            flags: le32(&raw, 0x20),
            atime: le32(&raw, 0x08),
            mtime: le32(&raw, 0x10),
            ctime: le32(&raw, 0x0C),
            dtime: le32(&raw, 0x14),
            iblock,
            file_acl: le32(&raw, 0x68) as u64 | ((le16(&raw, 0x76) as u64) << 32),
            raw,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }

    // ---- write patches (update raw + fields) ----

    pub fn patch_mode(&mut self, v: u16) {
        put16(&mut self.raw, 0x00, v);
        self.mode = v;
    }

    pub fn patch_size(&mut self, v: u64) {
        put32(&mut self.raw, 0x04, v as u32);
        if self.mode & S_IFMT != S_IFDIR {
            put32(&mut self.raw, 0x6C, (v >> 32) as u32);
        }
        self.size = v;
    }

    pub fn patch_links(&mut self, v: u16) {
        put16(&mut self.raw, 0x1A, v);
        self.links = v;
    }

    pub fn patch_blocks_512(&mut self, v: u64) {
        put32(&mut self.raw, 0x1C, v as u32);
        put16(&mut self.raw, 0x74, (v >> 32) as u16);
        self.blocks_512 = v;
    }

    pub fn patch_flags(&mut self, v: u32) {
        put32(&mut self.raw, 0x20, v);
        self.flags = v;
    }

    pub fn patch_times(&mut self, atime: u32, mtime: u32, ctime: u32) {
        put32(&mut self.raw, 0x08, atime);
        put32(&mut self.raw, 0x0C, ctime);
        put32(&mut self.raw, 0x10, mtime);
        self.atime = atime;
        self.mtime = mtime;
        self.ctime = ctime;
    }

    /// Block of the external extended attributes (0 = none).
    pub fn patch_file_acl(&mut self, v: u64) {
        put32(&mut self.raw, 0x68, v as u32);
        put16(&mut self.raw, 0x76, (v >> 32) as u16);
        self.file_acl = v;
    }

    pub fn patch_dtime(&mut self, v: u32) {
        put32(&mut self.raw, 0x14, v);
        self.dtime = v;
    }

    pub fn patch_iblock(&mut self, v: &[u8; 60]) {
        self.raw[0x28..0x64].copy_from_slice(v);
        self.iblock = *v;
    }
}
