//! UFS1/UFS2 on-disk inodes (`struct ufs1_dinode`, `struct ufs2_dinode`),
//! kept as raw bytes with typed accessors, plus the extended attribute
//! records of the UFS2 extattr area.

use super::sb::{Endian, Super};
use crate::fs_core::{FsError, Result};

pub const NDADDR: usize = 12;
pub const NIADDR: usize = 3;
pub const NXADDR: usize = 2;

pub const IFMT: u16 = 0o170000;
pub const IFIFO: u16 = 0o010000;
pub const IFCHR: u16 = 0o020000;
pub const IFDIR: u16 = 0o040000;
pub const IFBLK: u16 = 0o060000;
pub const IFREG: u16 = 0o100000;
pub const IFLNK: u16 = 0o120000;
pub const IFSOCK: u16 = 0o140000;

// chflags(2) bits
pub const UF_IMMUTABLE: u32 = 0x0000_0002;
pub const UF_APPEND: u32 = 0x0000_0004;
pub const SF_IMMUTABLE: u32 = 0x0002_0000;
pub const SF_APPEND: u32 = 0x0004_0000;
/// A snapshot file (`SF_SNAPSHOT`), one that NetBSD is still making
/// (`SF_SNAPINVAL`) and NetBSD's WAPBL log file (`SF_LOG`).
pub const SF_SNAPSHOT: u32 = 0x0020_0000;
pub const SF_SNAPINVAL: u32 = 0x0080_0000;
pub const SF_LOG: u32 = 0x0040_0000;

/// One on-disk inode.
#[derive(Clone)]
pub struct Dinode {
    pub ino: u64,
    pub raw: Vec<u8>,
    pub e: Endian,
    pub ufs2: bool,
    /// 4.2BSD inode format: 16-bit owner at offset 4 (old UFS1 only).
    pub old_ids: bool,
}

impl Dinode {
    pub fn new(sb: &Super, ino: u64, raw: Vec<u8>) -> Dinode {
        Dinode {
            ino,
            raw,
            e: sb.e,
            ufs2: sb.ufs2,
            old_ids: !sb.ufs2 && sb.old_inodefmt < super::sb::FS_44INODEFMT,
        }
    }

    fn g16(&self, o: usize) -> u16 {
        self.e.g16(&self.raw, o)
    }
    fn g32(&self, o: usize) -> u32 {
        self.e.g32(&self.raw, o)
    }
    fn g64(&self, o: usize) -> u64 {
        self.e.g64(&self.raw, o)
    }
    fn p16(&mut self, o: usize, v: u16) {
        let e = self.e;
        e.p16(&mut self.raw, o, v)
    }
    fn p32(&mut self, o: usize, v: u32) {
        let e = self.e;
        e.p32(&mut self.raw, o, v)
    }
    fn p64(&mut self, o: usize, v: u64) {
        let e = self.e;
        e.p64(&mut self.raw, o, v)
    }

    pub fn mode(&self) -> u16 {
        self.g16(0)
    }
    pub fn set_mode(&mut self, m: u16) {
        self.p16(0, m)
    }
    pub fn kind(&self) -> u16 {
        self.mode() & IFMT
    }
    pub fn is_dir(&self) -> bool {
        self.kind() == IFDIR
    }
    pub fn is_symlink(&self) -> bool {
        self.kind() == IFLNK
    }
    pub fn is_reg(&self) -> bool {
        self.kind() == IFREG
    }
    pub fn nlink(&self) -> u16 {
        self.g16(2)
    }
    pub fn set_nlink(&mut self, n: u16) {
        self.p16(2, n)
    }
    pub fn uid(&self) -> u32 {
        if self.ufs2 {
            self.g32(4)
        } else if self.old_ids {
            u32::from(self.g16(4))
        } else {
            self.g32(112)
        }
    }
    pub fn gid(&self) -> u32 {
        if self.ufs2 {
            self.g32(8)
        } else if self.old_ids {
            u32::from(self.g16(6))
        } else {
            self.g32(116)
        }
    }
    pub fn set_owner(&mut self, uid: u32, gid: u32) {
        if self.ufs2 {
            self.p32(4, uid);
            self.p32(8, gid);
        } else if self.old_ids {
            // 4.2BSD: 16-bit owners at offset 4; the 4.4 slots stay zero.
            self.p16(4, uid as u16);
            self.p16(6, gid as u16);
        } else {
            self.p32(112, uid);
            self.p32(116, gid);
        }
    }
    pub fn size(&self) -> u64 {
        if self.ufs2 { self.g64(16) } else { self.g64(8) }
    }
    pub fn set_size(&mut self, s: u64) {
        if self.ufs2 {
            self.p64(16, s)
        } else {
            self.p64(8, s)
        }
    }
    /// Space held, in 512-byte units.
    pub fn blocks(&self) -> u64 {
        if self.ufs2 {
            self.g64(24)
        } else {
            u64::from(self.g32(104))
        }
    }
    pub fn set_blocks(&mut self, b: u64) {
        if self.ufs2 {
            self.p64(24, b)
        } else {
            self.p32(104, b as u32)
        }
    }
    pub fn flags(&self) -> u32 {
        if self.ufs2 {
            self.g32(88)
        } else {
            self.g32(100)
        }
    }
    pub fn set_flags(&mut self, f: u32) {
        if self.ufs2 {
            self.p32(88, f)
        } else {
            self.p32(100, f)
        }
    }
    pub fn generation(&self) -> u32 {
        if self.ufs2 {
            self.g32(80)
        } else {
            self.g32(108)
        }
    }
    pub fn set_gen(&mut self, g: u32) {
        if self.ufs2 {
            self.p32(80, g)
        } else {
            self.p32(108, g)
        }
    }
    /// Directory depth from the root (FreeBSD 14+; 0 when not tracked).
    pub fn dirdepth(&self) -> u32 {
        if self.ufs2 {
            self.g32(240)
        } else {
            self.g32(4)
        }
    }
    pub fn set_dirdepth(&mut self, d: u32) {
        if self.ufs2 {
            self.p32(240, d)
        } else if !self.old_ids {
            self.p32(4, d)
        }
    }
    pub fn extsize(&self) -> u64 {
        if self.ufs2 {
            u64::from(self.g32(92))
        } else {
            0
        }
    }
    pub fn set_extsize(&mut self, s: u32) {
        self.p32(92, s)
    }
    pub fn extb(&self, i: usize) -> u64 {
        self.g64(96 + 8 * i)
    }
    pub fn set_extb(&mut self, i: usize, v: u64) {
        self.p64(96 + 8 * i, v)
    }
    /// Direct block pointer `i` (fragment address, 0 = hole).
    pub fn db(&self, i: usize) -> u64 {
        if self.ufs2 {
            self.g64(112 + 8 * i)
        } else {
            u64::from(self.g32(40 + 4 * i))
        }
    }
    pub fn set_db(&mut self, i: usize, v: u64) {
        if self.ufs2 {
            self.p64(112 + 8 * i, v)
        } else {
            self.p32(40 + 4 * i, v as u32)
        }
    }
    pub fn ib(&self, i: usize) -> u64 {
        if self.ufs2 {
            self.g64(208 + 8 * i)
        } else {
            u64::from(self.g32(88 + 4 * i))
        }
    }
    pub fn set_ib(&mut self, i: usize, v: u64) {
        if self.ufs2 {
            self.p64(208 + 8 * i, v)
        } else {
            self.p32(88 + 4 * i, v as u32)
        }
    }
    /// The block-pointer area, where a short symlink keeps its text.
    pub fn shortlink(&self) -> &[u8] {
        if self.ufs2 {
            &self.raw[112..232]
        } else {
            &self.raw[40..100]
        }
    }
    pub fn shortlink_mut(&mut self) -> &mut [u8] {
        if self.ufs2 {
            &mut self.raw[112..232]
        } else {
            &mut self.raw[40..100]
        }
    }
    /// (seconds, nanoseconds) of access, modification and change.
    pub fn times(&self) -> [(i64, u32); 3] {
        if self.ufs2 {
            [
                (self.g64(32) as i64, self.g32(68)),
                (self.g64(40) as i64, self.g32(64)),
                (self.g64(48) as i64, self.g32(72)),
            ]
        } else {
            [
                (i64::from(self.g32(16)), self.g32(20)),
                (i64::from(self.g32(24)), self.g32(28)),
                (i64::from(self.g32(32)), self.g32(36)),
            ]
        }
    }
    /// Sets access, modification and change times (seconds, nanoseconds).
    /// A change of content: the modification and change times are `t`,
    /// the access time stays.
    pub fn touch(&mut self, t: (i64, u32)) {
        let [a, _, _] = self.times();
        self.set_times(a, t, t);
    }

    pub fn set_times(&mut self, atime: (i64, u32), mtime: (i64, u32), ctime: (i64, u32)) {
        if self.ufs2 {
            self.p64(32, atime.0 as u64);
            self.p32(68, atime.1);
            self.p64(40, mtime.0 as u64);
            self.p32(64, mtime.1);
            self.p64(48, ctime.0 as u64);
            self.p32(72, ctime.1);
        } else {
            self.p32(16, atime.0 as u32);
            self.p32(20, atime.1);
            self.p32(24, mtime.0 as u32);
            self.p32(28, mtime.1);
            self.p32(32, ctime.0 as u32);
            self.p32(36, ctime.1);
        }
    }
    pub fn set_ctime(&mut self, t: (i64, u32)) {
        let [a, m, _] = self.times();
        self.set_times(a, m, t);
    }
    pub fn set_birthtime(&mut self, t: (i64, u32)) {
        if self.ufs2 {
            self.p64(56, t.0 as u64);
            self.p32(76, t.1);
        }
    }

    /// Whether the inode check-hash is right (true when none is kept).
    pub fn hash_ok(&self, metackhash: u32) -> bool {
        if !self.ufs2 || metackhash & super::sb::CK_INODE == 0 || self.mode() == 0 {
            return true;
        }
        self.e.crc_ok(&self.raw, 244)
    }

    /// Sets the check-hash (UFS2 with inode hashes) before a write.
    pub fn seal(&mut self, metackhash: u32) {
        if self.ufs2 && metackhash & super::sb::CK_INODE != 0 && self.mode() != 0 {
            let e = self.e;
            e.seal_crc(&mut self.raw, 244);
        }
    }

    /// The protection marks: 1 = immutable, 2 = append-only.
    pub fn marks(&self) -> u8 {
        let f = self.flags();
        u8::from(f & (UF_IMMUTABLE | SF_IMMUTABLE) != 0)
            | u8::from(f & (UF_APPEND | SF_APPEND) != 0) << 1
    }
}

/// The directory entry type of a mode.
pub fn dtype(mode: u16) -> u8 {
    match mode & IFMT {
        IFIFO => 1,
        IFCHR => 2,
        IFDIR => 4,
        IFBLK => 6,
        IFREG => 8,
        IFLNK => 10,
        IFSOCK => 12,
        _ => 0,
    }
}

/// Namespaces of the extattr area.
pub const NS_USER: u8 = 1;
pub const NS_SYSTEM: u8 = 2;

/// Parses the records of a UFS2 extattr area into (full name, value).
pub fn parse_ext(area: &[u8], e: Endian) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 8 <= area.len() {
        let len = e.g32(area, p) as usize;
        if len == 0 {
            break;
        }
        let ns = area[p + 4];
        let pad = area[p + 5] as usize;
        let nlen = area[p + 6] as usize;
        let base = (7 + nlen).next_multiple_of(8);
        if !len.is_multiple_of(8) || len < base + pad || p + len > area.len() {
            return Err(FsError::Corrupt("bad extended attribute record".into()));
        }
        let name = String::from_utf8_lossy(&area[p + 7..p + 7 + nlen]).into_owned();
        let value = area[p + base..p + len - pad].to_vec();
        let prefix = match ns {
            NS_USER => "user.",
            NS_SYSTEM => "system.",
            _ => "empty.",
        };
        out.push((format!("{prefix}{name}"), value));
        p += len;
    }
    Ok(out)
}

/// Builds an extattr area from (namespace, name, value) records.
pub fn build_ext(attrs: &[(u8, Vec<u8>, Vec<u8>)], e: Endian) -> Vec<u8> {
    let mut out = Vec::new();
    for (ns, name, value) in attrs {
        let base = (7 + name.len()).next_multiple_of(8);
        let pad = value.len().next_multiple_of(8) - value.len();
        let len = base + value.len() + pad;
        let at = out.len();
        out.resize(at + len, 0);
        e.p32(&mut out, at, len as u32);
        out[at + 4] = *ns;
        out[at + 5] = pad as u8;
        out[at + 6] = name.len() as u8;
        out[at + 7..at + 7 + name.len()].copy_from_slice(name);
        out[at + base..at + base + value.len()].copy_from_slice(value);
    }
    out
}

/// Splits "user.name" / "system.name" into its namespace and name.
pub fn split_attr_name(full: &str) -> Option<(u8, &str)> {
    if let Some(n) = full.strip_prefix("user.") {
        Some((NS_USER, n))
    } else if let Some(n) = full.strip_prefix("system.") {
        Some((NS_SYSTEM, n))
    } else {
        None
    }
}

/// FreeBSD keeps a POSIX.1e ACL in the system attributes
/// `posix1e.acl_access` and `posix1e.acl_default`, as a fixed `struct
/// oldacl`: a count, then 32 entries of (tag, id, perm), each a 32-bit word
/// in the byte order of the volume. Tags and permission bits are Linux's
/// (user_obj 1, user 2, group_obj 4, group 8, mask 0x10, other 0x20; r 4,
/// w 2, x 1); an entry without an id has 0xffffffff.
pub const ACL_ATTR_ACCESS: &str = "posix1e.acl_access";
pub const ACL_ATTR_DEFAULT: &str = "posix1e.acl_default";
const OLDACL_ENTRIES: usize = 32;
pub const OLDACL_SIZE: usize = 4 + OLDACL_ENTRIES * 12;

/// The Linux `system.posix_acl_*` value of a stored `oldacl`, `None` when
/// the attribute is not one (the raw attribute is shown then).
pub fn oldacl_to_linux(v: &[u8], e: Endian) -> Option<Vec<u8>> {
    if v.len() != OLDACL_SIZE {
        return None;
    }
    let n = e.g32(v, 0) as usize;
    if n > OLDACL_ENTRIES {
        return None;
    }
    let mut out = 2u32.to_le_bytes().to_vec();
    for i in 0..n {
        let at = 4 + i * 12;
        let (tag, id, perm) = (e.g32(v, at), e.g32(v, at + 4), e.g32(v, at + 8));
        if !matches!(tag, 1 | 2 | 4 | 8 | 0x10 | 0x20) || perm & !7 != 0 {
            return None;
        }
        out.extend_from_slice(&(tag as u16).to_le_bytes());
        out.extend_from_slice(&(perm as u16).to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    Some(out)
}

/// The `oldacl` for a Linux `system.posix_acl_*` value (checked, sorted by
/// tag and id as FreeBSD keeps them).
pub fn linux_to_oldacl(v: &[u8], e: Endian) -> Result<Vec<u8>> {
    // the syntax check of the shared module
    crate::fs_acl::from_xattr(v)?;
    let mut ents: Vec<(u32, u32, u32)> = v[4..]
        .chunks_exact(8)
        .map(|c| {
            let tag = u32::from(u16::from_le_bytes([c[0], c[1]]));
            let perm = u32::from(u16::from_le_bytes([c[2], c[3]]));
            let id = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
            let id = if matches!(tag, 2 | 8) { id } else { u32::MAX };
            (tag, id, perm)
        })
        .collect();
    if ents.len() > OLDACL_ENTRIES {
        return Err(FsError::WriteRefused(
            "UFS keeps at most 32 ACL entries".into(),
        ));
    }
    ents.sort();
    let mut out = vec![0u8; OLDACL_SIZE];
    e.p32(&mut out, 0, ents.len() as u32);
    for (i, (tag, id, perm)) in ents.iter().enumerate() {
        let at = 4 + i * 12;
        e.p32(&mut out, at, *tag);
        e.p32(&mut out, at + 4, *id);
        e.p32(&mut out, at + 8, *perm);
    }
    Ok(out)
}
