//! Extended attributes: shortform, leaf, node forks and remote values.

use super::Vol;
use super::inode::*;
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const ATTR_LEAF_MAGIC: u16 = 0xFBEE;
pub const ATTR3_LEAF_MAGIC: u16 = 0x3BEE;
pub const ATTR3_RMT_MAGIC: u32 = 0x5841_524D; // XARM

pub const ATTR_LOCAL: u8 = 1 << 0;
pub const ATTR_ROOT: u8 = 1 << 1;
pub const ATTR_SECURE: u8 = 1 << 2;
pub const ATTR_PARENT: u8 = 1 << 3;
pub const ATTR_INCOMPLETE: u8 = 1 << 7;
pub const ATTR_NS_MASK: u8 = ATTR_ROOT | ATTR_SECURE | ATTR_PARENT;

/// One attribute: namespace flags, name (without prefix) and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub ns: u8,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Attr {
    /// "user.x", "trusted.x" or "security.x".
    pub fn full_name(&self) -> String {
        if self.ns == ATTR_ROOT {
            if self.name == ACL_ACCESS_DISK {
                return ACL_ACCESS.into();
            }
            if self.name == ACL_DEFAULT_DISK {
                return ACL_DEFAULT.into();
            }
        }
        let prefix = match self.ns {
            ATTR_ROOT => "trusted.",
            ATTR_SECURE => "security.",
            _ => "user.",
        };
        format!("{prefix}{}", String::from_utf8_lossy(&self.name))
    }
}

/// POSIX ACLs: XFS keeps them as root-namespace attributes with its own
/// names and a big-endian layout; the API shows the Linux names and format.
pub const ACL_ACCESS: &str = "system.posix_acl_access";
pub const ACL_DEFAULT: &str = "system.posix_acl_default";
const ACL_ACCESS_DISK: &[u8] = b"SGI_ACL_FILE";
const ACL_DEFAULT_DISK: &[u8] = b"SGI_ACL_DEFAULT";
const ACL_UNDEFINED_ID: u32 = u32::MAX;

/// Linux xattr ACL (version 2, little endian) from the XFS on-disk one.
pub fn acl_from_disk(d: &[u8]) -> Option<Vec<u8>> {
    let n = u32::from_be_bytes(d.get(..4)?.try_into().ok()?) as usize;
    if d.len() != 4 + 12 * n || n > 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(4 + 8 * n);
    out.extend_from_slice(&2u32.to_le_bytes());
    for e in d[4..].chunks_exact(12) {
        let tag = u32::from_be_bytes(e[0..4].try_into().ok()?);
        let id = u32::from_be_bytes(e[4..8].try_into().ok()?);
        let perm = u16::from_be_bytes(e[8..10].try_into().ok()?);
        let id = if matches!(tag, 2 | 8) { id } else { ACL_UNDEFINED_ID };
        out.extend_from_slice(&u16::try_from(tag).ok()?.to_le_bytes());
        out.extend_from_slice(&perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    Some(out)
}

/// The XFS on-disk ACL from a Linux xattr one.
pub fn acl_to_disk(v: &[u8]) -> Result<Vec<u8>> {
    let bad = || FsError::WriteRefused("malformed POSIX ACL value".into());
    if v.len() < 4 || (v.len() - 4) % 8 != 0 || v[..4] != 2u32.to_le_bytes() {
        return Err(bad());
    }
    let n = (v.len() - 4) / 8;
    let mut out = Vec::with_capacity(4 + 12 * n);
    out.extend_from_slice(&(n as u32).to_be_bytes());
    for e in v[4..].chunks_exact(8) {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if !matches!(tag, 1 | 2 | 4 | 8 | 0x10 | 0x20) || perm & !7 != 0 {
            return Err(bad());
        }
        let id = if matches!(tag, 2 | 8) { id } else { ACL_UNDEFINED_ID };
        out.extend_from_slice(&u32::from(tag).to_be_bytes());
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&perm.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
    }
    Ok(out)
}

/// Splits "user.x" into the namespace flags and the bare name.
pub fn split_name(full: &str) -> Result<(u8, Vec<u8>)> {
    if full == ACL_ACCESS {
        return Ok((ATTR_ROOT, ACL_ACCESS_DISK.to_vec()));
    }
    if full == ACL_DEFAULT {
        return Ok((ATTR_ROOT, ACL_DEFAULT_DISK.to_vec()));
    }
    let (ns, rest) = if let Some(r) = full.strip_prefix("user.") {
        (0, r)
    } else if let Some(r) = full.strip_prefix("trusted.") {
        (ATTR_ROOT, r)
    } else if let Some(r) = full.strip_prefix("security.") {
        (ATTR_SECURE, r)
    } else {
        return Err(FsError::WriteRefused(format!(
            "attribute '{full}': only user., trusted., security. and POSIX ACL names are supported"
        )));
    };
    if rest.is_empty() || rest.len() > 255 || rest.as_bytes().contains(&0) {
        return Err(FsError::WriteRefused(format!(
            "attribute '{full}': bad name"
        )));
    }
    Ok((ns, rest.as_bytes().to_vec()))
}

/// Leaf block header size.
pub fn leaf_hdr(crc: bool) -> usize {
    if crc { 80 } else { 32 }
}

/// Parses a shortform attribute fork.
pub fn parse_sf(fork: &[u8]) -> Result<Vec<Attr>> {
    let bad = || FsError::Corrupt("bad shortform attributes".into());
    if fork.len() < 4 {
        return Err(bad());
    }
    let total = usize::from(be16(fork, 0));
    let count = usize::from(fork[2]);
    if total < 4 || total > fork.len() {
        return Err(bad());
    }
    let d = &fork[..total];
    let mut at = 4;
    let mut out = Vec::new();
    for _ in 0..count {
        let nl = usize::from(*d.get(at).ok_or_else(bad)?);
        let vl = usize::from(*d.get(at + 1).ok_or_else(bad)?);
        let fl = *d.get(at + 2).ok_or_else(bad)?;
        let name = d.get(at + 3..at + 3 + nl).ok_or_else(bad)?.to_vec();
        let value = d
            .get(at + 3 + nl..at + 3 + nl + vl)
            .ok_or_else(bad)?
            .to_vec();
        at += 3 + nl + vl;
        out.push(Attr {
            ns: fl & ATTR_NS_MASK,
            name,
            value,
        });
    }
    Ok(out)
}

/// A name in a leaf whose value is in remote blocks.
pub struct RemoteRef {
    pub blk: u64,
    pub len: usize,
}

/// Entries of an attribute leaf: (attr with local value or empty, remote).
pub fn parse_leaf(b: &[u8], crc: bool) -> Result<Vec<(Attr, Option<RemoteRef>)>> {
    let bad = || FsError::Corrupt("bad attribute leaf".into());
    let h = leaf_hdr(crc);
    let count = usize::from(be16(b, h - if crc { 24 } else { 20 }));
    if h + count * 8 > b.len() {
        return Err(bad());
    }
    let mut out = Vec::new();
    for i in 0..count {
        let e = h + i * 8;
        let idx = usize::from(be16(b, e + 4));
        let fl = b[e + 6];
        if fl & ATTR_INCOMPLETE != 0 {
            continue;
        }
        if fl & ATTR_LOCAL != 0 {
            let vl = usize::from(get16(b, idx).ok_or_else(bad)?);
            let nl = usize::from(*b.get(idx + 2).ok_or_else(bad)?);
            let name = b.get(idx + 3..idx + 3 + nl).ok_or_else(bad)?.to_vec();
            let value = b
                .get(idx + 3 + nl..idx + 3 + nl + vl)
                .ok_or_else(bad)?
                .to_vec();
            out.push((
                Attr {
                    ns: fl & ATTR_NS_MASK,
                    name,
                    value,
                },
                None,
            ));
        } else {
            let blk = u64::from(get32(b, idx).ok_or_else(bad)?);
            let len = get32(b, idx + 4).ok_or_else(bad)? as usize;
            let nl = usize::from(*b.get(idx + 8).ok_or_else(bad)?);
            let name = b.get(idx + 9..idx + 9 + nl).ok_or_else(bad)?.to_vec();
            if len > 1 << 16 {
                return Err(bad());
            }
            out.push((
                Attr {
                    ns: fl & ATTR_NS_MASK,
                    name,
                    value: Vec::new(),
                },
                Some(RemoteRef { blk, len }),
            ));
        }
    }
    Ok(out)
}

impl Vol {
    /// Every attribute of an inode that a user can see (parent pointers are
    /// not shown: the kernel keeps them out of the attribute list too).
    pub fn attrs(&self, ino: &Inode) -> Result<Vec<Attr>> {
        Ok(self
            .attrs_all(ino)?
            .into_iter()
            .filter(|a| a.ns & ATTR_PARENT == 0)
            .collect())
    }

    /// Every attribute of an inode, parent pointers included (what a
    /// rewrite of the fork must keep).
    pub fn attrs_all(&self, ino: &Inode) -> Result<Vec<Attr>> {
        if let Some(p) = self.attr_patch.get(&ino.ino) {
            return Ok(p.clone());
        }
        if !ino.has_attr_fork() {
            return Ok(Vec::new());
        }
        match ino.aformat() {
            FMT_LOCAL => parse_sf(ino.afork()),
            FMT_EXTENTS | FMT_BTREE => self.attrs_blocks(ino),
            f => Err(FsError::Corrupt(format!(
                "inode {}: attribute fork format {f}",
                ino.ino
            ))),
        }
    }

    fn attrs_blocks(&self, ino: &Inode) -> Result<Vec<Attr>> {
        let map = self.fork_map(ino, true)?;
        if map.is_empty() {
            return Ok(Vec::new());
        }
        let crc = self.sb.crc();
        let mut out = Vec::new();
        for (_, leaf) in self.attr_leaves(ino, &map)? {
            for (mut a, r) in parse_leaf(&leaf, crc)? {
                if let Some(r) = r {
                    a.value = self.read_remote_value(ino.ino, &map, r.blk, r.len)?;
                }
                out.push(a);
            }
        }
        Ok(out)
    }

    /// Every leaf block (dablk, bytes) of an attribute fork, in hash order.
    pub fn attr_leaves(&self, ino: &Inode, map: &[Extent]) -> Result<Vec<(u64, Vec<u8>)>> {
        let first = self.read_attr_block(map, 0, ino.ino)?;
        let node = if self.sb.crc() {
            super::dir::DA3_NODE_MAGIC
        } else {
            super::dir::DA_NODE_MAGIC
        };
        let mut at = 0u64;
        let mut b = first;
        // Leftmost leaf.
        for _ in 0..8 {
            if be16(&b, 8) != node {
                break;
            }
            let h = if self.sb.crc() { 64 } else { 16 };
            let count = usize::from(be16(&b, h - if self.sb.crc() { 8 } else { 4 }));
            if count == 0 || h + count * 8 > b.len() {
                return Err(FsError::Corrupt("bad attribute node".into()));
            }
            at = u64::from(be32(&b, h + 4));
            b = self.read_attr_block(map, at, ino.ino)?;
        }
        let leaf = if self.sb.crc() {
            ATTR3_LEAF_MAGIC
        } else {
            ATTR_LEAF_MAGIC
        };
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        loop {
            if be16(&b, 8) != leaf {
                return Err(FsError::Corrupt("bad attribute leaf".into()));
            }
            if !seen.insert(at) || seen.len() > 1 << 20 {
                return Err(FsError::Corrupt("attribute leaves loop".into()));
            }
            let forw = u64::from(be32(&b, 0));
            out.push((at, b));
            if forw == 0 {
                break;
            }
            at = forw;
            b = self.read_attr_block(map, at, ino.ino)?;
        }
        Ok(out)
    }

    pub fn read_attr_block(&self, map: &[Extent], db: u64, owner: u64) -> Result<Vec<u8>> {
        let b = self.read_fork_blocks(map, db, 1)?;
        self.check_attr_block(&b, owner, db, map)?;
        Ok(b)
    }

    /// A value kept in its own blocks.
    pub fn read_remote_value(
        &self,
        owner: u64,
        map: &[Extent],
        blk: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let space = self.sb.rmt_space();
        let nblk = len.div_ceil(space).max(1) as u64;
        let raw = self.read_fork_blocks(map, blk, nblk)?;
        if !self.sb.crc() {
            return Ok(raw[..len].to_vec());
        }
        let bs = self.sb.bs();
        let mut out = Vec::with_capacity(len);
        for (i, b) in raw.chunks(bs).enumerate() {
            let want = (len - out.len()).min(space);
            if be32(b, 0) != ATTR3_RMT_MAGIC
                || !crc_ok(b, 12)
                || be32(b, 4) as usize != out.len()
                || be32(b, 8) as usize != want
                || be64(b, 32) != owner
            {
                return Err(FsError::Corrupt(format!(
                    "inode {owner}: bad remote attribute block {}",
                    blk + i as u64
                )));
            }
            out.extend_from_slice(&b[56..56 + want]);
        }
        Ok(out)
    }
}
