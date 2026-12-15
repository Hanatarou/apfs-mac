//! APFS objects: byte helpers, the Fletcher-64 checksum of every object,
//! the object header and B-tree node parsing shared by the reader and the
//! writer. Layouts follow the Apple File System Reference.


use super::volume::NAME_HASH_MASK;
use crate::fs_core::{FsError, Result};
use std::cmp::Ordering;

pub(crate) fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub(crate) fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub(crate) fn le64(b: &[u8], o: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(v)
}
pub(crate) fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn corrupt(what: impl Into<String>) -> FsError {
    FsError::Corrupt(what.into())
}

// ---- object types and flags ----
pub(crate) const OBJ_NX_SUPERBLOCK: u32 = 0x01;
pub(crate) const OBJ_BTREE: u32 = 0x02;
pub(crate) const OBJ_BTREE_NODE: u32 = 0x03;
pub(crate) const OBJ_SPACEMAN: u32 = 0x05;
pub(crate) const OBJ_SPACEMAN_CAB: u32 = 0x06;
pub(crate) const OBJ_SPACEMAN_CIB: u32 = 0x07;
pub(crate) const OBJ_OMAP: u32 = 0x0b;
pub(crate) const OBJ_CHECKPOINT_MAP: u32 = 0x0c;
pub(crate) const OBJ_FS: u32 = 0x0d;
pub(crate) const OBJ_FSTREE: u32 = 0x0e;
pub(crate) const OBJ_BLOCKREFTREE: u32 = 0x0f;
pub(crate) const OBJ_TYPE_MASK: u32 = 0xffff;
pub(crate) const OBJ_EPHEMERAL: u32 = 0x8000_0000;
pub(crate) const OBJ_PHYSICAL: u32 = 0x4000_0000;

// ---- B-tree node flags ----
pub(crate) const BTNODE_ROOT: u16 = 0x1;
pub(crate) const BTNODE_LEAF: u16 = 0x2;
pub(crate) const BTNODE_FIXED_KV_SIZE: u16 = 0x4;
pub(crate) const BTNODE_HASHED: u16 = 0x8;
pub(crate) const BTNODE_NOHEADER: u16 = 0x10;
pub(crate) const BTOFF_INVALID: u16 = 0xffff;
/// Node header size (object header included).
pub(crate) const NODE_HEADER: usize = 0x38;
/// Size of the btree_info footer of a root node.
pub(crate) const INFO_SIZE: usize = 0x28;

/// The APFS Fletcher-64 checksum of `block[8..]`.
pub(crate) fn fletcher64(block: &[u8]) -> u64 {
    const M: u64 = 0xffff_ffff;
    let mut s1: u64 = 0;
    let mut s2: u64 = 0;
    // Folding every 1024 words keeps the sums far below overflow.
    for chunk in block[8..].chunks(4096) {
        for w in chunk.chunks_exact(4) {
            s1 += u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            s2 += s1;
        }
        s1 %= M;
        s2 %= M;
    }
    let c1 = M - ((s1 + s2) % M);
    let c2 = M - ((s1 + c1) % M);
    (c2 << 32) | c1
}

/// Whether the object in `block` carries a valid checksum.
pub(crate) fn checksum_ok(block: &[u8]) -> bool {
    block.len() >= 32 && le64(block, 0) == fletcher64(block)
}

/// Stores the checksum of the object in `block`.
pub(crate) fn set_checksum(block: &mut [u8]) {
    let c = fletcher64(block);
    put64(block, 0, c);
}

/// The object header of a block.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ObjHeader {
    pub oid: u64,
    pub xid: u64,
    pub otype: u32,
    pub subtype: u32,
}

pub(crate) fn header(b: &[u8]) -> ObjHeader {
    ObjHeader {
        oid: le64(b, 8),
        xid: le64(b, 16),
        otype: le32(b, 24),
        subtype: le32(b, 28),
    }
}

/// Writes an object header (the checksum is set later).
pub(crate) fn set_header(b: &mut [u8], oid: u64, xid: u64, otype: u32, subtype: u32) {
    put64(b, 8, oid);
    put64(b, 16, xid);
    put32(b, 24, otype);
    put32(b, 28, subtype);
}

/// A parsed B-tree node: where its keys and values are.
pub(crate) struct NodeView<'a> {
    pub raw: &'a [u8],
    pub flags: u16,
    pub level: u16,
    /// (key start, key len, value start, value len) in `raw`; a value of
    /// length 0 at offset 0 means "no value" (free queue ghosts).
    pub recs: Vec<(usize, usize, usize, usize)>,
}

impl NodeView<'_> {
    pub fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }
    pub fn is_root(&self) -> bool {
        self.flags & BTNODE_ROOT != 0
    }
    pub fn key(&self, i: usize) -> &[u8] {
        let r = self.recs[i];
        &self.raw[r.0..r.0 + r.1]
    }
    pub fn val(&self, i: usize) -> &[u8] {
        let r = self.recs[i];
        &self.raw[r.2..r.2 + r.3]
    }
    /// The child oid of an index record.
    pub fn child(&self, i: usize) -> u64 {
        let v = self.val(i);
        if v.len() >= 8 { le64(v, 0) } else { 0 }
    }
}

/// Fixed key and value sizes of the trees that use them, by object subtype:
/// (key, leaf value) bytes.
pub(crate) fn fixed_sizes(subtype: u32) -> Option<(usize, usize)> {
    match subtype {
        OBJ_OMAP => Some((16, 16)),
        0x09 => Some((16, 8)),  // free queue
        0x13 => Some((8, 16)),  // omap snapshots
        0x1f => Some((16, 16)), // file extents tree
        _ => None,
    }
}

/// Parses a B-tree node, checking every offset against the block.
pub(crate) fn parse_node(raw: &[u8]) -> Result<NodeView<'_>> {
    parse_node_with(raw, false)
}

/// Like [`parse_node`], for reading only: also accepts the nodes of sealed
/// volumes (index records that carry a child hash, nodes flagged as having
/// no header).
pub(crate) fn parse_node_ro(raw: &[u8]) -> Result<NodeView<'_>> {
    parse_node_with(raw, true)
}

fn parse_node_with(raw: &[u8], sealed: bool) -> Result<NodeView<'_>> {
    let bs = raw.len();
    if bs < NODE_HEADER + INFO_SIZE {
        return Err(corrupt("B-tree node too small"));
    }
    let h = header(raw);
    let flags = le16(raw, 0x20);
    let level = le16(raw, 0x22);
    let nkeys = le32(raw, 0x24) as usize;
    let toc_off = usize::from(le16(raw, 0x28));
    let toc_len = usize::from(le16(raw, 0x2a));
    if !sealed && flags & (BTNODE_HASHED | BTNODE_NOHEADER) != 0 {
        return Err(FsError::Unsupported(
            "B-tree nodes of a sealed volume (hashed, without header)".into(),
        ));
    }
    if (flags & BTNODE_LEAF != 0) != (level == 0) || level > 16 {
        return Err(corrupt("B-tree node level and leaf flag disagree"));
    }
    let toc = NODE_HEADER + toc_off;
    let key_area = toc + toc_len;
    let val_end = if flags & BTNODE_ROOT != 0 {
        bs - INFO_SIZE
    } else {
        bs
    };
    if key_area > val_end {
        return Err(corrupt("B-tree table of contents out of the node"));
    }
    let fixed = flags & BTNODE_FIXED_KV_SIZE != 0;
    let entry = if fixed { 4 } else { 8 };
    if nkeys * entry > toc_len {
        return Err(corrupt("B-tree node has more keys than its table holds"));
    }
    let (fk, fv) = if fixed {
        fixed_sizes(h.subtype).ok_or_else(|| corrupt("fixed-size node of an unknown tree"))?
    } else {
        (0, 0)
    };
    let mut recs = Vec::with_capacity(nkeys);
    for i in 0..nkeys {
        let e = toc + i * entry;
        let (ko, kl, vo, vl) = if fixed {
            let vl = if flags & BTNODE_LEAF != 0 { fv } else { 8 };
            (usize::from(le16(raw, e)), fk, le16(raw, e + 2), vl)
        } else {
            (
                usize::from(le16(raw, e)),
                usize::from(le16(raw, e + 2)),
                le16(raw, e + 4),
                usize::from(le16(raw, e + 6)),
            )
        };
        let ks = key_area + ko;
        if ks + kl > val_end {
            return Err(corrupt("B-tree key out of the node"));
        }
        let (vs, vl) = if vo == BTOFF_INVALID {
            (0, 0)
        } else {
            let vo = usize::from(vo);
            if vo > val_end || vo < vl || val_end - vo < key_area {
                return Err(corrupt("B-tree value out of the node"));
            }
            (val_end - vo, vl)
        };
        recs.push((ks, kl, vs, vl));
    }
    Ok(NodeView {
        raw,
        flags,
        level,
        recs,
    })
}

/// Index of the last record whose key is <= the target (`cmp(key)` says how
/// the record key compares with the target), or None if all are greater.
pub(crate) fn last_le(node: &NodeView<'_>, cmp: &dyn Fn(&[u8]) -> Ordering) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, node.recs.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if cmp(node.key(mid)) == Ordering::Greater {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo.checked_sub(1)
}

// ---- keys ----

/// Record types of the file-system tree.
pub(crate) const T_SNAP_METADATA: u8 = 1;
pub(crate) const T_EXTENT: u8 = 2;
pub(crate) const T_INODE: u8 = 3;
pub(crate) const T_XATTR: u8 = 4;
pub(crate) const T_SIBLING_LINK: u8 = 5;
pub(crate) const T_DSTREAM_ID: u8 = 6;
pub(crate) const T_FILE_EXTENT: u8 = 8;
pub(crate) const T_DIR_REC: u8 = 9;
pub(crate) const T_DIR_STATS: u8 = 10;
pub(crate) const T_SNAP_NAME: u8 = 11;
pub(crate) const T_SIBLING_MAP: u8 = 12;
pub(crate) const T_FILE_INFO: u8 = 13;

pub(crate) const OBJ_ID_MASK: u64 = 0x0fff_ffff_ffff_ffff;

/// The (object id, record type) of a catalog key.
pub(crate) fn key_head(k: &[u8]) -> (u64, u8) {
    if k.len() < 8 {
        return (0, 0);
    }
    let v = le64(k, 0);
    (v & OBJ_ID_MASK, (v >> 60) as u8)
}

pub(crate) fn key_bytes(id: u64, typ: u8) -> Vec<u8> {
    ((id & OBJ_ID_MASK) | (u64::from(typ) << 60))
        .to_le_bytes()
        .to_vec()
}

/// The part of a NUL terminated name stored in a key, without the NUL.
fn cname(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(p) => &b[..p],
        None => b,
    }
}

/// Compares two catalog (file-system tree) keys the way APFS orders them:
/// object id, type, then the type's number (hash, offset, sibling id) and
/// name (plain byte order).
pub(crate) fn cat_cmp(a: &[u8], b: &[u8], hashed: bool) -> Ordering {
    let (ia, ta) = key_head(a);
    let (ib, tb) = key_head(b);
    ia.cmp(&ib).then(ta.cmp(&tb)).then_with(|| match ta {
        T_DIR_REC => {
            if hashed {
                let ha = if a.len() >= 12 {
                    le32(a, 8) & NAME_HASH_MASK
                } else {
                    0
                };
                let hb = if b.len() >= 12 {
                    le32(b, 8) & NAME_HASH_MASK
                } else {
                    0
                };
                ha.cmp(&hb).then_with(|| {
                    cname(a.get(12..).unwrap_or(&[])).cmp(cname(b.get(12..).unwrap_or(&[])))
                })
            } else {
                cname(a.get(10..).unwrap_or(&[])).cmp(cname(b.get(10..).unwrap_or(&[])))
            }
        }
        T_XATTR | T_SNAP_NAME => {
            cname(a.get(10..).unwrap_or(&[])).cmp(cname(b.get(10..).unwrap_or(&[])))
        }
        T_FILE_EXTENT | T_SIBLING_LINK | T_FILE_INFO => {
            let na = if a.len() >= 16 { le64(a, 8) } else { 0 };
            let nb = if b.len() >= 16 { le64(b, 8) } else { 0 };
            na.cmp(&nb)
        }
        _ => Ordering::Equal,
    })
}

/// Compares two object map keys (oid, xid).
pub(crate) fn omap_cmp(a: &[u8], b: &[u8]) -> Ordering {
    le64(a, 0)
        .cmp(&le64(b, 0))
        .then(le64(a, 8).cmp(&le64(b, 8)))
}

/// Compares two extent reference keys (physical address and type).
pub(crate) fn extref_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let (ia, ta) = key_head(a);
    let (ib, tb) = key_head(b);
    ia.cmp(&ib).then(ta.cmp(&tb))
}

/// Formats a 16 byte UUID.
pub(crate) fn uuid_str(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher_round_trip() {
        let mut b = vec![0u8; 4096];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i * 7 + 3) as u8;
        }
        set_checksum(&mut b);
        assert!(checksum_ok(&b));
        b[100] ^= 1;
        assert!(!checksum_ok(&b));
    }

    #[test]
    fn catalog_key_order() {
        let mut a = key_bytes(5, T_FILE_EXTENT);
        a.extend_from_slice(&10u64.to_le_bytes());
        let mut b = key_bytes(5, T_FILE_EXTENT);
        b.extend_from_slice(&4096u64.to_le_bytes());
        assert_eq!(cat_cmp(&a, &b, true), Ordering::Less);
        assert_eq!(cat_cmp(&key_bytes(5, T_INODE), &a, true), Ordering::Less);
        assert_eq!(cat_cmp(&key_bytes(6, T_INODE), &a, true), Ordering::Greater);
    }
}
