//! Copy-on-write B-trees for the writer: nodes are loaded from disk on
//! demand, changed in memory, split when they overflow and dropped when they
//! empty; at commit every changed node is written to a new block, from the
//! leaves up. Index keys always equal the first key of their child.

#![allow(clippy::type_complexity, clippy::needless_range_loop)]

use super::obj::*;
use crate::fs_core::{FsError, Result};
use std::cmp::Ordering;

/// Which tree: decides key order, node layout and object subtype.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Omap,
    Catalog { hashed: bool },
    ExtentRef,
}

impl Kind {
    pub fn cmp(self, a: &[u8], b: &[u8]) -> Ordering {
        match self {
            Kind::Omap => omap_cmp(a, b),
            Kind::Catalog { hashed } => cat_cmp(a, b, hashed),
            Kind::ExtentRef => extref_cmp(a, b),
        }
    }
    fn subtype(self) -> u32 {
        match self {
            Kind::Omap => OBJ_OMAP,
            Kind::Catalog { .. } => OBJ_FSTREE,
            Kind::ExtentRef => OBJ_BLOCKREFTREE,
        }
    }
    fn fixed(self) -> bool {
        self == Kind::Omap
    }
    /// Virtual trees name their nodes by object id through an object map.
    pub fn is_virtual(self) -> bool {
        matches!(self, Kind::Catalog { .. })
    }
}

#[derive(Clone, Copy, Debug)]
enum Child {
    Disk(u64),
    Mem(usize),
}

struct Node {
    level: u16,
    keys: Vec<Vec<u8>>,
    vals: Vec<Vec<u8>>,
    /// Children of an index node (parallel to keys).
    kids: Vec<Child>,
    /// (object id, block) of the version on disk, if any.
    orig: Option<(u64, u64)>,
    dirty: bool,
}

/// Reads a node: maps an object id to its block contents.
pub(crate) type NodeReader<'a> = dyn Fn(u64) -> Result<(u64, Vec<u8>)> + 'a;

/// What a commit of the tree did.
pub(crate) struct Flushed {
    /// New root object id.
    pub root: u64,
    /// Blocks of node versions replaced or dropped: (oid, block).
    pub freed: Vec<(u64, u64)>,
    /// New object map entries of a virtual tree: (oid, block).
    pub mapped: Vec<(u64, u64)>,
    /// Object ids of virtual nodes that no longer exist.
    pub unmapped: Vec<u64>,
}

/// Longest range one call may gather in memory.
pub const MAX_RANGE: usize = 1 << 20;

pub(crate) struct MemTree {
    pub kind: Kind,
    bs: usize,
    nodes: Vec<Node>,
    root: usize,
    /// btree_info of the root, updated at commit.
    info: [u8; INFO_SIZE],
    key_count: u64,
    node_count: u64,
    /// Blocks of nodes dropped or replaced so far.
    freed: Vec<(u64, u64)>,
    unmapped: Vec<u64>,
    /// Records changed.
    pub changed: bool,
    pub max_key: u32,
    pub max_val: u32,
}

fn too_deep() -> FsError {
    corrupt("B-tree too deep")
}

impl MemTree {
    /// Opens the tree whose root is `root` (an object id read by `rd`).
    pub fn open(kind: Kind, bs: usize, root: u64, rd: &NodeReader<'_>) -> Result<MemTree> {
        let (paddr, raw) = rd(root)?;
        let n = parse_node(&raw)?;
        if !n.is_root() {
            return Err(corrupt("tree root not flagged as root"));
        }
        let mut info = [0u8; INFO_SIZE];
        info.copy_from_slice(&raw[bs - INFO_SIZE..]);
        let mut t = MemTree {
            kind,
            bs,
            nodes: Vec::new(),
            root: 0,
            info,
            key_count: le64(&info, 0x18),
            node_count: le64(&info, 0x20),
            freed: Vec::new(),
            unmapped: Vec::new(),
            changed: false,
            max_key: le32(&info, 0x10),
            max_val: le32(&info, 0x14),
        };
        t.root = t.add_parsed(root, paddr, &raw)?;
        Ok(t)
    }

    fn add_parsed(&mut self, oid: u64, paddr: u64, raw: &[u8]) -> Result<usize> {
        let n = parse_node(raw)?;
        if n.level > 0 && n.recs.is_empty() {
            return Err(corrupt("B-tree index node without children"));
        }
        if header(raw).subtype != self.kind.subtype() {
            return Err(corrupt("B-tree node of the wrong tree"));
        }
        let mut node = Node {
            level: n.level,
            keys: Vec::with_capacity(n.recs.len()),
            vals: Vec::new(),
            kids: Vec::new(),
            orig: Some((oid, paddr)),
            dirty: false,
        };
        for i in 0..n.recs.len() {
            node.keys.push(n.key(i).to_vec());
            if n.is_leaf() {
                node.vals.push(n.val(i).to_vec());
            } else {
                node.kids.push(Child::Disk(n.child(i)));
            }
        }
        self.nodes.push(node);
        Ok(self.nodes.len() - 1)
    }

    fn child(&mut self, at: usize, i: usize, rd: &NodeReader<'_>) -> Result<usize> {
        match self.nodes[at].kids[i] {
            Child::Mem(x) => Ok(x),
            Child::Disk(oid) => {
                let (paddr, raw) = rd(oid)?;
                let x = self.add_parsed(oid, paddr, &raw)?;
                if self.nodes[x].level + 1 != self.nodes[at].level {
                    return Err(corrupt("B-tree levels disagree"));
                }
                self.nodes[at].kids[i] = Child::Mem(x);
                Ok(x)
            }
        }
    }

    /// Index of the last key <= target in a node (None if all greater).
    fn pos_le(&self, at: usize, key: &[u8]) -> Option<usize> {
        let keys = &self.nodes[at].keys;
        let p = keys.partition_point(|k| self.kind.cmp(k, key) != Ordering::Greater);
        p.checked_sub(1)
    }

    /// The path from the root to the leaf where `key` belongs:
    /// (node, index taken) per level.
    fn path(&mut self, key: &[u8], rd: &NodeReader<'_>) -> Result<Vec<(usize, usize)>> {
        let mut path = Vec::new();
        let mut at = self.root;
        for _ in 0..16 {
            if self.nodes[at].level == 0 {
                path.push((at, 0));
                return Ok(path);
            }
            if self.nodes[at].keys.is_empty() {
                return Err(corrupt("empty index node"));
            }
            let i = self.pos_le(at, key).unwrap_or(0);
            path.push((at, i));
            at = self.child(at, i, rd)?;
        }
        Err(too_deep())
    }

    /// The value stored under exactly `key`.
    pub fn get(&mut self, key: &[u8], rd: &NodeReader<'_>) -> Result<Option<Vec<u8>>> {
        let path = self.path(key, rd)?;
        let leaf = path.last().map(|p| p.0).unwrap_or(self.root);
        let n = &self.nodes[leaf];
        let p = n
            .keys
            .partition_point(|k| self.kind.cmp(k, key) == Ordering::Less);
        if p < n.keys.len() && self.kind.cmp(&n.keys[p], key) == Ordering::Equal {
            return Ok(Some(n.vals[p].clone()));
        }
        Ok(None)
    }

    /// The last record with a key <= `key`.
    pub fn get_le(
        &mut self,
        key: &[u8],
        rd: &NodeReader<'_>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let path = self.path(key, rd)?;
        let leaf = path.last().map(|p| p.0).unwrap_or(self.root);
        if let Some(i) = self.pos_le(leaf, key) {
            let n = &self.nodes[leaf];
            return Ok(Some((n.keys[i].clone(), n.vals[i].clone())));
        }
        // Everything in this leaf is greater: the answer is the last record
        // of the previous leaf, if any.
        for depth in (0..path.len().saturating_sub(1)).rev() {
            let (at, i) = path[depth];
            if i > 0 {
                let mut x = self.child(at, i - 1, rd)?;
                while self.nodes[x].level > 0 {
                    let last = self.nodes[x].kids.len() - 1;
                    x = self.child(x, last, rd)?;
                }
                let n = &self.nodes[x];
                return Ok(n
                    .keys
                    .last()
                    .map(|k| (k.clone(), n.vals[n.vals.len() - 1].clone())));
            }
        }
        Ok(None)
    }

    /// The first record with a key >= `key` (> when `after`).
    pub fn next(
        &mut self,
        key: &[u8],
        after: bool,
        rd: &NodeReader<'_>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let path = self.path(key, rd)?;
        let kind = self.kind;
        let pass = |k: &[u8]| {
            let o = kind.cmp(k, key);
            if after {
                o == Ordering::Greater
            } else {
                o != Ordering::Less
            }
        };
        let leaf = path.last().map(|p| p.0).unwrap_or(self.root);
        if let Some(p) = self.nodes[leaf].keys.iter().position(|k| pass(k)) {
            let n = &self.nodes[leaf];
            return Ok(Some((n.keys[p].clone(), n.vals[p].clone())));
        }
        // Climb to the first ancestor with a next child, then go down left.
        for depth in (0..path.len().saturating_sub(1)).rev() {
            let (at, i) = path[depth];
            if i + 1 < self.nodes[at].kids.len() {
                let mut x = self.child(at, i + 1, rd)?;
                while self.nodes[x].level > 0 {
                    x = self.child(x, 0, rd)?;
                }
                let n = &self.nodes[x];
                return Ok(n
                    .keys
                    .iter()
                    .position(|k| pass(k))
                    .map(|p| (n.keys[p].clone(), n.vals[p].clone())));
            }
        }
        Ok(None)
    }

    /// Records with keys in [from, ...) while `keep(key)` holds; a range
    /// longer than `MAX_RANGE` is refused.
    pub fn range(
        &mut self,
        from: &[u8],
        keep: &dyn Fn(&[u8]) -> bool,
        rd: &NodeReader<'_>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut cur = self.next(from, false, rd)?;
        while let Some((k, v)) = cur {
            if !keep(&k) {
                break;
            }
            if out.len() >= MAX_RANGE {
                return Err(corrupt("B-tree range too long"));
            }
            cur = self.next(&k, true, rd)?;
            out.push((k, v));
        }
        Ok(out)
    }

    /// The first `max` records of the range (a batch, for callers that
    /// consume it and come back for the rest).
    pub fn range_limit(
        &mut self,
        from: &[u8],
        keep: &dyn Fn(&[u8]) -> bool,
        max: usize,
        rd: &NodeReader<'_>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut cur = self.next(from, false, rd)?;
        while let Some((k, v)) = cur {
            if out.len() >= max || !keep(&k) {
                break;
            }
            cur = self.next(&k, true, rd)?;
            out.push((k, v));
        }
        Ok(out)
    }

    fn touch_path(&mut self, path: &[(usize, usize)]) {
        for &(at, _) in path {
            self.nodes[at].dirty = true;
        }
    }

    /// Inserts or replaces a record.
    pub fn put(&mut self, key: Vec<u8>, val: Vec<u8>, rd: &NodeReader<'_>) -> Result<()> {
        let path = self.path(&key, rd)?;
        self.touch_path(&path);
        self.changed = true;
        self.max_key = self.max_key.max(key.len() as u32);
        self.max_val = self.max_val.max(val.len() as u32);
        let leaf = path.last().map(|p| p.0).unwrap_or(self.root);
        let kind = self.kind;
        let n = &mut self.nodes[leaf];
        let p = n
            .keys
            .partition_point(|k| kind.cmp(k, &key) == Ordering::Less);
        if p < n.keys.len() && kind.cmp(&n.keys[p], &key) == Ordering::Equal {
            n.keys[p] = key;
            n.vals[p] = val;
        } else {
            n.keys.insert(p, key);
            n.vals.insert(p, val);
            self.key_count += 1;
        }
        self.fix_keys(&path);
        self.split_path(&path)
    }

    /// Removes a record; returns whether it existed.
    pub fn remove(&mut self, key: &[u8], rd: &NodeReader<'_>) -> Result<bool> {
        let path = self.path(key, rd)?;
        let leaf = path.last().map(|p| p.0).unwrap_or(self.root);
        let kind = self.kind;
        let n = &self.nodes[leaf];
        let p = n
            .keys
            .partition_point(|k| kind.cmp(k, key) == Ordering::Less);
        if p >= n.keys.len() || kind.cmp(&n.keys[p], key) != Ordering::Equal {
            return Ok(false);
        }
        self.touch_path(&path);
        self.changed = true;
        let n = &mut self.nodes[leaf];
        n.keys.remove(p);
        n.vals.remove(p);
        self.key_count -= 1;
        // Drop emptied nodes upwards.
        let mut d = path.len() - 1;
        while d > 0 && self.nodes[path[d].0].keys.is_empty() {
            let gone = path[d].0;
            self.drop_node(gone);
            let (parent, i) = path[d - 1];
            self.nodes[parent].keys.remove(i);
            self.nodes[parent].kids.remove(i);
            d -= 1;
        }
        self.fix_keys(&path[..=d]);
        self.collapse_root(rd)?;
        Ok(true)
    }

    fn drop_node(&mut self, at: usize) {
        if let Some((oid, paddr)) = self.nodes[at].orig.take() {
            self.freed.push((oid, paddr));
            if self.kind.is_virtual() {
                self.unmapped.push(oid);
            }
        }
        self.node_count -= 1;
        self.nodes[at].keys.clear();
        self.nodes[at].kids.clear();
        self.nodes[at].vals.clear();
        self.nodes[at].dirty = false;
    }

    /// An index root with one child gives way to that child.
    fn collapse_root(&mut self, rd: &NodeReader<'_>) -> Result<()> {
        if self.nodes[self.root].level > 0 && self.nodes[self.root].kids.is_empty() {
            let r = self.root;
            self.nodes[r].level = 0;
            self.nodes[r].dirty = true;
        }
        while self.nodes[self.root].level > 0 && self.nodes[self.root].kids.len() == 1 {
            let child = self.child(self.root, 0, rd)?;
            if !self.fits(child, true) {
                break;
            }
            let old = self.root;
            self.drop_node(old);
            self.root = child;
            self.nodes[child].dirty = true;
        }
        Ok(())
    }

    /// Makes index keys along a path equal the first key of their child.
    fn fix_keys(&mut self, path: &[(usize, usize)]) {
        for d in (0..path.len().saturating_sub(1)).rev() {
            let (at, i) = path[d];
            let child = path[d + 1].0;
            if let Some(first) = self.nodes[child].keys.first().cloned()
                && i < self.nodes[at].keys.len()
            {
                self.nodes[at].keys[i] = first;
            }
        }
    }

    /// Bytes a record takes in a node (its table entry counted for
    /// variable-size trees, whose table grows with the records).
    fn rec_size(&self, at: usize, i: usize) -> usize {
        let n = &self.nodes[at];
        if self.kind.fixed() {
            16 + if n.level == 0 { 16 } else { 8 }
        } else {
            8 + n.keys[i].len() + if n.level == 0 { n.vals[i].len() } else { 8 }
        }
    }

    /// Bytes of the table of contents of a node with `n` records.
    fn toc_len(&self, level: u16, n: usize) -> usize {
        if self.kind.fixed() {
            // Fixed-size trees preallocate the whole table.
            let kv = 16 + if level == 0 { 16 } else { 8 };
            (self.bs - NODE_HEADER) / (kv + 4) * 4
        } else {
            n.div_ceil(8).max(1) * 64
        }
    }

    /// Room for records in a node.
    fn capacity(&self, level: u16, root: bool) -> usize {
        let base = self.bs - NODE_HEADER - if root { INFO_SIZE } else { 0 };
        if self.kind.fixed() {
            base - self.toc_len(level, 0)
        } else {
            base
        }
    }

    /// Bytes the records of a node need, its table rounding included.
    fn used(&self, at: usize) -> usize {
        let n = &self.nodes[at];
        let recs: usize = (0..n.keys.len()).map(|i| self.rec_size(at, i)).sum();
        if self.kind.fixed() {
            recs
        } else {
            recs - 8 * n.keys.len() + self.toc_len(n.level, n.keys.len())
        }
    }

    fn fits(&self, at: usize, root: bool) -> bool {
        self.used(at) <= self.capacity(self.nodes[at].level, root)
    }

    /// Splits overflowing nodes along a path, bottom up.
    fn split_path(&mut self, path: &[(usize, usize)]) -> Result<()> {
        for d in (0..path.len()).rev() {
            let at = path[d].0;
            let is_root = at == self.root;
            if self.fits(at, is_root) {
                continue;
            }
            let parts = self.split_node(at);
            if is_root {
                let level = self.nodes[at].level + 1;
                if level > 12 {
                    return Err(too_deep());
                }
                let mut keys = Vec::new();
                let mut kids = Vec::new();
                for &p in std::iter::once(&at).chain(parts.iter()) {
                    keys.push(self.nodes[p].keys[0].clone());
                    kids.push(Child::Mem(p));
                }
                self.nodes.push(Node {
                    level,
                    keys,
                    vals: Vec::new(),
                    kids,
                    orig: None,
                    dirty: true,
                });
                self.node_count += 1;
                self.root = self.nodes.len() - 1;
                // The new root may itself overflow (huge fan-out): check it.
                let r = self.root;
                self.split_path(&[(r, 0)])?;
            } else {
                let (parent, i) = path[d - 1];
                for (j, &p) in parts.iter().enumerate() {
                    let k = self.nodes[p].keys[0].clone();
                    self.nodes[parent].keys.insert(i + 1 + j, k);
                    self.nodes[parent].kids.insert(i + 1 + j, Child::Mem(p));
                }
            }
        }
        Ok(())
    }

    /// Moves the tail of an overflowing node into new nodes so each fits;
    /// returns the new nodes in order.
    fn split_node(&mut self, at: usize) -> Vec<usize> {
        let level = self.nodes[at].level;
        // Variable tables grow by 8 entries: keep that much slack.
        let slack = if self.kind.fixed() { 0 } else { 64 };
        let cap = self.capacity(level, false) - slack;
        let n = self.nodes[at].keys.len();
        let total: usize = (0..n).map(|i| self.rec_size(at, i)).sum();
        let pieces = total.div_ceil(cap).max(2);
        let target = total.div_ceil(pieces);
        // Cut points: fill each piece up to `target` bytes (<= capacity).
        let mut cuts = Vec::new();
        let mut acc = 0;
        for i in 0..n {
            let s = self.rec_size(at, i);
            if acc + s > target && acc > 0 {
                cuts.push(i);
                acc = 0;
            }
            acc += s;
        }
        let mut out = Vec::new();
        for &c in cuts.iter().rev() {
            let node = &mut self.nodes[at];
            let keys = node.keys.split_off(c);
            let vals = if node.level == 0 {
                node.vals.split_off(c)
            } else {
                Vec::new()
            };
            let kids = if node.level > 0 {
                node.kids.split_off(c)
            } else {
                Vec::new()
            };
            let level = node.level;
            self.nodes.push(Node {
                level,
                keys,
                vals,
                kids,
                orig: None,
                dirty: true,
            });
            self.node_count += 1;
            out.push(self.nodes.len() - 1);
        }
        out.reverse();
        out
    }

    /// Writes every changed node to a new block. `alloc` gives a block for
    /// each node, `new_oid` an object id for new nodes of a virtual tree,
    /// and `write` stores a finished node (block, bytes without checksum).
    pub fn flush(
        &mut self,
        xid: u64,
        alloc: &mut dyn FnMut() -> Result<u64>,
        new_oid: &mut dyn FnMut() -> u64,
        write: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<Flushed> {
        let mut mapped = Vec::new();
        let root = self.root;
        let r = self.flush_node(root, xid, alloc, new_oid, write, &mut mapped)?;
        self.changed = false;
        Ok(Flushed {
            root: r,
            freed: std::mem::take(&mut self.freed),
            mapped,
            unmapped: std::mem::take(&mut self.unmapped),
        })
    }

    /// The object id a node has after the commit (writing it if changed).
    fn flush_node(
        &mut self,
        at: usize,
        xid: u64,
        alloc: &mut dyn FnMut() -> Result<u64>,
        new_oid: &mut dyn FnMut() -> u64,
        write: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
        mapped: &mut Vec<(u64, u64)>,
    ) -> Result<u64> {
        if !self.nodes[at].dirty {
            return Ok(self.nodes[at].orig.map_or(0, |o| o.0));
        }
        let mut kid_oids = Vec::new();
        for i in 0..self.nodes[at].kids.len() {
            let oid = match self.nodes[at].kids[i] {
                Child::Disk(oid) => oid,
                Child::Mem(x) => self.flush_node(x, xid, alloc, new_oid, write, mapped)?,
            };
            kid_oids.push(oid);
        }
        let paddr = alloc()?;
        let oid = if self.kind.is_virtual() {
            match self.nodes[at].orig {
                Some((oid, _)) => oid,
                None => new_oid(),
            }
        } else {
            paddr
        };
        if let Some(old) = self.nodes[at].orig {
            self.freed.push(old);
        }
        if self.kind.is_virtual() {
            mapped.push((oid, paddr));
        }
        let raw = self.serialize(at, oid, xid, &kid_oids);
        write(paddr, raw)?;
        let n = &mut self.nodes[at];
        n.orig = Some((oid, paddr));
        n.dirty = false;
        for (i, k) in n.kids.iter_mut().enumerate() {
            *k = Child::Disk(kid_oids[i]);
        }
        Ok(oid)
    }

    fn serialize(&self, at: usize, oid: u64, xid: u64, kids: &[u64]) -> Vec<u8> {
        let bs = self.bs;
        let n = &self.nodes[at];
        let is_root = at == self.root;
        let leaf = n.level == 0;
        let fixed = self.kind.fixed();
        let mut b = vec![0u8; bs];
        let otype = (OBJ_PHYSICAL * u32::from(!self.kind.is_virtual()))
            | if is_root { OBJ_BTREE } else { OBJ_BTREE_NODE };
        set_header(&mut b, oid, xid, otype, self.kind.subtype());
        let mut flags = 0u16;
        if is_root {
            flags |= BTNODE_ROOT;
        }
        if leaf {
            flags |= BTNODE_LEAF;
        }
        if fixed {
            flags |= BTNODE_FIXED_KV_SIZE;
        }
        put16(&mut b, 0x20, flags);
        put16(&mut b, 0x22, n.level);
        put32(&mut b, 0x24, n.keys.len() as u32);
        let entry = if fixed { 4 } else { 8 };
        let toc_len = self.toc_len(n.level, n.keys.len());
        debug_assert!(n.keys.len() * entry <= toc_len);
        let key_area = NODE_HEADER + toc_len;
        let val_end = if is_root { bs - INFO_SIZE } else { bs };
        let mut koff = 0usize;
        let mut voff = 0usize;
        for i in 0..n.keys.len() {
            let k = &n.keys[i];
            let kid;
            let v: &[u8] = if leaf {
                &n.vals[i]
            } else {
                kid = kids[i].to_le_bytes();
                &kid
            };
            b[key_area + koff..key_area + koff + k.len()].copy_from_slice(k);
            voff += v.len();
            b[val_end - voff..val_end - voff + v.len()].copy_from_slice(v);
            let e = NODE_HEADER + i * entry;
            if fixed {
                put16(&mut b, e, koff as u16);
                put16(&mut b, e + 2, voff as u16);
            } else {
                put16(&mut b, e, koff as u16);
                put16(&mut b, e + 2, k.len() as u16);
                put16(&mut b, e + 4, voff as u16);
                put16(&mut b, e + 6, v.len() as u16);
            }
            koff += k.len();
        }
        put16(&mut b, 0x28, 0);
        put16(&mut b, 0x2a, toc_len as u16);
        put16(&mut b, 0x2c, koff as u16);
        put16(&mut b, 0x2e, (val_end - voff - key_area - koff) as u16);
        put16(&mut b, 0x30, BTOFF_INVALID);
        put16(&mut b, 0x32, 0);
        put16(&mut b, 0x34, BTOFF_INVALID);
        put16(&mut b, 0x36, 0);
        if is_root {
            let mut info = self.info;
            put32(&mut info, 4, bs as u32);
            if !fixed {
                put32(&mut info, 0x10, self.max_key);
                put32(&mut info, 0x14, self.max_val);
            } else if self.key_count > 0 {
                put32(&mut info, 0x10, 16);
                put32(&mut info, 0x14, 16);
            }
            put64(&mut info, 0x18, self.key_count);
            put64(&mut info, 0x20, self.node_count);
            b[bs - INFO_SIZE..].copy_from_slice(&info);
        }
        b
    }
}
