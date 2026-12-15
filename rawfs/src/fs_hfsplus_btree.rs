//! HFS+ B-trees (catalog, extents overflow, attributes): reading, and
//! changing them with the exact bookkeeping fsck_hfs checks — sorted
//! records, index keys equal to the first key of each child, sibling links
//! on every level, the header counts (depth, root, leaf records, first and
//! last leaf, total and free nodes), the node map (in the header node and
//! in map nodes) and zero-filled free nodes.
//!
//! A change rebuilds each node it touches from its list of records. A node
//! that no longer holds them is split in two; a node left empty is freed;
//! a node that fits into its left sibling together with it is merged into
//! it; a root index node with a single child is removed.

use std::cmp::Ordering;

use crate::fs_core::{FsError, Result};
use crate::fs_hfsplus::format::{ForkData, be16, be32, put16, put32};
use crate::fs_hfsplus::unicode as uni;

pub const KIND_LEAF: i8 = -1;
pub const KIND_INDEX: i8 = 0;
pub const KIND_HEADER: i8 = 1;
pub const KIND_MAP: i8 = 2;

const BIG_KEYS: u32 = 2;
const VARIABLE_INDEX_KEYS: u32 = 4;

/// Compare type of HFSX catalogs (binary names).
pub const COMPARE_BINARY: u8 = 0xBC;
/// The key compare of HFSX volumes that ignore case.
pub const COMPARE_CASE_INSENSITIVE: u8 = 0xCF;

/// Volume-relative access to the blocks of the volume.
pub trait Io {
    fn read(&self, off: u64, buf: &mut [u8]) -> Result<()>;
    fn write(&self, off: u64, buf: &[u8]) -> Result<()>;
    fn block_size(&self) -> u64;
}

/// One run of a file: `count` blocks from file block `file` at volume
/// block `phys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub file: u64,
    pub phys: u64,
    pub count: u64,
}

/// Maps a byte range of a file onto the volume and reads or writes it.
pub fn file_io(
    runs: &[Run],
    bs: u64,
    off: u64,
    len: usize,
    mut f: impl FnMut(u64, usize, usize) -> Result<()>,
) -> Result<()> {
    let mut done = 0usize;
    while done < len {
        let pos = off + done as u64;
        let fb = pos / bs;
        let run = runs
            .iter()
            .find(|r| fb >= r.file && fb < r.file + r.count)
            .ok_or_else(|| FsError::Corrupt(format!("file block {fb} is not mapped")))?;
        let run_end = (run.file + run.count) * bs;
        let n = ((run_end - pos) as usize).min(len - done);
        let phys = (run.phys + (fb - run.file)) * bs + pos % bs;
        f(phys, done, n)?;
        done += n;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeKind {
    Catalog,
    Extents,
    Attributes,
}

/// The header record of a B-tree.
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub depth: u16,
    pub root: u32,
    pub leaf_records: u32,
    pub first_leaf: u32,
    pub last_leaf: u32,
    pub node_size: u16,
    pub max_key_len: u16,
    pub total_nodes: u32,
    pub free_nodes: u32,
    pub clump_size: u32,
    pub btree_type: u8,
    pub compare_type: u8,
    pub attributes: u32,
}

impl Header {
    fn parse(b: &[u8]) -> Header {
        Header {
            depth: be16(b, 0),
            root: be32(b, 2),
            leaf_records: be32(b, 6),
            first_leaf: be32(b, 10),
            last_leaf: be32(b, 14),
            node_size: be16(b, 18),
            max_key_len: be16(b, 20),
            total_nodes: be32(b, 22),
            free_nodes: be32(b, 26),
            clump_size: be32(b, 32),
            btree_type: b[36],
            compare_type: b[37],
            attributes: be32(b, 38),
        }
    }

    fn store(&self, b: &mut [u8]) {
        put16(b, 0, self.depth);
        put32(b, 2, self.root);
        put32(b, 6, self.leaf_records);
        put32(b, 10, self.first_leaf);
        put32(b, 14, self.last_leaf);
        put16(b, 18, self.node_size);
        put16(b, 20, self.max_key_len);
        put32(b, 22, self.total_nodes);
        put32(b, 26, self.free_nodes);
        put32(b, 32, self.clump_size);
        b[36] = self.btree_type;
        b[37] = self.compare_type;
        put32(b, 38, self.attributes);
    }
}

/// A node, parsed.
#[derive(Debug, Clone)]
pub struct Node {
    pub flink: u32,
    pub blink: u32,
    pub kind: i8,
    pub height: u8,
    pub records: Vec<Vec<u8>>,
}

impl Node {
    /// Parses and checks a node.
    pub fn parse(b: &[u8], n: u32) -> Result<Node> {
        let size = b.len();
        let count = be16(b, 10) as usize;
        let bad = |what: &str| FsError::Corrupt(format!("B-tree node {n}: {what}"));
        if 14 + 2 * (count + 1) > size {
            return Err(bad("too many records"));
        }
        let off = |i: usize| be16(b, size - 2 * (i + 1)) as usize;
        let mut records = Vec::with_capacity(count);
        let mut prev = 14;
        if count > 0 && off(0) != 14 {
            return Err(bad("first record offset"));
        }
        for i in 0..count {
            let (s, e) = (off(i), off(i + 1));
            if s < prev || e < s || e > size - 2 * (count + 1) {
                return Err(bad("record offsets"));
            }
            records.push(b[s..e].to_vec());
            prev = e;
        }
        Ok(Node {
            flink: be32(b, 0),
            blink: be32(b, 4),
            kind: b[8] as i8,
            height: b[9],
            records,
        })
    }

    pub fn used(records: &[Vec<u8>]) -> usize {
        14 + records.iter().map(|r| r.len()).sum::<usize>() + 2 * (records.len() + 1)
    }

    pub fn encode(&self, size: usize) -> Option<Vec<u8>> {
        if Node::used(&self.records) > size {
            return None;
        }
        let mut b = vec![0u8; size];
        put32(&mut b, 0, self.flink);
        put32(&mut b, 4, self.blink);
        b[8] = self.kind as u8;
        b[9] = self.height;
        put16(&mut b, 10, self.records.len() as u16);
        let mut at = 14;
        for (i, r) in self.records.iter().enumerate() {
            put16(&mut b, size - 2 * (i + 1), at as u16);
            b[at..at + r.len()].copy_from_slice(r);
            at += r.len();
        }
        put16(&mut b, size - 2 * (self.records.len() + 1), at as u16);
        Some(b)
    }
}

/// Length of the key at the start of a record (with its length field).
pub fn key_len(rec: &[u8]) -> Result<usize> {
    if rec.len() < 2 {
        return Err(FsError::Corrupt("B-tree record without a key".into()));
    }
    let n = be16(rec, 0) as usize + 2;
    if n > rec.len() {
        return Err(FsError::Corrupt("B-tree key longer than its record".into()));
    }
    Ok(n)
}

/// Child pointer of an index record.
fn child_of(rec: &[u8]) -> Result<u32> {
    let k = key_len(rec)?;
    if rec.len() < k + 4 {
        return Err(FsError::Corrupt("index record without a child".into()));
    }
    Ok(be32(rec, k))
}

/// A B-tree: its file and its header.
#[derive(Debug, Clone)]
pub struct Tree {
    pub kind: TreeKind,
    pub file_id: u32,
    pub fork: ForkData,
    pub runs: Vec<Run>,
    pub header: Header,
    pub binary: bool,
    /// Whether the header was changed by the operation in progress.
    pub dirty: bool,
}

/// What a change below a node reports to its parent.
struct Outcome {
    /// The first key of the node, `None` when the node was freed.
    first: Option<Vec<u8>>,
    /// A new right sibling made by a split, with its first key.
    split: Option<(u32, Vec<u8>)>,
}

/// The change made at a leaf.
#[derive(Clone, Copy)]
enum Op<'a> {
    Insert(&'a [u8]),
    Replace(&'a [u8]),
    Delete,
}

/// Grows a tree's file by at least `bytes` (more nodes): the caller
/// allocates the blocks and appends them to `tree.runs` / `tree.fork`.
pub type Grow<'a> = dyn FnMut(&mut Tree, u64) -> Result<()> + 'a;

impl Tree {
    /// Opens a tree from its fork (with every run already resolved).
    pub fn open(
        io: &dyn Io,
        kind: TreeKind,
        file_id: u32,
        fork: ForkData,
        runs: Vec<Run>,
    ) -> Result<Tree> {
        let mut t = Tree {
            kind,
            file_id,
            fork,
            runs,
            header: Header::default(),
            binary: false,
            dirty: false,
        };
        let mut first = vec![0u8; 512];
        t.read_raw(io, 0, &mut first)?;
        let node_size = be16(&first, 14 + 18) as usize;
        if !(512..=32768).contains(&node_size) || !node_size.is_power_of_two() {
            return Err(FsError::Corrupt(format!(
                "B-tree {file_id}: node size {node_size}"
            )));
        }
        let mut b = vec![0u8; node_size];
        t.read_raw(io, 0, &mut b)?;
        let node = Node::parse(&b, 0)?;
        if node.kind != KIND_HEADER || node.records.len() < 3 || node.records[0].len() < 106 {
            return Err(FsError::Corrupt(format!(
                "B-tree {file_id}: bad header node"
            )));
        }
        t.header = Header::parse(&node.records[0]);
        let h = &t.header;
        if (h.total_nodes as u64) * node_size as u64 > fork.logical_size
            || h.free_nodes > h.total_nodes
            || h.root >= h.total_nodes
            || h.depth > 16
        {
            return Err(FsError::Corrupt(format!("B-tree {file_id}: bad header")));
        }
        if h.attributes & BIG_KEYS == 0 {
            return Err(FsError::Unsupported(format!(
                "B-tree {file_id} without big keys (HFS, not HFS+)"
            )));
        }
        t.binary = kind == TreeKind::Catalog && h.compare_type == COMPARE_BINARY;
        Ok(t)
    }

    pub fn node_size(&self) -> usize {
        self.header.node_size as usize
    }

    fn read_raw(&self, io: &dyn Io, off: u64, buf: &mut [u8]) -> Result<()> {
        let bs = io.block_size();
        let len = buf.len();
        file_io(&self.runs, bs, off, len, |phys, at, n| {
            io.read(phys, &mut buf[at..at + n])
        })
    }

    fn write_raw(&self, io: &dyn Io, off: u64, buf: &[u8]) -> Result<()> {
        let bs = io.block_size();
        file_io(&self.runs, bs, off, buf.len(), |phys, at, n| {
            io.write(phys, &buf[at..at + n])
        })
    }

    pub fn read_node(&self, io: &dyn Io, n: u32) -> Result<Node> {
        if n >= self.header.total_nodes {
            return Err(FsError::Corrupt(format!(
                "B-tree {}: node {n} out of range",
                self.file_id
            )));
        }
        let mut b = vec![0u8; self.node_size()];
        self.read_raw(io, n as u64 * self.node_size() as u64, &mut b)?;
        Node::parse(&b, n)
    }

    fn write_node(&self, io: &dyn Io, n: u32, node: &Node) -> Result<()> {
        let b = node
            .encode(self.node_size())
            .ok_or_else(|| FsError::Corrupt("B-tree node overflow".into()))?;
        self.write_raw(io, n as u64 * self.node_size() as u64, &b)
    }

    /// Orders two keys (with their length fields).
    pub fn compare(&self, a: &[u8], b: &[u8]) -> Ordering {
        match self.kind {
            TreeKind::Catalog => {
                let (pa, pb) = (be32(a, 2), be32(b, 2));
                if pa != pb {
                    return pa.cmp(&pb);
                }
                let na = names(a, 6, 8);
                let nb = names(b, 6, 8);
                if self.binary {
                    uni::binary_compare(&na, &nb)
                } else {
                    uni::fast_compare(&na, &nb)
                }
            }
            TreeKind::Extents => {
                let ka = (be32(a, 4), a[2], be32(a, 8));
                let kb = (be32(b, 4), b[2], be32(b, 8));
                ka.cmp(&kb)
            }
            TreeKind::Attributes => {
                let (fa, fb) = (be32(a, 4), be32(b, 4));
                if fa != fb {
                    return fa.cmp(&fb);
                }
                let na = names(a, 12, 14);
                let nb = names(b, 12, 14);
                uni::binary_compare(&na, &nb).then(be32(a, 8).cmp(&be32(b, 8)))
            }
        }
    }

    /// The key length of a record, checked against the tree's key layout.
    pub fn rec_key(&self, rec: &[u8]) -> Result<usize> {
        let k = key_len(rec)?;
        let min = match self.kind {
            TreeKind::Catalog => 8,
            TreeKind::Extents => 12,
            TreeKind::Attributes => 14,
        };
        if k < min || (k > min && k - min > 2 * 255) {
            return Err(FsError::Corrupt(format!(
                "B-tree {}: bad key length {k}",
                self.file_id
            )));
        }
        Ok(k)
    }

    fn key_cmp_rec(&self, rec: &[u8], key: &[u8]) -> Result<Ordering> {
        let k = self.rec_key(rec)?;
        Ok(self.compare(&rec[..k], key))
    }

    /// The leaf record with exactly this key: (whole record, key length).
    pub fn find(&self, io: &dyn Io, key: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
        let mut found = None;
        self.scan(io, key, &mut |rec, k| {
            if self.compare(&rec[..k], key) == Ordering::Equal {
                found = Some((rec.to_vec(), k));
            }
            Ok(false)
        })?;
        Ok(found)
    }

    /// Visits the leaf records from the first one whose key is not below
    /// `key`, in order, while `visit` returns true.
    pub fn scan(
        &self,
        io: &dyn Io,
        key: &[u8],
        visit: &mut dyn FnMut(&[u8], usize) -> Result<bool>,
    ) -> Result<()> {
        if self.header.root == 0 || self.header.depth == 0 {
            return Ok(());
        }
        let mut n = self.header.root;
        let mut seen = 0u32;
        loop {
            seen += 1;
            if seen > 64 {
                return Err(FsError::Corrupt(
                    "B-tree deeper than its header says".into(),
                ));
            }
            let node = self.read_node(io, n)?;
            if node.kind == KIND_LEAF {
                break;
            }
            if node.kind != KIND_INDEX || node.records.is_empty() {
                return Err(FsError::Corrupt(format!(
                    "B-tree node {n}: not an index node"
                )));
            }
            let mut pick = 0;
            for (i, r) in node.records.iter().enumerate() {
                if self.key_cmp_rec(r, key)? != Ordering::Greater {
                    pick = i;
                } else {
                    break;
                }
            }
            n = child_of(&node.records[pick])?;
        }
        // Along the leaves.
        let mut steps = 0u64;
        loop {
            let node = self.read_node(io, n)?;
            if node.kind != KIND_LEAF {
                return Err(FsError::Corrupt(format!("B-tree node {n}: not a leaf")));
            }
            for r in &node.records {
                let k = self.rec_key(r)?;
                if self.compare(&r[..k], key) == Ordering::Less {
                    continue;
                }
                if !visit(r, k)? {
                    return Ok(());
                }
            }
            if node.flink == 0 {
                return Ok(());
            }
            n = node.flink;
            steps += 1;
            if steps > self.header.total_nodes as u64 {
                return Err(FsError::Corrupt("B-tree leaf chain loops".into()));
            }
        }
    }

    // ---- writing ----------------------------------------------------------

    fn header_node(&self, io: &dyn Io) -> Result<Node> {
        self.read_node(io, 0)
    }

    /// Writes the header record back.
    pub fn flush_header(&mut self, io: &dyn Io) -> Result<()> {
        let mut node = self.header_node(io)?;
        self.header.store(&mut node.records[0]);
        self.write_node(io, 0, &node)?;
        self.dirty = false;
        Ok(())
    }

    /// The map records: (node, record index) in chain order.
    fn map_chain(&self, io: &dyn Io) -> Result<Vec<(u32, Node)>> {
        let mut out = Vec::new();
        let head = self.header_node(io)?;
        let mut next = head.flink;
        out.push((0, head));
        while next != 0 {
            if out.len() as u32 > self.header.total_nodes {
                return Err(FsError::Corrupt("B-tree map chain loops".into()));
            }
            let node = self.read_node(io, next)?;
            if node.kind != KIND_MAP || node.records.is_empty() {
                return Err(FsError::Corrupt("B-tree map node".into()));
            }
            let n = node.flink;
            out.push((next, node));
            next = n;
        }
        Ok(out)
    }

    fn map_record(node: &mut Node, is_header: bool) -> &mut Vec<u8> {
        if is_header {
            &mut node.records[2]
        } else {
            &mut node.records[0]
        }
    }

    /// Sets or clears the map bit of node `n`.
    fn set_bit(&self, io: &dyn Io, n: u32, on: bool) -> Result<()> {
        let mut chain = self.map_chain(io)?;
        let mut base = 0u32;
        for (i, (num, node)) in chain.iter_mut().enumerate() {
            let rec = Tree::map_record(node, i == 0);
            let bits = rec.len() as u32 * 8;
            if n < base + bits {
                let b = (n - base) as usize;
                if on {
                    rec[b / 8] |= 0x80 >> (b % 8);
                } else {
                    rec[b / 8] &= !(0x80 >> (b % 8));
                }
                let num = *num;
                return self.write_node(io, num, node);
            }
            base += bits;
        }
        Err(FsError::Corrupt(format!(
            "B-tree node {n} is not in the map"
        )))
    }

    /// Finds a free node and marks it used.
    fn alloc_node(&mut self, io: &dyn Io) -> Result<u32> {
        let chain = self.map_chain(io)?;
        let mut base = 0u32;
        for (i, (_, node)) in chain.iter().enumerate() {
            let rec = if i == 0 {
                &node.records[2]
            } else {
                &node.records[0]
            };
            for (byte, v) in rec.iter().enumerate() {
                if *v == 0xFF {
                    continue;
                }
                for bit in 0..8 {
                    let n = base + byte as u32 * 8 + bit;
                    if n >= self.header.total_nodes {
                        break;
                    }
                    if v & (0x80 >> bit) == 0 {
                        self.set_bit(io, n, true)?;
                        self.header.free_nodes -= 1;
                        self.dirty = true;
                        return Ok(n);
                    }
                }
            }
            base += rec.len() as u32 * 8;
        }
        Err(FsError::Corrupt(
            "B-tree: no free node although the header counts one".into(),
        ))
    }

    /// Frees node `n`: map bit cleared, content zeroed.
    fn free_node(&mut self, io: &dyn Io, n: u32) -> Result<()> {
        self.set_bit(io, n, false)?;
        self.write_raw(
            io,
            n as u64 * self.node_size() as u64,
            &vec![0u8; self.node_size()],
        )?;
        self.header.free_nodes += 1;
        self.dirty = true;
        Ok(())
    }

    /// Makes sure `need` nodes are free, growing the file when not.
    pub fn reserve(&mut self, io: &dyn Io, need: u32, grow: &mut Grow) -> Result<()> {
        if self.header.free_nodes >= need {
            return Ok(());
        }
        let ns = self.node_size() as u64;
        let old_total = self.header.total_nodes;
        let missing = (need - self.header.free_nodes) as u64;
        let clump = (self.header.clump_size as u64).max(ns);
        let bytes = (missing * ns).max(clump).div_ceil(ns) * ns;
        grow(self, bytes)?;
        let new_total = (self.fork.logical_size / ns) as u32;
        if new_total < old_total + missing as u32 {
            return Err(FsError::Corrupt("B-tree did not grow".into()));
        }
        // New nodes start zeroed (written directly: they are free space in
        // the state on disk).
        // Room in the map; new map nodes come first among the new nodes.
        let chain = self.map_chain(io)?;
        let map_bits: u32 = chain
            .iter()
            .enumerate()
            .map(|(i, (_, n))| if i == 0 { n.records[2].len() } else { n.records[0].len() } as u32 * 8)
            .sum();
        let mut new_maps = 0u32;
        if new_total > map_bits {
            let rec = (self.node_size() - 20) as u32;
            new_maps = ((new_total - map_bits) / 8) / rec + 1;
        }
        self.header.total_nodes = new_total;
        self.header.free_nodes += new_total - old_total;
        self.dirty = true;
        if new_maps > 0 {
            let (last_num, mut last) = chain.last().cloned().expect("header node");
            let first_new = old_total;
            last.flink = first_new;
            self.write_node(io, last_num, &last)?;
            for i in 0..new_maps {
                let n = first_new + i;
                let node = Node {
                    flink: if i + 1 < new_maps { n + 1 } else { 0 },
                    blink: 0,
                    kind: KIND_MAP,
                    height: 0,
                    records: vec![vec![0u8; self.node_size() - 20]],
                };
                self.write_node(io, n, &node)?;
            }
            for i in 0..new_maps {
                self.set_bit(io, first_new + i, true)?;
            }
            self.header.free_nodes -= new_maps;
        }
        Ok(())
    }

    /// Room for any one change: a split on every level and a new root.
    fn reserve_for_change(&mut self, io: &dyn Io, grow: &mut Grow) -> Result<()> {
        let need = self.header.depth as u32 + 2;
        self.reserve(io, need, grow)
    }

    /// Inserts a leaf record; fails if the key is present.
    pub fn insert(&mut self, io: &dyn Io, rec: &[u8], grow: &mut Grow) -> Result<()> {
        self.reserve_for_change(io, grow)?;
        self.change(io, Op::Insert(rec).with_key(Tree::keyed(rec)?))?;
        self.header.leaf_records += 1;
        self.dirty = true;
        self.flush_header(io)
    }

    /// Replaces the leaf record with the same key.
    pub fn replace(&mut self, io: &dyn Io, rec: &[u8], grow: &mut Grow) -> Result<()> {
        self.reserve_for_change(io, grow)?;
        self.change(io, Op::Replace(rec).with_key(Tree::keyed(rec)?))?;
        if self.dirty {
            self.flush_header(io)?;
        }
        Ok(())
    }

    /// Removes the leaf record with this key; false when there is none.
    pub fn delete(&mut self, io: &dyn Io, key: &[u8], grow: &mut Grow) -> Result<bool> {
        if self.find(io, key)?.is_none() {
            return Ok(false);
        }
        // A changed first key can make an index node split.
        self.reserve_for_change(io, grow)?;
        self.change(io, Op::Delete.with_key(key))?;
        self.header.leaf_records -= 1;
        self.dirty = true;
        self.flush_header(io)?;
        Ok(true)
    }

    fn change(&mut self, io: &dyn Io, op: KeyedOp) -> Result<()> {
        if self.header.root == 0 {
            let KeyedOp {
                op: Op::Insert(rec),
                ..
            } = op
            else {
                return Err(FsError::NotFound("B-tree record".into()));
            };
            let n = self.alloc_node(io)?;
            let node = Node {
                flink: 0,
                blink: 0,
                kind: KIND_LEAF,
                height: 1,
                records: vec![rec.to_vec()],
            };
            self.write_node(io, n, &node)?;
            self.header.root = n;
            self.header.depth = 1;
            self.header.first_leaf = n;
            self.header.last_leaf = n;
            self.dirty = true;
            return Ok(());
        }
        let root = self.header.root;
        let out = self.change_at(io, root, &op, 0)?;
        match (out.first, out.split) {
            (None, _) => {
                self.header.root = 0;
                self.header.depth = 0;
                self.header.first_leaf = 0;
                self.header.last_leaf = 0;
            }
            (Some(first), Some((right, right_key))) => {
                let n = self.alloc_node(io)?;
                let height = self.header.depth as u8 + 1;
                let node = Node {
                    flink: 0,
                    blink: 0,
                    kind: KIND_INDEX,
                    height,
                    records: vec![
                        self.index_record(&first, root),
                        self.index_record(&right_key, right),
                    ],
                };
                self.write_node(io, n, &node)?;
                self.header.root = n;
                self.header.depth += 1;
            }
            (Some(_), None) => {}
        }
        // A root index node with one child goes away (never more times than
        // the tree has nodes, whatever a damaged volume says).
        for _ in 0..=self.header.total_nodes {
            let root = self.header.root;
            if root == 0 {
                break;
            }
            let node = self.read_node(io, root)?;
            if node.kind != KIND_INDEX || node.records.len() != 1 {
                break;
            }
            let child = child_of(&node.records[0])?;
            self.free_node(io, root)?;
            self.header.root = child;
            self.header.depth = self.header.depth.saturating_sub(1);
        }
        self.dirty = true;
        Ok(())
    }

    /// An index record pointing at `child` for a node whose first key is `key`.
    fn index_record(&self, key: &[u8], child: u32) -> Vec<u8> {
        let mut k = key.to_vec();
        if self.header.attributes & VARIABLE_INDEX_KEYS == 0 {
            let max = self.header.max_key_len as usize + 2;
            k.resize(max.max(k.len()), 0);
            let l = (k.len() - 2) as u16;
            put16(&mut k, 0, l);
        }
        let mut r = k;
        r.extend_from_slice(&child.to_be_bytes());
        r
    }

    fn first_key(node: &Node) -> Result<Vec<u8>> {
        let r = &node.records[0];
        let k = key_len(r)?;
        Ok(r[..k].to_vec())
    }

    /// The leaf key of an index key (fixed-size index keys are padded).
    fn leaf_key(&self, key: &[u8]) -> Vec<u8> {
        if self.header.attributes & VARIABLE_INDEX_KEYS == 0 && self.kind == TreeKind::Extents {
            let mut k = key[..12.min(key.len())].to_vec();
            put16(&mut k, 0, 10);
            k
        } else {
            key.to_vec()
        }
    }

    fn change_at(&mut self, io: &dyn Io, n: u32, op: &KeyedOp, level: u32) -> Result<Outcome> {
        if level > self.header.depth as u32 + 1 {
            return Err(FsError::Corrupt(
                "B-tree deeper than its header says".into(),
            ));
        }
        let mut node = self.read_node(io, n)?;
        if node.kind == KIND_LEAF {
            let mut pos = node.records.len();
            let mut exact = false;
            for (i, r) in node.records.iter().enumerate() {
                match self.key_cmp_rec(r, op.key)? {
                    Ordering::Less => continue,
                    Ordering::Equal => {
                        pos = i;
                        exact = true;
                        break;
                    }
                    Ordering::Greater => {
                        pos = i;
                        break;
                    }
                }
            }
            match op.op {
                Op::Insert(rec) => {
                    if exact {
                        return Err(FsError::WriteRefused("the name exists already".into()));
                    }
                    node.records.insert(pos, rec.to_vec());
                }
                Op::Replace(rec) => {
                    if !exact {
                        return Err(FsError::NotFound("B-tree record".into()));
                    }
                    node.records[pos] = rec.to_vec();
                }
                Op::Delete => {
                    if !exact {
                        return Err(FsError::NotFound("B-tree record".into()));
                    }
                    node.records.remove(pos);
                }
            }
            return self.store(io, n, node);
        }
        if node.kind != KIND_INDEX || node.records.is_empty() {
            return Err(FsError::Corrupt(format!(
                "B-tree node {n}: not an index node"
            )));
        }
        let mut pick = 0;
        for (i, r) in node.records.iter().enumerate() {
            if self.key_cmp_rec(r, op.key)? != Ordering::Greater {
                pick = i;
            } else {
                break;
            }
        }
        let child = child_of(&node.records[pick])?;
        let out = self.change_at(io, child, op, level + 1)?;
        match out.first {
            None => {
                node.records.remove(pick);
            }
            Some(first) => {
                let old = &node.records[pick];
                let k = key_len(old)?;
                if self.leaf_key(&old[..k]) != first {
                    node.records[pick] = self.index_record(&first, child);
                }
                if let Some((right, key)) = out.split {
                    node.records
                        .insert(pick + 1, self.index_record(&key, right));
                } else if pick > 0 {
                    // Merge the child into its left sibling when both fit.
                    let left = child_of(&node.records[pick - 1])?;
                    if self.try_merge(io, left, child)? {
                        node.records.remove(pick);
                    }
                }
            }
        }
        self.store(io, n, node)
    }

    /// Moves every record of `right` into `left` when they fit together.
    fn try_merge(&mut self, io: &dyn Io, left: u32, right: u32) -> Result<bool> {
        let mut l = self.read_node(io, left)?;
        let r = self.read_node(io, right)?;
        if l.kind != r.kind || l.flink != right {
            return Ok(false);
        }
        let mut all = l.records.clone();
        all.extend(r.records.iter().cloned());
        if Node::used(&all) > self.node_size() {
            return Ok(false);
        }
        l.records = all;
        l.flink = r.flink;
        self.write_node(io, left, &l)?;
        self.unlink_right_of(io, left, right, r.flink, r.kind)?;
        self.free_node(io, right)?;
        Ok(true)
    }

    /// Fixes the links around a removed node `gone` whose left sibling is
    /// `left` (0: none) and right sibling `right` (0: none).
    fn unlink_right_of(
        &mut self,
        io: &dyn Io,
        left: u32,
        gone: u32,
        right: u32,
        kind: i8,
    ) -> Result<()> {
        if right != 0 {
            let mut r = self.read_node(io, right)?;
            r.blink = left;
            self.write_node(io, right, &r)?;
        }
        if kind == KIND_LEAF {
            if self.header.last_leaf == gone {
                self.header.last_leaf = left;
            }
            if self.header.first_leaf == gone {
                self.header.first_leaf = right;
            }
            self.dirty = true;
        }
        Ok(())
    }

    /// Writes a node back, splitting or freeing it as needed.
    fn store(&mut self, io: &dyn Io, n: u32, mut node: Node) -> Result<Outcome> {
        if node.records.is_empty() {
            if node.blink != 0 {
                let mut l = self.read_node(io, node.blink)?;
                l.flink = node.flink;
                self.write_node(io, node.blink, &l)?;
            }
            self.unlink_right_of(io, node.blink, n, node.flink, node.kind)?;
            self.free_node(io, n)?;
            return Ok(Outcome {
                first: None,
                split: None,
            });
        }
        let size = self.node_size();
        if Node::used(&node.records) <= size {
            self.write_node(io, n, &node)?;
            return Ok(Outcome {
                first: Some(self.leaf_key(&Tree::first_key(&node)?)),
                split: None,
            });
        }
        // Split: the most even cut that leaves both halves fitting.
        let total: usize = node.records.iter().map(|r| r.len() + 2).sum();
        let mut best = None;
        let mut acc = 0;
        for i in 1..node.records.len() {
            acc += node.records[i - 1].len() + 2;
            let (a, b) = (&node.records[..i], &node.records[i..]);
            if Node::used(a) <= size && Node::used(b) <= size {
                let diff = (acc as isize - (total - acc) as isize).unsigned_abs();
                if best.is_none_or(|(_, d)| diff < d) {
                    best = Some((i, diff));
                }
            }
        }
        let Some((cut, _)) = best else {
            return Err(FsError::Corrupt(
                "B-tree record larger than half a node".into(),
            ));
        };
        let m = self.alloc_node(io)?;
        let right_records = node.records.split_off(cut);
        let right = Node {
            flink: node.flink,
            blink: n,
            kind: node.kind,
            height: node.height,
            records: right_records,
        };
        if node.flink != 0 {
            let mut after = self.read_node(io, node.flink)?;
            after.blink = m;
            self.write_node(io, node.flink, &after)?;
        } else if node.kind == KIND_LEAF {
            self.header.last_leaf = m;
            self.dirty = true;
        }
        node.flink = m;
        self.write_node(io, n, &node)?;
        self.write_node(io, m, &right)?;
        Ok(Outcome {
            first: Some(self.leaf_key(&Tree::first_key(&node)?)),
            split: Some((m, self.leaf_key(&Tree::first_key(&right)?))),
        })
    }
}

/// An operation with the key it applies to.
#[derive(Clone, Copy)]
struct KeyedOp<'a> {
    op: Op<'a>,
    key: &'a [u8],
}

impl<'a> Op<'a> {
    fn with_key(self, key: &'a [u8]) -> KeyedOp<'a> {
        KeyedOp { op: self, key }
    }
}

impl Tree {
    /// Inserts with an explicit key slice (the start of `rec`).
    fn keyed(rec: &[u8]) -> Result<&[u8]> {
        let k = key_len(rec)?;
        Ok(&rec[..k])
    }
}

/// Reads a UTF-16 name whose length is at `len_at` and units at `at`.
fn names(k: &[u8], len_at: usize, at: usize) -> Vec<u16> {
    if k.len() < len_at + 2 {
        return Vec::new();
    }
    let n = be16(k, len_at) as usize;
    let n = n.min((k.len().saturating_sub(at)) / 2);
    (0..n).map(|i| be16(k, at + 2 * i)).collect()
}
