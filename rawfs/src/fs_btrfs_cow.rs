//! Copy on write by path: only the tree blocks whose content changes are
//! written again, and the references of every block and data extent follow,
//! also when snapshots share them.

use std::collections::HashSet;
use std::ops::Range;

use super::*;
use crate::fs_btrfs::crc32c::crc32c_raw;

/// One block of a tree as it is on disk.
pub(super) struct Block {
    pub logical: u64,
    pub level: u8,
    pub generation: u64,
    pub owner: u64,
    pub first: Key,
    /// Items of a leaf.
    pub items: Items,
    /// (first key, address) of the children of a node.
    pub children: Vec<(Key, u64)>,
}

/// A block of the tree being built.
pub(super) enum Slot {
    /// An old block that stays as it is.
    Keep {
        first: Key,
        logical: u64,
        generation: u64,
    },
    /// A new block holding this range of items (leaf) or of the level below.
    New { first: Key, range: Range<usize> },
}

/// The inline reference of `by` in an extent item: (offset, size).
fn find_inline_ref(
    item: &[u8],
    first: usize,
    by: &BackRef,
    wanted: &[u8],
) -> Result<Option<(usize, usize)>> {
    let mut p = first;
    while p < item.len() {
        let size = inline_size(item[p])
            .filter(|n| p + n <= item.len())
            .ok_or_else(|| {
                FsError::Unsupported(
                    "extent has an unknown backref type; refusing to delete".into(),
                )
            })?;
        if item[p] == by.kind() && item[p + 1..p + 1 + wanted.len()] == *wanted {
            return Ok(Some((p, size)));
        }
        p += size;
    }
    Ok(None)
}

/// A reference count after adding `delta`, which must not leave it below zero.
fn apply_delta(count: i64, delta: i64) -> Result<u32> {
    u32::try_from(count + delta).map_err(|_| bad_backref())
}

impl Slot {
    fn first(&self) -> Key {
        match self {
            Slot::Keep { first, .. } | Slot::New { first, .. } => *first,
        }
    }
}

/// Levels of a tree, leaves first; the last level holds the root alone.
pub(super) struct Shape {
    pub levels: Vec<Vec<Slot>>,
}

impl Shape {
    /// The level of every block to be written, in the order of `emit`.
    pub(super) fn new_blocks(&self) -> Vec<(u8, Key)> {
        let mut out = Vec::new();
        for (level, slots) in self.levels.iter().enumerate() {
            for slot in slots {
                if let Slot::New { first, .. } = slot {
                    out.push((level as u8, *first));
                }
            }
        }
        out
    }

    pub(super) fn kept(&self) -> HashSet<u64> {
        self.levels
            .iter()
            .flatten()
            .filter_map(|s| match s {
                Slot::Keep { logical, .. } => Some(*logical),
                Slot::New { .. } => None,
            })
            .collect()
    }
}

/// Splits `sizes` into consecutive runs of at most `cap`, as few as possible
/// and about equally full.
fn pack(sizes: &[usize], cap: usize) -> Vec<Range<usize>> {
    let greedy = |limit: usize| {
        let mut out = Vec::new();
        let (mut from, mut used) = (0usize, 0usize);
        for (i, &n) in sizes.iter().enumerate() {
            if i > from && (used + n > cap || used >= limit) {
                out.push(from..i);
                from = i;
                used = 0;
            }
            used += n;
        }
        if from < sizes.len() {
            out.push(from..sizes.len());
        }
        out
    };
    let full = greedy(usize::MAX);
    if full.len() < 2 {
        return full;
    }
    let even = greedy(sizes.iter().sum::<usize>().div_ceil(full.len()));
    if even.len() <= full.len() { even } else { full }
}

/// Lays out `items`, reusing the blocks of `old` that hold exactly the same
/// and for which `keep` agrees.
pub(super) fn plan_tree(
    items: &Items,
    old: &[Block],
    keep: &dyn Fn(u64) -> bool,
    node_size: usize,
) -> Result<Shape> {
    let cap = node_size - HEADER_SIZE;
    for (_, d) in items {
        if LEAF_ITEM_SIZE + d.len() > cap {
            return Err(FsError::Corrupt("item larger than a tree leaf".into()));
        }
    }
    let mut excluded: HashSet<u64> = HashSet::new();
    loop {
        let usable = |l: u64| keep(l) && !excluded.contains(&l);
        let shape = plan_once(items, old, &usable, cap)?;
        // The root is always written again.
        match shape.levels.last().and_then(|l| l.first()) {
            Some(Slot::Keep { logical, .. }) => {
                excluded.insert(*logical);
            }
            _ => return Ok(shape),
        }
    }
}

fn plan_once(
    items: &Items,
    old: &[Block],
    keep: &dyn Fn(u64) -> bool,
    cap: usize,
) -> Result<Shape> {
    let mut leaves: Vec<&Block> = old.iter().filter(|b| b.level == 0).collect();
    leaves.sort_by_key(|b| b.first);

    let size_of = |i: usize| LEAF_ITEM_SIZE + items[i].1.len();
    let mut level: Vec<Slot> = Vec::new();
    // Items from `dirty` on wait to be packed into new leaves.
    let mut dirty = 0usize;
    let mut at = 0usize;
    let flush = |level: &mut Vec<Slot>, range: Range<usize>| {
        let sizes: Vec<usize> = range.clone().map(size_of).collect();
        for r in pack(&sizes, cap) {
            let range = range.start + r.start..range.start + r.end;
            level.push(Slot::New {
                first: items[range.start].0,
                range,
            });
        }
    };
    for (n, leaf) in leaves.iter().enumerate() {
        let end = match leaves.get(n + 1) {
            Some(next) => at + items[at..].partition_point(|(k, _)| *k < next.first),
            None => items.len(),
        };
        let same = !leaf.items.is_empty() && keep(leaf.logical) && items[at..end] == leaf.items[..];
        // A very small leftover is merged with the leaf that follows it.
        let small = at > dirty && (dirty..at).map(size_of).sum::<usize>() < cap / 4;
        if same && !small {
            flush(&mut level, dirty..at);
            level.push(Slot::Keep {
                first: leaf.first,
                logical: leaf.logical,
                generation: leaf.generation,
            });
            dirty = end;
        }
        at = end;
    }
    flush(&mut level, dirty..items.len());
    if level.is_empty() {
        // an empty tree is one empty leaf
        level.push(Slot::New {
            first: (0, 0, 0),
            range: 0..0,
        });
    }

    let per_node = cap / NODE_PTR_SIZE;
    let mut levels = vec![level];
    while levels.last().is_some_and(|l| l.len() > 1) {
        let height = levels.len() as u8;
        if height > 7 {
            return Err(FsError::Corrupt("tree too deep".into()));
        }
        let below = &levels[levels.len() - 1];
        let mut nodes: Vec<&Block> = old.iter().filter(|b| b.level == height).collect();
        nodes.sort_by_key(|b| b.first);
        let mut level: Vec<Slot> = Vec::new();
        let mut dirty = 0usize;
        let mut at = 0usize;
        let flush = |level: &mut Vec<Slot>, range: Range<usize>| {
            for r in pack(&vec![1; range.len()], per_node) {
                let range = range.start + r.start..range.start + r.end;
                level.push(Slot::New {
                    first: below[range.start].first(),
                    range,
                });
            }
        };
        for (n, node) in nodes.iter().enumerate() {
            let end = match nodes.get(n + 1) {
                Some(next) => at + below[at..].partition_point(|s| s.first() < next.first),
                None => below.len(),
            };
            let same = keep(node.logical)
                && end - at == node.children.len()
                && below[at..end]
                    .iter()
                    .zip(&node.children)
                    // The key kept for each child must be its first key: a
                    // node written by an older version with a stale key is
                    // written again, which repairs it.
                    .all(|(s, c)| {
                        matches!(s, Slot::Keep { logical, .. } if *logical == c.1)
                            && s.first() == c.0
                    });
            if same && end > at {
                flush(&mut level, dirty..at);
                level.push(Slot::Keep {
                    first: node.first,
                    logical: node.logical,
                    generation: node.generation,
                });
                dirty = end;
            }
            at = end;
        }
        flush(&mut level, dirty..below.len());
        levels.push(level);
    }
    Ok(Shape { levels })
}

/// Builds the new blocks of `shape` at the addresses of `logicals`, leaves
/// first; the last one is the root. Also gives, for each node written, the
/// old blocks it points to.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit(
    shape: &Shape,
    items: &Items,
    logicals: &[u64],
    node_size: usize,
    generation: u64,
    owner: u64,
    fsid: &[u8; 16],
    chunk_tree_uuid: &[u8; 16],
    backref_rev: u64,
) -> Result<Vec<Vec<u8>>> {
    if logicals.len() != shape.new_blocks().len() {
        return Err(FsError::Corrupt(
            "internal: node allocation shorter than tree plan".into(),
        ));
    }
    let mut bufs: Vec<Vec<u8>> = Vec::new();
    let mut below: Vec<(DiskKey, u64, u64)> = Vec::new();
    for (level, slots) in shape.levels.iter().enumerate() {
        let mut here = Vec::with_capacity(slots.len());
        for slot in slots {
            match slot {
                Slot::Keep {
                    first,
                    logical,
                    generation,
                } => here.push((disk_key(*first), *logical, *generation)),
                Slot::New { first, range } => {
                    // The key a parent gets for a block must be the block's
                    // own first key, or the kernel rejects the tree.
                    let actual = if range.is_empty() {
                        None
                    } else if level == 0 {
                        items.get(range.start).map(|(key, _)| *key)
                    } else {
                        below
                            .get(range.start)
                            .map(|(d, _, _)| (d.objectid, d.typ, d.offset))
                    };
                    if actual.is_some_and(|key| key != *first) {
                        return Err(FsError::Corrupt(
                            "internal: tree plan out of date with its items".into(),
                        ));
                    }
                    let logical = logicals[bufs.len()];
                    bufs.push(if level == 0 {
                        serialize_leaf(
                            &items[range.clone()],
                            logical,
                            generation,
                            owner,
                            fsid,
                            chunk_tree_uuid,
                            node_size,
                            backref_rev,
                        )
                    } else {
                        serialize_node(
                            &below[range.clone()],
                            logical,
                            level as u8,
                            generation,
                            owner,
                            fsid,
                            chunk_tree_uuid,
                            node_size,
                            backref_rev,
                        )
                    });
                    here.push((disk_key(*first), logical, generation));
                }
            }
        }
        below = here;
    }
    Ok(bufs)
}

// ---------------------------------------------------------------------------
// back references
// ---------------------------------------------------------------------------

/// Who points at a tree block or data extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum BackRef {
    /// A node of this tree.
    Tree(u64),
    /// This node, shared between trees.
    Parent(u64),
    /// A file of a tree.
    Data { root: u64, ino: u64, offset: u64 },
    /// This leaf, shared between trees.
    SharedData(u64),
}

impl BackRef {
    fn kind(self) -> u8 {
        match self {
            BackRef::Tree(_) => T_TREE_BLOCK_REF,
            BackRef::Parent(_) => T_SHARED_BLOCK_REF,
            BackRef::Data { .. } => T_EXTENT_DATA_REF,
            BackRef::SharedData(_) => T_SHARED_DATA_REF,
        }
    }

    /// The key offset when the reference has an item of its own.
    fn key_offset(self) -> u64 {
        match self {
            BackRef::Tree(v) | BackRef::Parent(v) | BackRef::SharedData(v) => v,
            BackRef::Data { root, ino, offset } => {
                let high = crc32c_raw(!0, &root.to_le_bytes());
                let low = crc32c_raw(crc32c_raw(!0, &ino.to_le_bytes()), &offset.to_le_bytes());
                (u64::from(high) << 31) ^ u64::from(low)
            }
        }
    }

    /// What identifies it, as stored after the type byte (inline) or in the
    /// item (keyed), without the count.
    fn body(self) -> Vec<u8> {
        let mut d = Vec::new();
        match self {
            BackRef::Tree(v) | BackRef::Parent(v) | BackRef::SharedData(v) => put64(&mut d, v),
            BackRef::Data { root, ino, offset } => {
                put64(&mut d, root);
                put64(&mut d, ino);
                put64(&mut d, offset);
            }
        }
        d
    }

    fn counted(self) -> bool {
        matches!(self, BackRef::Data { .. } | BackRef::SharedData(_))
    }
}

fn inline_size(kind: u8) -> Option<usize> {
    match kind {
        T_TREE_BLOCK_REF | T_SHARED_BLOCK_REF | T_EXTENT_OWNER_REF => Some(9),
        T_EXTENT_DATA_REF => Some(29),
        T_SHARED_DATA_REF => Some(13),
        _ => None,
    }
}

fn bad_backref() -> FsError {
    FsError::Corrupt("extent backref for the deleted file data not found".into())
}

impl Txn<'_> {
    /// Position of the extent item of what starts at `bytenr`.
    pub(super) fn extent_at(&self, bytenr: u64) -> Result<usize> {
        let items = self.items(EXTENT_TREE);
        let from = items.partition_point(|(kk, _)| *kk < k(bytenr, T_EXTENT_ITEM, 0));
        items[from..]
            .iter()
            .take_while(|(kk, _)| kk.0 == bytenr)
            .position(|(kk, d)| (kk.1 == T_EXTENT_ITEM || kk.1 == T_METADATA_ITEM) && d.len() >= 24)
            .map(|i| from + i)
            .ok_or_else(|| {
                FsError::Corrupt(format!("extent item for data extent {} missing", bytenr))
            })
    }

    /// Notes a reference gained or lost; `apply_refs` writes the balance.
    pub(super) fn pend(&mut self, bytenr: u64, by: BackRef, delta: i64) {
        *self.pending.entry((bytenr, by)).or_insert(0) += delta;
    }

    /// Writes the noted changes: gains first, so that nothing is released
    /// that only changes hands.
    pub(super) fn apply_refs(&mut self) -> Result<()> {
        let mut changes: Vec<((u64, BackRef), i64)> = std::mem::take(&mut self.pending)
            .into_iter()
            .filter(|(_, delta)| *delta != 0)
            .collect();
        changes.sort_by_key(|&(what, delta)| (delta < 0, what));
        for ((bytenr, by), delta) in changes {
            self.edit_ref(bytenr, by, delta)?;
        }
        Ok(())
    }

    /// Adds (`delta` > 0) or takes away references; what loses its last one
    /// is released.
    fn edit_ref(&mut self, bytenr: u64, by: BackRef, delta: i64) -> Result<()> {
        let at = self.extent_at(bytenr)?;
        let (key, mut item) = self.items(EXTENT_TREE)[at].clone();
        let is_data = get64(&item, 16) & EXTENT_FLAG_DATA != 0;
        let mut first_inline = 24;
        if key.1 == T_EXTENT_ITEM && !is_data {
            first_inline += 18; // tree_block_info of the classic layout
        }
        let wanted = by.body();
        if let Some((p, size)) = find_inline_ref(&item, first_inline, &by, &wanted)? {
            let count = if by.counted() {
                apply_delta(i64::from(get32(&item, p + size - 4)), delta)?
            } else {
                apply_delta(1, delta)?
            };
            if count == 0 {
                item.drain(p..p + size);
            } else if by.counted() {
                item[p + size - 4..p + size].copy_from_slice(&count.to_le_bytes());
            }
        } else {
            self.edit_outside_ref(bytenr, by, delta, &wanted, &mut item, first_inline)?;
        }
        let total = get64(&item, 0)
            .checked_add_signed(delta)
            .ok_or_else(bad_backref)?;
        item[0..8].copy_from_slice(&total.to_le_bytes());
        // the keyed reference above may have moved the item
        let at = self.extent_at(bytenr)?;
        if total == 0 {
            self.items_mut(EXTENT_TREE).remove(at);
            let len = if key.1 == T_METADATA_ITEM {
                u64::from(self.fs.node_size)
            } else {
                key.2
            };
            self.release_extent(bytenr, len, &item, is_data, first_inline)?;
        } else {
            self.items_mut(EXTENT_TREE)[at].1 = item;
        }
        self.mark(EXTENT_TREE);
        Ok(())
    }

    /// A reference that is not inline yet: an item of its own, or nowhere.
    fn edit_outside_ref(
        &mut self,
        bytenr: u64,
        by: BackRef,
        delta: i64,
        wanted: &[u8],
        item: &mut Vec<u8>,
        first_inline: usize,
    ) -> Result<()> {
        let items = self.items(EXTENT_TREE);
        let mut offset = by.key_offset();
        let mut keyed = None;
        while let Ok(i) = items.binary_search_by(|(kk, _)| kk.cmp(&k(bytenr, by.kind(), offset))) {
            let d = &items[i].1;
            let matches = match by {
                BackRef::Data { .. } => d.len() >= 28 && d[..24] == wanted[..],
                _ => true,
            };
            if matches {
                keyed = Some(d.clone());
                break;
            }
            offset = offset.wrapping_add(1);
        }
        let ref_key = k(bytenr, by.kind(), offset);
        if let Some(mut d) = keyed {
            let count = match by {
                BackRef::Data { .. } => apply_delta(i64::from(get32(&d, 24)), delta)?,
                BackRef::SharedData(_) if d.len() >= 4 => {
                    apply_delta(i64::from(get32(&d, 0)), delta)?
                }
                _ => apply_delta(1, delta)?,
            };
            if count == 0 {
                self.tree_remove(EXTENT_TREE, ref_key);
            } else {
                if by.counted() {
                    let n = d.len();
                    d[n - 4..].copy_from_slice(&count.to_le_bytes());
                }
                self.tree_insert(EXTENT_TREE, ref_key, d);
            }
            return Ok(());
        }
        if delta < 0 {
            return Err(bad_backref());
        }
        let count = delta as u32;
        let mut entry = vec![by.kind()];
        entry.extend_from_slice(wanted);
        if by.counted() {
            put32(&mut entry, count);
        }
        if item.len() + entry.len() <= self.fs.node_size as usize / 16 {
            // inline references are ordered by type, then offset from high to low
            let mut p = first_inline;
            while p < item.len() {
                let kind = item[p];
                if kind > by.kind()
                    || (kind == by.kind()
                        && kind != T_EXTENT_DATA_REF
                        && get64(item, p + 1) < by.key_offset())
                {
                    break;
                }
                p += inline_size(kind).unwrap_or(item.len());
            }
            item.splice(p..p, entry);
        } else {
            let body = match by {
                BackRef::Data { .. } => entry[1..].to_vec(),
                BackRef::SharedData(_) => count.to_le_bytes().to_vec(),
                _ => Vec::new(),
            };
            self.tree_insert(EXTENT_TREE, ref_key, body);
        }
        Ok(())
    }

    /// An extent that lost its last reference: the quota is credited, its
    /// checksums go and its space is free again.
    fn release_extent(
        &mut self,
        bytenr: u64,
        len: u64,
        item: &[u8],
        is_data: bool,
        first_inline: usize,
    ) -> Result<()> {
        if self.squota.is_some() {
            let born = get64(item, 8);
            let owner = if is_data {
                let o = first_inline;
                (item.len() >= o + 9 && item[o] == T_EXTENT_OWNER_REF).then(|| get64(item, o + 1))
            } else {
                self.sq_owner.get(&bytenr).copied()
            };
            if let Some(owner) = owner {
                self.sq_account(owner, born, -(len as i64));
            }
        }
        if is_data {
            self.remove_data_csums(bytenr, len)?;
        }
        self.free_range(bytenr, len);
        self.mark(FST_TREE);
        Ok(())
    }

    /// (references, shared with other trees by parent) of a tree block.
    fn block_state(&self, logical: u64) -> Result<(u64, bool)> {
        let d = &self.items(EXTENT_TREE)[self.extent_at(logical)?].1;
        Ok((get64(d, 0), get64(d, 16) & EXTENT_FLAG_FULL_BACKREF != 0))
    }

    /// (extent, reference offset) of each file extent of a leaf.
    pub(super) fn leaf_extents(items: &[(Key, Vec<u8>)]) -> Vec<(u64, u64, u64)> {
        items
            .iter()
            .filter(|(kk, d)| kk.1 == T_EXTENT_DATA && d.len() >= 53 && (d[20] == 1 || d[20] == 2))
            .filter(|(_, d)| get64(d, 21) != 0)
            // the reference offset is the file position minus the offset of
            // the data inside the extent; it wraps around when negative
            .map(|(kk, d)| (get64(d, 21), kk.0, kk.2.wrapping_sub(get64(d, 37))))
            .collect()
    }

    /// Drops the reference `edge` to an old block of a subvolume tree. A
    /// block nobody else uses goes away with everything only it held; one
    /// that others still use stays for them.
    pub(super) fn release(
        &mut self,
        old: &[Block],
        kept: &HashSet<u64>,
        logical: u64,
        edge: BackRef,
    ) -> Result<()> {
        if kept.contains(&logical) {
            self.pend(logical, edge, -1);
            return Ok(());
        }
        let block = find(old, logical)?;
        self.sq_owner.insert(logical, block.owner);
        let (refs, full) = self.block_state(logical)?;
        if refs == 1 {
            let through = if full {
                BackRef::Parent(logical)
            } else {
                BackRef::Tree(block.owner)
            };
            for &(_, child) in &block.children {
                self.release(old, kept, child, through)?;
            }
            for (extent, ino, offset) in Self::leaf_extents(&block.items) {
                let by = if full {
                    BackRef::SharedData(logical)
                } else {
                    BackRef::Data {
                        root: block.owner,
                        ino,
                        offset,
                    }
                };
                self.pend(extent, by, -1);
            }
        } else if block.owner == self.tree && !full {
            self.convert(old, kept, logical)?;
        }
        self.pend(logical, edge, -1);
        Ok(())
    }

    /// A block that stays for other trees while the tree that owns it moves
    /// on: what it points at is now referenced through the block itself.
    fn convert(&mut self, old: &[Block], kept: &HashSet<u64>, logical: u64) -> Result<()> {
        let block = find(old, logical)?;
        for &(_, child) in &block.children {
            self.pend(child, BackRef::Parent(logical), 1);
            self.pend(child, BackRef::Tree(block.owner), -1);
            if !kept.contains(&child) {
                let (_, full) = self.block_state(child)?;
                if !full && find(old, child)?.owner == self.tree {
                    self.convert(old, kept, child)?;
                }
            }
        }
        for (extent, ino, offset) in Self::leaf_extents(&block.items) {
            self.pend(extent, BackRef::SharedData(logical), 1);
            let by = BackRef::Data {
                root: block.owner,
                ino,
                offset,
            };
            self.pend(extent, by, -1);
        }
        let at = self.extent_at(logical)?;
        let item = &mut self.items_mut(EXTENT_TREE)[at].1;
        let flags = get64(item, 16) | EXTENT_FLAG_FULL_BACKREF;
        item[16..24].copy_from_slice(&flags.to_le_bytes());
        Ok(())
    }
}

fn find(old: &[Block], logical: u64) -> Result<&Block> {
    old.iter().find(|b| b.logical == logical).ok_or_else(|| {
        FsError::Corrupt(format!("extent item for tree block {} not found", logical))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(n: u64) -> Items {
        (0..n).map(|i| (k(i, 1, 0), vec![0u8; 4000])).collect()
    }

    fn as_old(shape: &Shape, all: &Items) -> Vec<Block> {
        let mut out = Vec::new();
        let mut below: Vec<(Key, u64)> = Vec::new();
        let mut next = 0x1000u64;
        for (level, slots) in shape.levels.iter().enumerate() {
            let mut here = Vec::new();
            for slot in slots {
                let Slot::New { first, range } = slot else {
                    panic!("fresh tree");
                };
                out.push(Block {
                    logical: next,
                    level: level as u8,
                    generation: 1,
                    owner: 5,
                    first: *first,
                    items: if level == 0 {
                        all[range.clone()].to_vec()
                    } else {
                        Vec::new()
                    },
                    children: if level == 0 {
                        Vec::new()
                    } else {
                        below[range.clone()].to_vec()
                    },
                });
                here.push((*first, next));
                next += 0x1000;
            }
            below = here;
        }
        out
    }

    #[test]
    fn only_the_changed_path_is_written() {
        let mut all = items(30);
        let first = plan_tree(&all, &[], &|_| true, 16384).expect("plan");
        let old = as_old(&first, &all);
        all[14].1[0] = 1;
        let second = plan_tree(&all, &old, &|_| true, 16384).expect("plan");
        // one leaf and the root
        assert_eq!(second.new_blocks().len(), 2);
        assert_eq!(second.kept().len(), old.len() - 2);
    }

    #[test]
    fn a_removed_range_leaves_the_rest() {
        let mut all = items(30);
        let first = plan_tree(&all, &[], &|_| true, 16384).expect("plan");
        let old = as_old(&first, &all);
        all.drain(0..3);
        let second = plan_tree(&all, &old, &|_| true, 16384).expect("plan");
        assert!(second.new_blocks().len() <= 3);
    }

    /// A first key changed after planning (a skinny extent item takes the
    /// level of its block in its key) must not reach the disk with the old
    /// key in the parent.
    #[test]
    fn a_plan_older_than_its_items_is_refused() {
        let mut all = items(30);
        let shape = plan_tree(&all, &[], &|_| true, 16384).expect("plan");
        let logicals: Vec<u64> = (1..=shape.new_blocks().len() as u64)
            .map(|n| n * 0x4000)
            .collect();
        let write = |all: &Items| emit(&shape, all, &logicals, 16384, 1, 2, &[0; 16], &[0; 16], 1);
        write(&all).expect("the items of the plan");
        let Some(Slot::New { range, .. }) = shape.levels[0].get(1) else {
            panic!("several leaves");
        };
        all[range.start].0.2 = 1;
        assert!(write(&all).is_err());
    }

    /// A node whose key for a child is not the child's first key (written so
    /// by v1.000ao and older) is written again, not kept.
    #[test]
    fn a_node_with_a_stale_key_is_repaired() {
        // small blocks: three levels, so a level-1 node is not the root
        let all: Items = (0..400).map(|i| (k(i, 1, 0), vec![0u8; 100])).collect();
        let first = plan_tree(&all, &[], &|_| true, 1024).expect("plan");
        assert_eq!(first.levels.len(), 3);
        let fine = plan_tree(&all, &as_old(&first, &all), &|_| true, 1024).expect("plan");
        assert_eq!(fine.new_blocks().len(), 1, "only the root");
        let mut old = as_old(&first, &all);
        let node = old.iter_mut().find(|b| b.level == 1).expect("a node");
        let stale = node.logical;
        node.children[1].0.2 = 99;
        let second = plan_tree(&all, &old, &|_| true, 1024).expect("plan");
        assert!(!second.kept().contains(&stale));
        assert_eq!(second.new_blocks().len(), 2, "the node and the root");
    }

    #[test]
    fn an_empty_tree_is_one_leaf() {
        let shape = plan_tree(&Vec::new(), &[], &|_| true, 16384).expect("plan");
        assert_eq!(shape.new_blocks().len(), 1);
    }
}
