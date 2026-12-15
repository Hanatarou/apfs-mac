//! Short-pointer AG B-trees (free space by block and by size, inodes, free
//! inodes, reverse mappings, reference counts): search, insert, delete and
//! update, with splits, borrowing, merges and root changes, all through the
//! transaction buffers.

use std::cmp::Ordering;

use super::Vol;
use super::alloc::magic;
use super::log::Blft;
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const NULLAGBLOCK: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tree {
    Bno,
    Cnt,
    Ino,
    Fino,
    Rmap,
    Refc,
}

impl Tree {
    pub fn magic(self, crc: bool) -> u32 {
        match (self, crc) {
            (Tree::Bno, true) => magic::ABTB3,
            (Tree::Bno, false) => magic::ABTB,
            (Tree::Cnt, true) => magic::ABTC3,
            (Tree::Cnt, false) => magic::ABTC,
            (Tree::Ino, true) => magic::IBT3,
            (Tree::Ino, false) => magic::IBT,
            (Tree::Fino, true) => magic::FIBT3,
            (Tree::Fino, false) => magic::FIBT,
            (Tree::Rmap, _) => magic::RMAP3,
            (Tree::Refc, _) => magic::REFC3,
        }
    }
    pub fn rec_len(self) -> usize {
        match self {
            Tree::Bno | Tree::Cnt => 8,
            Tree::Ino | Tree::Fino => 16,
            Tree::Rmap => 24,
            Tree::Refc => 12,
        }
    }
    pub fn key_len(self) -> usize {
        match self {
            Tree::Bno | Tree::Cnt => 8,
            Tree::Ino | Tree::Fino | Tree::Refc => 4,
            Tree::Rmap => 20,
        }
    }
    pub fn overlapping(self) -> bool {
        self == Tree::Rmap
    }
    fn slot(self) -> usize {
        if self.overlapping() {
            self.key_len() * 2
        } else {
            self.key_len()
        }
    }
    /// The (low) key of a record.
    pub fn key_of(self, r: &[u8]) -> Vec<u8> {
        match self {
            Tree::Bno | Tree::Cnt => r[0..8].to_vec(),
            Tree::Ino | Tree::Fino | Tree::Refc => r[0..4].to_vec(),
            Tree::Rmap => {
                let mut k = Vec::with_capacity(20);
                k.extend_from_slice(&r[0..4]);
                k.extend_from_slice(&r[8..16]);
                let off = be64(r, 16) & !super::alloc::RMAP_OFF_UNWRITTEN;
                k.extend_from_slice(&off.to_be_bytes());
                k
            }
        }
    }
    /// The high key of an rmap record.
    pub fn high_of(self, r: &[u8]) -> Vec<u8> {
        let mut k = self.key_of(r);
        let adj = be32(r, 4).saturating_sub(1);
        put32(&mut k, 0, be32(r, 0) + adj);
        let owner = be64(r, 8);
        let off = be64(&k, 12);
        let non_inode = owner >= super::alloc::OWN_MIN;
        if !non_inode && off & super::alloc::RMAP_OFF_BMBT == 0 {
            let flags = off & !super::alloc::RMAP_OFF_MASK;
            put64(
                &mut k,
                12,
                ((off & super::alloc::RMAP_OFF_MASK) + u64::from(adj)) | flags,
            );
        }
        k
    }
    pub fn cmp(self, a: &[u8], b: &[u8]) -> Ordering {
        match self {
            Tree::Bno | Tree::Ino | Tree::Fino | Tree::Refc => be32(a, 0).cmp(&be32(b, 0)),
            Tree::Cnt => (be32(a, 4), be32(a, 0)).cmp(&(be32(b, 4), be32(b, 0))),
            Tree::Rmap => (
                be32(a, 0),
                be64(a, 4),
                be64(a, 12) & !super::alloc::RMAP_OFF_UNWRITTEN,
            )
                .cmp(&(
                    be32(b, 0),
                    be64(b, 4),
                    be64(b, 12) & !super::alloc::RMAP_OFF_UNWRITTEN,
                )),
        }
    }
}

/// A decoded block.
#[derive(Debug, Clone)]
struct Node {
    blk: u32,
    level: u16,
    left: u32,
    right: u32,
    /// Records (leaf) or key slots (node; low+high for rmap).
    items: Vec<Vec<u8>>,
    ptrs: Vec<u32>,
}

fn hdr_len(crc: bool) -> usize {
    if crc { 56 } else { 16 }
}

impl Vol {
    fn bt_max(&self, tree: Tree, leaf: bool) -> usize {
        let room = self.sb.bs() - hdr_len(self.sb.crc());
        if leaf {
            room / tree.rec_len()
        } else {
            room / (tree.slot() + 4)
        }
    }

    fn bt_min(&self, tree: Tree, leaf: bool) -> usize {
        self.bt_max(tree, leaf) / 2
    }

    fn bt_load(&mut self, agno: u32, tree: Tree, blk: u32) -> Result<Node> {
        if blk == 0 || blk >= self.sb.ag_len(agno) {
            return Err(FsError::Corrupt(format!(
                "{tree:?} btree pointer {blk} outside AG {agno}"
            )));
        }
        let crc = self.sb.crc();
        let off = self.sb.agb_byte(agno, blk);
        let bs = self.sb.bs();
        let b = self.tget(off, bs, Blft::Btree)?.clone();
        if be32(&b, 0) != tree.magic(crc) {
            return Err(FsError::Corrupt(format!(
                "{tree:?} btree block {agno}/{blk}: bad magic"
            )));
        }
        if crc && (!crc_ok(&b, 52) || be32(&b, 48) != agno) {
            return Err(FsError::Corrupt(format!(
                "{tree:?} btree block {agno}/{blk}: checksum or owner"
            )));
        }
        let level = be16(&b, 4);
        let n = usize::from(be16(&b, 6));
        let h = hdr_len(crc);
        let leaf = level == 0;
        let max = self.bt_max(tree, leaf);
        if n > max {
            return Err(FsError::Corrupt(format!(
                "{tree:?} btree block {agno}/{blk}: too many records"
            )));
        }
        let mut items = Vec::with_capacity(n);
        let mut ptrs = Vec::new();
        if leaf {
            let rl = tree.rec_len();
            for i in 0..n {
                items.push(b[h + i * rl..h + (i + 1) * rl].to_vec());
            }
        } else {
            let sl = tree.slot();
            for i in 0..n {
                items.push(b[h + i * sl..h + (i + 1) * sl].to_vec());
                ptrs.push(be32(&b, h + max * sl + i * 4));
            }
        }
        Ok(Node {
            blk,
            level,
            left: be32(&b, 8),
            right: be32(&b, 12),
            items,
            ptrs,
        })
    }

    fn bt_store(&mut self, agno: u32, tree: Tree, n: &Node) -> Result<()> {
        let crc = self.sb.crc();
        let off = self.sb.agb_byte(agno, n.blk);
        let bs = self.sb.bs();
        let max = self.bt_max(tree, n.level == 0);
        let uuid = self.sb.meta_uuid;
        let daddr = off >> 9;
        let b = self.tget(off, bs, Blft::Btree)?;
        b.fill(0);
        put32(b, 0, tree.magic(crc));
        put16(b, 4, n.level);
        put16(b, 6, n.items.len() as u16);
        put32(b, 8, n.left);
        put32(b, 12, n.right);
        let h = hdr_len(crc);
        if crc {
            put64(b, 16, daddr);
            b[32..48].copy_from_slice(&uuid);
            put32(b, 48, agno);
        }
        if n.level == 0 {
            let rl = tree.rec_len();
            for (i, r) in n.items.iter().enumerate() {
                b[h + i * rl..h + (i + 1) * rl].copy_from_slice(r);
            }
        } else {
            let sl = tree.slot();
            for (i, k) in n.items.iter().enumerate() {
                b[h + i * sl..h + (i + 1) * sl].copy_from_slice(k);
                put32(b, h + max * sl + i * 4, n.ptrs[i]);
            }
        }
        if crc {
            set_crc(b, 52);
        }
        Ok(())
    }

    /// The key slot that describes a node in its parent.
    fn bt_keys(&self, tree: Tree, n: &Node) -> Vec<u8> {
        if n.items.is_empty() {
            return vec![0u8; tree.slot()];
        }
        let kl = tree.key_len();
        if n.level == 0 {
            let mut k = tree.key_of(&n.items[0]);
            if tree.overlapping() {
                let mut hi = tree.high_of(&n.items[0]);
                for r in &n.items[1..] {
                    let h = tree.high_of(r);
                    if tree.cmp(&h, &hi) == Ordering::Greater {
                        hi = h;
                    }
                }
                k.extend_from_slice(&hi);
            }
            k
        } else {
            let mut k = n.items[0][..kl].to_vec();
            if tree.overlapping() {
                let mut hi = n.items[0][kl..].to_vec();
                for s in &n.items[1..] {
                    if tree.cmp(&s[kl..], &hi) == Ordering::Greater {
                        hi = s[kl..].to_vec();
                    }
                }
                k.extend_from_slice(&hi);
            }
            k
        }
    }

    /// Descends to the leaf where `key` belongs. Returns the nodes on the
    /// way (root first) and, per node, the slot taken (for the leaf: the
    /// first record whose key is not below `key`).
    fn bt_descend(&mut self, agno: u32, tree: Tree, key: &[u8]) -> Result<Vec<(Node, usize)>> {
        let (root, levels) = self.bt_root(agno, tree)?;
        if levels == 0 || levels > 9 {
            return Err(FsError::Corrupt(format!(
                "{tree:?} btree of AG {agno}: bad height"
            )));
        }
        let mut path = Vec::new();
        let mut blk = root;
        for l in (0..levels).rev() {
            let n = self.bt_load(agno, tree, blk)?;
            if u32::from(n.level) != l {
                return Err(FsError::Corrupt(format!(
                    "{tree:?} btree of AG {agno}: wrong level"
                )));
            }
            if l == 0 {
                let idx = n
                    .items
                    .partition_point(|r| tree.cmp(&tree.key_of(r), key) == Ordering::Less);
                path.push((n, idx));
            } else {
                if n.items.is_empty() {
                    return Err(FsError::Corrupt(format!(
                        "{tree:?} btree of AG {agno}: empty node"
                    )));
                }
                let kl = tree.key_len();
                let p = n
                    .items
                    .partition_point(|s| tree.cmp(&s[..kl], key) != Ordering::Greater);
                let idx = p.saturating_sub(1);
                blk = n.ptrs[idx];
                path.push((n, idx));
            }
        }
        Ok(path)
    }

    /// The first record found walking the leaves from `start`: rightwards
    /// (its first record) or leftwards (its last), skipping empty leaves.
    fn sibling_scan(&mut self, agno: u32, tree: Tree, start: u32, right: bool) -> Result<Option<Vec<u8>>> {
        let mut at = start;
        for _ in 0..1024 {
            if at == NULLAGBLOCK {
                return Ok(None);
            }
            let n = self.bt_load(agno, tree, at)?;
            let rec = if right { n.items.first() } else { n.items.last() };
            if let Some(r) = rec {
                return Ok(Some(r.clone()));
            }
            at = if right { n.right } else { n.left };
        }
        Err(FsError::Corrupt("empty btree leaves".into()))
    }

    /// First record whose key is >= `key`.
    pub fn bt_ge(&mut self, agno: u32, tree: Tree, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let path = self.bt_descend(agno, tree, key)?;
        let (leaf, idx) = path.last().expect("leaf");
        if *idx < leaf.items.len() {
            return Ok(Some(leaf.items[*idx].clone()));
        }
        self.sibling_scan(agno, tree, leaf.right, true)
    }

    /// Last record whose key is <= `key`.
    pub fn bt_le(&mut self, agno: u32, tree: Tree, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let path = self.bt_descend(agno, tree, key)?;
        let (leaf, idx) = path.last().expect("leaf");
        if *idx < leaf.items.len()
            && tree.cmp(&tree.key_of(&leaf.items[*idx]), key) == Ordering::Equal
        {
            return Ok(Some(leaf.items[*idx].clone()));
        }
        if *idx > 0 {
            return Ok(Some(leaf.items[idx - 1].clone()));
        }
        self.sibling_scan(agno, tree, leaf.left, false)
    }

    /// The record right after the one with key `key`.
    pub fn bt_next(&mut self, agno: u32, tree: Tree, rec: &[u8]) -> Result<Option<Vec<u8>>> {
        let key = tree.key_of(rec);
        let path = self.bt_descend(agno, tree, &key)?;
        let (leaf, mut idx) = path.last().cloned().expect("leaf");
        while idx < leaf.items.len()
            && tree.cmp(&tree.key_of(&leaf.items[idx]), &key) != Ordering::Greater
        {
            idx += 1;
        }
        if idx < leaf.items.len() {
            return Ok(Some(leaf.items[idx].clone()));
        }
        self.sibling_scan(agno, tree, leaf.right, true)
    }

    /// The record right before the one with key `key`.
    pub fn bt_prev(&mut self, agno: u32, tree: Tree, rec: &[u8]) -> Result<Option<Vec<u8>>> {
        let key = tree.key_of(rec);
        let path = self.bt_descend(agno, tree, &key)?;
        let (leaf, idx) = path.last().cloned().expect("leaf");
        if idx > 0 {
            return Ok(Some(leaf.items[idx - 1].clone()));
        }
        self.sibling_scan(agno, tree, leaf.left, false)
    }

    /// Sets the parent slot of each node on the path to its keys, going up
    /// while something changes. `from` is the level whose node changed.
    fn bt_fix_keys(
        &mut self,
        agno: u32,
        tree: Tree,
        path: &mut [(Node, usize)],
        from: usize,
    ) -> Result<()> {
        // path[0] is the root; level i of the tree is path[len-1-i].
        let depth = path.len();
        let mut i = depth - 1 - from;
        while i > 0 {
            let keys = self.bt_keys(tree, &path[i].0);
            let (parent, slot) = (&mut path[i - 1].0, path[i - 1].1);
            if parent.items[slot] == keys {
                break;
            }
            parent.items[slot] = keys;
            let p = parent.clone();
            self.bt_store(agno, tree, &p)?;
            i -= 1;
        }
        Ok(())
    }

    /// Inserts a record (its key must not be present).
    pub fn bt_insert(&mut self, agno: u32, tree: Tree, rec: &[u8]) -> Result<()> {
        let key = tree.key_of(rec);
        let mut path = self.bt_descend(agno, tree, &key)?;
        {
            let (leaf, idx) = path.last_mut().expect("leaf");
            if *idx < leaf.items.len()
                && tree.cmp(&tree.key_of(&leaf.items[*idx]), &key) == Ordering::Equal
            {
                return Err(FsError::Corrupt(format!(
                    "{tree:?} btree: record already present"
                )));
            }
            leaf.items.insert(*idx, rec.to_vec());
        }
        continue_split(self, agno, tree, &mut path, 0)?;
        self.bt_fix_keys_all(agno, tree, &mut path)
    }

    /// Fixes the keys of the whole path from the leaf up.
    fn bt_fix_keys_all(&mut self, agno: u32, tree: Tree, path: &mut [(Node, usize)]) -> Result<()> {
        // Reload the nodes of the path: splits may have stored newer copies.
        for p in path.iter_mut() {
            p.0 = self.bt_load(agno, tree, p.0.blk)?;
        }
        for i in (1..path.len()).rev() {
            let keys = self.bt_keys(tree, &path[i].0);
            let slot = path[i - 1].1;
            if slot < path[i - 1].0.items.len() && path[i - 1].0.ptrs[slot] == path[i].0.blk {
                if path[i - 1].0.items[slot] != keys {
                    path[i - 1].0.items[slot] = keys;
                    let p = path[i - 1].0.clone();
                    self.bt_store(agno, tree, &p)?;
                }
            } else {
                return Err(FsError::Corrupt(format!(
                    "{tree:?} btree path lost during an update"
                )));
            }
        }
        Ok(())
    }

    /// Replaces the record that has the same key as `rec`.
    pub fn bt_update(&mut self, agno: u32, tree: Tree, rec: &[u8]) -> Result<()> {
        let key = tree.key_of(rec);
        let mut path = self.bt_descend(agno, tree, &key)?;
        {
            let (leaf, idx) = path.last_mut().expect("leaf");
            if *idx >= leaf.items.len()
                || tree.cmp(&tree.key_of(&leaf.items[*idx]), &key) != Ordering::Equal
            {
                return Err(FsError::Corrupt(format!(
                    "{tree:?} btree: record to update not found"
                )));
            }
            leaf.items[*idx] = rec.to_vec();
            let n = leaf.clone();
            self.bt_store(agno, tree, &n)?;
        }
        self.bt_fix_keys(agno, tree, &mut path, 0)
    }

    /// Deletes the record whose key is `key`.
    pub fn bt_delete(&mut self, agno: u32, tree: Tree, key: &[u8]) -> Result<()> {
        let mut path = self.bt_descend(agno, tree, key)?;
        let depth = path.len();
        {
            let (leaf, idx) = path.last_mut().expect("leaf");
            if *idx >= leaf.items.len()
                || tree.cmp(&tree.key_of(&leaf.items[*idx]), key) != Ordering::Equal
            {
                return Err(FsError::Corrupt(format!(
                    "{tree:?} btree: record to delete not found"
                )));
            }
            leaf.items.remove(*idx);
        }
        let mut lvl = 0usize;
        loop {
            let pi = depth - 1 - lvl;
            let leaf = lvl == 0;
            if pi == 0 {
                let root = path[0].0.clone();
                if !leaf && root.items.len() == 1 {
                    // A root with one child gives way to the child.
                    let (_, levels) = self.bt_root(agno, tree)?;
                    self.bt_set_root(agno, tree, root.ptrs[0], levels - 1)?;
                    self.bt_free_block(agno, tree, root.blk)?;
                } else {
                    self.bt_store(agno, tree, &root)?;
                }
                return Ok(());
            }
            let min = self.bt_min(tree, leaf);
            if path[pi].0.items.len() >= min {
                let n = path[pi].0.clone();
                self.bt_store(agno, tree, &n)?;
                return self.bt_fix_keys(agno, tree, &mut path, lvl);
            }
            let pslot = path[pi - 1].1;
            let parent_len = path[pi - 1].0.items.len();
            if parent_len < 2 {
                // No sibling to balance with (a one-child root above).
                let n = path[pi].0.clone();
                self.bt_store(agno, tree, &n)?;
                return self.bt_fix_keys(agno, tree, &mut path, lvl);
            }
            let use_right = pslot + 1 < parent_len;
            let sib_slot = if use_right { pslot + 1 } else { pslot - 1 };
            let sib_blk = path[pi - 1].0.ptrs[sib_slot];
            let mut sib = self.bt_load(agno, tree, sib_blk)?;
            let mut node = path[pi].0.clone();
            if sib.items.len() > min {
                // Borrow one entry.
                if use_right {
                    node.items.push(sib.items.remove(0));
                    if !leaf {
                        node.ptrs.push(sib.ptrs.remove(0));
                    }
                } else {
                    node.items.insert(0, sib.items.pop().expect("sibling"));
                    if !leaf {
                        node.ptrs.insert(0, sib.ptrs.pop().expect("sibling"));
                    }
                }
                self.bt_store(agno, tree, &node)?;
                self.bt_store(agno, tree, &sib)?;
                path[pi].0 = node.clone();
                let sk = self.bt_keys(tree, &sib);
                path[pi - 1].0.items[sib_slot] = sk;
                let nk = self.bt_keys(tree, &node);
                path[pi - 1].0.items[pslot] = nk;
                let p = path[pi - 1].0.clone();
                self.bt_store(agno, tree, &p)?;
                return self.bt_fix_keys(agno, tree, &mut path, lvl + 1);
            }
            // Merge with the sibling: the left one keeps everything.
            let (mut l, r, r_slot) = if use_right {
                (node, sib, pslot + 1)
            } else {
                (sib, node, pslot)
            };
            l.items.extend(r.items.iter().cloned());
            l.ptrs.extend(r.ptrs.iter().cloned());
            l.right = r.right;
            self.bt_store(agno, tree, &l)?;
            if r.right != NULLAGBLOCK {
                let mut rr = self.bt_load(agno, tree, r.right)?;
                rr.left = l.blk;
                self.bt_store(agno, tree, &rr)?;
            }
            self.bt_free_block(agno, tree, r.blk)?;
            let lk = self.bt_keys(tree, &l);
            {
                let (parent, slot) = &mut path[pi - 1];
                parent.items.remove(r_slot);
                parent.ptrs.remove(r_slot);
                let l_slot = r_slot - 1;
                parent.items[l_slot] = lk;
                *slot = l_slot;
            }
            path[pi].0 = l;
            lvl += 1;
        }
    }
}

/// Continues splitting from `lvl` after the path moved to a right half.
fn continue_split(
    vol: &mut Vol,
    agno: u32,
    tree: Tree,
    path: &mut Vec<(Node, usize)>,
    mut lvl: usize,
) -> Result<()> {
    let depth = path.len();
    loop {
        let pi = depth - 1 - lvl;
        let leaf = lvl == 0;
        let max = vol.bt_max(tree, leaf);
        if path[pi].0.items.len() <= max {
            let n = path[pi].0.clone();
            return vol.bt_store(agno, tree, &n);
        }
        let nb = vol.bt_alloc_block(agno, tree)?;
        let node = &mut path[pi].0;
        let half = node.items.len() / 2;
        let r_items = node.items.split_off(half);
        let r_ptrs = if leaf {
            Vec::new()
        } else {
            node.ptrs.split_off(half)
        };
        let right = Node {
            blk: nb,
            level: node.level,
            left: node.blk,
            right: node.right,
            items: r_items,
            ptrs: r_ptrs,
        };
        let old_right = node.right;
        node.right = nb;
        let left = node.clone();
        let go_right = path[pi].1 >= half;
        if go_right {
            path[pi].1 -= half;
            path[pi].0 = right.clone();
        }
        vol.bt_store(agno, tree, &left)?;
        vol.bt_store(agno, tree, &right)?;
        if old_right != NULLAGBLOCK {
            let mut r = vol.bt_load(agno, tree, old_right)?;
            r.left = nb;
            vol.bt_store(agno, tree, &r)?;
        }
        let lk = vol.bt_keys(tree, &left);
        let rk = vol.bt_keys(tree, &right);
        if pi == 0 {
            let rb = vol.bt_alloc_block(agno, tree)?;
            let root = Node {
                blk: rb,
                level: left.level + 1,
                left: NULLAGBLOCK,
                right: NULLAGBLOCK,
                items: vec![lk, rk],
                ptrs: vec![left.blk, nb],
            };
            vol.bt_store(agno, tree, &root)?;
            let (_, levels) = vol.bt_root(agno, tree)?;
            vol.bt_set_root(agno, tree, rb, levels + 1)?;
            // The path gains the new root on top.
            path.insert(0, (root, usize::from(go_right)));
            return Ok(());
        }
        let (parent, slot) = &mut path[pi - 1];
        parent.items[*slot] = lk;
        parent.items.insert(*slot + 1, rk);
        parent.ptrs.insert(*slot + 1, nb);
        if go_right {
            *slot += 1;
        }
        lvl += 1;
    }
}
