//! Replay of the tree log (`log_root` of the superblock): what Linux
//! confirmed with `fsync` after the last transaction commit. The log is a
//! tree of roots, one log tree per subvolume, holding inode items, names
//! (inode refs and directory index entries with the ranges they cover), file
//! extents, extended attributes and checksums. Replaying it into the loaded
//! trees and committing makes the volume the one the kernel would have
//! after its own replay.
//!
//! Order, as in the kernel: first every inode item (a truncated file loses
//! its extents beyond the new size), then everything else in key order, then
//! the directory ranges (entries inside a logged range that the log does not
//! hold were removed), then the counters that depend on the rest (link
//! counts, directory sizes, bytes used by a file).

use super::file_type;
use super::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const TREE_LOG_OBJECTID: u64 = u64::MAX - 5;
const T_DIR_LOG_INDEX: u8 = 72;

/// What the replay of one subvolume has seen.
#[derive(Default)]
struct State {
    /// Inodes of the log with link count 0: nothing of them is replayed.
    ignore: HashSet<u64>,
    /// Inodes whose counters must be recomputed at the end.
    dirty: BTreeSet<u64>,
    /// Logged DIR_INDEX numbers of each directory.
    indexes: HashMap<u64, HashSet<u64>>,
    /// Logged names of each inode: parent -> names.
    refs: HashMap<u64, BTreeMap<u64, Vec<Vec<u8>>>>,
    /// Logged xattr keys of each inode.
    xattrs: HashMap<u64, HashSet<Key>>,
    /// Data extents this replay registered.
    added: Vec<(u64, u64)>,
}

struct Entry {
    loc: Key,
    transid: u64,
    ftype: u8,
    name: Vec<u8>,
}

fn dir_entries(d: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 30 <= d.len() {
        let name_len = get16(d, p + 27) as usize;
        let data_len = get16(d, p + 25) as usize;
        let end = p + 30 + name_len + data_len;
        if end > d.len() {
            break;
        }
        out.push(Entry {
            loc: (get64(d, p), d[p + 8], get64(d, p + 9)),
            transid: get64(d, p + 17),
            ftype: d[p + 29],
            name: d[p + 30..p + 30 + name_len].to_vec(),
        });
        p = end;
    }
    out
}

fn entry_bytes(e: &Entry) -> Vec<u8> {
    crate::fs_btrfs::dir_item_bytes(e.loc, e.transid, e.ftype, &e.name)
}

/// (index, name) pairs of an INODE_REF item.
fn ref_names(d: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 10 <= d.len() {
        let n = get16(d, p + 8) as usize;
        if p + 10 + n > d.len() {
            break;
        }
        out.push((get64(d, p), d[p + 10..p + 10 + n].to_vec()));
        p += 10 + n;
    }
    out
}

/// (parent, index, name) of an INODE_EXTREF item.
fn extref_names(d: &[u8]) -> Vec<(u64, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 18 <= d.len() {
        let n = get16(d, p + 16) as usize;
        if p + 18 + n > d.len() {
            break;
        }
        out.push((get64(d, p), get64(d, p + 8), d[p + 18..p + 18 + n].to_vec()));
        p += 18 + n;
    }
    out
}

impl<'a> Txn<'a> {
    /// Replays the log whose root is at `log_root`.
    pub(in super::super) fn replay_log(&mut self, log_root: u64, level: u8) -> Result<()> {
        let node = u64::from(self.fs.node_size);
        let (roots, blocks) = collect_tree(self.fs, log_root, level)?;
        // Until the commit the log is the only copy of what it holds: its
        // blocks must not be handed out again.
        let mut pins: Vec<u64> = blocks.iter().map(|b| b.logical).collect();
        let mut logs = Vec::new();
        for (key, d) in &roots {
            if key.0 == TREE_LOG_OBJECTID && key.1 == KEY_ROOT_ITEM && d.len() >= 239 {
                let (items, blocks) = collect_tree(self.fs, get64(d, 176), d[238])?;
                pins.extend(blocks.iter().map(|b| b.logical));
                logs.push((key.2, items));
            }
        }
        for logical in pins {
            if let Some(b) = self
                .bgs
                .iter_mut()
                .find(|b| logical >= b.start && logical < b.start + b.len)
            {
                b.reserve(logical, node);
            }
        }
        for (tree, items) in logs {
            let known = self
                .items(ROOT_TREE)
                .iter()
                .any(|(kk, _)| kk.0 == tree && kk.1 == KEY_ROOT_ITEM);
            if !known {
                continue; // the subvolume was deleted after the log was written
            }
            self.select_tree(tree)?;
            self.replay_tree(&items)?;
        }
        self.select_tree(FS_TREE)?;
        Ok(())
    }

    fn replay_tree(&mut self, log: &Items) -> Result<()> {
        let mut st = Self::replay_collect(log);
        self.replay_inodes(log, &mut st)?;
        self.replay_entries(log, &mut st)?;
        self.replay_gaps(log, &mut st);
        self.replay_all_names(&mut st);
        self.settle_log(&mut st)?;
        self.replay_free_orphans(&mut st)
    }

    /// What the log says: the names, indexes and attributes it holds.
    fn replay_collect(log: &Items) -> State {
        let mut st = State::default();
        for (key, d) in log {
            match key.1 {
                T_INODE_ITEM if d.len() >= 160 && get32(d, 40) == 0 => {
                    st.ignore.insert(key.0);
                }
                T_INODE_REF => {
                    st.refs
                        .entry(key.0)
                        .or_default()
                        .entry(key.2)
                        .or_default()
                        .extend(ref_names(d).into_iter().map(|(_, n)| n));
                }
                T_INODE_EXTREF => {
                    for (parent, _, n) in extref_names(d) {
                        st.refs
                            .entry(key.0)
                            .or_default()
                            .entry(parent)
                            .or_default()
                            .push(n);
                    }
                }
                T_DIR_INDEX => {
                    st.indexes.entry(key.0).or_default().insert(key.2);
                }
                T_XATTR_ITEM => {
                    st.xattrs.entry(key.0).or_default().insert(*key);
                }
                _ => {}
            }
        }
        st
    }

    /// Stage 1 of a replay: the inodes.
    fn replay_inodes(&mut self, log: &Items, st: &mut State) -> Result<()> {
        let sector = u64::from(self.fs.sector_size);
        for (key, d) in log {
            if key.1 != T_INODE_ITEM || d.len() < 160 || st.ignore.contains(&key.0) {
                continue;
            }
            let oid = key.0;
            let mode = get32(d, 52);
            let size = get64(d, 16);
            let reg = mode & 0xF000 == 0x8000;
            let fresh = get64(d, 0) != 0;
            match self.fs_item(*key) {
                Some(mut cur) if cur.len() >= 160 => {
                    if !fresh {
                        // logged only to say that it exists
                        if reg && get32(&cur, 52) & 0xF000 == 0x8000 && size != 0 {
                            cur[16..24].copy_from_slice(&size.to_le_bytes());
                        }
                        self.tree_insert(self.tree, *key, cur);
                    } else {
                        if reg {
                            self.drop_extents(oid, size.next_multiple_of(sector), u64::MAX)?;
                        }
                        let mut item = d.clone();
                        if mode & 0xF000 == 0x4000 {
                            // the log keeps something else there for folders
                            item[24..32].copy_from_slice(&cur[24..32]);
                        }
                        self.tree_insert(self.tree, *key, item);
                    }
                }
                _ => {
                    let mut item = d.clone();
                    if mode & 0xF000 == 0x4000 {
                        item[24..32].fill(0);
                    }
                    self.tree_insert(self.tree, *key, item);
                }
            }
            st.dirty.insert(oid);
            if fresh {
                // extended attributes the log does not hold are gone
                let gone: Vec<Key> = self
                    .range(oid, T_XATTR_ITEM)
                    .into_iter()
                    .map(|(kk, _)| kk)
                    .filter(|kk| !st.xattrs.get(&oid).is_some_and(|s| s.contains(kk)))
                    .collect();
                for kk in gone {
                    self.tree_remove(self.tree, kk);
                }
            }
        }
        self.mark(self.tree);
        Ok(())
    }

    /// Stage 2 of a replay: the rest, in key order.
    fn replay_entries(&mut self, log: &Items, st: &mut State) -> Result<()> {
        for (key, d) in log {
            if st.ignore.contains(&key.0) {
                continue;
            }
            match key.1 {
                T_INODE_REF => {
                    for (index, name) in ref_names(d) {
                        self.replay_name(st, key.2, index, &name, key.0, None)?;
                    }
                }
                T_INODE_EXTREF => {
                    for (parent, index, name) in extref_names(d) {
                        self.replay_name(st, parent, index, &name, key.0, None)?;
                    }
                }
                T_DIR_INDEX => {
                    for e in dir_entries(d) {
                        if e.loc.1 != T_INODE_ITEM {
                            continue;
                        }
                        self.replay_name(st, key.0, key.2, &e.name, e.loc.0, Some(e.transid))?;
                    }
                }
                T_XATTR_ITEM => {
                    if self.fs_item(k(key.0, T_INODE_ITEM, 0)).is_some() {
                        self.tree_insert(self.tree, *key, d.clone());
                    }
                }
                T_EXTENT_DATA => {
                    if self.fs_item(k(key.0, T_INODE_ITEM, 0)).is_some() {
                        self.replay_extent(st, key.0, key.2, d)?;
                        st.dirty.insert(key.0);
                    }
                }
                T_EXTENT_CSUM if key.0 == CSUM_OBJECTID => {
                    let size = self.csum.size() as u64;
                    let sector = u64::from(self.fs.sector_size);
                    let len = d.len() as u64 / size * sector;
                    self.remove_data_csums(key.2, len)?;
                    self.tree_insert(CSUM_TREE, *key, d.clone());
                    self.mark(CSUM_TREE);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Unlinks the names the log leaves out of the ranges it covers.
    fn replay_gaps(&mut self, log: &Items, st: &mut State) {
        for (key, d) in log {
            if key.1 != T_DIR_LOG_INDEX || d.len() < 8 || st.ignore.contains(&key.0) {
                continue;
            }
            let (dir, start, end) = (key.0, key.2, get64(d, 0));
            let logged = st.indexes.get(&dir).cloned().unwrap_or_default();
            let gone: Vec<(u64, Entry)> = self
                .range(dir, T_DIR_INDEX)
                .into_iter()
                .filter(|(kk, _)| kk.2 >= start && kk.2 <= end && !logged.contains(&kk.2))
                .flat_map(|(kk, dd)| dir_entries(&dd).into_iter().map(move |e| (kk.2, e)))
                .collect();
            for (_, e) in gone {
                if e.loc.1 == T_INODE_ITEM {
                    self.log_unlink(st, dir, &e.name, e.loc);
                }
            }
        }
    }

    /// The names an inode has in the log are all of its names.
    fn replay_all_names(&mut self, st: &mut State) {
        let inodes: Vec<u64> = st.refs.keys().copied().collect();
        for oid in inodes {
            if st.ignore.contains(&oid) || self.fs_item(k(oid, T_INODE_ITEM, 0)).is_none() {
                continue;
            }
            let logged = st.refs[&oid].clone();
            let mut have: Vec<(u64, Vec<u8>)> = Vec::new();
            for (kk, dd) in self.range(oid, T_INODE_REF) {
                for (_, n) in ref_names(&dd) {
                    have.push((kk.2, n));
                }
            }
            for (_, dd) in self.range(oid, T_INODE_EXTREF) {
                for (p, _, n) in extref_names(&dd) {
                    have.push((p, n));
                }
            }
            for (parent, name) in have {
                if !logged.get(&parent).is_some_and(|v| v.contains(&name)) {
                    self.log_unlink(st, parent, &name, k(oid, T_INODE_ITEM, 0));
                }
            }
        }
    }

    /// An extent of a file that did not survive the replay (made, logged,
    /// removed) is nobody's: its space goes back.
    fn replay_free_orphans(&mut self, st: &mut State) -> Result<()> {
        let used: HashSet<u64> = self
            .fs_items()
            .iter()
            .filter(|(kk, d)| kk.1 == T_EXTENT_DATA && d.len() >= 53 && (d[20] == 1 || d[20] == 2))
            .map(|(_, d)| get64(d, 21))
            .collect();
        for (disk, len) in std::mem::take(&mut st.added) {
            if used.contains(&disk) {
                continue;
            }
            self.tree_remove(EXTENT_TREE, k(disk, T_EXTENT_ITEM, len));
            self.remove_data_csums(disk, len)?;
            self.free_range(disk, len);
            self.mark(EXTENT_TREE);
            self.mark(FST_TREE);
        }
        Ok(())
    }

    /// The items of one object and type, in order.
    fn range(&self, oid: u64, typ: u8) -> Vec<(Key, Vec<u8>)> {
        let items = self.fs_items();
        let from = items.partition_point(|(kk, _)| (kk.0, kk.1) < (oid, typ));
        items[from..]
            .iter()
            .take_while(|(kk, _)| kk.0 == oid && kk.1 == typ)
            .cloned()
            .collect()
    }

    /// One name of one inode in one directory, as the log has it.
    fn replay_name(
        &mut self,
        st: &mut State,
        parent: u64,
        index: u64,
        name: &[u8],
        oid: u64,
        transid: Option<u64>,
    ) -> Result<()> {
        if parent == oid {
            return Ok(()); // the ".." of the root folder has no entry
        }
        let (Some(pi), Some(ci)) = (
            self.fs_item(k(parent, T_INODE_ITEM, 0)),
            self.fs_item(k(oid, T_INODE_ITEM, 0)),
        ) else {
            return Ok(()); // one of them is gone for good
        };
        if pi.len() < 160 || ci.len() < 160 {
            return Ok(());
        }
        let loc = k(oid, T_INODE_ITEM, 0);
        let hash = name_hash(name) as u64;
        // the name is taken by something else, or the slot is
        let hashed = self
            .fs_item(k(parent, T_DIR_ITEM, hash))
            .unwrap_or_default();
        if let Some(e) = dir_entries(&hashed).into_iter().find(|e| e.name == name) {
            if e.loc != loc {
                self.log_unlink(st, parent, name, e.loc);
            }
        }
        if let Some(d) = self.fs_item(k(parent, T_DIR_INDEX, index)) {
            if let Some(e) = dir_entries(&d).into_iter().next() {
                if e.name != name || e.loc != loc {
                    self.log_unlink(st, parent, &e.name, e.loc);
                }
            }
        }
        let entry = Entry {
            loc,
            transid: transid.unwrap_or_else(|| get64(&ci, 0)),
            ftype: file_type(get32(&ci, 52)),
            name: name.to_vec(),
        };
        let bytes = entry_bytes(&entry);
        let mut hashed = self
            .fs_item(k(parent, T_DIR_ITEM, hash))
            .unwrap_or_default();
        if !dir_entries(&hashed).iter().any(|e| e.name == name) {
            hashed.extend_from_slice(&bytes);
            self.tree_insert(self.tree, k(parent, T_DIR_ITEM, hash), hashed);
        }
        self.tree_insert(self.tree, k(parent, T_DIR_INDEX, index), bytes);
        let mut iref = self
            .fs_item(k(oid, T_INODE_REF, parent))
            .unwrap_or_default();
        if !ref_names(&iref).iter().any(|(_, n)| n == name) {
            let mut one = Vec::new();
            put64(&mut one, index);
            put16(&mut one, name.len() as u16);
            one.extend_from_slice(name);
            iref.extend_from_slice(&one);
            self.tree_insert(self.tree, k(oid, T_INODE_REF, parent), iref);
        }
        st.dirty.insert(oid);
        st.dirty.insert(parent);
        self.mark(self.tree);
        Ok(())
    }

    /// Takes a name out of a directory, with the inode's reference to it.
    fn log_unlink(&mut self, st: &mut State, parent: u64, name: &[u8], loc: Key) {
        let idx: Vec<Key> = self
            .range(parent, T_DIR_INDEX)
            .into_iter()
            .filter(|(_, d)| dir_entries(d).iter().any(|e| e.name == name))
            .map(|(kk, _)| kk)
            .collect();
        for kk in idx {
            self.tree_remove(self.tree, kk);
        }
        self.drop_name(k(parent, T_DIR_ITEM, name_hash(name) as u64), 30, 27, name);
        if loc.1 == T_INODE_ITEM {
            self.drop_name(k(loc.0, T_INODE_REF, parent), 10, 8, name);
            for (kk, d) in self.range(loc.0, T_INODE_EXTREF) {
                if extref_names(&d)
                    .iter()
                    .any(|(p, _, n)| *p == parent && n == name)
                {
                    let mut kept = Vec::new();
                    for (p, i, n) in extref_names(&d) {
                        if !(p == parent && n == name) {
                            put64(&mut kept, p);
                            put64(&mut kept, i);
                            put16(&mut kept, n.len() as u16);
                            kept.extend_from_slice(&n);
                        }
                    }
                    if kept.is_empty() {
                        self.tree_remove(self.tree, kk);
                    } else {
                        self.tree_insert(self.tree, kk, kept);
                    }
                }
            }
            st.dirty.insert(loc.0);
        }
        st.dirty.insert(parent);
        self.mark(self.tree);
    }

    /// Makes room for [from, to) in the file: extents that stick out of the
    /// range are cut, those inside go.
    fn drop_extents(&mut self, oid: u64, from: u64, to: u64) -> Result<()> {
        let sector = u64::from(self.fs.sector_size);
        for (key, d) in self.range(oid, T_EXTENT_DATA) {
            if d.len() < 21 {
                continue;
            }
            let s = key.2;
            let (e, inline) = if d[20] == 0 {
                (
                    s.saturating_add(get64(&d, 8).next_multiple_of(sector)),
                    true,
                )
            } else if d.len() >= 53 {
                (s.saturating_add(get64(&d, 45)), false)
            } else {
                continue;
            };
            if s >= to || e <= from {
                continue;
            }
            self.tree_remove(self.tree, key);
            if inline {
                continue;
            }
            let disk = get64(&d, 21) != 0;
            if s < from {
                let mut left = d.clone();
                left[45..53].copy_from_slice(&(from - s).to_le_bytes());
                self.tree_insert(self.tree, key, left);
            }
            if e > to {
                let cut = to - s;
                let mut right = d.clone();
                if disk {
                    let off = get64(&d, 37) + cut;
                    right[37..45].copy_from_slice(&off.to_le_bytes());
                }
                right[45..53].copy_from_slice(&(e - to).to_le_bytes());
                self.tree_insert(self.tree, k(oid, T_EXTENT_DATA, to), right);
            }
        }
        self.mark(self.tree);
        Ok(())
    }

    /// One logged file extent.
    fn replay_extent(&mut self, st: &mut State, oid: u64, off: u64, d: &[u8]) -> Result<()> {
        let sector = u64::from(self.fs.sector_size);
        let key = k(oid, T_EXTENT_DATA, off);
        if d.len() < 21 {
            return Ok(());
        }
        if self.fs_item(key).as_deref() == Some(d) {
            return Ok(());
        }
        let end = if d[20] == 0 {
            off + get64(d, 8).next_multiple_of(sector)
        } else if d.len() >= 53 {
            off + get64(d, 45)
        } else {
            return Err(FsError::Corrupt("short file extent in the log".into()));
        };
        self.drop_extents(oid, off, end)?;
        if d[20] != 0 && get64(d, 21) != 0 {
            let (disk, len) = (get64(d, 21), get64(d, 29));
            let items = self.items(EXTENT_TREE);
            let at = items.partition_point(|(kk, _)| (kk.0, kk.1) < (disk, T_EXTENT_ITEM));
            let known = items
                .get(at)
                .is_some_and(|(kk, _)| kk.0 == disk && kk.1 == T_EXTENT_ITEM);
            if !known {
                let Some(b) = self
                    .bgs
                    .iter_mut()
                    .find(|b| disk >= b.start && disk < b.start + b.len)
                else {
                    return Err(FsError::Corrupt(
                        "a logged extent is outside the volume".into(),
                    ));
                };
                if !b.take(disk, len) {
                    return Err(FsError::WriteRefused(
                        "the log names space that is no longer free".into(),
                    ));
                }
                self.add_data_extent(disk, len);
                st.added.push((disk, len));
                self.mark(FST_TREE);
            }
        }
        self.tree_insert(self.tree, key, d.to_vec());
        self.mark(self.tree);
        Ok(())
    }

    /// Link counts, directory sizes and bytes used, from what is there now.
    fn settle_log(&mut self, st: &mut State) -> Result<()> {
        let todo: Vec<u64> = st.dirty.iter().copied().collect();
        for oid in todo {
            let key = k(oid, T_INODE_ITEM, 0);
            let Some(mut ino) = self.fs_item(key) else {
                continue;
            };
            if ino.len() < 160 {
                continue;
            }
            let mode = get32(&ino, 52);
            let mut links = 0u32;
            for (_, d) in self.range(oid, T_INODE_REF) {
                links += ref_names(&d).len() as u32;
            }
            for (_, d) in self.range(oid, T_INODE_EXTREF) {
                links += extref_names(&d).len() as u32;
            }
            if links == 0 && oid != FIRST_FREE_OBJECTID {
                if mode & 0xF000 == 0x4000 && !self.range(oid, T_DIR_INDEX).is_empty() {
                    return Err(FsError::WriteRefused(
                        "the log removes a folder that still has names".into(),
                    ));
                }
                self.remove_file_data(oid)?;
                self.remove_inode_items(oid);
                for (kk, _) in self.range(oid, T_DIR_ITEM) {
                    self.tree_remove(self.tree, kk);
                }
                continue;
            }
            ino[40..44].copy_from_slice(&links.to_le_bytes());
            match mode & 0xF000 {
                0x4000 => {
                    let size: u64 = self
                        .range(oid, T_DIR_INDEX)
                        .iter()
                        .flat_map(|(_, d)| dir_entries(d))
                        .map(|e| e.name.len() as u64 * 2)
                        .sum();
                    ino[16..24].copy_from_slice(&size.to_le_bytes());
                }
                0x8000 | 0xA000 => {
                    let mut used = 0u64;
                    for (_, d) in self.range(oid, T_EXTENT_DATA) {
                        if d.len() >= 21 && d[20] == 0 {
                            used += get64(&d, 8);
                        } else if d.len() >= 53 && get64(&d, 21) != 0 {
                            used += get64(&d, 45);
                        }
                    }
                    ino[24..32].copy_from_slice(&used.to_le_bytes());
                }
                _ => {}
            }
            self.tree_insert(self.tree, key, ino);
        }
        self.mark(self.tree);
        Ok(())
    }
}
