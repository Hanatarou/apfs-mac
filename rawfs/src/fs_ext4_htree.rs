//! The hash tree of large folders: names are added to the leaf their hash
//! belongs to, splitting blocks as the kernel does.

use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::inode::Inode;
use crate::fs_ext4::util::{self, le16, le32, put16, put32};

fn bad() -> FsError {
    FsError::Corrupt("bad directory index".into())
}

fn tea(buf: &mut [u32; 4], input: &[u32; 8]) {
    let (mut sum, mut b0, mut b1) = (0u32, buf[0], buf[1]);
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        b0 = b0.wrapping_add(
            (b1 << 4).wrapping_add(input[0])
                ^ b1.wrapping_add(sum)
                ^ (b1 >> 5).wrapping_add(input[1]),
        );
        b1 = b1.wrapping_add(
            (b0 << 4).wrapping_add(input[2])
                ^ b0.wrapping_add(sum)
                ^ (b0 >> 5).wrapping_add(input[3]),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

fn half_md4(buf: &mut [u32; 4], input: &[u32; 8]) {
    let f = |x: u32, y: u32, z: u32| z ^ (x & (y ^ z));
    let g = |x: u32, y: u32, z: u32| (x & y).wrapping_add((x ^ y) & z);
    let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
    let mut v = *buf;
    let rounds: [(&dyn Fn(u32, u32, u32) -> u32, u32, [usize; 8], [u32; 4]); 3] = [
        (&f, 0, [0, 1, 2, 3, 4, 5, 6, 7], [3, 7, 11, 19]),
        (&g, 0x5A82_7999, [1, 3, 5, 7, 0, 2, 4, 6], [3, 5, 9, 13]),
        (&h, 0x6ED9_EBA1, [3, 7, 2, 6, 1, 5, 0, 4], [3, 9, 11, 15]),
    ];
    for (mix, constant, order, shifts) in rounds {
        for (step, &word) in order.iter().enumerate() {
            // The register written rotates a, d, c, b.
            let a = (4 - step % 4) % 4;
            let (b, c, d) = (v[(a + 1) % 4], v[(a + 2) % 4], v[(a + 3) % 4]);
            v[a] = v[a]
                .wrapping_add(mix(b, c, d))
                .wrapping_add(input[word].wrapping_add(constant))
                .rotate_left(shifts[step % 4]);
        }
    }
    for i in 0..4 {
        buf[i] = buf[i].wrapping_add(v[i]);
    }
}

/// A name byte as the C code sees it.
fn byte(c: u8, signed: bool) -> u32 {
    if signed { c as i8 as u32 } else { u32::from(c) }
}

fn pack(name: &[u8], words: usize, signed: bool) -> [u32; 8] {
    let len = name.len() as u32;
    let mut pad = len | len << 8;
    pad |= pad << 16;
    let mut out = [pad; 8];
    let mut value = pad;
    let mut at = 0;
    for (i, &c) in name.iter().take(words * 4).enumerate() {
        value = byte(c, signed).wrapping_add(value << 8);
        if i % 4 == 3 {
            out[at] = value;
            at += 1;
            value = pad;
        }
    }
    if at < words {
        out[at] = value;
    }
    out
}

/// The kernel's `ext4fs_dirhash` (major hash).
pub(crate) fn hash(name: &[u8], version: u8, seed: [u32; 4]) -> Option<u32> {
    if version > 5 {
        return None;
    }
    let signed = version < 3;
    let mut buf = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    if seed != [0; 4] {
        buf = seed;
    }
    let value = match version % 3 {
        0 => {
            let (mut h0, mut h1) = (0x12a3_fe2du32, 0x37ab_e8f9u32);
            for &c in name {
                let mut h = h1.wrapping_add(h0 ^ byte(c, signed).wrapping_mul(7_152_373));
                if h & 0x8000_0000 != 0 {
                    h = h.wrapping_sub(0x7fff_ffff);
                }
                h1 = h0;
                h0 = h;
            }
            h0 << 1
        }
        1 => {
            for start in (0..name.len()).step_by(32) {
                half_md4(&mut buf, &pack(&name[start..], 8, signed));
            }
            buf[1]
        }
        _ => {
            for start in (0..name.len()).step_by(16) {
                tea(&mut buf, &pack(&name[start..], 4, signed));
            }
            buf[0]
        }
    };
    Some(clamp_hash(value & !1))
}

/// The end of the index in a hash (EXT4_HTREE_EOF_32BIT << 1).
const HTREE_EOF_HASH: u32 = 0x7fff_ffff << 1;

/// A hash that would read as the end of the index moves one step down.
pub(super) fn clamp_hash(v: u32) -> u32 {
    if v == HTREE_EOF_HASH { (0x7fff_ffff - 1) << 1 } else { v }
}

/// One index block on the way to a leaf.
struct Node {
    logical: u64,
    data: Vec<u8>,
    /// Where limit/count are.
    at: usize,
    /// The entry that was followed.
    slot: usize,
}

impl Node {
    fn limit(&self) -> usize {
        usize::from(le16(&self.data, self.at))
    }
    fn count(&self) -> usize {
        usize::from(le16(&self.data, self.at + 2))
    }
    fn pairs(&self) -> Vec<(u32, u32)> {
        (0..self.count())
            .map(|i| {
                let p = self.at + i * 8;
                // The first slot holds limit and count instead of a hash.
                let hash = if i == 0 { 0 } else { le32(&self.data, p) };
                (hash, le32(&self.data, p + 4))
            })
            .collect()
    }
    fn set_pairs(&mut self, pairs: &[(u32, u32)]) {
        for (i, &(hash, block)) in pairs.iter().enumerate() {
            let p = self.at + i * 8;
            if i > 0 {
                put32(&mut self.data, p, hash);
            }
            put32(&mut self.data, p + 4, block);
        }
        put16(&mut self.data, self.at + 2, pairs.len() as u16);
        let end = self.at + self.limit() * 8;
        let from = self.at + pairs.len() * 8;
        self.data[from..end].fill(0);
    }
}

impl Ext4Fs {
    fn node_limit(&self, at: usize) -> usize {
        let tail = if self.meta_csum() { 8 } else { 0 };
        (self.block_size as usize - at - tail) / 8
    }

    fn write_node(&self, dir: &Inode, node: &mut Node) -> Result<()> {
        if self.meta_csum() {
            let limit = node.limit();
            if limit > self.node_limit(node.at) {
                return Err(bad());
            }
            let used = node.at + node.count() * 8;
            let tail = node.at + limit * 8;
            let mut c = util::crc32c_raw(
                util::crc32c_raw(
                    util::crc32c_raw(self.checksum_seed(), &dir.number.to_le_bytes()),
                    &dir.raw[0x64..0x68],
                ),
                &node.data[..used],
            );
            c = util::crc32c_raw(c, &node.data[tail..tail + 4]);
            c = util::crc32c_raw(c, &[0; 4]);
            put32(&mut node.data, tail + 4, c);
        }
        let (phys, _) = self.dir_block_at(dir, node.logical)?;
        self.write_phys(phys, &node.data)
    }

    /// Writes a leaf holding exactly `entries` (inode, type, name).
    fn write_leaf(&self, dir: &Inode, phys: u64, entries: &[(u32, u8, Vec<u8>)]) -> Result<()> {
        let bs = self.block_size as usize;
        let limit = if self.meta_csum() { bs - 12 } else { bs };
        let mut data = vec![0u8; bs];
        let mut at = 0usize;
        for (i, (ino, kind, name)) in entries.iter().enumerate() {
            let need = util::align4(8 + name.len());
            let rec = if i + 1 == entries.len() {
                limit - at
            } else {
                need
            };
            put32(&mut data, at, *ino);
            put16(&mut data, at + 4, rec as u16);
            data[at + 6] = name.len() as u8;
            data[at + 7] = *kind;
            data[at + 8..at + 8 + name.len()].copy_from_slice(name);
            at += rec;
        }
        if entries.is_empty() {
            put16(&mut data, 4, limit as u16);
        }
        self.update_dir_tail(&mut data, dir.number, le32(&dir.raw, 0x64));
        self.write_phys(phys, &data)
    }

    /// Entries of a leaf block, with their types.
    fn leaf_entries(&self, data: &[u8]) -> Result<Vec<(u32, u8, Vec<u8>)>> {
        let bs = data.len();
        let end = if self.meta_csum() { bs - 12 } else { bs };
        let mut out = Vec::new();
        let mut at = 0;
        while at < end {
            let rec = usize::from(le16(data, at + 4));
            if rec < 8 || at + rec > end || rec % 4 != 0 {
                return Err(bad());
            }
            let ino = le32(data, at);
            let len = usize::from(data[at + 6]);
            if ino != 0 {
                if 8 + len > rec {
                    return Err(bad());
                }
                out.push((ino, data[at + 7], data[at + 8..at + 8 + len].to_vec()));
            }
            at += rec;
        }
        Ok(out)
    }

    /// Adds a name to an indexed folder. `Ok(false)`: this index cannot be
    /// kept by this writer.
    pub(crate) fn insert_indexed(
        &mut self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        ftype: u8,
    ) -> Result<bool> {
        let (_, root) = self.dir_block_at(dir, 0)?;
        let version = root[28];
        let levels = usize::from(root[30]);
        // Casefolded folders hash the folded name; large_dir goes deeper.
        let fold = dir.flags & crate::fs_ext4::inode::FLAG_CASEFOLD != 0;
        if (fold && dir.flags & crate::fs_ext4::inode::FLAG_ENCRYPT != 0)
            || version > 2
            || root[29] != 8
            || levels > 1
        {
            return Ok(false);
        }
        let unsigned = le32(&self.sb.raw, 0x160) & 2 != 0;
        let version = if unsigned { version + 3 } else { version };
        let seed = [0, 1, 2, 3].map(|i| le32(&self.sb.raw, 0xEC + i * 4));
        let name_hash = |n: &[u8]| -> Option<u32> {
            match fold.then(|| crate::fs_ext4::casefold::folded(n)).flatten() {
                Some(f) => hash(&f, version, seed),
                None => hash(n, version, seed),
            }
        };
        let Some(target) = name_hash(name) else {
            return Ok(false);
        };
        let ftype = if self.sb.features.incompat & crate::fs_ext4::super_::INCOMPAT_FILETYPE != 0 {
            ftype
        } else {
            0
        };
        // Down to the leaf.
        let mut path: Vec<Node> = Vec::new();
        let mut logical = 0u64;
        for level in 0..=levels {
            let (_, data) = self.dir_block_at(dir, logical)?;
            let at = if level == 0 { 32 } else { 8 };
            let mut node = Node {
                logical,
                data,
                at,
                slot: 0,
            };
            if node.count() == 0
                || node.count() > node.limit()
                || node.limit() > self.node_limit(at)
            {
                return Err(bad());
            }
            let pairs = node.pairs();
            node.slot = pairs.iter().rposition(|p| p.0 <= target).unwrap_or(0);
            logical = u64::from(pairs[node.slot].1);
            path.push(node);
        }
        let (leaf_phys, leaf) = self.dir_block_at(dir, logical)?;
        let mut entries = self.leaf_entries(&leaf)?;
        entries.push((ino, ftype, name.to_vec()));
        let room = self.block_size as usize - if self.meta_csum() { 12 } else { 0 };
        let used = |list: &[(u32, u8, Vec<u8>)]| -> usize {
            list.iter().map(|e| util::align4(8 + e.2.len())).sum()
        };
        if used(&entries) <= room {
            self.write_leaf(dir, leaf_phys, &entries)?;
            return Ok(true);
        }
        // The leaf splits: room in the index first.
        let mut hashed: Vec<(u32, (u32, u8, Vec<u8>))> = Vec::with_capacity(entries.len());
        for e in entries {
            hashed.push((name_hash(&e.2).ok_or_else(bad)?, e));
        }
        hashed.sort_by_key(|e| e.0);
        let half = used(&hashed.iter().map(|e| e.1.clone()).collect::<Vec<_>>()) / 2;
        let mut cut = 0;
        let mut size = 0;
        while cut + 1 < hashed.len() && size < half {
            size += util::align4(8 + hashed[cut].1.2.len());
            cut += 1;
        }
        let second = hashed.split_off(cut);
        let first_hash = second.first().ok_or_else(bad)?.0;
        let continued = hashed.last().is_some_and(|l| l.0 == first_hash);
        let split_hash = first_hash | u32::from(continued);
        let low: Vec<_> = hashed.into_iter().map(|e| e.1).collect();
        let high: Vec<_> = second.into_iter().map(|e| e.1).collect();
        if used(&low) > room || used(&high) > room {
            return Ok(false);
        }
        let last = path.len() - 1;
        if path[last].count() == path[last].limit() && !self.grow_index(dir, &mut path, target)? {
            return Ok(false);
        }
        let (new_logical, new_phys) = self.append_dir_block(dir)?;
        self.write_leaf(dir, leaf_phys, &low)?;
        self.write_leaf(dir, new_phys, &high)?;
        let node = path.last_mut().ok_or_else(bad)?;
        let mut pairs = node.pairs();
        pairs.insert(node.slot + 1, (split_hash, new_logical as u32));
        node.set_pairs(&pairs);
        self.write_node(dir, node)?;
        Ok(true)
    }

    /// An empty index node: one unused entry spanning the block.
    fn blank_node(&self, logical: u64) -> Node {
        let mut data = vec![0u8; self.block_size as usize];
        put16(&mut data, 4, self.block_size as u16);
        put16(&mut data, 8, self.node_limit(8) as u16);
        Node {
            logical,
            data,
            at: 8,
            slot: 0,
        }
    }

    /// Makes room in the lowest index block of `path`.
    fn grow_index(&mut self, dir: &mut Inode, path: &mut Vec<Node>, target: u32) -> Result<bool> {
        if path.len() == 1 {
            // The root is full: its entries move one level down.
            let (logical, _) = self.append_dir_block(dir)?;
            let mut node = self.blank_node(logical);
            let pairs = path[0].pairs();
            node.set_pairs(&pairs);
            node.slot = path[0].slot;
            path[0].set_pairs(&[(0, logical as u32)]);
            path[0].data[30] = 1;
            path[0].slot = 0;
            self.write_node(dir, &mut node)?;
            self.write_node(dir, &mut path[0])?;
            path.push(node);
            // With 1 KiB blocks the node is larger than the root was, so
            // there is room now.
            return Ok(path[1].count() < path[1].limit());
        }
        if path[0].count() == path[0].limit() {
            return Ok(false);
        }
        let (logical, _) = self.append_dir_block(dir)?;
        let mut other = self.blank_node(logical);
        let pairs = path[1].pairs();
        let half = pairs.len() / 2;
        let split_hash = pairs[half].0;
        other.set_pairs(&pairs[half..]);
        path[1].set_pairs(&pairs[..half]);
        let mut up = path[0].pairs();
        up.insert(path[0].slot + 1, (split_hash, logical as u32));
        path[0].set_pairs(&up);
        self.write_node(dir, &mut path[0])?;
        self.write_node(dir, &mut path[1])?;
        self.write_node(dir, &mut other)?;
        if target >= split_hash {
            other.slot = path[1].slot - half;
            path[1] = other;
        }
        Ok(true)
    }
}
