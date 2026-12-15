//! Directory changes. Shortform directories are rewritten in the inode.
//! Block, leaf and node directories keep every entry where it is in its
//! data block (data pointers stay valid); new names go to the first free
//! region that fits, or to a new data block. The hash index (the block
//! form's leaf, the leaf block, or the node tree with its free-space
//! blocks) is then laid out again from the data blocks, and only the
//! blocks whose bytes change are logged.

use super::Vol;
use super::alloc::Owner;
use super::dir::*;
use super::inode::*;
use super::log::Blft;
use super::util::*;
use crate::fs_core::{FsError, Result};

/// A change to a directory.
pub enum DirOp<'a> {
    Add(&'a [u8], u64, u8),
    Remove(&'a [u8]),
    /// Points an existing name at another inode.
    Replace(&'a [u8], u64, u8),
    /// Changes "..".
    Parent(u64),
}

/// One data block and the entries kept in it (offset, entry).
struct DBlock {
    db: u64,
    ents: Vec<(usize, DirEnt)>,
}

const NULLDATAOFF: u16 = 0xFFFF;

impl Vol {
    /// Applies `op` to `dir` (the caller writes the inode back).
    #[allow(clippy::needless_pass_by_value)]
    pub fn dir_apply(&mut self, dir: &mut Inode, op: DirOp) -> Result<()> {
        if dir.format() == FMT_LOCAL {
            return self.dir_apply_short(dir, op);
        }
        self.dir_apply_blocks(dir, op)
    }

    /// A change to a short-form directory: kept in the inode while it fits,
    /// otherwise the directory becomes a block (or leaf) directory.
    fn dir_apply_short(&mut self, dir: &mut Inode, op: DirOp) -> Result<()> {
        let limit = dir.dfork_size();
        self.dir_apply_short_in(dir, op, limit)
    }

    /// Makes a short-form directory fit `limit` bytes of the inode (it
    /// becomes a block directory when it does not): the room an attribute
    /// fork needs. Other directories are left as they are.
    pub fn dir_relayout(&mut self, dir: &mut Inode, limit: usize) -> Result<()> {
        if dir.format() != FMT_LOCAL {
            return Ok(());
        }
        let geo = self.dir_geo();
        let parent = parse_sf(dir.dfork(), geo.ftype, dir.size())?.parent;
        self.dir_apply_short_in(dir, DirOp::Parent(parent), limit)
    }

    /// `dir_apply_short` with the size the short form may use.
    fn dir_apply_short_in(&mut self, dir: &mut Inode, op: DirOp, limit: usize) -> Result<()> {
        let geo = self.dir_geo();
        let ci = self.sb.has_ascii_ci();
        let sf = parse_sf(dir.dfork(), geo.ftype, dir.size())?;
        let mut parent = sf.parent;
        let mut ents = sf.ents;
        match op {
            DirOp::Add(n, ino, ft) => ents.push(DirEnt {
                name: n.to_vec(),
                ino,
                ftype: ft,
            }),
            DirOp::Remove(n) => {
                let before = ents.len();
                ents.retain(|e| !names_eq(ci, &e.name, n));
                if ents.len() == before {
                    return Err(FsError::NotFound(String::from_utf8_lossy(n).into_owned()));
                }
            }
            DirOp::Replace(n, ino, ft) => {
                let e = ents
                    .iter_mut()
                    .find(|e| names_eq(ci, &e.name, n))
                    .ok_or_else(|| FsError::NotFound(String::from_utf8_lossy(n).into_owned()))?;
                e.ino = ino;
                e.ftype = ft;
            }
            DirOp::Parent(p) => parent = p,
        }
        // Offsets are laid out again from the first data offset: they
        // are where the entries go if the directory becomes a block.
        let mut placed = Vec::new();
        let mut at = geo.data_hdr();
        for e in [
            DirEnt {
                name: b".".to_vec(),
                ino: dir.ino,
                ftype: FT_DIR,
            },
            DirEnt {
                name: b"..".to_vec(),
                ino: parent,
                ftype: FT_DIR,
            },
        ]
        .into_iter()
        .chain(ents)
        {
            let sz = data_entsize(e.name.len(), geo.ftype);
            placed.push((at, e));
            at += sz;
        }
        let fits_block = at + 8 + 8 * placed.len() <= geo.blksize;
        if fits_block && let Some(bytes) = self.render_sf(parent, &placed[2..], limit) {
            let n = bytes.len();
            let f = dir.dfork_mut();
            f.fill(0);
            f[..n].copy_from_slice(&bytes);
            dir.set_size(n as u64);
            return Ok(());
        }
        // Too big for the inode: becomes a block (or leaf) directory.
        let mut blocks = Vec::new();
        let mut cur = DBlock {
            db: 0,
            ents: Vec::new(),
        };
        let mut at = geo.data_hdr();
        let limit = geo.blksize;
        for (_, e) in placed {
            let sz = data_entsize(e.name.len(), geo.ftype);
            if at + sz > limit {
                let db = cur.db + geo.fsbs;
                blocks.push(std::mem::replace(
                    &mut cur,
                    DBlock {
                        db,
                        ents: Vec::new(),
                    },
                ));
                at = geo.data_hdr();
            }
            cur.ents.push((at, e));
            at += sz;
        }
        blocks.push(cur);
        dir.dfork_mut().fill(0);
        dir.set_format(FMT_EXTENTS);
        dir.set_nextents(0);
        dir.set_size(0);
        return self.dir_store(dir, &[], blocks, fits_block);
    }

    /// A change to a directory with data blocks.
    fn dir_apply_blocks(&mut self, dir: &mut Inode, op: DirOp) -> Result<()> {
        let geo = self.dir_geo();
        let ci = self.sb.has_ascii_ci();
        let map = self.fork_map(dir, false)?;
        let mut blocks = Vec::new();
        let mut was_block = false;
        for (db, b) in self.dir_data_blocks(dir, &map)? {
            if be32(&b, 0) == geo.block_magic() {
                was_block = true;
            }
            let end = self.data_end(&b, &geo)?;
            let mut ents = Vec::new();
            parse_data_block(&b, &geo, end, &mut ents)?;
            blocks.push(DBlock { db, ents });
        }
        if blocks.is_empty() {
            return Err(FsError::Corrupt(format!(
                "directory {} has no data block",
                dir.ino
            )));
        }
        let find = |blocks: &[DBlock], n: &[u8]| -> Option<(usize, usize)> {
            for (bi, b) in blocks.iter().enumerate() {
                if let Some(ei) = b.ents.iter().position(|(_, e)| names_eq(ci, &e.name, n)) {
                    return Some((bi, ei));
                }
            }
            None
        };
        match op {
            DirOp::Add(n, ino, ft) => {
                let need = data_entsize(n.len(), geo.ftype);
                let total: usize = blocks.iter().map(|b| b.ents.len()).sum::<usize>() + 1;
                let mut placed = false;
                let mut block_form = was_block && blocks.len() == 1;
                if block_form {
                    let end = geo.blksize - 8 - 8 * total;
                    if let Some(o) = gap(&blocks[0].ents, geo.data_hdr(), end, need, &geo) {
                        insert_sorted(
                            &mut blocks[0].ents,
                            o,
                            DirEnt {
                                name: n.to_vec(),
                                ino,
                                ftype: ft,
                            },
                        );
                        placed = true;
                    } else {
                        block_form = false;
                    }
                }
                if !placed {
                    for b in blocks.iter_mut() {
                        if let Some(o) = gap(&b.ents, geo.data_hdr(), geo.blksize, need, &geo) {
                            insert_sorted(
                                &mut b.ents,
                                o,
                                DirEnt {
                                    name: n.to_vec(),
                                    ino,
                                    ftype: ft,
                                },
                            );
                            placed = true;
                            break;
                        }
                    }
                }
                if !placed {
                    let mut db = 0;
                    while blocks.iter().any(|b| b.db == db) {
                        db += geo.fsbs;
                    }
                    if db >= geo.leaf_blk {
                        return Err(FsError::WriteRefused("the directory is full".into()));
                    }
                    let ents = vec![(
                        geo.data_hdr(),
                        DirEnt {
                            name: n.to_vec(),
                            ino,
                            ftype: ft,
                        },
                    )];
                    blocks.push(DBlock { db, ents });
                    blocks.sort_by_key(|b| b.db);
                }
                self.dir_store(dir, &map, blocks, block_form)
            }
            DirOp::Remove(n) => {
                let (bi, ei) = find(&blocks, n)
                    .ok_or_else(|| FsError::NotFound(String::from_utf8_lossy(n).into_owned()))?;
                blocks[bi].ents.remove(ei);
                self.dir_store(dir, &map, blocks, was_block)
            }
            DirOp::Replace(n, ino, ft) => {
                let (bi, ei) = find(&blocks, n)
                    .ok_or_else(|| FsError::NotFound(String::from_utf8_lossy(n).into_owned()))?;
                blocks[bi].ents[ei].1.ino = ino;
                blocks[bi].ents[ei].1.ftype = ft;
                self.dir_store(dir, &map, blocks, was_block)
            }
            DirOp::Parent(p) => {
                let (bi, ei) = find(&blocks, b"..")
                    .ok_or_else(|| FsError::Corrupt("directory without '..'".into()))?;
                blocks[bi].ents[ei].1.ino = p;
                self.dir_store(dir, &map, blocks, was_block)
            }
        }
    }

    /// Shortform bytes, or None when they do not fit in `room`.
    fn render_sf(&self, parent: u64, ents: &[(usize, DirEnt)], room: usize) -> Option<Vec<u8>> {
        let ft = self.sb.has_ftype();
        let wide =
            parent > u64::from(u32::MAX) || ents.iter().any(|(_, e)| e.ino > u64::from(u32::MAX));
        if ents.len() > 255 {
            return None;
        }
        let mut b = Vec::new();
        b.push(ents.len() as u8);
        let i8count = if wide {
            ents.iter()
                .filter(|(_, e)| e.ino > u64::from(u32::MAX))
                .count()
                + usize::from(parent > u64::from(u32::MAX))
        } else {
            0
        };
        b.push(i8count.min(255) as u8);
        let put_ino = |b: &mut Vec<u8>, v: u64| {
            if wide {
                b.extend_from_slice(&v.to_be_bytes());
            } else {
                b.extend_from_slice(&(v as u32).to_be_bytes());
            }
        };
        put_ino(&mut b, parent);
        for (off, e) in ents {
            b.push(e.name.len() as u8);
            b.extend_from_slice(&(*off as u16).to_be_bytes());
            b.extend_from_slice(&e.name);
            if ft {
                b.push(e.ftype);
            }
            put_ino(&mut b, e.ino);
        }
        (b.len() <= room).then_some(b)
    }

    /// Maps the logical blocks `want`: keeps the physical blocks that exist,
    /// allocates the missing ones, frees the ones no longer used; the
    /// result is sorted and merged.
    fn remap_dir_blocks(
        &mut self,
        dir: &Inode,
        geo: &DirGeo,
        map: &[Extent],
        want: &[(u64, Vec<u8>, Blft)],
    ) -> Result<Vec<Extent>> {
        let agno = self.sb.ino_agno(dir.ino);
        let mut new_map: Vec<Extent> = Vec::new();
        let keep: std::collections::BTreeSet<u64> = want.iter().map(|w| w.0).collect();
        for e in map {
            for k in 0..e.len {
                let lb = e.off + k;
                let dirblk = lb - lb % geo.fsbs;
                if keep.contains(&dirblk) {
                    push_block(&mut new_map, lb, e.block + k);
                } else {
                    self.defer_free(e.block + k, 1, Owner::data(dir.ino, lb), false);
                }
            }
        }
        for (db, _, _) in want {
            if !new_map.iter().any(|e| e.off <= *db && *db < e.off + e.len) {
                let fsb =
                    self.alloc_run(agno, geo.fsbs as u32, 1, Owner::data(dir.ino, *db), false)?;
                for k in 0..geo.fsbs {
                    push_block(&mut new_map, db + k, fsb + k);
                }
            }
        }
        new_map.sort_by_key(|e| e.off);
        let mut merged: Vec<Extent> = Vec::new();
        for e in new_map {
            match merged.last_mut() {
                Some(m)
                    if m.off + m.len == e.off
                        && m.block + m.len == e.block
                        && m.len + e.len <= MAX_EXTLEN =>
                {
                    m.len += e.len
                }
                _ => merged.push(e),
            }
        }
        Ok(merged)
    }

    /// Puts the blocks `want` in their place (`merged` maps them).
    fn write_dir_blocks(
        &mut self,
        dir: &Inode,
        geo: &DirGeo,
        merged: &[Extent],
        want: Vec<(u64, Vec<u8>, Blft)>,
    ) -> Result<()> {
        let bs = self.sb.bs();
        for (db, mut bytes, kind) in want {
            // A directory block may lie in several extents: each piece is a
            // buffer of its own (as the kernel logs it), the checksum covers
            // the whole block.
            let runs = Vol::fork_runs(merged, db, geo.fsbs)?;
            if geo.crc {
                let first = self.sb.fsb_to_byte(runs[0].0);
                stamp_owner(&mut bytes, kind, first >> 9, dir.ino, &self.sb.meta_uuid);
            }
            let mut done = 0usize;
            let mut offs = Vec::new();
            for (fsb, count) in runs {
                let len = count as usize * bs;
                let off = self.sb.fsb_to_byte(fsb);
                let b = self.tget(off, len, kind)?;
                if b[..] != bytes[done..done + len] {
                    b.copy_from_slice(&bytes[done..done + len]);
                }
                done += len;
                offs.push(off);
            }
            if offs.len() > 1 {
                self.tgroup(&offs);
            }
        }
        Ok(())
    }

    /// Writes the directory from its data blocks: data blocks, hash index,
    /// free index, fork map, size and block count.
    #[allow(clippy::needless_pass_by_value)]
    fn dir_store(
        &mut self,
        dir: &mut Inode,
        map: &[Extent],
        blocks: Vec<DBlock>,
        block_form: bool,
    ) -> Result<()> {
        let geo = self.dir_geo();
        let bs = self.sb.bs();
        let leaf = self.leaf_entries(&geo, &blocks);
        let block_form = block_form
            && blocks.len() == 1
            && blocks[0].db == 0
            && blocks[0].ents.last().is_none_or(|(o, e)| {
                o + data_entsize(e.name.len(), geo.ftype) <= geo.blksize - 8 - 8 * leaf.len()
            });
        // Logical blocks wanted: data, then the index blocks.
        let (mut want, bests) = render_data_blocks(&geo, &blocks, &leaf, block_form);
        if !block_form {
            want.extend(self.render_index(&geo, &leaf, &bests));
        }
        let merged = self.remap_dir_blocks(dir, &geo, map, &want)?;
        self.write_dir_blocks(dir, &geo, &merged, want)?;
        let old_blocks: u64 = map.iter().map(|e| e.len).sum();
        let new_blocks: u64 = merged.iter().map(|e| e.len).sum();
        let nb = dir.nblocks() as i64 + new_blocks as i64 - old_blocks as i64;
        dir.set_nblocks(nb.max(0) as u64);
        let size = if block_form {
            geo.blksize as u64
        } else {
            let last = blocks.iter().map(|b| b.db).max().unwrap_or(0);
            (last + geo.fsbs) * bs as u64
        };
        dir.set_size(size);
        self.store_map(dir, &merged, false)
    }

    /// Every name of the directory with its hash and data pointer, in hash
    /// order.
    fn leaf_entries(&self, geo: &DirGeo, blocks: &[DBlock]) -> Vec<(u32, u32)> {
        let mut leaf: Vec<(u32, u32)> = Vec::new();
        for b in blocks {
            for (o, e) in &b.ents {
                let h = if self.sb.has_ascii_ci() {
                    da_hash_ci(&e.name)
                } else {
                    da_hash(&e.name)
                };
                leaf.push((h, geo.make_addr(b.db, *o)));
            }
        }
        leaf.sort_unstable();
        leaf
    }

    /// Leaf, node and free-index blocks for a leaf or node directory.
    fn render_index(
        &self,
        geo: &DirGeo,
        leaf: &[(u32, u32)],
        bests: &[(u64, u16)],
    ) -> Vec<(u64, Vec<u8>, Blft)> {
        let bs = geo.blksize;
        let nbests = bests.iter().map(|b| b.0 / geo.fsbs + 1).max().unwrap_or(0) as usize;
        let mut best_arr = vec![NULLDATAOFF; nbests];
        for (db, b) in bests {
            best_arr[(db / geo.fsbs) as usize] = *b;
        }
        let lh = geo.leaf_hdr();
        let mut out = Vec::new();
        if lh + leaf.len() * 8 + 4 + 2 * nbests <= bs {
            out.push(render_leaf1(geo, leaf, &best_arr));
            return out;
        }
        // Node form: leaves of up to 3/4 of a block, under da nodes.
        let per = (geo.leaf_max_ents() * 3 / 4).max(1);
        let chunks: Vec<&[(u32, u32)]> = leaf.chunks(per).collect();
        let first = geo.leaf_blk + geo.fsbs;
        // Leaves first, so their numbers are known.
        let level = render_leaf_blocks(geo, &chunks, first, &mut out);
        let next = first + chunks.len() as u64 * geo.fsbs;
        render_da_nodes(geo, level, next, &mut out);
        out.extend(render_free_index(geo, &best_arr));
        out
    }
}

/// The leaf blocks of a node directory, chained to each other, from the
/// directory block `first` on. Returns the last hash and block of each.
fn render_leaf_blocks(
    geo: &DirGeo,
    chunks: &[&[(u32, u32)]],
    first: u64,
    out: &mut Vec<(u64, Vec<u8>, Blft)>,
) -> Vec<(u32, u64)> {
    let lh = geo.leaf_hdr();
    let count_at = lh - if geo.crc { 8 } else { 4 };
    let dbs: Vec<u64> = (0..chunks.len())
        .map(|i| first + i as u64 * geo.fsbs)
        .collect();
    let mut level = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        let mut b = vec![0u8; geo.blksize];
        let forw = dbs.get(i + 1).map_or(0, |&d| d as u32);
        let back = if i > 0 { dbs[i - 1] as u32 } else { 0 };
        put32(&mut b, 0, forw);
        put32(&mut b, 4, back);
        put16(&mut b, 8, geo.leafn_magic());
        put16(&mut b, count_at, c.len() as u16);
        for (k, (h, a)) in c.iter().enumerate() {
            put32(&mut b, lh + k * 8, *h);
            put32(&mut b, lh + k * 8 + 4, *a);
        }
        level.push((c.last().map_or(0, |x| x.0), dbs[i]));
        out.push((dbs[i], b, Blft::DirLeafN));
    }
    level
}

/// The data blocks of a directory (and the best-free value of each), the
/// hash index at the end of the block of a directory in block form.
fn render_data_blocks(
    geo: &DirGeo,
    blocks: &[DBlock],
    leaf: &[(u32, u32)],
    block_form: bool,
) -> (Vec<(u64, Vec<u8>, Blft)>, Vec<(u64, u16)>) {
    // Where the hash index starts (only a block-form directory has one).
    let tail = if block_form { geo.blksize - 8 - 8 * leaf.len() } else { 0 };
    let end = if block_form { tail } else { geo.blksize };
    let kind = if block_form {
        Blft::DirBlock
    } else {
        Blft::DirData
    };
    let mut want = Vec::new();
    let mut bests = Vec::new();
    for b in blocks {
        let (bytes, best) = render_data(geo, &b.ents, end, block_form);
        bests.push((b.db, best));
        want.push((b.db, bytes, kind));
    }
    if block_form {
        let bytes = &mut want[0].1;
        for (i, (h, a)) in leaf.iter().enumerate() {
            put32(bytes, tail + i * 8, *h);
            put32(bytes, tail + i * 8 + 4, *a);
        }
        put32(bytes, geo.blksize - 8, leaf.len() as u32);
        put32(bytes, geo.blksize - 4, 0);
    }
    (want, bests)
}

/// The da nodes over the leaves, from the bottom level up to the root,
/// which sits in the block of the first leaf. `level` holds the last hash
/// and block of every node of the level below; `next` is the first free
/// directory block.
fn render_da_nodes(
    geo: &DirGeo,
    mut level: Vec<(u32, u64)>,
    mut next: u64,
    out: &mut Vec<(u64, Vec<u8>, Blft)>,
) {
    let bs = geo.blksize;
    let count_at = geo.leaf_hdr() - if geo.crc { 8 } else { 4 };
    let nh = geo.node_hdr();
    let nper = geo.node_max_ents();
    let mut depth = 1u16;
    loop {
        let root = level.len() <= nper;
        let groups: Vec<Vec<(u32, u64)>> = if root {
            vec![level.clone()]
        } else {
            level.chunks(nper * 3 / 4).map(|c| c.to_vec()).collect()
        };
        let dbs: Vec<u64> = if root {
            vec![geo.leaf_blk]
        } else {
            let v = (0..groups.len())
                .map(|i| next + i as u64 * geo.fsbs)
                .collect();
            next += groups.len() as u64 * geo.fsbs;
            v
        };
        let mut up = Vec::new();
        for (i, g) in groups.iter().enumerate() {
            let mut b = vec![0u8; bs];
            if !root {
                let forw = if i + 1 < groups.len() {
                    dbs[i + 1] as u32
                } else {
                    0
                };
                let back = if i > 0 { dbs[i - 1] as u32 } else { 0 };
                put32(&mut b, 0, forw);
                put32(&mut b, 4, back);
            }
            put16(&mut b, 8, geo.node_magic());
            put16(&mut b, count_at, g.len() as u16);
            put16(&mut b, count_at + 2, depth);
            for (k, (h, d)) in g.iter().enumerate() {
                put32(&mut b, nh + k * 8, *h);
                put32(&mut b, nh + k * 8 + 4, *d as u32);
            }
            up.push((g.last().map_or(0, |x| x.0), dbs[i]));
            out.push((dbs[i], b, Blft::DaNode));
        }
        if root {
            break;
        }
        level = up;
        depth += 1;
    }
}

/// A directory whose index is one leaf block with the best-free table at
/// its end.
fn render_leaf1(geo: &DirGeo, leaf: &[(u32, u32)], best_arr: &[u16]) -> (u64, Vec<u8>, Blft) {
    let bs = geo.blksize;
    let nbests = best_arr.len();
    let lh = geo.leaf_hdr();
    let count_at = lh - if geo.crc { 8 } else { 4 };
    let mut b = vec![0u8; bs];
    put16(&mut b, 8, geo.leaf1_magic());
    put16(&mut b, count_at, leaf.len() as u16);
    for (i, (h, a)) in leaf.iter().enumerate() {
        put32(&mut b, lh + i * 8, *h);
        put32(&mut b, lh + i * 8 + 4, *a);
    }
    put32(&mut b, bs - 4, nbests as u32);
    for (i, v) in best_arr.iter().enumerate() {
        put16(&mut b, bs - 4 - 2 * nbests + i * 2, *v);
    }
    (geo.leaf_blk, b, Blft::DirLeaf1)
}

/// The free-index blocks of a directory: the best free space of each data
/// block, `free_max_bests` to a block.
fn render_free_index(geo: &DirGeo, best_arr: &[u16]) -> Vec<(u64, Vec<u8>, Blft)> {
    let bs = geo.blksize;
    let mut out = Vec::new();
    let fh = geo.free_hdr();
    let fper = geo.free_max_bests();
    for (i, c) in best_arr.chunks(fper).enumerate() {
        let mut b = vec![0u8; bs];
        put32(&mut b, 0, geo.free_magic());
        let (fd, nv, nu) = if geo.crc { (48, 52, 56) } else { (4, 8, 12) };
        put32(&mut b, fd, (i * fper) as u32);
        put32(&mut b, nv, c.len() as u32);
        put32(
            &mut b,
            nu,
            c.iter().filter(|&&v| v != NULLDATAOFF).count() as u32,
        );
        for (k, v) in c.iter().enumerate() {
            put16(&mut b, fh + k * 2, *v);
        }
        out.push((geo.free_blk + i as u64 * geo.fsbs, b, Blft::DirFree));
    }
    out
}

/// Adds one mapped block to a map being built.
fn push_block(map: &mut Vec<Extent>, lb: u64, fsb: u64) {
    if let Some(m) = map.last_mut()
        && m.off + m.len == lb
        && m.block + m.len == fsb
        && m.len < MAX_EXTLEN
    {
        m.len += 1;
        return;
    }
    map.push(Extent {
        off: lb,
        block: fsb,
        len: 1,
        unwritten: false,
    });
}

/// First free gap of at least `need` bytes in [start, end).
fn gap(
    ents: &[(usize, DirEnt)],
    start: usize,
    end: usize,
    need: usize,
    geo: &DirGeo,
) -> Option<usize> {
    let mut at = start;
    for (o, e) in ents {
        if *o >= at + need && *o - at >= need && at + need <= end {
            return Some(at);
        }
        at = at.max(o + data_entsize(e.name.len(), geo.ftype));
    }
    (at + need <= end).then_some(at)
}

fn insert_sorted(ents: &mut Vec<(usize, DirEnt)>, at: usize, e: DirEnt) {
    let i = ents.partition_point(|(o, _)| *o < at);
    ents.insert(i, (at, e));
}

/// Bytes of a data (or block-form) block whose data area ends at `end`,
/// and its largest free region.
fn render_data(
    geo: &DirGeo,
    ents: &[(usize, DirEnt)],
    end: usize,
    block_form: bool,
) -> (Vec<u8>, u16) {
    let mut b = vec![0u8; geo.blksize];
    put32(
        &mut b,
        0,
        if block_form {
            geo.block_magic()
        } else {
            geo.data_magic()
        },
    );
    let mut free: Vec<(usize, usize)> = Vec::new();
    let mut at = geo.data_hdr();
    let put_free = |b: &mut Vec<u8>, s: usize, len: usize, free: &mut Vec<(usize, usize)>| {
        put16(b, s, 0xFFFF);
        put16(b, s + 2, len as u16);
        put16(b, s + len - 2, s as u16);
        free.push((s, len));
    };
    for (o, e) in ents {
        if *o > at {
            put_free(&mut b, at, *o - at, &mut free);
        }
        put64(&mut b, *o, e.ino);
        b[o + 8] = e.name.len() as u8;
        b[o + 9..o + 9 + e.name.len()].copy_from_slice(&e.name);
        if geo.ftype {
            b[o + 9 + e.name.len()] = e.ftype;
        }
        let sz = data_entsize(e.name.len(), geo.ftype);
        put16(&mut b, o + sz - 2, *o as u16);
        at = o + sz;
    }
    if end > at {
        put_free(&mut b, at, end - at, &mut free);
    }
    // The three largest free regions, earlier first among equals.
    let mut best = free.clone();
    best.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
    let bf = if geo.crc { 48 } else { 4 };
    for (i, (s, l)) in best.iter().take(3).enumerate() {
        put16(&mut b, bf + i * 4, *s as u16);
        put16(&mut b, bf + i * 4 + 2, *l as u16);
    }
    (b, best.first().map_or(0, |x| x.1 as u16))
}

/// Fills the self-describing fields of a V5 directory block.
fn stamp_owner(b: &mut [u8], kind: Blft, daddr: u64, owner: u64, uuid: &[u8; 16]) {
    match kind {
        Blft::DirBlock | Blft::DirData | Blft::DirFree => {
            put64(b, 8, daddr);
            b[24..40].copy_from_slice(uuid);
            put64(b, 40, owner);
        }
        _ => {
            put64(b, 16, daddr);
            b[32..48].copy_from_slice(uuid);
            put64(b, 48, owner);
        }
    }
}
