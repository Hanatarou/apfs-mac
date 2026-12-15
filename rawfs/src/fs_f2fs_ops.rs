//! The operations of the writer (create, replace, delete, rename, links,
//! permissions, attributes), built on node buffers kept in memory until the
//! change is committed by one checkpoint.

use std::io::Read;

use super::dir::{self, Area, FT_DIR, FT_REG, FT_SYMLINK};
use super::layout::*;
use super::node::*;
use super::write::{self, Txn, Writer};
use crate::fs_core::{FsError, Result, split_path};

/// Data written for regular files and directories.
#[path = "fs_f2fs_recover.rs"]
mod recover;
#[path = "fs_f2fs_quota.rs"]
mod quota;
#[path = "fs_f2fs_gc.rs"]
pub mod gc;

const DATA_LOG: usize = WARM_DATA;
const NODE_LOG: usize = WARM_NODE;
/// Most blocks sent to the source in one write.
const WRITE_RUN: usize = 256;

fn refuse(m: impl Into<String>) -> FsError {
    FsError::WriteRefused(m.into())
}

fn now() -> (u64, u32) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs(), d.subsec_nanos())
}

fn file_type(mode: u16) -> u8 {
    match mode & 0xF000 {
        0x8000 => 1,
        0x4000 => 2,
        0x2000 => 3,
        0x6000 => 4,
        0x1000 => 5,
        0xC000 => 6,
        0xA000 => 7,
        _ => 0,
    }
}

/// The generic `system.posix_acl_*` value Linux shows for a stored ACL.
pub fn acl_to_xattr(v: &[u8]) -> Result<Vec<u8>> {
    crate::fs_acl::to_xattr(v)
}

/// One change in progress.
pub struct Op<'a> {
    pub v: &'a mut Vol,
    pub w: &'a mut Writer,
    crypt: &'a crate::fs_crypt::State,
    pub t: Txn,
    now: (u64, u32),
    /// Inodes freed by this change (their quota charge is released).
    dropped: Vec<u32>,
}

/// Where a name was found: (folder inode, block index or None when inline,
/// dentry).
type Place = (u32, Option<u64>, dir::Dentry);

impl<'a> Op<'a> {
    pub fn new(v: &'a mut Vol, w: &'a mut Writer, crypt: &'a crate::fs_crypt::State) -> Op<'a> {
        let t = Txn::new(v, w);
        Op {
            v,
            w,
            crypt,
            t,
            now: now(),
            dropped: Vec::new(),
        }
    }

    fn g(&self) -> &Geo {
        &self.v.g
    }

    /// Refuses the change up front, before anything is written, unless
    /// `data` data blocks and `nodes` node blocks surely fit.
    pub fn require_room(&self, data: u64, nodes: u64) -> Result<()> {
        if self
            .t
            .has_room(self.v, self.w, DATA_LOG, NODE_LOG, data, nodes)
        {
            Ok(())
        } else {
            Err(refuse("not enough free space on the volume"))
        }
    }

    // ---- node buffers ----------------------------------------------------

    fn node_mut(&mut self, nid: u32) -> Result<&mut Vec<u8>> {
        if !self.v.node_dirty.contains_key(&nid) {
            let b = self.v.read_node(nid)?;
            self.v.node_dirty.insert(nid, b);
        }
        Ok(self.v.node_dirty.get_mut(&nid).expect("node"))
    }

    fn inode(&self, ino: u32) -> Result<Inode> {
        self.v.read_inode(ino)
    }

    // ---- fscrypt ---------------------------------------------------------

    fn cipher_of(
        &self,
        ctx: &crate::fs_crypt::Context,
        ino: u32,
        kind: crate::fs_crypt::Kind,
    ) -> Result<crate::fs_crypt::FileCipher> {
        self.crypt.cipher(ctx, u64::from(ino), &self.v.g.uuid, kind, self.v.g.bs)
    }

    /// The name as it is stored in `dir`: the bytes, or their ciphertext in
    /// an encrypted folder (the key must be given; "." and ".." stay plain).
    fn stored(&self, dir: &Inode, name: &str) -> Result<Vec<u8>> {
        if !dir.encrypted() || name == "." || name == ".." {
            return Ok(name.as_bytes().to_vec());
        }
        let ctx = self.v.fscrypt_context(dir)?;
        let fc = self.cipher_of(&ctx, dir.ino, crate::fs_crypt::Kind::Names)?;
        fc.encrypt_name(name.as_bytes(), dir::NAME_LEN)
            .ok_or_else(|| refuse("the name is too long once encrypted"))
    }

    /// Like `stored`, for an entry that exists. A placeholder name
    /// (`<encrypted name ...>`, what a locked folder shows) names the entry
    /// whose stored bytes it was made from, so a path through it resolves
    /// and the entry can be removed without the key.
    fn stored_existing(&self, dir: &Inode, name: &str) -> Result<Vec<u8>> {
        if dir.encrypted() && crate::fs_crypt::is_nokey_name(name) {
            return self
                .v
                .dir_entries_raw(dir)?
                .into_iter()
                .find(|(_, d)| crate::fs_crypt::nokey_name(&d.name) == name)
                .map(|(_, d)| d.name)
                .ok_or_else(|| FsError::NotFound(name.to_string()));
        }
        if dir.encrypted() && dir.flags & FL_CASEFOLD != 0 && name != "." && name != ".." {
            // Another spelling of the same name is the same entry.
            if let Some(fc) = self.names_cipher(dir)? {
                for (_, d) in self.v.dir_entries_raw(dir)? {
                    if fc
                        .decrypt_name(&d.name)
                        .is_some_and(|p| dir::same_folded(&p, name.as_bytes()))
                    {
                        return Ok(d.name);
                    }
                }
            }
        }
        self.stored(dir, name)
    }

    /// The context of a new inode of `mode` in `dir` (None: stays plain).
    fn child_context(&self, dir: &Inode, mode: u16) -> Result<Option<crate::fs_crypt::Context>> {
        if !dir.encrypted() || !matches!(mode & 0xF000, 0x8000 | 0x4000 | 0xA000) {
            return Ok(None);
        }
        let ctx = self.v.fscrypt_context(dir)?;
        if !self.crypt.unlocked(&ctx) {
            return Err(refuse(
                "the folder is encrypted and locked: unlock it with its key first",
            ));
        }
        Ok(Some(ctx.for_child()))
    }

    /// Plain never mixes with encrypted, and two encrypted places must have
    /// the same policy (the kernel's rule for moves and links).
    fn check_policy_fits(&self, dir: &Inode, target: &Inode) -> Result<()> {
        if !matches!(target.mode & 0xF000, 0x8000 | 0x4000 | 0xA000) {
            return Ok(());
        }
        match (dir.encrypted(), target.encrypted()) {
            (false, false) => Ok(()),
            (true, true) => {
                let a = self.v.fscrypt_context(dir)?;
                let b = self.v.fscrypt_context(target)?;
                if a.same_policy(&b) {
                    Ok(())
                } else {
                    Err(refuse("the encryption policy of the entry and of the folder differ"))
                }
            }
            _ => Err(refuse("the encryption policy of the entry and of the folder differ")),
        }
    }

    /// Resolves a path, through encrypted folders (names given in plain).
    fn walk(&self, path: &str) -> Result<(u32, String)> {
        resolve_with(
            self.v.g.root_ino,
            path,
            |ino| self.inode(ino),
            |dir, name| {
                let stored = self.stored_existing(dir, name)?;
                Ok(self.place_of(dir, &stored)?.map(|p| p.2.ino))
            },
        )
    }

    /// A new, empty node of `ino` at node offset `ofs`.
    fn new_node(&mut self, nid: u32, ino: u32, ofs: u32, dir: bool) -> Result<()> {
        let g = self.g().clone();
        let mut b = vec![0u8; g.bs];
        let f = g.footer();
        put32(&mut b, f, nid);
        put32(&mut b, f + 4, ino);
        put32(&mut b, f + 8, (ofs << 3) | u32::from(!dir));
        let old = self.v.nat(nid)?;
        self.v.nat_dirty.insert(
            nid,
            NatEntry {
                version: old.version,
                ino,
                blk: NEW_ADDR,
            },
        );
        self.v.node_dirty.insert(nid, b);
        self.t.d_nodes += 1;
        self.t.d_blocks += 1;
        Ok(())
    }

    /// Frees node `nid` (its block, and its id for later use).
    fn free_node(&mut self, nid: u32) -> Result<()> {
        self.v.node_dirty.remove(&nid);
        let old = self.v.nat(nid)?;
        if old.blk == NEW_ADDR {
            self.v.nat_dirty.remove(&nid);
        } else {
            if old.blk != NULL_ADDR {
                self.t.invalidate(&self.v.g, self.w, old.blk)?;
            }
            self.v.nat_dirty.insert(
                nid,
                NatEntry {
                    version: old.version.wrapping_add(1),
                    ino: 0,
                    blk: NULL_ADDR,
                },
            );
        }
        self.t.d_nodes -= 1;
        self.t.d_blocks -= 1;
        Ok(())
    }

    fn add_iblocks(&mut self, ino: u32, delta: i64) -> Result<()> {
        let b = self.node_mut(ino)?;
        let n = le64(b, 24) as i64 + delta;
        put64(b, 24, n.max(0) as u64);
        Ok(())
    }

    /// Frees one address slot value; returns the change of i_blocks.
    fn free_addr(&mut self, a: u32, released: bool) -> Result<i64> {
        match a {
            NULL_ADDR => Ok(0),
            NEW_ADDR => {
                self.t.d_blocks -= 1;
                Ok(-1)
            }
            COMPRESS_ADDR => {
                if released {
                    Ok(0)
                } else {
                    self.t.d_blocks -= 1;
                    Ok(-1)
                }
            }
            _ => {
                self.t.invalidate(&self.v.g, self.w, a)?;
                self.t.d_blocks -= 1;
                Ok(-1)
            }
        }
    }

    // ---- block map -------------------------------------------------------

    /// The node and slot that map file block `idx` of `ino`: (node id, slot
    /// in its address array, byte offset of the slot). Missing nodes are
    /// made with `create`, else `None`.
    fn dnode_slot(
        &mut self,
        ino: u32,
        idx: u64,
        create: bool,
    ) -> Result<Option<(u32, usize, usize)>> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        let dir = inode.is_dir();
        let api = inode.addrs_per_inode(&g) as u64;
        let apb = inode.addrs_per_block(&g) as u64;
        let npb = g.nids_per_block() as u64;
        if idx < api {
            let s = idx as usize;
            return Ok(Some((ino, s, inode.addr_at() + 4 * s)));
        }
        let Some((slot, _, mut rel)) = address_tier(idx - api, apb, npb) else {
            return Err(refuse("the file is larger than F2FS allows"));
        };
        // The node offsets along the path: (index in parent, node offset).
        let mut path: Vec<(usize, u32)> = Vec::new();
        match slot {
            0 | 1 => path.push((slot, slot as u32 + 1)),
            2 | 3 => {
                let k = rel / apb;
                rel %= apb;
                // Offsets: the 2 direct nodes, 2 indirect ones each followed by
                // its `npb` direct nodes.
                let first = if slot == 2 { 3 } else { 4 + npb };
                path.push((slot, first as u32));
                path.push((k as usize, (first + 1 + k) as u32));
            }
            _ => {
                let i = rel / (apb * npb);
                let j = (rel / apb) % npb;
                rel %= apb;
                path.push((4, (5 + 2 * npb) as u32));
                path.push((i as usize, (6 + 2 * npb + i * (npb + 1)) as u32));
                path.push((j as usize, (7 + 2 * npb + i * (npb + 1) + j) as u32));
            }
        }
        let mut parent = ino;
        for (depth, &(k, ofs)) in path.iter().enumerate() {
            let at = if depth == 0 { g.i_nid() + 4 * k } else { 4 * k };
            let nid = le32(&self.v.read_node(parent)?, at);
            let nid = if nid != 0 {
                nid
            } else {
                if !create {
                    return Ok(None);
                }
                let nid = self.t.alloc_nid(self.v)?;
                self.new_node(nid, ino, ofs, dir)?;
                put32(self.node_mut(parent)?, at, nid);
                self.add_iblocks(ino, 1)?;
                nid
            };
            parent = nid;
        }
        let s = rel as usize;
        Ok(Some((parent, s, 4 * s)))
    }

    /// Frees every data block and node of an inode except the inode block
    /// and its xattr node; the slots and node ids are cleared.
    fn truncate_all(&mut self, ino: u32) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        self.v.data_dirty.retain(|k, _| k.0 != ino);
        let released = inode.inline & COMPRESS_RELEASED != 0;
        let mut delta = 0i64;
        if inode.inline & (INLINE_DATA | INLINE_DENTRY) == 0 {
            for i in 0..inode.addrs_per_inode(&g) {
                delta += self.free_addr(inode.addr(i), released)?;
            }
            for k in 0..5 {
                let nid = inode.i_nid(&g, k);
                if nid != 0 {
                    let levels = match k {
                        0 | 1 => 0,
                        2 | 3 => 1,
                        _ => 2,
                    };
                    delta += self.free_tree(ino, nid, levels, released)?;
                }
            }
        }
        let b = self.node_mut(ino)?;
        let start = inode.addr_at();
        let end = I_EXTRA + 4 * g.def_addrs_per_inode - 4 * inode.inline_xattr;
        let end = if inode.inline & INLINE_XATTR != 0 {
            end
        } else {
            I_EXTRA + 4 * g.def_addrs_per_inode
        };
        b[start..end].fill(0);
        let nids = g.i_nid();
        b[nids..nids + 20].fill(0);
        b[3] &= !(INLINE_DATA | DATA_EXIST | INLINE_DENTRY | COMPRESS_RELEASED);
        // The largest-extent cache.
        b[I_EXT_ADDR..I_EXT_ADDR + 12].fill(0);
        let blocks = le64(b, 24) as i64 + delta;
        put64(b, 24, blocks.max(1) as u64);
        Ok(())
    }

    /// Frees a node and everything below it; returns the change of i_blocks.
    fn free_tree(&mut self, ino: u32, nid: u32, levels: u32, released: bool) -> Result<i64> {
        let b = self.v.read_node(nid)?;
        if le32(&b, self.g().footer() + 4) != ino {
            return Err(FsError::Corrupt(format!(
                "node {nid} does not belong to inode {ino}"
            )));
        }
        let n = self.g().addrs_per_block;
        let mut delta = 0;
        for i in 0..n {
            let x = le32(&b, 4 * i);
            if levels == 0 {
                delta += self.free_addr(x, released)?;
            } else if x != 0 {
                delta += self.free_tree(ino, x, levels - 1, released)?;
            }
        }
        self.free_node(nid)?;
        Ok(delta - 1)
    }

    /// Frees an inode completely.
    fn free_inode(&mut self, ino: u32) -> Result<()> {
        let inode = self.inode(ino)?;
        self.truncate_all(ino)?;
        if inode.xattr_nid != 0 {
            self.free_node(inode.xattr_nid)?;
        }
        self.free_node(ino)?;
        self.dropped.push(ino);
        self.t.d_inodes -= 1;
        Ok(())
    }

    // ---- inodes ----------------------------------------------------------

    fn set_times(b: &mut [u8], (s, ns): (u64, u32), mtime: bool) {
        put64(b, 40, s);
        put32(b, 60, ns);
        if mtime {
            put64(b, 48, s);
            put32(b, 64, ns);
        }
    }

    fn touch(&mut self, ino: u32, mtime: bool) -> Result<()> {
        let now = self.now;
        let b = self.node_mut(ino)?;
        Self::set_times(b, now, mtime);
        Ok(())
    }

    /// A new inode in folder `parent` named `name`.
    fn new_inode(&mut self, mode: u16, parent: &Inode, name: &[u8]) -> Result<u32> {
        let g = self.g().clone();
        // In a folder that is both encrypted and casefolded the inode also
        // keeps the hash of its name, after the name, so a recovery that has
        // no key can still place the entry. It is left out when it does not fit.
        let tail_hash = if parent.encrypted()
            && parent.flags & FL_CASEFOLD != 0
            && name.len() + 4 <= dir::NAME_LEN
        {
            Some(self.dir_hash(parent, name)?)
        } else {
            None
        };
        let ino = self.t.alloc_nid(self.v)?;
        let is_dir = mode & 0xF000 == 0x4000;
        self.new_node(ino, ino, 0, is_dir)?;
        self.t.d_inodes += 1;
        let (s, ns) = self.now;
        let mut inline = 0u8;
        let mut extra = 0usize;
        if g.has(F_EXTRA_ATTR) {
            inline |= EXTRA_ATTR;
            extra = TOTAL_EXTRA_ATTR_SIZE;
        }
        inline |= INLINE_XATTR;
        let inherited = parent.flags & (0x8 | 0x40 | 0x80 | 0x1_0000 | 0x2000_0000);
        let mut flags = inherited;
        if !is_dir {
            flags &= !0x1_0000;
        }
        let generation = (s as u32 ^ ns ^ ino.wrapping_mul(0x9E37_79B9)) | 1;
        let b = self.v.node_dirty.get_mut(&ino).expect("new inode");
        put16(b, 0, mode);
        b[2] = 0;
        b[3] = inline;
        put32(b, 4, 0);
        put32(b, 8, 0);
        put32(b, 12, if is_dir { 2 } else { 1 });
        put64(b, 24, 1);
        for at in [32, 40, 48] {
            put64(b, at, s);
        }
        for at in [56, 60, 64] {
            put32(b, at, ns);
        }
        put32(b, 68, generation);
        put32(b, 72, u32::from(is_dir));
        put32(b, 80, flags);
        put32(b, 84, parent.ino);
        let n = name.len().min(dir::NAME_LEN);
        put32(b, I_NAME_LEN, n as u32);
        b[I_NAME..I_NAME + n].copy_from_slice(&name[..n]);
        if let Some(h) = tail_hash {
            b[I_NAME + n..I_NAME + 4 + n].copy_from_slice(&h.to_le_bytes());
        }
        if extra > 0 {
            put16(b, I_EXTRA, extra as u16);
            if g.has(F_FLEXIBLE_INLINE_XATTR) {
                put16(b, I_EXTRA + 2, DEFAULT_INLINE_XATTR_ADDRS as u16);
            }
            if g.has(F_PRJQUOTA) && parent.flags & 0x2000_0000 != 0 && parent.extra >= 8 {
                put32(b, I_EXTRA + 4, le32(&parent.raw, I_EXTRA + 4));
            }
            if g.has(F_INODE_CRTIME) {
                put64(b, I_EXTRA + 12, s);
                put32(b, I_EXTRA + 20, ns);
            }
        }
        Ok(ino)
    }

    /// Makes the inline area of a new regular file or symlink hold `data`.
    fn set_inline_data(&mut self, ino: u32, data: &[u8]) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        let (a, end) = inode.inline_span(&g);
        let b = self.node_mut(ino)?;
        b[a..end].fill(0);
        b[a..a + data.len()].copy_from_slice(data);
        b[3] |= INLINE_DATA;
        if !data.is_empty() {
            b[3] |= DATA_EXIST;
        }
        put64(b, 16, data.len() as u64);
        Ok(())
    }

    /// Writes `len` bytes of `data` as the blocks of `ino` (which has none).
    fn write_blocks(&mut self, ino: u32, len: u64, data: &mut dyn Read) -> Result<()> {
        let g = self.g().clone();
        let bs = g.bs;
        let nblocks = len.div_ceil(bs as u64);
        let enc = {
            let node = self.inode(ino)?;
            if node.encrypted() && node.is_reg() {
                let ctx = self.v.fscrypt_context(&node)?;
                Some(self.cipher_of(&ctx, ino, crate::fs_crypt::Kind::Contents)?)
            } else {
                None
            }
        };
        let mut run: Vec<u8> = Vec::new();
        let mut run_start = 0u32;
        let mut added = 0i64;
        for idx in 0..nblocks {
            let mut block = vec![0u8; bs];
            let want = ((len - idx * bs as u64).min(bs as u64)) as usize;
            data.read_exact(&mut block[..want]).map_err(|e| {
                FsError::Io(std::io::Error::new(
                    e.kind(),
                    format!("reading the source data: {e}"),
                ))
            })?;
            // Blocks of zeros stay holes, as in a sparse file.
            if block.iter().all(|&b| b == 0) {
                continue;
            }
            let (nid, slot, at) = self
                .dnode_slot(ino, idx, true)?
                .ok_or_else(|| FsError::Corrupt("no node for a block".into()))?;
            let version = self.v.nat(nid)?.version;
            let blk = self
                .t
                .alloc(self.v, self.w, DATA_LOG, (nid, version, slot as u16))?;
            put32(self.node_mut(nid)?, at, blk);
            self.t.d_blocks += 1;
            added += 1;
            if !run.is_empty()
                && (blk != run_start + (run.len() / bs) as u32 || run.len() >= WRITE_RUN * bs)
            {
                self.v.write_block(run_start, &run)?;
                run.clear();
            }
            if run.is_empty() {
                run_start = blk;
            }
            if let Some(fc) = &enc {
                fc.encrypt_block(idx, &mut block)
                    .map_err(|e| FsError::Corrupt(format!("encryption failed: {e}")))?;
            }
            run.extend_from_slice(&block);
        }
        if !run.is_empty() {
            self.v.write_block(run_start, &run)?;
        }
        self.add_iblocks(ino, added)?;
        let b = self.node_mut(ino)?;
        put64(b, 16, len);
        Ok(())
    }

    // ---- directories -----------------------------------------------------

    fn split(path: &str) -> Result<(String, String)> {
        let parts = split_path(path)?;
        let name = parts
            .last()
            .cloned()
            .ok_or_else(|| refuse("the root folder cannot be changed this way"))?;
        Ok((parts[..parts.len() - 1].join("/"), name))
    }

    fn dir_at(&self, path: &str) -> Result<Inode> {
        let d = self.inode(self.walk(path)?.0)?;
        if !d.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        Ok(d)
    }

    /// (folder, name, where the name is) of an existing path.
    fn locate(&self, path: &str) -> Result<(Inode, String, Place)> {
        let (parent, name) = Self::split(path)?;
        let dir = self.dir_at(&parent)?;
        let stored = self.stored_existing(&dir, &name)?;
        let place = self
            .place_of(&dir, &stored)?
            .ok_or_else(|| FsError::NotFound(path.into()))?;
        Ok((dir, name, place))
    }

    fn place_of(&self, dir: &Inode, name: &[u8]) -> Result<Option<Place>> {
        Ok(self.v.find_placed(dir, name)?.map(|(b, d)| (dir.ino, b, d)))
    }

    fn check_can_add(&self, dir: &Inode, name: &str) -> Result<()> {
        if dir.flags & FL_IMMUTABLE != 0 {
            return Err(refuse("the folder is marked immutable"));
        }
        if name.is_empty()
            || name.len() > dir::NAME_LEN
            || name.contains('\0')
            || name.contains('/')
        {
            return Err(refuse("invalid name"));
        }
        if dir.flags & FL_CASEFOLD != 0 {
            // In an encrypted folder the entries hold ciphertext: compare
            // the plain names.
            let fc = self.names_cipher(dir)?;
            for (_, d) in self.v.dir_entries_raw(dir)? {
                let plain = match &fc {
                    Some(fc) => fc.decrypt_name(&d.name).unwrap_or_else(|| d.name.clone()),
                    None => d.name.clone(),
                };
                if dir::same_folded(&plain, name.as_bytes()) {
                    return Err(refuse(format!("'{name}' already exists")));
                }
            }
        }
        Ok(())
    }

    /// The names cipher of an encrypted folder, `None` in a plain one.
    fn names_cipher(&self, dir: &Inode) -> Result<Option<crate::fs_crypt::FileCipher>> {
        if !dir.encrypted() {
            return Ok(None);
        }
        let ctx = self.v.fscrypt_context(dir)?;
        Ok(Some(self.cipher_of(&ctx, dir.ino, crate::fs_crypt::Kind::Names)?))
    }

    /// The hash an entry with the stored name `stored` gets in `dir`. In a
    /// folder that is both encrypted and casefolded it is a keyed hash of the
    /// plain name (the key must be given and the policy must be v2).
    fn dir_hash(&self, dir: &Inode, stored: &[u8]) -> Result<u32> {
        if dir.encrypted() && dir.flags & FL_CASEFOLD != 0 && stored != b"." && stored != b".." {
            let fc = self
                .names_cipher(dir)?
                .ok_or_else(|| refuse("the folder is not encrypted"))?;
            let key = fc.dirhash_key().ok_or_else(|| {
                refuse("a casefolded folder needs an encryption policy of version 2")
            })?;
            let plain = fc
                .decrypt_name(stored)
                .ok_or_else(|| refuse("the stored name does not decrypt"))?;
            return Ok(dir::encrypted_casefold_hash(key, &plain));
        }
        Ok(Self::name_hash(dir, stored))
    }

    fn check_can_change(target: &Inode) -> Result<()> {
        if target.flags & FL_IMMUTABLE != 0 {
            return Err(refuse("the file is marked immutable"));
        }
        if target.flags & FL_APPEND != 0 {
            return Err(refuse("the file is marked append-only"));
        }
        if target.flags & FL_DEVICE_ALIAS != 0 {
            return Err(refuse("the file aliases a device"));
        }
        Ok(())
    }

    fn check_can_remove(dir: &Inode, target: &Inode) -> Result<()> {
        if dir.flags & FL_IMMUTABLE != 0 {
            return Err(refuse("the folder is marked immutable"));
        }
        if dir.flags & FL_APPEND != 0 {
            return Err(refuse("the folder is marked append-only"));
        }
        Self::check_can_change(target)
    }

    fn name_hash(dir: &Inode, name: &[u8]) -> u32 {
        if dir.flags & FL_CASEFOLD != 0 {
            dir::dentry_hash(&dir::folded_name(name))
        } else {
            dir::dentry_hash(name)
        }
    }

    /// The current content of directory block `idx`, `None` for a hole.
    fn dir_block(&self, dir: &Inode, idx: u64) -> Result<Option<Vec<u8>>> {
        Ok(self.v.data_block(dir, idx)?.map(|(_, b)| b))
    }

    /// Adds a name to a folder.
    fn add_entry(&mut self, dir_ino: u32, name: &[u8], ino: u32, ftype: u8) -> Result<()> {
        let dir = self.inode(dir_ino)?;
        let hash = self.dir_hash(&dir, name)?;
        self.add_entry_hashed(dir_ino, name, ino, ftype, hash)
    }

    fn add_entry_hashed(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        ino: u32,
        ftype: u8,
        hash: u32,
    ) -> Result<()> {
        let g = self.g().clone();
        let slots = name.len().div_ceil(SLOT_LEN);
        let dir = self.inode(dir_ino)?;
        if dir.inline & INLINE_DENTRY != 0 {
            let (a, end) = dir.inline_span(&g);
            let area = Area::inline(a, end - a);
            if let Some(slot) = dir::find_free(&dir.raw, &area, slots) {
                let b = self.node_mut(dir_ino)?;
                dir::put_dentry(b, &area, slot, hash, ino, name, ftype);
                return Ok(());
            }
            self.convert_inline_dir(dir_ino)?;
        }
        let dir = self.inode(dir_ino)?;
        let area = Area::block(&g);
        let dir_level = u32::from(dir.dir_level);
        let mut depth = dir.depth;
        let mut level = 0u32;
        loop {
            if level >= dir::MAX_DIR_HASH_DEPTH {
                return Err(refuse("the folder is full"));
            }
            if level == depth {
                depth += 1;
            }
            let nb = dir::dir_buckets(level, dir_level);
            let first = dir::dir_block_index(level, dir_level, u64::from(hash) % nb);
            for idx in first..first + dir::bucket_blocks(level) {
                let mut b = match self.dir_block(&dir, idx)? {
                    Some(b) => b,
                    None => vec![0u8; g.bs],
                };
                if let Some(slot) = dir::find_free(&b, &area, slots) {
                    dir::put_dentry(&mut b, &area, slot, hash, ino, name, ftype);
                    self.v.data_dirty.insert((dir_ino, idx), b);
                    let n = self.node_mut(dir_ino)?;
                    let size = (idx + 1) * g.bs as u64;
                    if le64(n, 16) < size {
                        put64(n, 16, size);
                    }
                    if le32(n, 72) != depth {
                        put32(n, 72, depth);
                    }
                    return Ok(());
                }
            }
            level += 1;
        }
    }

    /// Moves the names of an inline folder into dentry blocks.
    fn convert_inline_dir(&mut self, dir_ino: u32) -> Result<()> {
        let g = self.g().clone();
        let dir = self.inode(dir_ino)?;
        let (a, end) = dir.inline_span(&g);
        let area = Area::inline(a, end - a);
        let entries = dir::parse_area(&dir.raw, &area);
        {
            let b = self.node_mut(dir_ino)?;
            // The inline area and the reserved slot before it become the
            // (empty) address slots.
            b[a - 4..end].fill(0);
            b[3] &= !INLINE_DENTRY;
            put64(b, 16, 0);
            if le32(b, 72) == 0 {
                put32(b, 72, 1);
            }
        }
        for d in entries {
            self.add_entry_hashed(dir_ino, &d.name, d.ino, d.ftype, d.hash)?;
        }
        Ok(())
    }

    /// Removes the name at `place`.
    fn remove_entry(&mut self, place: &Place) -> Result<()> {
        let g = self.g().clone();
        let (dir_ino, blk, d) = place;
        let dir = self.inode(*dir_ino)?;
        match blk {
            None => {
                let (a, end) = dir.inline_span(&g);
                let area = Area::inline(a, end - a);
                let b = self.node_mut(*dir_ino)?;
                dir::clear_dentry(b, &area, d.slot, d.name.len());
            }
            Some(idx) => {
                let area = Area::block(&g);
                let mut b = self
                    .dir_block(&dir, *idx)?
                    .ok_or_else(|| FsError::Corrupt("dentry block vanished".into()))?;
                dir::clear_dentry(&mut b, &area, d.slot, d.name.len());
                if dir::area_empty(&b, &area) {
                    // An empty block is given back, as the kernel does.
                    self.v.data_dirty.remove(&(*dir_ino, *idx));
                    if let Some((nid, _, at)) = self.dnode_slot(*dir_ino, *idx, false)? {
                        let old = le32(&self.v.read_node(nid)?, at);
                        let delta = self.free_addr(old, false)?;
                        put32(self.node_mut(nid)?, at, NULL_ADDR);
                        self.add_iblocks(*dir_ino, delta)?;
                    }
                } else {
                    self.v.data_dirty.insert((*dir_ino, *idx), b);
                }
            }
        }
        Ok(())
    }

    /// Points ".." of folder `ino` at `parent`.
    fn set_dotdot(&mut self, ino: u32, parent: u32) -> Result<()> {
        let g = self.g().clone();
        let d = self.inode(ino)?;
        let place = self
            .place_of(&d, b"..")?
            .ok_or_else(|| FsError::Corrupt("folder without '..'".into()))?;
        let (_, blk, e) = place;
        match blk {
            None => {
                let (a, end) = d.inline_span(&g);
                let area = Area::inline(a, end - a);
                let at = area.at + area.dentries + DENTRY_SIZE * e.slot + 4;
                put32(self.node_mut(ino)?, at, parent);
            }
            Some(idx) => {
                let area = Area::block(&g);
                let mut b = self
                    .dir_block(&d, idx)?
                    .ok_or_else(|| FsError::Corrupt("dentry block vanished".into()))?;
                put32(&mut b, area.dentries + DENTRY_SIZE * e.slot + 4, parent);
                self.v.data_dirty.insert((ino, idx), b);
            }
        }
        put32(self.node_mut(ino)?, 84, parent);
        Ok(())
    }

    fn add_links(&mut self, ino: u32, delta: i32) -> Result<u32> {
        let b = self.node_mut(ino)?;
        let n = (le32(b, 12) as i64 + i64::from(delta)).max(0) as u32;
        put32(b, 12, n);
        Ok(n)
    }

    fn is_empty_dir(&self, d: &Inode) -> Result<bool> {
        // raw names: an encrypted folder is judged without its key
        Ok(self
            .v
            .dir_entries_raw(d)?
            .iter()
            .all(|(_, e)| e.name == b"." || e.name == b".."))
    }

    /// Removes the name at `place` and, with its last name, the inode.
    fn unlink(&mut self, place: &Place, target: &Inode) -> Result<()> {
        self.remove_entry(place)?;
        let dir_ino = place.0;
        if target.is_dir() {
            self.add_links(dir_ino, -1)?;
            self.free_inode(target.ino)?;
        } else if self.add_links(target.ino, -1)? == 0 {
            self.free_inode(target.ino)?;
        } else {
            self.touch(target.ino, false)?;
        }
        self.touch(dir_ino, true)
    }

    // ---- operations ------------------------------------------------------

    pub fn write_from(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        let g = self.g().clone();
        let (parent, name) = Self::split(path)?;
        let dir = self.dir_at(&parent)?;
        let sname = self.stored(&dir, &name)?;
        let existing = self.place_of(&dir, &sname)?;
        let (need, nodes) = space_for(len, g.bs, g.addrs_per_block);
        let free = self.v.cp.user_block_count() as i64 - self.v.cp.valid_block_count() as i64;
        if (need + nodes) as i64 > free {
            return Err(refuse("not enough free space on the volume"));
        }
        self.require_room(need + 4, nodes + 16)?;
        let ino = match &existing {
            Some((_, _, d)) => {
                let t = self.inode(d.ino)?;
                if t.is_dir() {
                    return Err(refuse("a directory already exists with this name"));
                }
                if t.is_symlink() {
                    return Err(refuse(
                        "a symbolic link already exists with this name; delete it first",
                    ));
                }
                if !t.is_reg() {
                    return Err(refuse("a special file already exists with this name"));
                }
                Self::check_can_change(&t)?;
                if t.encrypted() {
                    // Its data is encrypted again: the key must be given.
                    let ctx = self.v.fscrypt_context(&t)?;
                    if !self.crypt.unlocked(&ctx) {
                        return Err(refuse(
                            "the file is encrypted and locked: unlock it with its key first",
                        ));
                    }
                }
                if t.advise & ADVISE_VERITY != 0 {
                    return Err(refuse("the file is sealed by fs-verity"));
                }
                let was_compressed = t.cluster_log.is_some();
                self.truncate_all(t.ino)?;
                put64(self.node_mut(t.ino)?, 16, 0);
                if was_compressed {
                    // The new content is stored as it is: the file stops being
                    // a compressed one (flag, algorithm, cluster size, counts).
                    let b = self.node_mut(t.ino)?;
                    let f = le32(b, 80) & !FL_COMPR;
                    put32(b, 80, f);
                    b[384..396].fill(0);
                }
                t.ino
            }
            None => {
                self.check_can_add(&dir, &name)?;
                let ctx = self.child_context(&dir, 0o100644)?;
                let ino = self.new_inode(0o100644, &dir, &sname)?;
                if let Some(c) = &ctx {
                    self.make_encrypted(ino, c)?;
                }
                self.add_entry(dir.ino, &sname, ino, FT_REG)?;
                self.touch(dir.ino, true)?;
                ino
            }
        };
        let inode = self.inode(ino)?;
        // An encrypted regular file never keeps its data in the inode.
        if len as usize <= inode.max_inline(&g) && len < g.bs as u64 && !inode.encrypted() {
            let mut buf = vec![0u8; len as usize];
            data.read_exact(&mut buf)?;
            self.set_inline_data(ino, &buf)?;
        } else {
            self.write_blocks(ino, len, data)?;
        }
        self.touch(ino, true)
    }

    pub fn make_dir(&mut self, path: &str) -> Result<()> {
        let g = self.g().clone();
        let (parent, name) = Self::split(path)?;
        let dir = self.dir_at(&parent)?;
        let sname = self.stored(&dir, &name)?;
        if self.place_of(&dir, &sname)?.is_some() {
            return Err(refuse(format!("'{name}' already exists")));
        }
        self.check_can_add(&dir, &name)?;
        let ctx = self.child_context(&dir, 0o40755)?;
        let ino = self.new_inode(0o40755, &dir, &sname)?;
        if let Some(c) = &ctx {
            self.make_encrypted(ino, c)?;
        }
        let d = self.inode(ino)?;
        let (a, end) = d.inline_span(&g);
        let area = Area::inline(a, end - a);
        let max = d.max_inline(&g);
        {
            let b = self.node_mut(ino)?;
            b[3] |= INLINE_DENTRY;
            dir::put_dentry(b, &area, 0, 0, ino, b".", FT_DIR);
            dir::put_dentry(b, &area, 1, 0, dir.ino, b"..", FT_DIR);
            put64(b, 16, max as u64);
        }
        self.add_entry(dir.ino, &sname, ino, FT_DIR)?;
        self.add_links(dir.ino, 1)?;
        self.touch(dir.ino, true)
    }

    /// Refuses a recursive delete up front when something in the tree
    /// cannot be removed.
    pub fn check_tree_removable(&mut self, path: &str) -> Result<()> {
        let (dir, _, place) = self.locate(path)?;
        let target = self.inode(place.2.ino)?;
        Self::check_can_remove(&dir, &target)?;
        self.check_below(&target, 0)
    }

    fn check_below(&self, d: &Inode, depth: u32) -> Result<()> {
        if depth > 256 {
            return Err(FsError::Corrupt("directory tree too deep".into()));
        }
        for (_, e) in self.v.dir_entries_raw(d)? {
            if e.name == b"." || e.name == b".." {
                continue;
            }
            let child = self.inode(e.ino)?;
            Self::check_can_remove(d, &child)?;
            if child.is_dir() {
                self.check_below(&child, depth + 1)?;
            }
        }
        Ok(())
    }

    pub fn delete(&mut self, path: &str) -> Result<()> {
        let (dir, _, place) = self.locate(path)?;
        let target = self.inode(place.2.ino)?;
        Self::check_can_remove(&dir, &target)?;
        if target.is_dir() && !self.is_empty_dir(&target)? {
            return Err(refuse("directory is not empty; use recursive deletion"));
        }
        if target.ino == self.g().root_ino {
            return Err(refuse("the root folder cannot be deleted"));
        }
        self.unlink(&place, &target)
    }

    /// Renames or moves; an existing destination is refused.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.rename_mode(from, to, false)
    }

    /// Renames or moves, replacing a file or link (or an empty folder) at
    /// the destination in the same checkpoint.
    pub fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.rename_mode(from, to, true)
    }

    fn rename_mode(&mut self, from: &str, to: &str, over: bool) -> Result<()> {
        let (old_dir, _, place) = self.locate(from)?;
        let target = self.inode(place.2.ino)?;
        Self::check_can_remove(&old_dir, &target)?;
        let (new_parent, new_name) = Self::split(to)?;
        let new_dir = self.dir_at(&new_parent)?;
        let new_stored = self.stored(&new_dir, &new_name)?;
        if old_dir.ino != new_dir.ino {
            self.check_policy_fits(&new_dir, &target)?;
        }
        if target.is_dir() {
            // The destination must not be inside what moves.
            let mut at = new_dir.ino;
            for _ in 0..4096 {
                if at == target.ino {
                    return Err(refuse("a folder cannot be moved into itself"));
                }
                if at == self.g().root_ino {
                    break;
                }
                let here = self.inode(at)?;
                at = self
                    .place_of(&here, b"..")?
                    .ok_or_else(|| FsError::Corrupt("folder without a parent".into()))?
                    .2
                    .ino;
            }
        }
        if let Some(other) = self.place_of(&new_dir, &new_stored)? {
            if !over {
                return Err(refuse(format!("'{new_name}' already exists")));
            }
            if other.2.ino == target.ino {
                // Two names of the same file: nothing to do (POSIX).
                return Ok(());
            }
            let victim = self.inode(other.2.ino)?;
            Self::check_can_remove(&new_dir, &victim)?;
            match (target.is_dir(), victim.is_dir()) {
                (true, true) => {
                    if !self.is_empty_dir(&victim)? {
                        return Err(refuse("a folder cannot replace a folder that is not empty"));
                    }
                }
                (false, false) => {}
                (true, false) => return Err(refuse("a folder cannot replace a file")),
                (false, true) => return Err(refuse("a file cannot replace a folder")),
            }
            self.unlink(&other, &victim)?;
        } else {
            self.check_can_add(&new_dir, &new_name)?;
        }
        // The removal may have moved names around (an emptied block is
        // given back), so the source is looked up again.
        let old_dir = self.inode(old_dir.ino)?;
        let place = self
            .place_of(&old_dir, &place.2.name)?
            .ok_or_else(|| FsError::Corrupt("the source vanished".into()))?;
        self.remove_entry(&place)?;
        self.add_entry(new_dir.ino, &new_stored, target.ino, file_type(target.mode))?;
        if target.is_dir() && old_dir.ino != new_dir.ino {
            self.set_dotdot(target.ino, new_dir.ino)?;
            self.add_links(old_dir.ino, -1)?;
            self.add_links(new_dir.ino, 1)?;
        }
        // The hash of the name goes after it in the inode, as for a new
        // inode (see `new_inode`), when the folder keeps its hashes by key.
        let tail_hash = if new_dir.encrypted()
            && new_dir.flags & FL_CASEFOLD != 0
            && new_stored.len() + 4 <= dir::NAME_LEN
        {
            Some(self.dir_hash(&new_dir, &new_stored)?)
        } else {
            None
        };
        {
            let b = self.node_mut(target.ino)?;
            put32(b, 84, new_dir.ino);
            let n = new_stored.len().min(dir::NAME_LEN);
            put32(b, I_NAME_LEN, n as u32);
            b[I_NAME..I_NAME + dir::NAME_LEN].fill(0);
            b[I_NAME..I_NAME + n].copy_from_slice(&new_stored[..n]);
            if let Some(h) = tail_hash {
                b[I_NAME + n..I_NAME + 4 + n].copy_from_slice(&h.to_le_bytes());
            }
        }
        self.touch(target.ino, false)?;
        self.touch(old_dir.ino, true)?;
        self.touch(new_dir.ino, true)
    }

    pub fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        let target = self.inode(self.walk(existing)?.0)?;
        if target.is_dir() {
            return Err(refuse("folders cannot be hard linked"));
        }
        Self::check_can_change(&target)?;
        if target.links >= u32::MAX - 1 {
            return Err(refuse("too many links to the file"));
        }
        let (parent, name) = Self::split(new)?;
        let dir = self.dir_at(&parent)?;
        let sname = self.stored(&dir, &name)?;
        if self.place_of(&dir, &sname)?.is_some() {
            return Err(refuse(format!("'{name}' already exists")));
        }
        self.check_can_add(&dir, &name)?;
        self.check_policy_fits(&dir, &target)?;
        self.add_entry(dir.ino, &sname, target.ino, file_type(target.mode))?;
        self.add_links(target.ino, 1)?;
        self.touch(target.ino, false)?;
        self.touch(dir.ino, true)
    }

    pub fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        let g = self.g().clone();
        let text = to.as_bytes();
        if text.is_empty() || text.len() >= g.bs || text.contains(&0) {
            return Err(refuse("invalid link target"));
        }
        let (parent, name) = Self::split(path)?;
        let dir = self.dir_at(&parent)?;
        let sname = self.stored(&dir, &name)?;
        if self.place_of(&dir, &sname)?.is_some() {
            return Err(refuse(format!("'{name}' already exists")));
        }
        self.check_can_add(&dir, &name)?;
        let ctx = self.child_context(&dir, 0o120777)?;
        let ino = self.new_inode(0o120777, &dir, &sname)?;
        // An encrypted link keeps its target as a length and the ciphertext.
        let stored_text: Vec<u8> = match &ctx {
            Some(c) => {
                self.make_encrypted(ino, c)?;
                let fc = self.cipher_of(c, ino, crate::fs_crypt::Kind::Names)?;
                let ct = fc
                    .encrypt_name(text, g.bs - 2)
                    .ok_or_else(|| refuse("invalid link target"))?;
                let mut v = (ct.len() as u16).to_le_bytes().to_vec();
                v.extend_from_slice(&ct);
                v
            }
            None => text.to_vec(),
        };
        let text = &stored_text[..];
        let inode = self.inode(ino)?;
        if text.len() <= inode.max_inline(&g) {
            self.set_inline_data(ino, text)?;
        } else {
            self.write_blocks(ino, text.len() as u64, &mut &*text)?;
        }
        self.add_entry(dir.ino, &sname, ino, FT_SYMLINK)?;
        self.touch(dir.ino, true)
    }

    fn change_inode(&mut self, path: &str, f: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        let (ino, _) = self.walk(path)?;
        let target = self.inode(ino)?;
        Self::check_can_change(&target)?;
        f(self.node_mut(ino)?);
        self.touch(ino, false)
    }

    pub fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.change_inode(path, |b| {
            let m = (le16(b, 0) & 0xF000) | (mode & 0o7777);
            put16(b, 0, m);
        })
    }

    pub fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.change_inode(path, |b| {
            put32(b, 4, uid);
            put32(b, 8, gid);
        })
    }

    pub fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        let (ino, _) = self.walk(path)?;
        let b = self.node_mut(ino)?;
        let mut f = le32(b, 80) & !(FL_IMMUTABLE | FL_APPEND);
        if immutable {
            f |= FL_IMMUTABLE;
        }
        if append {
            f |= FL_APPEND;
        }
        put32(b, 80, f);
        self.touch(ino, false)
    }

    /// Marks a new inode as encrypted and stores its context.
    fn make_encrypted(&mut self, ino: u32, ctx: &crate::fs_crypt::Context) -> Result<()> {
        self.node_mut(ino)?[2] |= ADVISE_ENCRYPT as u8;
        self.set_xattr_core(
            ino,
            crate::fs_crypt::XATTR_INDEX,
            crate::fs_crypt::XATTR_NAME.to_vec(),
            Some(&ctx.to_bytes()),
            "the encryption context",
        )
    }

    pub fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let acl = match name {
            "system.posix_acl_access" => Some(2u8),
            "system.posix_acl_default" => Some(3),
            _ => None,
        };
        let (index, short) = match acl {
            Some(i) => (i, Vec::new()),
            None => [(1u8, "user."), (4, "trusted."), (6, "security.")]
                .iter()
                .find_map(|&(i, p)| name.strip_prefix(p).map(|r| (i, r.as_bytes().to_vec())))
                .filter(|(_, r)| !r.is_empty() && r.len() <= 255 && !r.contains(&0))
                .ok_or_else(|| {
                    refuse(
                        "only user., trusted., security. and POSIX ACL attributes can be changed",
                    )
                })?,
        };
        let stored;
        let value = if acl.is_some() {
            stored = value.map(crate::fs_acl::from_xattr).transpose()?;
            stored.as_deref()
        } else {
            value
        };
        let (ino, _) = self.walk(path)?;
        let inode = self.inode(ino)?;
        Self::check_can_change(&inode)?;
        self.set_xattr_core(ino, index, short, value, name)
    }

    /// Sets or removes one attribute of inode `ino`.
    fn set_xattr_core(
        &mut self,
        ino: u32,
        index: u8,
        short: Vec<u8>,
        value: Option<&[u8]>,
        name: &str,
    ) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        let mut all = self.v.xattrs(&inode)?;
        let pos = all.iter().position(|(i, n, _)| *i == index && *n == short);
        match (value, pos) {
            (Some(v), Some(p)) => all[p].2 = v.to_vec(),
            (Some(v), None) => all.push((index, short, v.to_vec())),
            (None, Some(p)) => {
                all.remove(p);
            }
            (None, None) => return Err(FsError::NotFound(name.into())),
        }
        if value.is_some_and(|v| v.len() > g.bs) {
            return Err(refuse("the attribute value is too large"));
        }
        let inline = inode.inline_xattr_span(&g).map_or(0, |(a, b)| b - a);
        let node_part = g.bs - FOOTER_SIZE;
        let used = build_xattrs(&all, inline + node_part)
            .ok_or_else(|| refuse("the attributes do not fit in the space F2FS gives them"))?;
        let only_inline = inline > 0 && build_xattrs(&all, inline).is_some();
        if inline > 0 {
            let (a, b) = inode.inline_xattr_span(&g).expect("inline xattrs");
            self.node_mut(ino)?[a..b].copy_from_slice(&used[..inline]);
        }
        if only_inline || all.is_empty() {
            if inode.xattr_nid != 0 {
                self.free_node(inode.xattr_nid)?;
                put32(self.node_mut(ino)?, 76, 0);
                self.add_iblocks(ino, -1)?;
            }
        } else {
            let xnid = if inode.xattr_nid != 0 {
                inode.xattr_nid
            } else {
                let nid = self.t.alloc_nid(self.v)?;
                // XATTR_NODE_OFFSET in the footer.
                self.new_node(nid, ino, 0x1FFF_FFFF, inode.is_dir())?;
                put32(self.node_mut(ino)?, 76, nid);
                self.add_iblocks(ino, 1)?;
                nid
            };
            let b = self.node_mut(xnid)?;
            b[..node_part].copy_from_slice(&used[inline..]);
        }
        self.touch(ino, false)
    }

    // ---- commit ----------------------------------------------------------

    /// Writes the changed directory blocks and nodes, then the checkpoint.
    /// Gives the staged data blocks (directories, quota files) their place.
    fn flush_dirty_blocks(&mut self) -> Result<()> {
        let g = self.g().clone();
        let mut keys: Vec<(u32, u64)> = self.v.data_dirty.keys().copied().collect();
        keys.sort_unstable();
        for (ino, idx) in keys {
            let content = self.v.data_dirty.get(&(ino, idx)).cloned().expect("block");
            let (nid, slot, at) = self
                .dnode_slot(ino, idx, true)?
                .ok_or_else(|| FsError::Corrupt("no node for a block".into()))?;
            let old = le32(&self.v.read_node(nid)?, at);
            let version = self.v.nat(nid)?.version;
            let blk = self
                .t
                .alloc(self.v, self.w, DATA_LOG, (nid, version, slot as u16))?;
            self.v.write_block(blk, &content)?;
            match old {
                NULL_ADDR => {
                    self.t.d_blocks += 1;
                    self.add_iblocks(ino, 1)?;
                }
                NEW_ADDR => {}
                a => self.t.invalidate(&g, self.w, a)?,
            }
            put32(self.node_mut(nid)?, at, blk);
        }
        self.v.data_dirty.clear();
        Ok(())
    }

    pub fn commit(mut self) -> Result<()> {
        let g = self.g().clone();
        // Directory blocks first: they change their nodes.
        self.flush_dirty_blocks()?;
        // What changed is charged to its owners; the quota files are blocks
        // of the same kind.
        self.apply_quota()?;
        self.flush_dirty_blocks()?;
        // Then every changed node, at a new place.
        let mut nids: Vec<u32> = self.v.node_dirty.keys().copied().collect();
        nids.sort_unstable();
        let f = g.footer();
        let cp_ver = self.v.node_cp_ver();
        let mut run: Vec<u8> = Vec::new();
        let mut run_start = 0u32;
        for nid in nids {
            let mut b = self.v.node_dirty.remove(&nid).expect("node");
            let e = self.v.nat(nid)?;
            if e.blk != NULL_ADDR && e.blk != NEW_ADDR {
                self.t.invalidate(&g, self.w, e.blk)?;
            }
            let blk = self.t.alloc(self.v, self.w, NODE_LOG, (nid, 0, 0))?;
            let ino = le32(&b, f + 4);
            put64(&mut b, f + 12, cp_ver);
            put32(&mut b, f + 20, blk + 1);
            if ino == nid && g.has(F_INODE_CHKSUM) && b[3] & EXTRA_ATTR != 0 {
                let c = inode_checksum(&g, &b);
                put32(&mut b, I_EXTRA + 8, c);
            }
            self.v.nat_dirty.insert(
                nid,
                NatEntry {
                    version: e.version,
                    ino,
                    blk,
                },
            );
            if !run.is_empty()
                && (blk != run_start + (run.len() / g.bs) as u32 || run.len() >= WRITE_RUN * g.bs)
            {
                self.v.write_block(run_start, &run)?;
                run.clear();
            }
            if run.is_empty() {
                run_start = blk;
            }
            run.extend_from_slice(&b);
        }
        if !run.is_empty() {
            self.v.write_block(run_start, &run)?;
        }
        self.t.release_held(&g, self.w)?;
        write::commit(self.v, self.w, self.t)
    }
}

/// The inode checksum: CRC of the whole node block with the checksum field
/// taken as zero, seeded with the volume UUID, inode number and generation.
pub fn inode_checksum(g: &Geo, b: &[u8]) -> u32 {
    let ino = &b[g.footer() + 4..g.footer() + 8];
    let generation = &b[68..72];
    let c = crc32(g.chksum_seed, ino);
    let c = crc32(c, generation);
    let at = I_EXTRA + 8;
    let c = crc32(c, &b[..at]);
    let c = crc32(c, &[0u8; 4]);
    crc32(c, &b[at + 4..])
}
