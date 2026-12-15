//! Roll-forward recovery: what the kernel does at mount after an unclean
//! shutdown, for data that was fsynced after the last checkpoint.
//!
//! The warm node log holds, after the checkpoint's write position, the node
//! blocks the kernel wrote for fsync (inode nodes, direct nodes, xattr
//! nodes) with the checkpoint's version in their footer; the data blocks
//! they point to were written before them. Recovery follows that chain and,
//! for every inode that has a node with the fsync mark, takes over the
//! inode fields, the name (inode nodes with the dentry mark), the inline
//! data, the xattrs and the block addresses. It runs as one change of the
//! writer: nothing is written until its checkpoint, so a failure or a cut
//! leaves the volume as it was and the kernel can still recover it.
//!
//! Handled like the kernel: new inodes (`f2fs_recover_inode_cache`), inode
//! fields (`recover_inode`), directory entries (`recover_dentry`, only when
//! the name is missing), xattr nodes and inline xattrs, inline data in and
//! out, data addresses (new, replaced, truncated, reserved), size growth.
//! Refused with a reason (the volume stays unwritten): a name taken by
//! another inode, data blocks outside the segments the checkpoint had open
//! for the logs or in use by the checkpoint, encrypted, compressed or
//! quota-accounted inodes, damaged chains.

use super::*;

const FSYNC_MARK: u32 = 2;
const DENT_MARK: u32 = 4;
const XATTR_NODE_OFS: u32 = 0x1FFF_FFFF;
const FADVISE_KEEP_SIZE: u8 = 0x10;
const PIN_FILE: u8 = 0x40;

const FADVISE_ENC_NAME: u8 = 0x08;

fn why(m: impl Into<String>) -> FsError {
    FsError::Dirty(format!(
        "roll-forward recovery of data synced after the last checkpoint is not possible: {}; \
         mount the volume on Linux once to recover it",
        m.into()
    ))
}

struct Fsync {
    /// The last node of the inode with the fsync mark.
    last: u32,
    /// The last inode node with the dentry mark (0: none).
    last_dent: u32,
}

impl Op<'_> {
    /// Replays the fsync chain into this change.
    pub fn roll_forward(&mut self) -> Result<()> {
        let g = self.g().clone();
        let f = g.footer();
        let chain = write::chain_walk(self.v)?;
        let flag = |b: &[u8]| le32(b, f + 8);
        let nid_of = |b: &[u8]| le32(b, f);
        let ino_of = |b: &[u8]| le32(b, f + 4);
        // Every node must be sane before anything is touched.
        for (blk, b) in &chain {
            let (nid, ino) = (nid_of(b), ino_of(b));
            if nid < 3 || nid >= g.max_nid || ino < 3 || ino >= g.max_nid {
                return Err(why(format!(
                    "node block 0x{blk:x} of the chain has a bad node number"
                )));
            }
        }
        // The chain blocks are free in the checkpoint in use, but recovery
        // reads them again: nothing may be written over them until the end.
        let mtime = self.v.cp_mtime();
        for (blk, _) in &chain {
            self.t.hold(&g, self.w, *blk, mtime);
        }
        for log in 0..self.t.logs.len() {
            self.t.resync_log(self.v, self.w, log)?;
        }
        // Step 1: the inodes with fsynced nodes.
        let mut set: std::collections::BTreeMap<u32, Fsync> = Default::default();
        for (blk, b) in &chain {
            if flag(b) & FSYNC_MARK == 0 {
                continue;
            }
            let ino = ino_of(b);
            let is_inode = nid_of(b) == ino;
            let dent = flag(b) & DENT_MARK != 0;
            if !set.contains_key(&ino) {
                let e = self.v.nat(ino)?;
                if e.blk != NULL_ADDR {
                    let inode = self.inode(ino)?;
                    self.check_recoverable(&inode)?;
                } else if is_inode && dent {
                    self.recover_inode_cache(ino, b)?;
                } else {
                    // CP | dnode(F) | inode(DF): the inode node comes later.
                    continue;
                }
                set.insert(
                    ino,
                    Fsync {
                        last: 0,
                        last_dent: 0,
                    },
                );
            }
            let e = set.get_mut(&ino).expect("present");
            e.last = *blk;
            if is_inode && dent {
                e.last_dent = *blk;
            }
        }
        // Step 2: every node of those inodes up to their last fsync node.
        let mut active: std::collections::BTreeSet<u32> = set.keys().copied().collect();
        for (blk, b) in &chain {
            let ino = ino_of(b);
            if !active.contains(&ino) {
                continue;
            }
            let entry = set.get(&ino).expect("present");
            let is_inode = nid_of(b) == ino;
            if is_inode {
                self.recover_inode(ino, b)?;
            }
            if entry.last_dent == *blk {
                self.recover_dentry(ino, b)?;
            }
            self.recover_data(ino, b, is_inode)?;
            if entry.last == *blk {
                active.remove(&ino);
            }
        }
        Ok(())
    }

    fn check_recoverable(&self, inode: &Inode) -> Result<()> {
        if inode.flags & FL_COMPR != 0 || inode.cluster_log.is_some() {
            return Err(why("a compressed file was synced"));
        }
        Ok(())
    }

    /// `f2fs_recover_inode_cache`: an inode created after the checkpoint
    /// takes its node number and name fields from its first fsynced node.
    fn recover_inode_cache(&mut self, ino: u32, ch: &[u8]) -> Result<()> {
        let g = self.g().clone();
        if ino == g.root_ino || ino == g.node_ino || ino == g.meta_ino || g.qf_ino.contains(&ino) {
            return Err(why("the chain names a reserved inode"));
        }
        let mode = le16(ch, 0);
        if mode & 0xF000 != 0x8000 && mode & 0xF000 != 0xA000 {
            return Err(why(
                "a new inode that is not a plain file or a link was synced",
            ));
        }
        if ch[3] & (INLINE_DENTRY | COMPRESS_RELEASED) != 0 || le32(ch, 80) & FL_COMPR != 0 {
            return Err(why("a new inode with unsupported flags was synced"));
        }
        let (extra, extra_ok) = if ch[3] & EXTRA_ATTR != 0 {
            let n = usize::from(le16(ch, I_EXTRA));
            (
                n,
                g.has(F_EXTRA_ATTR) && (4..=TOTAL_EXTRA_ATTR_SIZE).contains(&n) && n % 4 == 0,
            )
        } else {
            (0, true)
        };
        if !extra_ok {
            return Err(why("a new inode has bad extra attributes"));
        }
        self.new_node(ino, ino, 0, false)?;
        self.t.new_nids.insert(ino);
        self.t.max_nid_used = self.t.max_nid_used.max(ino);
        self.t.d_inodes += 1;
        let b = self.v.node_dirty.get_mut(&ino).expect("new inode");
        // Everything before i_ext, as the kernel copies it.
        b[..I_EXT_ADDR].copy_from_slice(&ch[..I_EXT_ADDR]);
        put64(b, 16, 0);
        put64(b, 24, 1);
        put32(b, 12, 1);
        put32(b, 76, 0);
        b[3] = ch[3] & (INLINE_XATTR | EXTRA_ATTR);
        if extra > 0 {
            put16(b, I_EXTRA, extra as u16);
            let fits = |end: usize| extra >= end;
            if g.has(F_FLEXIBLE_INLINE_XATTR) && fits(4) {
                put16(b, I_EXTRA + 2, le16(ch, I_EXTRA + 2));
            }
            if g.has(F_PRJQUOTA) && fits(8) {
                put32(b, I_EXTRA + 4, le32(ch, I_EXTRA + 4));
            }
            if g.has(F_INODE_CRTIME) && fits(24) {
                b[I_EXTRA + 12..I_EXTRA + 24].copy_from_slice(&ch[I_EXTRA + 12..I_EXTRA + 24]);
            }
        }
        Ok(())
    }

    /// `recover_inode`: the fields of an fsynced inode node.
    fn recover_inode(&mut self, ino: u32, ch: &[u8]) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        let b = self.node_mut(ino)?;
        b[0..2].copy_from_slice(&ch[0..2]);
        b[4..12].copy_from_slice(&ch[4..12]);
        if g.has(F_PRJQUOTA)
            && inode.extra >= 8
            && ch[3] & EXTRA_ATTR != 0
            && le16(ch, I_EXTRA) >= 8
        {
            let p = le32(ch, I_EXTRA + 4);
            put32(b, I_EXTRA + 4, p);
        }
        b[16..24].copy_from_slice(&ch[16..24]);
        // atime, ctime, mtime and their nanoseconds.
        b[32..56].copy_from_slice(&ch[32..56]);
        b[56..68].copy_from_slice(&ch[56..68]);
        b[2] = ch[2];
        b[80..84].copy_from_slice(&ch[80..84]);
        if le16(ch, 0) & 0xF000 == 0x8000 {
            b[72..74].copy_from_slice(&ch[72..74]);
        }
        b[3] = (b[3] & !(PIN_FILE | DATA_EXIST)) | (ch[3] & (PIN_FILE | DATA_EXIST));
        Ok(())
    }

    /// `recover_dentry`: the name of a file created after the checkpoint.
    fn recover_dentry(&mut self, ino: u32, ch: &[u8]) -> Result<()> {
        let pino = le32(ch, 84);
        let len = le32(ch, I_NAME_LEN) as usize;
        if len == 0 || len > dir::NAME_LEN {
            return Err(why("an fsynced inode has a bad name length"));
        }
        // `file_enc_name`: the encrypted name was made after the checkpoint;
        // the kernel leaves it to the next checkpoint (no entry is added).
        if ch[2] & FADVISE_ENC_NAME != 0 {
            return Ok(());
        }
        let name = ch[I_NAME..I_NAME + len].to_vec();
        let parent = self
            .inode(pino)
            .map_err(|_| why("the folder of an fsynced file is gone"))?;
        if !parent.is_dir() {
            return Err(why("the parent of an fsynced file is not a folder"));
        }
        if parent.encrypted() && parent.flags & FL_CASEFOLD != 0 {
            return Err(why(
                "the folder of an fsynced file is encrypted and casefolded",
            ));
        }
        match self.place_of(&parent, &name)? {
            Some((_, _, d)) if d.ino == ino => Ok(()),
            Some(_) => Err(why("the name of an fsynced file is taken by another inode")),
            None => {
                let mode = le16(&self.v.read_node(ino)?, 0);
                self.add_entry(pino, &name, ino, file_type(mode))?;
                self.touch(pino, true)
            }
        }
    }

    /// `do_recover_data`: xattrs, inline data and block addresses of one
    /// node of the chain.
    fn recover_data(&mut self, ino: u32, ch: &[u8], is_inode: bool) -> Result<()> {
        let g = self.g().clone();
        let f = g.footer();
        let nofs = le32(ch, f + 8) >> 3;
        if self.recover_inline(ino, ch, is_inode, nofs)? {
            return Ok(());
        }
        self.recover_addresses(ino, ch, is_inode, nofs)
    }

    /// Steps 1 and 2 of the roll-forward of a node: the xattrs and the inline
    /// data. True when that was all there was to recover.
    fn recover_inline(&mut self, ino: u32, ch: &[u8], is_inode: bool, nofs: u32) -> Result<bool> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        // Step 1: xattrs.
        if is_inode {
            self.recover_inline_xattr(ino, ch)?;
        } else if nofs == XATTR_NODE_OFS {
            self.recover_xattr_node(ino, ch)?;
            return Ok(true);
        }
        // Step 2: inline data.
        let ch_inline = is_inode && ch[3] & INLINE_DATA != 0;
        let have_inline = inode.inline & INLINE_DATA != 0;
        if inode.inline & INLINE_DENTRY != 0 {
            return Err(why("a folder with inline entries was synced"));
        }
        if have_inline && ch_inline {
            self.copy_inline(ino, ch)?;
            return Ok(true);
        }
        if have_inline {
            let (a, end) = inode.inline_span(&g);
            let b = self.node_mut(ino)?;
            b[a..end].fill(0);
            b[3] &= !(INLINE_DATA | DATA_EXIST);
        } else if ch_inline {
            self.truncate_all(ino)?;
            self.copy_inline(ino, ch)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Step 3 of the roll-forward of a node: the block addresses.
    fn recover_addresses(&mut self, ino: u32, ch: &[u8], is_inode: bool, nofs: u32) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        if is_inode {
            if inode.extra
                != if ch[3] & EXTRA_ATTR != 0 {
                    usize::from(le16(ch, I_EXTRA))
                } else {
                    0
                }
                || inode.inline_xattr != Inode::parse(&g, ino, ch.to_vec())?.inline_xattr
            {
                return Err(why(
                    "an fsynced inode node has a different layout than the inode",
                ));
            }
        }
        let api = inode.addrs_per_inode(&g) as u64;
        let apb = inode.addrs_per_block(&g) as u64;
        let npb = g.nids_per_block() as u64;
        let (start, count, base) = if is_inode {
            (0u64, api as usize, inode.addr_at())
        } else {
            let n = u64::from(nofs);
            if n == 0 {
                return Err(why("a direct node with offset 0"));
            }
            (direct_node_start(n, apb, npb) + api, apb as usize, 0usize)
        };
        let (nid, _, at0) = self
            .dnode_slot(ino, start, true)?
            .ok_or_else(|| FsError::Corrupt("no node for a recovered block".into()))?;
        if is_inode && nid != ino {
            return Err(why("inode slot lookup went astray"));
        }
        let version = self.v.nat(nid)?.version;
        // The cached largest extent of the inode would go stale.
        self.node_mut(ino)?[I_EXT_ADDR..I_EXT_ADDR + 12].fill(0);
        for k in 0..count {
            let idx = start + k as u64;
            let dest = le32(ch, base + 4 * k);
            let src = le32(&self.v.read_node(nid)?, at0 + 4 * k);
            if dest != NULL_ADDR && dest != NEW_ADDR && dest != COMPRESS_ADDR && !g.in_main(dest) {
                return Err(why("a recovered block address is outside the main area"));
            }
            if dest == COMPRESS_ADDR {
                return Err(why("a compressed cluster was synced"));
            }
            if src != NULL_ADDR && src != NEW_ADDR && !g.in_main(src) {
                return Err(why("the inode has a block address outside the main area"));
            }
            if src == dest {
                continue;
            }
            let slot_at = at0 + 4 * k;
            if dest == NULL_ADDR {
                let d = self.free_addr(src, false)?;
                put32(self.node_mut(nid)?, slot_at, NULL_ADDR);
                self.add_iblocks(ino, d)?;
                continue;
            }
            let keep = self.node_mut(ino)?[2] & FADVISE_KEEP_SIZE != 0;
            let size = le64(&self.v.read_node(ino)?, 16);
            if !keep && size <= idx * g.bs as u64 {
                put64(self.node_mut(ino)?, 16, (idx + 1) * g.bs as u64);
            }
            if dest == NEW_ADDR {
                let d = self.free_addr(src, false)?;
                self.add_iblocks(ino, d)?;
                put32(self.node_mut(nid)?, slot_at, NEW_ADDR);
                self.t.d_blocks += 1;
                self.add_iblocks(ino, 1)?;
                continue;
            }
            // A real block: the data is already on the medium.
            let segno = g.segno(dest);
            let off = ((dest - g.main_blkaddr) & (g.bps - 1)) as usize;
            let Some(log) = (0..3).find(|&l| self.t.logs[l].segno == segno) else {
                return Err(why(
                    "synced data lies in a segment the checkpoint had not opened for a log",
                ));
            };
            if self.t.seg(self.w, segno).valid(off) || self.w.sit[segno as usize].valid(off) {
                return Err(why("a synced data block is in use by the checkpoint"));
            }
            if src == NULL_ADDR {
                self.t.d_blocks += 1;
                self.add_iblocks(ino, 1)?;
            } else if src != NEW_ADDR {
                self.t.invalidate(&g, self.w, src)?;
            }
            self.t.validate(&g, self.w, dest, self.v.cp_mtime());
            let e = &mut self.t.logs[log].sum[off * SUMMARY_SIZE..(off + 1) * SUMMARY_SIZE];
            put32(e, 0, nid);
            e[4] = version;
            put16(e, 5, k as u16);
            put32(self.node_mut(nid)?, slot_at, dest);
            self.t.resync_log(self.v, self.w, log)?;
        }
        Ok(())
    }

    fn copy_inline(&mut self, ino: u32, ch: &[u8]) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        let (a, end) = inode.inline_span(&g);
        let chi = Inode::parse(&g, ino, ch.to_vec())?;
        if chi.inline_span(&g) != (a, end) {
            return Err(why("an fsynced inode node has a different inline layout"));
        }
        let b = self.node_mut(ino)?;
        b[a..end].copy_from_slice(&ch[a..end]);
        b[3] |= INLINE_DATA | DATA_EXIST;
        Ok(())
    }

    /// `f2fs_recover_inline_xattr`.
    fn recover_inline_xattr(&mut self, ino: u32, ch: &[u8]) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        let chi = Inode::parse(&g, ino, ch.to_vec())?;
        if chi.inline & INLINE_XATTR != 0 {
            if inode.inline & INLINE_XATTR == 0 {
                self.node_mut(ino)?[3] |= INLINE_XATTR;
            }
            let now = self.inode(ino)?;
            match (now.inline_xattr_span(&g), chi.inline_xattr_span(&g)) {
                (Some(d), Some(s)) if d == s => {
                    self.node_mut(ino)?[d.0..d.1].copy_from_slice(&ch[s.0..s.1]);
                }
                _ => return Err(why("inline xattr areas differ")),
            }
        } else if inode.inline & INLINE_XATTR != 0 {
            self.node_mut(ino)?[3] &= !INLINE_XATTR;
        }
        if chi.xattr_nid == 0 && inode.xattr_nid != 0 {
            self.free_node(inode.xattr_nid)?;
            put32(self.node_mut(ino)?, 76, 0);
            self.add_iblocks(ino, -1)?;
        }
        Ok(())
    }

    /// `f2fs_recover_xattr_data`: a new xattr node replaces the old one.
    fn recover_xattr_node(&mut self, ino: u32, ch: &[u8]) -> Result<()> {
        let g = self.g().clone();
        let inode = self.inode(ino)?;
        if inode.xattr_nid != 0 {
            self.free_node(inode.xattr_nid)?;
            put32(self.node_mut(ino)?, 76, 0);
            self.add_iblocks(ino, -1)?;
        }
        let nid = self.t.alloc_nid(self.v)?;
        self.new_node(nid, ino, XATTR_NODE_OFS, inode.is_dir())?;
        put32(self.node_mut(ino)?, 76, nid);
        self.add_iblocks(ino, 1)?;
        let n = g.bs - FOOTER_SIZE;
        self.node_mut(nid)?[..n].copy_from_slice(&ch[..n]);
        Ok(())
    }
}
