//! fs_f2fs — F2FS engine (reader and writer).
//!
//! Reading follows the newest valid checkpoint: NAT (blocks plus the NAT
//! journal of the checkpoint) gives the address of every node; inodes map
//! file blocks through their own slots and direct, indirect and double
//! indirect nodes; directories are inline or multi-level hash tables of
//! dentry blocks.
//!
//! Writing is log-structured and out of place, like the kernel's: new data
//! and node blocks go only to blocks that are free in the checkpoint in
//! use, and the change becomes part of the volume when the next checkpoint
//! pack (written to the other pack slot, its last block last) is complete.
//! A cut before that leaves the previous checkpoint, untouched, in charge.
//! See `fs_f2fs_write` for the details and NOTES-f2fs.md for what is
//! refused.

#[path = "fs_f2fs_compress.rs"]
mod compress;
#[path = "fs_f2fs_crypt.rs"]
mod crypt_;
#[path = "fs_f2fs_devs.rs"]
pub mod devs;
#[path = "fs_f2fs_zone.rs"]
pub mod zone;
#[path = "fs_f2fs_dir.rs"]
mod dir;
#[path = "fs_f2fs_layout.rs"]
mod layout;
#[path = "fs_f2fs_node.rs"]
mod node;
#[path = "fs_f2fs_ops.rs"]
mod ops;
#[path = "fs_f2fs_write.rs"]
mod write;

use std::cell::RefCell;
use std::sync::Arc;

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result};
use crate::fs_engine::{Engine, WriteBlock};
use dir::{Area, Dentry};
use layout::*;
use node::{Inode, Vol};

/// Opens the F2FS volume at `base`. With `writable`, the volume accepts
/// changes when every feature in use is one the writer keeps consistent and
/// the volume needs no recovery; otherwise it opens read-only and every
/// change is refused with the reason.
pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(F2fsFs::open(src, base, writable)?))
}

/// The names the superblock at `base` of `src` gives the devices of a volume
/// that spans several (empty for one device or when there is no superblock).
pub fn device_list(src: &dyn DiskSource, base: u64) -> Vec<String> {
    match read_super(src, base) {
        Ok((g, _)) if multi_device(&g) => devs::device_names(&g),
        _ => Vec::new(),
    }
}

/// The bytes each device of a multi-device volume covers (empty for a
/// volume of one device).
pub fn device_sizes(src: &dyn DiskSource, base: u64) -> Vec<u64> {
    match read_super(src, base) {
        Ok((g, _)) if multi_device(&g) => devs::device_lengths(&g),
        _ => Vec::new(),
    }
}

/// Opens a volume over several devices (see `F2fsFs::open_devices`).
pub fn open_devices(sources: Vec<(Box<dyn DiskSource>, u64)>, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(F2fsFs::open_devices(sources, writable)?))
}

/// Why the volume does not accept writes.
#[derive(Clone, Debug)]
enum Refusal {
    ReadOnly(String),
    Dirty(String),
}

pub struct F2fsFs {
    vol: Vol,
    /// Writer state, when the volume accepts changes.
    w: Option<write::Writer>,
    refusal: Option<Refusal>,
    /// Every reason writing is refused, from the volume's own state.
    blocks: Vec<WriteBlock>,
    warnings: Vec<String>,
    needs_recovery: bool,
    /// Last cluster decompressed: (ino, cluster, bytes).
    cluster_cache: RefCell<Option<ClusterCache>>,
    /// fscrypt keys and the encrypted folders found (read only).
    crypt: crate::fs_crypt::State,
}

/// (inode, cluster number, decompressed bytes).
type ClusterCache = (u32, u64, Arc<Vec<u8>>);

impl F2fsFs {
    pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<F2fsFs> {
        Self::open_inner(src, base, writable, false, Vec::new())
    }

    /// Opens a volume over several devices: the first holds the superblock,
    /// the others follow in the order it lists them (`devs::device_names`).
    pub fn open_devices(
        sources: Vec<(Box<dyn DiskSource>, u64)>,
        writable: bool,
    ) -> Result<F2fsFs> {
        let (joined, _, zones) = devs::join(sources)?;
        Self::open_inner(joined, 0, writable, true, zones)
    }

    fn open_inner(
        src: Box<dyn DiskSource>,
        base: u64,
        writable: bool,
        joined: bool,
        zones: Vec<zone::Handle>,
    ) -> Result<F2fsFs> {
        crate::disk::clear_read_cache();
        let (g, note) = read_super(&*src, base)?;
        let mut warnings = Vec::new();
        if let Some(n) = note {
            warnings.push(format!(
                "the first superblock is damaged, using the second ({n})"
            ));
        }
        if multi_device(&g) && !joined {
            return Err(FsError::Unsupported(
                "the F2FS volume spans several devices".into(),
            ));
        }
        let cp = read_checkpoint(&*src, base, &g)?;
        if cp.other_invalid {
            warnings.push("one checkpoint pack is not valid; the other one is used".into());
        }
        let mut vol = Vol::new(src, base, g, cp)?;
        vol.zones = zones;
        let mut fs = F2fsFs {
            vol,
            w: None,
            refusal: None,
            blocks: Vec::new(),
            warnings,
            needs_recovery: false,
            cluster_cache: RefCell::new(None),
            crypt: Default::default(),
        };
        // The root must be readable for the volume to be of any use.
        let root = fs.vol.read_inode(fs.vol.g.root_ino)?;
        if !root.is_dir() {
            return Err(FsError::Corrupt("the root inode is not a folder".into()));
        }
        let state = write::assess(&fs.vol)?;
        fs.blocks = state.all.clone();
        fs.needs_recovery = state.needs_recovery;
        fs.warnings.extend(state.warnings);
        fs.refusal = state.refusal.map(|(dirty, m)| {
            if dirty {
                Refusal::Dirty(m)
            } else {
                Refusal::ReadOnly(m)
            }
        });
        if !writable && fs.refusal.is_none() {
            fs.refusal = Some(Refusal::ReadOnly(
                "volume opened read-only; enable write mode".into(),
            ));
        }
        // An empty write tells a read-only source apart without touching it.
        if fs.refusal.is_none()
            && let Err(e) = fs.vol.src.write_at(base, &[])
        {
            fs.refusal = Some(Refusal::ReadOnly(format!(
                "the source cannot be written: {e}"
            )));
        }
        if fs.refusal.is_none() {
            match write::Writer::load(&fs.vol) {
                Ok(w) => fs.w = Some(w),
                Err(e) => fs.refusal = Some(Refusal::ReadOnly(format!("cannot write: {e}"))),
            }
        }
        Ok(fs)
    }

    pub(crate) fn resolve(&self, path: &str) -> Result<(u32, String)> {
        self.view_resolve(path)
    }

    pub(crate) fn inode_at(&self, path: &str) -> Result<Inode> {
        let (ino, _) = self.resolve(path)?;
        self.vol.read_inode(ino)
    }

    fn entry(&self, ino: u32, name: String) -> Result<Entry> {
        let i = self.vol.read_inode(ino)?;
        Ok(Entry {
            name,
            inode: ino,
            is_dir: i.is_dir(),
            is_symlink: i.is_symlink(),
            size: i.size,
            mode: u32::from(i.mode),
            marks: u8::from(i.flags & node::FL_IMMUTABLE != 0)
                | (u8::from(i.flags & node::FL_APPEND != 0) << 1),
        })
    }

    // ---- file content ----------------------------------------------------

    /// Reads file content at `offset` into `buf`; returns the bytes read.
    pub(crate) fn read_inode_range(
        &self,
        inode: &Inode,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if inode.encrypted() {
            return self.read_encrypted_range(inode, offset, buf);
        }
        if offset >= inode.size || buf.is_empty() {
            return Ok(0);
        }
        let len = (inode.size - offset).min(buf.len() as u64) as usize;
        let buf = &mut buf[..len];
        let g = &self.vol.g;
        if inode.inline & node::INLINE_DATA != 0 {
            let (a, b) = inode.inline_span(g);
            let data = &inode.raw[a..b];
            for (i, out) in buf.iter_mut().enumerate() {
                *out = data.get(offset as usize + i).copied().unwrap_or(0);
            }
            return Ok(len);
        }
        let bs = g.bs as u64;
        let mut done = 0usize;
        while done < len {
            let pos = offset + done as u64;
            let idx = pos / bs;
            let within = (pos % bs) as usize;
            if let Some(cl) = inode.cluster_log {
                let cluster = idx >> cl;
                let data = self.cluster(inode, cluster, cl)?;
                let at = ((idx - (cluster << cl)) * bs) as usize + within;
                let n = (data.len() - at).min(len - done);
                buf[done..done + n].copy_from_slice(&data[at..at + n]);
                done += n;
                continue;
            }
            let (start, run) = self.vol.addrs_run(inode, idx)?;
            let k = (idx - start) as usize;
            let a = run[k];
            if a == NULL_ADDR || a == NEW_ADDR {
                let n = (bs as usize - within).min(len - done);
                buf[done..done + n].fill(0);
                done += n;
                continue;
            }
            if !g.in_main(a) {
                return Err(FsError::Corrupt(format!(
                    "inode {}: block address 0x{a:x} outside the main area",
                    inode.ino
                )));
            }
            // Contiguous blocks are read in one go.
            let want = (within + len - done).div_ceil(bs as usize);
            let mut count = 1;
            while count < want
                && k + count < run.len()
                && run[k + count] == a + count as u32
                && count < 256
            {
                count += 1;
            }
            let mut tmp = vec![0u8; count * bs as usize];
            self.vol.read_blocks(a, &mut tmp)?;
            let n = (tmp.len() - within).min(len - done);
            buf[done..done + n].copy_from_slice(&tmp[within..within + n]);
            done += n;
        }
        Ok(len)
    }

    /// The content of one cluster of a compressed file.
    fn cluster(&self, inode: &Inode, cluster: u64, cl: u32) -> Result<Arc<Vec<u8>>> {
        if let Some((ino, c, data)) = &*self.cluster_cache.borrow()
            && *ino == inode.ino
            && *c == cluster
        {
            return Ok(data.clone());
        }
        let g = &self.vol.g;
        let bs = g.bs;
        let cs = 1usize << cl;
        let first = cluster << cl;
        let (start, run) = self.vol.addrs_run(inode, first)?;
        let k = (first - start) as usize;
        if k + cs > run.len() {
            return Err(FsError::Corrupt("cluster crosses a node".into()));
        }
        let slots = &run[k..k + cs];
        let mut out = vec![0u8; cs * bs];
        if slots[0] == COMPRESS_ADDR {
            let blocks: Vec<u32> = slots[1..]
                .iter()
                .copied()
                .take_while(|&a| a != NULL_ADDR && a != NEW_ADDR)
                .collect();
            if blocks.is_empty() {
                return Err(FsError::Corrupt("compressed cluster without data".into()));
            }
            let mut data = vec![0u8; blocks.len() * bs];
            for (i, &a) in blocks.iter().enumerate() {
                if !g.in_main(a) {
                    return Err(FsError::Corrupt(
                        "compressed block outside the main area".into(),
                    ));
                }
                self.vol.read_blocks(a, &mut data[i * bs..(i + 1) * bs])?;
            }
            let (alg, _, flag) = inode.compression();
            out = compress::decompress_cluster(alg, &data, cs * bs, flag & 1 != 0)?;
        } else {
            for (i, &a) in slots.iter().enumerate() {
                if a == NULL_ADDR || a == NEW_ADDR || a == COMPRESS_ADDR {
                    continue;
                }
                if !g.in_main(a) {
                    return Err(FsError::Corrupt(
                        "block address outside the main area".into(),
                    ));
                }
                self.vol.read_blocks(a, &mut out[i * bs..(i + 1) * bs])?;
            }
        }
        let out = Arc::new(out);
        *self.cluster_cache.borrow_mut() = Some((inode.ino, cluster, out.clone()));
        Ok(out)
    }

    fn clear_caches(&self) {
        self.vol.clear_caches();
        *self.cluster_cache.borrow_mut() = None;
    }

    fn require_writable(&self) -> Result<()> {
        match &self.refusal {
            None => Ok(()),
            Some(Refusal::Dirty(m)) => Err(FsError::Dirty(m.clone())),
            Some(Refusal::ReadOnly(m)) => Err(FsError::WriteRefused(m.clone())),
        }
    }

    fn feature_names(&self) -> (Vec<String>, Vec<String>) {
        let f = self.vol.g.features;
        let mut names = Vec::new();
        let mut known = 0;
        for &(bit, name) in FEATURE_NAMES {
            known |= bit;
            if f & bit != 0 {
                names.push(name.to_string());
            }
        }
        let unknown = (0..32)
            .map(|b| 1u32 << b)
            .filter(|b| f & b != 0 && known & b == 0)
            .map(|b| format!("0x{b:x}"))
            .collect();
        (names, unknown)
    }
}

impl Vol {
    // ---- paths and directories -------------------------------------------

    pub(crate) fn check_names_readable(&self, dir: &Inode) -> Result<()> {
        if dir.encrypted() {
            return Err(FsError::Unsupported(
                "the folder is encrypted (fscrypt); its names cannot be read".into(),
            ));
        }
        Ok(())
    }

    /// Number of blocks of a directory.
    pub(crate) fn dir_nblocks(&self, dir: &Inode) -> u64 {
        dir.size.div_ceil(self.g.bs as u64).min(1 << 32)
    }

    /// A data block of a file by file block index, `None` for a hole.
    pub(crate) fn data_block(&self, inode: &Inode, idx: u64) -> Result<Option<(u32, Vec<u8>)>> {
        if let Some(b) = self.data_dirty.get(&(inode.ino, idx)) {
            return Ok(Some((NEW_ADDR, b.clone())));
        }
        let (start, run) = self.addrs_run(inode, idx)?;
        let a = run[(idx - start) as usize];
        if a == NULL_ADDR || a == NEW_ADDR || a == COMPRESS_ADDR {
            return Ok(None);
        }
        if !self.g.in_main(a) {
            return Err(FsError::Corrupt(format!(
                "inode {}: block address 0x{a:x} outside the main area",
                inode.ino
            )));
        }
        Ok(Some((a, self.read_block(a)?)))
    }

    /// Every name of a directory, with where it is: (block index or None for
    /// inline, dentry). Names stay as stored (ciphertext in an encrypted
    /// folder).
    pub(crate) fn dir_entries_raw(&self, dir: &Inode) -> Result<Vec<(Option<u64>, Dentry)>> {
        let g = &self.g;
        let mut out = Vec::new();
        if dir.inline & node::INLINE_DENTRY != 0 {
            let (a, b) = dir.inline_span(g);
            let area = Area::inline(a, b - a);
            for d in dir::parse_area(&dir.raw, &area) {
                out.push((None, d));
            }
            return Ok(out);
        }
        let area = Area::block(g);
        let n = self.dir_nblocks(dir);
        let mut idx = 0;
        while idx < n {
            let (start, run) = self.addrs_run(dir, idx)?;
            let end = (start + run.len() as u64).min(n);
            for i in idx..end {
                if let Some((_, b)) = self.data_block(dir, i)? {
                    for d in dir::parse_area(&b, &area) {
                        out.push((Some(i), d));
                    }
                }
            }
            idx = end.max(idx + 1);
        }
        Ok(out)
    }

    /// Looks a name up the way the kernel does: in the buckets its hash
    /// selects, level by level; casefolded folders are searched whole.
    pub(crate) fn find(&self, dir: &Inode, name: &[u8]) -> Result<Option<Dentry>> {
        self.check_names_readable(dir)?;
        self.find_raw(dir, name)
    }

    /// The entry named `name` among all the entries of an inline or
    /// casefolded folder, with the block it sits in. Letter case only counts
    /// outside casefolded folders (Unicode 12.1 folding; names that are not
    /// valid text match exactly).
    pub(crate) fn scan_for(
        &self,
        dir: &Inode,
        name: &[u8],
    ) -> Result<Option<(Option<u64>, Dentry)>> {
        let fold = dir.flags & node::FL_CASEFOLD != 0;
        Ok(self.dir_entries_raw(dir)?.into_iter().find(|(_, d)| {
            if fold {
                dir::same_folded(&d.name, name)
            } else {
                d.name == name
            }
        }))
    }

    /// Like `find`, for the writing side, which looks names up as stored
    /// (ciphertext in an encrypted folder).
    pub(crate) fn find_raw(&self, dir: &Inode, name: &[u8]) -> Result<Option<Dentry>> {
        Ok(self.find_placed(dir, name)?.map(|(_, d)| d))
    }

    /// Like `find_raw`, with the block of the folder the entry sits in
    /// (`None` when the folder is inline).
    pub(crate) fn find_placed(
        &self,
        dir: &Inode,
        name: &[u8],
    ) -> Result<Option<(Option<u64>, Dentry)>> {
        if name.is_empty() || name.len() > dir::NAME_LEN {
            return Ok(None);
        }
        let g = &self.g;
        if dir.inline & node::INLINE_DENTRY != 0 || dir.flags & node::FL_CASEFOLD != 0 {
            // Letter case only counts outside casefolded folders (Unicode
            // 12.1 folding; names that are not valid text match exactly).
            return self.scan_for(dir, name);
        }
        let hash = dir::dentry_hash(name);
        let area = Area::block(g);
        let n = self.dir_nblocks(dir);
        let depth = dir.depth.min(dir::MAX_DIR_HASH_DEPTH);
        for level in 0..depth {
            let nb = dir::dir_buckets(level, u32::from(dir.dir_level));
            let first = dir::dir_block_index(level, u32::from(dir.dir_level), u64::from(hash) % nb);
            if first >= n {
                break;
            }
            for i in first..(first + dir::bucket_blocks(level)).min(n) {
                if let Some((_, b)) = self.data_block(dir, i)?
                    && let Some(d) = dir::parse_area(&b, &area)
                        .into_iter()
                        .find(|d| d.hash == hash && d.name == name)
                {
                    return Ok(Some((Some(i), d)));
                }
            }
        }
        Ok(None)
    }
}

fn uuid_str(u: &[u8; 16]) -> String {
    let h: Vec<String> = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].concat(),
        h[4..6].concat(),
        h[6..8].concat(),
        h[8..10].concat(),
        h[10..16].concat()
    )
}

impl FileSystem for F2fsFs {
    fn info(&self) -> FsInfo {
        let g = &self.vol.g;
        let cp = &self.vol.cp;
        let (features, unknown_features) = self.feature_names();
        let max_nodes = u64::from(g.max_nid).saturating_sub(3);
        FsInfo {
            kind: "f2fs".into(),
            label: label(g),
            uuid: uuid_str(&g.uuid),
            block_size: g.bs as u64,
            block_count: g.block_count,
            free_blocks: cp.user_block_count().saturating_sub(cp.valid_block_count()),
            free_inodes: max_nodes.saturating_sub(u64::from(cp.valid_node_count())),
            features,
            unknown_features,
            needs_journal_recovery: self.needs_recovery,
            warnings: self.warnings.clone(),
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let (ino, name) = self.resolve(path)?;
        self.entry(ino, name)
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let dir = self.inode_at(path)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for (ino, name) in self.view_entries(&dir)? {
            if name == "." || name == ".." {
                continue;
            }
            if let Ok(e) = self.entry(ino, name) {
                out.push(e);
            }
        }
        Ok(out)
    }

    fn locked(&self) -> Vec<crate::fs_core::LockedPart> {
        self.fscrypt_locked()
    }

    fn unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        self.fscrypt_unlock(part, secret)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let inode = self.inode_at(path)?;
        require_regular(path, &inode)?;
        self.read_inode_range(&inode, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let inode = self.inode_at(path)?;
        // A symbolic link reads as its target text here (the way the other
        // engines return it); ranged reads of a link are refused.
        if inode.is_dir() {
            return Err(FsError::NotAFile(format!("{path} is a directory")));
        }
        if inode.size > limit {
            return Err(FsError::Unsupported(format!(
                "file is larger than the {limit} byte limit"
            )));
        }
        let mut out = vec![0u8; inode.size as usize];
        let n = self.read_inode_range(&inode, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

impl Engine for F2fsFs {
    fn kind_name(&self) -> &'static str {
        "f2fs"
    }

    fn writable(&self) -> bool {
        self.refusal.is_none() && self.w.is_some()
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        self.blocks.clone()
    }

    fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        if self.writable() && !self.needs_recovery {
            let (need, nodes) = node::space_for(len, self.vol.g.bs, self.vol.g.addrs_per_block);
            self.collect_garbage(need + 4, nodes + 16)?;
        }
        self.change(|t| t.write_from(path, len, data))
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        self.change(|t| t.make_dir(path))
    }

    fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.require_writable()?;
        if recursive {
            let inode = self.inode_at(path)?;
            if inode.is_dir() {
                self.change(|t| t.check_tree_removable(path))?;
                let base = path.trim_end_matches('/').to_string();
                for e in self.list(path)? {
                    self.delete(&format!("{base}/{}", e.name), true)?;
                }
            }
        }
        self.change_with(true, |t| t.delete(path))
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.change(|t| t.rename(from, to))
    }

    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.change(|t| t.rename_over(from, to))
    }

    fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.change(|t| t.hard_link(existing, new))
    }

    fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.change(|t| t.symlink(path, to))
    }

    fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.change(|t| t.set_permissions(path, mode))
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.change(|t| t.set_owner(path, uid, gid))
    }

    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let i = self.inode_at(path)?;
        Ok((i.mode & 0o7777, i.uid, i.gid))
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let i = self.inode_at(path)?;
        Ok((
            i.flags & node::FL_IMMUTABLE != 0,
            i.flags & node::FL_APPEND != 0,
        ))
    }

    fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.change(|t| t.set_protection(path, immutable, append))
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let i = self.inode_at(path)?;
        let mut out = Vec::new();
        for (index, name, value) in self.vol.xattrs(&i)? {
            let value = if index == 2 || index == 3 {
                ops::acl_to_xattr(&value)?
            } else {
                value
            };
            out.push((node::xattr_full_name(index, &name), value));
        }
        Ok(out)
    }

    fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let step = crate::fs_acl::access_step(name, value, FileSystem::lookup(self, path)?.mode)?;
        if let Some(m) = step.mode {
            self.set_permissions(path, m as u16)?;
        }
        if !step.store {
            // An ACL that only repeats the mode is not kept (and drops an old one).
            return match self.set_attribute(path, name, None) {
                Err(FsError::NotFound(_)) => Ok(()),
                r => r,
            };
        }
        self.change(|t| t.set_attribute(path, name, value))
    }
}

/// Sections the garbage collector has emptied (all volumes, for tests).
pub static GC_SECTIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl F2fsFs {
    /// Roll-forward recovery of data fsynced after the last checkpoint, as
    /// the kernel does at mount: one change, one checkpoint. A volume that
    /// cannot be recovered here stays untouched and refuses with `Dirty`.
    fn recover_fsync_data(&mut self) -> Result<()> {
        self.clear_caches();
        let result = {
            let w = self.w.as_mut().expect("writer");
            let mut op = ops::Op::new(&mut self.vol, w, &self.crypt);
            match op.roll_forward() {
                Ok(()) => op.commit(),
                Err(e) => Err(e),
            }
        };
        if let Err(e) = result {
            let w = self.w.as_mut().expect("writer");
            w.rollback(&mut self.vol);
            self.clear_caches();
            if let FsError::Dirty(m) = &e {
                self.refusal = Some(Refusal::Dirty(m.clone()));
            }
            return Err(e);
        }
        self.needs_recovery = false;
        self.warnings.retain(|w| !w.contains("roll-forward"));
        self.clear_caches();
        Ok(())
    }

    /// Frees sections by garbage collection when the free space is too
    /// scattered for a change that needs `data` data and `nodes` node
    /// blocks.
    fn collect_garbage(&mut self, data: u64, nodes: u64) -> Result<()> {
        let w = self.w.as_mut().expect("writer");
        let r = ops::gc::collect(&mut self.vol, w, &self.crypt, data, nodes);
        self.clear_caches();
        r
    }

    /// Runs one change as one checkpoint: everything or nothing.
    fn change<R>(&mut self, run: impl FnOnce(&mut ops::Op<'_>) -> Result<R>) -> Result<R> {
        self.change_with(false, run)
    }

    /// `change`; with `reserve` the change may use the segments kept in
    /// reserve (a delete on a full volume has to work: it only needs a
    /// few blocks for the folder it changes).
    fn change_with<R>(
        &mut self,
        reserve: bool,
        run: impl FnOnce(&mut ops::Op<'_>) -> Result<R>,
    ) -> Result<R> {
        self.require_writable()?;
        if self.needs_recovery {
            self.recover_fsync_data()?;
        }
        self.clear_caches();
        if !reserve {
            self.collect_garbage(4, 16)?;
        }
        let result = {
            let w = self.w.as_mut().expect("writer");
            let mut op = ops::Op::new(&mut self.vol, w, &self.crypt);
            op.t.use_reserve = reserve;
            // Every change needs a few blocks for folders and nodes.
            match op.require_room(4, 16).and_then(|_| run(&mut op)) {
                Ok(r) => op.commit().map(|_| r),
                Err(e) => Err(e),
            }
        };
        if result.is_err() {
            // Forget whatever the change prepared; the volume still holds
            // the last checkpoint.
            let w = self.w.as_mut().expect("writer");
            w.rollback(&mut self.vol);
        }
        self.clear_caches();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_of_known_data() {
        // crc32 with the F2FS seed and no inversion.
        assert_eq!(crc32(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF, 0xCBF4_3926);
    }
}

/// Reading refuses folders and symbolic links alike, by both entry points.
fn require_regular(path: &str, inode: &Inode) -> Result<()> {
    if inode.is_dir() {
        return Err(FsError::NotAFile(format!("{path} is a directory")));
    }
    if inode.is_symlink() {
        return Err(FsError::NotAFile(
            "path is a symbolic link; read the target directly".into(),
        ));
    }
    Ok(())
}
