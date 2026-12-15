//! HFS+ writing. Every operation runs in [`HfsPlus::txn`]: the metadata it
//! changes (catalog, extents and attributes B-trees, allocation bitmap,
//! volume headers) is staged in memory and committed as one journal
//! transaction; file content is written beforehand straight into blocks
//! that are free on disk, so a cut before the commit leaves them unused.
//!
//! What is kept exact: B-tree records, links and header counts; the
//! bitmap and the free block count; valences and folder counts; file and
//! folder counts and the next catalog node id; thread records; the
//! has-attributes / has-security flags; hard link chains (Mac OS X 10.5
//! style, with the indirect node in the hidden folder); both volume
//! headers.

use std::io::Read;

use crate::disk::DiskSource;

use super::btree::{Grow, Run, Tree, TreeKind};
use super::format::*;
use super::unicode as uni;
use super::{HfsPlus, Item, Link, VolIo, record_runs};
use crate::fs_core::{FsError, Result, split_path};
use crate::fs_engine::WriteBlock;
use crate::fs_hfsplus::journal::{InfoBlock, JIB_NEED_INIT, Journal, JournalHeader};

#[path = "fs_hfsplus_dirlink.rs"]
mod dirlink;

fn refuse(why: impl Into<String>) -> FsError {
    FsError::WriteRefused(why.into())
}

/// Splits "/a/b/c" into ("/a/b", "c").
fn parent_of(path: &str) -> Result<(String, String)> {
    let parts = split_path(path)?;
    let Some((name, dirs)) = parts.split_last() else {
        return Err(refuse("the root cannot be changed this way"));
    };
    Ok((format!("/{}", dirs.join("/")), name.clone()))
}

const CHUNK: usize = 1 << 20;
/// The attribute names this engine maps onto the catalog record.
const FINDER_INFO: &str = "com.apple.FinderInfo";
const RESOURCE_FORK: &str = "com.apple.ResourceFork";
const DECMPFS: &str = "com.apple.decmpfs";
const SECURITY: &str = "com.apple.system.Security";
pub(super) const POSIX_ACL_ACCESS: &str = "system.posix_acl_access";
pub(super) const POSIX_ACL_DEFAULT: &str = "system.posix_acl_default";

/// Why a volume without a journal is not written.
const NO_JOURNAL: &str = "the volume has no journal; without one a power cut during an in-place B-tree update can leave the catalog damaged (measured: most interrupted states fail fsck), so it stays read-only (enable journaling on a Mac: diskutil enableJournal)";

impl HfsPlus {
    // ---- write gate ---------------------------------------------------------

    /// Every reason the volume cannot be written, whether it was opened for
    /// writing or not (all of them, not the first).
    pub(super) fn blocks(&self) -> Vec<WriteBlock> {
        let mut out: Vec<WriteBlock> = Vec::new();
        let a = self.vh.attributes;
        let kind = self.kind_name_str();
        if a & VOL_JOURNALED == 0 {
            out.push(WriteBlock::no_journal(format!("{kind}: {NO_JOURNAL}")));
        } else if self.journal.is_none() {
            // Journal never used: it is set up at the first write.
            if self
                .read_jib()
                .is_ok_and(|jib| jib.flags & JIB_NEED_INIT == 0)
            {
                out.push(WriteBlock::general(format!(
                    "{kind}: the journal could not be read"
                )));
            }
        }
        if !self.unknown.is_empty() {
            let names = self.unknown.join(", ");
            out.push(WriteBlock::feature(
                names.clone(),
                format!("{kind}: unknown volume features: {names}"),
            ));
        }
        if a & (VOL_HARDWARE_LOCK | VOL_SOFTWARE_LOCK) != 0 {
            out.push(WriteBlock::general(format!("{kind}: the volume is locked")));
        }
        if a & VOL_CONTENT_PROTECTION != 0 {
            out.push(WriteBlock::general(format!(
                "{kind}: the volume uses content protection (encryption)"
            )));
        }
        if a & VOL_EXPANDED_TIMES != 0 {
            out.push(WriteBlock::general(format!(
                "{kind}: the volume uses expanded timestamps"
            )));
        }
        for why in self.dirty_all() {
            out.push(WriteBlock::dirty(why));
        }
        // A fault met while running (a commit that failed) is not in the
        // header; it is kept as it was said.
        if let Some(r) = &self.refusal {
            let said = format!("{kind}: {r}");
            if !out.iter().any(|b| b.why == said) {
                out.push(WriteBlock::general(said));
            }
        }
        out
    }

    /// Decides at open whether this volume accepts writes.
    pub(super) fn check_write(&mut self) -> Result<()> {
        if let Err(e) = self.src.inner().write_at(self.base, &[]) {
            self.refuse(&format!("the source does not accept writes ({e})"));
            return Ok(());
        }
        let vh = &self.vh;
        let a = vh.attributes;
        if a & VOL_JOURNALED == 0 {
            self.refuse(NO_JOURNAL);
        } else if self.journal.is_none() && self.refusal.is_none() {
            // Journal never used: it is set up at the first write.
            let jib = self.read_jib()?;
            if jib.flags & JIB_NEED_INIT == 0 {
                self.refuse("the journal could not be read");
            }
        }
        if !self.unknown.is_empty() {
            self.refuse(&format!(
                "unknown volume features: {}",
                self.unknown.join(", ")
            ));
        }
        if a & (VOL_HARDWARE_LOCK | VOL_SOFTWARE_LOCK) != 0 {
            self.refuse("the volume is locked");
        }
        if a & VOL_CONTENT_PROTECTION != 0 {
            self.refuse("the volume uses content protection (encryption)");
        }
        if a & VOL_EXPANDED_TIMES != 0 {
            self.refuse("the volume uses expanded timestamps");
        }
        Ok(())
    }

    /// Why the volume is dirty, if it is.
    pub(super) fn dirty(&self) -> Option<String> {
        self.dirty_all().into_iter().next()
    }

    /// Every reason the volume counts as dirty.
    pub(super) fn dirty_all(&self) -> Vec<String> {
        let a = self.vh.attributes;
        let mut out = Vec::new();
        if a & (VOL_INCONSISTENT | VOL_BOOT_INCONSISTENT) != 0 {
            out.push(
                "the volume is marked inconsistent; check it with fsck_hfs or Disk Utility"
                    .to_string(),
            );
        }
        if self.vh.last_mounted == MOUNT_FSK {
            out.push(
                "the last journal replay failed (FSK!); check the volume with fsck_hfs".to_string(),
            );
        }
        if a & VOL_UNMOUNTED == 0 {
            out.push(
                "the volume was not cleanly unmounted (it may be in use); eject it properly first"
                    .to_string(),
            );
        }
        out
    }

    pub(super) fn can_write(&self) -> Result<()> {
        if !self.writable {
            return Err(refuse(format!(
                "{}: this volume is open read-only",
                self.kind_name_str()
            )));
        }
        if let Some(why) = &self.refusal {
            return Err(refuse(why.clone()));
        }
        if let Some(why) = self.dirty() {
            return Err(FsError::Dirty(why));
        }
        Ok(())
    }

    fn kind_name_str(&self) -> &'static str {
        if self.vh.is_hfsx() { "hfsx" } else { "hfs+" }
    }

    fn read_jib(&self) -> Result<InfoBlock> {
        let mut b = vec![0u8; 512];
        let at = self.vol() + self.vh.journal_info_block as u64 * self.bs;
        if self.src.inner().read_at(at, &mut b)? < 512 {
            return Err(FsError::Corrupt("journal info block".into()));
        }
        Ok(InfoBlock::parse(&b))
    }

    /// Sets up a journal that was never initialized (or was last mounted
    /// without journaling) the way xnu does, each step one sector write:
    /// header, info block flags, then the "HFSJ" mount version.
    fn prepare_journal(&mut self) -> Result<()> {
        if self.journal.is_some() && self.vh.last_mounted == MOUNT_HFSJ {
            return Ok(());
        }
        let jib = self.read_jib()?;
        let external = jib.flags & super::journal::JIB_ON_OTHER_DEVICE != 0 && self.src.has_journal_device();
        let at = if external {
            let jlen = self.src.journal_src().size()?.saturating_sub(self.src.journal_base());
            if jib.offset.checked_add(jib.size).is_none_or(|e| e > jlen) || jib.size < 64 * 1024 {
                return Err(FsError::Corrupt("journal location".into()));
            }
            self.src.journal_base() + jib.offset
        } else {
            if jib.offset < self.bs || jib.offset + jib.size > self.vol_len || jib.size < 64 * 1024 {
                return Err(FsError::Corrupt("journal location".into()));
            }
            self.vol() + jib.offset
        };
        let vol = self.vol();
        let jib_at = vol + self.vh.journal_info_block as u64 * self.bs;
        let journal = match self.journal.take() {
            Some(j) => j,
            None => {
                let js = 512u32;
                // Like xnu: 1/2 of the journal at most, 16 KiB list headers.
                let header = JournalHeader {
                    little: true,
                    start: js as u64,
                    end: js as u64,
                    size: jib.size,
                    blhdr_size: 16384.min((jib.size / 4) as u32),
                    jhdr_size: js,
                    // Far from anything an older journal may hold.
                    sequence: (now() ^ 0x5A5A_5A5A) & 0x00FF_FFFF,
                };
                let j = Journal { at, header };
                let jsrc = self.src.journal_src();
                // No stale list header may follow the (empty) start.
                jsrc.write_at(at + js as u64, &vec![0u8; js as usize])?;
                j.write_header(jsrc)?;
                jsrc.flush()?;
                let inner = self.src.inner();
                if jib.flags & JIB_NEED_INIT != 0 {
                    let jat = jib_at;
                    let mut b = vec![0u8; 512];
                    inner.read_at(jat, &mut b)?;
                    put32(&mut b, 0, jib.flags & !JIB_NEED_INIT);
                    inner.write_at(jat, &b)?;
                    inner.flush()?;
                }
                j
            }
        };
        self.src.set_unit(journal.header.jhdr_size as u64);
        if self.vh.last_mounted != MOUNT_HFSJ {
            self.vh.last_mounted = MOUNT_HFSJ;
            let b = self.vh.bytes();
            let inner = self.src.inner();
            inner.write_at(vol + 1024, &b)?;
            inner.flush()?;
        }
        self.journal = Some(journal);
        crate::disk::clear_read_cache();
        Ok(())
    }

    /// Runs `f` as one journal transaction.
    pub(super) fn txn<T>(&mut self, f: impl FnOnce(&mut HfsPlus) -> Result<T>) -> Result<T> {
        Ok(self
            .run_txn(f, false)?
            .expect("a transaction that is not checked for fit always runs"))
    }

    /// Like `txn`, but says whether the change fits in the journal without
    /// writing anything when it does not.
    fn txn_fits<T>(&mut self, f: impl FnOnce(&mut HfsPlus) -> Result<T>) -> Result<Option<T>> {
        self.run_txn(f, true)
    }

    /// The body of both: `None` only when `check_fit` is set and the change
    /// does not fit (the volume is reloaded and nothing was written).
    fn run_txn<T>(
        &mut self,
        f: impl FnOnce(&mut HfsPlus) -> Result<T>,
        check_fit: bool,
    ) -> Result<Option<T>> {
        self.can_write()?;
        *self
            .decmpfs_cache
            .get_mut()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.prepare_journal()?;
        self.alloc.freed.clear();
        self.src.begin();
        let result = f(self).and_then(|v| {
            self.store_headers()?;
            Ok(v)
        });
        let units = self.src.take().unwrap_or_default();
        let result = result.and_then(|v| {
            let journal = self.journal.as_mut().expect("journal");
            if check_fit && !journal.fits(&units) {
                return Ok(None);
            }
            match journal.commit_to(self.src.journal_src(), self.src.inner(), self.base, &units) {
                Ok(()) => Ok(Some(v)),
                Err(e) => {
                    self.broken(&e);
                    Err(e)
                }
            }
        });
        crate::disk::clear_read_cache();
        self.alloc.freed.clear();
        if result.is_err() || matches!(result, Ok(None)) {
            self.reload()?;
        }
        result
    }

    /// A commit failed half-way: the journal holds what the volume needs,
    /// and only a new open (which replays it) gives a sound view.
    fn broken(&mut self, e: &FsError) {
        self.refusal = Some(format!(
            "a write to the device failed during a commit ({e}); open the volume again to replay its journal"
        ));
    }

    /// Re-reads everything from the volume (after a failed operation).
    fn reload(&mut self) -> Result<()> {
        if self.refusal.is_some() {
            return Ok(());
        }
        let mut head = vec![0u8; 512];
        if self.src.read_at(self.vol() + 1024, &mut head)? < 512 {
            return Err(FsError::Corrupt("volume header".into()));
        }
        self.vh = VolumeHeader::parse(&head)?;
        *self.decmpfs_cache.get_mut().unwrap_or_else(|e| e.into_inner()) = None;
        self.load()
    }

    /// Writes both volume headers (staged).
    fn store_headers(&mut self) -> Result<()> {
        self.alloc.sync(&mut self.vh);
        self.vh.catalog = self.catalog.fork;
        self.vh.extents = self.extents.fork;
        if let Some(a) = &self.attributes {
            self.vh.attributes_file = a.fork;
        }
        self.vh.modify_date = now();
        self.vh.write_count = self.vh.write_count.wrapping_add(1);
        let b = self.vh.bytes();
        self.src.write_at(self.vol() + 1024, &b)?;
        let alt = self.vol_len - 1024;
        if alt >= 2048 {
            self.src.write_at(self.vol() + alt, &b)?;
        }
        Ok(())
    }

    // ---- B-tree helpers -------------------------------------------------------

    /// Creates an empty attributes B-tree on a volume that has none (like
    /// the one newfs_hfs makes: 8 KiB nodes, 16 nodes, 128 KiB).
    fn make_attributes(&mut self) -> Result<()> {
        const NS: usize = 8192;
        const NODES: u32 = 16;
        let vol = self.vol();
        let bs = self.bs;
        let size = NS as u64 * NODES as u64;
        let blocks = size.div_ceil(bs);
        if blocks as u32 as u64 != blocks {
            return Err(refuse("block size too small for an attributes file"));
        }
        let hint = self
            .vh
            .catalog
            .extents
            .iter()
            .map(|e| (e.start + e.count) as u64)
            .max()
            .unwrap_or(0);
        let got = self.alloc.alloc_raw(&self.src, vol, blocks, hint)?;
        if got.len() > 8 {
            return Err(refuse(
                "the free space is too fragmented for an attributes file",
            ));
        }
        let mut hdr = vec![0u8; 106];
        put16(&mut hdr, 18, NS as u16);
        put16(&mut hdr, 20, 266);
        put32(&mut hdr, 22, NODES);
        put32(&mut hdr, 26, NODES - 1);
        put32(&mut hdr, 32, 131072);
        put32(&mut hdr, 38, 6);
        let mut map = vec![0u8; NS - 14 - 106 - 128 - 8];
        map[0] = 0x80;
        let node = super::btree::Node {
            flink: 0,
            blink: 0,
            kind: super::btree::KIND_HEADER,
            height: 0,
            records: vec![hdr, vec![0u8; 128], map],
        };
        let first = node
            .encode(NS)
            .ok_or_else(|| refuse("attributes header node"))?;
        let mut fork = ForkData {
            logical_size: size,
            clump_size: 131072,
            total_blocks: blocks as u32,
            ..Default::default()
        };
        let mut runs = Vec::new();
        let mut file = 0u64;
        let mut img = first;
        img.resize(size as usize, 0);
        for (i, e) in got.iter().enumerate() {
            fork.extents[i] = *e;
            let at = (file * bs) as usize;
            let n = (e.count as u64 * bs) as usize;
            let mut chunk = vec![0u8; n];
            let avail = img.len().saturating_sub(at).min(n);
            chunk[..avail].copy_from_slice(&img[at..at + avail]);
            self.src.write_direct(vol + e.start as u64 * bs, &chunk)?;
            runs.push(Run {
                file,
                phys: e.start as u64,
                count: e.count as u64,
            });
            file += e.count as u64;
        }
        let io = VolIo {
            src: &self.src,
            vol,
            bs,
        };
        self.attributes = Some(Tree::open(
            &io,
            TreeKind::Attributes,
            CNID_ATTRIBUTES,
            fork,
            runs,
        )?);
        self.vh.attributes_file = fork;
        Ok(())
    }

    /// Runs `f` on a B-tree, with a grow function that allocates blocks.
    fn with_tree<T>(
        &mut self,
        which: TreeKind,
        f: impl FnOnce(&mut Tree, &VolIo, &mut Grow) -> Result<T>,
    ) -> Result<T> {
        if which == TreeKind::Attributes && self.attributes.is_none() {
            self.make_attributes()?;
        }
        let vol = self.vol();
        let bs = self.bs;
        let HfsPlus {
            src,
            alloc,
            catalog,
            extents,
            attributes,
            ..
        } = self;
        let tree: &mut Tree = match which {
            TreeKind::Catalog => catalog,
            TreeKind::Extents => extents,
            TreeKind::Attributes => attributes
                .as_mut()
                .ok_or_else(|| refuse("the volume has no attributes file"))?,
        };
        let src: &super::journal::Staged = src;
        let io = VolIo { src, vol, bs };
        let mut grow =
            |t: &mut Tree, bytes: u64| -> Result<()> { grow_tree(src, vol, bs, alloc, t, bytes) };
        f(tree, &io, &mut grow)
    }

    fn tree_insert(&mut self, which: TreeKind, rec: &[u8]) -> Result<()> {
        self.with_tree(which, |t, io, g| t.insert(io, rec, g))
    }

    fn tree_replace(&mut self, which: TreeKind, rec: &[u8]) -> Result<()> {
        self.with_tree(which, |t, io, g| t.replace(io, rec, g))
    }

    fn tree_delete(&mut self, which: TreeKind, key: &[u8]) -> Result<bool> {
        self.with_tree(which, |t, io, g| t.delete(io, key, g))
    }

    fn cat_put(&mut self, key: &CatKey, rec: &CatRecord, new: bool) -> Result<()> {
        let mut r = key.bytes();
        r.extend_from_slice(&rec.bytes());
        if new {
            self.tree_insert(TreeKind::Catalog, &r)
        } else {
            self.tree_replace(TreeKind::Catalog, &r)
        }
    }

    fn thread_put(
        &mut self,
        id: u32,
        dir: bool,
        parent: u32,
        name: &[u16],
        new: bool,
    ) -> Result<()> {
        let key = CatKey {
            parent: id,
            name: Vec::new(),
        };
        let mut r = key.bytes();
        r.extend_from_slice(&thread_bytes(
            if dir {
                REC_FOLDER_THREAD
            } else {
                REC_FILE_THREAD
            },
            parent,
            name,
        ));
        if new {
            self.tree_insert(TreeKind::Catalog, &r)
        } else {
            self.tree_replace(TreeKind::Catalog, &r)
        }
    }

    fn cat_remove(&mut self, key: &CatKey, id: u32) -> Result<()> {
        if !self.tree_delete(TreeKind::Catalog, &key.bytes())? {
            return Err(FsError::Corrupt("catalog record vanished".into()));
        }
        let thread = CatKey {
            parent: id,
            name: Vec::new(),
        };
        self.tree_delete(TreeKind::Catalog, &thread.bytes())?;
        Ok(())
    }

    /// Changes the record of node `id` in place.
    fn update(&mut self, id: u32, f: impl FnOnce(&mut CatRecord)) -> Result<CatRecord> {
        let (key, mut rec) = self
            .record_by_id(id)?
            .ok_or_else(|| FsError::Corrupt(format!("node {id} has no thread")))?;
        f(&mut rec);
        self.cat_put(&key, &rec, false)?;
        Ok(rec)
    }

    /// A folder gained or lost entries.
    fn touch_dir(&mut self, id: u32, entries: i32, folders: i32) -> Result<()> {
        let t = now();
        self.update(id, |r| {
            r.valence = (r.valence as i64 + entries as i64).max(0) as u32;
            if r.flags & FL_HAS_FOLDER_COUNT != 0 {
                r.folder_count = (r.folder_count as i64 + folders as i64).max(0) as u32;
            }
            r.modify = t;
            r.attr_mod = t;
        })?;
        Ok(())
    }

    /// Next catalog node id. Past the end of the id space Apple's driver sets
    /// the "ids reused" volume flag, restarts at the first user id and skips
    /// every id that still has a thread record (TN1150, Volume Header).
    fn next_id(&mut self) -> Result<u32> {
        const FIRST_USER: u32 = 16;
        if self.vh.attributes & VOL_CNIDS_REUSED == 0 && self.vh.next_cnid < u32::MAX - 1 {
            let id = self.vh.next_cnid;
            self.vh.next_cnid += 1;
            return Ok(id);
        }
        self.vh.attributes |= VOL_CNIDS_REUSED;
        let mut id = self.vh.next_cnid;
        if id < FIRST_USER || id >= u32::MAX - 1 {
            id = FIRST_USER;
        }
        let start = id;
        loop {
            if self.thread(id)?.is_none() {
                self.vh.next_cnid = if id + 1 >= u32::MAX - 1 {
                    FIRST_USER
                } else {
                    id + 1
                };
                return Ok(id);
            }
            id = if id + 1 >= u32::MAX - 1 {
                FIRST_USER
            } else {
                id + 1
            };
            if id == start {
                return Err(refuse("no catalog node ids left"));
            }
        }
    }

    /// Adds a new folder or file record (and its thread) in `parent`.
    fn create(&mut self, parent: u32, name: &[u16], rec: &CatRecord) -> Result<()> {
        let key = CatKey {
            parent,
            name: name.to_vec(),
        };
        self.cat_put(&key, rec, true)?;
        self.thread_put(rec.id, rec.is_dir(), parent, name, true)?;
        let dir = rec.is_dir();
        self.touch_dir(parent, 1, dir as i32)?;
        if dir {
            self.vh.folder_count += 1;
        } else {
            self.vh.file_count += 1;
        }
        Ok(())
    }

    // ---- forks ------------------------------------------------------------------

    /// Fresh blocks holding `len` bytes read from `data`.
    fn write_content(&mut self, len: u64, data: &mut dyn Read, hint: u64) -> Result<Vec<Extent>> {
        let blocks = len.div_ceil(self.bs);
        let extents = self
            .alloc
            .alloc(&self.src, self.vol(), blocks, hint, &mut self.vh)?;
        let mut left = len;
        let mut buf = vec![0u8; CHUNK];
        for e in &extents {
            let mut at = e.start as u64 * self.bs;
            let end = at + e.count as u64 * self.bs;
            while at < end {
                let n = ((end - at) as usize).min(CHUNK);
                let real = (left.min(n as u64)) as usize;
                data.read_exact(&mut buf[..real]).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        refuse("the source ended before its announced length")
                    } else {
                        FsError::Io(e)
                    }
                })?;
                buf[real..n].fill(0);
                self.src.write_direct(self.vol() + at, &buf[..n])?;
                left -= real as u64;
                at += n as u64;
            }
        }
        Ok(extents)
    }

    /// The fork record for these extents; the ones after the eighth go to
    /// extents overflow records.
    fn make_fork(
        &mut self,
        id: u32,
        fork_type: u8,
        extents: Vec<Extent>,
        len: u64,
    ) -> Result<ForkData> {
        let merged = merge_adjacent(extents);
        let mut fork = ForkData {
            logical_size: len,
            clump_size: 0,
            total_blocks: merged.iter().map(|e| e.count).sum(),
            extents: [Extent::default(); 8],
        };
        for (i, (file_block, rec)) in extent_records(&merged).into_iter().enumerate() {
            if i == 0 {
                fork.extents = rec;
            } else {
                let mut r = ExtKey {
                    fork: fork_type,
                    file: id,
                    start: file_block,
                }
                .bytes();
                let mut body = vec![0u8; 64];
                put_extents(&mut body, &rec);
                r.extend_from_slice(&body);
                self.tree_insert(TreeKind::Extents, &r)?;
            }
        }
        Ok(fork)
    }

    /// Frees the blocks of a fork and drops its overflow records.
    fn free_fork(&mut self, id: u32, fork_type: u8, fork: &ForkData) -> Result<()> {
        if fork.total_blocks == 0 {
            return Ok(());
        }
        let runs = self.fork_runs(id, fork_type, fork)?;
        for r in &runs {
            self.alloc
                .mark(&self.src, self.vol(), r.phys, r.count, false, &mut self.vh)?;
        }
        let in_record = record_runs(fork);
        let first: u64 = in_record.iter().map(|r| r.count).sum();
        // Overflow records start where each run of eight starts.
        let mut starts = Vec::new();
        let mut acc = 0u64;
        for (i, r) in runs.iter().enumerate() {
            if acc >= first
                && i.checked_sub(in_record.len())
                    .is_some_and(|d| d.is_multiple_of(8))
            {
                starts.push(acc);
            }
            acc += r.count;
        }
        for s in starts {
            let key = ExtKey {
                fork: fork_type,
                file: id,
                start: s as u32,
            };
            self.tree_delete(TreeKind::Extents, &key.bytes())?;
        }
        Ok(())
    }

    // ---- attributes ---------------------------------------------------------------

    /// The largest attribute value kept inline (xnu's rule).
    fn max_inline(&self) -> usize {
        let ns = self.attributes.as_ref().map_or(4096, |t| t.node_size());
        let max = (ns - 14 - 6) / 2 - 268 - 16;
        max & !1
    }

    /// Every attribute record of file `id`: (key, record).
    fn attr_records(&self, id: u32) -> Result<Vec<(AttrKey, Vec<u8>)>> {
        let Some(tree) = &self.attributes else {
            return Ok(Vec::new());
        };
        let start = AttrKey {
            file: id,
            start: 0,
            name: Vec::new(),
        };
        let mut out = Vec::new();
        tree.scan(&self.io(), &start.bytes(), &mut |rec, k| {
            let (key, _) = AttrKey::parse(rec)?;
            if key.file != id {
                return Ok(false);
            }
            out.push((key, rec[k..].to_vec()));
            Ok(true)
        })?;
        Ok(out)
    }

    /// Removes attribute `name` of `id` (all its records, freeing its
    /// blocks). False when there was none.
    fn attr_remove(&mut self, id: u32, name: &[u16]) -> Result<bool> {
        let recs: Vec<(AttrKey, Vec<u8>)> = self
            .attr_records(id)?
            .into_iter()
            .filter(|(k, _)| k.name == name)
            .collect();
        if recs.is_empty() {
            return Ok(false);
        }
        for (key, data) in &recs {
            if data.len() >= 4 {
                match be32(data, 0) {
                    ATTR_FORK if data.len() >= 88 => {
                        let fork = ForkData::parse(&data[8..88]);
                        for r in record_runs(&fork) {
                            self.alloc.mark(
                                &self.src,
                                self.vol(),
                                r.phys,
                                r.count,
                                false,
                                &mut self.vh,
                            )?;
                        }
                    }
                    ATTR_EXTENTS if data.len() >= 72 => {
                        for e in parse_extents(&data[8..72]) {
                            if e.count != 0 {
                                self.alloc.mark(
                                    &self.src,
                                    self.vol(),
                                    e.start as u64,
                                    e.count as u64,
                                    false,
                                    &mut self.vh,
                                )?;
                            }
                        }
                    }
                    _ => {}
                }
            }
            self.tree_delete(TreeKind::Attributes, &key.bytes())?;
        }
        Ok(true)
    }

    /// Stores attribute `name` of `id` (replacing it).
    fn attr_store(&mut self, id: u32, name: &[u16], value: &[u8]) -> Result<()> {
        self.attr_remove(id, name)?;
        let key = AttrKey {
            file: id,
            start: 0,
            name: name.to_vec(),
        };
        if value.len() <= self.max_inline() {
            let mut r = key.bytes();
            let mut body = vec![0u8; 16 + value.len()];
            put32(&mut body, 0, ATTR_INLINE);
            put32(&mut body, 12, value.len() as u32);
            body[16..].copy_from_slice(value);
            if body.len() % 2 == 1 {
                body.push(0);
            }
            r.extend_from_slice(&body);
            return self.tree_insert(TreeKind::Attributes, &r);
        }
        let hint = self.vh.next_allocation as u64;
        let extents = self.write_content(value.len() as u64, &mut &value[..], hint)?;
        let merged = merge_adjacent(extents);
        for (i, (file_block, ext)) in extent_records(&merged).into_iter().enumerate() {
            let k = AttrKey {
                file: id,
                start: file_block,
                name: name.to_vec(),
            };
            let mut r = k.bytes();
            if i == 0 {
                let fork = ForkData {
                    logical_size: value.len() as u64,
                    clump_size: 0,
                    total_blocks: merged.iter().map(|e| e.count).sum(),
                    extents: ext,
                };
                let mut body = vec![0u8; 88];
                put32(&mut body, 0, ATTR_FORK);
                fork.store(&mut body[8..88]);
                r.extend_from_slice(&body);
            } else {
                let mut body = vec![0u8; 72];
                put32(&mut body, 0, ATTR_EXTENTS);
                put_extents(&mut body[8..72], &ext);
                r.extend_from_slice(&body);
            }
            self.tree_insert(TreeKind::Attributes, &r)?;
        }
        Ok(())
    }

    /// Keeps the has-attributes and has-security flags of `id` exact.
    fn attr_flags(&mut self, id: u32) -> Result<()> {
        let recs = self.attr_records(id)?;
        let security: Vec<u16> = SECURITY.encode_utf16().collect();
        let any = !recs.is_empty();
        let sec = recs.iter().any(|(k, _)| k.name == security);
        let t = now();
        self.update(id, |r| {
            r.flags &= !(FL_HAS_ATTRIBUTES | FL_HAS_SECURITY);
            if any {
                r.flags |= FL_HAS_ATTRIBUTES;
            }
            if sec {
                r.flags |= FL_HAS_SECURITY;
            }
            r.attr_mod = t;
        })?;
        Ok(())
    }

    /// Drops every attribute of `id`.
    fn attr_clear(&mut self, id: u32) -> Result<()> {
        let mut names: Vec<Vec<u16>> = self
            .attr_records(id)?
            .into_iter()
            .map(|(k, _)| k.name)
            .collect();
        names.dedup();
        for n in names {
            self.attr_remove(id, &n)?;
        }
        Ok(())
    }

    // ---- paths ------------------------------------------------------------------------

    /// The folder where `path` goes, the stored name, and what is there now.
    fn place(&self, path: &str) -> Result<(Item, Vec<u16>, Option<Item>)> {
        let (folder, name) = parent_of(path)?;
        let dir = self.item(&folder)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(folder));
        }
        if name.contains('\0') {
            return Err(refuse("invalid name"));
        }
        let units = uni::to_hfs(&name);
        if units.is_empty() || units.len() > 255 {
            return Err(refuse("the name is too long for HFS+ (255 UTF-16 units)"));
        }
        let key = CatKey {
            parent: dir.rec.id,
            name: units.clone(),
        };
        if self.hidden(&key) {
            return Err(refuse("this name is reserved by HFS+"));
        }
        let existing = match self.find_record(dir.rec.id, &units)? {
            Some(own) => {
                // The stored name may differ (case, ignorables).
                let real = self
                    .children(dir.rec.id)?
                    .into_iter()
                    .find(|(_, r)| r.id == own.id)
                    .map(|(k, _)| k)
                    .unwrap_or(key);
                Some(self.resolve(real, own)?)
            }
            None => None,
        };
        Ok((dir, units, existing))
    }

    fn check_change(item: &Item) -> Result<()> {
        let f = item.rec.bsd.admin_flags | item.rec.bsd.owner_flags;
        if f & UF_IMMUTABLE != 0 {
            return Err(refuse("the item is immutable"));
        }
        Ok(())
    }

    fn check_remove(item: &Item) -> Result<()> {
        let f = item.rec.bsd.admin_flags | item.rec.bsd.owner_flags;
        if f & (UF_IMMUTABLE | UF_APPEND) != 0 {
            return Err(refuse("the item is immutable or append-only"));
        }
        Ok(())
    }

    fn check_dir_open(&self, dir: &Item) -> Result<()> {
        let f = dir.rec.bsd.admin_flags | dir.rec.bsd.owner_flags;
        if f & UF_IMMUTABLE != 0 {
            return Err(refuse("the folder is immutable"));
        }
        Ok(())
    }

    fn new_owner(dir: &Item) -> (u32, u32) {
        (dir.rec.bsd.owner, dir.rec.bsd.group)
    }

    // ---- operations ------------------------------------------------------------------

    pub(super) fn w_write_from(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        self.txn(|fs| fs.write_in(path, len, data))
    }

    fn write_in(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        let (dir, name, existing) = self.place(path)?;
        let t = now();
        match existing {
            Some(item) => {
                if item.is_dir() {
                    return Err(refuse("a directory already exists with this name"));
                }
                if item.is_symlink() {
                    return Err(refuse(
                        "a symbolic link already exists with this name; delete it first",
                    ));
                }
                Self::check_change(&item)?;
                let f = item.rec.bsd.admin_flags | item.rec.bsd.owner_flags;
                if f & UF_APPEND != 0 {
                    return Err(refuse("the file is append-only"));
                }
                let id = item.rec.id;
                let hint = item.rec.data.extents[0].start as u64;
                let extents = self.write_content(len, data, hint)?;
                let mut rec = item.rec.clone();
                self.free_fork(id, FORK_DATA, &rec.data)?;
                if item.compressed() {
                    self.free_fork(id, FORK_RSRC, &rec.rsrc)?;
                    rec.rsrc = ForkData::default();
                    rec.bsd.owner_flags &= !UF_COMPRESSED;
                    self.attr_remove(id, &DECMPFS.encode_utf16().collect::<Vec<_>>())?;
                }
                rec.data = self.make_fork(id, FORK_DATA, extents, len)?;
                rec.modify = t;
                rec.attr_mod = t;
                let (key, _) = self
                    .record_by_id(id)?
                    .ok_or_else(|| FsError::Corrupt("file without thread".into()))?;
                if item.compressed() {
                    // Flags follow the attribute change.
                    self.cat_put(&key, &rec, false)?;
                    self.attr_flags(id)?;
                } else {
                    self.cat_put(&key, &rec, false)?;
                }
                Ok(())
            }
            None => {
                self.check_dir_open(&dir)?;
                let id = self.next_id()?;
                let extents = self.write_content(len, data, self.vh.next_allocation as u64)?;
                let mut rec = CatRecord::new_file(id, t);
                let (uid, gid) = Self::new_owner(&dir);
                rec.bsd.owner = uid;
                rec.bsd.group = gid;
                rec.bsd.mode = S_IFREG | 0o644;
                rec.data = self.make_fork(id, FORK_DATA, extents, len)?;
                self.create(dir.rec.id, &name, &rec)
            }
        }
    }

    pub(super) fn w_make_dir(&mut self, path: &str) -> Result<()> {
        self.txn(|fs| {
            let (dir, name, existing) = fs.place(path)?;
            if existing.is_some() {
                return Err(refuse(format!("'{}' already exists", uni::from_hfs(&name))));
            }
            fs.check_dir_open(&dir)?;
            let id = fs.next_id()?;
            let mut rec = CatRecord::new_folder(id, now());
            let (uid, gid) = Self::new_owner(&dir);
            rec.bsd.owner = uid;
            rec.bsd.group = gid;
            rec.bsd.mode = S_IFDIR | 0o755;
            if fs.vh.is_hfsx() {
                rec.flags |= FL_HAS_FOLDER_COUNT;
            }
            fs.create(dir.rec.id, &name, &rec)
        })
    }

    pub(super) fn w_symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.txn(|fs| {
            let text = to.as_bytes();
            if text.is_empty() || text.len() > 1024 || text.contains(&0) {
                return Err(refuse("invalid link target"));
            }
            let (dir, name, existing) = fs.place(path)?;
            if existing.is_some() {
                return Err(refuse(format!("'{}' already exists", uni::from_hfs(&name))));
            }
            fs.check_dir_open(&dir)?;
            let id = fs.next_id()?;
            let extents = fs.write_content(
                text.len() as u64,
                &mut &text[..],
                fs.vh.next_allocation as u64,
            )?;
            let mut rec = CatRecord::new_file(id, now());
            let (uid, gid) = Self::new_owner(&dir);
            rec.bsd.owner = uid;
            rec.bsd.group = gid;
            rec.bsd.mode = S_IFLNK | 0o755;
            rec.file_type = TYPE_SYMLINK;
            rec.creator = CREATOR_SYMLINK;
            rec.data = fs.make_fork(id, FORK_DATA, extents, text.len() as u64)?;
            fs.create(dir.rec.id, &name, &rec)
        })
    }

    pub(super) fn w_delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        let item = self.item(path)?;
        if item.key.parent == CNID_ROOT_PARENT {
            return Err(refuse("the root cannot be deleted"));
        }
        if !recursive || !Self::descends(&item) {
            return self.txn(|fs| {
                let item = fs.item(path)?;
                fs.delete_one(&item)
            });
        }
        // The whole tree in one transaction when the journal holds it.
        let whole = self.txn_fits(|fs| {
            let item = fs.item(path)?;
            fs.delete_tree(&item)
        })?;
        if whole.is_some() {
            return Ok(());
        }
        // Otherwise one transaction per item, deepest first.
        self.delete_steps(path)
    }

    fn delete_steps(&mut self, path: &str) -> Result<()> {
        let item = self.item(path)?;
        if Self::descends(&item) {
            for (key, _) in self.children(item.rec.id)? {
                let child = format!(
                    "{}/{}",
                    path.trim_end_matches('/'),
                    uni::from_hfs(&key.name)
                );
                self.delete_steps(&child)?;
            }
        }
        self.txn(|fs| {
            let item = fs.item(path)?;
            fs.delete_one(&item)
        })
    }

    /// Whether deleting `item` deletes what is inside it: a folder, or the
    /// last name of a linked folder. Other names of a linked folder only go
    /// away themselves.
    fn descends(item: &Item) -> bool {
        item.is_dir()
            && match item.link {
                Link::None => true,
                Link::Dir => item.rec.bsd.special <= 1,
                Link::File => false,
            }
    }

    fn delete_tree(&mut self, item: &Item) -> Result<()> {
        if Self::descends(item) {
            for (key, own) in self.children(item.rec.id)? {
                let child = self.resolve(key, own)?;
                self.delete_tree(&child)?;
            }
        }
        let fresh = match self.record_by_id(item.own.id)? {
            Some((key, own)) => self.resolve(key, own)?,
            None => return Err(FsError::Corrupt("item vanished".into())),
        };
        self.delete_one(&fresh)
    }

    /// Deletes a file, a link or an empty folder.
    fn delete_one(&mut self, item: &Item) -> Result<()> {
        Self::check_remove(item)?;
        if item.key.parent == CNID_ROOT_PARENT {
            return Err(refuse("the root cannot be deleted"));
        }
        let parent = item.key.parent;
        if item.is_dir() && item.link == Link::Dir {
            return self.unlink_dir(item);
        }
        if item.is_dir() {
            if item.rec.valence != 0 {
                return Err(refuse("the folder is not empty"));
            }
            self.attr_clear(item.rec.id)?;
            self.cat_remove(&item.key, item.rec.id)?;
            self.touch_dir(parent, -1, -1)?;
            self.vh.folder_count = self.vh.folder_count.saturating_sub(1);
            return Ok(());
        }
        match item.link {
            Link::File => {
                self.unlink_hard(item)?;
            }
            _ => {
                self.remove_file(&item.key, &item.rec)?;
            }
        }
        self.touch_dir(parent, -1, 0)
    }

    /// Removes a plain file record with its forks and attributes.
    fn remove_file(&mut self, key: &CatKey, rec: &CatRecord) -> Result<()> {
        self.free_fork(rec.id, FORK_DATA, &rec.data)?;
        self.free_fork(rec.id, FORK_RSRC, &rec.rsrc)?;
        self.attr_clear(rec.id)?;
        self.cat_remove(key, rec.id)?;
        self.vh.file_count = self.vh.file_count.saturating_sub(1);
        Ok(())
    }

    /// Removes one hard link; the indirect node goes with the last one.
    fn unlink_hard(&mut self, item: &Item) -> Result<()> {
        let link = &item.own;
        let inode = item.rec.clone();
        self.cat_remove(&item.key, link.id)?;
        self.attr_clear(link.id)?;
        self.vh.file_count = self.vh.file_count.saturating_sub(1);
        let chain = link.flags & FL_HAS_LINK_CHAIN != 0;
        let (prev, next) = if chain {
            (link.bsd.owner, link.bsd.group)
        } else {
            (0, 0)
        };
        if prev != 0 {
            self.update(prev, |r| r.bsd.group = next)?;
        }
        if next != 0 {
            self.update(next, |r| r.bsd.owner = prev)?;
        }
        let count = inode.bsd.special.saturating_sub(1);
        let t = now();
        if count == 0 {
            let (key, rec) = self
                .record_by_id(inode.id)?
                .ok_or_else(|| FsError::Corrupt("indirect node without thread".into()))?;
            self.remove_file(&key, &rec)?;
            self.touch_dir(key.parent, -1, 0)?;
        } else {
            self.update(inode.id, |r| {
                r.bsd.special = count;
                if chain && r.valence == link.id {
                    r.valence = next;
                }
                r.attr_mod = t;
            })?;
        }
        Ok(())
    }

    pub(super) fn w_rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.txn(|fs| fs.rename_in(from, to, false))
    }

    /// Like `w_rename`, but replaces a file or link (or an empty folder) at
    /// the destination, in the same journal transaction.
    pub(super) fn w_rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.txn(|fs| fs.rename_in(from, to, true))
    }

    fn rename_in(&mut self, from: &str, to: &str, over: bool) -> Result<()> {
        let src = self.item(from)?;
        if src.key.parent == CNID_ROOT_PARENT {
            return Err(refuse("the root cannot be renamed"));
        }
        Self::check_remove(&src)?;
        let (dir, name, existing) = self.place(to)?;
        self.check_dir_open(&dir)?;
        if src.is_dir() {
            // Not into itself.
            if self.on_path_to_root(dir.rec.id, &[src.own.id, src.rec.id])? {
                return Err(refuse("a folder cannot be moved into itself"));
            }
        }
        if let Some(target) = existing {
            if !over {
                return Err(refuse(format!("'{}' already exists", uni::from_hfs(&name))));
            }
            let same_file = target.own.id == src.own.id
                || (matches!(src.link, Link::File)
                    && matches!(target.link, Link::File)
                    && src.rec.id == target.rec.id);
            if same_file {
                // The same file under two names: nothing to do.
                return Ok(());
            } else {
                Self::check_remove(&target)?;
                match (src.is_dir(), target.is_dir()) {
                    (true, true) => {
                        if target.rec.valence != 0 {
                            return Err(refuse(
                                "a folder cannot replace a folder that is not empty",
                            ));
                        }
                    }
                    (true, false) => return Err(refuse("a folder cannot replace a file")),
                    (false, true) => {
                        return Err(refuse("a file cannot replace a folder"));
                    }
                    _ => {}
                }
                self.delete_one(&target)?;
            }
        }
        // The source may have moved in the B-tree; read it again.
        let (key, own) = self
            .record_by_id(src.own.id)?
            .ok_or_else(|| FsError::Corrupt("source vanished".into()))?;
        let is_dir = own.is_dir();
        let counts_as_folder = is_dir || src.link == Link::Dir;
        let child_links = src.link == Link::Dir || (is_dir && own.flags & FL_HAS_CHILD_LINK != 0);
        if !self.tree_delete(TreeKind::Catalog, &key.bytes())? {
            return Err(FsError::Corrupt("source record vanished".into()));
        }
        let mut own = own;
        own.attr_mod = now();
        let new_key = CatKey {
            parent: dir.rec.id,
            name: name.clone(),
        };
        self.cat_put(&new_key, &own, true)?;
        self.thread_put(own.id, is_dir, dir.rec.id, &name, false)?;
        if key.parent != dir.rec.id {
            self.touch_dir(key.parent, -1, -(counts_as_folder as i32))?;
            self.touch_dir(dir.rec.id, 1, counts_as_folder as i32)?;
        } else {
            self.touch_dir(dir.rec.id, 0, 0)?;
        }
        if child_links {
            self.mark_child_link(dir.rec.id)?;
        }
        Ok(())
    }

    /// Creates an invisible, immutable folder in the root: the private
    /// folder that holds the targets of hard links. `mode` is its BSD mode
    /// and `special` the link count field (1 marks the folder-link store).
    pub(super) fn make_hidden_folder(
        &mut self,
        name: &[u16],
        mode: u16,
        special: u32,
    ) -> Result<(u32, CatRecord)> {
        let id = self.next_id()?;
        let mut rec = CatRecord::new_folder(id, self.vh.create_date);
        rec.bsd.mode = mode;
        rec.bsd.owner_flags = UF_IMMUTABLE;
        rec.bsd.special = special;
        rec.flags |= FL_HAS_FOLDER_COUNT;
        // Location (v, h) then flags, as FndrDirInfo: rect(8) flags(2) point(4):
        // invisible and name locked, placed at (16384, 16384).
        let mut f = [0u8; 32];
        f[8..10].copy_from_slice(&0x5000u16.to_be_bytes());
        f[10..12].copy_from_slice(&16384u16.to_be_bytes());
        f[12..14].copy_from_slice(&16384u16.to_be_bytes());
        rec.set_finder_info(&f);
        self.create(CNID_ROOT, name, &rec)?;
        Ok((id, rec))
    }

    /// The hidden folder of file hard links, made when missing.
    fn links_dir(&mut self) -> Result<CatRecord> {
        if self.file_links_dir != 0
            && let Some((_, r)) = self.record_by_id(self.file_links_dir)?
        {
            return Ok(r);
        }
        let (id, rec) = self.make_hidden_folder(&private_dir_name(), S_IFDIR, 0)?;
        self.file_links_dir = id;
        Ok(rec)
    }

    pub(super) fn w_hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.txn(|fs| fs.link_in(existing, new))
    }

    fn link_in(&mut self, existing: &str, new: &str) -> Result<()> {
        let src = self.item(existing)?;
        if src.is_dir() {
            return Err(refuse("folders cannot be hard linked"));
        }
        if src.is_symlink() {
            return Err(refuse("symbolic links are not hard linked on HFS+"));
        }
        Self::check_change(&src)?;
        let (dir, name, there) = self.place(new)?;
        if there.is_some() {
            return Err(refuse(format!("'{}' already exists", uni::from_hfs(&name))));
        }
        self.check_dir_open(&dir)?;
        let privdir = self.links_dir()?;
        let t = now();
        let link_record = |id: u32, inode_num: u32, chain: bool, prev: u32, next: u32| {
            let mut r = CatRecord::new_file(id, privdir.create);
            r.modify = t;
            r.attr_mod = t;
            r.access = t;
            r.file_type = TYPE_HARDLINK;
            r.creator = CREATOR_HFSPLUS;
            r.bsd.special = inode_num;
            r.bsd.mode = S_IFREG | 0o444;
            if chain {
                r.flags |= FL_HAS_LINK_CHAIN;
                r.bsd.owner = prev;
                r.bsd.group = next;
            }
            r
        };
        match src.link {
            Link::File => {
                let inode = src.rec.clone();
                let chain = inode.flags & FL_HAS_LINK_CHAIN != 0;
                let id = self.next_id()?;
                let first = inode.valence;
                let num = src.own.bsd.special;
                let rec = link_record(id, num, chain, 0, if chain { first } else { 0 });
                self.create(dir.rec.id, &name, &rec)?;
                if chain && first != 0 {
                    self.update(first, |r| r.bsd.owner = id)?;
                }
                self.update(inode.id, |r| {
                    r.bsd.special += 1;
                    if chain {
                        r.valence = id;
                    }
                    r.attr_mod = t;
                })?;
            }
            _ => {
                let mut inode = src.rec.clone();
                let num = inode.id;
                let inode_name: Vec<u16> = format!("iNode{num}").encode_utf16().collect();
                // The file becomes the indirect node in the hidden folder.
                self.tree_delete(TreeKind::Catalog, &src.key.bytes())?;
                let first = self.next_id()?;
                let second = self.next_id()?;
                inode.flags |= FL_HAS_LINK_CHAIN;
                inode.bsd.special = 2;
                inode.valence = second;
                inode.attr_mod = t;
                let ikey = CatKey {
                    parent: privdir.id,
                    name: inode_name.clone(),
                };
                self.cat_put(&ikey, &inode, true)?;
                self.thread_put(inode.id, false, privdir.id, &inode_name, false)?;
                self.touch_dir(privdir.id, 1, 0)?;
                // The old name becomes a link, and the new one.
                let a = link_record(first, num, true, second, 0);
                self.cat_put(&src.key, &a, true)?;
                self.thread_put(first, false, src.key.parent, &src.key.name, true)?;
                self.vh.file_count += 1;
                self.touch_dir(src.key.parent, 0, 0)?;
                let b = link_record(second, num, true, 0, first);
                self.create(dir.rec.id, &name, &b)?;
            }
        }
        Ok(())
    }

    fn change(&mut self, path: &str, f: impl FnOnce(&mut CatRecord)) -> Result<()> {
        self.txn(|fs| {
            let item = fs.item(path)?;
            let id = item.rec.id;
            let t = now();
            fs.update(id, |r| {
                f(r);
                r.attr_mod = t;
            })?;
            Ok(())
        })
    }

    pub(super) fn w_set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        let item = self.item(path)?;
        Self::check_change(&item)?;
        let full = super::mode_of(&item.rec) & S_IFMT;
        self.change(path, |r| r.bsd.mode = full | (mode & 0o7777))
    }

    pub(super) fn w_set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        let item = self.item(path)?;
        Self::check_change(&item)?;
        let full = super::mode_of(&item.rec);
        self.change(path, |r| {
            r.bsd.owner = uid;
            r.bsd.group = gid;
            if r.bsd.mode == 0 {
                r.bsd.mode = full;
            }
        })
    }

    pub(super) fn w_set_protection(
        &mut self,
        path: &str,
        immutable: bool,
        append: bool,
    ) -> Result<()> {
        self.change(path, |r| {
            r.bsd.admin_flags &= !(SF_IMMUTABLE | SF_APPEND);
            r.bsd.owner_flags &= !(UF_IMMUTABLE | UF_APPEND);
            if immutable {
                r.bsd.admin_flags |= SF_IMMUTABLE;
            }
            if append {
                r.bsd.admin_flags |= SF_APPEND;
            }
            if !r.is_dir() {
                if immutable {
                    r.flags |= FL_LOCKED;
                } else {
                    r.flags &= !FL_LOCKED;
                }
            }
        })
    }

    pub(super) fn w_set_attribute(
        &mut self,
        path: &str,
        name: &str,
        value: Option<&[u8]>,
    ) -> Result<()> {
        self.txn(|fs| fs.attribute_in(path, name, value))
    }

    fn attribute_in(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let item = self.item(path)?;
        Self::check_change(&item)?;
        let id = item.rec.id;
        let t = now();
        if name == POSIX_ACL_ACCESS || name == POSIX_ACL_DEFAULT {
            // rewrite the entries of the macOS ACL that stand for it
            let default = name == POSIX_ACL_DEFAULT;
            if default && !item.is_dir() {
                return Err(refuse("only a folder has a default ACL"));
            }
            let sec: Vec<u16> = SECURITY.encode_utf16().collect();
            let mut acl = match self
                .raw_attributes(id, 1 << 20)?
                .into_iter()
                .find(|(n, _)| *n == sec)
            {
                Some((_, v)) => crate::fs_kauth::decode(&v)?,
                None => crate::fs_kauth::Acl::default(),
            };
            let new = match value {
                None => Vec::new(),
                Some(v) if default => crate::fs_kauth::default_to_aces(v)?,
                Some(v) => {
                    let (mode, aces) = crate::fs_kauth::access_to_aces(v, item.is_dir())?;
                    self.update(id, |r| {
                        r.bsd.mode = (super::mode_of(&item.rec) & !0o777) | mode as u16;
                    })?;
                    aces
                }
            };
            crate::fs_kauth::replace_class(&mut acl, default, new);
            if acl.aces.is_empty() {
                if self
                    .raw_attributes(id, 1 << 20)?
                    .iter()
                    .any(|(n, _)| *n == sec)
                {
                    return self.attribute_in(path, SECURITY, None);
                }
                return Ok(());
            }
            return self.attribute_in(path, SECURITY, Some(&crate::fs_kauth::encode(&acl)));
        }
        match name {
            FINDER_INFO => {
                let mut fi = [0u8; 32];
                if let Some(v) = value {
                    if v.len() != 32 {
                        return Err(refuse("com.apple.FinderInfo holds exactly 32 bytes"));
                    }
                    fi.copy_from_slice(v);
                }
                let symlink = item.is_symlink();
                self.update(id, |r| {
                    // The private fields are kept, as xnu does; so is a
                    // symlink's type and creator.
                    let old = r.finder_info();
                    fi[16..24].copy_from_slice(&old[16..24]);
                    fi[28..32].copy_from_slice(&old[28..32]);
                    if symlink {
                        fi[0..8].copy_from_slice(&old[0..8]);
                    }
                    r.set_finder_info(&fi);
                    r.attr_mod = t;
                })?;
                Ok(())
            }
            RESOURCE_FORK => {
                if item.is_dir() {
                    return Err(refuse("folders have no resource fork"));
                }
                if item.compressed() {
                    return Err(refuse(
                        "the resource fork of a compressed file holds its content",
                    ));
                }
                let mut rec = item.rec.clone();
                self.free_fork(id, FORK_RSRC, &rec.rsrc)?;
                rec.rsrc = ForkData::default();
                if let Some(v) = value {
                    let hint = self.vh.next_allocation as u64;
                    let ext = self.write_content(v.len() as u64, &mut &v[..], hint)?;
                    rec.rsrc = self.make_fork(id, FORK_RSRC, ext, v.len() as u64)?;
                }
                rec.attr_mod = t;
                let (key, _) = self
                    .record_by_id(id)?
                    .ok_or_else(|| FsError::Corrupt("no thread".into()))?;
                self.cat_put(&key, &rec, false)
            }
            DECMPFS => Err(refuse("the compression attribute is managed by macOS")),
            dirlink::FIRST_LINK => Err(refuse(
                "the first-link attribute of a linked folder is managed by the volume",
            )),
            _ => {
                let units: Vec<u16> = name.encode_utf16().collect();
                if units.is_empty() || units.len() > 127 || name.contains('\0') {
                    return Err(refuse("invalid attribute name (1 to 127 UTF-16 units)"));
                }
                match value {
                    Some(v) => {
                        if v.len() as u64 > 64 << 20 {
                            return Err(refuse("attribute values are limited to 64 MiB here"));
                        }
                        self.attr_store(id, &units, v)?;
                    }
                    None => {
                        if !self.attr_remove(id, &units)? {
                            return Err(FsError::NotFound(name.into()));
                        }
                    }
                }
                self.attr_flags(id)
            }
        }
    }
}

/// Grows a B-tree file by at least `bytes` (fresh, zeroed blocks).
fn grow_tree(
    src: &super::journal::Staged,
    vol: u64,
    bs: u64,
    alloc: &mut Alloc,
    tree: &mut Tree,
    bytes: u64,
) -> Result<()> {
    let ns = tree.node_size() as u64;
    let per = (ns / bs).max(1);
    let blocks = bytes.div_ceil(bs).div_ceil(per) * per;
    let hint = tree.runs.last().map(|r| r.phys + r.count).unwrap_or(0);
    let got = alloc.alloc_raw(src, vol, blocks, hint)?;
    let mut file = tree.fork.total_blocks as u64;
    for e in got {
        // Fresh nodes are zero, written directly: free space on disk.
        src.write_direct(
            vol + e.start as u64 * bs,
            &vec![0u8; (e.count as u64 * bs) as usize],
        )?;
        let slot = tree.fork.extents.iter().position(|x| x.count == 0);
        let last = tree.fork.extents.iter().rposition(|x| x.count != 0);
        match (last, slot) {
            (Some(l), _) if tree.fork.extents[l].start + tree.fork.extents[l].count == e.start => {
                tree.fork.extents[l].count += e.count;
            }
            (_, Some(s)) => tree.fork.extents[s] = e,
            _ => {
                return Err(refuse(
                    "a B-tree file would need more than eight extents; the free space is too fragmented",
                ));
            }
        }
        tree.runs.push(Run {
            file,
            phys: e.start as u64,
            count: e.count as u64,
        });
        file += e.count as u64;
    }
    tree.fork.total_blocks = file as u32;
    tree.fork.logical_size = file * bs / ns * ns;
    Ok(())
}

/// The allocation bitmap and the counters that go with it.
#[derive(Debug, Clone, Default)]
pub struct Alloc {
    pub runs: Vec<Run>,
    pub bs: u64,
    pub total: u64,
    pub free: u64,
    pub next: u64,
    /// Freed by the operation in progress: used on disk until the commit.
    pub freed: Vec<(u64, u64)>,
}

impl Alloc {
    pub fn new(runs: Vec<Run>, vh: &VolumeHeader) -> Alloc {
        Alloc {
            runs,
            bs: vh.block_size as u64,
            total: vh.total_blocks as u64,
            free: vh.free_blocks as u64,
            next: vh.next_allocation as u64,
            freed: Vec::new(),
        }
    }

    fn read(
        &self,
        src: &super::journal::Staged,
        vol: u64,
        first: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        super::btree::file_io(&self.runs, self.bs, first, buf.len(), |phys, at, n| {
            if src.read_at(vol + phys, &mut buf[at..at + n])? < n {
                return Err(FsError::Corrupt("allocation file".into()));
            }
            Ok(())
        })
    }

    fn write(&self, src: &super::journal::Staged, vol: u64, first: u64, buf: &[u8]) -> Result<()> {
        super::btree::file_io(&self.runs, self.bs, first, buf.len(), |phys, at, n| {
            src.write_at(vol + phys, &buf[at..at + n])?;
            Ok(())
        })
    }

    /// Marks `count` blocks from `start` used or free.
    pub fn mark_raw(
        &mut self,
        src: &super::journal::Staged,
        vol: u64,
        start: u64,
        count: u64,
        used: bool,
    ) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        if start + count > self.total {
            return Err(FsError::Corrupt("block range outside the volume".into()));
        }
        let first = start / 8;
        let last = (start + count - 1) / 8;
        let mut buf = vec![0u8; (last - first + 1) as usize];
        self.read(src, vol, first, &mut buf)?;
        for b in start..start + count {
            let i = (b / 8 - first) as usize;
            let bit = 0x80u8 >> (b % 8);
            if (buf[i] & bit != 0) == used {
                return Err(FsError::Corrupt(format!(
                    "block {b} is already {}",
                    if used { "used" } else { "free" }
                )));
            }
            buf[i] ^= bit;
        }
        self.write(src, vol, first, &buf)?;
        if used {
            self.free -= count;
        } else {
            self.free += count;
            self.freed.push((start, count));
        }
        Ok(())
    }

    fn blocked(&self, b: u64) -> bool {
        self.freed.iter().any(|&(s, c)| b >= s && b < s + c)
    }

    /// Finds and marks `count` blocks: one run when there is one, else
    /// the first free runs from `hint` on.
    pub fn alloc_raw(
        &mut self,
        src: &super::journal::Staged,
        vol: u64,
        count: u64,
        hint: u64,
    ) -> Result<Vec<Extent>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let held: u64 = self.freed.iter().map(|f| f.1).sum();
        if count + held > self.free {
            return Err(refuse("the volume is full"));
        }
        let total = self.total;
        let hint = if hint >= total { 0 } else { hint };
        // Every free run, in order from the hint, wrapping around.
        let mut found: Vec<(u64, u64)> = Vec::new();
        let step = 512 * 1024u64;
        let mut buf = vec![0u8; (step / 8) as usize];
        let mut chunk = 0;
        let mut single: Option<(u64, u64)> = None;
        for half in [(hint, total), (0, hint)] {
            let (lo, hi) = half;
            let mut run: Option<u64> = None;
            let mut b = lo;
            while b < hi {
                let cs = b / step * step;
                if chunk != cs + 1 {
                    let ce = (cs + step).min(total);
                    let n = (ce - cs).div_ceil(8) as usize;
                    self.read(src, vol, cs / 8, &mut buf[..n])?;
                    chunk = cs + 1;
                }
                let i = ((b - cs) / 8) as usize;
                if b % 8 == 0 && buf[i] == 0xFF && b + 8 <= hi {
                    if let Some(s) = run.take() {
                        found.push((s, b - s));
                    }
                    b += 8;
                    continue;
                }
                let free = buf[i] & (0x80 >> (b % 8)) == 0 && !self.blocked(b);
                match (free, run) {
                    (true, None) => run = Some(b),
                    (false, Some(s)) => {
                        found.push((s, b - s));
                        run = None;
                    }
                    _ => {}
                }
                if let Some(s) = run
                    && b + 1 - s >= count
                {
                    single = Some((s, count));
                    break;
                }
                b += 1;
            }
            if single.is_some() {
                break;
            }
            if let Some(s) = run {
                found.push((s, hi - s));
            }
        }
        let picks: Vec<(u64, u64)> = match single {
            Some(r) => vec![r],
            None => {
                let mut left = count;
                let mut v = Vec::new();
                for (s, c) in found {
                    if left == 0 {
                        break;
                    }
                    let n = c.min(left);
                    v.push((s, n));
                    left -= n;
                }
                if left > 0 {
                    return Err(refuse("the volume is full"));
                }
                v
            }
        };
        let mut out = Vec::new();
        for (s, c) in picks {
            self.mark_raw(src, vol, s, c, true)?;
            out.push(Extent {
                start: s as u32,
                count: c as u32,
            });
        }
        if let Some(l) = out.last() {
            self.next = (l.start as u64 + l.count as u64) % total;
        }
        Ok(out)
    }

    /// `alloc_raw`, then the header counters.
    pub fn alloc(
        &mut self,
        src: &super::journal::Staged,
        vol: u64,
        count: u64,
        hint: u64,
        vh: &mut VolumeHeader,
    ) -> Result<Vec<Extent>> {
        let r = self.alloc_raw(src, vol, count, hint)?;
        self.sync(vh);
        Ok(r)
    }

    pub fn mark(
        &mut self,
        src: &super::journal::Staged,
        vol: u64,
        start: u64,
        count: u64,
        used: bool,
        vh: &mut VolumeHeader,
    ) -> Result<()> {
        self.mark_raw(src, vol, start, count, used)?;
        self.sync(vh);
        Ok(())
    }

    pub fn sync(&self, vh: &mut VolumeHeader) {
        vh.free_blocks = self.free as u32;
        vh.next_allocation = self.next as u32;
    }
}

/// The extents cut into records of eight, each with the file block it
/// starts at (the first record sits in the fork or the attribute record,
/// the others in overflow records).
fn extent_records(extents: &[Extent]) -> Vec<(u32, [Extent; 8])> {
    let mut file_block = 0u32;
    extents
        .chunks(8)
        .map(|chunk| {
            let mut rec = [Extent::default(); 8];
            rec[..chunk.len()].copy_from_slice(chunk);
            let at = file_block;
            file_block += chunk.iter().map(|e| e.count).sum::<u32>();
            (at, rec)
        })
        .collect()
}

/// Adjacent extents become one.
fn merge_adjacent(extents: Vec<Extent>) -> Vec<Extent> {
    let mut merged: Vec<Extent> = Vec::new();
    for e in extents {
        if let Some(l) = merged.last_mut()
            && l.start + l.count == e.start
        {
            l.count += e.count;
            continue;
        }
        merged.push(e);
    }
    merged
}
