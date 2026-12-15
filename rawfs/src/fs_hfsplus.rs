//! fs_hfsplus — HFS+ and HFSX engine (reader and writer).
//!
//! Read: HFS+ and HFSX (case-insensitive and case-sensitive), plain or
//! inside an HFS wrapper; catalog, extents overflow and attributes B-trees
//! of any node size; file and directory hard links; symlinks; extended
//! attributes (inline and fork records); the resource fork as the
//! `com.apple.ResourceFork` attribute and the Finder info as
//! `com.apple.FinderInfo`; decmpfs compression (zlib, LZVN, LZFSE and the
//! uncompressed kinds, in the attribute or in the resource fork); BSD
//! owners, modes and flags. A journal left by an interrupted session is
//! shown as replayed, without writing.
//!
//! Write (journaled volumes only): every operation is one journal
//! transaction (`fs_hfsplus_journal`), so a cut leaves the old or the new
//! state. Volumes without a journal are opened read-only: HFS+ has no
//! order of in-place B-tree writes that survives a cut (see NOTES).

#[path = "fs_hfsplus_btree.rs"]
pub mod btree;
#[path = "fs_hfsplus_decmpfs.rs"]
mod decmpfs;
#[path = "fs_hfsplus_format.rs"]
pub mod format;
#[path = "fs_hfsplus_journal.rs"]
pub mod journal;
#[path = "fs_hfsplus_extjournal.rs"]
pub mod extjournal;
pub use extjournal::{ExtJournal, external_journal, is_journal_device, open_with_journal};
#[path = "fs_hfsplus_unicode.rs"]
pub mod unicode;
#[path = "fs_hfsplus_write.rs"]
mod write;


use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, WriteBlock};
use btree::{Io, Run, Tree, TreeKind};
use format::*;
use journal::{InfoBlock, Journal, JournalHeader, Staged};
use unicode as uni;

/// The Finder info as macOS shows it (xnu `hfs_getxattr`): the private
/// extended fields (document id, date added, write generation) read as
/// zero, and so do a symlink's type and creator.
pub(crate) fn shown_finder_info(mut fi: [u8; 32], symlink: bool) -> [u8; 32] {
    fi[16..24].fill(0);
    fi[28..32].fill(0);
    if symlink {
        fi[0..8].fill(0);
    }
    fi
}

/// Opens the HFS+ volume at `base`.
pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(HfsPlus::open(src, base, writable)?))
}

/// Volume-relative access through the staged source.
pub(crate) struct VolIo<'a> {
    pub src: &'a Staged,
    pub vol: u64,
    pub bs: u64,
}

impl Io for VolIo<'_> {
    fn read(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let n = self.src.read_at(self.vol + off, buf)?;
        if n < buf.len() {
            return Err(FsError::Corrupt("read past the end of the source".into()));
        }
        Ok(())
    }

    fn write(&self, off: u64, buf: &[u8]) -> Result<()> {
        self.src.write_at(self.vol + off, buf)?;
        Ok(())
    }

    fn block_size(&self) -> u64 {
        self.bs
    }
}

/// A catalog item found by path, with hard links resolved.
#[derive(Debug, Clone)]
pub(crate) struct Item {
    /// Key of the name that was looked up.
    pub key: CatKey,
    /// The record of that name (the link itself for hard links).
    pub own: CatRecord,
    /// The record that holds the data and attributes (the indirect node
    /// for hard links, else the same as `own`).
    pub rec: CatRecord,
    pub link: Link,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Link {
    None,
    File,
    Dir,
}

impl Item {
    pub fn is_dir(&self) -> bool {
        self.rec.is_dir()
    }

    pub fn is_symlink(&self) -> bool {
        !self.rec.is_dir()
            && (self.rec.bsd.mode & S_IFMT == S_IFLNK
                || (self.rec.bsd.mode == 0
                    && self.rec.file_type == TYPE_SYMLINK
                    && self.rec.creator == CREATOR_SYMLINK))
    }

    pub fn compressed(&self) -> bool {
        !self.rec.is_dir() && self.rec.bsd.owner_flags & UF_COMPRESSED != 0
    }
}

pub struct HfsPlus {
    pub(crate) src: Staged,
    pub(crate) base: u64,
    /// Offset of the HFS+ volume from `base` (non-zero inside a wrapper).
    pub(crate) embed: u64,
    /// Bytes of the HFS+ volume.
    pub(crate) vol_len: u64,
    pub(crate) vh: VolumeHeader,
    pub(crate) bs: u64,
    pub(crate) catalog: Tree,
    pub(crate) extents: Tree,
    pub(crate) attributes: Option<Tree>,
    pub(crate) alloc: write::Alloc,
    pub(crate) journal: Option<Journal>,
    pub(crate) writable: bool,
    pub(crate) refusal: Option<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) unknown: Vec<String>,
    pub(crate) wrapped: bool,
    /// The hidden folders of file and directory hard links (0: none).
    pub(crate) file_links_dir: u32,
    /// The journal held a transaction (shown replayed in memory until
    /// written home).
    pub(crate) replay: bool,
    pub(crate) dir_links_dir: u32,
    /// The decmpfs header of the compressed file read last, and its inline
    /// content once inflated (a change to the volume clears it).
    pub(crate) decmpfs_cache: std::sync::Mutex<Option<decmpfs::Cached>>,
}

fn read_exact(src: &dyn DiskSource, off: u64, buf: &mut [u8]) -> Result<()> {
    let n = src.read_at(off, buf)?;
    if n < buf.len() {
        return Err(FsError::BadImage("source too short".into()));
    }
    Ok(())
}

impl HfsPlus {
    pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<HfsPlus> {
        HfsPlus::open_journal_dev(src, base, writable, None)
    }

    /// Like `open`, with the device that holds the journal of a volume whose
    /// journal is external (the device and where the journal partition
    /// starts on it).
    pub fn open_journal_dev(
        src: Box<dyn DiskSource>,
        base: u64,
        writable: bool,
        jdev: Option<(Box<dyn DiskSource>, u64)>,
    ) -> Result<HfsPlus> {
        let mut head = vec![0u8; 512];
        read_exact(src.as_ref(), base + 1024, &mut head)?;
        let mut embed = 0u64;
        let mut wrapped = false;
        let mut vol_len = src.size()?.saturating_sub(base);
        if be16(&head, 0) == SIG_HFS {
            // An HFS wrapper: the HFS+ volume is the embedded extent.
            if be16(&head, 0x7C) != SIG_HFSPLUS {
                return Err(FsError::Unsupported(
                    "plain HFS (not HFS+) volumes are not read".into(),
                ));
            }
            let al_blk_size = be32(&head, 0x14) as u64;
            let al_bl_st = be16(&head, 0x1C) as u64;
            let start = be16(&head, 0x7E) as u64;
            let count = be16(&head, 0x80) as u64;
            if al_blk_size == 0 || !al_blk_size.is_multiple_of(512) || count == 0 {
                return Err(FsError::Corrupt("HFS wrapper fields".into()));
            }
            embed = al_bl_st * 512 + start * al_blk_size;
            vol_len = count * al_blk_size;
            wrapped = true;
            read_exact(src.as_ref(), base + embed + 1024, &mut head)?;
        }
        let vh = VolumeHeader::parse(&head)?;
        let bs = vh.block_size as u64;
        let fs_len = vh.total_blocks as u64 * bs;
        if !wrapped && vol_len < fs_len {
            // A partition given without its size: trust the header.
            vol_len = fs_len;
        }
        let mut fs = HfsPlus {
            src: Staged::new(src, base),
            base,
            embed,
            vol_len,
            vh: vh.clone(),
            bs,
            catalog: Tree {
                kind: TreeKind::Catalog,
                file_id: CNID_CATALOG,
                fork: vh.catalog,
                runs: Vec::new(),
                header: Default::default(),
                binary: false,
                dirty: false,
            },
            extents: Tree {
                kind: TreeKind::Extents,
                file_id: CNID_EXTENTS,
                fork: vh.extents,
                runs: Vec::new(),
                header: Default::default(),
                binary: false,
                dirty: false,
            },
            attributes: None,
            alloc: Default::default(),
            journal: None,
            writable,
            refusal: None,
            warnings: Vec::new(),
            unknown: Vec::new(),
            wrapped,
            file_links_dir: 0,
            replay: false,
            dir_links_dir: 0,
            decmpfs_cache: std::sync::Mutex::new(None),
        };
        if let Some((dev, jbase)) = jdev {
            fs.src.set_journal_device(dev, jbase);
        }
        fs.check_header()?;
        fs.open_journal()?;
        fs.load()?;
        if fs.writable {
            fs.check_write()?;
            fs.replay_home()?;
        }
        if fs.replay {
            fs.warnings
                .push("the journal holds changes of an interrupted session: shown replayed (in memory only)".into());
        }
        if let Some(why) = &fs.refusal
            && writable
        {
            fs.warnings.push(format!("opened read-only: {why}"));
        }
        Ok(fs)
    }

    pub(crate) fn vol(&self) -> u64 {
        self.base + self.embed
    }

    pub(crate) fn io(&self) -> VolIo<'_> {
        VolIo {
            src: &self.src,
            vol: self.vol(),
            bs: self.bs,
        }
    }

    fn check_header(&mut self) -> Result<()> {
        let vh = &self.vh;
        let ok_version = (vh.signature == SIG_HFSPLUS && vh.version == 4)
            || (vh.signature == SIG_HFSX && vh.version == 5);
        if !ok_version {
            self.unknown.push(format!("version {}", vh.version));
        }
        let unknown = vh.attributes & !(VOL_KNOWN | VOL_EXPANDED_TIMES | VOL_CONTENT_PROTECTION);
        for bit in 0..32 {
            if unknown & (1 << bit) != 0 {
                self.unknown.push(format!("attribute bit {bit}"));
            }
        }
        if vh.attributes & VOL_CONTENT_PROTECTION != 0 {
            self.warnings.push(
                "content protection is on: protected files are encrypted and cannot be read".into(),
            );
        }
        if (vh.total_blocks as u64) * self.bs > self.vol_len + self.bs {
            return Err(FsError::Corrupt(
                "the volume is larger than its container".into(),
            ));
        }
        Ok(())
    }

    /// Reads the journal; replays it in memory (read-only) or on disk
    /// (writable), as mounting does.
    fn open_journal(&mut self) -> Result<()> {
        if self.vh.attributes & VOL_JOURNALED == 0 {
            return Ok(());
        }
        let jib_at = self.vol() + self.vh.journal_info_block as u64 * self.bs;
        let mut b = vec![0u8; 512];
        read_exact(self.src.inner(), jib_at, &mut b)?;
        let jib = InfoBlock::parse(&b);
        let external = jib.flags & journal::JIB_ON_OTHER_DEVICE != 0 && jib.flags & journal::JIB_IN_FS == 0;
        if jib.flags & journal::JIB_ON_OTHER_DEVICE != 0 && jib.flags & journal::JIB_IN_FS != 0 {
            self.refuse("the journal info block says the journal is both on the volume and on another device");
            return Ok(());
        }
        if !(external && self.src.has_journal_device())
            && (jib.flags & journal::JIB_ON_OTHER_DEVICE != 0 || jib.flags & journal::JIB_IN_FS == 0)
        {
            self.refuse(
                "the journal is on another device (external journal): it cannot be replayed or kept consistent from this volume alone",
            );
            self.warnings.push(
                "the journal is on another device: pending changes in it cannot be shown".into(),
            );
            return Ok(());
        }
        if jib.flags & journal::JIB_NEED_INIT != 0 {
            // Never used: nothing to replay.
            return Ok(());
        }
        let at = if external {
            // The journal device is given whole (or its partition at the
            // offset the companion search found): the journal lies at the
            // offset of the info block inside it.
            let jlen = self.src.journal_src().size()?.saturating_sub(self.src.journal_base());
            if jib.offset.checked_add(jib.size).is_none_or(|e| e > jlen) || jib.size < 4096 {
                return Err(FsError::Corrupt("journal location".into()));
            }
            self.src.journal_base() + jib.offset
        } else {
            if jib.offset < self.bs || jib.offset + jib.size > self.vol_len || jib.size < 4096 {
                return Err(FsError::Corrupt("journal location".into()));
            }
            self.vol() + jib.offset
        };
        let mut hb = vec![0u8; 512];
        read_exact(self.src.journal_src(), at, &mut hb)?;
        let header = match JournalHeader::parse(&hb) {
            Ok(Some(h)) => h,
            Ok(None) => {
                self.refuse("the journal header is not initialized although the journal is in use");
                return Ok(());
            }
            Err(e) => {
                self.refuse(&format!("the journal is damaged ({e})"));
                self.warnings
                    .push(format!("journal unreadable ({e}): shown as it is"));
                return Ok(());
            }
        };
        if header.size != jib.size {
            self.refuse("the journal header and the journal info block disagree on its size");
        }
        let mut journal = Journal { at, header };
        self.src.set_unit(journal.header.jhdr_size as u64);
        if journal.header.is_empty() {
            self.journal = Some(journal);
            return Ok(());
        }
        // xnu throws a journal away when the last mount was not
        // journal-aware ("HFSJ"): it may be older than the volume.
        if self.vh.last_mounted != MOUNT_HFSJ {
            self.warnings.push(
                "the journal holds changes, but the volume was last mounted without journaling: they are stale and ignored, as macOS does"
                    .into(),
            );
            if self.writable && self.refusal.is_none() {
                journal.header.start = journal.header.end;
                journal.write_header(self.src.journal_src())?;
                self.src.journal_src().flush()?;
            }
            self.journal = Some(journal);
            return Ok(());
        }
        let blocks = match journal.replay(self.src.journal_src()) {
            Ok(b) => b,
            Err(e) => {
                self.refuse(&format!("the journal cannot be replayed ({e})"));
                self.warnings.push(format!(
                    "the journal holds changes that cannot be replayed ({e}): shown without them"
                ));
                self.journal = Some(journal);
                return Ok(());
            }
        };
        let units = Journal::to_units(blocks, journal.header.jhdr_size as u64)?;
        // Shown in memory; written home only once the volume proves
        // writable (`replay_home`), so a refused volume stays untouched.
        self.replay = !units.is_empty();
        self.src.show(units);
        // The header itself may have been in the journal.
        let mut head = vec![0u8; 512];
        read_exact(&self.src, self.vol() + 1024, &mut head)?;
        self.vh = VolumeHeader::parse(&head)?;
        self.journal = Some(journal);
        Ok(())
    }

    /// Writes a replayed journal home, as mounting does.
    fn replay_home(&mut self) -> Result<()> {
        if !self.replay || self.refusal.is_some() || self.dirty().is_some() {
            return Ok(());
        }
        let Some(journal) = self.journal.as_mut() else {
            return Ok(());
        };
        let units = self.src.take_shown();
        let js = journal.header.jhdr_size as u64;
        let inner = self.src.inner();
        for (n, data) in &units {
            inner.write_at(self.base + n * js, data)?;
        }
        inner.flush()?;
        journal.header.start = journal.header.end;
        let jsrc = self.src.journal_src();
        journal.write_header(jsrc)?;
        jsrc.flush()?;
        crate::disk::clear_read_cache();
        self.replay = false;
        Ok(())
    }

    pub(crate) fn refuse(&mut self, why: &str) {
        if self.refusal.is_none() {
            self.refusal = Some(why.to_string());
        }
    }

    /// Resolves the runs of a special file (record extents + overflow).
    fn special_runs(&self, id: u32, fork: &ForkData) -> Result<Vec<Run>> {
        let runs = record_runs(fork);
        let have: u64 = runs.iter().map(|r| r.count).sum();
        if have >= fork.total_blocks as u64 || id == CNID_EXTENTS {
            return Ok(runs);
        }
        self.overflow_runs(id, FORK_DATA, runs, fork.total_blocks as u64)
    }

    /// Adds the runs of the extents overflow file to `runs`.
    pub(crate) fn overflow_runs(
        &self,
        id: u32,
        fork: u8,
        mut runs: Vec<Run>,
        total: u64,
    ) -> Result<Vec<Run>> {
        let mut have: u64 = runs.iter().map(|r| r.count).sum();
        let io = self.io();
        while have < total {
            let key = ExtKey {
                fork,
                file: id,
                start: have as u32,
            };
            let Some((rec, k)) = self.extents.find(&io, &key.bytes())? else {
                return Err(FsError::Corrupt(format!(
                    "file {id}: extents overflow record for block {have} is missing"
                )));
            };
            if rec.len() < k + 64 {
                return Err(FsError::Corrupt("short extents record".into()));
            }
            let before = have;
            for e in parse_extents(&rec[k..k + 64]) {
                if e.count == 0 {
                    break;
                }
                runs.push(Run {
                    file: have,
                    phys: e.start as u64,
                    count: e.count as u64,
                });
                have += e.count as u64;
            }
            if have == before {
                return Err(FsError::Corrupt("empty extents record".into()));
            }
        }
        Ok(runs)
    }

    /// (Re)loads the B-trees and the hidden folders from the volume.
    pub(crate) fn load(&mut self) -> Result<()> {
        let vh = self.vh.clone();
        let check = |f: &ForkData, what: &str| -> Result<()> {
            for e in &f.extents {
                if e.count != 0 && (e.start as u64 + e.count as u64) > vh.total_blocks as u64 {
                    return Err(FsError::Corrupt(format!(
                        "{what}: extent outside the volume"
                    )));
                }
            }
            if f.logical_size > f.total_blocks as u64 * vh.block_size as u64 {
                return Err(FsError::Corrupt(format!(
                    "{what}: size larger than its blocks"
                )));
            }
            Ok(())
        };
        check(&vh.extents, "extents file")?;
        check(&vh.catalog, "catalog file")?;
        check(&vh.allocation, "allocation file")?;
        check(&vh.attributes_file, "attributes file")?;
        let ext_runs = record_runs(&vh.extents);
        self.extents = Tree::open(
            &self.io(),
            TreeKind::Extents,
            CNID_EXTENTS,
            vh.extents,
            ext_runs,
        )?;
        let cat_runs = self.special_runs(CNID_CATALOG, &vh.catalog)?;
        self.catalog = Tree::open(
            &self.io(),
            TreeKind::Catalog,
            CNID_CATALOG,
            vh.catalog,
            cat_runs,
        )?;
        if vh.attributes_file.logical_size > 0 {
            let runs = self.special_runs(CNID_ATTRIBUTES, &vh.attributes_file)?;
            self.attributes = Some(Tree::open(
                &self.io(),
                TreeKind::Attributes,
                CNID_ATTRIBUTES,
                vh.attributes_file,
                runs,
            )?);
        } else {
            self.attributes = None;
        }
        let alloc_runs = self.special_runs(CNID_ALLOCATION, &vh.allocation)?;
        self.alloc = write::Alloc::new(alloc_runs, &vh);
        if vh.is_hfsx() != self.catalog.binary
            && vh.is_hfsx()
            && self.catalog.header.compare_type != btree::COMPARE_CASE_INSENSITIVE
        {
            self.warnings.push(format!(
                "unknown catalog compare type {:#x}",
                self.catalog.header.compare_type
            ));
        }
        self.file_links_dir = self
            .find_record(CNID_ROOT, &private_dir_name())?
            .filter(|r| r.is_dir())
            .map(|r| r.id)
            .unwrap_or(0);
        self.dir_links_dir = self
            .find_record(CNID_ROOT, &dir_private_dir_name())?
            .filter(|r| r.is_dir())
            .map(|r| r.id)
            .unwrap_or(0);
        Ok(())
    }

    // ---- catalog lookups ----------------------------------------------------

    /// The folder or file record named `name` in folder `parent`.
    pub(crate) fn find_record(&self, parent: u32, name: &[u16]) -> Result<Option<CatRecord>> {
        let key = CatKey {
            parent,
            name: name.to_vec(),
        };
        match self.catalog.find(&self.io(), &key.bytes())? {
            Some((rec, k)) => match be16(&rec, k) {
                REC_FOLDER | REC_FILE => Ok(Some(CatRecord::parse(&rec[k..])?)),
                _ => Err(FsError::Corrupt("thread record under a name key".into())),
            },
            None => Ok(None),
        }
    }

    /// The (parent, name) of catalog node `id`, from its thread record.
    pub(crate) fn thread(&self, id: u32) -> Result<Option<(u32, Vec<u16>)>> {
        let key = CatKey {
            parent: id,
            name: Vec::new(),
        };
        match self.catalog.find(&self.io(), &key.bytes())? {
            Some((rec, k)) => {
                let t = be16(&rec, k);
                if t != REC_FOLDER_THREAD && t != REC_FILE_THREAD {
                    return Err(FsError::Corrupt(format!("node {id}: bad thread record")));
                }
                Ok(Some(parse_thread(&rec[k..])?))
            }
            None => Ok(None),
        }
    }

    /// The record of catalog node `id`.
    pub(crate) fn record_by_id(&self, id: u32) -> Result<Option<(CatKey, CatRecord)>> {
        let Some((parent, name)) = self.thread(id)? else {
            return Ok(None);
        };
        let rec = self.find_record(parent, &name)?;
        Ok(rec.map(|r| (CatKey { parent, name }, r)))
    }

    /// Follows hard links: the record of the item behind `rec`.
    pub(crate) fn resolve(&self, key: CatKey, own: CatRecord) -> Result<Item> {
        if own.kind == REC_FILE
            && own.file_type == TYPE_HARDLINK
            && own.creator == CREATOR_HFSPLUS
            && self.file_links_dir != 0
        {
            let name: Vec<u16> = format!("iNode{}", own.bsd.special).encode_utf16().collect();
            if let Some(rec) = self.find_record(self.file_links_dir, &name)?
                && !rec.is_dir()
            {
                return Ok(Item {
                    key,
                    own,
                    rec,
                    link: Link::File,
                });
            }
        }
        if own.kind == REC_FILE
            && own.file_type == TYPE_ALIAS
            && own.creator == CREATOR_ALIAS
            && own.flags & FL_HAS_LINK_CHAIN != 0
            && self.dir_links_dir != 0
        {
            let name: Vec<u16> = format!("dir_{}", own.bsd.special).encode_utf16().collect();
            if let Some(rec) = self.find_record(self.dir_links_dir, &name)?
                && rec.is_dir()
            {
                return Ok(Item {
                    key,
                    own,
                    rec,
                    link: Link::Dir,
                });
            }
        }
        Ok(Item {
            key,
            rec: own.clone(),
            own,
            link: Link::None,
        })
    }


    /// The item at `path`.
    pub(crate) fn item(&self, path: &str) -> Result<Item> {
        let parts = split_path(path)?;
        let mut cur = self.root_item()?;
        for (i, p) in parts.iter().enumerate() {
            if !cur.is_dir() {
                return Err(FsError::NotADirectory(parts[..i].join("/")));
            }
            let name = uni::to_hfs(p);
            if name.len() > 255 {
                return Err(FsError::NotFound(path.into()));
            }
            let Some(own) = self.find_record(cur.rec.id, &name)? else {
                return Err(FsError::NotFound(path.into()));
            };
            let key = CatKey {
                parent: cur.rec.id,
                name,
            };
            cur = self.resolve(key, own)?;
        }
        Ok(cur)
    }

    fn root_item(&self) -> Result<Item> {
        let (key, rec) = self
            .record_by_id(CNID_ROOT)?
            .ok_or_else(|| FsError::Corrupt("no root folder".into()))?;
        if !rec.is_dir() {
            return Err(FsError::Corrupt("the root is not a folder".into()));
        }
        Ok(Item {
            key,
            own: rec.clone(),
            rec,
            link: Link::None,
        })
    }

    /// Every (key, record) in folder `id`, in catalog order.
    pub(crate) fn children(&self, id: u32) -> Result<Vec<(CatKey, CatRecord)>> {
        let start = CatKey {
            parent: id,
            name: Vec::new(),
        };
        let mut out = Vec::new();
        let mut bad = None;
        self.catalog
            .scan(&self.io(), &start.bytes(), &mut |rec, k| {
                let (key, _) = CatKey::parse(rec)?;
                if key.parent != id {
                    return Ok(false);
                }
                if rec.len() < k + 2 {
                    bad = Some(FsError::Corrupt("short catalog record".into()));
                    return Ok(false);
                }
                match be16(rec, k) {
                    REC_FOLDER | REC_FILE => out.push((key, CatRecord::parse(&rec[k..])?)),
                    _ => {}
                }
                Ok(out.len() < 50_000_000)
            })?;
        if let Some(e) = bad {
            return Err(e);
        }
        Ok(out)
    }

    /// Names the program does not show: the hidden metadata folders and the
    /// journal files.
    pub(crate) fn hidden(&self, key: &CatKey) -> bool {
        if key.parent != CNID_ROOT {
            return false;
        }
        let n = &key.name;
        *n == private_dir_name()
            || *n == dir_private_dir_name()
            || (self.vh.attributes & VOL_JOURNALED != 0
                && JOURNAL_FILES.iter().any(|j| j.encode_utf16().eq(n.iter().copied())))
    }

    pub(crate) fn entry(&self, item: &Item) -> Result<Entry> {
        let r = &item.rec;
        let is_dir = r.is_dir();
        let is_symlink = item.is_symlink();
        let size = if is_dir {
            r.valence as u64
        } else if item.compressed() {
            self.decmpfs_header(r.id)?
                .map(|h| h.size)
                .unwrap_or(r.data.logical_size)
        } else {
            r.data.logical_size
        };
        let flags = r.bsd.admin_flags | r.bsd.owner_flags;
        let mut marks = 0;
        if flags & UF_IMMUTABLE != 0 {
            marks |= 1;
        }
        if flags & UF_APPEND != 0 {
            marks |= 2;
        }
        Ok(Entry {
            name: uni::from_hfs(&item.key.name),
            inode: r.id,
            is_dir,
            is_symlink,
            size,
            mode: mode_of(r) as u32,
            marks,
        })
    }

    // ---- forks --------------------------------------------------------------

    /// Every run of a fork of file `id`.
    pub(crate) fn fork_runs(&self, id: u32, fork_type: u8, fork: &ForkData) -> Result<Vec<Run>> {
        let runs = record_runs(fork);
        let have: u64 = runs.iter().map(|r| r.count).sum();
        let runs = if have < fork.total_blocks as u64 {
            self.overflow_runs(id, fork_type, runs, fork.total_blocks as u64)?
        } else {
            runs
        };
        let blocks: u64 = runs.iter().map(|r| r.count).sum();
        if fork.logical_size > blocks * self.bs {
            return Err(FsError::Corrupt(format!(
                "file {id}: size beyond its blocks"
            )));
        }
        for r in &runs {
            if r.phys + r.count > self.vh.total_blocks as u64 {
                return Err(FsError::Corrupt(format!(
                    "file {id}: extent outside the volume"
                )));
            }
        }
        Ok(runs)
    }

    /// Reads from a fork.
    pub(crate) fn read_fork(
        &self,
        runs: &[Run],
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if offset >= size {
            return Ok(0);
        }
        let n = ((size - offset) as usize).min(buf.len());
        let vol = self.vol();
        btree::file_io(runs, self.bs, offset, n, |phys, at, len| {
            read_exact(&self.src, vol + phys, &mut buf[at..at + len])
        })?;
        Ok(n)
    }

    /// The whole fork, with a cap.
    pub(crate) fn read_fork_all(
        &self,
        id: u32,
        fork_type: u8,
        fork: &ForkData,
        limit: u64,
    ) -> Result<Vec<u8>> {
        if fork.logical_size > limit {
            return Err(FsError::Unsupported(format!(
                "fork of {} bytes larger than the {limit} byte limit",
                fork.logical_size
            )));
        }
        let runs = self.fork_runs(id, fork_type, fork)?;
        let mut v = vec![0u8; fork.logical_size as usize];
        self.read_fork(&runs, fork.logical_size, 0, &mut v)?;
        Ok(v)
    }

    // ---- attributes ---------------------------------------------------------

    /// Every attribute of file `id` as stored: (name units, value).
    pub(crate) fn raw_attributes(&self, id: u32, limit: u64) -> Result<Vec<(Vec<u16>, Vec<u8>)>> {
        let Some(tree) = &self.attributes else {
            return Ok(Vec::new());
        };
        let start = AttrKey {
            file: id,
            start: 0,
            name: Vec::new(),
        };
        let mut recs = Vec::new();
        tree.scan(&self.io(), &start.bytes(), &mut |rec, k| {
            let (key, _) = AttrKey::parse(rec)?;
            if key.file != id {
                return Ok(false);
            }
            recs.push((key, rec[k..].to_vec()));
            Ok(recs.len() < 1_000_000)
        })?;
        let mut out = Vec::new();
        for (key, data) in &recs {
            if key.start != 0 || data.len() < 4 {
                continue;
            }
            match be32(data, 0) {
                ATTR_INLINE => {
                    if data.len() < 16 {
                        return Err(FsError::Corrupt("short inline attribute".into()));
                    }
                    let n = be32(data, 12) as usize;
                    if data.len() < 16 + n {
                        return Err(FsError::Corrupt("inline attribute size".into()));
                    }
                    out.push((key.name.clone(), data[16..16 + n].to_vec()));
                }
                ATTR_FORK => {
                    if data.len() < 88 {
                        return Err(FsError::Corrupt("short fork attribute".into()));
                    }
                    let fork = ForkData::parse(&data[8..88]);
                    let runs = self.attr_runs(&recs, key, &fork)?;
                    if fork.logical_size > limit {
                        return Err(FsError::Unsupported(
                            "attribute larger than the limit".into(),
                        ));
                    }
                    let mut v = vec![0u8; fork.logical_size as usize];
                    self.read_fork(&runs, fork.logical_size, 0, &mut v)?;
                    out.push((key.name.clone(), v));
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// The runs of a fork attribute (its record and its extents records).
    fn attr_runs(
        &self,
        recs: &[(AttrKey, Vec<u8>)],
        key: &AttrKey,
        fork: &ForkData,
    ) -> Result<Vec<Run>> {
        let mut runs = record_runs(fork);
        let mut have: u64 = runs.iter().map(|r| r.count).sum();
        while have < fork.total_blocks as u64 {
            let Some((_, data)) = recs.iter().find(|(k, d)| {
                k.name == key.name
                    && k.start as u64 == have
                    && d.len() >= 72
                    && be32(d, 0) == ATTR_EXTENTS
            }) else {
                return Err(FsError::Corrupt("attribute extents record missing".into()));
            };
            let before = have;
            for e in parse_extents(&data[8..72]) {
                if e.count == 0 {
                    break;
                }
                runs.push(Run {
                    file: have,
                    phys: e.start as u64,
                    count: e.count as u64,
                });
                have += e.count as u64;
            }
            if have == before {
                return Err(FsError::Corrupt("empty attribute extents record".into()));
            }
        }
        for r in &runs {
            if r.phys + r.count > self.vh.total_blocks as u64 {
                return Err(FsError::Corrupt(
                    "attribute extent outside the volume".into(),
                ));
            }
        }
        Ok(runs)
    }

    /// One attribute by name.
    pub(crate) fn raw_attribute(&self, id: u32, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let want: Vec<u16> = name.encode_utf16().collect();
        Ok(self
            .raw_attributes(id, limit)?
            .into_iter()
            .find(|(n, _)| *n == want)
            .map(|(_, v)| v))
    }

    // ---- file content ---------------------------------------------------------

    fn file_item(&self, path: &str) -> Result<Item> {
        let item = self.item(path)?;
        if item.is_dir() {
            return Err(FsError::NotAFile(path.into()));
        }
        Ok(item)
    }

    fn read_item(&self, item: &Item, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let r = &item.rec;
        if item.compressed() {
            return self.read_compressed(r, offset, buf);
        }
        if self.vh.attributes & VOL_CONTENT_PROTECTION != 0 && r.raw.len() >= 248 {
            let has_cp = r.flags & FL_HAS_ATTRIBUTES != 0
                && self
                    .raw_attribute(r.id, "com.apple.system.cprotect", 4096)?
                    .is_some();
            if has_cp {
                return Err(FsError::Unsupported(
                    "the file is encrypted (content protection)".into(),
                ));
            }
        }
        let runs = self.fork_runs(r.id, FORK_DATA, &r.data)?;
        self.read_fork(&runs, r.data.logical_size, offset, buf)
    }
}

/// The runs named by the eight extents of a fork record.
pub(crate) fn record_runs(fork: &ForkData) -> Vec<Run> {
    let mut out = Vec::new();
    let mut file = 0u64;
    for e in &fork.extents {
        if e.count == 0 {
            break;
        }
        out.push(Run {
            file,
            phys: e.start as u64,
            count: e.count as u64,
        });
        file += e.count as u64;
    }
    out
}

/// The mode of a record as shown: type bits and permissions (defaults for
/// records written without BSD information).
pub(crate) fn mode_of(r: &CatRecord) -> u16 {
    let m = r.bsd.mode;
    if m & S_IFMT != 0 {
        return m;
    }
    if r.is_dir() {
        S_IFDIR | if m & 0o7777 != 0 { m & 0o7777 } else { 0o755 }
    } else if r.file_type == TYPE_SYMLINK && r.creator == CREATOR_SYMLINK {
        S_IFLNK | 0o755
    } else {
        S_IFREG | if m & 0o7777 != 0 { m & 0o7777 } else { 0o644 }
    }
}

/// The journal and its info block, hidden at the top of a journaled volume.
const JOURNAL_FILES: [&str; 2] = [".journal", ".journal_info_block"];

impl FileSystem for HfsPlus {
    fn info(&self) -> FsInfo {
        let vh = &self.vh;
        let mut features = Vec::new();
        features.push(if vh.is_hfsx() { "hfsx" } else { "hfs+" }.to_string());
        if self.catalog.binary {
            features.push("case-sensitive".into());
        }
        if vh.attributes & VOL_JOURNALED != 0 {
            features.push("journaled".into());
        }
        if self.wrapped {
            features.push("hfs-wrapper".into());
        }
        if self.attributes.is_some() {
            features.push("extended-attributes".into());
        }
        if self.file_links_dir != 0 {
            features.push("file-hard-links".into());
        }
        if self.dir_links_dir != 0 {
            features.push("directory-hard-links".into());
        }
        if vh.attributes & VOL_CONTENT_PROTECTION != 0 {
            features.push("content-protection".into());
        }
        let label = self
            .thread(CNID_ROOT)
            .ok()
            .flatten()
            .map(|(_, n)| uni::from_hfs(&n))
            .unwrap_or_default();
        let id = ((vh.finder_info(6) as u64) << 32) | vh.finder_info(7) as u64;
        let mut warnings = self.warnings.clone();
        if let Some(why) = &self.refusal {
            let w = format!("writing is refused: {why}");
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        FsInfo {
            kind: if vh.is_hfsx() { "hfsx" } else { "hfsplus" }.into(),
            label,
            uuid: if id != 0 {
                format!("{id:016x}")
            } else {
                String::new()
            },
            block_size: self.bs,
            block_count: vh.total_blocks as u64,
            free_blocks: vh.free_blocks as u64,
            free_inodes: (u32::MAX - vh.next_cnid) as u64,
            features,
            unknown_features: self.unknown.clone(),
            needs_journal_recovery: self.replay,
            warnings,
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let item = self.item(path)?;
        self.entry(&item)
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let dir = self.item(path)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for (key, own) in self.children(dir.rec.id)? {
            if self.hidden(&key) {
                continue;
            }
            let item = self.resolve(key, own)?;
            out.push(self.entry(&item)?);
        }
        Ok(out)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let item = self.file_item(path)?;
        self.read_item(&item, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let item = self.file_item(path)?;
        let size = self.entry(&item)?.size;
        if size > limit {
            return Err(FsError::Unsupported(format!(
                "file of {size} bytes larger than the {limit} byte limit"
            )));
        }
        let mut v = vec![0u8; size as usize];
        let mut done = 0;
        while done < v.len() {
            let n = self.read_item(&item, done as u64, &mut v[done..])?;
            if n == 0 {
                return Err(FsError::Corrupt("file shorter than its size".into()));
            }
            done += n;
        }
        Ok(v)
    }
}

impl Engine for HfsPlus {
    fn kind_name(&self) -> &'static str {
        if self.vh.is_hfsx() { "hfsx" } else { "hfs+" }
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        self.blocks()
    }

    fn writable(&self) -> bool {
        self.writable && self.refusal.is_none()
    }

    fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        self.can_write()?;
        self.w_write_from(path, len, data)
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        self.can_write()?;
        self.w_make_dir(path)
    }

    fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.can_write()?;
        self.w_delete(path, recursive)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.can_write()?;
        self.w_rename(from, to)
    }

    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.can_write()?;
        self.w_rename_over(from, to)
    }

    fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.can_write()?;
        self.w_hard_link(existing, new)
    }

    fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.can_write()?;
        self.w_symlink(path, to)
    }

    fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.can_write()?;
        self.w_set_permissions(path, mode)
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.can_write()?;
        self.w_set_owner(path, uid, gid)
    }

    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let item = self.item(path)?;
        Ok((
            mode_of(&item.rec) & 0o7777,
            item.rec.bsd.owner,
            item.rec.bsd.group,
        ))
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let item = self.item(path)?;
        let f = item.rec.bsd.admin_flags | item.rec.bsd.owner_flags;
        Ok((f & UF_IMMUTABLE != 0, f & UF_APPEND != 0))
    }

    fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.can_write()?;
        self.w_set_protection(path, immutable, append)
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let item = self.item(path)?;
        let r = &item.rec;
        let mut out = Vec::new();
        let fi = shown_finder_info(r.finder_info(), item.is_symlink());
        if fi.iter().any(|&b| b != 0) {
            out.push(("com.apple.FinderInfo".to_string(), fi.to_vec()));
        }
        if !r.is_dir() && r.rsrc.logical_size > 0 && !item.compressed() {
            out.push((
                "com.apple.ResourceFork".to_string(),
                self.read_fork_all(r.id, FORK_RSRC, &r.rsrc, 64 << 20)?,
            ));
        }
        for (name, value) in self.raw_attributes(r.id, 64 << 20)? {
            let name = uni::plain(&name);
            if name == "com.apple.decmpfs" && item.compressed() {
                continue;
            }
            if name == "com.apple.system.hfs.firstlink" && item.link == Link::Dir {
                continue;
            }
            out.push((name, value));
        }
        // the POSIX view of the macOS ACL, as the other file systems show theirs
        if let Some((_, raw)) = out.iter().find(|(n, _)| n == "com.apple.system.Security") {
            if let Ok(acl) = crate::fs_kauth::decode(raw) {
                let p = crate::fs_kauth::to_posix(&acl, u32::from(mode_of(r) & 0o7777), r.is_dir());
                if let Some(a) = p.access {
                    out.push(("system.posix_acl_access".to_string(), a));
                }
                if let Some(d) = p.default {
                    out.push(("system.posix_acl_default".to_string(), d));
                }
            }
        }
        Ok(out)
    }

    fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        self.can_write()?;
        self.w_set_attribute(path, name, value)
    }
}
