//! The scan: finds the deleted inodes (inode tables, journal, fast commits),
//! works out what is left of each, then names them from the directory blocks
//! and judges how much of each can be had. See `fs_ext4_undel`.

use std::collections::{HashMap, HashSet};

use crate::disk::DiskSource;
use crate::fs_core::Result;
use crate::fs_crypt::{self, FileCipher, Kind as CryptKind};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::inode::{FLAG_ENCRYPT, FLAG_INLINE, Inode, S_IFDIR, S_IFMT, S_IFREG};
use crate::fs_ext4::super_::{BG_INODE_UNINIT, INCOMPAT_FILETYPE, RO_GDT_CSUM, RO_METADATA_CSUM, has_super_copy};
use crate::fs_ext4::util::{le16, le32};

use super::dir::{self, DirRec, Rules};
use super::jrnl::{FcKind, JIndex, seq_cmp};
use super::map::{self, Reader, Run};
use super::{
    Candidate, JournalInfo, Kind, NOTE_CIPHERTEXT, NOTE_CONFLICT, NOTE_INCOMPLETE, NOTE_REMNANTS,
    NOTE_SIZE_ESTIMATED, NOTE_UNVERIFIED, Origin, Phase, Progress, Scan, State, Step, placeholder_name,
};

/// Deleted inodes kept from the tables.
const MAX_CANDS: usize = 1 << 19;
/// Largest size taken from an inode as it is (16 TiB, the format's limit).
const MAX_SIZE: u64 = 1 << 44;
/// Folder links kept for rebuilding paths.
const MAX_LINKS: usize = 1 << 21;
/// Blocks read of one deleted folder.
const MAX_DEAD_DIR_BLOCKS: u64 = 4096;
/// Evidence kept per inode.
const MAX_EV: usize = 32;

const EV_LIVE: u8 = 2;
const EV_SLACK: u8 = 4;
const EV_OLD_LIVE: u8 = 5;
const EV_OLD_SLACK: u8 = 3;
const EV_FC_UNLINK: u8 = 6;
const EV_FC_LINK: u8 = 3;

/// An inode as found, before it is analysed.
struct Raw {
    inode: Inode,
    origin: Origin,
    /// Transaction of a journal copy.
    seq: Option<u32>,
    /// The copy shows a live inode (journal and fast commit copies do).
    alive: bool,
}

/// A candidate with what the judging needs.
struct Work {
    cand: Candidate,
    /// The runs as found (judging splits them into `cand.runs`).
    runs: Vec<Run>,
    /// Blocks the inode says it had that no pointer led to.
    missing: u64,
    verified: bool,
    incomplete: bool,
    alive: bool,
    /// Ranges (start, end) taken by a later deleted file.
    lost: Vec<(u64, u64)>,
}

/// A name seen for an inode.
struct Ev {
    parent: u32,
    name: Vec<u8>,
    ftype: u8,
    weight: u8,
}

/// Names and folder links gathered from directory blocks.
#[derive(Default)]
struct Names {
    /// For wanted inodes: where they were named.
    ev: HashMap<u32, Vec<Ev>>,
    /// Live folders: child -> (parent, raw name).
    links: HashMap<u32, (u32, Vec<u8>)>,
    /// Directory block -> its folder, for blocks that have journal copies.
    owner: HashMap<u64, u32>,
    /// Name ciphers of encrypted folders (`None` = key not loaded).
    ciphers: HashMap<u32, Option<FileCipher>>,
    /// `..` of deleted folders.
    dotdot: HashMap<u32, u32>,
}

impl Names {
    fn add(&mut self, wanted: &HashSet<u32>, ino: u32, ev: Ev) {
        if !wanted.contains(&ino) {
            return;
        }
        let list = self.ev.entry(ino).or_default();
        if list.len() < MAX_EV {
            list.push(ev);
        } else if let Some(worst) = list.iter_mut().min_by_key(|e| e.weight) {
            if worst.weight < ev.weight {
                *worst = ev;
            }
        }
    }

    /// The name as shown: decrypted when its folder's key is loaded.
    fn show(&self, parent: u32, raw: &[u8]) -> String {
        match self.ciphers.get(&parent) {
            Some(c) => fs_crypt::shown_name(c.as_ref(), raw),
            None => String::from_utf8_lossy(raw).into_owned(),
        }
    }
}

/// Block allocation as it is now.
#[derive(Default)]
struct Alloc {
    cache: HashMap<u32, Option<Vec<u8>>>,
    /// Superblock copies, descriptors, bitmaps, inode tables, the journal.
    meta: Vec<(u64, u64)>,
    /// Blocks live inodes use that deleted files claim.
    hits: Vec<(u64, u64)>,
}

fn merged(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        if e <= s {
            continue;
        }
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

fn in_ranges(r: &[(u64, u64)], b: u64) -> bool {
    let i = r.partition_point(|&(s, _)| s <= b);
    i > 0 && b < r[i - 1].1
}

impl Alloc {
    fn build_meta(&mut self, fs: &Ext4Fs, jr: Option<&JIndex>) {
        let bs = fs.block_size;
        let fdb = u64::from(fs.sb.first_data_block);
        let table = (fs.sb.inodes_per_group * u64::from(fs.sb.inode_size)).div_ceil(bs);
        let desc_size = fs.groups.first().map_or(32, |g| g.raw.len() as u64);
        let desc_blocks = (fs.groups.len() as u64 * desc_size).div_ceil(bs);
        let reserved = u64::from(le16(&fs.sb.raw, 0xCE));
        let mut v: Vec<(u64, u64)> = vec![(0, fdb.max(1))];
        for (g, gd) in fs.groups.iter().enumerate() {
            v.push((gd.block_bitmap, gd.block_bitmap + 1));
            v.push((gd.inode_bitmap, gd.inode_bitmap + 1));
            v.push((gd.inode_table, gd.inode_table + table));
            if has_super_copy(&fs.sb, g as u64) {
                let start = fdb + g as u64 * fs.sb.blocks_per_group;
                v.push((start, start + 1 + desc_blocks + reserved));
            }
        }
        if let Some(j) = jr {
            if j.internal() {
                for &p in j.log_blocks() {
                    match v.last_mut() {
                        Some(last) if last.1 == p => last.1 += 1,
                        _ => v.push((p, p + 1)),
                    }
                }
            }
        }
        self.meta = merged(v);
    }

    /// Whether block `b` is in use by something now.
    fn taken(&mut self, fs: &Ext4Fs, b: u64) -> bool {
        let fdb = u64::from(fs.sb.first_data_block);
        if b >= fs.sb.blocks_count || b < fdb {
            return true;
        }
        if in_ranges(&self.meta, b) || in_ranges(&self.hits, b) {
            return true;
        }
        let Ok(g) = fs.group_of_block(b) else {
            return true;
        };
        if self.cache.len() > 2048 {
            self.cache.clear();
        }
        let bmp = self.cache.entry(g).or_insert_with(|| fs.block_bitmap_of(g).ok());
        let Some(bmp) = bmp else {
            return true;
        };
        let start = fdb + u64::from(g) * fs.sb.blocks_per_group;
        let bit = ((b - start) / fs.ratio) as usize;
        bmp.get(bit / 8).is_none_or(|v| v & (1 << (bit % 8)) != 0)
    }
}

/// Walks every inode of every table (those the group says are in use or
/// were), telling `f` the number, the bytes and the inode bitmap bit.
/// Returns true when cancelled.
fn walk_tables(
    fs: &Ext4Fs,
    step: &mut dyn FnMut(Step) -> bool,
    warn: &mut Vec<String>,
    f: &mut dyn FnMut(u32, &[u8], bool),
) -> bool {
    let bs = fs.block_size;
    let isz = u64::from(fs.sb.inode_size);
    let ipg = fs.sb.inodes_per_group;
    let ipb = (bs / isz).max(1);
    let table_blocks = ipg.div_ceil(ipb);
    let gdt = fs.sb.features.ro_compat & (RO_GDT_CSUM | RO_METADATA_CSUM) != 0;
    let per_chunk = ((256 * 1024) / bs).max(1);
    let mut buf = vec![0u8; (per_chunk * bs) as usize];
    for (g, gd) in fs.groups.iter().enumerate() {
        if gdt && gd.flags() & BG_INODE_UNINIT != 0 {
            if !step(Step::Done(table_blocks * bs)) {
                return true;
            }
            continue;
        }
        let used = if gdt { ipg.saturating_sub(u64::from(gd.itable_unused)) } else { ipg };
        let Ok(bmp) = fs.read_group_inode_bitmap(g as u32) else {
            warn.push(format!("inode bitmap of group {g} cannot be read"));
            continue;
        };
        if gd.inode_table + table_blocks > fs.sb.blocks_count {
            warn.push(format!("inode table of group {g} is outside the volume"));
            continue;
        }
        let mut cb = 0u64;
        while cb < table_blocks {
            if cb * ipb >= used {
                break;
            }
            let n = per_chunk.min(table_blocks - cb);
            let slice = &mut buf[..(n * bs) as usize];
            let got = fs.src.read_at(fs.base + (gd.inode_table + cb) * bs, slice);
            if !matches!(got, Ok(x) if x == slice.len()) {
                warn.push(format!("inode table of group {g} cannot be read"));
                break;
            }
            for k in 0..n * ipb {
                let idx = cb * ipb + k;
                if idx >= used.min(ipg) {
                    break;
                }
                let off = ((k / ipb) * bs + (k % ipb) * isz) as usize;
                let alloc = bmp.get((idx / 8) as usize).is_some_and(|v| v & (1 << (idx % 8)) != 0);
                let ino = (g as u64 * ipg + idx + 1) as u32;
                f(ino, &slice[off..off + isz as usize], alloc);
            }
            if !step(Step::Done(n * bs)) {
                return true;
            }
            cb += n;
        }
    }
    false
}

fn mode_kind(mode: u16) -> Option<Kind> {
    match mode & S_IFMT {
        S_IFREG => Some(Kind::File),
        S_IFDIR => Some(Kind::Folder),
        _ => None,
    }
}

/// An inode image that shows a live regular file or folder.
fn alive_kind(raw: &[u8]) -> Option<Kind> {
    let kind = mode_kind(le16(raw, 0))?;
    (le16(raw, 0x1A) > 0 && le32(raw, 0x14) == 0).then_some(kind)
}

/// Whether the inode now in a slot is the same file as an older copy of it.
fn same_incarnation(cur: &[u8], cur_alloc: bool, old: &[u8]) -> bool {
    if !cur_alloc || alive_kind(cur).is_none() {
        return false;
    }
    if le16(cur, 0) & S_IFMT != le16(old, 0) & S_IFMT {
        return false;
    }
    let (cg, og) = (le32(cur, 0x64), le32(old, 0x64));
    cg == og && (cg != 0 || le32(cur, 0x0C) >= le32(old, 0x0C))
}

/// Whether the copy carries content (size, blocks or an extent entry).
fn copy_has_data(raw: &[u8]) -> bool {
    if le32(raw, 0x04) != 0 || le32(raw, 0x1C) != 0 {
        return true;
    }
    let flags = le32(raw, 0x20);
    if flags & 0x0008_0000 != 0 {
        return le16(raw, 0x28) == 0xF30A && le16(raw, 0x2A) > 0;
    }
    raw[0x28..0x64].iter().any(|&b| b != 0)
}

struct Scanner<'a> {
    fs: &'a Ext4Fs,
    jr: Option<JIndex>,
    alloc: Alloc,
    warnings: Vec<String>,
    step: Progress<'a>,
    cancelled: bool,
    rules: Rules,
}

impl Ext4Fs {
    /// Looks for deleted files and folders (see the module documentation).
    /// Nothing is written. `progress` is called as the scan advances and can
    /// stop it by answering `false`.
    pub fn undelete_scan(&self, progress: Progress<'_>) -> Result<Scan> {
        let mut sc = Scanner {
            fs: self,
            jr: None,
            alloc: Alloc::default(),
            warnings: Vec::new(),
            step: progress,
            cancelled: false,
            rules: Rules {
                inodes_count: self.sb.inodes_count.min(u64::from(u32::MAX)) as u32,
                first_ino: self.sb.first_ino.max(11),
                filetype: self.sb.features.incompat & INCOMPAT_FILETYPE != 0,
                raw_names: false,
            },
        };
        sc.run()
    }
}

impl Scanner<'_> {
    fn say(&mut self, s: Step) -> bool {
        if self.cancelled {
            return false;
        }
        if !(self.step)(s) {
            self.cancelled = true;
        }
        !self.cancelled
    }

    fn finish(&mut self, candidates: Vec<Candidate>) -> Scan {
        Scan {
            candidates,
            warnings: std::mem::take(&mut self.warnings),
            journal: self.jr.as_ref().map(|j| JournalInfo {
                transactions: j.transactions,
                fast_commit_records: j.fc.inodes.len() + j.fc.names.len(),
            }),
            cancelled: self.cancelled,
        }
    }

    fn run(&mut self) -> Result<Scan> {
        let fs = self.fs;
        let table_bytes = fs.groups.len() as u64
            * (fs.sb.inodes_per_group.div_ceil((fs.block_size / u64::from(fs.sb.inode_size)).max(1)))
            * fs.block_size;
        let journal_bytes = if fs.sb.has_journal && fs.sb.journal_inum != 0 {
            fs.read_inode(fs.sb.journal_inum).map_or(0, |i| i.size.min(1 << 32))
        } else {
            0
        };
        self.say(Step::Total(table_bytes * 2 + journal_bytes));
        // 1. The journal.
        self.say(Step::Phase(Phase::Journal));
        let opened = {
            let step = &mut *self.step;
            JIndex::open(fs, &mut |n| step(Step::Done(n)))
        };
        match opened {
            Ok(j) => self.jr = j,
            Err(e) => self.warnings.push(format!("journal not read: {e}")),
        }
        if self.jr.as_ref().is_some_and(|j| j.cancelled) {
            self.cancelled = true;
        }
        if fs.sb.has_journal && self.jr.is_none() && !self.cancelled {
            self.warnings.push("the journal could not be read".into());
        }
        if self.cancelled {
            return Ok(self.finish(Vec::new()));
        }
        let mut meta = std::mem::take(&mut self.alloc);
        meta.build_meta(fs, self.jr.as_ref());
        self.alloc = meta;
        // 2. The inode tables.
        self.say(Step::Phase(Phase::Tables));
        let mut raws = self.table_candidates();
        if self.cancelled {
            return Ok(self.finish(Vec::new()));
        }
        if let Some(jr) = self.jr.as_ref() {
            let more = journal_candidates(fs, jr, &mut *self.step, &mut self.cancelled);
            raws.extend(more);
        }
        if self.cancelled {
            return Ok(self.finish(Vec::new()));
        }
        // 3. What is left of each.
        let mut works: Vec<Work> = Vec::with_capacity(raws.len());
        for raw in raws {
            let w = analyze(fs, self.jr.as_ref(), raw);
            works.push(w);
        }
        if works.is_empty() {
            return Ok(self.finish(Vec::new()));
        }
        let wanted: HashSet<u32> = works.iter().map(|w| w.cand.ino).collect();
        // 4. Live inodes: blocks claimed by deleted files, names, folders.
        self.say(Step::Phase(Phase::Live));
        let ranges = merged(
            works
                .iter()
                .flat_map(|w| w.runs.iter().filter(|r| !r.uninit).map(|r| (r.phys, r.phys + r.len)))
                .collect(),
        );
        let mut names = self.live_pass(&wanted, &ranges);
        if self.cancelled {
            return Ok(self.finish(Vec::new()));
        }
        // 5. Judge, keep the best view of each file, settle conflicts.
        self.say(Step::Phase(Phase::Judging));
        for w in works.iter_mut() {
            judge(fs, &mut self.alloc, w);
        }
        let mut works = merge_by_inode(works);
        settle_conflicts(&mut works);
        for w in works.iter_mut() {
            judge(fs, &mut self.alloc, w);
        }
        // 6. Names.
        self.say(Step::Phase(Phase::Names));
        self.dead_dirs(&works, &wanted, &mut names);
        self.journal_dirs(&wanted, &mut names);
        if let Some(jr) = self.jr.as_ref() {
            for n in &jr.fc.names {
                let weight = if n.kind == FcKind::Unlink { EV_FC_UNLINK } else { EV_FC_LINK };
                names.add(
                    &wanted,
                    n.ino,
                    Ev {
                        parent: n.parent,
                        name: n.name.clone(),
                        ftype: 0,
                        weight,
                    },
                );
            }
        }
        if self.cancelled {
            return Ok(self.finish(Vec::new()));
        }
        let mut cands = assign_names(works, &names);
        cands.sort_by_key(|c| (c.ino, c.generation));
        for (i, c) in cands.iter_mut().enumerate() {
            c.id = i;
        }
        Ok(self.finish(cands))
    }

    /// Freed inodes of the tables that look like files or folders.
    fn table_candidates(&mut self) -> Vec<Raw> {
        let fs = self.fs;
        let first_ino = self.rules.first_ino;
        let mut out: Vec<Raw> = Vec::new();
        let mut full = false;
        let cancelled = walk_tables(fs, &mut *self.step, &mut self.warnings, &mut |ino, raw, alloc| {
            if ino < first_ino || alloc {
                return;
            }
            let mode = le16(raw, 0);
            if mode_kind(mode).is_none() {
                return;
            }
            if le32(raw, 0x14) == 0 && le16(raw, 0x1A) != 0 {
                return;
            }
            if out.len() >= MAX_CANDS {
                full = true;
                return;
            }
            out.push(Raw {
                inode: Inode::parse(raw.to_vec(), ino),
                origin: Origin::InodeTable,
                seq: None,
                alive: false,
            });
        });
        if cancelled {
            self.cancelled = true;
        }
        if full {
            self.warnings.push("more deleted inodes than the list can hold; the rest were left out".into());
        }
        out
    }

    /// One pass over the allocated inodes: blocks that live files hold and
    /// deleted ones claim, the names of folders and what they list.
    fn live_pass(&mut self, wanted: &HashSet<u32>, cand_ranges: &[(u64, u64)]) -> Names {
        let fs = self.fs;
        let jr = self.jr.as_ref();
        let first_ino = self.rules.first_ino;
        let rules = self.rules;
        let mut names = Names::default();
        let mut hits: Vec<(u64, u64)> = Vec::new();
        let cancelled = walk_tables(fs, &mut *self.step, &mut self.warnings, &mut |ino, raw, alloc| {
            if !alloc || (ino < first_ino && ino != 2) {
                return;
            }
            let Some(kind) = mode_kind(le16(raw, 0)) else {
                return;
            };
            let inode = Inode::parse(raw.to_vec(), ino);
            let mut note = |start: u64, len: u64| {
                let end = start + len;
                let mut i = cand_ranges.partition_point(|&(_, e)| e <= start);
                while i < cand_ranges.len() && cand_ranges[i].0 < end {
                    hits.push((start.max(cand_ranges[i].0), end.min(cand_ranges[i].1)));
                    i += 1;
                }
            };
            if inode.file_acl != 0 {
                note(inode.file_acl, 1);
            }
            if inode.flags & FLAG_INLINE != 0 {
                if kind == Kind::Folder {
                    inline_dir(fs, &inode, &rules, wanted, &mut names);
                }
                return;
            }
            let rd = Reader {
                fs,
                jr: None,
                cutoff: None,
            };
            let lay = map::resolve(&rd, &inode, &[]);
            for r in &lay.runs {
                note(r.phys, r.len);
            }
            for &t in &lay.tree {
                note(t, 1);
            }
            if kind == Kind::Folder {
                let raw_names = fs.is_encrypted(&inode);
                if raw_names {
                    let c = fs.fscrypt_cipher(&inode, CryptKind::Names).ok().map(|(_, c)| c);
                    names.ciphers.insert(ino, c);
                }
                let rules = Rules { raw_names, ..rules };
                let blocks = lay.runs.iter().filter(|r| !r.uninit).flat_map(|r| (0..r.len).map(move |i| r.phys + i));
                let mut buf = vec![0u8; fs.block_size as usize];
                let limit = inode.size.div_ceil(fs.block_size).min(1 << 22);
                for phys in blocks.take(limit as usize) {
                    if fs.read_phys_block(phys, &mut buf).is_err() {
                        continue;
                    }
                    if jr.is_some_and(|j| !j.snaps(phys).is_empty()) {
                        names.owner.insert(phys, ino);
                    }
                    let mut recs = Vec::new();
                    dir::scan_region(&buf, 0, buf.len(), &rules, &mut recs);
                    take_records(ino, &recs, wanted, &mut names, &rules);
                }
            }
        });
        if cancelled {
            self.cancelled = true;
        }
        self.alloc.hits = merged(hits);
        names
    }

    /// Names and `..` from the blocks of the deleted folders that can still
    /// be read.
    fn dead_dirs(&mut self, works: &[Work], wanted: &HashSet<u32>, names: &mut Names) {
        let fs = self.fs;
        let jr = self.jr.as_ref();
        let mut buf = vec![0u8; fs.block_size as usize];
        for w in works {
            let c = &w.cand;
            if c.kind != Kind::Folder || c.state == State::MetadataOnly {
                continue;
            }
            let raw_names = c.encrypted;
            if raw_names {
                let cipher = fs.fscrypt_cipher(&c.inode, CryptKind::Names).ok().map(|(_, c)| c);
                names.ciphers.insert(c.ino, cipher);
            }
            let rules = Rules { raw_names, ..self.rules };
            if c.inline.is_some() {
                inline_dir(fs, &c.inode, &rules, wanted, names);
                continue;
            }
            let mut left = MAX_DEAD_DIR_BLOCKS;
            for r in c.runs.iter().filter(|r| !r.lost && !r.uninit) {
                for i in 0..r.len {
                    if left == 0 {
                        break;
                    }
                    left -= 1;
                    let phys = r.phys + i;
                    if fs.read_phys_block(phys, &mut buf).is_err() {
                        continue;
                    }
                    if jr.is_some_and(|j| !j.snaps(phys).is_empty()) {
                        names.owner.insert(phys, c.ino);
                    }
                    if r.lblk + i == 0 {
                        if let Some((me, up)) = dir::dot_dot(&buf) {
                            if me == c.ino {
                                names.dotdot.insert(c.ino, up);
                            }
                        }
                    }
                    let mut recs = Vec::new();
                    dir::scan_region(&buf, 0, buf.len(), &rules, &mut recs);
                    take_records(c.ino, &recs, wanted, names, &rules);
                }
            }
        }
    }

    /// Names from older copies of directory blocks in the journal.
    fn journal_dirs(&mut self, wanted: &HashSet<u32>, names: &mut Names) {
        let fs = self.fs;
        let Some(jr) = self.jr.as_ref() else {
            return;
        };
        let mut targets: Vec<(u64, &[super::jrnl::Snap])> = jr
            .all()
            .filter(|&(t, _)| !in_ranges(&self.alloc.meta, t))
            .collect();
        targets.sort_by_key(|&(t, _)| t);
        let total: u64 = targets.iter().map(|(_, s)| s.len() as u64 * fs.block_size).sum();
        if !(self.step)(Step::Total(total)) {
            self.cancelled = true;
            return;
        }
        let mut since = 0u64;
        for (target, snaps) in targets {
            for s in snaps.iter().rev().take(8) {
                since += fs.block_size;
                if since >= (1 << 20) {
                    if !(self.step)(Step::Done(since)) {
                        self.cancelled = true;
                        return;
                    }
                    since = 0;
                }
                let Some(data) = jr.read(fs, s) else {
                    continue;
                };
                if !dir::looks_like_dir_block(&data) {
                    continue;
                }
                let parent = names
                    .owner
                    .get(&target)
                    .copied()
                    .or_else(|| dir::dot_dot(&data).map(|(me, _)| me))
                    .unwrap_or(0);
                let rules = Rules {
                    raw_names: names.ciphers.contains_key(&parent),
                    ..self.rules
                };
                let mut recs = Vec::new();
                dir::scan_region(&data, 0, data.len(), &rules, &mut recs);
                for r in recs {
                    if r.ino == 0 || r.name == b"." || r.name == b".." {
                        continue;
                    }
                    let weight = if r.dead { EV_OLD_SLACK } else { EV_OLD_LIVE };
                    names.add(
                        wanted,
                        r.ino,
                        Ev {
                            parent,
                            name: r.name,
                            ftype: r.ftype,
                            weight,
                        },
                    );
                }
            }
        }
        if since > 0 {
            let _ = (self.step)(Step::Done(since));
        }
    }
}

/// Files the records of a folder under their inodes (when wanted) and the
/// folders among them as links for path rebuilding.
fn take_records(dir_ino: u32, recs: &[DirRec], wanted: &HashSet<u32>, names: &mut Names, rules: &Rules) {
    for r in recs {
        if r.name == b"." || r.name == b".." {
            continue;
        }
        if r.ino == 0 {
            continue;
        }
        if !r.dead && (r.ftype == 2 || !rules.filetype) && names.links.len() < MAX_LINKS {
            names.links.entry(r.ino).or_insert((dir_ino, r.name.clone()));
        }
        let weight = if r.dead { EV_SLACK } else { EV_LIVE };
        names.add(
            wanted,
            r.ino,
            Ev {
                parent: dir_ino,
                name: r.name.clone(),
                ftype: r.ftype,
                weight,
            },
        );
    }
}

/// The entries of a folder whose content is in the inode.
fn inline_dir(fs: &Ext4Fs, inode: &Inode, rules: &Rules, wanted: &HashSet<u32>, names: &mut Names) {
    let Ok(all) = fs.inline_content(inode) else {
        return;
    };
    if all.len() < 8 {
        return;
    }
    let end = (inode.size as usize).clamp(4, all.len());
    let mut recs = Vec::new();
    for part in [&all[4..end.min(60)], &all[60.min(end)..end]] {
        let n = part.len() & !3;
        dir::scan_region(&part[..n], 0, n, rules, &mut recs);
    }
    take_records(inode.number, &recs, wanted, names, rules);
}

/// Older copies of inodes in the journal and the fast commit area: every
/// file that was alive in a copy and is not the same file now.
fn journal_candidates(
    fs: &Ext4Fs,
    jr: &JIndex,
    step: &mut dyn FnMut(Step) -> bool,
    cancelled: &mut bool,
) -> Vec<Raw> {
    let bs = fs.block_size;
    let isz = u64::from(fs.sb.inode_size);
    let ipg = fs.sb.inodes_per_group;
    let ipb = (bs / isz).max(1);
    let table_blocks = ipg.div_ceil(ipb);
    let first_ino = fs.sb.first_ino.max(11);
    let mut tables: Vec<(u64, u64, u64)> = fs
        .groups
        .iter()
        .enumerate()
        .map(|(g, gd)| (gd.inode_table, gd.inode_table + table_blocks, g as u64))
        .collect();
    tables.sort_unstable();
    let mut targets: Vec<(u64, u64, u64, &[super::jrnl::Snap])> = Vec::new();
    for (t, snaps) in jr.all() {
        let i = tables.partition_point(|&(s, _, _)| s <= t);
        if i == 0 || t >= tables[i - 1].1 {
            continue;
        }
        targets.push((t, tables[i - 1].0, tables[i - 1].2, snaps));
    }
    targets.sort_by_key(|x| x.0);
    let total: u64 = targets.iter().map(|x| x.3.len() as u64 * bs).sum();
    if !step(Step::Total(total)) {
        *cancelled = true;
        return Vec::new();
    }
    // The newest copy with content, and the newest without, of each file.
    let mut with_data: HashMap<(u32, u32), Raw> = HashMap::new();
    let mut empty: HashMap<(u32, u32), Raw> = HashMap::new();
    let mut bitmaps: HashMap<u64, Option<Vec<u8>>> = HashMap::new();
    let mut cur = vec![0u8; bs as usize];
    for (t, start, g, snaps) in targets {
        if fs.read_phys_block(t, &mut cur).is_err() {
            continue;
        }
        let bmp = bitmaps
            .entry(g)
            .or_insert_with(|| fs.read_group_inode_bitmap(g as u32).ok());
        if bmp.is_none() {
            continue;
        }
        let in_group = (t - start) * ipb;
        for s in snaps {
            if !step(Step::Done(bs)) {
                *cancelled = true;
                return Vec::new();
            }
            let Some(data) = jr.read(fs, s) else {
                continue;
            };
            for k in 0..ipb {
                let idx = in_group + k;
                if idx >= ipg {
                    break;
                }
                let off = (k * isz) as usize;
                let raw = &data[off..off + isz as usize];
                if alive_kind(raw).is_none() {
                    continue;
                }
                let ino = (g * ipg + idx + 1) as u32;
                if ino < first_ino {
                    continue;
                }
                let cur_alloc = bmp
                    .as_ref()
                    .is_some_and(|b| b.get((idx / 8) as usize).is_some_and(|v| v & (1 << (idx % 8)) != 0));
                if same_incarnation(&cur[off..off + isz as usize], cur_alloc, raw) {
                    continue;
                }
                let key = (ino, le32(raw, 0x64));
                let slot = if copy_has_data(raw) { &mut with_data } else { &mut empty };
                let newer = slot
                    .get(&key)
                    .is_none_or(|old| seq_cmp(s.seq, old.seq.unwrap_or(0)) != std::cmp::Ordering::Less);
                if newer {
                    slot.insert(
                        key,
                        Raw {
                            inode: Inode::parse(raw.to_vec(), ino),
                            origin: Origin::Journal,
                            seq: Some(s.seq),
                            alive: true,
                        },
                    );
                }
            }
        }
    }
    // The fast commit area is newer than any transaction of the log.
    for (ino, raw) in &jr.fc.inodes {
        let ino = *ino;
        if ino < first_ino || ino > fs.sb.inodes_count as u32 || raw.len() < 128 {
            continue;
        }
        let mut raw = raw.clone();
        raw.resize(isz as usize, 0);
        if alive_kind(&raw).is_none() {
            continue;
        }
        let Ok(g) = fs.group_of_ino(ino) else {
            continue;
        };
        let idx = (u64::from(ino) - 1) % ipg;
        let cur_alloc = fs
            .read_group_inode_bitmap(g)
            .map(|b| b.get((idx / 8) as usize).is_some_and(|v| v & (1 << (idx % 8)) != 0))
            .unwrap_or(false);
        let same = fs
            .read_inode(ino)
            .is_ok_and(|c| same_incarnation(&c.raw, cur_alloc, &raw));
        if same {
            continue;
        }
        let key = (ino, le32(&raw, 0x64));
        let slot = if copy_has_data(&raw) { &mut with_data } else { &mut empty };
        slot.insert(
            key,
            Raw {
                inode: Inode::parse(raw, ino),
                origin: Origin::FastCommit,
                seq: None,
                alive: true,
            },
        );
    }
    let mut out: Vec<Raw> = with_data.into_values().collect();
    for (k, v) in empty {
        if !out.iter().any(|r| (r.inode.number, le32(&r.inode.raw, 0x64)) == k) {
            out.push(v);
        }
    }
    out
}

/// Works out what is left of one inode: where its blocks were and how big
/// the file was.
fn analyze(fs: &Ext4Fs, jr: Option<&JIndex>, raw: Raw) -> Work {
    let inode = raw.inode;
    let bs = fs.block_size;
    let kind = mode_kind(inode.mode).unwrap_or(Kind::File);
    let extra: &[(u64, u64, u64, bool)] = jr
        .and_then(|j| j.fc.ranges.get(&inode.number))
        .map_or(&[], Vec::as_slice);
    let rd = Reader {
        fs,
        jr,
        cutoff: if raw.origin == Origin::Journal { raw.seq } else { None },
    };
    let layout = if inode.flags & FLAG_INLINE != 0 {
        map::Layout::default()
    } else {
        map::resolve(&rd, &inode, extra)
    };
    let mut notes = 0u32;
    let init_end = layout
        .runs
        .iter()
        .filter(|r| !r.uninit)
        .map(|r| (r.lblk + r.len).saturating_mul(bs))
        .max();
    let (size, estimated) = if inode.size > 0 && inode.size <= MAX_SIZE {
        (inode.size, false)
    } else if let Some(e) = init_end {
        (e, true)
    } else {
        (0, false)
    };
    if estimated {
        notes |= NOTE_SIZE_ESTIMATED;
    }
    if layout.remnants {
        notes |= NOTE_REMNANTS;
    }
    if layout.incomplete {
        notes |= NOTE_INCOMPLETE;
    }
    let mut inline = None;
    if inode.flags & FLAG_INLINE != 0 {
        if let Ok(all) = fs.inline_content(&inode) {
            if size > 0 && size as usize <= all.len() {
                inline = Some(all[..size as usize].to_vec());
            }
        }
    }
    // The block count of the inode against what the pointers led to.
    let huge = inode.flags & 0x0004_0000 != 0;
    let units = if huge { inode.blocks_512 } else { inode.blocks_512 / (bs / 512) };
    let expected = units.saturating_sub(u64::from(inode.file_acl != 0));
    let have: u64 = layout.runs.iter().map(|r| r.len).sum::<u64>() + layout.tree.len() as u64;
    let checkable = expected > 0 && fs.ratio == 1 && inline.is_none();
    let missing = if checkable { expected.saturating_sub(have) } else { 0 };
    let verified = checkable && missing == 0 && !layout.incomplete;
    if !verified && inline.is_none() {
        notes |= NOTE_UNVERIFIED;
    }
    let encrypted = inode.flags & FLAG_ENCRYPT != 0 && fs.has_fscrypt();
    if encrypted && fs.fscrypt_cipher(&inode, CryptKind::Contents).is_err() {
        notes |= NOTE_CIPHERTEXT;
    }
    let r = &inode.raw;
    let cand = Candidate {
        id: 0,
        ino: inode.number,
        generation: le32(r, 0x64),
        origin: raw.origin,
        kind,
        name: placeholder_name(inode.number),
        name_known: false,
        parent: 0,
        dir: None,
        size,
        mode: inode.mode,
        uid: u32::from(le16(r, 0x02)) | (u32::from(le16(r, 0x78)) << 16),
        gid: u32::from(le16(r, 0x18)) | (u32::from(le16(r, 0x7A)) << 16),
        atime: inode.atime,
        mtime: inode.mtime,
        ctime: inode.ctime,
        dtime: if inode.dtime >= 0x1000_0000 { inode.dtime } else { 0 },
        state: State::MetadataOnly,
        confidence: 0,
        notes,
        blocks_total: 0,
        blocks_lost: 0,
        encrypted,
        runs: Vec::new(),
        inline,
        inode,
    };
    Work {
        cand,
        runs: layout.runs,
        missing,
        verified,
        incomplete: layout.incomplete,
        alive: raw.alive,
        lost: Vec::new(),
    }
}

/// Splits the runs of `w` into the blocks that can be read and those that
/// something took, and sets the state and the confidence.
fn judge(fs: &Ext4Fs, alloc: &mut Alloc, w: &mut Work) {
    let bs = fs.block_size;
    let size_blocks = w.cand.size.div_ceil(bs);
    let mut runs: Vec<Run> = Vec::new();
    let (mut total, mut lost) = (0u64, 0u64);
    let piece = |runs: &mut Vec<Run>, r: &Run, from: u64, to: u64, taken: bool| {
        if to > from {
            runs.push(Run {
                lblk: r.lblk + from,
                phys: r.phys + from,
                len: to - from,
                uninit: false,
                lost: taken,
            });
        }
    };
    for r in &w.runs {
        if r.lblk >= size_blocks {
            continue;
        }
        let len = r.len.min(size_blocks - r.lblk);
        if r.uninit {
            runs.push(Run { len, ..*r });
            continue;
        }
        total += len;
        let mut from = 0u64;
        let mut state = alloc.taken(fs, r.phys) || in_ranges(&w.lost, r.phys);
        for i in 1..len {
            let t = alloc.taken(fs, r.phys + i) || in_ranges(&w.lost, r.phys + i);
            if t != state {
                piece(&mut runs, r, from, i, state);
                if state {
                    lost += i - from;
                }
                from = i;
                state = t;
            }
        }
        piece(&mut runs, r, from, len, state);
        if state {
            lost += len - from;
        }
    }
    let c = &mut w.cand;
    c.blocks_total = total;
    c.blocks_lost = lost + w.missing;
    c.runs = runs;
    if w.lost.is_empty() {
        c.notes &= !NOTE_CONFLICT;
    } else if lost > 0 {
        c.notes |= NOTE_CONFLICT;
    }
    let all_gone = total > 0 && lost + w.missing >= total;
    c.state = if c.inline.is_some() {
        State::Recoverable
    } else if total == 0 {
        // A copy that showed a live file with nothing in it is an empty file;
        // an emptied inode is no proof of it.
        if w.alive && !w.incomplete && w.missing == 0 && (c.size == 0 || w.verified || c.inode.blocks_512 == 0) {
            State::Recoverable
        } else {
            State::MetadataOnly
        }
    } else if all_gone {
        State::MetadataOnly
    } else if lost > 0 || w.missing > 0 || w.incomplete {
        State::Partial
    } else {
        State::Recoverable
    };
    c.confidence = match c.state {
        State::Recoverable => {
            let mut v = 100i32;
            if c.notes & NOTE_UNVERIFIED != 0 {
                v -= 15;
            }
            if c.notes & NOTE_SIZE_ESTIMATED != 0 {
                v -= 10;
            }
            if c.notes & NOTE_REMNANTS != 0 {
                v -= 5;
            }
            if c.origin != Origin::InodeTable {
                v -= 5;
            }
            v.clamp(50, 100) as u8
        }
        State::Partial => {
            let good = total.saturating_sub(lost + w.missing);
            ((good * 60 / total.max(1)) as i64).clamp(1, 59) as u8
        }
        State::MetadataOnly => 0,
    };
}

fn rank(s: State) -> u8 {
    match s {
        State::Recoverable => 2,
        State::Partial => 1,
        State::MetadataOnly => 0,
    }
}

/// One candidate per file: when the table and the journal both describe the
/// same inode and generation, the one that gives more is kept.
fn merge_by_inode(works: Vec<Work>) -> Vec<Work> {
    let mut best: HashMap<(u32, u32), Work> = HashMap::new();
    for w in works {
        let key = (w.cand.ino, w.cand.generation);
        match best.remove(&key) {
            None => {
                best.insert(key, w);
            }
            Some(old) => {
                let better = (rank(w.cand.state), w.cand.confidence) > (rank(old.cand.state), old.cand.confidence);
                let (mut win, lose) = if better { (w, old) } else { (old, w) };
                if win.cand.dtime == 0 {
                    win.cand.dtime = lose.cand.dtime;
                }
                best.insert(key, win);
            }
        }
    }
    best.into_values().collect()
}

/// When two deleted files claim the same block, the one deleted later may
/// have written it after the other was gone: the older one loses the blocks
/// (both, when the order is not known).
fn settle_conflicts(works: &mut [Work]) {
    let t_end = |c: &Candidate| if c.dtime != 0 { c.dtime } else { c.ctime.max(c.mtime) };
    let mut spans: Vec<(u64, u64, usize)> = Vec::new();
    for (i, w) in works.iter().enumerate() {
        for r in w.cand.runs.iter().filter(|r| !r.uninit && !r.lost) {
            spans.push((r.phys, r.phys + r.len, i));
        }
    }
    spans.sort_unstable();
    let mut active: Vec<(u64, u64, usize)> = Vec::new();
    let mut lost: Vec<Vec<(u64, u64)>> = vec![Vec::new(); works.len()];
    for (s, e, i) in spans {
        active.retain(|&(_, ae, _)| ae > s);
        for &(as_, ae, j) in &active {
            if j == i {
                continue;
            }
            let (from, to) = (s.max(as_), e.min(ae));
            if from >= to {
                continue;
            }
            let (ti, tj) = (t_end(&works[i].cand), t_end(&works[j].cand));
            let known = ti != 0 && tj != 0 && ti != tj;
            if !known || ti < tj {
                lost[i].push((from, to));
            }
            if !known || tj < ti {
                lost[j].push((from, to));
            }
        }
        active.push((s, e, i));
    }
    for (w, l) in works.iter_mut().zip(lost) {
        w.lost = merged(l);
    }
}

/// Chooses the best name seen for each candidate and rebuilds the folders
/// above it.
fn assign_names(works: Vec<Work>, names: &Names) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = works.into_iter().map(|w| w.cand).collect();
    // Name and parent of every candidate.
    let mut chosen: Vec<Option<(u32, Vec<u8>)>> = Vec::with_capacity(out.len());
    for c in out.iter_mut() {
        let wanted_type = match c.kind {
            Kind::File => 1u8,
            Kind::Folder => 2u8,
        };
        let pick = names.ev.get(&c.ino).and_then(|list| {
            list.iter()
                .enumerate()
                .filter(|(_, e)| {
                    // A live entry names whatever holds the number now: only
                    // a freed inode is what it names.
                    (e.ftype == 0 || e.ftype == wanted_type)
                        && e.parent != c.ino
                        && !(e.weight == EV_LIVE && c.origin != Origin::InodeTable)
                })
                .max_by_key(|(i, e)| (e.weight, *i))
                .map(|(_, e)| e)
        });
        match pick {
            Some(e) => {
                c.name = names.show(e.parent, &e.name);
                c.name_known = true;
                c.parent = e.parent;
                chosen.push(Some((e.parent, e.name.clone())));
            }
            None => {
                if c.kind == Kind::Folder {
                    c.parent = names.dotdot.get(&c.ino).copied().unwrap_or(0);
                }
                chosen.push(None);
            }
        }
    }
    // Deleted folders as links, for the paths that pass through them.
    let mut dead: HashMap<u32, (u32, Vec<u8>)> = HashMap::new();
    for (c, ch) in out.iter().zip(&chosen) {
        if c.kind != Kind::Folder {
            continue;
        }
        match ch {
            Some((p, raw)) => {
                dead.insert(c.ino, (*p, raw.clone()));
            }
            None if c.parent != 0 => {
                dead.insert(c.ino, (c.parent, placeholder_name(c.ino).into_bytes()));
            }
            None => {}
        }
    }
    for c in out.iter_mut() {
        if c.parent != 0 {
            c.dir = path_of(c.parent, &names.links, &dead, names, 0);
        }
    }
    out
}

fn path_of(
    dir: u32,
    live: &HashMap<u32, (u32, Vec<u8>)>,
    dead: &HashMap<u32, (u32, Vec<u8>)>,
    names: &Names,
    depth: u32,
) -> Option<String> {
    if dir == 2 {
        return Some(String::new());
    }
    if depth > 64 {
        return None;
    }
    let (parent, raw) = live.get(&dir).or_else(|| dead.get(&dir))?;
    let up = path_of(*parent, live, dead, names, depth + 1)?;
    Some(format!("{up}/{}", names.show(*parent, raw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_helpers() {
        let m = merged(vec![(10, 20), (15, 30), (40, 41), (30, 35)]);
        assert_eq!(m, vec![(10, 35), (40, 41)]);
        assert!(in_ranges(&m, 10));
        assert!(in_ranges(&m, 34));
        assert!(!in_ranges(&m, 35));
        assert!(in_ranges(&m, 40));
        assert!(!in_ranges(&m, 9));
    }

    #[test]
    fn same_inode_tests() {
        let mut live = vec![0u8; 256];
        live[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
        live[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
        live[0x64..0x68].copy_from_slice(&7u32.to_le_bytes());
        let old = live.clone();
        assert!(same_incarnation(&live, true, &old));
        assert!(!same_incarnation(&live, false, &old));
        let mut other = live.clone();
        other[0x64..0x68].copy_from_slice(&8u32.to_le_bytes());
        assert!(!same_incarnation(&other, true, &old));
    }
}
