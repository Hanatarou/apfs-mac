//! fs_hfs_write — writing classic HFS: operations on the in-memory catalog
//! and extents records, then one commit that writes new copies of both
//! trees in free blocks and flips the master directory block.

use std::collections::HashSet;
use std::io::Read;

use super::*;

const NODE: usize = 512;

impl Hfs {
    // ---- the volume bitmap -------------------------------------------

    fn used(&self, n: u32) -> bool {
        self.bitmap[n as usize / 8] & (0x80 >> (n % 8)) != 0
    }

    fn set_used(&mut self, n: u32, on: bool) {
        let m = 0x80u8 >> (n % 8);
        if on {
            self.bitmap[n as usize / 8] |= m;
        } else {
            self.bitmap[n as usize / 8] &= !m;
        }
    }

    /// Takes `n` blocks as few extents as the free space allows (at most
    /// `max_ext` when given, each extent at most 65535 blocks).
    pub(crate) fn alloc(&mut self, n: u32, max_ext: usize) -> Result<Vec<(u32, u32)>> {
        let total = self.mdb.alloc_blocks();
        // The free runs.
        let mut runs: Vec<(u32, u32)> = Vec::new();
        let mut b = 0;
        while b < total {
            if self.used(b) {
                b += 1;
                continue;
            }
            let s = b;
            while b < total && !self.used(b) {
                b += 1;
            }
            runs.push((s, b - s));
        }
        let free: u32 = runs.iter().map(|r| r.1).sum();
        if free < n {
            return Err(FsError::WriteRefused("hfs: not enough free space on the volume".into()));
        }
        let mut out: Vec<(u32, u32)> = Vec::new();
        // A run that holds everything, else the biggest runs first.
        if let Some(r) = runs.iter().find(|r| r.1 >= n) {
            out.push((r.0, n));
        } else {
            let mut left = n;
            runs.sort_by(|a, b| b.1.cmp(&a.1));
            for r in runs {
                if left == 0 {
                    break;
                }
                let take = r.1.min(left);
                out.push((r.0, take));
                left -= take;
            }
        }
        // Extents are at most 65535 blocks.
        let mut split = Vec::new();
        for (s, c) in out {
            let mut s = s;
            let mut c = c;
            while c > 0 {
                let t = c.min(0xFFFF);
                split.push((s, t));
                s += t;
                c -= t;
            }
        }
        out = split;
        if out.len() > max_ext {
            return Err(FsError::WriteRefused("hfs: the free space is too fragmented for this".into()));
        }
        for &(s, c) in &out {
            for k in s..s + c {
                self.set_used(k, true);
            }
        }
        Ok(out)
    }

    fn write_extents(&self, exts: &[(u32, u32)], data: &[u8]) -> Result<()> {
        let bs = self.mdb.block_size() as usize;
        let mut at = 0usize;
        for &(s, c) in exts {
            let len = c as usize * bs;
            let end = (at + len).min(data.len());
            if at >= end {
                break;
            }
            write_all(&*self.src, self.block_pos(s), &data[at..end])?;
            at += len;
        }
        Ok(())
    }

    // ---- forks ---------------------------------------------------------

    /// Drops the overflow records of a fork and returns all its extents.
    fn drop_fork(&mut self, id: u32, rsrc: bool, f: &Fork) -> Vec<(u32, u32)> {
        let all = self.fork_extents(id, rsrc, f);
        let fork = if rsrc { 0xFF } else { 0 };
        self.ext.retain(|(k, _)| !(k.file == id && k.fork == fork));
        all
    }

    /// Stores `len` bytes from `data` as a new fork; returns the extents for
    /// the record. The overflow records are added.
    fn store_fork(&mut self, id: u32, rsrc: bool, len: u64, data: &mut dyn Read) -> Result<Fork> {
        if len > u32::MAX as u64 / 2 {
            return Err(FsError::WriteRefused("hfs: a fork takes at most 2 GiB".into()));
        }
        let bs = self.mdb.block_size() as u64;
        let nb = len.div_ceil(bs) as u32;
        let mut f = Fork { len: len as u32, blocks: nb, ext: [(0, 0); 3] };
        if nb == 0 {
            return Ok(f);
        }
        let exts = self.alloc(nb, usize::MAX)?;
        let mut left = len;
        let mut buf = vec![0u8; (1 << 20).min(nb as usize * bs as usize)];
        for &(s, c) in &exts {
            let mut at = self.block_pos(s);
            let mut run = c as u64 * bs;
            while run > 0 && left > 0 {
                let n = (buf.len() as u64).min(run).min(left) as usize;
                data.read_exact(&mut buf[..n])?;
                write_all(&*self.src, at, &buf[..n])?;
                at += n as u64;
                run -= n as u64;
                left -= n as u64;
            }
            // The rest of the last block is cleared.
            if run > 0 {
                let zeros = vec![0u8; run.min(1 << 16) as usize];
                while run > 0 {
                    let k = run.min(zeros.len() as u64) as usize;
                    write_all(&*self.src, at, &zeros[..k])?;
                    at += k as u64;
                    run -= k as u64;
                }
            }
        }
        let fork = if rsrc { 0xFF } else { 0 };
        let mut have = 0u32;
        for (i, ch) in exts.chunks(3).enumerate() {
            let mut e: Ext3 = [(0, 0); 3];
            for (k, &(s, c)) in ch.iter().enumerate() {
                e[k] = (s as u16, c as u16);
            }
            if i == 0 {
                f.ext = e;
            } else {
                let key = XKey { file: id, fork, start: have as u16 };
                let at = self.ext.partition_point(|(k, _)| *k < key);
                self.ext.insert(at, (key, e));
            }
            have += ch.iter().map(|x| x.1).sum::<u32>();
        }
        Ok(f)
    }

    fn put_fork(&self, rec: &mut [u8], rsrc: bool, f: &Fork) {
        let bs = self.mdb.block_size();
        if rsrc {
            put32(rec, 36, f.len);
            put32(rec, 40, f.blocks * bs);
            ext3_put(&mut rec[86..98], &f.ext);
        } else {
            put32(rec, 26, f.len);
            put32(rec, 30, f.blocks * bs);
            ext3_put(&mut rec[74..86], &f.ext);
        }
    }

    fn now(&self) -> u32 {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        (t + MAC_EPOCH) as u32
    }

    fn new_id(&mut self) -> Result<u32> {
        // The field of the volume can be stale (the Linux driver leaves it
        // behind); never hand out an id that is in use.
        let used = self
            .cat
            .iter()
            .map(|(k, r)| match r[0] {
                1 => be32(r, 6),
                2 => be32(r, 20),
                _ => k.parent,
            })
            .max()
            .unwrap_or(0);
        let id = self.mdb.next_id().max(used + 1).max(16);
        if id == u32::MAX {
            return Err(FsError::WriteRefused("hfs: no catalog node ids left".into()));
        }
        put32(&mut self.mdb.raw, 30, id + 1);
        Ok(id)
    }

    fn insert(&mut self, k: CKey, rec: Vec<u8>) {
        let at = self.cat.partition_point(|(x, _)| *x < k);
        self.cat.insert(at, (k, rec));
    }

    fn thread_rec(kind: u8, parent: u32, name: &[u8]) -> Vec<u8> {
        let mut t = vec![0u8; THREAD_LEN];
        t[0] = kind;
        put32(&mut t, 10, parent);
        t[14] = name.len() as u8;
        t[15..15 + name.len()].copy_from_slice(name);
        t
    }

    /// The parent folder of `path` (its id and record index) and the name.
    fn parent_of(&self, path: &str) -> Result<(u32, Vec<u8>)> {
        let mut comps = split_path(path)?;
        let name = comps
            .pop()
            .ok_or_else(|| FsError::WriteRefused("hfs: the root folder cannot be changed".into()))?;
        let dir = format!("/{}", comps.join("/"));
        let (i, _) = self.resolve(&dir)?;
        if self.cat[i].1[0] != 1 {
            return Err(FsError::NotADirectory(dir));
        }
        Ok((be32(&self.cat[i].1, 6), string_to_mac(&name)?))
    }

    /// Runs one change as a unit: the changes are made in memory (and the
    /// new data in free blocks), then committed; on an error the volume is
    /// read again from the medium.
    fn txn(
        &mut self,
        f: impl FnOnce(&mut Hfs, &mut Vec<(u32, u32)>) -> Result<()>,
    ) -> Result<()> {
        let mut freed = Vec::new();
        let r = f(self, &mut freed).and_then(|()| self.commit(&freed));
        if r.is_err() {
            let _ = self.reload();
        }
        r
    }

    // ---- operations ----------------------------------------------------

    pub(crate) fn w_write_from(&mut self, path: &str, len: u64, data: &mut dyn Read) -> Result<()> {
        let (parent, name) = self.parent_of(path)?;
        let key = CKey::new(parent, &name);
        self.txn(|h, freed| {
            let now = h.now();
            match h.find(&key) {
                Some(i) => {
                    if h.cat[i].1[0] != 2 {
                        return Err(FsError::NotAFile(path.into()));
                    }
                    let mut rec = h.cat[i].1.clone();
                    let id = be32(&rec, 20);
                    let old = file_fork(&rec, false, h.mdb.block_size());
                    freed.extend(h.drop_fork(id, false, &old));
                    let f = h.store_fork(id, false, len, data)?;
                    h.put_fork(&mut rec, false, &f);
                    put32(&mut rec, 48, now);
                    let i = h.find(&key).expect("still there");
                    h.cat[i].1 = rec;
                }
                None => {
                    let id = h.new_id()?;
                    let mut rec = vec![0u8; FILE_LEN];
                    rec[0] = 2;
                    put32(&mut rec, 20, id);
                    put32(&mut rec, 44, now);
                    put32(&mut rec, 48, now);
                    let f = h.store_fork(id, false, len, data)?;
                    h.put_fork(&mut rec, false, &f);
                    h.insert(key.clone(), rec);
                }
            }
            h.touch(parent, now);
            Ok(())
        })
    }

    pub(crate) fn w_make_dir(&mut self, path: &str) -> Result<()> {
        let (parent, name) = self.parent_of(path)?;
        let key = CKey::new(parent, &name);
        if self.find(&key).is_some() {
            return Err(FsError::WriteRefused(format!("'{}' already exists", mac_to_string(&name))));
        }
        self.txn(|h, _| {
            let now = h.now();
            let id = h.new_id()?;
            let mut rec = vec![0u8; DIR_LEN];
            rec[0] = 1;
            put32(&mut rec, 6, id);
            put32(&mut rec, 10, now);
            put32(&mut rec, 14, now);
            h.insert(key.clone(), rec);
            h.insert(CKey::new(id, &[]), Hfs::thread_rec(3, parent, &name));
            h.touch(parent, now);
            Ok(())
        })
    }

    /// Sets the modification date of a folder record.
    fn touch(&mut self, dir: u32, now: u32) {
        // The folder record is found through its thread.
        if let Some(t) = self.find(&CKey::new(dir, &[])) {
            let (p, n) = (be32(&self.cat[t].1, 10), self.cat[t].1[15..15 + self.cat[t].1[14] as usize].to_vec());
            if let Some(i) = self.find(&CKey::new(p, &n)) {
                put32(&mut self.cat[i].1, 14, now);
            }
        }
    }

    fn remove_entry(&mut self, i: usize, freed: &mut Vec<(u32, u32)>) {
        let (_, rec) = self.cat.remove(i);
        match rec[0] {
            2 => {
                let id = be32(&rec, 20);
                let bs = self.mdb.block_size();
                for rsrc in [false, true] {
                    let f = file_fork(&rec, rsrc, bs);
                    freed.extend(self.drop_fork(id, rsrc, &f));
                }
                if rec[2] & 2 != 0 {
                    if let Some(t) = self.find(&CKey::new(id, &[])) {
                        self.cat.remove(t);
                    }
                }
            }
            1 => {
                let id = be32(&rec, 6);
                if let Some(t) = self.find(&CKey::new(id, &[])) {
                    self.cat.remove(t);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn w_delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        let (i, parent) = self.resolve(path)?;
        if parent == ROOT_PARENT {
            return Err(FsError::WriteRefused("hfs: the root folder cannot be deleted".into()));
        }
        let rec = self.cat[i].1.clone();
        if rec[0] == 1 && !recursive && !self.children(be32(&rec, 6)).is_empty() {
            return Err(FsError::WriteRefused("hfs: the folder is not empty".into()));
        }
        let key = self.cat[i].0.clone();
        self.txn(|h, freed| {
            // Everything under a folder first.
            if rec[0] == 1 {
                let mut stack = vec![be32(&rec, 6)];
                let mut dirs: Vec<u32> = Vec::new();
                let mut seen: HashSet<u32> = HashSet::new();
                while let Some(d) = stack.pop() {
                    if !seen.insert(d) {
                        return Err(FsError::Corrupt("hfs: the folder tree has a loop".into()));
                    }
                    for c in h.children(d) {
                        if h.cat[c].1[0] == 1 {
                            stack.push(be32(&h.cat[c].1, 6));
                        }
                    }
                    dirs.push(d);
                }
                for d in dirs {
                    let mut kids = h.children(d);
                    kids.reverse();
                    for c in kids {
                        h.remove_entry(c, freed);
                    }
                }
            }
            let i = h.find(&key).ok_or_else(|| FsError::Corrupt("hfs: lost the entry".into()))?;
            h.remove_entry(i, freed);
            let now = h.now();
            h.touch(parent, now);
            Ok(())
        })
    }

    pub(crate) fn w_rename(&mut self, from: &str, to: &str, over: bool) -> Result<()> {
        let (i, from_parent) = self.resolve(from)?;
        if from_parent == ROOT_PARENT {
            return Err(FsError::WriteRefused("hfs: the root folder cannot be renamed".into()));
        }
        let (to_parent, to_name) = self.parent_of(to)?;
        let src_key = self.cat[i].0.clone();
        let rec = self.cat[i].1.clone();
        let dst_key = CKey::new(to_parent, &to_name);
        if rec[0] == 1 {
            // Not into itself or below.
            let id = be32(&rec, 6);
            let mut at = to_parent;
            for step in 0.. {
                if step > 4096 {
                    return Err(FsError::Corrupt("hfs: the folder tree has a loop".into()));
                }
                if at == id {
                    return Err(FsError::WriteRefused("hfs: a folder cannot be moved into itself".into()));
                }
                if at <= ROOT_DIR {
                    break;
                }
                match self.find(&CKey::new(at, &[])) {
                    Some(t) => at = be32(&self.cat[t].1, 10),
                    None => break,
                }
            }
        }
        if src_key == dst_key {
            return Ok(());
        }
        let existing = self.find(&dst_key);
        if let Some(d) = existing {
            // The same entry under another spelling is a plain rename.
            if src_key.cmp(&dst_key) != Ordering::Equal {
                if !over {
                    return Err(FsError::WriteRefused(format!("'{}' already exists", mac_to_string(&to_name))));
                }
                if self.cat[d].1[0] != 2 || rec[0] != 2 {
                    return Err(FsError::WriteRefused("hfs: only a file can replace a file".into()));
                }
            }
        }
        self.txn(|h, freed| {
            let now = h.now();
            if let Some(d) = h.find(&dst_key) {
                if h.cat[d].0.cmp(&src_key) != Ordering::Equal {
                    h.remove_entry(d, freed);
                }
            }
            let i = h.find(&src_key).ok_or_else(|| FsError::Corrupt("hfs: lost the entry".into()))?;
            let (_, r) = h.cat.remove(i);
            let id = if r[0] == 1 { be32(&r, 6) } else { be32(&r, 20) };
            h.insert(dst_key.clone(), r.clone());
            let thread = r[0] == 1 || r[2] & 2 != 0;
            if thread {
                if let Some(t) = h.find(&CKey::new(id, &[])) {
                    put32(&mut h.cat[t].1, 10, to_parent);
                    let n = &dst_key.name;
                    h.cat[t].1[14] = n.len() as u8;
                    h.cat[t].1[15..46].fill(0);
                    h.cat[t].1[15..15 + n.len()].copy_from_slice(n);
                }
            }
            h.touch(from_parent, now);
            h.touch(to_parent, now);
            Ok(())
        })
    }

    pub(crate) fn w_set_locked(&mut self, path: &str, lock: bool) -> Result<()> {
        let (i, _) = self.resolve(path)?;
        if self.cat[i].1[0] != 2 {
            return Err(FsError::WriteRefused("hfs: only a file can be locked".into()));
        }
        let key = self.cat[i].0.clone();
        self.txn(|h, _| {
            let i = h.find(&key).expect("still there");
            if lock {
                h.cat[i].1[2] |= 1;
            } else {
                h.cat[i].1[2] &= !1;
            }
            Ok(())
        })
    }

    pub(crate) fn w_set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let (i, _) = self.resolve(path)?;
        let key = self.cat[i].0.clone();
        let kind = self.cat[i].1[0];
        match name {
            "com.apple.FinderInfo" => {
                let v = match value {
                    Some(v) if v.len() == 32 => v.to_vec(),
                    Some(_) => return Err(FsError::WriteRefused("hfs: the Finder info is 32 bytes".into())),
                    None => vec![0u8; 32],
                };
                self.txn(|h, _| {
                    let i = h.find(&key).expect("still there");
                    let r = &mut h.cat[i].1;
                    if kind == 1 {
                        r[22..54].copy_from_slice(&v);
                    } else {
                        r[4..20].copy_from_slice(&v[..16]);
                        r[56..72].copy_from_slice(&v[16..]);
                    }
                    Ok(())
                })
            }
            "com.apple.ResourceFork" => {
                if kind != 2 {
                    return Err(FsError::WriteRefused("hfs: only a file has a resource fork".into()));
                }
                let v = value.unwrap_or(&[]).to_vec();
                self.txn(|h, freed| {
                    let i = h.find(&key).expect("still there");
                    let mut rec = h.cat[i].1.clone();
                    let id = be32(&rec, 20);
                    let old = file_fork(&rec, true, h.mdb.block_size());
                    freed.extend(h.drop_fork(id, true, &old));
                    let mut r: &[u8] = &v;
                    let f = h.store_fork(id, true, v.len() as u64, &mut r)?;
                    h.put_fork(&mut rec, true, &f);
                    let i = h.find(&key).expect("still there");
                    h.cat[i].1 = rec;
                    Ok(())
                })
            }
            _ => Err(FsError::WriteRefused(format!("hfs: no attribute named '{name}' on classic HFS"))),
        }
    }

    // ---- leaks ---------------------------------------------------------

    /// Every block some structure of the volume uses.
    fn referenced(&self) -> HashSet<u32> {
        let bs = self.mdb.block_size();
        let mut s = HashSet::new();
        let mut add = |v: Vec<(u32, u32)>| {
            for (a, c) in v {
                for b in a..a + c {
                    s.insert(b);
                }
            }
        };
        let ext_exts: Vec<(u32, u32)> = ext3_parse(&self.mdb.raw[134..146])
            .iter()
            .filter(|e| e.1 > 0)
            .map(|e| (e.0 as u32, e.1 as u32))
            .collect();
        add(ext_exts);
        let cat_size = be32(&self.mdb.raw, 146);
        let cat = Fork { len: cat_size, blocks: cat_size / bs, ext: ext3_parse(&self.mdb.raw[150..162]) };
        add(self.fork_extents(CAT_ID, false, &cat));
        for (k, e) in &self.ext {
            if k.file <= 5 && k.file != CAT_ID && k.file != EXT_ID {
                // The bad block file keeps its blocks.
                add(e.iter().filter(|x| x.1 > 0).map(|x| (x.0 as u32, x.1 as u32)).collect());
            }
        }
        for (_, r) in &self.cat {
            if r[0] == 2 {
                let id = be32(r, 20);
                for rsrc in [false, true] {
                    let f = file_fork(r, rsrc, bs);
                    add(self.fork_extents(id, rsrc, &f));
                }
            }
        }
        s
    }

    /// Blocks marked used that nothing uses (left by a cut between the
    /// commit and the freeing) go back to the free space.
    pub(crate) fn give_back_leaks(&mut self) -> Result<()> {
        let refd = self.referenced();
        let total = self.mdb.alloc_blocks();
        let mut leaks = Vec::new();
        for b in 0..total {
            let used = self.used(b);
            let wanted = refd.contains(&b);
            if wanted && !used {
                self.refusal = Some("the volume bitmap lacks blocks that files use; run fsck.hfs first".into());
                return Ok(());
            }
            if used && !wanted {
                leaks.push(b);
            }
        }
        let free = total - refd.len() as u32;
        if leaks.is_empty() && free == self.mdb.free_blocks() {
            return Ok(());
        }
        // Unreferenced but marked: could be blocks the volume sets aside
        // (a bad block list, a boot area); only the ones nothing refers to
        // and the free count disagree on are taken back when it is safe.
        for b in &leaks {
            self.set_used(*b, false);
        }
        self.write_bitmap()?;
        put16(&mut self.mdb.raw, 34, free as u16);
        self.write_mdb()?;
        Ok(())
    }

    // ---- commit --------------------------------------------------------

    fn write_bitmap(&self) -> Result<()> {
        write_all(&*self.src, self.base + self.mdb.bitmap_sector() * SEC, &self.bitmap)?;
        Ok(())
    }

    fn write_mdb(&self) -> Result<()> {
        write_all(&*self.src, self.base + 1024, &self.mdb.raw)?;
        // The alternate copy sits in the second to last sector.
        if self.base == 0 {
            if let Ok(size) = self.src.size() {
                let alt = (size / SEC).saturating_sub(2) * SEC;
                let mut head = [0u8; 2];
                if alt > 1024 && read_exact(&*self.src, alt, &mut head).is_ok() && &head == b"BD" {
                    write_all(&*self.src, alt, &self.mdb.raw)?;
                }
            }
        }
        self.src.flush()?;
        Ok(())
    }

    /// Counts and dates of the folders, from the catalog.
    fn recount(&mut self) {
        use std::collections::HashMap;
        let mut valence: HashMap<u32, u32> = HashMap::new();
        let (mut files, mut dirs, mut root_files, mut root_dirs) = (0u32, 0u32, 0u16, 0u16);
        for (k, r) in &self.cat {
            match r[0] {
                1 | 2 => {
                    if k.parent != ROOT_PARENT {
                        *valence.entry(k.parent).or_default() += 1;
                    }
                    let root = k.parent == ROOT_DIR;
                    if r[0] == 1 {
                        if k.parent != ROOT_PARENT {
                            dirs += 1;
                        }
                        root_dirs += u16::from(root);
                    } else {
                        files += 1;
                        root_files += u16::from(root);
                    }
                }
                _ => {}
            }
        }
        for (_, r) in self.cat.iter_mut() {
            if r[0] == 1 {
                let id = be32(r, 6);
                put16(r, 4, valence.get(&id).copied().unwrap_or(0).min(0xFFFF) as u16);
            }
        }
        put16(&mut self.mdb.raw, 12, root_files);
        put16(&mut self.mdb.raw, 82, root_dirs);
        put32(&mut self.mdb.raw, 84, files);
        put32(&mut self.mdb.raw, 88, dirs);
    }

    fn commit(&mut self, freed: &[(u32, u32)]) -> Result<()> {
        let bs = self.mdb.block_size() as usize;
        self.recount();
        // The extents of the trees that are replaced.
        let cat_size = be32(&self.mdb.raw, 146);
        let old_cat = Fork { len: cat_size, blocks: cat_size / bs as u32, ext: ext3_parse(&self.mdb.raw[150..162]) };
        let mut old: Vec<(u32, u32)> = self.fork_extents(CAT_ID, false, &old_cat);
        old.extend(
            ext3_parse(&self.mdb.raw[134..146]).iter().filter(|e| e.1 > 0).map(|e| (e.0 as u32, e.1 as u32)),
        );
        self.ext.retain(|(k, _)| k.file != CAT_ID && k.file != EXT_ID);

        let cat_recs: Vec<(Vec<u8>, Vec<u8>)> = self.cat.iter().map(|(k, r)| (k.bytes(), r.clone())).collect();
        let ext_recs: Vec<(Vec<u8>, Vec<u8>)> = self
            .ext
            .iter()
            .map(|(k, e)| {
                let mut d = vec![0u8; 12];
                ext3_put(&mut d, e);
                (k.bytes(), d)
            })
            .collect();
        let npb = bs / NODE;
        let cat_tree = build_tree(&cat_recs, 37, npb);
        let ext_tree = build_tree(&ext_recs, 7, npb);
        let cat_blocks = (cat_tree.len() / bs) as u32;
        let ext_blocks = (ext_tree.len() / bs) as u32;
        let cat_exts = self.alloc(cat_blocks, 3)?;
        let ext_exts = self.alloc(ext_blocks, 3)?;
        self.write_extents(&cat_exts, &cat_tree)?;
        self.write_extents(&ext_exts, &ext_tree)?;

        // The blocks the new state needs are marked before it is committed.
        self.write_bitmap()?;
        self.src.flush()?;
        let mut c3: Ext3 = [(0, 0); 3];
        for (i, &(s, c)) in cat_exts.iter().enumerate() {
            c3[i] = (s as u16, c as u16);
        }
        let mut x3: Ext3 = [(0, 0); 3];
        for (i, &(s, c)) in ext_exts.iter().enumerate() {
            x3[i] = (s as u16, c as u16);
        }
        put32(&mut self.mdb.raw, 130, ext_tree.len() as u32);
        ext3_put(&mut self.mdb.raw[134..146], &x3);
        put32(&mut self.mdb.raw, 146, cat_tree.len() as u32);
        ext3_put(&mut self.mdb.raw[150..162], &c3);
        // Free the old copies and the blocks of replaced data.
        let mut after = self.bitmap.clone();
        for &(s, c) in old.iter().chain(freed.iter()) {
            for b in s..s + c {
                after[b as usize / 8] &= !(0x80u8 >> (b % 8));
            }
        }
        let free = (0..self.mdb.alloc_blocks()).filter(|&n| after[n as usize / 8] & (0x80 >> (n % 8)) == 0).count();
        put16(&mut self.mdb.raw, 34, free as u16);
        let now = self.now();
        put32(&mut self.mdb.raw, 6, now);
        let wr = be32(&self.mdb.raw, 70).wrapping_add(1);
        put32(&mut self.mdb.raw, 70, wr);
        self.write_mdb()?;
        // Committed. What is freed is given back now; a cut before this
        // leaves blocks marked used, which the next writable open returns.
        self.bitmap = after;
        self.write_bitmap()?;
        self.src.flush()?;
        Ok(())
    }
}

fn write_all(src: &dyn DiskSource, off: u64, buf: &[u8]) -> Result<()> {
    crate::disk::write_all_at(src, off, buf)?;
    crate::disk::DEVICE_WRITTEN.fetch_add(buf.len() as u64, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

// ---- building a B-tree file --------------------------------------------

/// The tree levels of `build_tree`: the record bytes of each, how they pack
/// into nodes, and their first keys (for the index above).
struct Level {
    items: Vec<Vec<u8>>,
    groups: Vec<Vec<usize>>,
    keys: Vec<Vec<u8>>,
}

/// Writes the nodes of every level: links, kind, record count, records and
/// the offset table.
fn write_level_nodes(out: &mut [u8], levels: &[Level], base: &[usize]) {
    for (li, l) in levels.iter().enumerate() {
        let count = l.groups.len();
        for (gi, g) in l.groups.iter().enumerate() {
            let no = base[li] + gi;
            let node = &mut out[no * NODE..(no + 1) * NODE];
            let fwd = if gi + 1 < count { (no + 1) as u32 } else { 0 };
            let back = if gi > 0 { (no - 1) as u32 } else { 0 };
            node[0..4].copy_from_slice(&fwd.to_be_bytes());
            node[4..8].copy_from_slice(&back.to_be_bytes());
            node[8] = if li == 0 { 0xFF } else { 0 };
            node[9] = (li + 1) as u8;
            node[10..12].copy_from_slice(&(g.len() as u16).to_be_bytes());
            let mut at = 14usize;
            for (k, &ix) in g.iter().enumerate() {
                let it = &l.items[ix];
                node[at..at + it.len()].copy_from_slice(it);
                let o = NODE - 2 * (k + 1);
                node[o..o + 2].copy_from_slice(&(at as u16).to_be_bytes());
                at += it.len();
            }
            let o = NODE - 2 * (g.len() + 1);
            node[o..o + 2].copy_from_slice(&(at as u16).to_be_bytes());
        }
    }
}

/// What the header node of a classic HFS tree records.
struct TreeHeader {
    depth: usize,
    root: usize,
    records: usize,
    first_leaf: usize,
    last_leaf: usize,
    max_key: u16,
    total: usize,
    used: usize,
    maps: usize,
}

/// The header node: the tree's shape and the first 256 bytes of the map.
fn write_header_node(node: &mut [u8], hd: &TreeHeader, bits: &[u8]) {
    let fwd = if hd.maps > 0 { 1u32 } else { 0 };
    node[0..4].copy_from_slice(&fwd.to_be_bytes());
    node[8] = 1;
    node[10..12].copy_from_slice(&3u16.to_be_bytes());
    let h = &mut node[14..14 + 106];
    h[0..2].copy_from_slice(&(hd.depth as u16).to_be_bytes());
    h[2..6].copy_from_slice(&(hd.root as u32).to_be_bytes());
    h[6..10].copy_from_slice(&(hd.records as u32).to_be_bytes());
    h[10..14].copy_from_slice(&(hd.first_leaf as u32).to_be_bytes());
    h[14..18].copy_from_slice(&(hd.last_leaf as u32).to_be_bytes());
    h[18..20].copy_from_slice(&(NODE as u16).to_be_bytes());
    h[20..22].copy_from_slice(&hd.max_key.to_be_bytes());
    h[22..26].copy_from_slice(&(hd.total as u32).to_be_bytes());
    h[26..30].copy_from_slice(&((hd.total - hd.used) as u32).to_be_bytes());
    let map0 = 14 + 106 + 128;
    let take = bits.len().min(256);
    node[map0..map0 + take].copy_from_slice(&bits[..take]);
    for (i, off) in [14u16, 120, 248, 504].iter().enumerate() {
        let o = NODE - 2 * (i + 1);
        node[o..o + 2].copy_from_slice(&off.to_be_bytes());
    }
}

/// The map nodes that continue the header's map.
fn write_map_nodes(out: &mut [u8], maps: usize, bits: &[u8]) {
    for m in 0..maps {
        let no = 1 + m;
        let node = &mut out[no * NODE..(no + 1) * NODE];
        let fwd = if m + 1 < maps { (no + 1) as u32 } else { 0 };
        node[0..4].copy_from_slice(&fwd.to_be_bytes());
        node[4..8].copy_from_slice(&((no - 1) as u32).to_be_bytes());
        node[8] = 2;
        node[10..12].copy_from_slice(&1u16.to_be_bytes());
        let from = 256 + m * 494;
        let upto = bits.len().min(from + 494);
        if from < upto {
            node[14..14 + upto - from].copy_from_slice(&bits[from..upto]);
        }
        node[NODE - 2..].copy_from_slice(&14u16.to_be_bytes());
        node[NODE - 4..NODE - 2].copy_from_slice(&((NODE - 4) as u16).to_be_bytes());
    }
}

/// A whole tree file for `recs` (sorted): header node, map nodes, leaves
/// and index nodes, and spare nodes up to a whole number of blocks
/// (`npb` nodes to the block).
fn build_tree(recs: &[(Vec<u8>, Vec<u8>)], max_key: u16, npb: usize) -> Vec<u8> {
    // A leaf record: key and data, each side padded to an even length.
    let leaf_rec = |k: &[u8], d: &[u8]| -> Vec<u8> {
        let mut v = k.to_vec();
        if v.len() % 2 == 1 {
            v.push(0);
        }
        v.extend(d);
        if v.len() % 2 == 1 {
            v.push(0);
        }
        v
    };
    let room = NODE - 14;
    // Packs `items` (record bytes) into nodes; returns the node contents.
    let pack = |items: &[Vec<u8>]| -> Vec<Vec<usize>> {
        let mut nodes: Vec<Vec<usize>> = Vec::new();
        let mut cur: Vec<usize> = Vec::new();
        let mut used = 0usize;
        for (i, it) in items.iter().enumerate() {
            let need = it.len() + 2;
            if !cur.is_empty() && used + need + 2 > room {
                nodes.push(std::mem::take(&mut cur));
                used = 0;
            }
            cur.push(i);
            used += need;
        }
        if !cur.is_empty() {
            nodes.push(cur);
        }
        nodes
    };
    let mut levels: Vec<Level> = Vec::new();
    let items: Vec<Vec<u8>> = recs.iter().map(|(k, d)| leaf_rec(k, d)).collect();
    let keys: Vec<Vec<u8>> = recs.iter().map(|(k, _)| k.clone()).collect();
    let groups = pack(&items);
    levels.push(Level { items, groups, keys });
    while levels.last().unwrap().groups.len() > 1 {
        let prev = levels.last().unwrap();
        // The index records: each child's first key and its node number
        // (assigned below; filled in as zero now and patched).
        let keys: Vec<Vec<u8>> = prev.groups.iter().map(|g| prev.keys[g[0]].clone()).collect();
        // Index keys of classic HFS have a fixed size: the longest key.
        let items: Vec<Vec<u8>> = keys
            .iter()
            .map(|k| {
                let mut v = k.clone();
                v.resize(max_key as usize + 1, 0);
                v[0] = max_key as u8;
                v.extend([0u8; 4]);
                v
            })
            .collect();
        let groups = pack(&items);
        levels.push(Level { items, groups, keys });
    }
    let tree_nodes: usize = levels.iter().map(|l| l.groups.len()).sum();
    // Map nodes: the header's map record covers 2048 nodes, each map node
    // 3952 more.
    let slack = |n: usize| n / 4 + 8;
    let mut total = tree_nodes + 1 + slack(tree_nodes);
    let mut maps;
    loop {
        total = total.div_ceil(npb) * npb;
        maps = total.saturating_sub(2048).div_ceil(3952);
        let need = 1 + maps + tree_nodes;
        if need <= total {
            break;
        }
        total = need + slack(tree_nodes);
    }
    let mut out = vec![0u8; total * NODE];
    // Node numbers: header 0, map nodes next, then the levels, leaves first.
    let first = 1 + maps;
    let mut base = Vec::new();
    let mut n = first;
    for l in &levels {
        base.push(n);
        n += l.groups.len();
    }
    let depth = levels.len();
    let root = if recs.is_empty() { 0 } else { base[depth - 1] };
    // Index levels refer to the node numbers of the level below.
    for li in 1..depth {
        let below = base[li - 1];
        let groups_below = levels[li - 1].groups.len();
        let l = &mut levels[li];
        for (i, it) in l.items.iter_mut().enumerate() {
            let at = it.len() - 4;
            debug_assert!(i < groups_below);
            it[at..].copy_from_slice(&((below + i) as u32).to_be_bytes());
        }
    }
    write_level_nodes(&mut out, &levels, &base);
    let used_nodes = 1 + maps + tree_nodes;
    // The map bits: every node in use.
    let mut bits = vec![0u8; total.div_ceil(8)];
    for i in 0..used_nodes {
        bits[i / 8] |= 0x80 >> (i % 8);
    }
    let (first_leaf, last_leaf) = if recs.is_empty() {
        (0, 0)
    } else {
        (base[0], base[0] + levels[0].groups.len() - 1)
    };
    let header = TreeHeader {
        depth: if recs.is_empty() { 0 } else { depth },
        root,
        records: recs.len(),
        first_leaf,
        last_leaf,
        max_key,
        total,
        used: used_nodes,
        maps,
    };
    write_header_node(&mut out[0..NODE], &header, &bits);
    write_map_nodes(&mut out, maps, &bits);
    out
}
