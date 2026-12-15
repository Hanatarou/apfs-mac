//! Directory hard links (the layout macOS uses for Time Machine backups).
//!
//! A linked folder lives in the hidden folder `.HFS+ Private Directory Data\r`
//! under the name `dir_<id>` (its own catalog id, so its children keep their
//! parent id). Every name it has is a small file record of type `fdrp`,
//! creator `MACS`, alias flag, immutable, whose `bsd.special` is the folder id
//! (`hl_linkReference`) and whose owner / group fields are the previous / next
//! link of a chain. The folder holds the link count in `bsd.special`, has the
//! has-link-chain flag, and keeps the id of the first link in the inline
//! attribute `com.apple.system.hfs.firstlink` (a decimal string). Every
//! ancestor of a link carries the has-child-link flag.
//!
//! This module removes and renames such links, and can create them (used to
//! build test volumes; the `Engine` trait does not offer it).

use super::*;

const S_ISVTX: u16 = 0o1000;

pub(super) const FIRST_LINK: &str = "com.apple.system.hfs.firstlink";

fn first_link_name() -> Vec<u16> {
    FIRST_LINK.encode_utf16().collect()
}

impl HfsPlus {
    /// Whether any of `ids` is the folder `from` or one of its ancestors up
    /// to the root (the check that keeps a move or a link from making a
    /// loop).
    pub(crate) fn on_path_to_root(&self, from: u32, ids: &[u32]) -> Result<bool> {
        let mut at = from;
        for _ in 0..65536 {
            if ids.contains(&at) {
                return Ok(true);
            }
            if at == CNID_ROOT {
                break;
            }
            at = self
                .thread(at)?
                .ok_or_else(|| FsError::Corrupt("folder without a thread".into()))?
                .0;
        }
        Ok(false)
    }

    /// The id of the first link of a linked folder.
    pub(super) fn first_link_of(&self, inode: u32) -> Result<u32> {
        let v = self
            .raw_attribute(inode, FIRST_LINK, 64)?
            .ok_or_else(|| FsError::Corrupt("linked folder without a first link".into()))?;
        let text: String = v
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as char)
            .collect();
        text.trim()
            .parse::<u32>()
            .map_err(|_| FsError::Corrupt("bad first link attribute".into()))
    }

    fn set_first_link(&mut self, inode: u32, link: u32) -> Result<()> {
        let mut v = link.to_string().into_bytes();
        v.push(0);
        self.attr_store(inode, &first_link_name(), &v)?;
        self.attr_flags(inode)
    }

    /// Sets has-child-link on `dir` and every folder above it.
    pub(super) fn mark_child_link(&mut self, mut dir: u32) -> Result<()> {
        for _ in 0..65536 {
            if dir == CNID_ROOT || dir == CNID_ROOT_PARENT || dir == self.dir_links_dir {
                return Ok(());
            }
            let (key, rec) = self
                .record_by_id(dir)?
                .ok_or_else(|| FsError::Corrupt("folder without a thread".into()))?;
            if !rec.is_dir() {
                return Ok(());
            }
            if rec.flags & FL_HAS_CHILD_LINK == 0 {
                self.update(dir, |r| r.flags |= FL_HAS_CHILD_LINK)?;
            }
            dir = key.parent;
        }
        Err(FsError::Corrupt("folder hierarchy too deep".into()))
    }

    /// The hidden folder of directory inodes, made when missing.
    fn dir_priv(&mut self) -> Result<u32> {
        if self.dir_links_dir != 0 {
            return Ok(self.dir_links_dir);
        }
        let (id, _) =
            self.make_hidden_folder(&dir_private_dir_name(), S_IFDIR | S_ISVTX | 0o555, 1)?;
        self.dir_links_dir = id;
        Ok(id)
    }

    fn dir_link_record(&self, id: u32, inode: u32, prev: u32, next: u32) -> CatRecord {
        let t = now();
        let mut r = CatRecord::new_file(id, self.vh.create_date);
        r.modify = t;
        r.attr_mod = t;
        r.access = t;
        let mut f = [0u8; 32];
        f[0..4].copy_from_slice(&TYPE_ALIAS.to_be_bytes());
        f[4..8].copy_from_slice(&CREATOR_ALIAS.to_be_bytes());
        f[8..10].copy_from_slice(&0x8000u16.to_be_bytes()); // kIsAlias
        r.set_finder_info(&f);
        r.flags |= FL_HAS_LINK_CHAIN;
        r.bsd.special = inode;
        r.bsd.mode = S_IFREG | 0o444;
        r.bsd.owner_flags = UF_IMMUTABLE;
        r.bsd.owner = prev;
        r.bsd.group = next;
        r
    }

    /// Makes `new` another name of the folder at `existing`, in one
    /// transaction. The first link turns the folder into a directory inode.
    pub fn link_directory(&mut self, existing: &str, new: &str) -> Result<()> {
        self.txn(|fs| fs.link_dir_in(existing, new))
    }

    fn link_dir_in(&mut self, existing: &str, new: &str) -> Result<()> {
        let src = self.item(existing)?;
        if !src.is_dir() {
            return Err(refuse("only folders are linked this way"));
        }
        if src.key.parent == CNID_ROOT_PARENT || src.rec.id == CNID_ROOT {
            return Err(refuse("the root cannot be linked"));
        }
        let (dir, name, there) = self.place(new)?;
        if there.is_some() {
            return Err(refuse(format!("'{}' already exists", uni::from_hfs(&name))));
        }
        self.check_dir_open(&dir)?;
        if dir.rec.id == self.dir_links_dir {
            return Err(refuse("links are not made in the private folder"));
        }
        // A link inside the folder itself would be a loop.
        if self.on_path_to_root(dir.rec.id, &[src.rec.id])? {
            return Err(refuse("a folder cannot be linked into itself"));
        }
        let privdir = self.dir_priv()?;
        let t = now();
        let inode_id = src.rec.id;
        match src.link {
            Link::Dir => {
                let first = self.first_link_of(inode_id)?;
                let id = self.next_id()?;
                let rec = self.dir_link_record(id, inode_id, 0, first);
                self.create_link_record(dir.rec.id, &name, &rec)?;
                self.update(first, |r| r.bsd.owner = id)?;
                self.update(inode_id, |r| {
                    r.bsd.special += 1;
                    r.attr_mod = t;
                })?;
                self.set_first_link(inode_id, id)?;
            }
            _ => {
                let inode_name: Vec<u16> = format!("dir_{inode_id}").encode_utf16().collect();
                let first = self.next_id()?;
                let second = self.next_id()?;
                // The folder moves into the private folder.
                let mut inode = src.rec.clone();
                self.tree_delete(TreeKind::Catalog, &src.key.bytes())?;
                self.tree_delete(
                    TreeKind::Catalog,
                    &CatKey {
                        parent: inode_id,
                        name: Vec::new(),
                    }
                    .bytes(),
                )?;
                inode.flags |= FL_HAS_LINK_CHAIN;
                inode.bsd.special = 2;
                inode.attr_mod = t;
                let ikey = CatKey {
                    parent: privdir,
                    name: inode_name.clone(),
                };
                self.cat_put(&ikey, &inode, true)?;
                self.thread_put(inode_id, true, privdir, &inode_name, true)?;
                self.touch_dir(privdir, 1, 1)?;
                // The old name becomes a link, and the new one follows.
                let a = self.dir_link_record(first, inode_id, second, 0);
                self.cat_put(&src.key, &a, true)?;
                self.thread_put(first, false, src.key.parent, &src.key.name, true)?;
                self.vh.file_count += 1;
                let b = self.dir_link_record(second, inode_id, 0, first);
                self.create_link_record(dir.rec.id, &name, &b)?;
                self.set_first_link(inode_id, second)?;
                self.mark_child_link(src.key.parent)?;
            }
        }
        self.mark_child_link(dir.rec.id)
    }

    /// Adds a link record in `parent`; it counts as a folder there.
    fn create_link_record(&mut self, parent: u32, name: &[u16], rec: &CatRecord) -> Result<()> {
        let key = CatKey {
            parent,
            name: name.to_vec(),
        };
        self.cat_put(&key, rec, true)?;
        self.thread_put(rec.id, false, parent, name, true)?;
        self.touch_dir(parent, 1, 1)?;
        self.vh.file_count += 1;
        Ok(())
    }

    /// Removes one name of a linked folder. The last name takes the folder
    /// itself with it, which must be empty by then.
    pub(super) fn unlink_dir(&mut self, item: &Item) -> Result<()> {
        let link = item.own.clone();
        let inode = item.rec.clone();
        let count = inode.bsd.special;
        let last = count <= 1;
        if last && inode.valence != 0 {
            return Err(refuse("the folder is not empty"));
        }
        let (prev, next) = (link.bsd.owner, link.bsd.group);
        let first = if last {
            0
        } else {
            self.first_link_of(inode.id)?
        };
        self.cat_remove(&item.key, link.id)?;
        self.attr_clear(link.id)?;
        self.vh.file_count = self.vh.file_count.saturating_sub(1);
        self.touch_dir(item.key.parent, -1, -1)?;
        if last {
            let (key, rec) = self
                .record_by_id(inode.id)?
                .ok_or_else(|| FsError::Corrupt("directory inode without thread".into()))?;
            self.attr_clear(rec.id)?;
            self.cat_remove(&key, rec.id)?;
            self.touch_dir(key.parent, -1, -1)?;
            self.vh.folder_count = self.vh.folder_count.saturating_sub(1);
            return Ok(());
        }
        if prev != 0 {
            self.update(prev, |r| r.bsd.group = next)?;
        }
        if next != 0 {
            self.update(next, |r| r.bsd.owner = prev)?;
        }
        let t = now();
        self.update(inode.id, |r| {
            r.bsd.special = count - 1;
            r.attr_mod = t;
        })?;
        if first == link.id {
            self.set_first_link(inode.id, next)?;
        }
        Ok(())
    }
}
