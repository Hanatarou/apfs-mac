//! Renaming, links, permissions, owners, protection marks and extended
//! attributes on btrfs.

use super::*;
use crate::fs_btrfs::{DiskKey, Node};
use crate::fs_btrfs::{FT_SYMLINK, FT_XATTR, file_type};

const T_XATTR: u8 = 24;
/// Longest name of a file or attribute.
const MAX_NAME: usize = 255;

fn refuse(text: &str) -> FsError {
    FsError::WriteRefused(text.into())
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > MAX_NAME {
        return Err(refuse("name too long"));
    }
    Ok(())
}

/// Splits a path into its folder and last name.
fn parent_of(path: &str) -> Result<(String, String)> {
    let mut comps = crate::fs_core::split_path(path)?;
    let name = comps
        .pop()
        .ok_or_else(|| refuse("cannot operate on the root path"))?;
    check_name(&name)?;
    Ok((comps.join("/"), name))
}

fn check_attribute(name: &str) -> Result<()> {
    if matches!(name, "system.posix_acl_access" | "system.posix_acl_default") {
        return Ok(());
    }
    let known = ["user.", "trusted.", "security."]
        .iter()
        .any(|p| name.len() > p.len() && name.starts_with(p));
    if !known || name.len() > MAX_NAME {
        return Err(refuse(
            "only user., trusted., security. and POSIX ACL attributes can be changed",
        ));
    }
    Ok(())
}

/// (name, value) of each entry of an attribute item.
fn parse_attributes(data: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 30 <= data.len() {
        let value = usize::from(get16(data, p + 25));
        let name = usize::from(get16(data, p + 27));
        let end = p + 30 + name + value;
        if end > data.len() {
            break;
        }
        out.push((
            data[p + 30..p + 30 + name].to_vec(),
            data[p + 30 + name..end].to_vec(),
        ));
        p = end;
    }
    out
}

impl Txn<'_> {
    fn inode_data(&self, oid: u64) -> Result<Vec<u8>> {
        self.fs_item(k(oid, T_INODE_ITEM, 0))
            .filter(|d| d.len() >= 160)
            .ok_or_else(|| FsError::NotFound(format!("inode {}", oid)))
    }

    /// Changes the inode item, stamping the change time.
    fn change_inode(&mut self, oid: u64, change: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        let mut d = self.inode_data(oid)?;
        change(&mut d);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|t| t.as_secs())
            .unwrap_or(0);
        d[8..16].copy_from_slice(&self.new_gen.to_le_bytes());
        d[124..132].copy_from_slice(&now.to_le_bytes());
        d[132..136].fill(0);
        self.tree_insert(self.tree, k(oid, T_INODE_ITEM, 0), d);
        self.mark(self.tree);
        Ok(())
    }

    /// The inode a path names; the root of the volume and of a subvolume
    /// are included.
    fn inode_at(&mut self, path: &str) -> Result<u64> {
        if crate::fs_core::split_path(path)?.is_empty() {
            self.select_tree(FS_TREE)?;
            return Ok(FIRST_FREE_OBJECTID);
        }
        let (_, _, oid, loc) = self.resolve_parts(path)?;
        self.enter(loc)
            .map(|inner| if loc.1 == T_INODE_ITEM { oid } else { inner })
    }

    /// The folder where `path` is to be created; the name must be free.
    fn new_place(&mut self, path: &str) -> Result<(u64, String)> {
        let (folder, name) = parent_of(path)?;
        let dir = self.resolve_dir(&folder)?;
        if self.find_child(dir, &name)?.is_some() {
            return Err(FsError::WriteRefused(format!("'{}' already exists", name)));
        }
        self.check_can_add(dir)?;
        Ok((dir, name))
    }

    pub(super) fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let source = crate::fs_core::split_path(from)?;
        let target = crate::fs_core::split_path(to)?;
        if target.len() > source.len() && target[..source.len()] == source[..] {
            return Err(refuse("a folder cannot be moved into itself"));
        }
        let (old_dir, old_name, oid, loc) = self.resolve_parts(from)?;
        if loc.1 != T_INODE_ITEM {
            return Err(refuse("subvolumes cannot be renamed or linked"));
        }
        let tree = self.tree;
        self.check_can_remove(old_dir, oid)?;
        let (new_dir, new_name) = self.new_place(to)?;
        if self.tree != tree {
            return Err(refuse("files cannot be moved between subvolumes"));
        }
        let ftype = file_type(get32(&self.inode_data(oid)?, 52));
        self.remove_dir_entry(old_dir, &old_name, oid);
        self.add_dir_entry(new_dir, &new_name, loc, ftype);
        self.change_inode(oid, |_| {})
    }

    /// `rename` that first removes a file or link at `to`, inside the same
    /// transaction. An empty folder may replace an empty folder.
    pub(super) fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        let source = crate::fs_core::split_path(from)?;
        let target = crate::fs_core::split_path(to)?;
        if target.len() > source.len() && target[..source.len()] == source[..] {
            return Err(refuse("a folder cannot be moved into itself"));
        }
        let (old_dir, _, oid, loc) = self.resolve_parts(from)?;
        if loc.1 != T_INODE_ITEM {
            return Err(refuse("subvolumes cannot be renamed or linked"));
        }
        let tree = self.tree;
        self.check_can_remove(old_dir, oid)?;
        let (folder, name) = parent_of(to)?;
        let new_dir = self.resolve_dir(&folder)?;
        if self.tree != tree {
            return Err(refuse("files cannot be moved between subvolumes"));
        }
        if let Some((dst_loc, _)) = self.find_child(new_dir, &name)? {
            if dst_loc.1 != T_INODE_ITEM {
                return Err(refuse("a subvolume cannot be replaced"));
            }
            let dst = dst_loc.0;
            if dst == oid {
                return Ok(());
            }
            self.check_can_remove(new_dir, dst)?;
            let src_dir = get32(&self.inode_data(oid)?, 52) & 0xF000 == 0x4000;
            let dst_dir = get32(&self.inode_data(dst)?, 52) & 0xF000 == 0x4000;
            if src_dir != dst_dir {
                return Err(refuse(if dst_dir {
                    "a file cannot replace a folder"
                } else {
                    "a folder cannot replace a file"
                }));
            }
            if dst_dir && !self.children(dst).is_empty() {
                return Err(refuse("a folder cannot replace a folder that is not empty"));
            }
            self.delete_oid(new_dir, &name, dst, false)?;
        }
        self.rename(from, to)
    }

    pub(super) fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        let (_, _, oid, loc) = self.resolve_parts(existing)?;
        if loc.1 != T_INODE_ITEM {
            return Err(refuse("subvolumes cannot be renamed or linked"));
        }
        let tree = self.tree;
        let mode = get32(&self.inode_data(oid)?, 52);
        if mode & 0xF000 == 0x4000 {
            return Err(refuse("folders cannot be hard linked"));
        }
        self.check_can_change(oid)?;
        let (dir, name) = self.new_place(new)?;
        if self.tree != tree {
            return Err(refuse("files cannot be moved between subvolumes"));
        }
        // All the names an inode has in one folder share an item, which has
        // to fit in a leaf.
        let names = self
            .fs_item(k(oid, T_INODE_REF, dir))
            .map_or(0, |d| d.len());
        if names + 10 + name.len() > self.fs.node_size as usize / 2 {
            return Err(refuse("too many links to the file"));
        }
        self.add_dir_entry(dir, &name, loc, file_type(mode));
        self.change_inode(oid, |d| {
            let links = get32(d, 40) + 1;
            d[40..44].copy_from_slice(&links.to_le_bytes());
        })
    }

    pub(super) fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        let text = to.as_bytes();
        if text.is_empty() || text.len() >= self.inline_max || text.contains(&0) {
            return Err(refuse("invalid link target"));
        }
        let (dir, name) = self.new_place(path)?;
        let oid = self.next_oid();
        let len = text.len() as u64;
        let inode = self.make_inode_item(len, 0o120777, 1, len);
        self.tree_insert(self.tree, k(oid, T_INODE_ITEM, 0), inode);
        let mut d = Vec::with_capacity(21 + text.len());
        put64(&mut d, self.new_gen);
        put64(&mut d, len);
        d.extend_from_slice(&[0; 5]); // no compression or encryption, inline
        d.extend_from_slice(text);
        self.tree_insert(self.tree, k(oid, T_EXTENT_DATA, 0), d);
        self.add_dir_entry(dir, &name, (oid, T_INODE_ITEM, 0), FT_SYMLINK);
        Ok(())
    }

    pub(super) fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        let oid = self.inode_at(path)?;
        self.check_can_change(oid)?;
        self.change_inode(oid, |d| {
            let new = (get32(d, 52) & !0o7777) | u32::from(mode & 0o7777);
            d[52..56].copy_from_slice(&new.to_le_bytes());
        })
    }

    pub(super) fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        let oid = self.inode_at(path)?;
        self.check_can_change(oid)?;
        self.change_inode(oid, |d| {
            d[44..48].copy_from_slice(&uid.to_le_bytes());
            d[48..52].copy_from_slice(&gid.to_le_bytes());
        })
    }

    pub(super) fn set_protection(
        &mut self,
        path: &str,
        immutable: bool,
        append: bool,
    ) -> Result<()> {
        let oid = self.inode_at(path)?;
        self.change_inode(oid, |d| {
            let mut flags = get64(d, 64) & !(INODE_IMMUTABLE | INODE_APPEND);
            if immutable {
                flags |= INODE_IMMUTABLE;
            }
            if append {
                flags |= INODE_APPEND;
            }
            d[64..72].copy_from_slice(&flags.to_le_bytes());
        })
    }

    /// Sets an extended attribute, or removes it with `value` None.
    pub(super) fn set_attribute(
        &mut self,
        path: &str,
        name: &str,
        value: Option<&[u8]>,
    ) -> Result<()> {
        check_attribute(name)?;
        // btrfs keeps the ACL in the Linux xattr format itself.
        if name.starts_with("system.posix_acl_") {
            if let Some(v) = value {
                crate::fs_acl::from_xattr(v)?;
            }
        }
        let oid = self.inode_at(path)?;
        self.check_can_change(oid)?;
        let key = k(oid, T_XATTR, u64::from(name_hash(name.as_bytes())));
        let before = self.fs_item(key);
        let existed = before
            .as_deref()
            .is_some_and(|d| parse_attributes(d).iter().any(|a| a.0 == name.as_bytes()));
        if value.is_none() && !existed {
            return Err(FsError::NotFound(name.to_string()));
        }
        if existed {
            self.drop_name(key, 30, 27, name.as_bytes());
        }
        if let Some(value) = value {
            let mut d = self.fs_item(key).unwrap_or_default();
            let room = self.fs.node_size as usize - HEADER_SIZE - LEAF_ITEM_SIZE;
            if d.len() + 30 + name.len() + value.len() > room {
                return Err(refuse("the extended attributes do not fit in one block"));
            }
            d.extend_from_slice(&[0u8; 17]); // no location
            put64(&mut d, self.new_gen);
            put16(&mut d, value.len() as u16);
            put16(&mut d, name.len() as u16);
            d.push(FT_XATTR);
            d.extend_from_slice(name.as_bytes());
            d.extend_from_slice(value);
            self.tree_insert(self.tree, key, d);
        }
        self.change_inode(oid, |_| {})
    }
}

impl BtrfsFs {
    /// Runs one change as a transaction.
    fn change(&mut self, run: impl FnOnce(&mut Txn<'_>) -> Result<()>) -> Result<()> {
        self.transact(0, run)
    }

    /// Renames or moves within a subvolume. Never replaces anything.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.change(|t| t.rename(from, to))
    }

    /// Like `rename`, but replaces a file or link at the destination, in the
    /// same transaction.
    pub fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.change(|t| t.rename_over(from, to))
    }

    /// Gives an existing file another name.
    pub fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.change(|t| t.hard_link(existing, new))
    }

    /// Creates a symbolic link at `path` pointing to `to`.
    pub fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.change(|t| t.symlink(path, to))
    }

    pub fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.change(|t| t.set_permissions(path, mode))
    }

    pub fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.change(|t| t.set_owner(path, uid, gid))
    }

    /// Sets the immutable and append-only marks.
    pub fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.change(|t| t.set_protection(path, immutable, append))
    }

    pub fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let step = crate::fs_acl::access_step(
            name,
            value,
            crate::fs_core::FileSystem::lookup(self, path)?.mode,
        )?;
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

    fn items_of(&self, node: Node, typ: u8) -> Result<Vec<(DiskKey, Vec<u8>)>> {
        let (root, level) = self.tree_root(node.tree)?;
        self.items_range(root, level, node.ino, node.ino + 1, |kk| {
            kk.objectid == node.ino && kk.typ == typ
        })
    }

    fn inode_raw(&self, path: &str) -> Result<Vec<u8>> {
        let (node, _) = self.resolve(path)?;
        self.items_of(node, T_INODE_ITEM)?
            .into_iter()
            .map(|(_, d)| d)
            .find(|d| d.len() >= 160)
            .ok_or_else(|| FsError::NotFound(path.to_string()))
    }

    /// (permission bits, owner, group).
    pub fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let d = self.inode_raw(path)?;
        Ok((
            (get32(&d, 52) & 0o7777) as u16,
            get32(&d, 44),
            get32(&d, 48),
        ))
    }

    /// (immutable, append-only).
    pub fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let flags = get64(&self.inode_raw(path)?, 64);
        Ok((flags & INODE_IMMUTABLE != 0, flags & INODE_APPEND != 0))
    }

    /// Extended attributes, sorted by name.
    pub fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let (node, _) = self.resolve(path)?;
        let mut out: Vec<(String, Vec<u8>)> = self
            .items_of(node, T_XATTR)?
            .iter()
            .flat_map(|(_, d)| parse_attributes(d))
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), v))
            .collect();
        out.sort();
        Ok(out)
    }
}
