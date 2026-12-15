//! Renaming and moving, links, ownership, permissions and extended
//! attributes.

use std::collections::{BTreeMap, BTreeSet};

use crate::fs_core::{FsError, Result};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::blockmap;
use crate::fs_ext4::extents::{self, ExtentRun};
use crate::fs_ext4::inode::FLAG_INLINE;
use crate::fs_ext4::inode::{
    FLAG_APPEND, FLAG_EA_INODE, FLAG_EXTENTS, FLAG_IMMUTABLE, Inode, ROOT_INO,
};
use crate::fs_ext4::util::{self, align4, le16, le32, put16, put32};

const XATTR_MAGIC: u32 = 0xEA02_0000;
/// The largest value of an attribute (`XATTR_SIZE_MAX`, which the kernel
/// checks before the file system sees the call).
pub const VALUE_MAX: usize = 65536;
const LINK_MAX: u16 = 65000;

/// Name prefixes with their on-disk index. The ACL ones have a value format
/// of their own on disk and are only carried along, never set.
const PREFIXES: [(u8, &str); 6] = [
    (1, "user."),
    (2, "system.posix_acl_access"),
    (3, "system.posix_acl_default"),
    (4, "trusted."),
    (6, "security."),
    (7, "system."),
];

type Key = (u8, usize, Vec<u8>);
type Attrs = BTreeMap<Key, Vec<u8>>;
/// An attribute whose value is in an inode of its own: (attribute, inode, size).
type Refs = Vec<(Key, u32, usize)>;

fn full_name(index: u8, name: &[u8]) -> String {
    let prefix = PREFIXES
        .iter()
        .find(|p| p.0 == index)
        .map_or("unknown.", |p| p.1);
    format!("{prefix}{}", String::from_utf8_lossy(name))
}

fn split_name(name: &str) -> Result<(u8, Vec<u8>)> {
    match name {
        "system.posix_acl_access" => return Ok((2, Vec::new())),
        "system.posix_acl_default" => return Ok((3, Vec::new())),
        _ => {}
    }
    for index in [1u8, 4, 6] {
        let prefix = PREFIXES.iter().find(|p| p.0 == index).map_or("", |p| p.1);
        if let Some(rest) = name.strip_prefix(prefix) {
            if !rest.is_empty() && rest.len() <= 255 && !rest.contains('\0') {
                return Ok((index, rest.as_bytes().to_vec()));
            }
        }
    }
    Err(FsError::WriteRefused(
        "only user., trusted., security. and POSIX ACL attributes can be changed".into(),
    ))
}

/// Entries of an attribute list starting at `at`; values are found at
/// `base + offset`.
fn parse_entries(
    data: &[u8],
    mut at: usize,
    base: usize,
    out: &mut Attrs,
    refs: &mut Refs,
) -> Result<()> {
    let bad = || FsError::Corrupt("bad extended attribute block".into());
    while at + 4 <= data.len() && le32(data, at) != 0 {
        if at + 16 > data.len() {
            return Err(bad());
        }
        let len = usize::from(data[at]);
        let index = data[at + 1];
        let offset = usize::from(le16(data, at + 2));
        let size = le32(data, at + 8) as usize;
        let inum = le32(data, at + 4);
        if at + 16 + len > data.len() {
            return Err(bad());
        }
        let name = data[at + 16..at + 16 + len].to_vec();
        if inum != 0 {
            // The value is the content of another inode; `attributes_of`
            // fetches it.
            refs.push(((index, len, name.clone()), inum, size));
            out.insert((index, len, name), Vec::new());
            at += (16 + len).next_multiple_of(4);
            continue;
        }
        let value = if size == 0 {
            Vec::new()
        } else {
            data.get(base + offset..base + offset + size)
                .ok_or_else(bad)?
                .to_vec()
        };
        out.insert((index, len, name), value);
        at += (16 + len).next_multiple_of(4);
    }
    Ok(())
}

fn entry_hash(name: &[u8], value: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &c in name {
        hash = (hash << 5) ^ (hash >> 27) ^ u32::from(c);
    }
    let mut padded = value.to_vec();
    padded.resize(value.len().next_multiple_of(4), 0);
    for word in padded.chunks(4) {
        hash = (hash << 16) ^ (hash >> 16) ^ le32(word, 0);
    }
    hash
}

/// One attribute to lay out: where its value is.
struct Slot<'a> {
    key: &'a Key,
    value: &'a Vec<u8>,
    /// The value is in this inode, whose content hash is the second number.
    inode: Option<(u32, u32)>,
}

fn space_of(slot: &Slot) -> usize {
    let own = if slot.inode.is_some() {
        0
    } else {
        slot.value.len().next_multiple_of(4)
    };
    (16 + slot.key.2.len()).next_multiple_of(4) + own
}

/// Entries of a list that start at `at` and the inodes they point at: the
/// ones kept for a block of attributes whose values are in inodes.
pub(crate) fn entry_refs(
    data: &[u8],
    at: usize,
    base: usize,
) -> Result<Vec<(Vec<u8>, u32, usize)>> {
    let (mut all, mut refs) = (Attrs::new(), Refs::new());
    parse_entries(data, at, base, &mut all, &mut refs)?;
    Ok(refs.into_iter().map(|(k, i, s)| (k.2, i, s)).collect())
}

/// Writes entries from `at` on and their values from the end of `data`.
/// Offsets are counted from `base`. Returns the hash of every entry.
fn fill(data: &mut [u8], mut at: usize, base: usize, items: &[Slot], hashed: bool) -> Vec<u32> {
    let mut end = data.len();
    let mut hashes = Vec::new();
    for slot in items {
        let (index, len, name) = slot.key;
        let value = slot.value;
        data[at] = *len as u8;
        data[at + 1] = *index;
        let hash = match slot.inode {
            Some((inum, crc)) => {
                // The hash of the value stands for the value in the hash.
                put16(data, at + 2, 0);
                put32(data, at + 4, inum);
                entry_hash(name, &crc.to_le_bytes())
            }
            None => {
                end -= value.len().next_multiple_of(4);
                data[end..end + value.len()].copy_from_slice(value);
                let offset = if value.is_empty() { 0 } else { end - base };
                put16(data, at + 2, offset as u16);
                if hashed { entry_hash(name, value) } else { 0 }
            }
        };
        put32(data, at + 8, value.len() as u32);
        put32(data, at + 12, hash);
        hashes.push(hash);
        data[at + 16..at + 16 + name.len()].copy_from_slice(name);
        at += (16 + name.len()).next_multiple_of(4);
    }
    hashes
}

impl Ext4Fs {
    fn parent_and_target(&self, path: &str) -> Result<(Inode, String, Inode)> {
        let (dir_ino, name) = self.lookup_parent(path)?;
        let dir = self.read_inode(dir_ino)?;
        let ino = self
            .find_in_dir(&dir, &name)?
            .ok_or_else(|| FsError::NotFound(name.clone()))?;
        Ok((dir, name, self.read_inode(ino)?))
    }

    /// A folder that may receive the new name `name`.
    /// `same` is the inode that is moving (0 when none): in a folder that
    /// ignores case it may already hold the name, so changing only the
    /// spelling of a name is allowed.
    fn new_place(&self, path: &str, same: u32) -> Result<(Inode, String)> {
        let (dir_ino, name) = self.lookup_parent(path)?;
        let dir = self.read_inode(dir_ino)?;
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", dir_ino)));
        }
        let twin = self.find_in_dir(&dir, &name)?;
        let spelling = same != 0
            && twin == Some(same)
            && dir.flags & super::inode::FLAG_CASEFOLD != 0
            && !self.list_dir_ino(&dir)?.iter().any(|(_, n)| *n == name);
        if twin.is_some() && !spelling {
            return Err(FsError::WriteRefused(format!("'{}' already exists", name)));
        }
        Self::check_can_add(&dir)?;
        self.check_name_free(&dir, &name, if spelling { same } else { 0 })?;
        Ok((dir, name))
    }

    pub(super) fn file_type(mode: u16) -> u8 {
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

    fn touch(inode: &mut Inode) {
        let now = crate::fs_ext4::write::now_secs();
        inode.patch_times(inode.atime, inode.mtime, now);
    }

    /// Renames or moves `from` to the new path `to`; nothing is replaced.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.atomic(|fs| fs.rename_in(from, to))
    }

    /// Like `rename`, but a file or link at `to` is replaced, in the same
    /// journal transaction (a cut leaves the old name or the new, never
    /// neither). An empty folder may replace an empty folder; everything
    /// else that would destroy data or mix kinds is refused.
    pub fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.atomic(|fs| {
            let (old_dir, _, target) = fs.parent_and_target(from)?;
            Self::check_can_remove(&old_dir, &target)?;
            let (dir_ino, name) = fs.lookup_parent(to)?;
            let mut new_dir = fs.read_inode(dir_ino)?;
            if !new_dir.is_dir() {
                return Err(FsError::NotADirectory(format!("inode {}", dir_ino)));
            }
            if let Some(dst_ino) = fs.find_in_dir(&new_dir, &name)? {
                if dst_ino == target.number {
                    // Two names of the same file: nothing to do.
                    return Ok(());
                }
                let mut dst = fs.read_inode(dst_ino)?;
                Self::check_can_remove(&new_dir, &dst)?;
                if dst.is_dir() != target.is_dir() {
                    return Err(FsError::WriteRefused(if dst.is_dir() {
                        "a file cannot replace a folder".into()
                    } else {
                        "a folder cannot replace a file".into()
                    }));
                }
                if target.is_dir() {
                    fs.check_not_inside(&new_dir, &target)?;
                    if fs
                        .list_dir_ino(&dst)?
                        .iter()
                        .any(|(_, n)| n != "." && n != "..")
                    {
                        return Err(FsError::WriteRefused(
                            "a folder cannot replace a folder that is not empty".into(),
                        ));
                    }
                    fs.rmdir_entry(&mut new_dir, &name, dst_ino, &mut dst)?;
                } else {
                    fs.unlink_entry(&mut new_dir, &name, &mut dst)?;
                }
            }
            fs.rename_in(from, to)
        })
    }

    /// The destination folder must not be the folder that moves or inside it.
    fn check_not_inside(&self, new_dir: &Inode, target: &Inode) -> Result<()> {
        let mut at = new_dir.number;
        for _ in 0..4096 {
            if at == target.number {
                return Err(FsError::WriteRefused(
                    "a folder cannot be moved into itself".into(),
                ));
            }
            if at == ROOT_INO {
                break;
            }
            let here = self.read_inode(at)?;
            at = self
                .find_in_dir(&here, "..")?
                .ok_or_else(|| FsError::Corrupt("folder without a parent".into()))?;
        }
        Ok(())
    }

    fn rename_in(&mut self, from: &str, to: &str) -> Result<()> {
        let fs = self;
        {
            let (mut old_dir, old_name, mut target) = fs.parent_and_target(from)?;
            Self::check_can_remove(&old_dir, &target)?;
            let (mut new_dir, new_name) = fs.new_place(to, target.number)?;
            if target.is_dir() {
                // The destination must not be inside what moves.
                fs.check_not_inside(&new_dir, &target)?;
            }
            let across = old_dir.number != new_dir.number;
            let kind = Self::file_type(target.mode);
            if across {
                fs.check_policy_fits(&new_dir, &target)?;
                fs.insert_entry(&mut new_dir, &new_name, target.number, kind)?;
                fs.delete_entry(&mut old_dir, &old_name)?;
            } else {
                fs.delete_entry(&mut old_dir, &old_name)?;
                fs.insert_entry(&mut old_dir, &new_name, target.number, kind)?;
            }
            if target.is_dir() && across {
                fs.set_parent(&mut target, new_dir.number)?;
                old_dir.patch_links(old_dir.links.saturating_sub(1).max(1));
                // 1 stands for "more than the counter holds" (dir_nlink).
                if new_dir.links != 1 {
                    new_dir.patch_links(new_dir.links + 1);
                }
            }
            let now = crate::fs_ext4::write::now_secs();
            old_dir.patch_times(old_dir.atime, now, now);
            fs.write_inode_full(&mut old_dir)?;
            if across {
                new_dir.patch_times(new_dir.atime, now, now);
                fs.write_inode_full(&mut new_dir)?;
            }
            Self::touch(&mut target);
            fs.write_inode_full(&mut target)?;
            fs.finish_op()
        }
    }

    /// Points ".." of a moved folder at its new parent.
    fn set_parent(&mut self, dir: &mut Inode, parent: u32) -> Result<()> {
        self.uninline(dir)?;
        self.downgrade_index(dir)?;
        let (phys, mut data) = self.dir_block_at(dir, 0)?;
        let second = usize::from(le16(&data, 4));
        if second + 12 > data.len()
            || data[second + 6] != 2
            || &data[second + 8..second + 10] != b".."
        {
            return Err(FsError::Corrupt("folder without a parent".into()));
        }
        put32(&mut data, second, parent);
        self.update_dir_tail(&mut data, dir.number, le32(&dir.raw, 0x64));
        self.write_phys(phys, &data)
    }

    /// A second name for the file at `existing`.
    pub fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.atomic(|fs| {
            let (_, _, mut target) = fs.parent_and_target(existing)?;
            if target.is_dir() {
                return Err(FsError::WriteRefused(
                    "folders cannot be hard linked".into(),
                ));
            }
            Self::check_can_change(&target)?;
            if target.links >= LINK_MAX {
                return Err(FsError::WriteRefused("too many links to the file".into()));
            }
            let (mut dir, name) = fs.new_place(new, 0)?;
            fs.check_policy_fits(&dir, &target)?;
            fs.insert_entry(&mut dir, &name, target.number, Self::file_type(target.mode))?;
            target.patch_links(target.links + 1);
            Self::touch(&mut target);
            fs.write_inode_full(&mut target)?;
            fs.finish_op()
        })
    }

    /// A symbolic link at `path` pointing to `to`.
    pub fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.atomic(|fs| {
            let (mut dir, name) = fs.new_place(path, 0)?;
            let plain = to.as_bytes();
            if plain.is_empty() || plain.len() as u64 >= fs.block_size || plain.contains(&0) {
                return Err(FsError::WriteRefused("invalid link target".into()));
            }
            let ctx = fs.child_context(&dir, 0o120777)?;
            let (group, bit, number) = fs.plan_inode_alloc()?;
            // An encrypted link keeps its target as a length and the
            // ciphertext; like any link it is inline in the inode when that
            // is shorter than 60 bytes.
            let stored: Vec<u8> = match &ctx {
                Some(c) => {
                    let fc = fs.new_inode_cipher(c, number, crate::fs_crypt::Kind::Names)?;
                    let ct = fc
                        .encrypt_name(plain, fs.block_size as usize - 2)
                        .ok_or_else(|| FsError::WriteRefused("invalid link target".into()))?;
                    let mut v = (ct.len() as u16).to_le_bytes().to_vec();
                    v.extend_from_slice(&ct);
                    v
                }
                None => plain.to_vec(),
            };
            let text = &stored[..];
            fs.commit_inode_alloc(group, bit)?;
            let mut inode = fs.new_inode(number);
            inode.patch_mode(0o120777);
            inode.patch_links(1);
            inode.patch_size(text.len() as u64);
            if ctx.is_some() {
                inode.patch_flags(inode.flags | crate::fs_ext4::inode::FLAG_ENCRYPT);
            }
            if text.len() < 60 {
                let mut iblock = [0u8; 60];
                iblock[..text.len()].copy_from_slice(text);
                inode.patch_iblock(&iblock);
            } else {
                fs.want_extents()?;
                let plan = fs.plan_alloc(1, fs.group_of_ino(dir.number)?)?;
                fs.commit_alloc(&plan)?;
                let phys = plan.runs[0].phys;
                let mut block = vec![0u8; fs.block_size as usize];
                block[..text.len()].copy_from_slice(text);
                fs.write_phys(phys, &block)?;
                let iblock = if fs.has_extents {
                    let run = ExtentRun {
                        eb: 0,
                        phys,
                        len: 1,
                        uninit: false,
                    };
                    inode.patch_flags(inode.flags | FLAG_EXTENTS);
                    extents::build(&[run], &[], fs.block_size, None)?.0
                } else {
                    blockmap::build(&[phys], &[], fs.block_size)?.0
                };
                inode.patch_iblock(&iblock);
                inode.patch_blocks_512(fs.unit_sectors());
            }
            let now = crate::fs_ext4::write::now_secs();
            inode.patch_times(now, now, now);
            fs.write_inode_full(&mut inode)?;
            if let Some(c) = &ctx {
                fs.put_context(&mut inode, c)?;
            }
            fs.insert_entry(&mut dir, &name, number, 7)?;
            fs.finish_op()
        })
    }

    /// Permission bits (including set-uid, set-gid and sticky).
    pub fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.change_inode(path, |inode| {
            inode.patch_mode((inode.mode & 0xF000) | (mode & 0o7777));
        })
    }

    pub fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.change_inode(path, |inode| {
            put16(&mut inode.raw, 0x02, uid as u16);
            put16(&mut inode.raw, 0x78, (uid >> 16) as u16);
            put16(&mut inode.raw, 0x18, gid as u16);
            put16(&mut inode.raw, 0x7A, (gid >> 16) as u16);
        })
    }

    /// The "immutable" and "append only" marks (`chattr +i`, `+a`).
    pub fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let (number, _) = self.lookup_inode(path)?;
        let flags = self.read_inode(number)?.flags;
        Ok((flags & FLAG_IMMUTABLE != 0, flags & FLAG_APPEND != 0))
    }

    /// Sets or removes those marks; this is how a protected entry is freed
    /// for changes.
    pub fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.atomic(|fs| {
            let (number, _) = fs.lookup_inode(path)?;
            let mut inode = fs.read_inode(number)?;
            let mut flags = inode.flags & !(FLAG_IMMUTABLE | FLAG_APPEND);
            if immutable {
                flags |= FLAG_IMMUTABLE;
            }
            if append {
                flags |= FLAG_APPEND;
            }
            inode.patch_flags(flags);
            Self::touch(&mut inode);
            fs.write_inode_full(&mut inode)?;
            fs.finish_op()
        })
    }

    /// (mode, uid, gid) of an entry.
    pub fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let (number, _) = self.lookup_inode(path)?;
        let i = self.read_inode(number)?;
        let uid = u32::from(le16(&i.raw, 0x02)) | u32::from(le16(&i.raw, 0x78)) << 16;
        let gid = u32::from(le16(&i.raw, 0x18)) | u32::from(le16(&i.raw, 0x7A)) << 16;
        Ok((i.mode & 0o7777, uid, gid))
    }

    fn change_inode(&mut self, path: &str, change: impl FnOnce(&mut Inode)) -> Result<()> {
        self.atomic(|fs| {
            let (number, _) = fs.lookup_inode(path)?;
            let mut inode = fs.read_inode(number)?;
            Self::check_can_change(&inode)?;
            // the owner of the values kept in inodes of their own changes too
            let held = fs.value_ref_total(&inode)? as i64;
            fs.charge_value_refs(&inode, -held);
            change(&mut inode);
            fs.charge_value_refs(&inode, held);
            Self::touch(&mut inode);
            fs.write_inode_full(&mut inode)?;
            fs.finish_op()
        })
    }

    // ---- extended attributes ----------------------------------------------

    /// Where the attributes kept inside the inode start.
    fn inode_area(&self, inode: &Inode) -> Option<usize> {
        if inode.raw.len() <= 132 || le16(&inode.raw, 0x80) == 0 {
            return None;
        }
        let at = 128 + usize::from(le16(&inode.raw, 0x80));
        (at + 8 <= inode.raw.len() && at % 4 == 0).then_some(at)
    }

    pub(crate) fn attributes_of(&self, inode: &Inode) -> Result<(Attrs, Option<Vec<u8>>)> {
        let mut all = Attrs::new();
        let mut refs = Refs::new();
        if let Some(at) = self.inode_area(inode) {
            if le32(&inode.raw, at) == XATTR_MAGIC {
                parse_entries(&inode.raw, at + 4, at + 4, &mut all, &mut refs)?;
            }
        }
        let mut block = None;
        if inode.file_acl != 0 {
            let mut data = vec![0u8; self.block_size as usize];
            self.read_phys_block(inode.file_acl, &mut data)?;
            if le32(&data, 0) != XATTR_MAGIC {
                return Err(FsError::Corrupt("bad extended attribute block".into()));
            }
            parse_entries(&data, 32, 0, &mut all, &mut refs)?;
            block = Some(data);
        }
        for (key, number, size) in refs {
            let value = self.value_of_inode(number, size)?;
            all.insert(key, value);
        }
        Ok((all, block))
    }

    /// The value of an attribute that is the content of another inode.
    fn value_of_inode(&self, number: u32, size: usize) -> Result<Vec<u8>> {
        let inode = self.read_inode(number)?;
        if inode.flags & FLAG_EA_INODE == 0 || inode.size != size as u64 {
            return Err(FsError::Corrupt(
                "an attribute value points at the wrong inode".into(),
            ));
        }
        let mut value = vec![0u8; size];
        let got = self.read_inode_range(&inode, 0, &mut value)?;
        if got != size {
            return Err(FsError::Corrupt("an attribute value is cut short".into()));
        }
        Ok(value)
    }

    /// The attributes of the inode itself whose value is in another inode.
    pub(crate) fn body_refs(&self, inode: &Inode) -> Result<Refs> {
        let mut refs = Refs::new();
        if let Some(at) = self.inode_area(inode) {
            if le32(&inode.raw, at) == XATTR_MAGIC {
                parse_entries(&inode.raw, at + 4, at + 4, &mut Attrs::new(), &mut refs)?;
            }
        }
        Ok(refs)
    }

    /// What a value inode adds to the block total of the inode that holds
    /// the attribute: the size of the value rounded up to whole clusters, as
    /// the kernel charges it (`ext4_xattr_inode_alloc_quota`) and e2fsck
    /// counts it (`size_to_quota_blocks`). Pointer blocks and extent nodes of
    /// the value inode itself are not part of it.
    fn value_charge(&self, number: u32) -> Result<u64> {
        let size = self.read_inode(number)?.size;
        Ok(size.div_ceil(self.ratio * self.block_size) * self.unit_sectors())
    }

    /// Sectors of the inodes that hold attribute values of this inode: they
    /// count in its block total.
    pub(crate) fn value_inode_sectors(&self, inode: &Inode) -> Result<u64> {
        let mut sum = 0;
        for number in self.value_inodes(inode)?.values() {
            sum += self.value_charge(*number)?;
        }
        Ok(sum)
    }

    /// Every attribute of the inode whose value is in another inode, with
    /// that inode's number.
    fn value_inodes(&self, inode: &Inode) -> Result<BTreeMap<Key, u32>> {
        let mut found: BTreeMap<Key, u32> = self
            .body_refs(inode)?
            .into_iter()
            .map(|(k, n, _)| (k, n))
            .collect();
        if inode.file_acl != 0 {
            let mut data = vec![0u8; self.block_size as usize];
            self.read_phys_block(inode.file_acl, &mut data)?;
            let mut refs = Refs::new();
            parse_entries(&data, 32, 0, &mut Attrs::new(), &mut refs)?;
            found.extend(refs.into_iter().map(|(k, n, _)| (k, n)));
        }
        Ok(found)
    }

    /// Extended attributes of an entry, by full name.
    pub fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let (number, _) = self.lookup_inode(path)?;
        let (all, _) = self.attributes_of(&self.read_inode(number)?)?;
        Ok(all
            .into_iter()
            .map(|((index, _, name), value)| {
                let value = if matches!(index, 2 | 3) {
                    crate::fs_acl::to_xattr(&value).unwrap_or(value)
                } else {
                    value
                };
                (full_name(index, &name), value)
            })
            .collect())
    }

    /// Sets (or, with `None`, removes) one extended attribute.
    pub fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let step = crate::fs_acl::access_step(name, value, u32::from(crate::fs_core::FileSystem::lookup(self, path)?.mode))?;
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
        let (index, short) = split_name(name)?;
        let acl;
        let value = if matches!(index, 2 | 3) {
            acl = value.map(crate::fs_acl::from_xattr).transpose()?;
            acl.as_deref()
        } else {
            value
        };
        if value.is_some_and(|v| v.len() > VALUE_MAX) {
            return Err(FsError::WriteRefused(format!(
                "the value of an extended attribute is limited to {VALUE_MAX} bytes (XATTR_SIZE_MAX, the limit of the kernel)"
            )));
        }
        self.atomic(|fs| {
            let (number, _) = fs.lookup_inode(path)?;
            let mut inode = fs.read_inode(number)?;
            Self::check_can_change(&inode)?;
            fs.uninline(&mut inode)?;
            let (mut all, _) = fs.attributes_of(&inode)?;
            let key = (index, short.len(), short.clone());
            // What stays as it is keeps its inode; the changed one gets a new.
            let mut keep = fs.value_inodes(&inode)?;
            keep.remove(&key);
            match value {
                Some(v) => {
                    all.insert(key, v.to_vec());
                }
                None => {
                    if all.remove(&key).is_none() {
                        return Err(FsError::NotFound(name.into()));
                    }
                }
            }
            fs.store_attributes(&mut inode, &all, &keep)?;
            Self::touch(&mut inode);
            fs.write_inode_full(&mut inode)?;
            fs.finish_op()
        })
    }

    /// Moves content kept in the inode (inline_data) to a block, which is
    /// what the rest of the writer works on. Inline data is optional per
    /// inode, so the result is an ordinary file or folder.
    pub(crate) fn uninline(&mut self, inode: &mut Inode) -> Result<()> {
        if inode.flags & FLAG_INLINE == 0 {
            return Ok(());
        }
        if self.is_encrypted(inode) {
            return Err(FsError::Unsupported(
                "an encrypted inode with inline data".into(),
            ));
        }
        self.want_extents()?;
        let bs = self.block_size as usize;
        let content = if inode.is_dir() {
            let entries = self.list_dir_ino(inode)?;
            let limit = if self.meta_csum() { bs - 12 } else { bs };
            let mut block = vec![0u8; bs];
            let mut at = 0;
            for (i, (number, name)) in entries.iter().enumerate() {
                let need = align4(8 + name.len());
                let rec = if i + 1 == entries.len() {
                    limit.saturating_sub(at)
                } else {
                    need
                };
                if rec < need || at + rec > limit {
                    return Err(FsError::Corrupt("bad directory index".into()));
                }
                let kind = if i < 2 {
                    2
                } else {
                    Self::file_type(self.read_inode(*number)?.mode)
                };
                let entry = self.entry_bytes(name, *number, kind, rec);
                block[at..at + rec].copy_from_slice(&entry);
                at += rec;
            }
            self.update_dir_tail(&mut block, inode.number, le32(&inode.raw, 0x64));
            block
        } else {
            let mut all = self.inline_content(inode)?;
            all.resize(inode.size as usize, 0);
            all
        };
        let (mut all, _) = self.attributes_of(inode)?;
        all.remove(&(7, 4, b"data".to_vec()));
        let keep = self.value_inodes(inode)?;
        self.store_attributes(inode, &all, &keep)?;
        let count = content.len().div_ceil(bs) as u64;
        let mut runs = Vec::new();
        let mut charged = 0;
        if count > 0 {
            let (plan, _, data_runs) =
                self.plan_content(count, 0, self.group_of_ino(inode.number)?)?;
            self.commit_alloc(&plan)?;
            charged = plan.total;
            runs = data_runs;
        }
        let places = blockmap::blocks_of(&runs);
        for (part, at) in content.chunks(bs).zip(&places) {
            let mut block = part.to_vec();
            block.resize(bs, 0);
            self.write_phys(*at, &block)?;
        }
        let iblock = if self.has_extents {
            // a handful of blocks fit in the inode without a tree
            extents::build(&runs, &[], self.block_size, None)?.0
        } else {
            blockmap::build(&places, &[], self.block_size)?.0
        };
        let flag = if self.has_extents { FLAG_EXTENTS } else { 0 };
        inode.patch_flags((inode.flags & !FLAG_INLINE) | flag);
        inode.patch_iblock(&iblock);
        inode.patch_size(if inode.is_dir() {
            self.block_size
        } else {
            inode.size
        });
        inode.patch_blocks_512(inode.blocks_512 + charged * (self.block_size / 512));
        self.write_inode_full(inode)
    }

    /// Stores the encryption context of a new inode.
    pub(crate) fn put_context(&mut self, inode: &mut Inode, ctx: &crate::fs_crypt::Context) -> Result<()> {
        let (mut all, _) = self.attributes_of(inode)?;
        all.insert(
            (
                crate::fs_crypt::XATTR_INDEX,
                crate::fs_crypt::XATTR_NAME.len(),
                crate::fs_crypt::XATTR_NAME.to_vec(),
            ),
            ctx.to_bytes(),
        );
        self.store_attributes(inode, &all, &BTreeMap::new())?;
        self.write_inode_full(inode)
    }

    /// The inode of every large value of `all`: kept (`keep`), or made. The
    /// blocks of those inodes are counted in the inode that holds the
    /// attribute.
    fn home_large_values<'k>(
        &mut self,
        inode: &mut Inode,
        all: &'k Attrs,
        keep: &BTreeMap<Key, u32>,
        homed: &BTreeSet<&Key>,
    ) -> Result<BTreeMap<&'k Key, (u32, u32)>> {
        let old_total = self.value_ref_total(inode)? as i64;
        // The inode of every large value: kept, or made.
        let near = self.group_of_ino(inode.number)?;
        let mut homes: BTreeMap<&Key, (u32, u32)> = BTreeMap::new();
        for (key, value) in all {
            if !homed.contains(key) {
                continue;
            }
            match keep.get(key) {
                Some(&number) => {
                    let held = self.read_inode(number)?;
                    let crc = le32(&held.raw, 0x08);
                    self.ea_change_refs(number, 1)?;
                    homes.insert(key, (number, crc));
                }
                None => {
                    let made = self.make_value_inode(near, value)?;
                    homes.insert(key, made);
                }
            }
        }
        self.charge_value_refs(inode, homes.len() as i64 - old_total);
        // The blocks of those inodes count in the inode that holds the
        // attribute: the ones it had, then the ones it has.
        let mut counted = 0i64;
        for number in self.value_inodes(inode)?.values() {
            counted += self.value_charge(*number)? as i64;
        }
        let mut counts = 0i64;
        for (number, _) in homes.values() {
            counts += self.value_charge(*number)? as i64;
        }
        let blocks = (inode.blocks_512 as i64 + counts - counted).max(0) as u64;
        inode.patch_blocks_512(blocks);
        Ok(homes)
    }

    /// The attributes whose value goes to an inode of its own: the ones too
    /// large for a block (the kernel's limit), and, when the rest still does
    /// not fit in the inode and one block, the largest of the others until it
    /// does. Refused only where the format has no room: entries (names) that
    /// alone fill the block.
    fn values_in_inodes(all: &Attrs, room: usize, bs: usize) -> Result<BTreeSet<&Key>> {
        // What a block cannot take with its entry (the kernel's limit).
        let large = bs - 56;
        let mut homed: BTreeSet<&Key> = BTreeSet::new();
        for (key, value) in all {
            if value.len() > large && !Self::stays_in_inode(key) {
                homed.insert(key);
            }
        }
        let outside = |homed: &BTreeSet<&Key>| {
            let mut left = room;
            let mut total = 0usize;
            for (key, value) in all {
                let own = if homed.contains(key) {
                    0
                } else {
                    value.len().next_multiple_of(4)
                };
                let need = (16 + key.2.len()).next_multiple_of(4) + own;
                if need <= left {
                    left -= need;
                } else {
                    total += need;
                }
            }
            total
        };
        while outside(&homed) + 36 > bs {
            let next = all
                .iter()
                .filter(|(k, v)| !v.is_empty() && !homed.contains(k) && !Self::stays_in_inode(k))
                .max_by_key(|(k, v)| (v.len(), std::cmp::Reverse((*k).clone())))
                .map(|(k, _)| k);
            match next {
                Some(k) => {
                    homed.insert(k);
                }
                None => {
                    return Err(FsError::WriteRefused(
                        "the names of the extended attributes alone do not fit in one block".into(),
                    ));
                }
            }
        }
        Ok(homed)
    }

    /// Attributes the kernel reads from the inode or its block directly and
    /// that are small: the encryption context and the inline data.
    fn stays_in_inode(key: &Key) -> bool {
        (key.0 == crate::fs_crypt::XATTR_INDEX && key.2 == crate::fs_crypt::XATTR_NAME)
            || (key.0 == 7 && key.2 == b"data")
    }

    /// What fits stays in the inode, the rest goes to a block of its own, and
    /// a value too large for a block goes to an inode of its own. `keep` says
    /// which attributes may keep the inode they already have.
    fn store_attributes(
        &mut self,
        inode: &mut Inode,
        all: &Attrs,
        keep: &BTreeMap<Key, u32>,
    ) -> Result<()> {
        let bs = self.block_size as usize;
        let area = self.inode_area(inode);
        // magic + the four zero bytes that end the list
        let room_at = area.map_or(0, |at| (inode.raw.len() - at).saturating_sub(8));
        let homed = Self::values_in_inodes(all, room_at, bs)?;
        // The references the inode holds now, to drop after the new layout.
        let old_body = self.body_refs(inode)?;
        if !homed.is_empty() {
            // the volume gets `ea_inode` the way tune2fs -O ea_inode does it
            self.want_ea_inode()?;
        }
        let homes = self.home_large_values(inode, all, keep, &homed)?;
        let mut room = room_at;
        let mut inside = Vec::new();
        let mut outside = Vec::new();
        for (key, value) in all {
            let slot = Slot {
                key,
                value,
                inode: homes.get(key).copied(),
            };
            let need = space_of(&slot);
            if need <= room {
                room -= need;
                inside.push(slot);
            } else {
                outside.push(slot);
            }
        }
        let total: usize = outside.iter().map(space_of).sum();
        if total + 36 > bs {
            return Err(FsError::WriteRefused(
                "the extended attributes do not fit in one block".into(),
            ));
        }
        if let Some(at) = area {
            inode.raw[at..].fill(0);
            if !inside.is_empty() {
                put32(&mut inode.raw, at, XATTR_MAGIC);
                fill(&mut inode.raw, at + 4, at + 4, &inside, false);
            }
        }
        // The old block may be shared with other files: it is never edited.
        let sectors = self.unit_sectors();
        let old = inode.file_acl;
        if old != 0 {
            self.release_attr_block(inode)?;
            inode.patch_file_acl(0);
            inode.patch_blocks_512(inode.blocks_512.saturating_sub(sectors));
        }
        for (_, number, _) in old_body {
            self.ea_change_refs(number, -1)?;
        }
        if outside.is_empty() {
            return Ok(());
        }
        self.write_attr_block(inode, &outside)
    }

    /// Puts `outside` in a block of its own, new and not shared.
    fn write_attr_block(&mut self, inode: &mut Inode, outside: &[Slot<'_>]) -> Result<()> {
        let bs = self.block_size as usize;
        let sectors = self.unit_sectors();
        let plan = self.plan_alloc(1, self.group_of_ino(inode.number)?)?;
        self.commit_alloc(&plan)?;
        let phys = plan.runs[0].phys;
        let mut data = vec![0u8; bs];
        put32(&mut data, 0, XATTR_MAGIC);
        put32(&mut data, 4, 1); // references
        put32(&mut data, 8, 1); // blocks
        let hashes = fill(&mut data, 32, 0, outside, true);
        let mut hash = 0u32;
        for h in hashes {
            if h == 0 {
                hash = 0;
                break;
            }
            hash = (hash << 16) ^ (hash >> 16) ^ h;
        }
        put32(&mut data, 12, hash);
        if self.meta_csum() {
            let c = util::crc32c_raw(
                util::crc32c_raw(self.checksum_seed(), &phys.to_le_bytes()),
                &data,
            );
            put32(&mut data, 0x10, c);
        }
        self.write_phys(phys, &data)?;
        inode.patch_file_acl(phys);
        inode.patch_blocks_512(inode.blocks_512 + sectors);
        Ok(())
    }
}
